# SPDX-License-Identifier: MIT
"""Opt-in Fleet integration controls. No probe configuration or network listener."""

import hmac
import json
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from threading import BoundedSemaphore, Event, Thread
from urllib.parse import parse_qsl, urlsplit

import mojatinysec_ipinfo as ipinfo
from mojatinysec_common import read_secret
from mojatinysec_console import Actions, clock, esc, page, pill
from mojatinysec_fleet import REPORTEDIP_NAME

CREDIT = ('<a class=term href="https://ipinfo.io/" target="_blank" rel="noopener noreferrer">IPinfo Lite</a>'
          ' · <a class=term href="https://creativecommons.org/licenses/by-sa/4.0/" target="_blank" '
          'rel="noopener noreferrer">CC BY-SA 4.0</a>')
DEFAULT = {"revision": 0, "offline": False, "live": False, "token": "",
           "reportedip": "inherit", "graylog": "inherit", "source": ""}


def validate(config, targets):
    if (not isinstance(config, dict) or config.keys() != DEFAULT.keys()
            or type(config["revision"]) is not int or config["revision"] < 0
            or any(type(config[k]) is not bool for k in ("offline", "live"))
            or not re.fullmatch(r"(?:[a-zA-Z0-9_-]{6,128})?", config["token"])
            or (config["offline"] or config["live"]) and not config["token"]
            or config["reportedip"] not in ("inherit", "on", "off")
            or config["graylog"] not in ("inherit", "off", *targets)
            or not re.fullmatch(r"[a-zA-Z0-9_.:-]{0,80}", config["source"])):
        raise ValueError("invalid integration settings")


def graylog_targets(raw):
    targets = {}
    for value in raw.split(",") if raw else []:
        url = urlsplit(value)
        if (url.scheme not in ("udp", "tls") or not url.hostname or not url.port or url.username is not None
                or url.path or url.query or url.fragment or not re.fullmatch("[a-zA-Z0-9.:-]{1,253}", url.hostname)):
            raise ValueError("invalid Graylog destination")
        targets[value] = {"host": url.hostname, "port": url.port, "transport": url.scheme}
    return targets


def write_config(path, config):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".integrations-", delete=False) as out:
            tmp = Path(out.name)
            out.write(json.dumps(config).encode("ascii"))
            out.flush()
            os.fsync(out.fileno())
        tmp.replace(path)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)


class Integrations(Actions):
    def __init__(self, names, url, path, emit, runtime=None):
        super().__init__(names, url)
        self.permission = "integration"
        self.path = path.with_name("fleet-integrations.json")
        self.mmdb = path.with_name("ipinfo_lite.mmdb")
        self.state = path
        self.original = emit
        self.targets = graylog_targets(os.getenv("FLEET_GRAYLOG_TARGETS", ""))
        self.runtime = runtime
        self.log = self.snapshot = None
        self.limit = BoundedSemaphore(2)
        self.used = {}
        self.stop, self.wake = Event(), Event()
        self.thread = None
        self.config = DEFAULT.copy()
        self.health = "off"
        self.invalid = False
        try:
            config = json.loads(read_secret(self.path))
            validate(config, self.targets)
            self.config = config
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, RecursionError):
            self.invalid = True
            emit("fleet_integrations_invalid", level=4)
        self.switch_log(self.config)
        if self.config["offline"]:
            self.load_snapshot()

    def load_snapshot(self):
        try:
            self.snapshot = ipinfo.Snapshot(self.mmdb, int(time.time()))
            self.health = "ready"
        except Exception:  # Optional native reader and database can be missing or incompatible.
            self.health = "pending"

    def start(self):
        self.thread = Thread(target=self.maintain, name="fleet-integrations", daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.wake.set()
        if self.thread:
            self.thread.join(timeout=1)
        if self.log:
            self.log.close()

    def emit(self, event, *args, **fields):
        target = self.log
        (target.emit if target else self.original)(event, *args, **fields)

    def switch_log(self, config):
        previous = self.log
        target = config["graylog"]
        if self.runtime and target != "inherit":
            settings = dict(self.targets.get(target, {}))
            if settings and config["source"]:
                settings["source"] = config["source"]
            self.log = self.runtime["audit"](settings, component="fleet_coordinator")
        else:
            self.log = None
        if previous:
            previous.close()

    def reported(self, config):
        return config["reportedip"] == "on" or (config["reportedip"] == "inherit"
                                                 and self.runtime and self.runtime["reportedip"])

    def current(self, now):
        data = self.snapshot
        return data if self.config["offline"] and data and data.fresh(now) else None

    def maintain(self):
        next_db = next_feed = 0
        previous = None
        while not self.stop.is_set():
            self.wake.clear()
            config = self.config
            now = int(time.time())
            if self.runtime and self.reported(config) and now >= next_feed:
                next_feed = now + 3600
                try:
                    path = self.state.with_name(REPORTEDIP_NAME)
                    if not path.exists() or path.stat().st_mtime // 86400 < now // 86400:
                        self.runtime["refresh"](self.state, self)
                except Exception:
                    self.emit("fleet_reportedip_update_failed", level=4)
            if previous is not config:
                if previous and (config["token"] != previous["token"] or not previous["offline"]):
                    next_db = 0
                previous = config
            if config["offline"] and now >= next_db and not self.stop.is_set():
                next_db = now + 3600
                try:
                    current = self.current(now)
                    if current and 0 <= now - self.mmdb.stat().st_mtime < 86400:
                        next_db = int(self.mmdb.stat().st_mtime) + 86400
                    else:
                        self.health = "updating"
                        data = ipinfo.download(self.mmdb, config["token"], now, current.built if current else 0)
                        with self.lock:
                            if self.config["offline"]:
                                self.snapshot = data
                                self.health = "ready"
                                next_db = now + 86400
                                self.emit("fleet_ipinfo_updated", built=data.built)
                            else:
                                self.health = "off"
                except Exception:
                    with self.lock:
                        if self.config["offline"]:
                            self.health = "failed"
                            self.emit("fleet_ipinfo_update_failed", level=4, available=bool(self.current(now)))
                        else:
                            self.health = "off"
            self.wake.wait(60)

    def hidden(self, actor, action, lang, now, target="", scope=""):
        fields = {"action": action, "revision": str(self.config["revision"]), "lang": lang, "target": target,
                  "scope": scope, "deadline": str(now + 180), "nonce": secrets.token_hex(12)}
        fields["signature"] = self.signature(self.key, actor, fields)
        return "".join(f'<input type=hidden name="{k}" value="{esc(v)}">' for k, v in fields.items())

    def submit(self, server, actor, body, now):
        items = parse_qsl(body, strict_parsing=True, keep_blank_values=True, max_num_fields=16, errors="strict")
        values = dict(items)
        if len(values) != len(items) or not self.allowed(actor) or self.invalid:
            raise ValueError
        signature = values.pop("signature")
        signed = {k: values.pop(k) for k in ("action", "revision", "lang", "target", "scope", "deadline", "nonce")}
        action, lang, target = signed["action"], signed["lang"], signed["target"]
        with self.lock:
            if (not signature.isascii() or not hmac.compare_digest(self.signature(self.key, actor, signed), signature)
                    or not now <= int(signed["deadline"]) <= now + 180 or signed["nonce"] in self.used
                    or signed["revision"] != str(self.config["revision"])):
                raise ValueError
            self.used = {k: v for k, v in self.used.items() if v[0] >= now}
            if len(self.used) >= 128:
                raise ValueError
            if action == "lookup":
                scope = signed["scope"]
                if (values or not self.config["live"] or not target or ipinfo.public(target) != target
                        or scope and (not server.desk or scope not in server.desk.authorized(actor))):
                    raise ValueError
                if scope:
                    from mojatinysec_coordinator import database

                    with database(server.path) as db:
                        if not db.execute("SELECT 1 FROM probes WHERE name=? AND revoked=0", (scope,)).fetchone():
                            raise ValueError
                recent = [who for _, when, who in self.used.values() if when > now - 60 and who]
                if len(recent) >= 20 or recent.count(actor) >= 6 or not self.limit.acquire(blocking=False):
                    return notice(lang, "Lookup limit reached. Try later.", "Limite di verifiche raggiunto. Riprova più tardi.")
                token = self.config["token"]
            self.used[signed["nonce"]] = (int(signed["deadline"]), now, actor if action == "lookup" else "")
            if action == "save":
                if values.keys() - {"token", "offline", "live", "forget", "reportedip", "graylog", "source"}:
                    raise ValueError
                token = values["token"] or self.config["token"]
                new = {'revision': self.config["revision"] + 1, 'offline': "offline" in values, 'live': "live" in values,
                           'token': "" if "forget" in values else token, 'reportedip': values["reportedip"],
                           'graylog': values["graylog"], 'source': values["source"].strip()}
                try:
                    validate(new, self.targets)
                except ValueError:
                    return notice(lang, "Check the token and settings. Nothing saved.",
                                  "Controlla token e impostazioni. Nessuna modifica salvata.")
                write_config(self.path, new)
                previous = self.config
                self.config = new
                if not new["offline"]:
                    self.snapshot, self.health = None, "off"
                elif not previous["offline"]:
                    self.load_snapshot()
                if (new["graylog"], new["source"]) != (previous["graylog"], previous["source"]):
                    self.switch_log(new)
                self.wake.set()
                self.emit("fleet_integrations_saved", actor=actor, revision=new["revision"],
                          local_ipinfo=new["offline"], live_ipinfo=new["live"], reportedip=new["reportedip"])
                return notice(lang, "Fleet settings saved.", "Impostazioni Fleet salvate.")
            if action == "test" and not values:
                marker = secrets.token_hex(6)
                self.emit("graylog_test", actor=actor, verification_id=marker)
                return notice(lang, "Check receipt in Graylog", "Verifica la ricezione in Graylog", esc(marker))
            if action == "agent":
                if not server.inspector or values.keys() - {"investigations", "advice"}:
                    raise ValueError
                try:
                    server.inspector.call(actor, "POST", "settings", {"revision": int(target),
                        "investigations": "investigations" in values, "advice": "advice" in values})
                except (ValueError, OSError, TypeError):
                    return notice(lang, "Refresh and verify MojaAgent settings.", "Aggiorna e verifica le impostazioni di MojaAgent.")
                self.emit("fleet_agent_settings_saved", actor=actor)
                return notice(lang, "MojaAgent settings saved.", "Impostazioni MojaAgent salvate.")
            if action != "lookup":
                raise ValueError
        try:
            outcome, record = ipinfo.live(target, token)
        finally:
            self.limit.release()
        self.emit("fleet_ipinfo_lookup", actor=actor, outcome=outcome)
        details = "<p>"+summary(record)+"</p>"+network(record, lang) if record else pill({
            "credentials": ("Access denied", "Accesso negato"), "limited": ("Rate limited", "Limite del servizio"),
            "unknown": ("No data", "Nessun dato"), "unavailable": ("Unavailable", "Non disponibile")
        }[outcome][lang == "it"], "warn")
        return notice(lang, "Live IPinfo check", "Verifica IPinfo online",
                      f'<code>{esc(target)}</code>{details}<p>{clock(int(time.time()))} UTC · {CREDIT}</p>')


def notice(lang, en, it, detail=""):
    text, back = (it, "Torna alle integrazioni") if lang == "it" else (en, "Back to integrations")
    return page(lang, f'<main class=confirm><section><h2>{text}</h2>{detail}</section>'
                      f'<a href="/?view=integrations&amp;lang={lang}">{back}</a></main>')


def network(row, lang):
    fields = [row["country"] or row["code"], row["continent"], row.get("network"), row["domain"],
              "Anycast" if row["anycast"] else ""]
    label = "Rete" if lang == "it" else "Network"
    return f'<small>{label} · '+esc(" · ".join(v for v in fields if v))+"</small>"


def summary(row):
    return esc(" · ".join(x for x in (row["code"], "AS"+str(row["asn"]) if row["asn"] else "", row["name"]) if x))


class View:
    def __init__(self, service, actor, now, lang):
        self.service, self.actor, self.now, self.lang = service, actor, now, lang
        self.snapshot = service.current(now)
        self.admin = service.allowed(actor)
        self.live = self.admin and service.config["live"] and not service.invalid
        self.cache = {}

    def t(self, en, it):
        return it if self.lang == "it" else en

    def credit(self):
        if not self.service.config["offline"]:
            return ""
        stamp = clock(self.snapshot.built) + " UTC" if self.snapshot else self.t("Unavailable", "Non disponibile")
        return "<p>"+self.t("Current network data", "Dati di rete attuali")+" · "+CREDIT+" · "+stamp+"</p>"

    def badge(self, value, probe=""):
        if not self.snapshot and not self.live:
            return ""
        ip = ipinfo.public(value)
        if not ip:
            return ""
        if ip not in self.cache:
            self.cache[ip] = self.snapshot.lookup(ip) if self.snapshot else None
        row = self.cache[ip]
        if not row and not self.live:
            return ""
        title = summary(row) if row else self.t("Check IP", "Verifica IP")
        body = network(row, self.lang) if row else ""
        if self.live:
            body += ('<form method=post action="/admin/integrations" target="_blank" rel="noopener" class=action>'
                     + self.service.hidden(self.actor, "lookup", self.lang, self.now, ip, probe)
                     + "<small>"+self.t("Sends this IP to IPinfo", "Invia questo IP a IPinfo")+f" · {esc(ip)}</small>"
                     + "<button>"+self.t("Check now", "Verifica ora")+"</button></form>")
        return f'<details class=ipinfo><summary>{title}</summary>{body}</details>'

    def settings(self):
        inspector = self.service.inspector
        if not self.admin:
            raise ValueError
        svc, t = self.service, self.t
        cfg = svc.config
        if svc.invalid:
            return "<section>"+t("Check the private settings file on the host.",
                                 "Verifica il file di configurazione privato sul server.")+"</section>"

        def form(action, rev=""):
            name = "integrations providers" if action == "save" else "integrations"
            return (f'<form method=post action="/admin/integrations" class="{name}" autocomplete=off>'
                    + svc.hidden(self.actor, action, self.lang, self.now, rev))

        def checkbox(name, title, checked=False):
            return f'<label><input type=checkbox name="{name}" value="1"{" checked" if checked else ""}> {title}</label>'

        def select(name, choices):
            return f'<select name="{name}">' + "".join(
                f'<option value="{esc(value)}"{" selected" if value == cfg[name] else ""}>{esc(title)}</option>'
                for value, title in choices.items()) + "</select>"

        default = t("Deployment default", "Configurazione iniziale")
        disabled = t("Off", "Disattivato")
        status = {"ready": t("Ready", "Pronto"), "updating": t("Updating", "Aggiornamento"),
                  "failed": t("Refresh failed", "Aggiornamento fallito"), "off": disabled,
                  "pending": t("Waiting", "In attesa")}[svc.health]
        token = t("Token saved", "Token salvato") if cfg["token"] else t("No token", "Token assente")
        content = ('<p>'+t("Coordinator only. Changes apply to the next operation.",
                           "Solo coordinatore. Modifiche attive dalla prossima operazione.")+"</p>"
                   + form("save")+'<section><h2>IPinfo Lite</h2><p>'+pill(token)+" · "+pill(status)+"</p>"
                   + (self.credit() or "<p>"+CREDIT+"</p>")
                   + "<p>"+t("Country, ASN and network owner. Reputation is evaluated separately.",
                             "Paese, ASN e operatore di rete. La reputazione viene valutata separatamente.")+"</p>"
                   + '<label>'+t("New token · leave blank to keep", "Nuovo token · lascia vuoto per conservare")
                   + '<input type=password name=token autocomplete=new-password maxlength=128 spellcheck=false></label>'
                   + checkbox("offline", t("Download the database daily for local network data",
                                           "Scarica il database ogni giorno per consultare i dati in locale"), cfg["offline"])
                   + checkbox("live", t("Allow administrators to send single public IPs to IPinfo on request",
                                        "Consenti agli amministratori di inviare singoli IP pubblici a IPinfo su richiesta"), cfg["live"])
                   + checkbox("forget", t("Forget token after disabling both options", "Rimuovi il token dopo aver disattivato entrambe le opzioni"))
                   + '</section><section><h2>ReportedIP</h2><label>'+t("Daily snapshot refresh", "Aggiornamento giornaliero")
                   + select("reportedip", {"inherit": default, "on": t("On", "Attivo"), "off": disabled})
                   + "</label><p>"+t("Existing snapshots retain their expiry.", "I dati già scaricati mantengono la loro scadenza.")
                   + '</p></section><section><h2>Graylog · GELF</h2><label>'+t("Destination", "Destinazione")
                   + select("graylog", {"inherit": default, "off": disabled, **{x: x for x in svc.targets}})
                   + '</label><label>'+t("Source for selected destination", "Sorgente per la destinazione scelta")
                   + f'<input name=source maxlength=80 value="{esc(cfg["source"])}"></label><p>'
                   + t("Only destinations approved on the host are selectable. Default preserves existing TLS credentials.",
                       "Puoi selezionare solo destinazioni approvate sul server. La configurazione iniziale mantiene le credenziali TLS.")
                   + "</p></section><button>"+t("Save integrations", "Salva integrazioni")+"</button></form>"
                   + form("test")+"<button>"+t("Send Graylog marker", "Invia marcatore Graylog")+"</button></form>")
        if inspector:
            content += "<section><h2>MojaAgent</h2>"
            try:
                state = inspector.call(self.actor, "GET", "settings")
                if type(state["revision"]) is not int:
                    raise ValueError
                content += (form("agent", str(state["revision"]))
                            + checkbox("investigations", t("Automatic read-only investigations", "Indagini automatiche in sola lettura"),
                                       state["investigations"] is True))
                if state["model_available"] is True:
                    content += checkbox("advice", t("Use the approved model for evidence", "Usa il modello approvato per le evidenze"),
                                        state["advice"] is True)
                else:
                    content += "<p>"+t("No approved model configured.", "Nessun modello autorizzato configurato.")+"</p>"
                content += "<button>"+t("Save MojaAgent settings", "Salva impostazioni MojaAgent")+"</button></form>"
            except (OSError, ValueError, TypeError, KeyError):
                content += "<p>"+t("Check agent version, availability and permissions.",
                                   "Verifica versione, disponibilità e permessi dell’agente.")+"</p>"
            content += "</section>"
        return content

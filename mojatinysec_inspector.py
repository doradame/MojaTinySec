# SPDX-License-Identifier: MIT
"""Optional server-side Inspector panel. No model or credential in the browser."""

import hashlib
import hmac
import http.client
import json
import re
import secrets
import socket
from datetime import datetime
from threading import BoundedSemaphore, Lock
from urllib.parse import parse_qsl, urlencode
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from mojatinysec_common import read_secret
from mojatinysec_console import Actions, clock, esc, pill
from mojatinysec_fleet import NAME

ID = re.compile(r"[0-9a-f]{24}")


def local_time(stamp):
    if not stamp:
        return "—"
    try:
        return datetime.fromtimestamp(stamp, ZoneInfo("Europe/Rome")).strftime("%Y-%m-%d %H:%M %Z")
    except ZoneInfoNotFoundError:
        return clock(stamp)+" UTC"


class Client:
    def __init__(self, path, credential, url, *, trusted=False, basic=False):
        self.path, self.credential = path, credential
        self.origin = Actions("unused", url).origin
        self.trusted, self.basic = trusted, basic
        self.key = secrets.token_bytes(32)
        self.slots = BoundedSemaphore(2)
        self.lock, self.used = Lock(), {}
        self.outbound = None

    def call(self, actor, method, route, fields=None):
        if not self.slots.acquire(False):
            raise OSError("Inspector busy")
        conn = http.client.HTTPConnection("localhost")
        try:
            token = read_secret(self.credential, 130, systemd_credential=True).strip().decode("ascii")
            if not re.fullmatch(r"[a-zA-Z0-9_-]{43,128}", token):
                raise ValueError
            headers = {"Authorization": "Bearer " + token, "X-Operator": "basic-reader" if self.basic else actor}
            body = None
            if fields is not None:
                body = json.dumps(fields).encode()
                headers["Content-Type"] = "application/json"
            conn.sock = socket.socket(socket.AF_UNIX)
            conn.sock.settimeout(0.6)
            conn.sock.connect(self.path)
            conn.request(method, "/v1/inspector/" + route, body, headers)
            reply = conn.getresponse()
            raw = reply.read(131073)
            if reply.status not in (200, 202) or len(raw) > 131072:
                raise ValueError
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise ValueError
            return result
        except http.client.HTTPException as error:
            raise OSError("Inspector unavailable") from error
        finally:
            conn.close()
            self.slots.release()

    def panel(self, actor, options, now):
        it = options["lang"] == "it"
        try:
            return self.render(actor, options, now, it)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError, OverflowError):
            return "<section>" + ("Inspector non disponibile" if it else "Inspector unavailable") + "</section>"

    def render(self, actor, options, now, it):
        def t(en, italian):
            return italian if it else en

        def state(value):
            if it:
                return {"queued": "In coda", "confirmed": "Confermato", "resolved": "Risolto",
                        "unavailable": "Non disponibile", "available": "Disponibile", "disabled": "Disattivato",
                        "closed": "Chiuso", "open": "Aperto", "running": "In corso", "done": "Completato",
                        "cancelled": "Annullato", "incomplete": "Incompleto", "fresh": "Recente", "idle": "In attesa",
                        "pending": "In verifica", "stale": "Dati scaduti", "unknown": "Sconosciuto",
                        "unreported": "Nessun dato", "invalid": "Dato non valido", "partial": "Parziale",
                        "failed": "Fallito", "complete": "Completo", "baseline_changed": "Configurazione cambiata",
                        "missing": "Assente", "unexpected": "Inatteso"}.get(value, value)
            return value

        probe = options.get("probe", "")
        lang = options["lang"]

        def link(title, **kv):
            url = urlencode({"view": "inspector", "lang": lang, "probe": probe, **kv})
            return f'<a class=term href="/?{esc(url)}">{esc(title)}</a>'

        def binding(b):
            target = f' → {b["target_port"]}' if "target_port" in b else ""
            return esc(f'{b["kind"]} · {b["protocol"]}/{b["port"]} · {b["bind"]}{target}')

        def form(kind, title, *, job=""):
            data = {"case": case, "probe": probe, "kind": kind, "job": job, "lang": lang, "key": secrets.token_hex(16),
                    "expires": str(now + 600)}
            data["sig"] = Actions.signature(self.key, actor, data)
            fields = "".join(f'<input type=hidden name="{k}" value="{esc(v)}">' for k, v in data.items())
            if kind == "feedback":
                choices = [("forget", "Forget my decision and notes", "Cancella valutazione e note"),
                           ("deploy", "Deployment", "Rilascio"), ("update", "Update", "Aggiornamento"),
                           ("backup", "Backup", "Backup")]
                if row["status"] == "open":
                    choices.insert(0, ("watch", "Watch", "Segui"))
                if brief["can_quiet"]:
                    choices += [("ack", "Seen · 24h", "Presa in carico · 24h"), ("expected", "Expected", "Prevista")]
                fields += '<label>'+t("Decision or event", "Valutazione o evento")
                fields += '<select name=decision required><option value="">—</option>' + "".join(
                    f'<option value="{v}">{t(a,b)}</option>' for v, a, b in choices) + "</select></label>"
                fields += f'<label>{t("Private note", "Nota privata")}<input name=text maxlength=160></label>'
                fields += f'<label>{t("Operation only", "Solo interventi")} UTC<input type=datetime-local name=at></label>'
            if kind == "messages":
                fields += f'<label>{t("Question", "Domanda")}<input name=text required maxlength=600></label>'
            if kind == "reviews":
                fields += f'<label>{t("Minutes", "Minuti")}<input type=number name=minutes min=1 max=10080 value=10 required></label>'
            return f'<form class=action method=post action="/admin/inspector">{fields}<button>{title}</button></form>'

        heading = "<section><h2>Inspector</h2>"
        if options.get("view") != "inspector":
            data = self.call(actor, "GET", "overview")
            high, medium = (int(data["cases"].get(k, 0)) for k in ("high", "medium"))
            current = sum(v["state"] == "fresh" for v in data["coverage"].values())
            note = t("Recent observations", "Osservazioni recenti")
            pending = sum(data.get("queue", {}).values())
            heading = (f'<section data-cases="{high+medium}" data-scope="{len(data["coverage"])}" '
                       f'data-fresh="{current}" data-model="{esc(state(data["model"]))}"><h2>Inspector</h2>')
            body = (heading + f'<p>{note} · {current}/{len(data["coverage"])} · {t("Last poll", "Ultima lettura")} '
                    f'{clock(data["last_poll"])} UTC · {t("Model", "Modello")} {esc(state(data["model"]))}</p>'
                    f'<p>{t("High", "Alta")} {high} · {t("Medium", "Media")} {medium} · '
                    f'{t("Your pending jobs", "Attività personali in corso")} {pending} · '
                    f'{t("Next review", "Prossima verifica")} {local_time(data["next_review"])}</p>')
            missing = [(name, item) for name, item in data["coverage"].items() if item["state"] != "fresh"]
            if missing:
                body += "<details><summary>"+t("Which probes lack data?", "Quali sonde sono senza dati?")+"</summary>"
                for name, item in missing:
                    body += "<p>"+link(name, probe=name)+" · "+esc(state(item["state"]))+" · "+clock(item.get("sampled"))+" UTC</p>"
                body += "</details>"
            if daily := data.get("daily"):
                body += ("<details><summary>"+t("Morning report", "Rapporto del mattino")+"</summary>"
                         + f'<p>{local_time(daily["start"])} → {local_time(daily["end"])}</p><p>'
                         + t("Cases opened", "Casi aperti")+f' · {int(daily["totals"].get("opened", 0))} · '
                         + t("Resolved", "Risolti")+f' · {int(daily["totals"].get("resolved", 0))}</p><p>'
                         + t("Earliest retained case", "Primo caso conservato")+" · "+local_time(daily["first_case"])
                         + " · "+t("Gaps may hide changes.", "Le lacune possono nascondere variazioni.")+"</p></details>")
            if attention := data.get("attention"):
                body += "<h3>"+t("Needs attention", "Da verificare")+f' · {int(attention["count"])} · '
                body += t("Quiet", "In silenzio")+f' · {int(attention["quiet"])}</h3>'
                if attention["limited"]:
                    body += pill(t("Partial list", "Elenco parziale"), "warn")
                for f in data["focus"][:5]:
                    if not probe or f["probe"] == probe:
                        body += "<p>"+link(f["probe"], probe=f["probe"], case=f["case"])+" · "
                        body += binding(f["binding"])+" · "+pill(f["label"][lang])+"</p>"
            if self.trusted and data.get("write"):
                for focus in data.get("focus", [])[:5]:
                    case, probe = focus["case"], focus["probe"]
                    if options.get("probe") and probe != options["probe"]:
                        continue
                    body += ("<details><summary>"+t("Ask Inspector", "Chiedi a Inspector")+" · "+esc(probe)+" · "
                             +binding(focus["binding"])+"</summary>"+form("messages", t("Send", "Invia"))+"</details>")
                probe = options.get("probe", "")
            return body + link(t("Review cases →", "Esamina i casi →")) + "</section>"
        case = options.get("case")
        if not case:
            params = {"probe": probe} if probe else {}
            for key in ("status", "severity", "before"):
                if options.get(key):
                    params[key] = options[key]
            if options.get("range"):
                params["since"] = now - (7 if options["range"] == "7d" else 1) * 86400
            data = self.call(actor, "GET", "cases?" + urlencode(params))
            body = heading + '<div class=tabs>' + " ".join((
                link(t("All cases", "Tutti i casi")), link(t("Open", "Aperti"), status="open"),
                link(t("Resolved", "Risolti"), status="resolved"), link(t("High", "Alta"), severity="high"),
                link(t("Medium", "Media"), severity="medium"))) + "</div>"
            for row in data["cases"]:
                obs = row["payload"]
                body += ("<p>" + link(row["subject"] + " →", case=row["id"], probe=row["subject"]) +
                         " · " + binding(obs["binding"]) + " · " + pill(state(row["status"])) + " · " + clock(row["updated"]) + " UTC</p>")
            if not data["cases"]:
                body += "<p>" + t("No cases in this selection.", "Nessun caso per questa selezione.") + "</p>"
            if data["next"]:
                body += link(t("Older cases", "Casi precedenti"), before=data["next"])
            return body + "</section>"
        row = self.call(actor, "GET", "cases/" + case)
        if row["probe"] != probe or row["case"] != case:
            raise ValueError
        obs, coverage = row["observation"], row["coverage"]
        write = self.trusted and row["write"] is True
        sample = obs["latest"]
        body = heading + link(t("All cases", "Tutti i casi")) + f'<h2>{esc(probe)} · {binding(obs["binding"])}</h2>'
        body += (f'<p>{pill(state(obs["binding"]["finding"]))} {pill(state(obs["state"]))} · {clock(sample["sampled"])} UTC</p>'
                 f'<p>{t("Visibility", "Visibilità")} · {esc(state(coverage["state"]))} · {esc(sample["shown"])} / {esc(sample["total"])} '
                 + t("details", "dettagli") + " · " + esc(state(sample["sources"].get(obs["binding"]["source"]))) + "</p>")
        body += pill(t("Questions and reviews", "Domande e verifiche") if write else t("Read only", "Sola lettura"))
        if sample.get("tracking_partial") or sample["total"] > sample["shown"]:
            body += pill(t("Incomplete evidence", "Evidenze incomplete"), "warn")
        body += "<p>" + t("Internet reachability and owner are unknown.",
                          "Raggiungibilità da Internet e processo responsabile da verificare.") + "</p>"
        brief = row.get("brief")
        if brief and brief["v"] == 1:
            body += "<h3>"+t("Investigation", "Indagine")+"</h3>"
            body += "".join("<p>"+esc(line)+"</p>" for line in brief["lines"][lang][:12])
            for other in brief["related"][:9]:
                body += "<p>"+link(other["label"][lang]+" · "+other["probe"], probe=other["probe"], case=other["case"])
                body += " · "+local_time(other["sampled"])+"</p>"
            if self.outbound:
                body += self.outbound(actor, probe, brief["sampled"], now, it)
            body += "<p>"+t("Timing alone cannot establish cause.", "La coincidenza temporale non prova la causa.")+"</p>"
            if write:
                body += "<details><summary>"+t("Private feedback", "Valutazione privata")+"</summary><p>"
                body += t("Only you can see these notes. Watch and Expected last 7 days. Give a reason without secrets. "
                          "For deployments, updates and backups enter UTC within one hour of the finding. Otherwise leave time empty.",
                          "Solo tu puoi vedere le note. Segui e Prevista durano 7 giorni. Indica il motivo senza segreti. "
                          "Per rilasci, aggiornamenti e backup indica l’ora UTC entro un’ora dal rilievo. Altrimenti lasciala vuota.")
                body += "</p>"+form("feedback", t("Save", "Salva"), job=brief["token"])+"</details>"
        body += "<h3>" + t("Evidence and assessments", "Evidenze e valutazioni") + "</h3>"
        for ev in row["timeline"]:
            if ev["actor"] != "system":
                continue
            label = {"opened": t("Case opened", "Caso aperto"),
                     "investigation": t("Automatic check", "Verifica automatica"),
                     "assessment_queued": t("Assessment queued", "Valutazione in coda"),
                     "assessment_done": t("Assessment", "Valutazione"),
                     "assessment_incomplete": t("Assessment incomplete", "Valutazione incompleta"),
                     "assessment_deferred": t("Model budget reached", "Limite del modello raggiunto")}.get(
                         ev["kind"], state(ev["kind"]))
            body += f'<p>#{esc(ev["id"])} · {clock(ev["time"])} UTC · {esc(label)}</p>'
            if ev["kind"] == "opened":
                initial = ev["payload"]
                body += (f'<details id="evidence-{int(ev["id"])}"><summary>Watchdog · '
                         +esc(initial["binding"]["source"])+"</summary><p>"+binding(initial["binding"])
                         +" · "+clock(initial["latest"]["sampled"])+" UTC · "
                         + t("Baseline", "Configurazione")+" "+esc(initial["revision"])+"</p></details>")
            if answer := ev["payload"].get("result", {}).get("answer"):
                body += f'<blockquote>{esc(answer)}</blockquote>'
        body += "<h3>" + t("Your questions and reviews", "Le tue domande e verifiche") + "</h3>"
        for job in row["conversation"]:
            body += f'<p>{esc(job["payload"].get("text", ""))} · {pill(state(job["status"]))} · {local_time(job["due"])}</p>'
            if result := job["result"]:
                reference = f'<a href="#evidence-{int(result["evidence"])}">#{int(result["evidence"])}</a>'
                if result.get("answer"):
                    body += f'<p>{esc(result["answer"])} · {reference}</p>'
                else:
                    body += f'<p>{t("Recorded evidence", "Evidenza registrata")} {reference} · '
                    body += f'{esc(state(result["state"]))} · {esc(state(result.get("coverage", "unknown")))}'
                    if job["kind"] == "message":
                        body += " · " + t("No model assessment", "Valutazione del modello non disponibile")
                    body += "</p>"
            if write and job["kind"] == "review" and job["status"] == "queued":
                body += form("cancel", t("Cancel review", "Annulla verifica"), job=job["id"])
        if write:
            body += form("messages", t("Ask Inspector", "Chiedi a Inspector"))
            body += form("reviews", t("Schedule review", "Programma verifica"))
        return body + "</section>"

    def submit(self, server, actor, raw, now):
        pairs = parse_qsl(raw, strict_parsing=True, errors="strict", keep_blank_values=True, max_num_fields=11)
        fields = dict(pairs)
        if len(pairs) != len(fields):
            raise ValueError
        sig = fields.pop("sig", "")
        text = fields.pop("text", "")
        minutes = fields.pop("minutes", "")
        feedback = fields.get("kind") == "feedback"
        if feedback:
            decision, at = fields.pop("decision", ""), fields.pop("at", "")
            if at:
                if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}", at):
                    raise ValueError
                datetime.strptime(at, "%Y-%m-%dT%H:%M")
        if (not self.trusted or set(fields) != {"case", "probe", "kind", "job", "lang", "key", "expires"}
                or not sig.isascii() or not hmac.compare_digest(sig, Actions.signature(self.key, actor, fields))
                or not now <= int(fields["expires"]) <= now + 600):
            raise ValueError
        case, probe, kind = fields["case"], fields["probe"], fields["kind"]
        if (not ID.fullmatch(case) or not NAME.fullmatch(probe) or fields["lang"] not in ("it", "en")
                or len(text) > 600 or not text.isprintable()):
            raise ValueError
        text = text.strip()
        if feedback:
            if (minutes or not ID.fullmatch(fields["job"]) or len(text) > 160
                    or decision not in ("watch", "forget", "expected", "ack", "deploy", "update", "backup")):
                raise ValueError
        elif kind == "messages" and text and not minutes:
            match = re.fullmatch(
                r"(?:ricontrolla (?:tra|fra)|(?:check again|recheck) in) ([0-9]+) (?:minut[io]|minutes?)[.!]?",
                text, re.IGNORECASE)
            if match:
                kind, minutes = "reviews", match[1]
        elif not (kind == "reviews" or kind == "cancel" and ID.fullmatch(fields["job"]) and not minutes and not text):
            raise ValueError
        delay = 0
        if kind == "reviews":
            if not re.fullmatch("[1-9][0-9]{0,4}", minutes) or int(minutes) > 10080:
                raise ValueError
            delay = int(minutes)*60
            text = text or ("Ricontrolla" if fields["lang"] == "it" else "Review")
        redirect = "/?" + urlencode({"view": "inspector", "lang": fields["lang"], "probe": probe, "case": case})
        key = fields["key"]
        payload = {"key": key, "language": fields["lang"], "seconds": delay, "text": text}
        if feedback:
            payload = {"key": key, "token": fields["job"], "action": decision, "note": text, "at": at}
        fingerprint = hashlib.sha256(json.dumps([sig, payload]).encode()).digest()
        with self.lock:
            self.used = {k: v for k, v in self.used.items() if v[0] >= now}
            if key in self.used:
                if self.used[key][1] == fingerprint:
                    return redirect
                raise ValueError
            if len(self.used) >= 2048:
                raise ValueError
            self.used[key] = (int(fields["expires"]), None)
        try:
            if kind == "cancel":
                self.call(actor, "DELETE", "reviews/" + fields["job"])
            else:
                self.call(actor, "POST", f"cases/{case}/{kind}", payload)
        except Exception:
            with self.lock:
                self.used.pop(key, None)
            raise
        with self.lock:
            self.used[key] = (int(fields["expires"]), fingerprint)
        server.emit("fleet_inspector_request", actor=actor, operation=kind, case=case, probe=probe)
        return redirect

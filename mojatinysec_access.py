# SPDX-License-Identifier: MIT
"""Fleet console permissions. Authentication and the recovery administrators stay external."""

import hmac
import ipaddress
import json
import os
import re
from urllib.parse import parse_qsl, urlencode

import mojatinysec_invites as invites
from mojatinysec_console import Actions, clock, esc, page, pill
from mojatinysec_coordinator import ProfileError, database
from mojatinysec_fleet import ADMIN_IDENTITY, MAX_PROBES, NAME

LEVELS = ("none", "read", "manage", "block")
SCHEMA = """
CREATE TABLE IF NOT EXISTS fleet_access (
    username TEXT PRIMARY KEY, policy TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fleet_access_log (
    revision INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL,
    actor TEXT NOT NULL, username TEXT NOT NULL, previous TEXT NOT NULL, policy TEXT NOT NULL);
"""


def require(condition):
    if not condition:
        raise ValueError("Invalid or outdated access change")


def networks(text):
    """Accept an exact address or a strictly aligned network. Empty means unrestricted."""
    require(isinstance(text, str) and len(text) <= 1800)
    entries = text.replace(",", " ").split()
    require(len(entries) <= 32 and (entries or not text.strip()))
    result = []
    for value in entries:
        require(re.fullmatch(r"[a-fA-F0-9:.]+(?:/[0-9]{1,3})?", value))
        net = ipaddress.ip_network(value)
        require(net.prefixlen and not net.is_multicast and not net.network_address.is_unspecified)
        if net.version == 6:
            require(not net.overlaps(ipaddress.ip_network("::ffff:0:0/96")))
        canonical = str(net.network_address) if net.num_addresses == 1 else str(net)
        if canonical not in result:
            result.append(canonical)
    return result


def retained_networks(path):
    """Removing the editor must not silently open restricted profiles."""
    with database(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_access'").fetchone():
            return {}
        restrictions = {}
        for user, data in db.execute("SELECT username,policy FROM fleet_access"):
            record = json.loads(data)
            validate(record)
            if record.get("networks") or record["suspended"]:
                restrictions[user] = record
        return restrictions


def matches(entries, peer):
    return not entries or peer is not None and any(peer in ipaddress.ip_network(net) for net in entries)


def validate(record):
    require(isinstance(record, dict) and set(record) - {"networks", "locale"} == {"operator", "integration", "suspended", "all", "probes"})
    require(all(type(record[k]) is bool for k in ("operator", "integration", "suspended")))
    require("locale" not in record or record["locale"] in ("it", "en"))
    if "networks" in record:
        entries = record["networks"]
        require(isinstance(entries, list) and all(isinstance(n, str) for n in entries)
                and networks(" ".join(entries)) == entries)
    probes = record["probes"]
    require(isinstance(probes, dict) and len(probes) <= MAX_PROBES and record["all"] in LEVELS)
    require(record["all"] == "none" or not probes)
    require(all(NAME.fullmatch(k) and v in LEVELS[1:] for k, v in probes.items()))
    if not record["operator"]:
        require(record["all"] in LEVELS[:2] and all(v == "read" for v in probes.values()))


def hidden(values):
    return "".join(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">' for k, v in values.items())


def address(lang, user="", new=False):
    params = {"view": "access", "lang": lang}
    if user:
        params["user"] = user
    if new:
        params["new"] = "1"
    return "/?" + urlencode(params)


def labels(lang):
    return dict(zip(LEVELS, ("Nessun accesso", "Lettura", "Gestione", "Gestione e blocchi")
                    if lang == "it" else ("No access", "Read", "Manage", "Manage and block"), strict=True))


def describe(record, lang):
    it = lang == "it"
    roles = []
    if record["suspended"]:
        roles.append("Sospeso" if it else "Suspended")
    roles.append(("Operatore" if it else "Operator") if record["operator"] else ("Lettore" if it else "Reader"))
    if record["integration"]:
        roles.append("Admin integrazioni" if it else "Integration admin")
    if record.get("locale"):
        roles.append(("Lingua · " if it else "Language · ") + ("Italiano" if record["locale"] == "it" else "English"))
    if allowed := record.get("networks"):
        roles.append(("Reti ammesse · " if it else "Allowed networks · ") + ", ".join(allowed))
    else:
        roles.append("Qualsiasi rete dopo SSO" if it else "Any network after SSO")
    levels = labels(lang)
    if record.get("definitions"):
        roles.append(("Definizioni regole · " if it else "Rule definitions · ") + ", ".join(record["definitions"]))
    if record["all"] != "none":
        roles.append(("Tutte le sonde, anche future" if it else "All current and future probes") + " · " + levels[record["all"]])
    elif not record["probes"]:
        roles.append("Uscite disattivate" if it else "Outbound disabled")
    else:
        for level in LEVELS[1:]:
            names = sorted(n for n, value in record["probes"].items() if value == level)
            if names:
                roles.append(levels[level] + " · " + ", ".join(names))
    return "<br>".join(esc(line) for line in roles)


class Access(Actions):
    """Compose defaults apply until an administrator explicitly saves an override."""

    def __init__(self, names, url, server):
        super().__init__(names, url)
        self.server = server
        strict = os.getenv("FLEET_REQUIRE_PROFILE", "0")
        require(strict in ("0", "1"))
        self.require_profile = strict == "1"
        self.invite_socket = os.getenv("FLEET_INVITE_SOCKET")
        desk = server.desk
        self.defaults = {}
        users = self.operators | server.actions.operators
        if server.integrations:
            users |= server.integrations.operators
        if desk:
            users |= desk.readers.keys()
        for user in users:
            operator = user in server.actions.operators
            level = "block" if desk and user in desk.block_admins else "manage" if operator else "read"
            self.defaults[user] = {"operator": operator, "suspended": False,
                                       "integration": bool(server.integrations and user in server.integrations.operators),
                                       "all": "none", "probes": dict.fromkeys(desk.readers.get(user, []), level) if desk else {}}
        with database(server.path) as db:
            db.executescript(SCHEMA)
            self.refresh(db)

    def refresh(self, db):
        retired = {row[0] for row in db.execute("SELECT probe FROM retired_probes")}
        records = {user: dict(record, probes={p: v for p, v in record["probes"].items() if p not in retired})
                   for user, record in self.defaults.items()}
        for user, data in db.execute("SELECT username,policy FROM fleet_access"):
            require(ADMIN_IDENTITY.fullmatch(user))
            record = json.loads(data)
            validate(record)
            records[user] = record
        self.records = records

    def current(self, actor):
        # A separate CLI process can revoke a node without restarting the web service.
        with database(self.server.path) as db:
            row = db.execute("SELECT policy FROM fleet_access WHERE username=?", (actor,)).fetchone()
            if row:
                return json.loads(row[0])
            record = self.defaults.get(actor)
            if record:
                retired = {row[0] for row in db.execute("SELECT probe FROM retired_probes")}
                return dict(record, probes={p: v for p, v in record["probes"].items() if p not in retired})
        return None

    def admits(self, actor, peer):
        record = self.records.get(actor)
        if record is None:
            return not self.require_profile
        return not self.suspended(actor) and matches(record.get("networks"), peer)

    @staticmethod
    def error_page(error):
        it = error.lang == "it"
        back = esc(address(error.lang, "" if error.new else error.user, error.new))
        return page(error.lang, f"""<main class="confirm"><section>
        <h2>{"Profilo invariato" if it else "Profile unchanged"}</h2><p>{esc(error)}</p>
        <a class="term" href="{back}#access-editor">← {"Riapri il profilo" if it else "Reopen profile"}</a>
        </section></main>""")

    def suspended(self, actor):
        return actor not in self.operators and self.records.get(actor, {}).get("suspended", False)

    def role(self, actor, role):
        return not self.suspended(actor) and self.records.get(actor, {}).get(role, False)

    @staticmethod
    def names(db):
        return [r[0] for r in db.execute("SELECT name FROM probes WHERE revoked=0 ORDER BY name")]

    def scope(self, actor):
        record = self.current(actor)
        if not record or self.suspended(actor):
            return set()
        if record["all"] == "none":
            return set(record["probes"])
        with database(self.server.path) as db:
            return set(self.names(db))

    def rule_scope(self, actor):
        if actor not in self.records or self.suspended(actor):
            return set()
        with database(self.server.path) as db:
            return set(self.rule_grants(db, actor))

    @staticmethod
    def rule_grants(db, user):
        return [r[0] for r in db.execute("SELECT probe FROM rule_readers WHERE username=? ORDER BY probe", (user,))]

    def level(self, actor, probe):
        record = self.current(actor)
        if not record or not probe or self.suspended(actor):
            return "none"
        return record["all"] if record["all"] != "none" else record["probes"].get(probe, "none")

    @staticmethod
    def revision(db):
        return str(db.execute("SELECT COALESCE(MAX(revision),0) + "
                              "(SELECT COALESCE(SUM(revocations),0) FROM retired_probes) FROM fleet_access_log").fetchone()[0])

    def token(self, actor, values, names):
        return self.signature(self.key, actor, [values, names])

    def render(self, actor, options, now, peer=None):
        require(actor in self.operators)
        with self.lock, database(self.server.path) as db:
            db.execute("BEGIN")
            self.refresh(db)
            names = self.names(db)
            revision = self.revision(db)
            log = db.execute("SELECT * FROM fleet_access_log ORDER BY revision DESC LIMIT 20").fetchall()
            records = dict(self.records)
            user = "" if options.get("new") else options.get("user", actor)
            if user in records:
                records[user] = dict(records[user], definitions=self.rule_grants(db, user))
        require(not user or user in records)
        lang = options["lang"]
        base = {"stage": "review", "subject": user, "revision": revision, "lang": lang, "expires": str(now+900)}
        base["sig"] = self.token(actor, base, names)
        return editor(lang, actor, records, user, names, base, log, self.operators, self.server, peer)

    def submit(self, server, actor, body, now, peer=None):
        require(actor in self.operators)
        pairs = parse_qsl(body, strict_parsing=True, keep_blank_values=True, max_num_fields=2*MAX_PROBES+16, errors="strict")
        values = dict(pairs)
        require(len(values) == len(pairs))
        sig = values.pop("sig")
        lang, target = values["lang"], values["subject"]
        require(lang in ("en", "it") and now <= int(values["expires"]) <= now+900)
        with self.lock, database(server.path) as db:
            require(self.admits(actor, peer))
            db.execute("BEGIN")
            self.refresh(db)
            names = self.names(db)
            require(len(names) <= MAX_PROBES)
            base = {k: values[k] for k in ("stage", "subject", "revision", "lang", "expires")}
            stage = base["stage"]
            if stage in ("invite", "invite_apply"):
                require(base["revision"] == self.revision(db))
                return invites.submit(self, actor, base, values, sig, names, now)
            require(stage in ("review", "apply"))
            expected = self.token(actor, base if stage == "review" else values, names)
            require(sig.isascii() and hmac.compare_digest(sig, expected) and base["revision"] == self.revision(db))
            fields = {"p"+str(i) for i in range(len(names))}
            grants = {f"d{i}": n for i, n in enumerate(names)}
            allowed = set(base) | fields | set(grants) | {"operator", "integration", "suspended", "all", "networks", "locale"}
            if not target:
                target = values["username"]
                allowed.add("username")
                if (not ADMIN_IDENTITY.fullmatch(target) or target.lower() in ("system", "basic-reader")
                        or target.lower() in {key.lower() for key in self.records}):
                    raise ProfileError(lang, "", True,
                                       "Check the exact SSO username. For an existing profile, select it in Profiles.",
                                       "Controlla il nome utente SSO esatto. Se il profilo esiste già, selezionalo in Profili.")
                require(len(self.records) < 256)
            else:
                require(target in self.records)
            require(values.keys() <= allowed and fields <= values.keys())
            require(all(values[k] == "1" for k in grants if k in values))
            definitions = [n for k, n in grants.items() if k in values]
            require(all(values.get(k, "1") == "1" for k in ("operator", "integration", "suspended")))
            require(values["all"] in LEVELS and all(values[k] in LEVELS for k in fields))
            probes = {n: values[f"p{i}"] for i, n in enumerate(names) if values[f"p{i}"] != "none"}
            record = {"operator": "operator" in values, "integration": "integration" in values,
                          "suspended": "suspended" in values, "all": values["all"],
                          "probes": probes if values["all"] == "none" else {}}
            require(not record["suspended"] or target not in self.operators)
            require(not record["integration"] or server.integrations is not None)
            require(server.desk is not None or not record["probes"] and record["all"] == "none")
            # Removing the operator role also demotes every outbound write grant.
            reduced = not record["operator"] and any(
                level in ("manage", "block") for level in [record["all"], *record["probes"].values()])
            if reduced:
                if record["all"] != "none":
                    record["all"] = "read"
                record["probes"] = dict.fromkeys(record["probes"], "read")
            previous = self.records.get(target)
            locale = values.get("locale", (previous or {}).get("locale", ""))
            if locale:
                record["locale"] = locale
            require("networks" in values or not (previous and previous.get("networks")))
            try:
                entries = networks(values.get("networks", ""))
            except ValueError:
                raise ProfileError(lang, target, not previous,
                                   "Enter up to 32 individual IPs or aligned CIDRs, such as 192.0.2.7 or 192.0.2.0/24.",
                                   "Inserisci fino a 32 IP o reti CIDR allineate, ad esempio 192.0.2.7 o 192.0.2.0/24.") from None
            if target in self.operators and actor != target and entries != (previous or {}).get("networks", []):
                raise ProfileError(lang, target, False, "Only this recovery administrator can edit their own networks.",
                                   "Solo questo amministratore di recupero può modificare le proprie reti.")
            if entries:
                if peer is None or actor == target and not matches(entries, peer):
                    raise ProfileError(lang, target, not previous,
                                       "Check the trusted gateway address. Your own profile must include your current IP.",
                                       "Controlla l’indirizzo del gateway fidato. Il tuo profilo deve includere il tuo IP attuale.")
                record["networks"] = entries
                values["networks"] = ", ".join(entries)
            validate(record)
            # Keep the pre-existing profile format readable by older coordinators.
            before = dict(previous, definitions=self.rule_grants(db, target)) if previous else None
            after = dict(record, definitions=definitions)
            if stage == "review":
                values.update(stage="apply", expires=str(now+180))
                values["sig"] = self.token(actor, values, names)
                return confirmation(lang, target, before, after, values, reduced, bool(previous and self.invite_socket))
            db.commit()
            if previous and self.invite_socket and invites.valid_user(target):
                try:
                    invites.control(self.invite_socket, "invalidate", user=target)
                except (ValueError, OSError):
                    if not record["suspended"]:
                        raise ProfileError(lang, target, False, "Restore the invitation service before changing a profile.",
                                           "Ripristina il servizio inviti prima di modificare il profilo.") from None
                    server.emit("fleet_invitation_invalidation_failed", username=target)
            db.execute("BEGIN IMMEDIATE")
            require(base["revision"] == self.revision(db) and names == self.names(db))
            db.execute("INSERT OR REPLACE INTO fleet_access VALUES (?,?)", (target, json.dumps(record)))
            db.execute("DELETE FROM rule_readers WHERE username=?", (target,))
            db.executemany("INSERT INTO rule_readers VALUES (?,?)", [(target, n) for n in definitions])
            db.execute("INSERT INTO fleet_access_log(stamp,actor,username,previous,policy) VALUES (?,?,?,?,?)",
                       (now, actor, target, json.dumps(before), json.dumps(after)))
            db.execute("DELETE FROM fleet_access_log WHERE revision <= (SELECT MAX(revision)-500 FROM fleet_access_log)")
            db.commit()
            self.records = {**self.records, target: record}
        server.emit("fleet_access_changed", actor=actor, username=target, suspended=record["suspended"],
                    operator=record["operator"], integration=record["integration"], future=record["all"],
                    networks=len(entries), rule_grants=len(definitions))
        return address(lang, target) + "#access-saved"


def confirmation(lang, user, old, new, values, reduced, invalidates=False):
    it = lang == "it"
    warning = ""
    if reduced:
        warning = ("Senza il ruolo Operatore, i permessi di gestione vengono ridotti a lettura."
                   if it else "Without the operator role, management permissions are reduced to read access.")
    if not new["suspended"] and (new["all"] == "block" or "block" in new["probes"].values()):
        warning = ("Il profilo consente blocchi manuali in entrambe le direzioni, su tutte le porte, anche in osservazione."
                   if it else "This profile permits manual blocks in both directions on every port, even in observe mode.")
    elif new["suspended"]:
        warning = ("La sospensione nega l’accesso a Fleet. I blocchi esistenti restano attivi."
                   if it else "Suspension denies Fleet access. Existing blocks remain active.")
    if old and old.get("networks") and not new.get("networks"):
        warning += (" La limitazione di rete verrà rimossa." if it else " The network restriction will be removed.")
    if invalidates:
        warning += (" Il salvataggio revoca eventuali inviti in attesa." if it else " Saving revokes any pending invitation.")
    before = describe(old, lang) if old else ("Nuovo profilo" if it else "New profile")
    back = esc(address(lang, user if old else "", not old))
    return page(lang, f"""<main class="confirm"><a href="{back}">← {"Indietro" if it else "Back"}</a>
    <section><h2>{"Verifica permessi" if it else "Review access"}</h2><p>{esc(user)}</p>
    <p>{"Conferma entro 3 minuti. Controlla in particolare reti e privilegi globali." if it else "Confirm within 3 minutes. Check the networks and global privileges carefully."}</p>
    <h3>{"Prima" if it else "Before"}</h3><p>{before}</p>
    <h3>{"Dopo" if it else "After"}</h3><p>{describe(new, lang)}</p><p><strong>{warning}</strong></p>
    <form method="post" action="/admin/access">{hidden(values)}
    <button>{"Conferma modifiche" if it else "Confirm changes"}</button></form></section></main>""")


def editor(lang, actor, records, user, names, base, log, admins, server, peer):
    def t(en, it):
        return it if lang == "it" else en

    def choice(key, selected, title, first=None):
        opts = labels(lang)
        if first:
            opts["none"] = first
        items = "".join(f'<option value="{k}"{" selected" if selected == k else ""}>{v}</option>'
                        for k, v in opts.items())
        return f'<label class="acl-row"><span>{esc(title)}</span><select name="{key}">{items}</select></label>'

    record = records.get(user, {})
    grants = "".join(f'<label class="acl-check"><input type="checkbox" name="d{i}" value="1"'
                     f'{" checked" if n in record.get("definitions", []) else ""}><span>{esc(n)}</span></label>'
                     for i, n in enumerate(names))
    levels = record.get("probes", {})
    shared = record.get("all", "none")

    def checkbox(key, title, detail):
        checked = " checked" if record.get(key) else ""
        return (f'<label class="acl-check"><input type="checkbox" name="{key}" value="1"{checked}>'
                f'<span><b>{title}</b><small>{detail}</small></span></label>')

    invitations = None
    if server.access.invite_socket:
        try:
            invitations = invites.control(server.access.invite_socket, "list")
        except (ValueError, OSError):
            pass
    people = []
    for name in sorted(records):
        profile = records[name]
        tag = t("Access admin", "Admin accessi") if name in admins else (
            t("Suspended", "Sospeso") if profile["suspended"] else
            t("Operator", "Operatore") if profile["operator"] else t("Reader", "Lettore"))
        current = ' aria-current="true"' if name == user else ""
        you = t(" · You", " · Tu") if actor == name else ""
        if invitations and name in invitations:
            tag += " · " + invites.status(invitations[name], lang)
        if profile.get("networks"):
            tag += " · " + t("Restricted network", "Reti limitate")
        people.append(f'<a href="{esc(address(lang, name))}#access-editor"{current}>{esc(name)}<small>{tag}{you}</small></a>')
    title = esc(user) if user else t("New profile", "Nuovo profilo")
    badge = pill(t("Access admin", "Admin accessi"), "ok") if user in admins else ""
    identity = "" if user else (f'<label class="acl-row"><span>{t("Authelia username","Utente Authelia")}</span>'
                               '<input name="username" required maxlength="128" autocomplete="off"></label>')
    roles = checkbox("operator", t("Fleet operator", "Operatore Fleet"),
                     t("Quarantines and voting on all probes. Required for outbound changes.",
                       "Quarantene e voti su tutta la flotta. Necessario per modificare Uscite."))
    if server.integrations:
        roles += checkbox("integration", t("Integration admin", "Admin integrazioni"),
                          t("Manage services and IP data.", "Gestisce i servizi e le informazioni sugli IP."))
    if user not in admins:
        roles += checkbox("suspended", t("Suspend Fleet access", "Sospendi accesso a Fleet"),
                          t("Deny all Fleet pages and actions.", "Impedisce di consultare e modificare Fleet."))
    scope = choice("all", shared, t("All current and future probes", "Tutte le sonde, anche future"),
                   t("Set per probe", "Decidi per sonda"))
    rows = "".join(choice(f"p{i}", levels.get(n, shared), n) for i, n in enumerate(names))
    if not server.desk:
        scope = hidden({"all": "none", **{f"p{i}": "none" for i in range(len(names))}})
        rows = ""
    entries = []
    for item in log:
        past = json.loads(item["previous"])
        previous = describe(past, lang) if past else "—"
        after = describe(json.loads(item["policy"]), lang)
        entries.append(f"""<details><summary>{clock(item["stamp"])} UTC · {esc(item["actor"])} → {esc(item["username"])}</summary>
        <p><b>{t("Before","Prima")}</b><br>{previous}</p><p><b>{t("After","Dopo")}</b><br>{after}</p></details>""")
    help_text = t("Manage authorizes baselines and reviews. The last level also enables network blocks. Readers can only view data.",
                  "Gestione abilita baseline e revisioni. L’ultimo livello include i blocchi di rete. Senza il ruolo Operatore vale solo la lettura.")
    network_value = esc(", ".join(record.get("networks", [])))
    observed = esc(peer) if peer else t("Unavailable · check the trusted gateway", "Assente · controlla il gateway fidato")
    acceptance = t("Only listed profiles can sign in.", "Entrano solo i profili in elenco.") if server.access.require_profile else t(
        "Other authenticated users still have general read access.", "Gli altri utenti autenticati conservano la lettura generale.")
    onboarding = ""
    if not user:
        onboarding = f"""<div class="acl-start"><strong>{t("1 · Prepare the Fleet profile", "1 · Prepara il profilo Fleet")}</strong>
        <p>{t("Choose the exact login, networks and permissions. Review and confirm before creating the login.",
              "Scegli il nome esatto, le reti e i permessi. Rivedi e conferma prima di creare il login.")}</p>
        <p><b>{t("2 · Enable the same user in Authelia", "2 · Abilita lo stesso utente in Authelia")}</b>
        · {t("Open the setup steps after saving. An existing account needs no new password.",
            "Apri le istruzioni dopo il salvataggio. Un account esistente mantiene la sua password.")}</p></div>"""
    else:
        onboarding = f"""<details class="acl-start"><summary>{t("Set up or verify this login", "Configura o verifica il login")}</summary>
        <p>{t("Existing user? Verify the fleet-admins group and the exact username. For a new account on the bundled stack, run the helper locally from the trusted checkout on the SSO host. Adjust the private path to your installation.",
              "Utente esistente? Verifica il gruppo fleet-admins e il nome esatto. Per un nuovo account nello stack incluso esegui il comando sul server SSO dalla copia verificata del progetto. Adatta il percorso privato alla tua installazione.")}</p>
        <p>{t("Back up the private file first. The helper needs python3-yaml and python3-argon2. Enter credentials only in the private terminal.",
              "Prima salva una copia privata del file. Servono python3-yaml e python3-argon2. Inserisci le credenziali solo nel terminale privato.")}</p>
        <pre>sudo python3 -I examples/fleet-sso/add-user.py -- /srv/mojatinysec-fleet/authelia-private/users.yml {esc(user)}</pre>
        <p>{t("After creating the login, restart Authelia using the existing Compose settings.",
              "Dopo aver creato il login, riavvia Authelia con la configurazione Compose esistente.")}</p>
        <p><b>{t("Verify access", "Verifica l’accesso")}</b> · {t("Keep a recovery login open. In a private window test two-factor sign-in and permissions. If restricted, also check that another network cannot open the dashboard or export.",
              "Tieni aperto un accesso di recupero. In una finestra privata prova il secondo fattore e i permessi. Se hai limitato le reti, verifica anche che da una rete esclusa sia impossibile aprire la dashboard o esportare dati.")}</p></details>"""
    if server.access.invite_socket:
        onboarding = invites.section(server.access, actor, user, record, base, names, invitations)
    language = record.get("locale", "" if user else lang)
    locales = "".join(f'<option value="{code}"{" selected" if code == language else ""}>{text}</option>'
                      for code, text in (("", t("Browser default", "Lingua del browser")), ("it", "Italiano"), ("en", "English")))
    return f"""<style>{CSS}</style><div class="acl">
    <aside><section><div class="bar"><h2>{t("Profiles","Profili")} · {len(records)}</h2>
    <a class="term" href="{esc(address(lang, new=True))}#access-editor">+ {t("Add user","Aggiungi utente")}</a></div>
    <div class="acl-people">{''.join(people)}</div>
    <p>{t("Use the exact Authelia username. Passwords and two-factor authentication stay in Authelia.",
          "Usa il nome utente esatto di Authelia. Password e secondo fattore restano in Authelia.")}</p></section>
    <section><h2>{t("Changes","Modifiche")}</h2>{''.join(entries) or '<p>'+t("No changes yet.","Nessuna modifica.")+'</p>'}</section></aside>
    <section id="access-editor">
    <p id="access-saved" role="status">{t("Profile saved","Profilo salvato")} · {title}<br>
    {t("Fleet permissions updated. This does not create a login or send an invitation. Check the next step below.",
       "Permessi Fleet aggiornati. Il salvataggio non crea un login e non invia email. Controlla il passaggio successivo qui sotto.")}</p>
    <div class="bar"><h2>{title}</h2>{badge}</div>
    {onboarding}
    <form method="post" action="/admin/access">{hidden(base)}{identity}
    <label class="acl-row"><span>{t("Preferred language","Lingua preferita")}</span><select name="locale">{locales}</select></label>
    <p>{t("Used for invitations and the console when the URL has no language. Authelia has its own language selector.",
          "Vale per gli inviti e la console quando il link non specifica la lingua. Authelia ha un selettore separato.")}</p>
    <h3>{t("Allowed sign-in networks","Reti ammesse per l’accesso")}</h3>
    <p>{t("Your IP at the gateway","Il tuo IP visto dal gateway")} · <code>{observed}</code></p>
    <label class="acl-net">{t("IPv4, IPv6 or CIDR · leave empty for any network", "IPv4, IPv6 o CIDR · lascia vuoto per qualsiasi rete")}
    <textarea name="networks" maxlength="1800" rows="2" placeholder="192.0.2.7, 2001:db8:42::/48">{network_value}</textarea></label>
    <details><summary>{t("How is access checked?", "Come viene verificato l’accesso?")}</summary>
    <p>{t("Use up to 32 addresses or aligned networks, separated by commas or spaces. A single address matches only that host. A CIDR includes the whole range. Allow your current IP when editing yourself.",
          "Inserisci fino a 32 indirizzi o reti allineate separati da spazi o virgole. Un indirizzo vale per un solo host, un CIDR per l’intera rete. Includi il tuo IP se stai modificando il tuo profilo.")}</p>
    <p>{t("Fleet checks the gateway’s connection source on every request after SSO. A VPN or another proxy may share one address across users. Verify the IP above before saving.",
          "Fleet verifica a ogni richiesta la provenienza vista dal gateway dopo SSO. Una VPN o un proxy possono condividere un solo IP tra più utenti. Controlla l’indirizzo qui sopra prima di salvare.")} {acceptance}</p></details>
    <h3>{t("Fleet roles","Ruoli Fleet")}</h3>
    <p>{t("Admitted users see rule summaries. Detailed definitions and outbound data have separate permissions.",
          "Gli utenti ammessi vedono i riepiloghi. Definizioni complete e dati in uscita hanno permessi indipendenti.")} {acceptance}</p>
    <div class="acl-roles">{roles}</div>
    <h3>{t("Read rule definitions", "Leggi definizioni delle regole")}</h3>
    <p>{t("Select only the probes this person may inspect. Signed reports can include private application paths and event names. New probes start unchecked.",
          "Seleziona solo le sonde che questa persona può esaminare. I rapporti firmati possono rivelare percorsi interni e nomi di eventi. Le nuove sonde restano escluse.")}</p>
    <div class="acl-roles">{grants or t("No active probes", "Nessuna sonda attiva")}</div>
    <h3>{t("Map and outbound","Mappa e uscite")}</h3>
    <p>{help_text if server.desk else t("Outbound unavailable","Uscite non disponibili")}</p>
    <div class="acl-scope">{scope}<div>{rows}</div></div>
    <div class="bar acl-save"><small>{t("Changes take effect on confirmation.", "Le modifiche entrano in vigore dopo la conferma.")}</small>
    <button>{t("Review changes","Rivedi modifiche")} →</button></div>
    </form></section></div>"""


CSS = """
.acl .acl-start{padding:13px;background:#102321;border:1px solid var(--edge);border-radius:11px;max-width:none}
.acl .invite-form{margin:10px 0}.invite-form button{margin-top:8px}.invite-form:first-of-type button{background:var(--mint);color:var(--bg)}
.acl-net{display:block;margin:10px 0}.acl-net textarea{display:block;width:100%;margin-top:5px;border:1px solid var(--edge);
border-radius:9px;padding:10px;resize:vertical;color:var(--text);background:var(--bg);font-size:15px}
.acl pre{white-space:pre-wrap;overflow-wrap:anywhere;color:var(--mint)}
.acl{display:grid;grid-template-columns:minmax(260px,1fr) minmax(0,2.4fr);gap:18px;align-items:start;overflow-wrap:anywhere}
#access-saved{display:none}#access-saved:target{display:block;color:var(--mint);margin:0 0 12px}
.acl section{margin:0 0 16px}.acl h3{margin:22px 0 0;font-size:16px}
.acl-people{margin:14px 0;max-height:44vh;overflow:auto}
.acl-people a{display:block;margin-bottom:6px}.acl-people a[aria-current]{background:#21453c;border-color:var(--mint)}
.acl-roles{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0}
.acl-check{display:flex;gap:10px;align-items:start;flex:1 1 200px;cursor:pointer;background:var(--bg);border-radius:10px;padding:12px}
.acl-check b,.acl-row span{color:var(--text);font-size:14px;font-weight:600}
.acl-check input{flex-shrink:0;width:17px;height:17px;min-height:0;margin:3px 0;accent-color:var(--mint)}
.acl-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px solid var(--edge)}
.acl-row select,.acl-row input{width:min(245px,55%);color:var(--text);font-size:14px;min-height:38px;padding:7px}
.acl-scope>.acl-row{margin-top:12px;padding:10px 12px;background:#1a3b33;border-radius:8px}
.acl-scope:has(>label option:checked:not([value=none]))>div{display:none}
.acl-save{margin-top:18px}.acl-save button{background:var(--mint);color:#08241c}
.acl details{margin-top:12px}.acl details[open]{min-width:0}.acl summary{font-size:13px}
@media(max-width:800px){.acl{display:flex;flex-direction:column;gap:0}.acl>*,.acl-people{width:100%;min-width:0}
.acl-people{max-height:180px}.acl aside section+section{max-height:165px;overflow:auto}
.acl-row select,.acl-row input{font-size:16px}.acl-row{flex-wrap:wrap}.acl-row>*{flex:1 1 190px}.acl-save button{width:100%}}
"""

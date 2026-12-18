# SPDX-License-Identifier: MIT
"""Fleet console permissions. Authentication and the recovery administrators stay external."""

import hmac
import json
from urllib.parse import parse_qsl, urlencode

from mojatinysec_console import Actions, clock, esc, page, pill
from mojatinysec_coordinator import database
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


def validate(record):
    require(isinstance(record, dict) and set(record) == {"operator", "integration", "suspended", "all", "probes"})
    require(all(type(record[k]) is bool for k in ("operator", "integration", "suspended")))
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
    levels = labels(lang)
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
            records = dict(self.defaults)
            for user, data in db.execute("SELECT username,policy FROM fleet_access"):
                require(ADMIN_IDENTITY.fullmatch(user))
                record = json.loads(data)
                validate(record)
                records[user] = record
            self.records = records

    def suspended(self, actor):
        return actor not in self.operators and self.records.get(actor, {}).get("suspended", False)

    def role(self, actor, role):
        return not self.suspended(actor) and self.records.get(actor, {}).get(role, False)

    @staticmethod
    def names(db):
        return [r[0] for r in db.execute("SELECT name FROM probes WHERE revoked=0 ORDER BY name")]

    def scope(self, actor):
        record = self.records.get(actor)
        if not record or self.suspended(actor):
            return set()
        if record["all"] == "none":
            return set(record["probes"])
        with database(self.server.path) as db:
            return set(self.names(db))

    def level(self, actor, probe):
        record = self.records.get(actor)
        if not record or not probe or self.suspended(actor):
            return "none"
        return record["all"] if record["all"] != "none" else record["probes"].get(probe, "none")

    @staticmethod
    def revision(db):
        return str(db.execute("SELECT COALESCE(MAX(revision),0) FROM fleet_access_log").fetchone()[0])

    def token(self, actor, values, names):
        return self.signature(self.key, actor, [values, names])

    def render(self, actor, options, now):
        require(actor in self.operators)
        with self.lock, database(self.server.path) as db:
            names = self.names(db)
            revision = self.revision(db)
            log = db.execute("SELECT * FROM fleet_access_log ORDER BY revision DESC LIMIT 20").fetchall()
            records = self.records
        user = "" if options.get("new") else options.get("user", actor)
        require(not user or user in records)
        lang = options["lang"]
        base = {"stage": "review", "subject": user, "revision": revision, "lang": lang, "expires": str(now+900)}
        base["sig"] = self.token(actor, base, names)
        return editor(lang, actor, records, user, names, base, log, self.operators, self.server)

    def submit(self, server, actor, body, now):
        require(actor in self.operators)
        pairs = parse_qsl(body, strict_parsing=True, keep_blank_values=True, max_num_fields=MAX_PROBES+16, errors="strict")
        values = dict(pairs)
        require(len(values) == len(pairs))
        sig = values.pop("sig")
        lang, target = values["lang"], values["subject"]
        require(lang in ("en", "it") and now <= int(values["expires"]) <= now+900)
        with self.lock, database(server.path) as db:
            db.execute("BEGIN IMMEDIATE")
            names = self.names(db)
            require(len(names) <= MAX_PROBES)
            base = {k: values[k] for k in ("stage", "subject", "revision", "lang", "expires")}
            stage = base["stage"]
            require(stage in ("review", "apply"))
            expected = self.token(actor, base if stage == "review" else values, names)
            require(sig.isascii() and hmac.compare_digest(sig, expected) and base["revision"] == self.revision(db))
            fields = {"p"+str(i) for i in range(len(names))}
            allowed = set(base) | fields | {"operator", "integration", "suspended", "all"}
            if not target:
                target = values["username"]
                allowed.add("username")
                require(ADMIN_IDENTITY.fullmatch(target) and target not in self.records and len(self.records) < 256)
            else:
                require(target in self.records)
            require(values.keys() <= allowed and fields <= values.keys())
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
            validate(record)
            previous = self.records.get(target)
            if stage == "review":
                values.update(stage="apply", expires=str(now+180))
                values["sig"] = self.token(actor, values, names)
                return confirmation(lang, target, previous, record, values, reduced)
            db.execute("INSERT OR REPLACE INTO fleet_access VALUES (?,?)", (target, json.dumps(record)))
            db.execute("INSERT INTO fleet_access_log(stamp,actor,username,previous,policy) VALUES (?,?,?,?,?)",
                       (now, actor, target, json.dumps(previous), json.dumps(record)))
            db.execute("DELETE FROM fleet_access_log WHERE revision <= (SELECT MAX(revision)-500 FROM fleet_access_log)")
            db.commit()
            self.records = {**self.records, target: record}
        server.emit("fleet_access_changed", actor=actor, username=target, suspended=record["suspended"],
                    operator=record["operator"], integration=record["integration"], future=record["all"])
        return address(lang, target) + "#access-saved"


def confirmation(lang, user, old, new, values, reduced):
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
    before = describe(old, lang) if old else ("Nuovo profilo" if it else "New profile")
    back = esc(address(lang, user if old else "", not old))
    return page(lang, f"""<main class="confirm"><a href="{back}">← {"Indietro" if it else "Back"}</a>
    <section><h2>{"Verifica permessi" if it else "Review access"}</h2><p>{esc(user)}</p>
    <h3>{"Prima" if it else "Before"}</h3><p>{before}</p>
    <h3>{"Dopo" if it else "After"}</h3><p>{describe(new, lang)}</p><p><strong>{warning}</strong></p>
    <form method="post" action="/admin/access">{hidden(values)}
    <button>{"Conferma modifiche" if it else "Confirm changes"}</button></form></section></main>""")


def editor(lang, actor, records, user, names, base, log, admins, server):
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
    levels = record.get("probes", {})
    shared = record.get("all", "none")

    def checkbox(key, title, detail):
        checked = " checked" if record.get(key) else ""
        return (f'<label class="acl-check"><input type="checkbox" name="{key}" value="1"{checked}>'
                f'<span><b>{title}</b><small>{detail}</small></span></label>')

    people = []
    for name in sorted(records):
        profile = records[name]
        tag = t("Access admin", "Admin accessi") if name in admins else (
            t("Suspended", "Sospeso") if profile["suspended"] else
            t("Operator", "Operatore") if profile["operator"] else t("Reader", "Lettore"))
        current = ' aria-current="true"' if name == user else ""
        you = t(" · You", " · Tu") if actor == name else ""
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
    return f"""<style>{CSS}</style><div class="acl">
    <aside><section><div class="bar"><h2>{t("Profiles","Profili")} · {len(records)}</h2>
    <a class="term" href="{esc(address(lang, new=True))}#access-editor">+ {t("New","Nuovo")}</a></div>
    <div class="acl-people">{''.join(people)}</div>
    <p>{t("Use the exact Authelia username. Passwords and two-factor authentication stay in Authelia.",
          "Usa il nome utente esatto di Authelia. Password e secondo fattore restano in Authelia.")}</p></section>
    <section><h2>{t("Changes","Modifiche")}</h2>{''.join(entries) or '<p>'+t("No changes yet.","Nessuna modifica.")+'</p>'}</section></aside>
    <section id="access-editor">
    <p id="access-saved" role="status">{t("Profile saved","Profilo salvato")} · {title}</p>
    <div class="bar"><h2>{title}</h2>{badge}</div>
    <form method="post" action="/admin/access">{hidden(base)}{identity}
    <h3>{t("Fleet roles","Ruoli Fleet")}</h3>
    <p>{t("Basic dashboard access is shared by authenticated users. Probe permissions below apply to outbound data and the map.",
          "La dashboard generale è visibile agli utenti autenticati. I permessi per sonda riguardano Uscite e la mappa.")}</p>
    <div class="acl-roles">{roles}</div>
    <h3>{t("Map and outbound","Mappa e uscite")}</h3>
    <p>{help_text if server.desk else t("Outbound unavailable","Uscite non disponibili")}</p>
    <div class="acl-scope">{scope}<div>{rows}</div></div>
    <div class="bar acl-save"><small>{t("Changes take effect on confirmation.", "Le modifiche entrano in vigore dopo la conferma.")}</small>
    <button>{t("Review changes","Rivedi modifiche")} →</button></div>
    </form></section></div>"""


CSS = """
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

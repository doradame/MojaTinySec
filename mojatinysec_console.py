# SPDX-License-Identifier: MIT
"""Server-rendered Fleet views. Only the coordinator loads this module."""

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
from collections import Counter
from datetime import datetime, timezone
from threading import Lock
from urllib.parse import parse_qsl, urlencode, urlsplit

import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
import mojatinysec_http as http_guard
import mojatinysec_pulse as pulse
import mojatinysec_services as services
import mojatinysec_watchdog as watchdog


def esc(value):
    return html.escape(str(value), quote=True)


def language(header):
    choices = []
    for item in header[:512].lower().split(","):
        match = re.fullmatch(r"\s*(it|en)(?:-[a-z0-9-]+)?(?:\s*;\s*q=(0(?:\.\d{1,3})?|1(?:\.0{1,3})?))?\s*", item)
        if match and (weight := float(match[2] or 1)):
            choices.append((weight, match[1]))
    return max(choices, key=lambda x: x[0])[1] if choices else "en"


def query(path, header):
    route, _, raw = path.partition("?")
    if route != "/" or len(raw) > 2048 or "#" in raw:
        raise ValueError
    fields = parse_qsl(raw, keep_blank_values=True, strict_parsing=True, max_num_fields=23, errors="strict") if raw else []
    options = dict(fields)
    if options.get("refresh", "0") not in ("0", "30", "60", "120"):
        raise ValueError
    if options.get("view") == "access":
        if (len(options) != len(fields) or options.keys() - {"view", "lang", "user", "new"}
                or options.get("lang", "en") not in ("it", "en") or options.get("new", "1") != "1"
                or "user" in options and ("new" in options or not fleet.ADMIN_IDENTITY.fullmatch(options["user"]))):
            raise ValueError
        options.setdefault("lang", language(header))
        return options
    if options.get("view") == "integrations":
        if (len(options) != len(fields) or options.keys() - {"view", "lang"}
                or options.get("lang", "en") not in ("it", "en")):
            raise ValueError
        options.setdefault("lang", language(header))
        return options
    if options.get("view") == "egress":
        from mojatinysec_egress.evidence import FILTERS, filters

        if (len(options) != len(fields) or options.keys() - FILTERS - {"view", "lang", "probe", "range", "days", "metric", "offset", "refresh"}
                or options.get("lang", "en") not in ("it", "en") or options.get("metric", "flows") not in ("flows", "destinations")
                or options.get("days", "1") not in ("1", "7", "14", "30") or options.get("range", "24h") not in ("24h", "7d")
                or not re.fullmatch(r"[0-9]{1,5}", options.get("offset", "0"))):
            raise ValueError
        if options.get("probe"):
            fleet.name(options["probe"])
        filters(options)
        options.setdefault("lang", language(header))
        return options
    if (len(options) != len(fields) or options.keys() - {"span", "refresh", "range", "lang", "probe", "ip", "rule", "view", "export", "case", "status", "before", "severity"}
            or options.get("lang", "en") not in ("it", "en")
            or options.get("range", "24h") not in ("24h", "7d")
            or options.get("view", "all") not in ("all", "nodes", "events", "health", "history", "services", "inspector", "rules")
            or options.get("export", "json") != "json"):
        raise ValueError
    if "span" in options:
        if (options.get("view", "all") != "all" or "export" in options
                or not re.fullmatch(r"[0-9]{1,11}-[0-9]{1,11}", options["span"])):
            raise ValueError
        first, last = map(int, options["span"].split("-"))
        if first % 3600 or last % 3600 or last < first or last-first >= 7*86400:
            raise ValueError
    if options.keys() & {"case", "before", "severity", "status"} and options.get("view") != "inspector":
        raise ValueError
    if ("case" in options and (not options.get("probe") or not re.fullmatch(r"[a-f0-9]{24}", options["case"]))
            or "before" in options and not re.fullmatch(r"[1-9][0-9]{0,17}", options["before"])
            or options.get("status", "open") not in ("open", "resolved")
            or options.get("severity", "medium") not in ("medium", "high")):
        raise ValueError
    for field in ("probe", "rule"):
        if options.get(field):
            fleet.name(options[field])
    if options.get("ip"):
        options["ip"] = fleet.public_ip(options["ip"])
    options.setdefault("lang", language(header))
    return options


def export(data, now):
    # No verifier, token, signed command, internal request fields or invite.
    result = {key: data[key] for key in ("days", "filters", "capped", "total", "probes", "signals", "local_bans",
                                        "watchdogs", "pulses", "receipt", "http_guards", "quorum", "window", "ttl")}
    for key in ("leases", "archived"):
        result[key] = [dict(row, evidence=json.loads(row["evidence"])) for row in data[key]]
    result["sampled"] = now
    result["coordinator"] = fleet.VERSION
    result["interval_seconds"] = data["interval"]
    result["history"] = [{"probe": name, "period": stamp, "samples": n, "enforcing": count, "peak": peak}
                         for (name, stamp), (n, count, peak) in data["heartbeats"].items()]
    return result


IT = {
    "Online": "Online", "Offline": "Offline", "Pending": "In attesa", "Revoked": "Revocata",
    "Enabled": "Abilitato", "Disabled": "Disabilitato", "Stale": "Dati scaduti", "Expired": "Scaduta",
    "Configured": "Configurata", "Last report stale": "Rapporto scaduto", "Unreported": "Non comunicata",
    "observe": "Osservazione", "enforce": "Protezione", "healthy": "Regolare", "disabled": "Disattivato",
    "degraded": "Degradato", "unknown": "Sconosciuto", "connected": "Connesso", "disconnected": "Disconnesso",
    "matches": "Conforme", "drift": "Variazione", "enforcing": "Attivo", "observing": "Osservazione",
    "not_configured": "Non configurato", "verified": "Verificato", "unexpected": "Inatteso", "missing": "Assente",
    "complete": "Completo", "partial": "Parziale", "unavailable": "Non disponibile", "host": "Host",
    "host_ipv4": "Host IPv4", "host_ipv6": "Host IPv6", "docker": "Docker", "released": "Revocata",
    "expired": "Scaduta", "probe revoked": "Sonda revocata", "voting disabled": "Voto sospeso",
    "failed": "Fallito", "queued": "In coda", "withdrawn": "Ritirato", "applied": "Applicato", "cancelled": "Annullato",
    "pending": "In attesa", "deadline_elapsed": "Tempo scaduto", "rejected": "Rifiutato", "direct": "diretto",
    "proxied": "tramite proxy", "Fleet quarantines": "Quarantene Fleet", "Rule votes": "Voti delle regole",
    "ReportedIP snapshots": "Istantanee ReportedIP", "Local ban history": "Storico blocchi locali",
    "Signed rule inventory": "Inventario regole firmato",
    "Exposure watchdog": "Controllo esposizione", "Pulse resource monitoring support": "Monitoraggio Pulse",
    "Signed watchdog response support": "Interventi firmati Watchdog", "HTTP guard reports": "Protezioni HTTP",
    "VPS services and TLS": "Servizi VPS e TLS", "Monitoring inventory": "Inventario monitoraggio", "Signal acknowledgments": "Conferme delle segnalazioni",
    "Ban rule summaries": "Dettagli delle regole di ban",
    "Signed quorum evidence": "Prove firmate del quorum", "Probe": "Sonda", "Status": "Stato",
    "Time": "Ora", "Rule": "Regola", "Address": "Indirizzo", "Source": "Sorgente", "Witnesses": "Conferme",
    "Started": "Inizio", "Expires": "Scadenza", "Outcome": "Esito", "Ended": "Fine", "Quarantines applied": "Quarantene applicate",
    "Version": "Versione", "Voting": "Voto", "Monitoring": "Monitoraggio", "Last sync": "Ultimo contatto",
    "Revision": "Revisione", "Request": "Richiesta", "Health": "Salute", "Sample": "Campione", "Findings": "Riscontri",
    "Actions": "Azioni", "Growth": "Crescita", "Root": "Disco", "Local policy": "Modalità locale",
    "Fleet mode": "Modalità Fleet", "Remaining": "Residuo", "Comparison": "Confronto", "Sources": "Sorgenti",
    "active": "Attivo", "trial": "In prova", "unverified": "Non verificato", "outside": "Fuori ambito",
    "restricted": "Destinazioni limitate", "selected": "Inclusa", "classical": "Classico",
    "hybrid": "Ibrido", "post-quantum": "Post-quantistico", "Controls": "Controlli", "Scope": "Ambito",
    "Binding": "Indirizzo e porta", "Interfaces": "Interfacce", "Destinations": "Destinazioni",
    "Local addresses": "Indirizzi locali", "Key exchange": "Scambio chiavi", "Leaf key": "Chiave certificato",
    "Issuer signature": "Firma emittente", "Certificate": "Certificato", "Services": "Servizi",
    "Firewall": "Firewall", "Engine": "Motore", "Logs": "Log", "Feed age": "Età liste",
}
METRICS = dict(zip(pulse.LIMITS, ("CPU", "RAM", "Swap", "Root", "Growth", "I/O", "RX", "TX"), strict=True))


def clock(stamp):
    if not stamp:
        return "—"
    dt = datetime.fromtimestamp(stamp, timezone.utc)
    return f'<time datetime="{dt.isoformat()}">{dt:%Y-%m-%d %H:%M:%S}</time>'


def duration(seconds):
    if seconds < 0:
        return "—"
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds//60}m {seconds%60:02}s"
    if seconds < 86400:
        return f"{seconds//3600}h {seconds//60%60:02}m"
    return f"{seconds//86400}d {seconds//3600%24}h"


def pill(text, color=""):
    return f'<span class="pill {color}">{esc(text)}</span>'


def fresh(stamp, now, ttl):
    return -30 <= now - stamp <= ttl


def rule_panel(data, t, link, label):
    from mojatinysec_rules import catalogue

    probe, selected = data["filters"]["probe"], data["filters"]["rule"]
    reports = data.get("rule_reports", {})
    rows = [r for r in data["probes"] if not r["revoked"] and r["name"] in data["rule_scope"]
            and (not probe or r["name"] == probe)]
    if not rows or not (probe or selected):
        return ""
    body = []
    try:
        catalog = catalogue()
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        catalog = {}
        body.append('<p class="warn">' + t("Catalog unavailable. Check the coordinator installation. Reports remain available.",
                    "Catalogo non disponibile. Verifica l’installazione del coordinatore. I rapporti restano consultabili.") + '</p>')
    labels = {"hits": t("Hits", "Soglia"), "window_seconds": t("Window (s)", "Finestra (s)"),
              "ban_seconds": t("Ban (s)", "Blocco (s)"), "statuses": "HTTP", "event": t("Event", "Evento"),
              "paths": t("Exact paths", "Percorsi esatti"), "prefixes": t("Prefixes", "Prefissi"),
              "methods": t("Methods", "Metodi"), "distinct_paths": t("Distinct paths", "Percorsi distinti")}

    def value(v):
        if type(v) is bool:
            return t("Yes", "Sì") if v else "No"
        if isinstance(v, list):
            return " · ".join(esc(x) for x in v) or "—"
        return esc(v) if v is not None else "—"

    def definition(item, standard):
        lines = []
        for field, caption in labels.items():
            val = value(item[field])
            if standard and item[field] != standard[field]:
                val = f'<span class=danger>{value(standard[field])} → {val}</span>'
            lines.append(f'<div><dt>{caption}</dt><dd>{val}</dd></div>')
        return '<dl class=rule-def>' + "".join(lines) + "</dl>"

    descriptions = {
        "git-config-probe": t("Repeated requests for Git configuration", "Richieste ripetute della configurazione Git"),
        "login-failures": t("Failed sign-ins on the configured route", "Accessi falliti sul percorso configurato"),
        "backup-artifact-survey": t("Backups and database exports", "Backup ed esportazioni di database"),
        "deployment-config-survey": t("Deployment configuration", "Configurazioni di distribuzione"),
        "developer-credentials-survey": t("Developer credential files", "File di credenziali degli strumenti di sviluppo"),
        "secret-file-survey": t("Environment files", "File delle variabili di ambiente"),
        "repository-metadata-survey": t("Repository metadata", "Metadati dei repository"),
        "database-ui-survey": t("Database administration panels", "Pannelli di amministrazione database"),
        "wordpress-survey": t("WordPress endpoints", "Percorsi di WordPress"),
        "management-endpoint-survey": t("Administrative diagnostics", "Diagnostica amministrativa"),
    }
    title = t("Signed inventory", "Inventario firmato")
    statuses = {
        "pending": t("Receiving changes. Wait for the next sync.", "Modifiche in arrivo. Attendi il prossimo contatto."),
        "stale": t("Report expired. Check the probe clock and sync log.", "Rapporto scaduto. Verifica orologio e log della sonda."),
        "invalid": t("Invalid snapshot. Check the next report.", "Rapporto non valido. Controlla il prossimo invio."),
    }
    ready = matches = 0
    for node in rows:
        n = node["name"]
        state, stamp, doc = reports.get(n, ("unreported", None, None))
        if doc is None:
            if probe:
                hint = statuses.get(state, t("No detailed report. Check signed sync and fleet.report_rules on the probe.",
                                             "Rapporto assente. Controlla il canale firmato e fleet.report_rules sulla sonda."))
                body.append(f'<section><h2>{title}</h2><p>{hint}</p></section>')
            continue
        ready += 1
        meta = doc["@"]
        entries = []
        changed = 0
        for number, key in enumerate(meta["order"], 1):
            if selected and selected != key and not probe:
                continue
            item = doc[key]
            starter, standard = catalog.get(key, (False, None))
            customized = standard and any(item[k] != v for k, v in standard.items())
            different = bool(catalog and (not standard or customized))
            changed += int(different)
            if selected and selected != key:
                continue
            matches += 1
            if standard:
                match = t("Customized", "Personalizzata") if customized else t("Matches catalog", "Conforme al catalogo")
                kind = t("Starter", "Di serie") if starter else t("Optional", "Opzionale")
            else:
                match = t("Outside catalog", "Fuori catalogo") if catalog else "—"
                kind = t("Local", "Locale") if catalog else "—"
            vote = t("Local only", "Solo locale")
            if item["vote"]:
                vote = (t("Vote enabled", "Voto abilitato") if node["can_vote"] and not meta["trial"]
                        else t("Vote paused", "Voto sospeso"))
            scope = item["sources"] or meta["sources"]
            scope_name = t("Assigned", "Assegnata") if item["sources"] else t("All sources", "Tutte le sorgenti")
            href = link(view="rules", probe=n, rule=key, ip="")
            title_link = f'<b>{esc(key if probe else n)}</b>'
            if not (probe and selected):
                title_link = f'<a class="term" href="{href}">{title_link} →</a>'
            text = (f'{title_link} · #{number} · {match} · {vote}'
                    f'<small>{kind} · {item["hits"]} / {item["window_seconds"]} s · {scope_name} ({len(scope)})</small>')
            if probe and selected:
                sources = ", ".join(f'{esc(src)} ({label(meta["sources"][src])})' for src in scope)
                if customized:
                    text += "<p>" + t("Catalog → configured", "Catalogo → configurazione") + "</p>"
                text += (f'<p>{descriptions.get(key, "")}</p>' + definition(item, standard)
                         + f'<p>{scope_name} · {sources or "—"}</p>'
                         + f'<a class=term href="{link(view="rules", probe="", rule=key, ip="")}">'
                         + t("Compare across probes", "Confronta tra sonde") + " →</a> · "
                         + f'<a class=term href="{link(view="events", probe=n, rule=key, ip="")}">'
                         + t("Investigate events", "Indaga sugli eventi") + " →</a>")
            entries.append((not different, f'<div class="rule-row">{text}</div>'))
        if probe:
            summary = t("Local and customized rules first", "Prima le regole locali e personalizzate")
            count = f'{changed} / {len(meta["order"])} · {summary}' if catalog else ""
            body.append(f'<section><h2>{title} · {esc(n)}</h2><p>{clock(stamp)} UTC · {count}</p>'
                        + "".join(row for _, row in sorted(entries, key=lambda e: e[0])) + "</section>")
        else:
            body.extend(row for _, row in entries)
    if not probe:
        body.insert(0, f'<section><h2>{esc(selected)} · {matches}/{ready}</h2><p>' + t(
            "Only current, complete reports in your scope count. Choose a probe to see the definition.",
            "Il conteggio include solo rapporti recenti e completi a te visibili. Scegli una sonda per vedere la definizione.") + '</p></section>')
    elif ready and not matches:
        body.append("<p>" + t("No matching rule", "Nessuna regola corrispondente") + "</p>")
    return "".join(body)


def render(data, now, *, lang="en", view="all", action_form=None, inspector="", case=None, egress="", traffic="", access="", selection=None, info=None):
    from mojatinysec_guide import channel_status, explain_table, guide, rule_view

    it = lang == "it"

    def t(en, italian):
        return italian if it else en

    def tr(value):
        return IT.get(value, value) if it else {"docker": "Docker", "host_ipv4": "Host IPv4", "host_ipv6": "Host IPv6",
                                                 "not_configured": "Not configured", "deadline_elapsed": "Deadline elapsed"}.get(value, value)

    def label(value):
        return esc(tr(value))

    interval = (selection or {}).get("refresh", "0")
    auto = interval in ("30", "60", "120")

    def link(**change):
        pairs = {"lang": lang, "range": period, "view": view, **filters, **change}
        if pairs["view"] in ("nodes", "health", "services", "rules") and "export" not in pairs:
            pairs.pop("ip", None)
            if pairs["view"] != "rules" or "rule" not in change and view != "rules":
                pairs.pop("rule", None)
        if pairs["view"] in ("integrations", "access"):
            pairs = {"view": pairs["view"], "lang": pairs["lang"]}
        if pairs["view"] == "access" and view == "access" and "lang" in change:
            pairs.update({k: v for k, v in (selection or {}).items() if k in ("user", "new")})
        if pairs["view"] == "egress":
            retained = selection if view == "egress" and selection else {}
            pairs = {**retained, "lang": lang, "probe": filters["probe"], "view": "egress", **change}
        if auto and pairs["view"] not in ("integrations", "access") and "export" not in pairs:
            pairs["refresh"] = interval
        if case and pairs["view"] == "inspector" and "probe" not in change and "view" not in change:
            pairs["case"] = case
        return "/?" + esc(urlencode({k: v for k, v in pairs.items() if v}))

    def button(title, selected=False, **change):
        current = ' aria-current="page"' if selected else ""
        return f'<a href="{link(**change)}"{current}>{esc(title)}</a>'

    def field(name, value):
        return f'<input type=hidden name="{name}" value="{esc(value)}">'

    def node(name):
        return f'<a class=term href="{link(probe=name, view="all")}">{esc(name)}</a>'

    def rule_link(probe, rule="", title=""):
        href = link(view="rules", probe=probe, rule=rule, ip="")
        return f'<a class=term href="{href}">{esc(title or rule)}</a>'

    def network(ip):
        return info.badge(ip) if info else ""

    def address(ip):
        return f'<a class=term href="{link(ip=ip, view="events")}"><code>{esc(ip)}</code></a>' + network(ip)

    def table(title, columns, rows, empty="", intro=""):
        titles = "".join(f"<th scope=col>{label(c)}</th>" for c in columns.split("|"))
        body = "".join("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows)
        grid = (f'<div class=scroll tabindex=0 role=region aria-label="{esc(title)}"><table><thead><tr>{titles}</tr></thead>'
                f'<tbody>{body}</tbody></table></div>') if body else f'<p class=empty>{empty or no_data}</p>'
        return f'<section><h2>{title}</h2>{intro}{explain_table(columns, t)}{grid}</section>'

    def fold(title, body):
        return f'<details><summary>{title}</summary>{body}</details>'

    def inventory(info):
        if not info:
            return t("Unreported", "Non comunicato")
        peer, inv = info["identity"], info["inventory"]
        common = set(peer["capabilities"]).intersection((*fleet.CAPABILITIES, fleet.RULE_DETAILS)) if peer["protocol"] == fleet.PROTOCOL else set()
        features = ", ".join(label(v) for k, v in fleet.CAPABILITY_LABELS.items() if k in common)
        source_label = t("source", "sorgente") if inv["source_count"] == 1 else t("sources", "sorgenti")
        rule_label = t("rule", "regola") if inv["local_rule_count"] == 1 else t("rules", "regole")
        title = f'{inv["source_count"]} {source_label} · {inv["local_rule_count"]} {rule_label}'
        body = f'<p>Fleet v{peer["protocol"]} · {features or t("Basic sync", "Sync di base")}</p>'
        for heading, key, count in [(t("Log sources", "Sorgenti log"), "sources", "source_count"),
                                    (t("Local rules", "Regole locali"), "local_rules", "local_rule_count"),
                                    (t("Fleet vote rules", "Regole di voto"), "vote_rules", "vote_rule_count")]:
            lines = [f'{esc(v["name"])} · {esc(v["format"])} · {label(v["ingress"])}' if key == "sources"
                     else esc(v) for v in inv[key]]
            if inv[count] > len(lines):
                lines.append(f'+{inv[count] - len(lines)}')
            body += f'<p><b>{heading}</b><br>{"<br>".join(lines) or "—"}</p>'
        body += f'<p>ReportedIP · {t("Requested", "Richiesto") if inv["reportedip"] else t("Off", "Disattivato")} · HTTP · {inv["http_guard_sources"]}</p>'
        return fold(title, body)

    period = "7d" if data["days"] == 7 else "24h"
    filters = data["filters"]
    no_data = t("No entries in this selection.", "Nessun dato per questa selezione.")
    names = [("", t("All probes", "Tutte le sonde"))] + [(n, n) for n in data["names"]]
    if filters["probe"] and filters["probe"] not in data["names"]:
        names.append((filters["probe"], filters["probe"]))
    choices = "".join(f'<option value="{esc(n)}"{" selected" if n == filters["probe"] else ""}>{esc(txt)}</option>'
                      for n, txt in names)
    views = [("all", t("Overview", "Panoramica")), ("nodes", t("Probes", "Sonde")),
             ("rules", t("Ban rules", "Regole di ban")), ("services", t("VPS & TLS", "VPS e TLS")), ("health", t("Health & exposure", "Salute ed esposizione")),
             ("events", t("Investigate", "Indaga")), ("history", t("History", "Storico"))]
    if egress:
        views.append(("egress", t("Outbound", "Uscite")))
    if inspector:
        views.append(("inspector", "Inspector"))
    if info and info.admin:
        views.append(("integrations", t("Integrations", "Integrazioni")))
    if access:
        views.append(("access", t("Access", "Accessi")))
    nav = "".join(button(txt, view == key, view=key) for key, txt in views)
    page_menu = (f'<div class=tabs>{nav}</div><details class="page-menu"><summary>Menu · {dict(views).get(view, "")}</summary>'
                 f'<div class=tabs>{nav}</div></details>')
    guidance = guide(view, t, views, link)
    role = t("Operator", "Operatore") if action_form else t("Read only", "Sola lettura")
    if info and info.admin:
        role = (role+" · " if action_form else "") + t("Integration admin", "Admin integrazioni")
    refresh_field = field("refresh", interval) if auto else ""
    filter_form = f"""<form class=filters method=get action="/">{refresh_field}{field("lang",lang)}{field("range",period)}{field("view",view)}
    <label>{label("Probe")}<select name=probe>{choices}</select></label>
    <label>{t("Client IP","IP client")}<input name=ip maxlength=45 value="{esc(filters["ip"])}" placeholder="IPv4 / IPv6"></label>
    <label>{label("Rule")}<input name=rule maxlength=64 value="{esc(filters["rule"])}" placeholder="{t("Exact name","Nome esatto")}"></label>
    <button>{t("Apply filters","Filtra")}</button>{button(t("Clear","Azzera"),probe="",ip="",rule="")}</form>"""
    if view in ("nodes", "services", "health", "rules"):
        filter_form = f"""<form class="filters focus-filter" method=get action="/">{refresh_field}{field("lang", lang)}
        {field("view", view)}{field("range", period)}
        <label>{label("Probe")}<select name=probe>{choices}</select></label>
        <button>{t("Open probe", "Apri sonda")}</button></form>"""
    date_range = "" if view == "rules" else (
        f'<div class=seg>{button("24h", period=="24h", range="24h")}{button("7d", period=="7d", range="7d")}</div>')
    header = f"""<header><div class=bar><div class=brand><i></i>MojaTinySec</div>
    <div class=seg>{button("Italiano", it, lang="it")}{button("English", not it, lang="en")}</div></div></header>
    <main><div class=bar><div><h1>Fleet Guard</h1>
    <p>{t("Coordinator","Coordinatore")} <code>{esc(fleet.VERSION)}</code> · Fleet v{fleet.PROTOCOL} · {clock(now)} UTC</p></div>
    <div class=tools>{pill(role, "ok" if action_form else "")}{button(t("Refresh","Aggiorna"))}{button(t("Export JSON","Esporta JSON"), export="json")}</div></div>
    <nav class=bar>{page_menu}{date_range}</nav>"""
    modern = view == "all" and '<section id="traffic-map"' in traffic
    attribution = info.credit() if info and view != "integrations" else ""
    credit = "" if modern else attribution
    if view not in ("access", "integrations") and not modern:
        links = []
        for seconds in ("0", "30", "60", "120"):
            params = {**(selection or {}), "lang": lang, "view": view}
            params.pop("refresh", None)
            if seconds != "0":
                params["refresh"] = seconds
            selected = ' aria-current="page"' if seconds == interval else ""
            title = seconds + " s" if seconds != "0" else t("Off", "No")
            links.append(f'<a href="/?{esc(urlencode(params))}"{selected}>{title}</a>')
        credit += ('<div class="tools refresh"><small>'+t("Auto-refresh", "Aggiornamento automatico")
                   + '</small><div class=seg>' + "".join(links) + '</div>')
        if auto:
            credit += (f'<small id=refresh data-seconds="{interval}"></small>'
                       + '<noscript>'+t("Enable scripts to refresh.", "Abilita gli script per aggiornare.")+'</noscript>')
        credit += '</div>'
    if view in ("egress", "inspector", "integrations", "access"):
        rights = pill(role) if view == "egress" else ""
        header = header.split("<div class=tools>", 1)[0] + f'<div class=tools>{rights}{button(t("Refresh","Aggiorna"))}</div></div>'
        header += f'<nav class=bar>{page_menu}</nav>' + guidance
        if view == "access":
            return page(lang, header + access + "</main>")
        header += credit
        if view == "integrations":
            return page(lang, header + info.settings() + "</main>")
        if view == "inspector":
            if not case:
                header += (f'<form class=out-select method=get action="/">{refresh_field}{field("lang", lang)}{field("view", view)}'
                           + f'<label>{label("Probe")}<select name=probe>{choices}</select></label>'
                           + f'<button>{t("Apply", "Filtra")}</button></form>')
            return page(lang, header + inspector + "</main>", auto)
        return page(lang, header + egress + "</main>", auto)
    if traffic and view == "all":
        scope = filters["probe"] or t("All probes", "Tutte le sonde")
        summary = t("Filters", "Filtri") + " · " + esc(scope)
        if filters["ip"] or filters["rule"]:
            summary += " · " + esc(" / ".join(v for v in (filters["ip"], filters["rule"]) if v))
        header = f"""<header class=fleet-head><div class=bar>
        <div class=brand><i></i><h1>Fleet Guard</h1><span>MojaTinySec</span></div>
        <div class=tools>{pill(role, "ok" if action_form else "")}
        <div class=seg>{button("Italiano", it, lang="it")}{button("English", not it, lang="en")}</div></div></div></header>
        <main class=overview><nav class=bar><div class=tabs>{nav}</div>
        <details class=overview-menu><summary>Menu · {t("Overview","Panoramica")}</summary>
        <div class=tabs>{nav}{pill(role)}</div></details>
        <div class=seg>{button("24h", period=="24h", range="24h")}{button("7d", period=="7d", range="7d")}</div></nav>
        """
        if modern:
            header += f"""        <div class="command"><noscript>{button(t("Refresh","Aggiorna"))}</noscript><details class=overview-filters><summary>{summary}</summary>{filter_form}</details>
        <div id="live"><span id="live-status"></span>
        <button id="sync-now" title="{t("Refresh","Aggiorna")}" aria-label="{t("Refresh","Aggiorna")}">↻</button>
        <select id="interval" aria-label="{t("Auto-refresh","Aggiornamento automatico")}">""" + "".join(
            f'<option value="{sec}"{" selected" if str(sec)==interval else ""}>'
            + (f"Auto · {sec} s" if sec else t("Manual","Manuale")) + "</option>" for sec in (0,30,60,120)) + f"""
        </select></div><button id="room" aria-pressed="false">{t("Control room","Sala controllo")} ↗</button>
        <a class="export" href="{link(export="json")}">JSON ↓</a></div>"""
        else:
            header += f"""        <div class=overview-tools><details class=overview-filters><summary>{summary}</summary>{filter_form}</details>
        {credit}<div class=tools><small>{clock(now)} UTC</small>
        {button(t("Refresh","Aggiorna"))}{button(t("Export JSON","Esporta JSON"), export="json")}</div></div>"""
    else:
        header += filter_form + credit
    header += guidance
    if view == "rules":
        summary = rule_view(data, now, t, link)
        body = ""
        if data.get("rule_scope") and (not filters["probe"] or filters["probe"] in data["rule_scope"]):
            body += f"""<form class="bar rule-filter" method=get>{field("view","rules")}{field("lang",lang)}
            {field("probe",filters["probe"])}{refresh_field}
            <label>{t("Signed inventory","Inventario firmato")}<input name=rule maxlength=64 value="{esc(filters["rule"])}"
            placeholder="{t("Exact rule name","Nome esatto della regola")}"></label>
            <div class=tools><button>{t("Apply","Filtra")}</button>{button(t("Clear","Azzera"),rule="",ip="")}</div></form>"""
            body += rule_panel(data, t, link, label)
        elif filters["probe"] and filters["probe"] in data.get("channels", {}):
            body = '<p class="warn">' + t(
                "Only summaries are visible. Ask an Access admin for Read rule definitions on this probe.",
                "Vedi solo i riepiloghi. Chiedi a un amministratore degli accessi il permesso Leggi definizioni delle regole per questa sonda.") + "</p>"
        body += summary
        return page(lang, header + body + "</main>", auto)
    if filters["ip"] or filters["rule"]:
        header += "<p>" + t("IP and rule filters apply to event tables only.", "I filtri IP e regola valgono solo per gli eventi.") + "</p>"


    # Keep missing coverage distinct from an actual healthy sample.
    service_reports = dict(data.get("services", []))
    reports = dict(data["pulses"])
    watches = dict(data["watchdogs"])
    states = Counter()
    compact, blind, enforced = [], [], 0

    def check_line(name, items, dest):
        return (f'<div class="check-row">{node(name)}<span>{esc(" · ".join(items))}</span>'
                f'<a class="term" href="{link(view=dest,probe=name)}">{t("Check","Verifica")} →</a></div>')

    problems, probe_rows, exposure_rows, pulse_rows = [], [], [], []
    observed, docker_complete, alerting, sampled = 0, 0, 0, 0
    for row in data["probes"]:
        name = row["name"]
        state = ("Revoked" if row["revoked"] else "Pending" if not row["seen"]
                 else "Online" if fresh(row["seen"], now, fleet.ONLINE_AGE) else "Offline")
        states[state] += 1
        color = {"Online": "ok", "Offline": "bad", "Pending": "warn"}.get(state, "")
        peer_info = row.get("info")
        version = f'<code>{esc(peer_info["identity"]["version"])}</code>' if peer_info else label("Unreported")
        inv = peer_info["inventory"] if peer_info else {}
        trial = inv.get("trial")
        votes = label("Enabled" if row.get("can_vote", True) and not row["revoked"] else "Disabled")
        if trial:
            votes += "<br>" + t("Paused for trial", "Sospeso durante la prova")
        actions = ""
        if action_form and not row["revoked"]:
            actions = action_form("pause" if row["can_vote"] else "resume", name, row["joined"])
        inspect = ""
        if not row["revoked"]:
            version += channel_status(data, name, now, t)
        if name in service_reports:
            inspect += f'<small><a class=term href="{link(view="services", probe=name)}">VPS · TLS →</a></small>'
        if inspector and not row["revoked"]:
            inspect += f'<small><a class=term href="{link(view="inspector", probe=name)}">{t("Analyze", "Analizza")} →</a></small>'
        if not row["revoked"]:
            inspect += '<small>' + rule_link(name, title=t("Ban rules", "Regole di ban")+" →") + "</small>"
        probe_rows.append((node(name) + inspect, pill(tr(state), color), version, label(inv.get("policy_mode", "—")),
                           label(row["mode"]), votes + actions, inventory(peer_info),
                           clock(row["seen"]) + (f'<small>{duration(now-row["seen"])}</small>' if row["seen"] else ""),
                           row["applied"] if row["seen"] else "—"))
        if row["revoked"]:
            continue
        issues = []
        if state != "Online":
            issues.append(t("No recent sync", "Contatto assente") if row["seen"] else t("First sync pending", "In attesa del primo contatto"))
        if service := service_reports.get(name):
            if not fresh(service["sampled"], now, services.TTL):
                issues.append("VPS · " + tr("Stale"))
            elif state == "Online":
                if service["firewall"] in ("degraded", "unverified"):
                    issues.append("Firewall · " + tr(service["firewall"]))
                for cert in service["tls"]:
                    if not cert["verified"] or cert["expiry"] <= now + 30 * 86400:
                        issues.append(t("Review TLS", "Verifica TLS"))
                        break
        service_issue = bool(issues)
        sample = reports.get(name)
        if sample:
            current = fresh(sample["sampled"], now, pulse.TTL)
            sampled += current
            active = [label(METRICS[k]) for k in sample["active"]]
            missing = [label(METRICS[k]) for k in sample["unknown"]]
            flags = pill(tr("Stale"), "warn") if not current else (
                pill(", ".join(active), "bad") if active else pill(t("No alerts", "Nessun allarme"), "" if missing else "ok"))
            if current and active:
                flags = f'<span title="{esc(", ".join(sample["active"]))}">{flags}</span>'
            if not current:
                issues.append("Pulse · " + tr("Stale"))
            elif active:
                alerting += 1
                issues.append("Pulse · " + ", ".join(active))
            if missing and current:
                flags += "<small>" + t("Unknown", "Senza dati") + " · " + ", ".join(missing) + "</small>"
                issues.append(t("Pulse incomplete", "Pulse incompleto"))
            cells = []
            for key in METRICS:
                v = sample["metrics"].get(key)
                if v is None or not current:
                    cells.append("—")
                elif key.endswith("_pct"):
                    tone = "high" if key in sample["active"] else ""
                    cells.append(f'{v}%<meter class="{tone}" min="0" max="100" value="{v}">{v}%</meter>')
                else:
                    cells.append(str(v))
            pulse_rows.append((node(name), clock(sample["sampled"]), flags, *cells))
        summary = watches.get(name)
        if summary:
            stamp = summary["observed_at"]
            current = fresh(stamp, now, watchdog.SUMMARY_TTL)
            observed += current
            status = summary["state"] if current else "Stale"
            sources = summary["sources"]
            docker_complete += current and sources["docker"] == "complete"
            coverage = "<br>".join(f'{label(k)} · {label(sources[k])}' for k in watchdog.SOURCES)
            if not current:
                coverage = pill(t("Historical coverage", "Copertura storica"), "warn") + "<br>" + coverage
            elif status == "unknown":
                coverage = pill(t("Incomplete check", "Verifica incompleta"), "warn") + "<br>" + coverage
            health = []
            if not current or status != "matches" or summary["tracking_partial"] or summary["confirmed"]:
                issues.append("Watchdog · " + (tr(status) if status != "matches" else t("Review findings", "Verifica esiti")))
            if core := summary.get("health"):
                health += [f'{label(k.capitalize())} · {label(core[k])}' for k in ("firewall", "logs", "engine")]
                health.append("Publish Lock · " + label(core["publish_lock"]))
                if current:
                    issues.extend(f"{tr(k)} · {tr(core[key])}" for k, key in
                                  (("Firewall", "firewall"), ("Logs", "logs"), ("Engine", "engine"), ("Publish Lock", "publish_lock"))
                                  if core[key] in ("degraded", "disconnected", "drift"))
                if "drop_packets" in core:
                    health.append(t("Drop counter", "Contatore scarti") + f' · {core["drop_packets"]}')
                for k, v in core["feed_file_age_seconds"].items():
                    health.append(f'{label("Feed age")} · {esc(k)} · {duration(v) if v is not None else "—"}')
            findings = []
            for item in summary["findings"]:
                mapping = f' → {item["target_port"]}' if item["kind"] == "docker" else ""
                suffix = "" if item["current"] else t(" (last confirmed)", " (ultima conferma)")
                findings.append(f'{label(item["finding"])} {label(item["kind"])} {esc(item["protocol"])}/{item["port"]} '
                                f'({esc(item["bind"])}){mapping}{suffix}' + network(item["bind"]))
            count = f'{summary["confirmed"]} {t("confirmed", "confermati")}'
            if len(findings) < summary["confirmed"]:
                count += f' · {len(findings)} ' + t("shown", "visibili")
            if summary["tracking_partial"]:
                count += t(" · Tracking saturated", " · Tracciamento saturo")
            exposure_rows.append((node(name), clock(stamp), pill(tr(status), "ok" if status == "matches" else "warn"),
                                  coverage, fold(t("Inspect", "Dettagli"), "<br>".join(health)) if health else "—",
                                  fold(count, "<br>".join(findings)) if findings else count,
                                  f'<code>{esc(summary["desired_revision"][:12])}</code>'))
        if modern:
            online = state == "Online"
            enforcing = online and row["mode"] == "enforce"
            enforced += int(enforcing)
            gaps = []
            if not sample:
                gaps.append(t("No Pulse sample", "Pulse senza dati"))
            if not summary:
                gaps.append(t("No Watchdog sample", "Watchdog senza dati"))
            elif fresh(summary["observed_at"], now, watchdog.SUMMARY_TTL):
                if summary["sources"]["docker"] != "complete":
                    gaps.append("Docker · " + tr(summary["sources"]["docker"]))
                if not summary.get("health"):
                    gaps.append(t("No engine health report", "Stato del motore non comunicato"))
                else:
                    for k, v in (("engine","Engine"), ("logs","Logs"), ("firewall","Firewall")):
                        if summary["health"].get(k) == "unknown":
                            gaps.append(tr(v) + " · " + t("unknown", "sconosciuto"))
            if not service:
                gaps.append(t("No service report", "Servizi senza dati"))
            if online and not enforcing:
                gaps.append(t("Fleet enforcement off", "Fleet fuori da enforce"))
            target = "nodes" if not online else "services" if service_issue else "health"
            if gaps:
                blind.append(check_line(name, gaps, "health"))
            if issues:
                problems.append(check_line(name, issues, target))
            state_text = t("Review", "Verifica") if issues else t("Coverage", "Copertura") if gaps else t("Regular", "Regolare")
            status_link = "#checks" if gaps and not issues else link(view=target, probe=name)
            elapsed = (f'<time data-stamp="{row["seen"]}">{duration(max(0, now-row["seen"]))}</time>'
                       if row["seen"] else "—")
            compact.append(f'<div class="probe-row"><span>{node(name)}<small>{rule_link(name, title=t("Ban rules", "Regole di ban")+" →")}</small></span>{pill(tr(state),color)}'
                           f'<span>{esc(row["mode"]) if online else "—"}</span>'
                           f'<a class="term" href="{status_link}">{state_text} →</a>'
                           f'{version}{elapsed}</div>')
        elif issues:
            problems.append(f'<li>{node(name)}<span>{esc(" · ".join(issues))}</span></li>')

    enrolled = sum(states.values()) - states["Revoked"]
    if modern:
        def tile(key, title, value, note, href, icon):
            return (f'<a class="op-tile" id="tile-{key}" href="{href}"><span><svg aria-hidden="true" '
                    f'viewBox="0 0 24 24"><path d="{icon}"/></svg>{title}</span>'
                    f'<strong>{value}</strong><small>{note}</small></a>')

        on = states["Online"]
        start_hour = (now//3600 - 24*data["days"] + 1)*3600
        bans = sum(n for _, stamp, n in data.get("ban_totals", ()) if stamp >= start_hour)
        def fmt(n):
            return f"{n:,}".replace(",", "." if it else ",")
        issues_total = len(problems)
        if not enrolled:
            heading = t("No probes selected", "Nessuna sonda selezionata")
        elif on < enrolled:
            heading = t(f"{enrolled-on} probes without contact", f"Sonde senza contatto · {enrolled-on}")
        elif issues_total:
            heading = t("Checks needed", "Verifiche richieste")
        elif blind:
            heading = t("Online · incomplete coverage", "Online · copertura incompleta")
        else:
            heading = t("All probes online", "Tutte le sonde online")
        jump = "#checks" if problems or blind else "#fleet"
        status = "urgent" if on < enrolled or alerting else "check" if issues_total or blind else ""
        summary_line = (f'<div class="state-line {status}"><a href="{jump}">{heading}</a>'
                        f'<span>Pulse {sampled}/{enrolled} · Watchdog {observed}/{enrolled}</span>')
        if blind:
            summary_line += f'<a class="gap" href="#checks">{t("Partial coverage","Copertura parziale")} ↗</a>'
        summary_line += '</div>'
        tiles = tile("fleet", t("Fleet", "Flotta"), f"{on}<em> / {enrolled}</em>",
                     t("Probes online", "Sonde online"), "#fleet", "M3 4H21V10H3Z M3 14H21V20H3Z M6 7H8 M6 17H8")
        tiles += tile("defense", t("Fleet protection","Protezione Fleet"), f"{enforced}<em> / {enrolled}</em>",
                      t("Online in enforce mode", "Online in modalità enforce"), "#policies", "M12 2L21 6V11Q21 18 12 22Q3 18 3 11V6Z M8 12L11 15L16 9")
        tiles += tile("blocks", t("Local blocks","Blocchi locali"), fmt(bans),
                      f'<time id="ban-start" data-start="{start_hour}">' + t("Since ", "Dal ") +
                      datetime.fromtimestamp(start_hour, timezone.utc).strftime("%d/%m · %H UTC") + '</time>'
                      + (" · "+t("filtered","filtrati") if filters["ip"] or filters["rule"] else ""),
                      link(view="history"), "M4 12A8 8 0 1 1 20 12A8 8 0 1 1 4 12 M6.5 6.5L17.5 17.5")
        if inspector:
            tiles += tile("inspector", "Inspector", "—", t("Open cases","Consulta casi"), "#intel",
                          "M2 12H7L10 3L14 21L17 12H22")
        else:
            tiles += tile("inspector", "Watchdog", f"{observed}<em> / {enrolled}</em>",
                          t("Recent reports", "Dati recenti"), link(view="health"), "M2 12H7L10 3L14 21L17 12H22")
        notice = ""
        if problems:
            notice = (f'<div class="action-strip">{problems[0]}'
                      + (f'<a href="#checks">+{len(problems)-1}</a>' if len(problems)>1 else "") + "</div>")
        top = f'<div id="op-top">{summary_line}<div class="op-tiles">{tiles}</div>{notice}</div>'
        checks = ""
        if problems or blind:
            checks = (f'<section id="checks"><h2>{t("Checks and coverage","Verifiche e copertura")}</h2>'
                      + "".join(problems+blind) + "</section>")
        # Match only an exact observation, retaining the actual local block over the signal.
        activity = {}
        for kind, title in (("signals", t("Signal", "Segnalazione")), ("local_bans", t("Local block", "Blocco locale"))):
            for r in data[kind]:
                key = (r["seen"], r["probe"], r["ip"], r["rule"])
                activity[key] = title
        feed = [(stamp, node(name), esc(ip), rule_link(name, rule), title)
                for (stamp, name, ip, rule), title in sorted(activity.items(), reverse=True)]
        events = "".join(f'<div class="feed-row"><time data-stamp="{stamp}">{duration(now-stamp)}</time>'
                         f'{name}<span>{kind} · {rule}</span><code>{address}</code></div>'
                         for stamp, name, address, rule, kind in feed[:6])
        bottom = f"""<div id="op-bottom">{checks}
        <section id="fleet"><div class="bar"><h2>{t("Probe status","Stato sonde")}</h2>
        <a class="term" href="{link(view="nodes")}">{t("Manage probes","Gestisci sonde")} →</a></div>
        {"".join(compact)}</section>
        <div class="op-pair"><section id="recent"><div class="bar"><h2>{t("Recent activity","Attività recente")}</h2>
        <a class="term" href="{link(view="events")}">{t("Investigate","Indaga")} →</a></div>
        {events or "<p>"+no_data+"</p>"}</section>
        <section id="policies"><div class="bar"><h2>{t("Network blocks","Blocchi di rete")}</h2>
        <a class="term" href="{link(view="events")}">{t("Quarantines","Quarantene")} · {data["total"]} →</a></div>
        <div id="rule-list"><noscript>{button(t("Open outbound","Apri uscite"),view="egress")}</noscript></div></section></div>
        <div id="intel">{inspector}</div>
        <footer>{t("Coordinator","Coordinatore")} <code>{esc(fleet.VERSION)}</code> · Fleet v{fleet.PROTOCOL}
        {attribution}</footer></div>"""
        return page(lang, header + top + traffic + bottom + "</main>", auto)

    def kpi(title, value, note, tone=""):
        return f'<div class="{tone}"><dt>{title}</dt><dd>{value}</dd><small>{note}</small></div>'

    overview = '<dl>' + kpi(t("Online probes", "Sonde online"), f'{states["Online"]} / {enrolled}',
                           f'{states["Offline"]} offline · {states["Pending"]} {t("pending", "in attesa")}',
                           "warn" if states["Offline"] else "ok")
    overview += kpi(t("Active quarantines", "Quarantene attive"), data["total"],
                    f'Quorum {data["quorum"]} · {duration(data["window"])} · TTL {duration(data["ttl"])}')
    overview += kpi(t("Probes with Pulse alerts", "Sonde in allarme Pulse"), alerting if sampled else "—", f'{sampled} / {enrolled} {t("fresh reports", "dati recenti")}',
                    "bad" if alerting else "")
    overview += kpi(t("Watchdog coverage", "Copertura Watchdog"), f"{observed} / {enrolled}",
                    t(f"Fresh reports · Docker complete on {docker_complete}", f"Dati recenti · Docker completo su {docker_complete}")) + "</dl>"
    if problems:
        overview += f'<section class=attention><h2>{t("Needs attention","Da verificare")} · {len(problems)}</h2><ul>{"".join(problems)}</ul></section>'
    elif not enrolled:
        overview += f'<section>{t("No enrolled probes in this selection.", "Nessuna sonda registrata in questa selezione.")}</section>'
    if view != "all":
        overview = ('<details class="fleet-summary"><summary>' + t("Fleet status", "Stato della flotta")
                    + f' · {states["Online"]}/{enrolled} online · ' + str(len(problems))
                    + t(" to check", " da verificare") + "</summary>" + overview + "</details>")
    if view == "all" and traffic:
        overview += traffic
    sections = [inspector] if inspector and view == "all" else []
    if view in ("all", "nodes"):
        sections.append(table(t("Probes", "Sonde"),
                              "Probe|Status|Version|Local policy|Fleet mode|Voting|Monitoring|Last sync|Quarantines applied", probe_rows,
                              intro="<p>" + t("Select a probe to inspect its reports. Applied counts are from the last sync.",
                                              "Seleziona una sonda per esaminarne i dati. I conteggi si riferiscono all’ultimo contatto.") + "</p>"))
    if view == "services" or (view == "all" and service_reports):
        systems, bindings, certs = [], [], []
        controls = {"allow": t("Exemptions", "Esenzioni"), "geo_allow": t("Geo allow", "Paesi ammessi"),
                    "geo_deny": t("Geo deny", "Paesi esclusi"), "local_bans": t("Ban sets", "Set dei blocchi"),
                    "reputation": t("Local reputation", "Reputazione locale"), "reportedip": "ReportedIP",
                    "spamhaus_drop": "Spamhaus DROP", "crowdsec": "CrowdSec", "fleet": "Fleet",
                    "fleetrep": "Fleet ReportedIP"}
        for row in data["probes"]:
            if row["revoked"]:
                continue
            name = row["name"]
            title = f'<a class=term href="{link(view="services", probe=name)}">{esc(name)} →</a>'
            report = service_reports.get(name)
            if not report:
                systems.append((title, label("Unreported"), *["—"] * 6))
                continue
            current = fresh(report["sampled"], now, services.TTL) and fresh(row["seen"], now, fleet.ONLINE_AGE)
            mode = report["firewall"] if current else "Stale"
            status = pill(tr(mode), "ok" if mode == "active" else "warn" if mode != "observe" else "")
            observed = "<br>".join(f"{label(k)} · {label(v)}" for k, v in report["sources"].items())
            addresses = "<br>".join(esc(ip) + network(ip) for ip in report["addresses"]) or "—"
            if report["address_state"] != "complete":
                addresses += "<br>" + label(report["address_state"])
            limits = f'{len(report["bindings"])} / {report["total"]}'
            if len(report["bindings"]) < report["total"]:
                limits += " · " + t("Limited", "Parziale")
            checks = "<br>".join(f"{label(k)} · {label(report[v])}" for k, v in
                                  (("Logs", "logs"), ("Engine", "engine"), ("Publish Lock", "publish_lock")))
            systems.append((title, clock(report["sampled"]), addresses, status, checks if current else "—",
                            observed, limits, len(report["tls"])))
            if not filters["probe"]:
                continue
            interfaces = ", ".join(map(esc, report["interfaces"])) or "—"
            destinations = ", ".join(esc(ip) + network(ip) for ip in report["destinations"]) or t("All", "Tutte")
            for kind, proto, port, bind, target, scope, selected in report["bindings"]:
                host = f"[{bind}]" if ":" in bind else bind
                endpoint = f"{esc(host)}:{port}/{esc(proto)}" + (f" → {target}" if target else "")
                actual = status if selected else "—"
                bindings.append((label(kind), f"<code>{endpoint}</code>" + network(bind), label(scope), interfaces, destinations,
                                 actual, "<br>".join(controls[c] for c in selected) or "—"))
            for tls in report["tls"]:
                host = tls["host"]
                endpoint = esc(f'[{host}]' if ":" in host else host) + f':{tls["port"]}' + network(host)
                if not tls["verified"]:
                    certs.append((endpoint, pill(t("Check failed", "Verifica fallita") if current else tr("Stale"), "warn"),
                                  *["—"] * 5))
                    continue
                expires = tls["expiry"]
                state = "Stale" if not current else "Expired" if expires <= now else "verified"
                badge = pill(tr(state), "ok" if state == "verified" and expires > now + 30 * 86400 else "warn")
                leaf = tls["key"] if tls["curve"] == "unknown" else tls["curve"]
                certs.append((endpoint, badge, esc(tls["protocol"]) + "<br>" + esc(tls["cipher"]), label(tls["exchange"]) + "<br>" + esc(tls["group"]),
                              label(tls["authentication"]) + "<br>" + esc(leaf), esc(tls["signature"]), clock(expires)))
        sections.append(table(t("VPS services", "Servizi VPS"),
                              "Probe|Sample|Local addresses|Firewall|Health|Sources|Services|TLS", systems,
                              intro="<p>" + t("Select a probe for bindings and TLS. Addresses are local. Stale rows are historical.",
                                              "Seleziona una sonda per porte e TLS. Gli indirizzi sono locali. I dati scaduti sono storici.") + "</p>"))
        if filters["probe"] in service_reports:
            sections.append(table(t("Ingress by port", "Ingresso per porta"),
                                  "Source|Binding|Scope|Interfaces|Destinations|Firewall|Controls", bindings,
                                  intro="<p>" + t("Controls describe policy on matching ingress paths only. A listener does not prove public reachability.",
                                                  "I controlli valgono solo sui percorsi di ingresso indicati. Un servizio in ascolto non prova la raggiungibilità pubblica.") + "</p>"))
            sections.append(table(t("TLS checks from the probe", "Verifiche TLS dalla sonda"),
                                  "Endpoint|Certificate|TLS|Key exchange|Leaf key|Issuer signature|Expires", certs,
                                  t("No TLS endpoints checked.", "Nessun endpoint TLS verificato."),
                                  "<p>" + t("Session key exchange and certificate authentication are separate. A proxy may terminate TLS.",
                                            "Scambio chiavi e autenticazione del certificato sono distinti. Il TLS può terminare su un proxy.") + "</p>"))
    if view in ("all", "health"):
        sections.append(table("Pulse", "Probe|Sample|Status|CPU|RAM|Swap|Root|Growth|I/O|RX|TX", pulse_rows,
                              t("No Pulse reports received.", "Nessun rapporto Pulse ricevuto."),
                              '<p>' + t("Root filesystem growth and network traffic in KiB/s. I/O shows stall pressure.",
                                        "Crescita del filesystem radice e traffico in KiB/s. I/O indica la pressione di attesa.") + "</p>" if pulse_rows else ""))
        sections.append(table(t("Exposure Watchdog", "Watchdog delle esposizioni"),
                              "Probe|Sample|Comparison|Sources|Health|Findings|Revision", exposure_rows,
                              t("No Watchdog reports received.", "Nessun rapporto Watchdog ricevuto.")))
        if receipt := data.get("receipt"):
            state = receipt["outcome"]
            if state in ("queued", "applied", "pending") and receipt["expires"] <= now:
                state = "deadline_elapsed"
            sections.append(table(t("Last Watchdog action", "Ultimo intervento Watchdog"), "Probe|Outcome|Expires",
                                  [(node(receipt["probe"]), label(state), clock(receipt["expires"]))]))
        guards = []
        for name, seen, detail in data["http_guards"]:
            expiry = http_guard.expiry_epoch(detail["expires_at"])
            state = "Expired" if expiry <= now else "Last report stale" if seen < now - fleet.ONLINE_AGE else "Configured"
            revision = hashlib.sha256(json.dumps(detail, sort_keys=True).encode()).hexdigest()[:10]
            guards.append((node(name), esc(detail["proxy"]), esc(detail["id"]), f"<code>{revision}</code>",
                           esc(f'{detail["host"]} · {detail["method"]} {detail["path"]}'), label(state), clock(expiry)))
        if guards or view == "health":
            sections.append(table(t("Temporary HTTP guards", "Protezioni HTTP temporanee"),
                                  "Probe|Proxy|ID|Revision|Request|Status|Expires", guards))

    def evidence(row):
        return "<br>".join(f'{node(item["probe"])} · {rule_link(item["probe"], item["rule"])}' for item in json.loads(row["evidence"]))

    if view in ("all", "events", "history"):
        if data["capped"]:
            sections.append("<p>" + t("Up to 100 matches per list. Narrow your filters to see older entries.",
                                      "Massimo 100 risultati per elenco. Restringi i filtri per vedere gli eventi precedenti.") + "</p>")
        if view != "history":
            leases = [(address(r["ip"]), evidence(r), clock(r["created"]), clock(r["expires"]), duration(r["expires"] - now),
                       *((action_form("release", r["ip"], r["created"]),) if action_form else ())) for r in data["leases"]]
            sections.append(table(t("Active quarantines", "Quarantene attive"),
                                  "Address|Witnesses|Started|Expires|Remaining" + ("|Actions" if action_form else ""), leases))
            signals = [(clock(r["seen"]), node(r["probe"]), address(r["ip"]), rule_link(r["probe"], r["rule"]),
                        pill(t("In window", "In finestra"), "ok") if r["seen"] >= now - data["window"]
                        else pill(t("Outside window", "Fuori finestra"))) for r in data["signals"]]
            sections.append(table(t("Signals · last hour", "Segnalazioni · ultima ora"), "Time|Probe|Address|Rule|Status", signals))
        bans = [(clock(r["seen"]), node(r["probe"]), address(r["ip"]), esc(r["source"]), rule_link(r["probe"], r["rule"])) for r in data["local_bans"]]
        sections.append(table(t("Local ban history", "Storico blocchi locali"), "Time|Probe|Address|Source|Rule", bans,
                              intro="<p>" + t("Confirmed at the time shown. A local block may have expired.",
                                              "Confermati all’ora indicata. Un blocco locale potrebbe essere già scaduto.") + "</p>"))
        archive = [(address(r["ip"]), label(r["reason"]), clock(r["created"]), clock(r["finished"]), evidence(r))
                   for r in data["archived"]]
        sections.append(table(t("Quarantine history", "Storico quarantene"), "Address|Outcome|Started|Ended|Witnesses", archive))

    if view in ("all", "nodes", "history"):
        sections.append(heartbeat(data, now, t))
    if traffic and view == "all":
        sections.append(f'<p>{t("Coordinator","Coordinatore")} <code>{esc(fleet.VERSION)}</code> · Fleet v{fleet.PROTOCOL}</p>')
    return page(lang, header + overview + "".join(sections) + "</main>", auto)


def heartbeat(data, now, t):
    hourly = data["days"] == 1
    headings = "".join(f'<th>{datetime.fromtimestamp(p, timezone.utc).strftime("%H" if hourly else "%d/%m")}</th>'
                       for p in data["periods"])
    title = t("Heartbeat history", "Storico contatti")
    rows = []
    for row in data["probes"]:
        name = row["name"]
        cells = []
        for period in data["periods"]:
            samples, enforcing, applied = data["heartbeats"].get((name, period), (0, 0, 0))
            expected = (min(now, period + data["interval"] - 1) - period) // fleet.HEARTBEAT_BUCKET + 1
            color = "missing" if not samples else "regular" if samples == expected else "partial"
            tip = t(f"{samples} of {expected} intervals reported · {enforcing} in enforce mode · peak {applied}",
                    f"{samples} su {expected} intervalli · {enforcing} in protezione · massimo {applied} quarantene")
            cells.append(f'<td title="{tip}"><span class="{color}" role=img aria-label="{tip}"></span></td>')
        rows.append(f'<tr><th scope=row>{esc(name)}</th>{"".join(cells)}</tr>')
    if not rows:
        return ""
    return (f'<section><h2>{title}</h2><p>UTC · ' + t("Five-minute samples", "Campioni ogni cinque minuti") +
            ' · <i class=regular></i> ' + t("Complete", "Completo") + ' · <i class=partial></i> ' +
            t("Partial", "Parziale") + ' · <i class=missing></i> ' + t("Absent", "Assente") +
            f'</p><div class=scroll tabindex=0 role=region aria-label="{title}"><table class=timeline>'
            f'<thead><tr><th>{t("Probe", "Sonda")}</th>{headings}</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>')


# Only the explicit timed GET view includes this fixed, CSP-hashed script.
REFRESH = """(() => {
  const meter = document.getElementById("refresh");
  if (!meter) return;
  const seconds = Number(meter.dataset.seconds);
  if (![30, 60, 120].includes(seconds)) return;
  const it = document.documentElement.lang === "it";
  let left = seconds, dirty = false;
  document.addEventListener("input", () => { dirty = true; });
  document.addEventListener("change", () => { dirty = true; });
  setInterval(() => {
    if (document.hidden || dirty || document.querySelector("details[open],input:focus,textarea:focus,select:focus,#traffic-map [data-moving]")
        || window.getSelection()?.isCollapsed === false) {
      meter.textContent = it ? "In pausa" : "Paused";
      return;
    }
    meter.textContent = (it ? "Tra " : "In ") + left + " s";
    if (--left === 0) location.reload();
  }, 1000);
})();"""
REFRESH_TAG = "<script>" + REFRESH + "</script>"
REFRESH_HASH = base64.b64encode(hashlib.sha256(REFRESH.encode()).digest()).decode()


def page(lang, content, auto=False):
    if auto:
        content += REFRESH_TAG
    return (f'<!doctype html><html lang="{lang}"><head><meta charset=utf-8>'
            '<meta name=viewport content="width=device-width, initial-scale=1">'
            f'<title>Fleet Guard · MojaTinySec</title><style>{STYLE}</style></head><body>{content}</body></html>')


STYLE = """
:root{color-scheme:dark;--bg:#0c1616;--surface:#142422;--edge:#304641;--text:#effaf6;--muted:#a9c2ba;
--mint:#9af0cd;--amber:#fbd190;--red:#ffa59a;font:15px/1.5 system-ui,"Liberation Sans",sans-serif;
background:var(--bg);color:var(--text);font-variant-numeric:tabular-nums}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 75% 0,#17332c66,transparent 58rem)}
main,header>.bar{width:min(94%,1380px);margin:auto}main{padding:30px 0 75px}
header{background:#101f1e;border-bottom:1px solid var(--edge);padding:14px 0}
.bar,.brand,.tools,.seg,.tabs,li{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.bar{justify-content:space-between}.brand{font-size:19px;font-weight:700;letter-spacing:-.05em;gap:9px}
.brand i{width:24px;height:24px;background:var(--mint);clip-path:polygon(0 80%,16% 12%,50% 48%,84% 12%,100% 80%,84% 94%,74% 52%,50% 80%,26% 52%,16% 94%)}
h1,h2,p,dl,dd,ul{margin:0}h1{font-size:clamp(34px,4vw,47px);letter-spacing:-.055em;line-height:1.15}
h2{font-size:19px;letter-spacing:-.03em}p,small,dt,th,label,.empty{color:var(--muted);font-size:13px}
p{margin-top:5px}small{display:block}code{color:#c3efdf;font:13px ui-monospace,monospace}
a,button,input,select{border:1px solid var(--edge);border-radius:9px;font:inherit;color:inherit;
background:var(--bg);padding:9px 14px;min-height:42px}
a,button,summary{cursor:pointer;text-decoration:none;font-weight:600;font-size:14px}
a:hover,button:hover,summary:hover{color:white;background:#2c4d45}
a:focus-visible,button:focus-visible,summary:focus-visible,input:focus-visible,select:focus-visible,.scroll:focus-visible{outline:2px solid var(--mint);outline-offset:3px}
.out-select{display:flex;align-items:end;gap:12px}.out-select label{min-width:0}.seg,.tabs{gap:4px}.seg{padding:3px;border-radius:11px;background:var(--bg);border:1px solid var(--edge)}
.seg a,.tabs a{border:0;background:transparent;color:var(--muted);padding:7px 12px;min-height:34px}
.seg a:hover,.tabs a:hover,.seg a[aria-current],.tabs a[aria-current]{background:#244039;color:var(--mint)}
nav{margin:24px 0 16px}.tabs a{padding:10px 14px}
.filters{display:grid;grid-template-columns:repeat(3,minmax(0,1fr)) auto auto;gap:12px;align-items:end}
.filters label{font-weight:500;min-width:0}input,select{width:100%;margin-top:5px;color:var(--text);font-size:15px;padding:8px 11px}
button{color:#08241c;background:var(--mint);border-color:transparent;padding-inline:22px}
.filters a{text-align:center}.tools a:first-child{color:var(--mint)}
dl{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px;margin:21px 0}
dl>div,section{background:var(--surface);border:1px solid var(--edge);border-radius:16px;padding:20px}
dl>div{background:linear-gradient(125deg,#1b322e,var(--surface))}dt{font-weight:600}
dd{font-size:32px;font-weight:650;letter-spacing:-.045em;margin:3px 0}
.ok{color:var(--mint)}.warn{color:var(--amber)}.bad{color:var(--red)}
section{margin-top:16px}.attention{border-color:#705c3c;background:#24261e}
.attention h2,.danger{color:var(--amber)}ul{padding:0}li{margin-top:8px;font-size:14px}
.scroll{overflow:auto;max-height:70vh;margin-top:12px}
table{width:100%;border-collapse:separate;border-spacing:0;text-align:left;white-space:nowrap;font-size:14px}
td,th{padding:12px 16px 12px 1px;border-bottom:1px solid var(--edge);vertical-align:top}
th{font-weight:550}thead th{position:sticky;top:0;background:var(--surface);z-index:2}
tbody tr:last-child>*{border-bottom:0}tbody tr:hover{background:#213833}
.term,summary{color:var(--mint)}.term{border:0;background:none;padding:0;min-height:0}
.term:hover{text-decoration:underline}details[open]{min-width:14rem;white-space:normal;overflow-wrap:anywhere;max-width:30rem}
details p{margin-top:12px}details b{color:var(--text)}.empty{padding:18px 0 4px}
.pill{display:inline-block;font-size:12px;border:1px solid currentColor;border-radius:1rem;padding:2px 9px}
.rule-filter{align-items:flex-end;justify-content:flex-start;gap:14px;flex-wrap:wrap;margin:20px 0}
.rule-filter label{display:grid;gap:6px;max-width:100%}.rule-filter select,.rule-filter input{min-width:0;max-width:100%}
.rule-status{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(204px,100%),1fr));gap:9px;margin-top:18px}
.rule-status a{display:block;overflow-wrap:anywhere;white-space:normal}.rule-status small{display:block;line-height:1.55}
.rule-row,.rule-row[open],.rule-row details[open]{min-width:0;max-width:none;overflow-wrap:anywhere}
.rule-row{border:1px solid var(--edge);background:var(--surface);border-radius:11px;padding:14px 18px;margin:9px 0}
.rule-row small{display:block;line-height:1.75}.rule-row details{padding:14px 0 0}.rule-row summary{line-height:1.8}.rule-row summary span:first-child{color:var(--text);font-weight:600}
.rule-def{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(230px,100%),1fr));gap:14px;padding:16px;background:var(--bg);border-radius:10px}
.rule-def dt{font-size:13px;color:var(--muted)}.rule-def dd{font:500 15px/1.5 ui-monospace,monospace;letter-spacing:normal;margin:5px 0 0;overflow-wrap:anywhere}.rule-def>div{padding:12px;border-radius:10px}
meter{display:block;width:60px;height:10px;accent-color:var(--mint)}meter.high{accent-color:var(--red)}
meter::-webkit-meter-optimum-value{background:var(--mint)}meter.high::-webkit-meter-optimum-value{background:var(--red)}
.page-menu{display:none}
@media(max-width:1050px){
 nav.bar:has(.page-menu)>.tabs{display:none}
 .page-menu{display:block;position:relative}
 .page-menu summary{padding:9px 0}
 .page-menu .tabs{display:grid;grid-template-columns:1fr 1fr;width:min(345px,90vw);border:1px solid var(--edge);
 padding:10px;position:absolute;left:0;top:100%;background:var(--bg);z-index:5;box-shadow:0 12px 30px #04131180;border-radius:12px}
 .page-menu .tabs a{white-space:normal}}
.context{margin-top:10px}.context summary{font-size:13px;font-weight:500}.context p{margin:6px 0}
.rule-item .rule-sentence{font-size:15px;max-width:92ch;color:var(--text);line-height:1.55}
.guide+.acl{margin-top:14px}.guide,.fleet-summary{margin:12px 0 0;padding:9px 14px;border:1px solid var(--edge);background:#102320;border-radius:11px}
details.guide[open],details.fleet-summary[open],.book details[open]{max-width:none;min-width:0}
.guide summary,.fleet-summary summary{display:flex;align-items:center;gap:10px;font-weight:550}
.guide summary:before{content:"?";font-size:13px;width:21px;line-height:21px;text-align:center;border-radius:50%;background:#20473f;color:var(--mint)}
.guide summary:after,.fleet-summary summary:after{content:"+";margin-left:auto;font-size:18px}
.guide[open] summary:after,.fleet-summary[open] summary:after{content:"−"}
.guide[open] summary{color:#fff}.guide>div{padding:0 12px 5px 31px}.guide p{max-width:92ch;font-size:14px}
.guide-links{display:flex;gap:8px 20px;flex-wrap:wrap;margin-top:12px}.ops-room .guide{display:none}
.fleet-summary{background:transparent}.fleet-summary summary{font-size:13px;color:var(--muted)}
.filters.focus-filter{grid-template-columns:minmax(0,320px) auto;justify-content:start}
.rule-grid,.book-modes{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,245px),1fr));gap:12px;margin:15px 0}
@media(max-width:640px){.book-modes{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.book .book-modes>div{padding:10px}.book .book-modes b{font-size:15px}}
.rule-pick{background:#102320;display:grid;justify-items:start;gap:8px;overflow-wrap:anywhere;padding:16px}
.rule-pick strong{font-size:18px}.rule-pick strong,.book h2{overflow-wrap:anywhere}
.book-modes>div{background:var(--bg);padding:12px 16px;border-radius:10px;color:var(--muted);font-size:13px}
.book-modes b{display:block;color:var(--text);font-size:18px}.book-help{margin:15px 0 20px}
.rule-item{border-top:1px solid var(--edge);overflow-wrap:anywhere}
.rule-item summary{display:grid;grid-template-columns:20px minmax(0,1.4fr) 1fr 1fr minmax(110px,.7fr);
padding:15px 0;align-items:center;gap:12px;font-weight:500;justify-items:start;color:var(--text)}
.rule-item summary:before{content:"+";color:var(--mint);font-size:20px}.rule-item[open] summary:before{content:"−"}
.rule-item[open]{background:#102421;border-radius:8px;padding:0 14px 14px}
.rule-item p{margin:5px 0 10px}.rule-item a{display:inline-block;margin-top:6px}
@media(max-width:820px){.rule-item summary{grid-template-columns:18px minmax(0,1fr);gap:5px}
.rule-item summary>*{grid-column:2}.guide>div{padding-left:0}.guide summary:before{flex-shrink:0}}
.timeline{border-spacing:3px}.timeline td,.timeline th{padding:1px;border:0;text-align:center;font-size:12px}
.timeline tr>:first-child{position:sticky;left:0;text-align:left;background:var(--surface);max-width:180px;overflow:hidden;text-overflow:ellipsis}
.timeline span{display:block;min-width:22px;height:20px;border-radius:4px}
.regular{background:#5fc8a0}.partial{background:#c59f61}.missing{background:#324641}
p i{display:inline-block;width:10px;height:10px;border-radius:2px}
.refresh{margin-top:12px}.refresh a{padding:5px 9px;min-height:30px}
#refresh{min-width:5rem;color:var(--mint)}
.ipinfo{min-width:9rem;max-width:22rem;white-space:normal;overflow-wrap:anywhere;margin-top:4px}
.ipinfo summary{font-size:12px;color:var(--mint)}.ipinfo small{margin:5px 0}
.integrations{max-width:52rem;margin:16px 0}.integrations label{display:block;font-size:15px;margin-top:14px}
.integrations input:not([type=checkbox]),.integrations select{display:block;width:100%;margin-top:5px}
.integrations input[type=checkbox]{min-height:0;width:17px;height:17px;vertical-align:middle;accent-color:var(--mint)}
.integrations button{margin-top:14px;background:var(--mint);color:var(--bg)}
@media(min-width:900px){.integrations.providers{max-width:none;display:grid;grid-template-columns:1.2fr 1fr;gap:14px}
.providers section{margin:0;min-width:0}.providers section:first-of-type{grid-row:span 2}
.providers button{justify-self:start;margin:0}}
.confirm{max-width:34rem;padding-top:10vh;overflow-wrap:anywhere}.confirm section{margin:28px 0;padding:24px}
.confirm code,.confirm strong{display:block;color:var(--amber);font-size:16px;margin:12px 0}
.confirm p{font-size:15px;margin-bottom:20px}.action{margin:8px 0}.action button{font-size:13px;padding:7px 10px;min-height:36px}
td .action button{color:var(--amber);background:var(--bg);border-color:#80693d}td .action button:hover{background:#403521}
@media(max-width:850px){dl{grid-template-columns:repeat(2,minmax(0,1fr))}
.filters{grid-template-columns:repeat(2,minmax(0,1fr))}.filters label:first-of-type{grid-column:1/-1}
.filters.focus-filter label:first-of-type{grid-column:1}.filters.focus-filter button{padding-inline:10px}.tabs{width:100%;flex-wrap:wrap}.tabs a{white-space:nowrap;font-size:13px;padding:7px 9px}input,select{font-size:16px}}
@media(max-width:550px){main{padding-top:22px}.bar{gap:10px}.brand{font-size:17px}
.seg a{padding:7px 9px;font-size:13px}dl{gap:8px}dl>div,section{padding:13px;border-radius:13px}
dt,small{font-size:12px}dd{font-size:26px}.filters{gap:8px}nav{margin:12px 0}
.tools{gap:7px}.tools a{padding:9px 10px;font-size:13px}td,th{padding:10px 12px 10px 1px}table:not(.timeline) tr>:first-child{position:sticky;left:0;background:var(--surface);
max-width:9rem;white-space:normal;overflow-wrap:anywhere}}
"""


class Actions:
    """An explicit operator allowlist. No credentials or commands cross the UI."""

    def __init__(self, names, url):
        self.access = None
        self.permission = "operator"
        self.operators = set(names.split(","))
        if any(not fleet.ADMIN_IDENTITY.fullmatch(n) for n in self.operators):
            raise ValueError("use comma-separated Authelia usernames in FLEET_DASHBOARD_OPERATORS")
        parsed = urlsplit(fleet.hub_url(url))
        host = parsed.hostname
        self.origin = "https://" + (f"[{host}]" if ":" in host else host)
        if parsed.port not in (443, None):
            self.origin += f":{parsed.port}"
        self.lock = Lock()
        self.key = secrets.token_bytes(32)

    def allowed(self, actor):
        return self.access.role(actor, self.permission) if self.access else actor in self.operators

    @staticmethod
    def signature(key, actor, fields):
        payload = json.dumps([actor, fields], sort_keys=True).encode()
        return hmac.digest(key, payload, "sha256").hex()

    def forms(self, actor, now, lang):
        if not self.allowed(actor):
            return None
        key = self.key

        def form(action, target, version, *, confirm=False, impact=''):
            labels = {"release": ("Release IP", "Revoca quarantena"), "pause": ("Pause voting", "Sospendi voto"),
                      "resume": ("Enable voting", "Riabilita voto")}
            text = labels[action][lang == "it"]
            if confirm:
                text = ("Conferma · " if lang == "it" else "Confirm · ") + text
            fields = {"stage": "apply" if confirm else "review", "action": action, "target": target,
                      "version": str(version), "impact": impact, "lang": lang, "deadline": str(now + 180)}
            fields["signature"] = self.signature(key, actor, fields)
            hidden = "".join(f'<input type=hidden name="{k}" value="{esc(v)}">' for k, v in fields.items())
            return f'<form class=action method=post action="/admin/action">{hidden}<button>{text}</button></form>'

        return form

    def submit(self, server, actor, body, now):
        pairs = parse_qsl(body, strict_parsing=True, keep_blank_values=True, max_num_fields=8, errors="strict")
        fields = dict(pairs)
        if (not self.allowed(actor) or len(fields) != 8 or set(fields) != {
                "stage", "action", "target", "version", "impact", "lang", "deadline", "signature"}):
            raise ValueError
        signature = fields.pop("signature")
        with self.lock:
            if (not signature.isascii() or not hmac.compare_digest(signature, self.signature(self.key, actor, fields))
                    or not now <= int(fields["deadline"]) <= now + 180):
                raise ValueError
            action, target = fields["action"], fields["target"]
            version, lang = int(fields["version"]), fields["lang"]
            it = lang == "it"
            back = f'<a href="/?lang={lang}">{"Torna a Fleet Guard" if it else "Back to Fleet Guard"}</a>'
            if fields["stage"] == "review":
                warning = {
                    "release": ("Clear this Fleet quarantine and its votes. Local bans remain in place.",
                                "Revoca la quarantena Fleet e cancella i voti per questo IP. I blocchi locali restano attivi."),
                    "pause": ("Discards this probe’s votes and withdraws every active quarantine it helped confirm.",
                              "Elimina i voti della sonda e ritira tutte le quarantene attive che ha contribuito a confermare."),
                    "resume": ("Allow new votes from this probe to contribute to the quorum.",
                               "Consenti ai nuovi voti della sonda di contribuire al quorum."),
                }[action][it]
                impact = ""
                if action == "pause":
                    with hub.database(server.path) as db:
                        affected = hub.vote_impact(db, target, now)
                    impact = fleet.signal_receipt(affected)
                    label = "Quarantene interessate" if it else "Affected quarantines"
                    warning += f'<strong>{label} · {len(affected)}</strong>'
                form = self.forms(actor, now, lang)(action, target, version, confirm=True, impact=impact)
                heading = "Verifica intervento" if it else "Review action"
                return page(lang, f'<main class=confirm>{back}<section><h2>{heading}</h2><code>{esc(target)}</code>'
                                  f'<p>{warning}</p>{form}</section></main>')
            if fields["stage"] != "apply":
                raise ValueError
            if action == "release":
                hub.release(server.path, target, now, expected_created=version)
                self.key = secrets.token_bytes(32)
                server.emit("fleet_quarantine_released", actor=actor, ip=target, removed=True)
                result = "Quarantena Fleet revocata" if it else "Fleet quarantine released"
            elif action in ("pause", "resume"):
                allowed = action == "resume"
                count = hub.set_vote_permission(server.path, target, allowed, now, expected_joined=version,
                                                  expected_impact=fields["impact"] if not allowed else None)
                self.key = secrets.token_bytes(32)
                server.emit("fleet_vote_permission_changed", actor=actor, probe=target,
                            allowed=allowed, quarantines_removed=count)
                result = (("Voto riabilitato" if it else "Voting enabled") if allowed else
                          (f"Voto sospeso · Quarantene ritirate {count}" if it else f"Voting paused · Quarantines withdrawn {count}"))
            else:
                raise ValueError
            return page(lang, f'<main class=confirm><section><h2>{result}</h2><p>{esc(target)} · {clock(now)} UTC</p></section>{back}</main>')

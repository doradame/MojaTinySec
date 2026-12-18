# SPDX-License-Identifier: MIT
"""Server-rendered outbound observations and authenticated review controls."""

import json
import secrets
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlencode

from mojatinysec_console import Actions, clock, esc, pill

from . import baseline, blocks, evidence, maturity, routes, wire

IT = {
    "expected": "Atteso", "ask": "Chiedi conferma", "investigate": "Indaga", "alert": "Segnala",
    "flagged": "Segnalato", "unlisted": "Non in lista", "unknown": "Sconosciuto", "review": "Da valutare",
    "private_only": "Vincolo rete privata", "no_baseline": "Senza profilo", "unattributed": "Non attribuito",
    "unit": "Servizio", "recent": "Recente", "partial": "Parziale", "stale": "Dati scaduti",
    "internal": "Interna", "corporate": "Aziendale", "special": "Speciale", "link_local": "Link locale",
    "new_destination": "Nuova destinazione", "first_internet": "Primo accesso Internet osservato",
    "new_asn": "Nuovo ASN", "new_country": "Nuovo paese", "reputation": "Reputazione",
    "pending": "In attesa", "done": "Completata", "incomplete": "Incompleta", "cancelled": "Annullata",
    "reject": "Rifiuta", "defer": "Rinvia", "remove": "Elimina dalla baseline", "limited": "Limitata",
    "supported": "Supportata", "role_match": "Coerente con il ruolo", "role_conflict": "Conflitto con il ruolo",
    "needs_owner": "Verificare il responsabile", "schedule": "Verificare gli orari", "insufficient": "Evidenze insufficienti",
    "confirm_owner": "Chiedi conferma al responsabile del servizio",
    "verify_peer": "Verifica la destinazione tra le dipendenze dichiarate",
    "check_schedule": "Confronta gli orari con backup e manutenzioni",
    "extend_window": "Estendi la finestra di osservazione",
    "review_reputation": "Verifica la segnalazione e la data del dataset",
    "review_constraint": "Verifica il vincolo di sola rete privata",
    "volume_change": "Volume anomalo", "cadence_change": "Frequenza anomala",
}
CSS = """<style>
.out-color{color:#69e7ff}.in-color{color:#ffb36b}
.out-map{display:grid;grid-template-columns: minmax(0,2fr) minmax(14rem,1fr);gap:18px;align-items:center}
.out-map svg{display:block;width:100%;border-radius:14px;background:#0b1c1c}
.out-map a:hover path,.out-map a:focus-visible path{fill:#fff1b6;stroke:white}
.out-map .scroll{max-height:300px}
.out-inputs{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));align-items:end;margin:14px 0}
.out-inputs .wide{grid-column:1/-1}
.out-panel{overflow-wrap:anywhere}.out-panel h2{margin-bottom:10px}
.out-panel .card{padding:16px 0;border-top:1px solid var(--edge)}
.out-panel details{margin:12px 0}.out-panel details[open]{max-width:none}
.out-search{display:grid;grid-template-columns:repeat(5,minmax(0,1fr)) auto auto;gap:12px;align-items:end;margin:12px 0}
.out-panel .out-search details{grid-column:1/-1;margin:0}.out-search a{text-align:center}
@media(max-width:780px){.out-search{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.out-search input,.out-search select{font-size:14px}}.out-panel .quiet{color:var(--muted)}
.out-panel summary{padding:10px 0}
@media(max-width:780px){.out-map{grid-template-columns:1fr}.out-map .scroll{max-height:210px}}
</style>"""


@lru_cache(maxsize=1)
def world():
    return json.loads(Path(__file__).with_name("world.json").read_text(encoding="utf-8"))


def table(head, rows, empty):
    if not rows:
        return "<p>"+esc(empty)+"</p>"
    return ('<div class=scroll tabindex="0"><table><thead><tr>'+"".join("<th>"+esc(s)+"</th>" for s in head)
            + "</tr></thead><tbody>"+"".join("<tr>"+"".join("<td>"+cell+"</td>" for cell in row)+"</tr>" for row in rows)
            + "</tbody></table></div>")


def render(desk, data, actor, options, now):
    it = options["lang"] == "it"
    view = None
    if getattr(desk.server, "integrations", None):
        from mojatinysec_integrations import View

        view = View(desk.server.integrations, actor, now, options["lang"])

    def network(ip, name):
        return view.badge(ip, name) if view else ""

    def t(en, italian):
        return italian if it else en

    def tr(name):
        return esc(IT.get(name, name) if it else name.replace("_", " ").capitalize())

    probe = options.get("probe", "")
    allowed = desk.authorized(actor) & {r["name"] for r in data["probes"] if not r["revoked"]}
    if not allowed or probe and probe not in allowed:
        return "<section>"+t("No accessible probe in this selection.", "Nessuna sonda accessibile nella selezione.")+"</section>"
    days = int(options.get("days", 7 if options.get("range") == "7d" else 1))
    start = now-days*86400
    metric = options.get("metric", "flows")
    offset = int(options.get("offset", 0))
    selected = evidence.filters(options)
    context = {**selected, "days": str(days), "metric": metric}
    common = {"view": "egress", "lang": options["lang"], "probe": probe}
    if options.get("refresh"):
        common["refresh"] = options["refresh"]
    empty = t("No observations in this selection.", "Nessuna osservazione nella selezione.")

    def url(**kv):
        return "/?" + esc(urlencode({k: v for k, v in {**common, **context, **kv}.items() if v != ""}))

    def link(label, **kv):
        return f'<a class=term href="{url(**kv)}">{esc(label)}</a>'

    def field(name, value):
        return f'<input type=hidden name="{name}" value="{esc(value)}">'

    def select(name, label, values, current="", *, any_value=True, required=False):
        items = [("", t("All", "Tutti"))] if any_value else []
        items.extend(values)
        attrs = " required" if required else ""
        return (f'<label>{label}<select name="{name}"{attrs}>' + "".join(
            f'<option value="{esc(v)}"{" selected" if str(v)==str(current) else ""}>{txt}</option>' for v, txt in items)
            + "</select></label>")

    def options_for(name, label, values):
        return select(name, label, [(v, tr(v)) for v in values.split()], selected.get(name))

    def text(name, label, limit=64, required=False, value=""):
        return (f'<label>{label}<input name="{name}" maxlength={limit} value="{esc(selected.get(name, value))}"'
                + (" required" if required else "") + "></label>")

    def section(title, content):
        return f'<section class=out-panel><h2>{title}</h2>{content}</section>'

    def form(action, title, inputs, target=""):
        values = {"probe": probe, "action": action, "target": target, "base": str(rev), "plan": plan["id"] if plan else "",
                  "expires": str(now+600), "lang": options["lang"], "key": secrets.token_hex(12),
                  "context": json.dumps(context, separators=(",", ":"))}
        values["sig"] = Actions.signature(desk.key, actor, values)
        return ('<form class=out-inputs method=post action="/admin/egress">'
                + "".join(field(k, v) for k, v in values.items()) + inputs+f"<button>{title}</button></form>")

    write = actor in desk.operators
    manage = probe and actor in desk.block_admins
    scope = {probe} if probe else allowed
    where, params = evidence.selection(scope, start, now, selected)
    hubs = routes.origins(data, scope, desk.store, now)
    geo, geo_params = evidence.selection(scope, start, now, {k: v for k, v in selected.items() if k != "country"})
    with desk.store.db(write=False) as db:
        end = time.monotonic()+1.5
        db.set_progress_handler(lambda: int(time.monotonic() > end), 4000)
        db.execute("BEGIN")
        regions = {r[0]: (r[1], r[2]) for r in db.execute(
            f"SELECT country,sum(count),count(DISTINCT ip) FROM observations WHERE {geo} GROUP BY country", geo_params)}
        outgoing = db.execute(f"""SELECT probe,country,sum(count) FROM observations WHERE {where}
                              AND zone='internet' GROUP BY probe,country ORDER BY 3 DESC,1,2""", params).fetchall()
        placeholders = ",".join("?" for _ in scope)
        incoming = db.execute(f"""SELECT probe,country,sum(count) FROM incoming WHERE probe IN ({placeholders})
                              AND bucket BETWEEN ? AND ? GROUP BY probe,country ORDER BY 3 DESC,1,2""",
                              (*sorted(scope), start//3600*3600, now)).fetchall()
        networks = list(db.execute(f"SELECT zone,sum(count) FROM observations WHERE {where} GROUP BY zone", params))
        timeline = db.execute(f"""SELECT bucket,sum(count),count(DISTINCT ip),sum(CASE WHEN method='unknown'
                            THEN count ELSE 0 END) FROM observations WHERE {where}
                            GROUP BY bucket ORDER BY bucket DESC LIMIT 168""", params).fetchall()
        totals = db.execute(f"SELECT sum(count),count(DISTINCT ip),count(DISTINCT workload) FROM observations WHERE {where}", params).fetchone()
        results = db.execute(f"""SELECT probe,key,workload,instance,method,protocol,ip,port,zone,country,asn,risk,conformance,
                          revision,dataset,(SELECT process FROM executables e WHERE e.probe=observations.probe
                          AND e.instance=observations.instance) AS process,min(first) AS first,max(last) AS last,sum(count) AS volume FROM observations WHERE {where}
                          GROUP BY probe,key,instance,zone,country,asn,risk,conformance,revision,dataset
                          ORDER BY volume ASC,last DESC,probe,key,instance LIMIT 51 OFFSET ?""", (*params, offset)).fetchall()
        alerts = db.execute(f"""SELECT * FROM alerts a WHERE (a.probe,a.key) IN (SELECT probe,key FROM observations WHERE {where})
                            AND a.last>=? AND a.first<? ORDER BY last DESC LIMIT 20""", (*params, start, now)).fetchall()
        latest = {r[0]: r[1] for r in db.execute("SELECT probe,max(end) FROM windows GROUP BY probe") if r[0] in scope}
        plan = baseline.study(db, probe) if probe else None
        rev, rules = baseline.active(db, probe)
        revisions = db.execute("SELECT * FROM revisions WHERE probe=? ORDER BY revision DESC LIMIT 20", (probe,)).fetchall()
        decisions = {r["evidence"]: r["action"] for r in db.execute(
            "SELECT * FROM decisions WHERE probe=? AND plan=?", (probe, plan["id"] if plan else ""))}
        jobs = db.execute("""SELECT * FROM reviews WHERE probe=? AND (mode='plan' OR actor=?)
                          ORDER BY created DESC,rowid DESC LIMIT 20""", (probe, actor)).fetchall()
        if manage:
            requested = [list(r) for r in blocks.active(db, probe, now)]
            authors = {r["id"]: (r["actor"], r["reason"]) for r in db.execute(
                "SELECT id,actor,reason FROM peer_rules WHERE probe=? AND removed IS NULL AND (expires=0 OR expires>?)",
                (probe, now))}
            receipt = db.execute("SELECT seen,applied FROM peer_receipts WHERE probe=?", (probe,)).fetchone()
        if probe:
            quality = desk.store.coverage(db, probe, start, now)
            if plan:
                clean = []
                progress = desk.store.coverage(db, probe, plan["start"], min(now, plan["end"]), clean=clean)
                score = maturity.assess(db, plan, now, clean)
                identified = db.execute("""SELECT count(DISTINCT workload) FROM observations WHERE probe=?
                                        AND first>=? AND last<? AND method!='unknown'""",
                                        (probe, plan["start"], plan["end"])).fetchone()[0]
    filters = ('<form class=out-search method=get action="/">' + field("view", "egress") + field("lang", options["lang"])
               + (field("refresh", common["refresh"]) if "refresh" in common else "")
               + select("probe", t("Probe", "Sonda"), [(v, esc(v)) for v in sorted(allowed)], probe)
               + select("days", t("Period", "Periodo"), [(i, f"{i}d") for i in [1, 7, 14, 30]], days, any_value=False)
               + select("metric", t("Map", "Mappa"), [("flows", t("Flows", "Flussi")),
                        ("destinations", t("Unique IPs", "IP distinti"))], metric, any_value=False)
               + text("workload", "Workload") + text("process", t("Process", "Processo"), 31)
               + f'<button>{t("Apply", "Filtra")}</button><a href="/?view=egress&amp;lang={options["lang"]}">{t("Reset", "Azzera")}</a>'
               + '<details><summary>'+t("More filters", "Altri filtri")+" · "+esc(" / ".join(
                   v for k, v in sorted(selected.items()) if k != "workload"))+'</summary><div class=out-inputs>'
               + options_for("method", t("Owner", "Origine"), "unit container unknown")
               + text("instance", t("Instance", "Istanza"), 16) + text("destination", "IP") + text("country", "ISO", 2)
               + text("asn", "ASN", 10) + options_for("protocol", t("Protocol", "Protocollo"), "tcp udp")
               + text("port", t("Port", "Porta"), 5) + options_for("risk", t("Reputation", "Reputazione"), "flagged unlisted unknown")
               + options_for("zone", t("Network", "Rete"), "internet corporate internal loopback link_local special")
               + options_for("conformance", "Baseline", "expected alert review private_only no_baseline unattributed")
               + text("evidence", t("Evidence ID", "ID evidenza"), 24) + "</div></details></form>")
    content = CSS + section(t("Outbound connections", "Connessioni in uscita"),
        f'<p>{clock(start)} → {clock(now)} UTC · {t("Observation only · no blocks", "Sola osservazione · nessun blocco")}</p>'
        + '<details class=out-filter><summary>'+t("Filters", "Filtri")+" · "+esc(probe or t("All probes", "Tutte le sonde"))
        + f' · {days}d' + (" · "+esc(" / ".join(selected.values())) if selected else "") + "</summary>"
        + filters + '</details>' + f'<p>{t("New tracked flows", "Nuovi flussi tracciati")} · {totals[0] or 0}　IP · {totals[1]}　'
        + f'Workload · {totals[2]}　{t("Bytes unavailable", "Byte non disponibili")}</p>')
    idx = int(metric == "destinations")
    peak = max([v[idx] for v in regions.values()] or [1])
    countries = {}
    paths = []
    sources = {c for _, c, _ in incoming}
    for code, en, italian, path in world():
        countries[code] = italian if it else en
        value = regions.get(code, (0, 0))[idx]
        fill = "#24403d" if not value else "#3d846e" if value*5 < peak else "#78d8ae"
        if code == selected.get("country"):
            fill = "#ffcf84"
        shape = f'<path d="{esc(path)}" fill="{fill}" fill-rule="evenodd" stroke="#0a2220" stroke-width=".65"/>'
        if value or code in sources:
            shape = f'<a href="{url(country=code, destination="")}"><title>{esc(countries[code])} · {value} {t("outbound", "in uscita")}</title>{shape}</a>'
        paths.append(shape)
    geographic = [(link(countries.get(c, t("Unknown", "Sconosciuto") if c == "-" else c), country=c, destination=""),
                   str(v[0]), str(v[1])) for c, v in sorted(regions.items(), key=lambda pair: -pair[1][idx])]
    overlay = routes.arcs(world(), countries, hubs, outgoing, incoming, t)
    legend = ('<p><span class=out-color>➜ '+t("Outbound", "Uscita")+'</span> · '
              + '<span class=in-color>➜ '+t("Inbound", "Ingresso")+'</span> · '
              + t("Up to 24 routes per direction. Country estimates, not physical paths.",
                  "Fino a 24 rotte per direzione. Posizioni indicative per paese.")+"</p>")
    if scope - hubs.keys():
        legend += "<p>"+t("Missing probe country", "Paese sonda mancante")+" · "+esc(", ".join(sorted(scope-hubs.keys())))+"</p>"
    if incoming:
        legend += "<details><summary>"+t("Inbound by hour bucket · probe and time filters only",
            "Ingressi aggregati per ora · solo filtri sonda e periodo")+" · "+str(sum(r[2] for r in incoming))+"</summary>"
        legend += table([t("Probe", "Sonda"), t("Origin", "Origine"), t("Flows", "Flussi")],
                        [(esc(n), link(countries.get(c, c), probe=n, country=c, destination=""), str(v)) for n, c, v in incoming], empty)+"</details>"
    else:
        legend += "<p>"+t("No inbound samples", "Nessun campione in ingresso")+"</p>"
    content += section(t("Traffic by country", "Traffico per paese"), legend
        + '<div class=out-map><svg role="group" aria-label="'+t("World map", "Mappa mondiale")+'" viewBox="0 0 1080 445">'
        + "".join(paths) + overlay + "</svg>" + table([t("Country", "Paese"), t("Flows", "Flussi"), "IP"], geographic, empty)
        + "</div><p>" + link(t("All countries", "Tutti i paesi"), country="") + " · "
        + t("Choose a country to filter the table and your question. Geography describes networks, not people.",
            "Scegli un paese per filtrare tabella e domanda. La geografia indica la rete di destinazione.")
        + " · Natural Earth</p><p>" + " · ".join(link(tr(zone)+" "+str(count), zone=zone)
                                                     for zone, count in networks) + "</p>")
    if manage:
        online = receipt and receipt["seen"] >= now-150
        revision = wire.digest(requested)
        if not online:
            status = t("Waiting for the local firewall agent", "In attesa del servizio firewall locale")
        elif receipt["applied"] == revision:
            status = t("Confirmed by probe", "Confermato dalla sonda")
        else:
            status = t("Pending confirmation", "In attesa di conferma")
        controls = "<p>"+esc(probe)+" · "+status+"</p>"
        directions = {"out": t("Outbound", "Uscita"), "in": t("Inbound", "Ingresso")}
        permanent = t("Until removed", "Fino a revoca")
        if requested:
            rows = [(directions[direction], esc(peer), clock(expiry) if expiry else permanent,
                     esc(" · ".join(authors[identifier])), form("unblock", t("Unblock", "Sblocca"), "", identifier))
                    for identifier, direction, peer, expiry in requested]
            controls += table([t("Direction", "Direzione"), "IP / CIDR / ISO", t("Expiry UTC", "Scadenza UTC"),
                               t("Operator and reason", "Operatore e motivo"), ""], rows, empty)
        if online:
            choice = selected.get("destination") or selected.get("country", "")
            if choice == "-":
                choice = ""
            controls += form("block", t("Block", "Blocca"),
                text("peer", t("Public IP, CIDR or country code", "IP pubblico, CIDR o codice paese"), 64, True, choice)
                + select("direction", t("Direction", "Direzione"),
                         [("", t("Choose direction", "Scegli direzione")), *directions.items()], any_value=False, required=True)
                + select("duration", t("Duration", "Durata"), [(900, "15 min"), (3600, "1 h"), (86400, "24 h"),
                         (604800, "7 d"), (0, permanent)], "900", any_value=False)
                + text("reason", t("Reason", "Motivo"), 160, True)
                + '<label><input type=checkbox name=confirm value=yes required> '
                + t("I confirm all ports and workloads on this probe", "Confermo tutte le porte e i workload di questa sonda")
                + "</label>", revision)
        content += section(t("Peer blocks", "Blocchi di rete"), controls)
    records = []
    for row in results[:50]:
        subject = link(row["workload"], probe=row["probe"], evidence=row["key"])
        if row["process"]:
            subject += "<br>"+link(row["process"], process=row["process"])
        hint = desk.resolver.hint(row["ip"], now, t)
        address = esc(row["ip"])
        if row["zone"] == "internet" and actor in desk.block_admins:
            address = link(row["ip"], destination=row["ip"], probe=row["probe"], country="")
        records.append((link(row["probe"], probe=row["probe"]), subject+f'<small>{tr(row["method"])} · {esc(row["instance"])}</small>',
                        f'<code>{address}</code><small>{row["protocol"]}/{row["port"]} · {tr(row["zone"])}</small>' + hint + network(row["ip"], row["probe"]),
                        esc(row["country"])+" · "+str(row["asn"] or "—"), str(row["volume"]),
                        pill(tr(row["risk"]), "warn" if row["risk"] == "flagged" else "")+f'<small>{esc(row["dataset"])}</small>',
                        tr(row["conformance"])+f' · r{row["revision"]}', clock(row["first"])+"<small>"+clock(row["last"])+"</small>"))
    nav = link(t("Back", "Indietro"), offset=max(0, offset-50)) if offset else ""
    if len(results) > 50 and offset < 99950:
        nav += link(t("More", "Altre"), offset=offset+50)
    content += section(t("Destinations · rare first", "Destinazioni · prima le rare"),
        table([t("Probe", "Sonda"), "Workload", t("Peer", "Destinazione"), "ISO · ASN", t("Flows", "Flussi"),
               t("Reputation", "Reputazione"), "Baseline", t("First / last UTC", "Prima / ultima UTC")], records, empty)
        + nav + "<p>"+t("An attempt does not establish a successful transfer.", "Un tentativo non prova che siano stati trasferiti dati.")+"</p>")
    content += ('<section class=out-panel><details><summary>'
                + t("Hourly history · latest 168 active hours UTC", "Storico orario · ultime 168 ore attive UTC")
                + "</summary>" + table(["UTC", t("Flows", "Flussi"), "IP", t("Unattributed", "Non attribuiti")],
                                        [(clock(b), str(n), str(ips), str(u)) for b, n, ips, u in timeline], empty)
                + "</details></section>")
    items = []
    for a in alerts:
        detail = json.loads(a["context"])
        items.append((link(a["probe"], probe=a["probe"], evidence=a["key"]), tr(a["kind"]), esc(detail["workload"]),
                      esc(detail["ip"]) + network(detail["ip"], a["probe"]), str(a["count"]), "r"+str(a["revision"]), clock(a["first"]), clock(a["last"])))
    content += section(t("Related alerts", "Avvisi correlati"), table(
        [t("Probe", "Sonda"), t("Change", "Variazione"), "Workload", "IP", t("Flows", "Flussi"), "Baseline",
         t("First", "Prima"), t("Last", "Ultima")], items, empty))
    if not probe:
        return content + section(t("Select a probe to review or learn", "Seleziona una sonda per esaminare o imparare"),
            table([t("Probe", "Sonda"), t("Last window UTC", "Ultima finestra UTC")],
                  [(link(p, probe=p), clock(latest.get(p))) for p in sorted(scope)], empty))
    content += section(t("Collection quality", "Qualità della raccolta"),
        f'<p>{pill(tr(quality["state"]))} · {clock(quality["latest"])} UTC · conntrack NEW · '
        + t("Missing seconds", "Secondi scoperti")+f' {quality["uncovered"]} · '+t("Loss reports", "Perdite segnalate")
        + f' {quality["lost"]} · '+t("Excluded", "Esclusi")+f' {quality["excluded"]} · '+t("Unattributed", "Non attribuiti")
        + f' {quality["unattributed"]} · '+t("Maximum delay", "Ritardo massimo")+f' {quality["max_lag"]}s</p>'
        + '<p>'+t("Kernel events per family", "Eventi kernel per famiglia")+" · "
        + " · ".join(f"{proto.upper()} {quality[proto] or t('unverified', 'da verificare')}"
                     for proto in ("tcp4", "tcp6", "udp4", "udp6"))+"</p>"
        + f'<p>{esc(desk.store.data.source)} · {esc(desk.store.data.version)} · {clock(desk.store.data.expires)} UTC</p>')

    state = f'<p>r{rev} · {len(rules)} '+t("approved expectations", "aspettative approvate")+"</p>"
    if plan:
        state += (f'<p>{esc(plan["role"])} · {esc(plan["timezone"])} · {clock(plan["start"])} → {clock(plan["end"])} UTC</p>'
                  + "<p>"+t("Covered hours", "Ore coperte")+f' {progress["seconds"]/3600:.1f} · '
                  + t("Gaps", "Lacune")+f' {progress["gaps"]} · '+t("Private only", "Solo rete privata")
                  + " · "+esc(", ".join(plan["private"]) or "—")+"</p>")
        state += ("<p>"+t("Identified workloads", "Workload identificati")+f' · {identified} · '
                  + t("Unattributed", "Non attribuiti")+f' · {progress["unattributed"]}</p>')
        label = {"immature": t("Insufficient evidence", "Dati insufficienti"),
                 "learning": t("Learning", "In apprendimento"),
                 "ready": t("Ready for human review", "Pronta per la verifica umana"),
                 "reassess": t("Reassess", "Da riesaminare")}[score["state"]]
        state += ("<h3>"+t("Baseline maturity", "Maturità della baseline")+" · "+pill(label)+"</h3>"
                  + "<p>"+t("Full days with ≥95% clean coverage", "Giorni completi con copertura valida ≥95%")
                  + f' <strong>{score["good"]}/{score["days"]}</strong> · {score["clean"]/3600:.1f} h · '
                  + t("Attributed flows", "Flussi attribuiti")+f' {score["known"]}/{score["total"]} · '
                  + t("New flow combinations in last 24h", "Nuove combinazioni nelle ultime 24 ore")+f' {score["novelty"]} · '
                  + t("New since study", "Nuove dopo lo studio")+f' {score["changes"]}</p>')
        for flag, en, italian in [
            ("limited", "Sample limit reached. Counts are partial.", "Limite del campione raggiunto. Conteggi parziali."),
            ("stale", "Latest complete window is missing, old or degraded.", "Ultima finestra completa assente, vecchia o degradata."),
            ("quiet", "No flows in the last study day.", "Nessun flusso nell’ultimo giorno osservato."),
            ("expired", "History expired. Start a new study.", "Storico scaduto. Avvia un nuovo studio.")]:
            if score[flag]:
                state += "<p>"+t(en, italian)+"</p>"
        names = {"backup": "Backup", "update": t("Update", "Aggiornamento"), "deploy": t("Deployment", "Rilascio")}
        rows = []
        for kind, name in names.items():
            item = score["cycles"].get(kind)
            when = t("Unconfirmed", "Da confermare")
            if item:
                when = clock(item["observed"])+" UTC" if item["observed"] else t("Not applicable", "Non pertinente")
                if not item["covered"]:
                    when += " · "+t("Coverage gap", "Copertura assente")
            rows.append((name, when, esc(item["actor"]) if item else "—", esc(item["reason"]) if item else "—"))
        state += table([t("Cycle", "Ciclo"), t("Status", "Stato"), t("Operator", "Operatore"),
                        t("Note", "Nota")], rows, empty)
        state += "<p>"+t("Review needs ≥95% attribution, a stable final day and all cycles accounted for. No automatic approvals.",
                         "La verifica richiede attribuzione ≥95%, ultimo giorno stabile e tutti i cicli documentati. Nessuna approvazione automatica.")+"</p>"
        if write and not score["expired"]:
            title = t("Record an operational cycle", "Registra un ciclo operativo")
            inputs = (select("cycle", t("Cycle", "Ciclo"), list(names.items()), any_value=False)
                      + select("applicability", t("Status", "Stato"), [("observed", t("Observed", "Osservato")),
                               ("na", t("Not applicable", "Non pertinente"))], any_value=False)
                      + '<label>'+t("Observed at", "Osservato alle")+' UTC<input type=datetime-local name=observed></label>'
                      + text("reason", t("Note without secrets", "Nota senza segreti"), 160, True))
            state += ("<details><summary>"+title+"</summary><p>"
                      + t("Use a past UTC minute in this study. Leave time empty only if inapplicable. Replaces the selected entry.",
                          "Indica un minuto UTC passato dello studio. Lascia vuoto solo se non pertinente. Sostituisce la voce scelta.")
                      + "</p>"+form("cycle", title, inputs)+"</details>")
        if plan["maintenance"]:
            state += "<p>"+t("Maintenance","Manutenzioni")+" · "+" / ".join(
                f"{clock(a)} → {clock(b)} UTC" for a, b in plan["maintenance"])+"</p>"
    if not desk.enabled:
        state += "<p>"+t("Inspector unavailable · analysis pending", "Inspector non disponibile · analisi in attesa")+"</p>"
    if write:
        fields = (text("role", t("Server role", "Ruolo del server"), 500, True)
                  + select("days", t("Days", "Giorni"), [(str(i), str(i)) for i in [7, 14, 30]], "7", any_value=False)
                  + text("timezone", t("Timezone", "Fuso orario"), value="Europe/Rome")
                  + text("private", t("Private-only workloads, comma-separated", "Workload solo privati, separati da virgola"), 512)
                  + '<details style="grid-column:1/-1"><summary>'
                  + t("Planned maintenance · UTC", "Manutenzioni pianificate · UTC")
                  + "</summary><p>" + t("Enter both dates within the study period or leave the pair empty.",
                                         "Inserisci entrambe le date nel periodo di studio o lascia la coppia vuota.")
                  + "</p>" + "".join(f'<div class=out-inputs><label>{t("Start", "Inizio")} {i+1}'
                                      f'<input type=datetime-local name=start{i}></label><label>{t("End", "Fine")} {i+1}'
                                      f'<input type=datetime-local name=end{i}></label></div>' for i in range(3))
                  + "</details>")
        title = t("Start a new study", "Avvia un nuovo periodo") if plan else t("Learn this server", "Impara questo server")
        state += ('<details><summary>'+title+'</summary><p>'
                  + t("35-day retention. A new role replaces the current learning window. Existing rules stay active. Private-only constraints generate immediate alerts.",
                      "Storico di 35 giorni. Il nuovo ruolo sostituisce il periodo di studio. Le regole precedenti restano attive. I vincoli di rete privata generano avvisi immediati.")
                  + "</p>"+form("learn", title, fields)+"</details>")
        if plan and plan["end"] <= now:
            if plan["start"] >= now-35*86400:
                state += form("analyze", t("Reassess remaining entries", "Riesamina le voci rimaste"), "")
            if plan["end"] < now:
                state += form("changes", t("Review selected changes since learning ended",
                                           "Esamina i cambiamenti selezionati dopo lo studio"), "")
    if rules:
        state += "<details><summary>"+t("Approved", "Approvate")+"</summary>"+table(
            ["Workload", "IP", t("Port", "Porta"), t("Decision", "Decisione")],
            [(esc(v["workload"]), esc(v["ip"]) + network(v["ip"], probe), f'{v["protocol"]}/{v["port"]}', tr(v["action"])) for v in rules.values()], empty)+"</details>"
    reason = text("reason", t("Reason", "Motivazione"), 500, True)
    if probe:
        with desk.store.db(write=False) as db:
            audit = db.execute("""SELECT evidence,actor,created,action,reason FROM decisions WHERE probe=?
                           UNION ALL SELECT evidence,actor,created,action,reason FROM decision_history WHERE probe=?
                           ORDER BY created DESC LIMIT 50""", (probe, probe)).fetchall()
        if audit:
            state += "<details><summary>"+t("Decision log", "Registro decisioni")+"</summary>"+table(
                ["UTC", t("Actor", "Operatore"), t("Decision", "Decisione"), t("Reason", "Motivazione"), "ID"],
                [(clock(r["created"]), esc(r["actor"]), tr(r["action"]), esc(r["reason"]), esc(r["evidence"]))
                 for r in audit], empty)+"</details>"
    if revisions:
        state += "<details><summary>"+t("Revision history", "Storico revisioni")+"</summary>"
        for revrow in revisions:
            state += (f'<p>r{revrow["revision"]} · {clock(revrow["created"])} UTC · {esc(revrow["actor"])} · '
                      + esc(revrow["reason"])+" · "+esc(revrow["change"])+"</p>")
        if write:
            revisions_available = [str(r["revision"]) for r in revisions if r["revision"] < rev]+["0"]
            state += form("restore", t("Restore as new revision", "Ripristina come nuova revisione"), select(
                "revision", t("Revision", "Revisione"), [(v, "r"+v) for v in revisions_available], any_value=False)+reason)
        state += "</details>"
    content += section(t("Learning and baseline", "Apprendimento e baseline"), state)
    reports = ""
    if write and desk.enabled:
        reports += form("ask", t("Open a case", "Apri un caso"),
                        text("question", t("Ask about the selected destinations", "Chiedi delle destinazioni selezionate"), 600, True)
                        + text("delay", t("Check in minutes · 0 now", "Verifica fra minuti · 0 subito"), 5, value="0"))
    for job in jobs:
        analysis = job["mode"] == "plan"
        title = t("Baseline review", "Revisione baseline") if analysis else esc(job["question"])
        reports += (f'<div class=card><strong>{title}</strong> · {pill(tr(job["status"]))} · '
                    f'{clock(job["start"])} → {clock(job["end"])} UTC · r{job["base"]}</div>')
        if job["status"] == "pending":
            reports += "<p>"+t("Next check", "Prossima verifica")+" · "+clock(job["due"])+" UTC</p>"
        if job["status"] in ("pending", "incomplete"):
            reports += ("<p>"+(t("Analysis pending. No new approval.", "Analisi in attesa. Nessuna nuova approvazione.")
                        if job["status"] == "pending" else t("Check evidence, MCP and model availability before retrying.",
                                                             "Controlla evidenze, MCP e modello prima di riprovare."))+"</p>")
            if write and not job["job"] and job["actor"] == actor and job["status"] == "pending":
                reports += form("cancel", t("Cancel", "Annulla"), "", job["id"])
        if job["status"] != "done":
            continue
        if plan and analysis and (job["base"] != rev or job["plan"] != plan["id"]):
            reports += "<p>"+t("Superseded. Refresh the comparison.", "Versione superata. Aggiorna il confronto.")+"</p>"
            continue
        for response in json.loads(job["result"]):
            if response["truncated"] or response["coverage"]["state"] != "recent":
                reports += pill(t("Incomplete evidence", "Evidenze incomplete"), "warn")
            if not analysis:
                obs = response["observed"]
                reports += (f'<p><strong>{esc(obs["workload"])}</strong> → {esc(obs["ip"])} · {obs["protocol"]}/{obs["port"]} · '
                            + tr(obs["risk"]) + " · " + tr(obs["conformance"]) + " · "
                            + link(response["evidence"], evidence=response["evidence"], country="")+"</p><p>"
                            + t("Model suggestion", "Suggerimento del modello")+" · "+tr(response["check"])+"</p>" + network(obs["ip"], probe))
                continue
            for prop in response["items"]:
                key = prop["evidence"]
                item = prop["observed"]
                reports += (f'<div class=card><strong>{esc(item["workload"])} → {esc(item["ip"])} · '
                            f'{item["protocol"]}/{item["port"]}</strong> · {tr(item["previous"] or "no_baseline")} → '
                            + pill(tr(prop["choice"]))+"<p>"+tr(prop["reason"])+" · "+t("Confidence", "Confidenza")
                            + " · "+tr(prop["confidence"])+" · "+t("Days", "Giorni")+f' {item["days"]} · '
                            +t("Flows", "Flussi")+f' {item["count"]} · '+tr(item["risk"])+" · "
                            +link(key, evidence=key, days=30, country="")+"</p>"
                            +f'<p>{clock(item["first"])} → {clock(item["last"])} UTC · {esc(item["bands"])}</p>')
                reports += network(item["ip"], probe)
                if key in decisions:
                    reports += pill(tr(decisions[key]))
                if write and decisions.get(key) in (None, "defer"):
                    choices = ["reject", "defer"]
                    if item["method"] != "unknown":
                        choices.insert(0, "alert")
                        if not (item["zone"] == "internet" and plan and item["workload"] in plan["private"]):
                            choices.insert(0, "expected")
                    if key in rules:
                        choices.append("remove")
                    reports += form("decide", t("Record decision", "Registra decisione"),
                                    select("decision", t("Your decision", "La tua decisione"),
                                           [("", "—")]+[(v, tr(v)) for v in choices], any_value=False)+reason,
                                    job["id"]+"/"+key)
                reports += "</div>"
    return content + section("Inspector", reports or "<p>"+empty+"</p>")

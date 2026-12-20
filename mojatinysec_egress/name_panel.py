# SPDX-License-Identifier: MIT
"""Name evidence stays in the authorized page, including exact filters."""

import base64
import hashlib

from mojatinysec_console import clock, esc, pill

from . import baseline

SCRIPT = """(()=>{
const root=document.querySelector('#flow-names');
const fields=[...root.querySelectorAll('input,select')];
root.addEventListener('input',()=>{
let count=0;
for(const row of root.querySelectorAll('article')){
row.hidden=!fields.every(f=>!f.value||row.dataset[f.name]===f.value.trim().toLowerCase());
if(!row.hidden)count+=Number(row.dataset.count);
}
root.querySelector('output').textContent=count;
});
})();"""
HASH = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
CSS = """<style>
#flow-names .flow-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr));gap:12px}
#flow-names article{border:1px solid var(--edge);border-radius:14px;padding:16px;min-width:0}
#flow-names article[hidden]{display:none}
#flow-names .flow-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
#flow-names .flow-title{display:block;font-size:1.13rem;margin:14px 0 4px}
#flow-names .flow-note{border-left:3px solid var(--mint);padding-left:12px}
#flow-names input,#flow-names select{width:100%;min-width:0}
</style>"""


def explanation(row, rules, t):
    if row["revision"] < 0:
        return t("The observation spans a policy change.", "Il periodo comprende un cambio di profilo.")
    if row["status"] == "investigate":
        return t("Review reputation and network constraints.", "Controlla reputazione e vincoli di rete.")
    if row["status"] == "alert":
        return t("Matches an explicit alert.", "Corrisponde a un avviso esplicito.")
    if row["tls"] == "not_applicable":
        if row["protocol"] == "udp" and row["port"] == 123:
            return t("Consistent with NTP. Verify the client process.", "Compatibile con NTP. Verifica il programma client.")
        return t("Outside the selected TLS ports.", "Fuori dalle porte TLS selezionate.")
    if row["tls"] != "visible":
        return t("No usable TLS name.", "Nome TLS non verificabile.")
    if not row["process"] or row["workload"] == "-":
        return t("Process or account scope uncertain.", "Processo o ambito utente incerto.")
    rule = rules.get(row["selector"])
    if rule:
        if row["status"] == "expected":
            if rule["dns"] == "sni_only":
                return t("Exact process and SNI. DNS optional.", "Processo e SNI esatti. DNS facoltativo.")
            return t("Process, name and DNS match.", "Processo, nome e DNS corrispondono.")
        return t("Missing independent DNS confirmation.", "Manca la conferma DNS richiesta.")
    related = [r for r in rules.values() if r.get("sni") and r["workload"] == row["workload"]
               and r["method"] == row["method"]]
    if any(r["sni"] == row["sni"] and r["process"] != row["process"] for r in related):
        return t("Known name, different program.", "Nome noto, programma diverso.")
    if any(r["process"] == row["process"] and r["sni"] != row["sni"] for r in related):
        return t("Known program, different name.", "Programma noto, nome diverso.")
    return t("No exact expectation for this combination.", "Nessuna aspettativa per questa combinazione.")


def render(db, probe, where, params, total, t, tr, offset):
    where = f"""probe=? AND (legacy,instance,bucket,zone) IN
                (SELECT key,instance,bucket,zone FROM observations WHERE {where})"""
    args = [probe, *params]
    counts = db.execute(f"""SELECT coalesce(sum(count),0),coalesce(sum(count*(process!='')),0),
                      coalesce(sum(count*(dns='matched')),0),coalesce(sum(count*(tls='visible')),0),
                      coalesce(sum(count*(tls NOT IN ('disabled','unsupported','not_applicable'))),0)
                      FROM connections WHERE {where}""", args).fetchone()
    if not counts[0]:
        return ""
    rows = db.execute(f"""SELECT * FROM connections WHERE {where} ORDER BY
                      (status IN ('investigate','alert')) DESC,(status='review') DESC,last DESC,evidence
                      LIMIT 51 OFFSET ?""", [*args, offset]).fetchall()
    title = t("Who connected where?", "Chi si è connesso e dove?")
    content = CSS + f'<section id="flow-names" class="out-panel"><h2>{title}</h2>'
    content += (f'<p>{t("Executable", "Eseguibile")} · {counts[1]}/{counts[0]}　'
                + f'DNS · {counts[2]}/{counts[0]}　SNI · {counts[3]}/{counts[4]}　'
                + t("Without detail", "Senza dettaglio")+f' · {max(0,total-counts[0])}</p>')
    content += '<details><summary>'+t("How to read this", "Come leggere le evidenze")+"</summary><p>"+t(
        "An opening is an attempt. SNI is the requested TLS name. DNS can be shared. The executable is the observed socket holder. A matching name cannot clear an IP warning. SNI coverage excludes disabled and unsupported flows.",
        "Ogni apertura è un tentativo. SNI indica il nome richiesto in TLS. Il DNS può essere condiviso. L’eseguibile è il titolare osservato del socket. Un nome atteso non cancella gli avvisi IP. La copertura SNI esclude flussi disattivati e non supportati.")+"</p></details>"
    content += "<details><summary>"+t("Exact filters on this page", "Filtri esatti su questa pagina")+'</summary><div class=out-inputs>'
    for field, label in (("process", t("Process", "Processo")), ("sni", "SNI"), ("query", "DNS")):
        content += f'<label>{label}<input name="{field}" autocomplete="off"></label>'
    for field, label in (("method", t("Owner", "Origine")), ("login", "SSH"), ("mux", "tmux"),
                         ("scope", t("DNS scope", "Ambito DNS")), ("status", t("Assessment", "Valutazione"))):
        content += f'<label>{label}<select name="{field}"><option value="">—</option>'
        for v in sorted({r[field] for r in rows[:50]} - {""}):
            content += f'<option value="{esc(v)}">{tr(v)}</option>'
        content += "</select></label>"
    content += '</div></details><p>'+t("Attempts shown", "Tentativi mostrati")+f' · <output>{sum(r["count"] for r in rows[:50])}</output>'
    if len(rows) > 50:
        content += " · "+t("First 50 rows on this page", "Prime 50 righe in questa pagina")
    content += '</p><div class="flow-grid">'
    versions = {n: baseline.active(db, probe, n)[1] for n in {r["revision"] for r in rows} if n >= 0}
    for r in rows[:50]:
        attrs = " ".join(f'data-{k}="{esc(str(r[k]).lower())}"' for k in (
            "process", "sni", "query", "status", "scope", "method", "login", "mux", "count"))
        tone = "ok" if r["status"] == "expected" else "warn" if r["status"] != "no_baseline" else ""
        content += (f'<article {attrs}><div class="flow-head"><strong>{esc(r["process"]) or tr("unknown")}</strong>'
                    + pill(tr(r["status"]), tone) + "</div>"
                    + f'<small>{esc(r["workload"])} · {tr(r["method"])}</small>'
                    + '<strong class="flow-title">'+(esc(r["sni"]) or tr(r["tls"]))+"</strong>"
                    + f'<code>{esc(r["ip"])} · {r["protocol"]}/{r["port"]}</code>'
                    + '<p class="flow-note">'+explanation(r, versions.get(r["revision"], {}), t)
                    + "<br>TLS · "+tr(r["tls"])+"<br>DNS · "+tr(r["dns"])+" · "+tr(r["scope"])+"</p>"
                    + f'<small>{clock(r["last"])} UTC · ×{r["count"]} · r{r["revision"]}</small>'
                    + "<details><summary>"+t("Evidence", "Evidenze")+"</summary>"
                    + f'<p>{clock(r["first"])} → {clock(r["last"])} UTC</p>'
                    + f'<p>DNS · {esc(r["query"]) or "—"} · {r["candidates"]} · TTL min {r["ttl"]} s</p>'
                    + "<p>SSH · "+tr(r["login"] or "unknown")+" · tmux · "+tr(r["mux"] or "unknown")+"</p>"
                    + "<p>"+t("Reputation", "Reputazione")+" · "+tr(r["risk"])+"</p>"
                    + f'<code>{esc(r["evidence"])}</code></details></article>')
    return content + f"</div></section><script>{SCRIPT}</script>"

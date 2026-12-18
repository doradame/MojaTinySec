# SPDX-License-Identifier: MIT
"""Bounded local correlation for authorized Inspector viewers."""

import json
import sqlite3
import time
from urllib.parse import urlencode

from mojatinysec_console import clock, esc
from mojatinysec_coordinator import database

LABELS = {
    "reputation": ("Flagged network", "Rete segnalata"),
    "private_only": ("Private-only conflict", "Vincolo di rete privata"),
    "alert": ("Policy alert", "Avviso della policy"),
    "review": ("Changed dependency", "Dipendenza cambiata"),
    "new_destination": ("First observed destination", "Prima osservazione della destinazione"),
}


def panel(desk, actor, probe, stamp, now, it):
    allowed = desk.authorized(actor)
    if probe not in allowed or type(stamp) is not int or not now-35*86400 <= stamp <= now:
        return ""

    def t(en, italian):
        return italian if it else en

    try:
        with database(desk.server.path) as fleet:
            fleet.execute("PRAGMA busy_timeout=35")
            active = allowed & {r[0] for r in fleet.execute("SELECT name FROM probes WHERE revoked=0")}
        if probe not in active:
            return ""
        view = None
        if getattr(desk.server, "integrations", None):
            from mojatinysec_integrations import View

            view = View(desk.server.integrations, actor, now, "it" if it else "en")
        start, end = stamp-900, min(now, stamp+900)
        with desk.store.db(write=False) as db:
            limit = time.monotonic()+.1
            db.set_progress_handler(lambda: int(time.monotonic() > limit), 1000)
            db.execute("BEGIN")
            report = desk.store.coverage(db, probe, start, end)
            rows = db.execute("""SELECT id,key,kind,first,context FROM alerts
                              WHERE probe=? AND first BETWEEN ? AND ?
                              AND kind IN ('reputation','private_only','alert','review','new_destination')
                              ORDER BY CASE kind WHEN 'reputation' THEN 0 WHEN 'new_destination' THEN 2 ELSE 1 END,
                              first DESC LIMIT 25""", (probe, start, end)).fetchall()
            url = urlencode({"view": "egress", "probe": probe, "lang": "it" if it else "en", "days": 30})
            body = ('<h3><a href="/?'+esc(url)+'">'+t("Nearby outbound alerts", "Avvisi in uscita vicini nel tempo")
                    +"</a></h3><p>"+clock(start)+" → "+clock(end)+" UTC</p>")
            if end < stamp+900 or report["state"] != "recent" or report["uncovered"] > 90:
                body += "<p>"+t("Incomplete observation window.", "Finestra di osservazione incompleta.")+"</p>"
            if not rows:
                return body+"<p>"+t("No matching alerts recorded.", "Nessun avviso corrispondente registrato.")+"</p>"
            seen = set()
            for row in rows:
                if row["key"] in seen:
                    continue
                if len(seen) == 5:
                    break
                seen.add(row["key"])
                data = json.loads(row["context"])
                text = f'{data["workload"]} → {data["ip"]} · {data["protocol"]}/{data["port"]}'
                body += (f'<p>#{int(row["id"])} · '+clock(row["first"])+" UTC · "
                         + t(*LABELS[row["kind"]])+" · "+esc(text)+"</p>")
                if view:
                    body += view.badge(data["ip"], probe)
                if len(active) > 1 and data["method"] != "unknown":
                    # Positive sightings only. Absence of rows says nothing about reachability or versions.
                    slots = ",".join("?" for _ in active)
                    count = db.execute(f"""SELECT count(DISTINCT probe) FROM observations
                                     WHERE probe IN ({slots}) AND probe!=? AND key=? AND first>=? AND last<=?""",
                                       (*active, probe, row["key"], start, end)).fetchone()[0]
                    if count:
                        body += "<p>"+t("Other visible probes with the same flow", "Altre sonde visibili con lo stesso flusso")
                        body += f" · {count}</p>"
            if len(seen) == 5 or len(rows) == 25:
                body += "<p>"+t("Showing a selection.", "Vista parziale.")+"</p>"
            return body+"<p>"+t("Binding ownership and the flow initiator may differ.",
                                 "La porta e il flusso possono appartenere a servizi diversi.")+"</p>"
    except (OSError, sqlite3.Error, TypeError, KeyError, ValueError, RecursionError, OverflowError):
        return "<p>"+t("Outbound evidence unavailable.", "Evidenze in uscita non disponibili.")+"</p>"

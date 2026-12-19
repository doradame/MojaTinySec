# SPDX-License-Identifier: MIT
"""Endpoint flow routes and optional current coordinator resolver hints."""

import importlib
import ipaddress
import json
import os
import re
import socket
import stat
import time
from functools import lru_cache
from pathlib import Path
from threading import Thread

from mojatinysec_console import clock, esc


class Resolver:
    def __init__(self):
        raw = os.getenv("FLEET_EGRESS_DOMAINS", "")
        self.names = raw.lower().split(",") if raw else []
        self.matches = {}
        if len(self.names) > 32 or any(len(name) > 253 or not re.fullmatch(
                r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", name) for name in self.names):
            self.names = []

    def start(self, stop):
        if self.names:
            Thread(target=self.run, args=(stop,), name="egress-dns", daemon=True).start()

    def run(self, stop):
        while not stop.is_set():
            matches = {}
            for name in self.names:
                if stop.is_set():
                    return
                try:
                    answers = socket.getaddrinfo(name+".", None, type=socket.SOCK_STREAM)
                except OSError:
                    continue
                stamp = int(time.time())
                for ip in sorted({row[4][0] for row in answers})[:32]:
                    if ipaddress.ip_address(ip).is_global:
                        matches.setdefault(ip, []).append((name, stamp))
            self.matches = matches
            stop.wait(300)

    def hint(self, ip, now, t):
        rows = [f"{esc(name)} · {clock(stamp)} UTC" for name, stamp in self.matches.get(ip, ())
                if 0 <= now-stamp <= 600]
        if not rows:
            return ""
        return ("<small>"+t("Possible domains · Fleet resolver", "Possibili domini · resolver Fleet")
                +"<br>"+"<br>".join(rows)+"</small>")


def origins(data, scope, store, now):
    try:
        configured = json.loads(os.getenv("FLEET_EGRESS_COUNTRIES") or "{}")
    except ValueError:
        configured = {}
    if not isinstance(configured, dict):
        configured = {}
    result = {name: configured[name] for name in scope if name in configured
              and isinstance(configured[name], str) and re.fullmatch("[A-Z]{2}", configured[name])}
    snapshot = store.integrations.current(now) if store.integrations else None
    for name, report in data.get("services", []):
        if name not in scope or name in result or now-report["sampled"] > 86400:
            continue
        found = set()
        for ip in report["addresses"]:
            if not ipaddress.ip_address(ip).is_global:
                continue
            code = store.data.lookup(ip, now)[0]
            if code == "-" and snapshot:
                code = (snapshot.lookup(ip) or {}).get("code", "-")
            if code != "-":
                found.add(code)
        if len(found) == 1:
            result[name] = found.pop()
    return result


@lru_cache(maxsize=3)
def asset(name):
    return Path(__file__).with_name(name).read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def world():
    return json.loads(asset("world.json"))


@lru_cache(maxsize=1)
def script_hash():
    import base64
    import hashlib

    return base64.b64encode(hashlib.sha256(asset("traffic.js").encode()).digest()).decode()


@lru_cache(maxsize=1)
def city_reader(path, mtime):
    maxminddb = importlib.import_module("maxminddb")

    reader = maxminddb.open_database(str(path))
    try:
        if reader.metadata().database_type != "DBIP-City-Lite":
            raise ValueError("unexpected City database")
    except Exception:
        reader.close()
        raise
    return reader


def location(reader, ip):
    if not reader:
        return None
    try:
        row = reader.get(ip) or {}
        coords = row["location"]
        lat, lon = float(coords["latitude"]), float(coords["longitude"])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180) or lat == lon == 0:
            return None
        name = row.get("city", {}).get("names", {}).get("en", "")
        code = row.get("country", {}).get("iso_code", "")
        # Same equirectangular projection as world.json. Keep precision for zoom.
        if not isinstance(name, str) or not name.isprintable():
            name = ""
        if not isinstance(code, str) or not re.fullmatch("[A-Z]{2}", code):
            code = ""
        return [round(540 + 3*lon, 4), round(261 - 3*lat, 4), name[:80], code]
    except Exception:  # MMDB errors are optional enrichment failures.
        return None


def geography(store, data, probes, endpoints, now):
    reader = None
    if path := os.getenv("FLEET_ENDPOINT_CITY"):
        try:
            file = Path(path)
            info = file.lstat()
            if stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022 and info.st_uid in (0, os.geteuid()):
                reader = city_reader(file, info.st_mtime_ns)
        except Exception:
            pass
    hubs = {}
    for name, report in data.get("services", []):
        if name not in probes or now-report["sampled"] > 86400:
            continue
        # The probe itself is the local node. Its inventory may include multiple
        # public interfaces. Do not claim a particular one originated a flow.
        for ip in sorted(report["addresses"], key=lambda a: (":" in a, a)):
            if (ipaddress.ip_address(ip).is_global and (place := location(reader, ip))
                    and (not probes[name] or probes[name] == place[3])):
                hubs[name] = place
                break
    networks = store.integrations.current(now) if store.integrations else None
    addresses = {}
    for row in endpoints:
        ip = row[2]
        if ip in addresses:
            continue
        info = (networks.lookup(ip) if networks else None) or {}
        addresses[ip] = [location(reader, ip), info.get("name", ""), info.get("asn", 0), info.get("anycast", False)]
    return hubs, addresses


@lru_cache(maxsize=256)
def country_anchor(path):
    # Use the largest polygon in the existing map projection, ignoring distant islands.
    polygons = []
    for shape in path.split("M")[1:]:
        points = [(int(x), int(y)) for x, y in re.findall(r"(\d+),(\d+)", shape)]
        area = xsum = ysum = 0
        for (x, y), (a, b) in zip(points, points[1:]+points[:1], strict=True):
            cross = x*b-a*y
            area += cross
            xsum += (x+a)*cross
            ysum += (y+b)*cross
        if area:
            polygons.append((abs(area), xsum/(3*area), ysum/(3*area)))
    return max(polygons)[1:] if polygons else None


def limit_routes(rows, limit=2048):
    # A busy direction must not evict the other one from the response.
    if len(rows) <= limit:
        return rows
    directions = [[r for r in rows if r[1] == way] for way in ("in", "out")]
    reserve = min(limit//2, *(len(part) for part in directions))
    kept = [row for part in directions for row in part[:reserve]]
    rest = [row for part in directions for row in part[reserve:]]
    return kept + sorted(rest, key=lambda row: -row[5])[:limit-len(kept)]


@lru_cache(maxsize=2)
def land(it):
    return "".join(f'<path data-iso="{esc(code)}" data-name="{esc(italian if it else en)}" d="{esc(path)}"/>'
                   for code, en, italian, path in world())


def activity(store, scope, manage, data, now):
    """Only totals leave the manager for the timeline. No extra endpoint history."""
    from . import blocks, wire

    hour = now//3600*3600
    start = hour - (24*data["days"]-1)*3600
    params = (*sorted(scope), start, now)
    slots = ",".join("?" for _ in scope)
    where = f"probe IN ({slots}) AND bucket BETWEEN ? AND ?"
    bins = {}
    rules = []
    with store.db(write=False) as db:
        cutoff = time.monotonic()+1.25
        db.set_progress_handler(lambda: int(time.monotonic() > cutoff), 4000)
        db.execute("BEGIN")
        # No sample is different from a sample with no Internet traffic.
        for probe, bucket, samples, incomplete in db.execute(f"""
            SELECT probe,end/3600*3600,count(*),sum(received!=parts OR json_extract(quality,'$.lost')>0
                OR json_extract(quality,'$.excluded')>0 OR json_extract(quality,'$.partial')>0
                OR json_extract(quality,'$.evicted')>0)
            FROM windows WHERE probe IN ({slots}) AND end BETWEEN ? AND ? GROUP BY probe,end/3600""", params):
            bins[probe, bucket] = [None, 0, samples, incomplete, 0]
        for table, index in (("observations", 1), ("incoming", 0), ("ingress_peers", 0)):
            extra = " AND zone='internet'" if index else ""
            for probe, bucket, count in db.execute(
                    f"SELECT probe,bucket,sum(count) FROM {table} WHERE {where}{extra} GROUP BY probe,bucket", params):
                values = bins.setdefault((probe, bucket), [None, None, 0, 0, 0])
                values[index] = (values[index] or 0) + count
        latest = dict(db.execute(f"""SELECT probe,max(end) FROM windows WHERE probe IN ({slots})
                               AND end BETWEEN ? AND ? AND parts=received GROUP BY probe""", params))
        minutes = [list(row) for row in db.execute(f"""
            SELECT c.probe,c.end/60*60,sum(inbound),sum(outbound),count(*),
                   sum(json_extract(w.quality,'$.lost')>0 OR json_extract(w.quality,'$.excluded')>0
                       OR json_extract(w.quality,'$.partial')>0 OR json_extract(w.quality,'$.evicted')>0)
            FROM traffic_counts c JOIN windows w USING(probe,window)
            WHERE c.probe IN ({slots}) AND c.end BETWEEN ? AND ? AND w.received=w.parts
            GROUP BY c.probe,c.end/60""", (*sorted(scope), now//60*60-59*60, now))]
        reporting = dict(db.execute(f"""
            SELECT c.probe,max(c.end) FROM traffic_counts c JOIN windows w USING(probe,window)
            WHERE c.probe IN ({slots}) AND c.end BETWEEN ? AND ? AND c.inbound IS NOT NULL AND w.received=w.parts
            GROUP BY c.probe""", (*sorted(scope), now-7200, now)))
        for name in manage:
            requested, receipt = blocks.snapshot(db, name, now, manage[name])
            status = "unknown" if not receipt or not now-150 <= receipt[0] <= now else (
                "applied" if wire.digest(requested) == receipt[1] else "pending")
            rules.append([name, status, [r[1:] for r in requested]])
    for name, bucket, count in data.get("ban_totals", ()):
        if name in scope and bucket >= start:
            bins.setdefault((name, bucket), [None, None, 0, 0, 0])[4] = count
    return {"now": now, "hours": [[*key, *values] for key, values in bins.items()],
            "minutes": minutes, "latest": latest, "reporting": reporting, "rules": rules}


def timeline(t):
    return f"""
<section id="timeline" aria-labelledby="graph-title">
  <div class="plot-head">
    <h2 id="graph-title">{t("Traffic over time","Traffico nel tempo")}</h2>
    <div class="keys">
      <button data-series="0" aria-pressed="true">{t("Inbound","Ingressi")} <b></b></button>
      <button data-series="1" aria-pressed="true">{t("Outbound","Uscite")} <b></b></button>
      <button data-series="2" aria-pressed="true">{t("Local blocks","Blocchi locali")} <b></b></button>
    </div>
    <div class="seg">
      <button id="minute" aria-pressed="false">60 min</button>
      <button id="hourly" aria-pressed="true"></button>
    </div>
  </div>
  <div class="graph" tabindex="0" role="slider" aria-label="{t("Explore time","Esplora intervalli")}" aria-valuemin="0">
    <svg aria-hidden="true"></svg><output hidden></output>
  </div>
  <div class="plot-status"><span id="coverage"></span><span id="hint"></span>
    <button id="clear-span" hidden>{t("Reset map interval","Ripristina periodo mappa")} ×</button>
    <details id="flow-help">
      <summary>{t("Check coverage", "Verifica copertura")}</summary>
      <p>{t("A dash means no sample. Zero means no matching attempts. Amber marks loss, incomplete coverage or fewer than 55 samples per probe in a past hour. An attempt can fail.",
            "Il trattino indica un dato assente. Zero indica nessun tentativo corrispondente. L’ambra segnala perdite, copertura parziale o meno di 55 campioni per sonda in un’ora conclusa. Un tentativo può fallire.")}</p>
      <p>{t("The chart follows the probe selection. Search and protocol filter the map only. Route totals include all workloads. The label describes the latest observation.",
            "Il grafico segue la sonda selezionata. Ricerca e protocollo filtrano solo la mappa. I totali di rotta includono tutti i servizi. Il nome si riferisce all’ultima osservazione.")}</p>
      <p>{t("Hide IPs replaces addresses with labels for this tab. The map still receives the data. Other panels and exports can show addresses.",
            "Nascondi IP usa etichette in questa scheda del browser. La mappa riceve comunque i dati. Altri pannelli ed esportazioni possono mostrare gli indirizzi.")}</p>
      <div id="flow-samples"></div>
      <p>{t("For missing data check the observer, the reporting queue and Fleet sync. Inbound reporting is optional.",
            "Se mancano dati, verifica il servizio di osservazione, la coda e la sincronizzazione Fleet. Il monitoraggio degli ingressi è facoltativo.")}</p>
    </details>
  </div>
</section>"""


def flows(store, scope, now, days, span=None):
    since = (now//3600 - 24*days + 1)*3600
    slots = ",".join("?" for _ in scope)
    params = (*sorted(scope), *(span or (since, now)))
    where = f"probe IN ({slots}) AND bucket BETWEEN ? AND ?"
    with store.db(write=False) as db:
        end = time.monotonic()+1.25
        db.set_progress_handler(lambda: int(time.monotonic() > end), 4000)
        db.execute("BEGIN")
        # SQLite chooses the descriptive columns from a row with the newest
        # timestamp (single MAX). Counts include all workloads using the socket.
        records = db.execute(f"""SELECT probe,'out',ip,protocol,port,sum(count) AS volume,max(last),
                           country,workload,coalesce((SELECT process FROM executables e
                           WHERE e.probe=observations.probe AND e.instance=observations.instance),'')
                           FROM observations WHERE {where} AND zone='internet'
                           GROUP BY probe,ip,protocol,port ORDER BY volume DESC,probe,ip,protocol,port LIMIT 2049""",
                             params).fetchall()
        legacy = db.execute(f"""SELECT probe,country,sum(count) FROM incoming WHERE {where} AND count>0
                          GROUP BY probe,country ORDER BY 3 DESC LIMIT 4097""", params).fetchall()
        incoming = db.execute(f"""SELECT probe,'in',ip,protocol,port,sum(count) AS volume,max(last),
                           country,'','' FROM ingress_peers WHERE {where}
                           GROUP BY probe,ip,protocol,port ORDER BY volume DESC,probe,ip,protocol,port LIMIT 2049""",
                              params).fetchall()
    return [list(row) for row in records + incoming], [list(row) for row in legacy]


def overview(desk, data, actor, options, now):
    it = options["lang"] == "it"

    def t(en, italian):
        return italian if it else en

    scope = desk.authorized(actor) & {r["name"] for r in data["probes"] if not r["revoked"]}
    if not scope:
        return ""
    span = None
    if options.get("span"):
        first, last = map(int, options["span"].split("-"))
        if (now//3600-24*data["days"]+1)*3600 <= first <= last <= now:
            span = (first, last)
    rows, legacy = flows(desk.store, scope, now, data["days"], span)
    if len(legacy) > 4096:
        return "<section>"+t("Select a probe to display traffic.", "Seleziona una sonda per vedere il traffico.")+"</section>"
    hubs = origins(data, scope, desk.store, now)
    probes = {name: hubs.get(name, "") for name in sorted(scope)}
    manage = [name for name in probes if desk.can_write(actor, name, block=True)]
    truncated = len(rows) > 2048
    rows = limit_routes(rows)
    countries = {row[1] for row in legacy}
    anchors = {code: country_anchor(path) for code, _, _, path in world() if code in countries}
    locations, addresses = geography(desk.store, data, probes, rows, now)
    payload = esc(json.dumps({"probes": probes, "rows": rows, "days": data["days"], "legacy": legacy,
                              "anchors": anchors, "hubs": locations, "addresses": addresses, "truncated": truncated,
                              "manage": manage, "span": span,
                              "activity": activity(desk.store, scope, desk.enrollments(set(manage)), data, now)}, separators=(",", ":")))
    period = "24 h" if data["days"] == 1 else t("7 days", "7 giorni")
    if span:
        period = clock(span[0]) + " – " + clock(min(now, span[1]+3600))
    return f"""<style>{asset("traffic.css")}</style>{timeline(t)}
<section id="traffic-map" data-traffic="{payload}" aria-labelledby="traffic-title">
  <div class="flow-head">
    <div><h2 id="traffic-title">{t("Endpoint map","Mappa degli endpoint")}</h2>
    <p>{t("Internet flows", "Flussi Internet")} · {period} · {t("UTC hours", "ore UTC")}</p></div>
    <div class="flow-toggle" role="group" aria-label="{t("Direction","Direzione")}">
      <button data-dir="both" aria-pressed="true">{t("Both","Entrambi")}</button>
      <button data-dir="in" aria-pressed="false"><i></i>{t("Inbound","Ingresso")} <b></b></button>
      <button data-dir="out" aria-pressed="false"><i></i>{t("Outbound","Uscita")} <b></b></button>
    </div>
    <div class="flow-controls">
      <button id="flow-mask" aria-pressed="false" title="{t("Mask peer addresses on this map only. Data remains available in the browser.",
          "Nasconde gli indirizzi solo sulla mappa. I dati restano disponibili nel browser.")}">{t("Hide IPs","Nascondi IP")}</button>
      <select id="flow-probe" aria-label="{t("Map probe","Sonda sulla mappa")}"></select>
      <select id="flow-protocol" aria-label="{t("Protocol","Protocollo")}">
        <option value="">TCP + UDP</option><option value="tcp">TCP</option><option value="udp">UDP</option>
      </select>
      <select id="flow-limit" aria-label="{t("Routes shown","Rotte visibili")}">
        <option value="10">{t("Top 10","Primi 10")}</option><option value="25">{t("Top 25","Primi 25")}</option>
        <option value="0">{t("Up to 150","Fino a 150")}</option>
      </select>
    </div>
  </div>
  <div class="flow-key" hidden>
    <label><input id="flow-aggregates" type="checkbox" checked>
    <b>{t("Country totals","Totali per paese")}</b></label>
    <span>{t("Dashed arrows show inbound flows without a source IP.", "Frecce tratteggiate per gli ingressi senza IP sorgente.")}</span>
  </div>
  <div class="flow-grid">
    <div class="flow-stage" tabindex="0" role="group" aria-label="{t("Map, use arrows and plus or minus","Mappa, usa le frecce e i tasti più o meno")}">
      <svg class="flow-world" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" viewBox="0 0 1080 445">
        <g class="flow-land">{land(it)}</g><g class="flow-lines"></g><g class="flow-labels"></g>
      </svg>
      <div class="flow-zoom">
        <button data-zoom="in" aria-label="{t("Zoom in","Ingrandisci")}">+</button>
        <button data-zoom="out" aria-label="{t("Zoom out","Riduci")}">−</button>
        <button data-zoom="reset" title="{t("Fit world","Mostra il mondo")}" aria-label="{t("Fit world","Mostra il mondo")}">1×</button>
        <button data-fit title="{t("Fit routes","Inquadra rotte")}" aria-label="{t("Fit routes","Inquadra rotte")}">◎</button>
        <button data-motion title="{t("Toggle motion","Attiva o sospendi movimento")}" aria-label="{t("Route animation","Animazione rotte")}">Ⅱ</button>
      </div>
      <button class="flow-expand" aria-label="{t("Expand map","Espandi mappa")}" title="{t("Expand map","Espandi mappa")}">↗</button>
      <div class="flow-tip" hidden></div>
      <div class="flow-empty" hidden></div>
      <small class="flow-credit">Natural Earth</small>
    </div>
    <div class="flow-side">
      <input id="flow-search" type="search" maxlength="60" aria-label="{t("Search endpoints","Cerca endpoint")}"
             placeholder="{t("IP, port, city, country, ASN, process","IP, porta, città, paese, ASN, processo")}">
      <div class="flow-detail" hidden></div>
      <div class="flow-cols"><span>Endpoint</span><span>{t("Flows","Flussi")}</span></div>
      <div class="flow-list"></div>
    </div>
  </div>
  <div class="flow-meta"><p class="flow-foot" aria-live="polite"></p>
    <a class="term" href="https://db-ip.com/" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a></div>
  <details class="flow-legacy" hidden><summary></summary><div></div></details>
  <noscript>{t("Enable JavaScript to explore routes.", "Abilita JavaScript per esplorare le rotte.")}</noscript>
</section><script>{asset("traffic.js")}</script>"""

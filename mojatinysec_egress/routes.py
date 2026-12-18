# SPDX-License-Identifier: MIT
"""Country-level flow routes and optional current coordinator resolver hints."""

import ipaddress
import json
import math
import os
import re
import socket
import time
from functools import lru_cache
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


@lru_cache(maxsize=256)
def anchor(path):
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


def arcs(world, countries, origins, outgoing, incoming, t):
    centers = {code: anchor(path) for code, _, _, path in world}
    routes = []
    hubs = set()
    for rows, inbound in ((outgoing, False), (incoming, True)):
        color = "#ffb36b" if inbound else "#69e7ff"
        label = t("Inbound", "Ingresso") if inbound else t("Outbound", "Uscita")
        drawn = 0
        for probe, country, count in rows:
            home = origins.get(probe)
            if not centers.get(home) or not centers.get(country):
                continue
            source, dest = (country, home) if inbound else (home, country)
            x, y = centers[source]
            a, b = centers[dest]
            hubs.add(centers[home])
            dx, dy = a-x, b-y
            distance = math.hypot(dx, dy)
            bend = min(0.32, 110/max(distance, 1))
            cx, cy = (x+a)/2+dy*bend, (y+b)/2-dx*bend
            curve = f"M{x:.1f},{y:.1f} Q{cx:.1f},{cy:.1f} {a:.1f},{b:.1f}"
            mx, my = (x+2*cx+a)/4, (y+2*cy+b)/4
            if distance < 1:
                side = -1 if inbound else 1
                curve = f"M{x:.1f},{y:.1f} c{side*35},-34 {side*35},24 0,0"
                mx, my, dx, dy = x+side*26.25, y-3.75, 0, 1
            angle = math.degrees(math.atan2(dy, dx))
            title = esc(f"{probe} · {label} · {countries[source]} → {countries[dest]} · {count}")
            width = min(4, 1+math.log10(count))
            routes.append(f'<g class="flow-route" fill="{color}"><title>{title}</title>'
                          f'<path d="{curve}" fill="none" stroke="{color}" stroke-width="{width:.1f}" opacity=".82"/>'
                          f'<path transform="translate({mx:.1f} {my:.1f}) rotate({angle:.1f})" d="M6,0 -5,-4 -3,0 -5,4Z"/></g>')
            drawn += 1
            if drawn >= 24:
                break
    dots = [f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="white" stroke="#092124"/>' for x, y in sorted(hubs)]
    return "".join(routes+dots)

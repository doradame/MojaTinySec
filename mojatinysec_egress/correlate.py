# SPDX-License-Identifier: MIT
"""Bounded, host-local join. Only the conntrack observer supplies opening counts."""

import ipaddress
import json
import socket
import time
from collections import deque

from . import names, sensor, wire
from .owners import UNKNOWN


class Correlator:
    def __init__(self, settings):
        self.opts = names.options(settings)
        self.reader = None
        self.retry = self.health = 0
        self.answers, self.queries, self.tls = {}, {}, {}
        self.waiting = deque()
        self.pending_queries = {}
        self.drops = 0
        self.reused = {}
        self.uncertain_until = 0
        self.openings = {}
        self.resolvers = {}
        self.counters = {"tuple_reuse": 0, "lost": 0, "timeouts": 0, "ambiguous": 0, "observed": 0}

    def event(self, data, now, host):
        if data[0] == "health":
            names.require(wire.number(data[1], 0, 2**32))
            self.drops += data[1]
            self.health = now
            return
        kind, raw, stamp, *args = data
        key = tuple(raw)
        names.require(len(key) == 5 and key[0] in ("tcp", "udp") and key[1] in host
                      and wire.number(key[2], 1, 65535) and wire.number(key[4], 1, 65535)
                      and str(ipaddress.ip_address(key[3])) == key[3] and now-6 <= stamp <= now)
        if kind == "tls":
            state, value = args
            names.require(self.opts.get("tls") and key[0] == "tcp" and key[4] in self.opts["ports"]
                          and state in ("visible", "absent", "outer_only", "malformed")
                          and (state == "visible" and names.domain(value) == value or state != "visible" and value == ""))
            if names.hidden(value, self.opts["exclude"]):
                state, value = "redacted", ""
            names.require(len(self.tls) < 1024)
            entries = self.tls.setdefault(key, [])
            if len(entries) >= 4:
                self.reused[key] = now
                self.drops += 1
                return
            entries.append((stamp, state, value))
            return
        names.require(self.opts.get("dns") and key[4] == 53)
        ident, query, rr = args[0]
        names.require(wire.number(ident, 0, 65535) and rr in (1, 28) and names.domain(query) == query)
        q = key, ident, query, rr
        if kind == "query":
            names.require(len(self.queries) < 1024)
            self.queries[q] = stamp
            return
        names.require(kind == "answer" and len(args[1]) <= 32)
        asked = self.queries.pop(q, None)
        if asked is None or not 0 <= stamp-asked <= 5:
            return
        value = "" if names.hidden(query, self.opts["exclude"]) else query
        for ip, ttl in args[1]:
            names.require(str(ipaddress.ip_address(ip)) == ip and wire.number(ttl, 1, 3600))
            names.require(len(self.answers) < 1024 or ip in self.answers)
            entries = self.answers.setdefault(ip, deque(maxlen=32))
            entries.append((value, stamp, stamp+min(ttl, self.opts.get("ttl", 300)), key, asked))

    def drain(self, owners):
        now = time.monotonic()
        host = owners.namespaces[owners.host][1]
        self.reused = {k: t for k, t in self.reused.items() if now-t < 10}
        for table in (self.queries, self.pending_queries):
            for key, value in list(table.items()):
                if now-(value if table is self.queries else value[0]) > 12:
                    del table[key]
        self.resolvers = {k: v for k, v in self.resolvers.items() if k in self.pending_queries}
        for ip, rows in list(self.answers.items()):
            if all(row[2] < now-12 for row in rows):
                del self.answers[ip]
        for key, entries in list(self.tls.items()):
            if entries[-1][0] < now-8:
                del self.tls[key]
        if not (self.opts.get("tls") or self.opts.get("dns")):
            return
        try:
            if self.reader is None and now >= self.retry:
                self.retry = now+5
                self.reader = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                self.reader.setblocking(False)
                self.reader.connect(sensor.PATH)
                self.reader.send(wire.encode({k: v for k, v in self.opts.items() if k in ("ports", "dns", "tls")}))
            if self.reader:
                for _ in range(512):
                    try:
                        raw = self.reader.recv(4096)
                    except BlockingIOError:
                        break
                    if not raw:
                        raise ConnectionError
                    try:
                        self.event(json.loads(raw), now, host)
                    except (ValueError, KeyError, TypeError, RecursionError, IndexError, OverflowError):
                        self.drops += 1
        except OSError:
            if self.reader:
                self.reader.close()
            self.reader = None
        if now-self.health > 4:
            self.drops += 1

    def dns(self, ip, opened, owner, sni, holder=None):
        empty = ("unknown", "", 0, 0)
        if not self.opts.get("dns"):
            return ("disabled", *empty)
        valid = {}
        state = "missing"
        for value, stamp, expiry, key, asked in self.answers.get(ip, ()):
            if stamp > opened:
                continue
            if expiry <= opened:
                state = "expired"
                continue
            if not value:
                state = "redacted"
                continue
            seen, source = self.pending_queries.get(key, (0, UNKNOWN))
            direct = (source == owner and owner != UNKNOWN and abs(seen-asked) < 0.25
                      and source[2] != "user_session" and key not in self.reused)
            scope = "workload" if direct else "host"
            if (holder and self.resolvers.get(key) == holder and source == owner and owner != UNKNOWN
                    and abs(seen-asked) < 0.25 and key not in self.reused):
                scope = "process"
            if value in valid and valid[value][0] != scope:
                scope = "host"
            valid[value] = scope, max(1, int(expiry-opened))
        if not valid:
            return state, *empty
        if sni in valid:
            value, state = sni, "matched"
        elif len(valid) == 1:
            value, state = next(iter(valid)), "different" if sni else "candidate"
        else:
            return "ambiguous", "host", "", len(valid), min(v[1] for v in valid.values())
        scope, ttl = valid[value]
        return state, scope, value, len(valid), ttl

    def add(self, window, row, key, owner, process, context, times, host, holder=None):
        first, last, count, stamp = times
        opened = stamp/1e9
        if count != 1 or key in self.openings or key in self.pending_queries or (key in self.tls and len(self.tls[key]) > 1):
            if len(self.reused) >= 1024:
                self.drops += 1
                return
            self.reused[key] = opened
        if key[4] == 53 and count == 1 and len(self.pending_queries) < 1024:
            self.pending_queries[key] = opened, owner
            self.resolvers[key] = holder
        if not self.opts.get("send") or row is None:
            return
        if len(self.waiting) >= 1024:
            self.drops += count
            return
        self.openings[key] = opened
        self.waiting.append((opened, window, row, key, owner, process, context, first, last, count, host, holder))

    def finish(self, now):
        while self.waiting and self.waiting[0][0]+5 <= now:
            opened, window, row, key, owner, process, context, first, last, count, host, holder = self.waiting.popleft()
            if self.openings.get(key) == opened:
                self.openings.pop(key, None)
            state, sni = "disabled", ""
            if self.opts.get("tls"):
                if not host or key[0] == "udp" and key[4] in self.opts["ports"]:
                    state = "unsupported"
                elif key[0] != "tcp" or key[4] not in self.opts["ports"]:
                    state = "not_applicable"
                else:
                    hits = [e for e in self.tls.get(key, ()) if abs(opened-e[0]) <= 0.25]
                    if count != 1 or len(hits) > 1 or key in self.reused or opened <= self.uncertain_until:
                        state = "ambiguous"
                    elif hits:
                        _, state, sni = hits[0]
                    else:
                        state = "not_observed"
            self.counters["observed"] += count
            self.counters["timeouts"] += count if state == "not_observed" else 0
            self.counters["ambiguous"] += count if state == "ambiguous" else 0
            dns = self.dns(key[3], opened, owner, sni, holder) if host else ("disabled", "unknown", "", 0, 0)
            window.details.add(row, first, last, count, (owner[2], owner[0], process, *context, state, sni, *dns))

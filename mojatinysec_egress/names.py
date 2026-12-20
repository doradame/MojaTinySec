# SPDX-License-Identifier: MIT
"""Optional per-opening facts. No source tuple or local account identifier crosses the wire."""

import ipaddress
import re
from collections import Counter

from . import wire

TLS = ("visible", "absent", "outer_only", "not_observed", "malformed", "unsupported",
       "disabled", "not_applicable", "redacted", "ambiguous")
DNS = ("matched", "candidate", "ambiguous", "expired", "missing", "disabled", "different", "redacted")
USERS = ("user_session", "user_service")
HIDDEN = ("localhost", "local", "internal", "home.arpa", "localdomain", "lan", "in-addr.arpa", "ip6.arpa")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def require(ok):
    if not ok:
        raise ValueError("invalid connection evidence")


def domain(value, *, suffix=False):
    require(isinstance(value, str) and value.isascii())
    value = value.removesuffix(".").lower()
    require(0 < len(value) <= 253 and (suffix or "." in value))
    for label in value.split("."):
        require(LABEL.fullmatch(label))
        if label.startswith("xn--"):
            require(label.encode().decode("idna").encode("idna").decode() == label)
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("address in place of domain")


def hidden(value, exclude=HIDDEN):
    return any(value == d or value.endswith("."+d) for d in exclude)


def options(settings):
    opts = settings.get("flow_names", {})
    require(isinstance(opts, dict) and set(opts) <= {"dns", "tls", "send", "exclude", "ttl", "ports"})
    for flag in ("dns", "tls", "send"):
        require(type(opts.get(flag, False)) is bool)
    ports = opts.get("ports", [443])
    require(isinstance(ports, list) and 1 <= len(ports) <= 8 and
            all(wire.number(p, 1, 65535) and p != 53 for p in ports))
    exclude = opts.get("exclude", [])
    require(isinstance(exclude, list) and len(exclude) <= 64 and wire.number(opts.get("ttl", 300), 1, 3600))
    return dict(opts, ports=ports, exclude=HIDDEN+tuple(domain(x, suffix=True) for x in exclude))


def check(batch):
    details = batch["names"]
    require(batch["v"] == 2 and isinstance(details, list) and 1 <= len(details) <= 64)
    remaining = [row[9] for row in batch["rows"]]
    seen = set()
    for entry in details:
        require(isinstance(entry, list) and len(entry) == 16)
        index, first, last, count, kind, alias, process, login, mux, tls, sni, dns, scope, query, candidates, ttl = entry
        require(wire.number(index, 0, len(remaining)-1) and wire.number(count, 1, remaining[index]))
        row = batch["rows"][index]
        remaining[index] -= count
        require(wire.number(first, row[7], row[8]) and wire.number(last, first, row[8])
                and all(isinstance(s, str) for s in entry[4:14]) and (not process or wire.PROCESS.fullmatch(process))
                and login in ("", "ssh_ancestor", "ssh_session") and mux in ("", "tmux_ancestor"))
        if kind in USERS:
            require(row[2] == "unknown" and (alias == "-" or wire.NAME.fullmatch(alias) and alias != "unknown"))
        else:
            require(kind == row[2] and alias == row[0] and not login and not mux
                    and process == (row[10] if len(row) == 11 else ""))
        require(tls in TLS and (tls == "visible") == bool(sni) and
                (row[3] == "tcp" or tls in ("disabled", "not_applicable", "unsupported")))
        for value in (sni, query):
            require(not value or domain(value) == value and not hidden(value))
        require(scope != "process" or bool(process) and kind != "unknown")
        require(dns in DNS and scope in ("host", "namespace", "workload", "process", "unknown")
                and wire.number(candidates, 0, 64) and wire.number(ttl, 0, 3600))
        if dns in ("matched", "candidate", "different", "ambiguous"):
            require(candidates and ttl and scope != "unknown")
            if dns == "ambiguous":
                require(candidates > 1 and not query)
            else:
                require(query and ((dns == "matched" and query == sni)
                        or (dns == "candidate" and not sni and candidates == 1)
                        or (dns == "different" and sni and query != sni and candidates == 1)))
        else:
            require(not query and not candidates and not ttl and scope == "unknown")
        key = (index, *entry[4:-1])
        require(key not in seen)
        seen.add(key)


class Details:
    def __init__(self):
        self.items = {}

    def add(self, key, first, last, count, facts):
        k = (key, *facts[:-1])
        if len(self.items) >= 512 and k not in self.items:
            return
        item = self.items.setdefault(k, [first, last, 0, facts[-1]])
        item[:] = min(first, item[0]), max(last, item[1]), item[2]+count, min(facts[-1], item[3])

    def attach(self, batches):
        # Base rows are authoritative. Detailed counts partition them, including after sampling.
        for batch in batches:
            rows = {tuple(r[:7]): i for i, r in enumerate(batch["rows"])}
            slots = Counter({i: r[9] for i, r in enumerate(batch["rows"])})
            room = wire.MAX_BYTES-len(wire.encode(batch))-32
            chosen = []
            for (key, *facts), (first, last, count, ttl) in sorted(self.items.items(), key=lambda p: p[1][2]):
                if key not in rows:
                    continue
                i = rows[key]
                if count > slots[i] or first < batch["rows"][i][7] or last > batch["rows"][i][8]:
                    continue
                entry = [i, first, last, count, *facts, ttl]
                size = len(wire.encode(entry))+1
                if size <= room:
                    chosen.append(entry)
                    slots[i] -= count
                    room -= size
                    if len(chosen) == 64:
                        break
            if chosen:
                batch.update(v=2, names=chosen)

# SPDX-License-Identifier: MIT
"""Read-only, bounded rule inventory. This module never executes rules from a report."""

import json
import re
from functools import lru_cache
from pathlib import Path

from mojatinysec_fleet import name, signal_receipt

MAX_RULES = 128
MAX_BYTES = 128 * 1024
PAGE = 12 * 1024
REFRESH = 300
STALE = 3 * REFRESH
DIGEST = re.compile("[0-9a-f]{64}")
FIELDS = ("paths", "prefixes", "methods", "statuses", "event", "hits", "window_seconds", "ban_seconds", "distinct_paths")
SCHEMA = """CREATE TABLE IF NOT EXISTS rule_inventory (
    probe TEXT PRIMARY KEY, sampled INTEGER NOT NULL, revision TEXT NOT NULL, target TEXT NOT NULL, body TEXT NOT NULL)"""


def require(ok):
    if not ok:
        raise ValueError("invalid Fleet rule inventory")


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def identifiers(values):
    require(isinstance(values, list) and len(values) <= MAX_RULES)
    for value in values:
        name(value)
    require(len(values) == len(set(values)))


def validate(key, row):
    require(isinstance(row, dict) and len(encode({key: row})) <= PAGE)
    if key == "@":
        require(set(row) == {"order", "sources", "mode", "trial"})
        identifiers(row["order"])
        require(row["mode"] in ("observe", "enforce") and type(row["trial"]) is bool)
        require(isinstance(row["sources"], dict))
        identifiers(list(row["sources"]))
        for src in row["sources"].values():
            require(src in ("direct", "proxied"))
        return
    name(key)
    require(set(row) == {*FIELDS, "sources", "vote"})
    identifiers(row["sources"])
    identifiers(row["methods"])
    if row["event"] is not None:
        name(row["event"])
    for field in ("paths", "prefixes"):
        require(isinstance(row[field], list))
        for path in row[field]:
            require(isinstance(path, str) and path.startswith("/") and len(path) <= 1024
                    and path.isprintable() and "?" not in path and "#" not in path)
    require(isinstance(row["statuses"], list)
            and all(type(v) is int and 100 <= v <= 599 for v in row["statuses"]))
    require(any(row[f] for f in ("paths", "prefixes", "statuses", "event")))
    for field in ("vote", "distinct_paths"):
        require(type(row[field]) is bool)
    for field, top in (("hits", 100), ("window_seconds", 3600), ("ban_seconds", 604800)):
        require(type(row[field]) is int and 1 <= row[field] <= top)
    if row["distinct_paths"]:
        require(not row["prefixes"] and 2 <= row["hits"] <= len(set(row["paths"])))


def complete(doc):
    require("@" in doc and set(doc) == {"@", *doc["@"]["order"]})
    sources = doc["@"]["sources"]
    for key in doc["@"]["order"]:
        row = doc[key]
        require(set(row["sources"]) <= sources.keys())
        if row["vote"]:
            require(any(sources[s] == "direct" for s in row["sources"] or sources))


def definitions(config, trial):
    sources = {s.name: s.ingress for s in config.sources}
    doc = {"@": {"mode": config.mode, "trial": bool(trial), "sources": sources, "order": [r.name for r in config.rules]}}
    for r in config.rules:
        doc[r.name] = {"paths": sorted(set(r.paths)), "prefixes": sorted(set(r.prefixes)),
                       "methods": sorted(set(r.methods)), "statuses": sorted(set(r.statuses)), "event": r.event,
                       "hits": r.hits, "window_seconds": r.window, "ban_seconds": r.duration,
                       "distinct_paths": r.distinct_paths, "sources": sorted(set(r.sources)),
                       "vote": r.name in config.fleet_rules and any(sources[s] == "direct" for s in r.sources or sources)}
    require(len(encode(doc)) <= MAX_BYTES)
    for key, row in doc.items():
        validate(key, row)
    complete(doc)
    return doc


class Inventory(dict):
    """Only summary fields are JSON-visible to legacy peers."""

    def __init__(self, summary, config, trial):
        super().__init__(summary)
        self.doc = definitions(config, trial)
        self.revision = signal_receipt(self.doc)
        self.hashes = {k: signal_receipt(v) for k, v in self.doc.items()}
        self.remote = None
        self.refresh = 0.0

    def delta(self, now):
        if now < self.refresh:
            return None
        changes = {}
        base = ""
        if self.remote:
            base, hashes, sizes = self.remote
            # Free room before growing the next snapshot, even across page boundaries.
            keys = sorted(self.doc, key=lambda k: len(encode(self.doc[k])) - sizes.get(k, 0))
            for key in sorted(hashes.keys() - self.doc.keys()) + keys:
                if hashes.get(key) == self.hashes.get(key):
                    continue
                candidate = {**changes, key: self.doc.get(key)}
                if len(encode(candidate)) > PAGE:
                    break
                changes = candidate
        return {"base": base, "target": self.revision, "changes": changes}

    def accept(self, reply, now):
        require(isinstance(reply, dict) and set(reply) == {"revision", "hashes", "sizes"})
        current = reply["revision"]
        hashes = reply["hashes"]
        require(isinstance(current, str) and DIGEST.fullmatch(current))
        require(isinstance(hashes, dict) and len(hashes) <= MAX_RULES + 1)
        sizes = reply["sizes"]
        require(isinstance(sizes, dict) and sizes.keys() == hashes.keys())
        require(all(type(n) is int and 0 < n <= PAGE for n in sizes.values()) and sum(sizes.values()) <= MAX_BYTES)
        for key, value in hashes.items():
            if key != "@":
                name(key)
            require(isinstance(value, str) and DIGEST.fullmatch(value))
        if current == self.revision:
            self.refresh = now + REFRESH
            self.remote = None
        else:
            require(hashes or current == signal_receipt({}))
            self.remote = (current, hashes, sizes)


def acknowledgement(current, doc):
    return {"revision": current, "hashes": {k: signal_receipt(v) for k, v in doc.items()},
            "sizes": {k: len(encode(v)) for k, v in doc.items()}}


def receive(db, probe, delta, now):
    """Compare-and-set with bounded, resumable updates. Partial snapshots stay hidden."""
    require(isinstance(delta, dict) and set(delta) == {"base", "target", "changes"})
    base, target, changes = delta["base"], delta["target"], delta["changes"]
    require(isinstance(target, str) and DIGEST.fullmatch(target))
    require(isinstance(base, str) and (DIGEST.fullmatch(base) or base == ""))
    require(isinstance(changes, dict) and len(encode(changes)) <= PAGE and (base or not changes))
    old = db.execute("SELECT body FROM rule_inventory WHERE probe=?", (probe,)).fetchone()
    doc = json.loads(old[0]) if old else {}
    current = signal_receipt(doc)
    if base and base != current:
        return acknowledgement(current, doc)
    if base:
        for key, value in changes.items():
            if value is None:
                require(key in doc and key != "@")
                del doc[key]
            else:
                validate(key, value)
                doc[key] = value
        require(len(doc) <= MAX_RULES + 1 and len(encode(doc)) <= MAX_BYTES)
        current = signal_receipt(doc)
    if current == target:
        complete(doc)
    db.execute("INSERT OR REPLACE INTO rule_inventory VALUES (?,?,?,?,?)",
               (probe, now, current, target, encode(doc)))
    return acknowledgement(current, {} if current == target else doc)


def reports(db, allowed, now, *, only_rule=""):
    results = {}
    for probe in sorted(allowed):
        row = db.execute("SELECT sampled,revision,target,body FROM rule_inventory JOIN probes ON probe=name "
                         "WHERE probe=? AND revoked=0", (probe,)).fetchone()
        if row:
            stamp, current, target, body = row
            status = "stale" if not -30 <= now - stamp <= STALE else "pending" if current != target else "ready"
            doc = json.loads(body) if status == "ready" else None
            if doc and signal_receipt(doc) != current:
                status, doc = "invalid", None
            if only_rule and doc:
                # Bound cross-probe comparisons to one row. Preserve original order.
                doc = {"@": doc["@"], **({only_rule: doc[only_rule]} if only_rule in doc else {})}
            results[probe] = (status, stamp, doc)
    return results


@lru_cache(maxsize=1)
def catalogue():
    root = Path(__file__).resolve().parent
    example = root / "examples"
    # Keep public data with the module. The signed RC.2 verifier already
    # permits this directory. The private release receipts stay inaccessible.
    starter = root / "mojatinysec-starter-rules.json"
    other = root / "mojatinysec-fleet-probe-rules.json"
    if not starter.is_file() and (root / "mojatinysec.py").is_file():
        starter = example / "config.json"
        other = example / "fleet-probe-rules.json"
    initial = json.loads(starter.read_text())["rules"]
    optional = json.loads(other.read_text())
    defaults = {"paths": [], "prefixes": [], "methods": [], "statuses": [], "event": None, "hits": 1,
                    "window_seconds": 60, "ban_seconds": 900, "distinct_paths": False}
    catalog = {}
    for r in initial + optional:
        key = name(r["name"])
        require(key not in catalog)
        row = {k: sorted(v) if isinstance(v, list) else v for k, v in (defaults | r).items() if k in FIELDS}
        validate(key, dict(row, sources=[], vote=False))
        catalog[key] = (r in initial, row)
    return catalog

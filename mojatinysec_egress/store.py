# SPDX-License-Identifier: MIT
"""Side database for optional Egress summaries. Never writes to the ingress database."""

import json
import os
import sqlite3
import time
from contextlib import contextmanager

from . import baseline, nominal, trends, wire
from .enrich import Dataset

RETENTION = 35*86400
SCHEMA = """
CREATE TABLE IF NOT EXISTS receipts(
 probe TEXT,window TEXT,part INTEGER,received INTEGER,digest TEXT,
 PRIMARY KEY(probe,window,part));
CREATE INDEX IF NOT EXISTS received ON receipts(received);
CREATE INDEX IF NOT EXISTS probe_rate ON receipts(probe,received);
CREATE TABLE IF NOT EXISTS windows(
 probe TEXT,window TEXT,start INTEGER,end INTEGER,quality TEXT,parts INTEGER,received INTEGER,lag INTEGER,
 PRIMARY KEY(probe,window));
CREATE INDEX IF NOT EXISTS samples ON windows(probe,end);
CREATE INDEX IF NOT EXISTS expired ON windows(end);
CREATE TABLE IF NOT EXISTS traffic_counts(
 probe TEXT,window TEXT,end INTEGER,inbound INTEGER,outbound INTEGER,PRIMARY KEY(probe,window));
CREATE INDEX IF NOT EXISTS traffic_end ON traffic_counts(end);
CREATE TABLE IF NOT EXISTS executables(
 probe TEXT,instance TEXT,process TEXT,seen INTEGER,PRIMARY KEY(probe,instance));
CREATE INDEX IF NOT EXISTS exec_seen ON executables(seen);
CREATE TABLE IF NOT EXISTS incoming(
 probe TEXT,bucket INTEGER,country TEXT,count INTEGER,PRIMARY KEY(probe,bucket,country));
CREATE INDEX IF NOT EXISTS incoming_time ON incoming(bucket);
CREATE TABLE IF NOT EXISTS ingress_peers(
 probe TEXT,bucket INTEGER,ip TEXT,protocol TEXT,port INTEGER,country TEXT,count INTEGER,last INTEGER,
 PRIMARY KEY(probe,bucket,ip,protocol,port,country));
CREATE INDEX IF NOT EXISTS ingress_time ON ingress_peers(bucket);
CREATE TABLE IF NOT EXISTS observations(
 probe TEXT,key TEXT,bucket INTEGER,workload TEXT,instance TEXT,method TEXT,protocol TEXT,ip TEXT,port INTEGER,
 zone TEXT,first INTEGER,last INTEGER,count INTEGER,country TEXT,asn INTEGER,risk TEXT,dataset TEXT,
 conformance TEXT,revision INTEGER,
 PRIMARY KEY(probe,key,bucket,instance,zone,dataset,revision,conformance));
CREATE INDEX IF NOT EXISTS by_time ON observations(bucket);
CREATE INDEX IF NOT EXISTS evidence ON observations(probe,key,last);
CREATE INDEX IF NOT EXISTS profile ON observations(probe,workload,method,zone,last);
CREATE TABLE IF NOT EXISTS alerts(
 id INTEGER PRIMARY KEY,probe TEXT,key TEXT,kind TEXT,first INTEGER,last INTEGER,count INTEGER,
 revision INTEGER,instance TEXT,context TEXT);
CREATE INDEX IF NOT EXISTS incident ON alerts(probe,key,kind,last);
CREATE INDEX IF NOT EXISTS recency ON alerts(last);
PRAGMA user_version=1;
"""


class Store:
    flow_names = True

    def __init__(self, path, emit, data=None):
        self.path, self.emit = path, emit
        self.integrations = None
        self.warn_at = 0.0
        self.prune_at = 0
        try:
            self.data = data or Dataset(os.getenv("FLEET_EGRESS_DATA"))
        except (OSError, KeyError, TypeError, RecursionError, ValueError):
            self.data = Dataset()
            emit("fleet_egress_dataset_invalid")
        with self.db(write=False) as db:
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise ValueError("unsupported Egress database revision")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA+baseline.SCHEMA+trends.SCHEMA+nominal.SCHEMA)
        path.chmod(0o600)

    @contextmanager
    def db(self, *, write=True):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=0.035)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA max_page_count=131072")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        finally:
            db.close()

    def accept(self, probe, batch, now):
        try:
            return self.receive(probe, wire.validate(batch, now), now)
        except (sqlite3.Error, ValueError, TypeError, OSError, KeyError, OverflowError, RecursionError):
            if time.monotonic() >= self.warn_at:
                self.warn_at = time.monotonic()+60
                self.emit("fleet_egress_unavailable", probe=probe)
            return None

    def receive(self, probe, batch, now):
        receipt = wire.digest(batch)
        wid, part = batch["window"], batch["part"]
        alerts = []
        changes = {"review": 0, "alert": 0, "investigate": 0}
        with self.db() as db:
            end = time.monotonic() + 0.08
            db.set_progress_handler(lambda: int(time.monotonic() > end), 2000)
            old = db.execute("SELECT digest FROM receipts WHERE probe=? AND window=? AND part=?",
                             (probe, wid, part)).fetchone()
            if old:
                return receipt if old[0] == receipt else None
            if db.execute("SELECT count(*) FROM receipts WHERE probe=? AND received>?", (probe, now-60)).fetchone()[0] >= 16:
                return None
            db.execute("INSERT INTO receipts VALUES(?,?,?,?,?)", (probe, wid, part, now, receipt))
            data = (probe, wid, batch["start"], batch["end"], wire.encode(batch["quality"]).decode(), batch["parts"])
            db.execute("INSERT OR IGNORE INTO windows VALUES(?,?,?,?,?,?,0,0)", data)
            ok = db.execute("""UPDATE windows SET received=received+1,lag=max(lag,?)
                         WHERE probe=? AND window=? AND start=? AND end=? AND quality=? AND parts=? AND received<parts""",
                            (now-batch["end"], *data))
            if not ok.rowcount:
                raise ValueError("inconsistent window")
            # Parts may arrive in any order. Receipts above make additions idempotent.
            # NULL distinguishes a missing ingress monitor from an observed zero.
            inbound = sum(batch["incoming"].values()) if "incoming" in batch else None
            outbound = sum(row[9] for row in batch["rows"] if row[6] == "internet")
            db.execute("""INSERT INTO traffic_counts VALUES(?,?,?,?,?)
                          ON CONFLICT(probe,window) DO UPDATE SET
                          inbound=coalesce(excluded.inbound,inbound),outbound=outbound+excluded.outbound""",
                       (probe, wid, batch["end"], inbound, outbound))
            # Keep residual country totals disjoint from opt-in endpoint counts.
            if inbound == 0:
                # A quiet, enabled hour must not look like missing observation.
                db.execute("INSERT OR IGNORE INTO incoming VALUES(?,?,?,0)", (probe, batch["end"]//3600*3600, "-"))
            remaining = dict(batch.get("incoming", {}))
            for ip, proto, port, code, count in batch.get("sources", []):
                db.execute("""INSERT INTO ingress_peers VALUES(?,?,?,?,?,?,?,?)
                           ON CONFLICT DO UPDATE SET count=count+excluded.count,last=max(last,excluded.last)""",
                           (probe, batch["end"]//3600*3600, ip, proto, port, code, count, batch["end"]))
                remaining[code] -= count
            for code, count in remaining.items():
                if not count:
                    continue
                db.execute("""INSERT INTO incoming VALUES(?,?,?,?)
                              ON CONFLICT DO UPDATE SET count=count+excluded.count""",
                           (probe, batch["end"]//3600*3600, code, count))
            by_row = {}
            for entry in batch.get("names", []):
                by_row.setdefault(entry[0], []).append(entry)
            policy_cache, policies = {}, {}

            def policy(first, last):
                if (first, last) not in policy_cache:
                    policy_cache[first, last] = nominal.at(db, probe, first, last, policies)
                return policy_cache[first, last]

            plan = baseline.study(db, probe)
            private = plan["private"] if plan else []
            networks = self.integrations.current(now) if self.integrations else None
            for index, row in enumerate(batch["rows"]):
                revision, rules = policy(row[7], row[8])
                item = dict(zip(("workload", "instance", "method", "protocol", "ip", "port", "zone", "first", "last", "count"), row[:10], strict=True))
                if len(row) == 11:
                    changed = db.execute("""INSERT INTO executables VALUES(?,?,?,?)
                        ON CONFLICT DO UPDATE SET seen=max(seen,excluded.seen)
                        WHERE process=excluded.process""", (probe, row[1], row[10], row[8]))
                    if not changed.rowcount:
                        raise ValueError("conflicting process name")
                item["key"] = wire.digest([row[0], row[2], *row[3:6]])[:24]
                item["country"], item["asn"], item["risk"], item["dataset"] = self.data.lookup(item["ip"], now)
                if networks and item["zone"] == "internet" and (item["country"] == "-" or not item["asn"]):
                    record = networks.lookup(item["ip"])
                    if record:
                        if item["country"] == "-":
                            item["country"] = record["code"]
                        item["asn"] = item["asn"] or record["asn"]
                        item["dataset"] = f'IPinfo-{networks.built}'+("+"+item["dataset"] if item["dataset"] != "-" else "")
                item.update(probe=probe, revision=revision, bucket=item["first"]//3600*3600,
                            conformance=baseline.classify(item, rules, private))
                if revision < 0:
                    item["conformance"] = "review"
                for entry in by_row.get(index, ()):
                    status = nominal.record(db, item, entry, private, policy)
                    if status in changes:
                        changes[status] += entry[3]
                trends.record(db, item)
                alerts.extend(self.record(db, item))
            if self.prune_at <= now:
                for table, field, age in (("connections", "bucket", RETENTION+3600), ("traffic_counts", "end", 7200),
                                          ("receipts", "received", wire.MAX_AGE+120), ("windows", "end", RETENTION),
                                          ("executables", "seen", RETENTION+7200), ("incoming", "bucket", RETENTION+3600),
                                          ("ingress_peers", "bucket", 7*86400+3600),
                                          ("observations", "bucket", RETENTION+3600), ("cadence", "bucket", RETENTION+3600), ("alerts", "last", RETENTION)):
                    db.execute(f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {field}<? LIMIT 512)",
                               (now-age,))
                self.prune_at = now+5
        if any(changes.values()):
            self.emit("fleet_egress_name_review", probe=probe, **changes)
        if alerts:
            self.emit("fleet_egress_alert", probe=probe, first_alert=alerts[0]["alert"],
                      revision=revision, opened=len(alerts), kinds=sorted({a["kind"] for a in alerts}))
        return receipt

    def record(self, db, item):
        key = item["key"]
        kinds = []
        if item["risk"] == "flagged":
            kinds.append("reputation")
        if item["conformance"] in ("alert", "private_only", "review"):
            kinds.append(item["conformance"])
        prev = db.execute("SELECT * FROM observations WHERE probe=:probe AND key=:key ORDER BY last DESC LIMIT 1", item).fetchone()
        if not prev:
            kinds.append("new_destination")
            if item["zone"] == "internet" and item["method"] != "unknown":
                prior = db.execute("""SELECT country,asn,dataset FROM observations WHERE probe=:probe AND workload=:workload
                                   AND method=:method AND zone='internet' ORDER BY last DESC LIMIT 256""", item).fetchall()
                if not prior:
                    kinds.append("first_internet")
                elif len(prior) < 256 and all(r["dataset"] == item["dataset"] for r in prior):
                    for field in ("country", "asn"):
                        if item[field] not in (0, "-") and all(r[field] not in ("-", 0, item[field]) for r in prior):
                            kinds.append("new_"+field)
        db.execute("""INSERT INTO observations VALUES(:probe,:key,:bucket,:workload,:instance,:method,:protocol,:ip,:port,
                    :zone,:first,:last,:count,:country,:asn,:risk,:dataset,:conformance,:revision)
                    ON CONFLICT DO UPDATE SET first=min(first,:first),last=max(last,:last),count=count+:count""", item)
        for kind in kinds:
            values = dict(item, kind=kind)
            previous = db.execute("""SELECT id,last FROM alerts WHERE probe=:probe AND key=:key AND kind=:kind
                                   AND revision=:revision ORDER BY last DESC LIMIT 1""", values).fetchone()
            if previous and abs(item["last"]-previous["last"]) <= 86400:
                db.execute("UPDATE alerts SET first=min(first,?),last=max(last,?),count=count+? WHERE id=?",
                           (item["first"], item["last"], item["count"], previous["id"]))
                continue
            context = wire.encode({k: item[k] for k in ("workload", "protocol", "ip", "port", "risk", "dataset",
                                                        "conformance", "method", "country", "asn")}).decode()
            cur = db.execute("""INSERT INTO alerts(probe,key,kind,first,last,count,revision,instance,context)
                              VALUES(:probe,:key,:kind,:first,:last,:count,:revision,:instance,:context)""",
                             dict(values, context=context))
            yield {"kind": kind, "alert": cur.lastrowid, "revision": item["revision"], "evidence": key}

    def coverage(self, db, probe, start, end, *, clean=None):
        result = dict.fromkeys(wire.METRICS, 0)
        seconds = missing = lag = total = 0
        last = None
        for r in db.execute("SELECT * FROM windows WHERE probe=? AND end>=? AND end<=? ORDER BY end", (probe, start, end)):
            gap = max(0, r["start"]-(last or start))
            missing += int(gap > 5)
            if r["received"] == r["parts"]:
                seconds += max(0, r["end"]-max(r["start"], last or start))
            else:
                result["partial"] += 1
            total += 1
            lag = max(lag, r["lag"])
            last = r["end"]
            quality = json.loads(r["quality"])
            if clean is not None and r["received"] == r["parts"] and not any(
                    quality[k] for k in ("partial", "lost", "evicted", "excluded")):
                # Windows arrive in end order. Merge overlap, including nested retries.
                begin = max(start, r["start"])
                if begin < r["end"]:
                    while clean and clean[-1][1] >= begin:
                        begin = min(clean.pop()[0], begin)
                    clean.append((begin, r["end"]))
            for field, value in quality.items():
                result[field] += value
        return dict(result, windows=total, seconds=seconds, latest=last, max_lag=lag,
                    gaps=missing+int(end-(last or start) > 90), uncovered=max(0, end-start-seconds),
                    method="conntrack_new", bytes=None, state="unknown" if not last or not (result["records"] or
                    any(result[k] for k in wire.ACTIVITY)) else
                    "stale" if end-last > 180 else "partial" if any(result[k] for k in ("lost", "excluded", "partial", "evicted"))
                    or missing else "recent")

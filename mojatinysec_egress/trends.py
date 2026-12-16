# SPDX-License-Identifier: MIT
"""Compare completed UTC hours at matching hours on similar days."""

import json
from datetime import datetime, timezone
from statistics import median

HOUR = 3600
DAY = 86400
SCHEMA = """
CREATE TABLE IF NOT EXISTS cadence(
 probe TEXT,key TEXT,bucket INTEGER,minutes INTEGER,PRIMARY KEY(probe,key,bucket));
CREATE INDEX IF NOT EXISTS cadence_expiry ON cadence(bucket);
CREATE TABLE IF NOT EXISTS compared(probe TEXT,bucket INTEGER,PRIMARY KEY(probe,bucket));
"""


def record(db, item):
    if item["method"] != "unknown":
        db.execute("""INSERT INTO cadence VALUES(?,?,?,?) ON CONFLICT(probe,key,bucket)
                   DO UPDATE SET minutes=minutes|excluded.minutes""",
                   (item["probe"], item["key"], item["bucket"], 1 << (item["first"]//60 % 60)))


def change(current, previous):
    if len(previous) < 3:
        return None
    typical = median(count for count, _ in previous)
    if current[0] >= max(30, typical*4):
        return "volume_change"
    active = median(minutes for _, minutes in previous)
    if current[1] >= max(24, active*3):
        return "cadence_change"
    return None


def aggregate(db, probe, bucket):
    return {r["key"]: (r["volume"], r["minutes"].bit_count()) for r in db.execute(
        """SELECT o.key,SUM(o.count) AS volume,c.minutes FROM observations o JOIN cadence c
           ON o.probe=c.probe AND o.key=c.key AND o.bucket=c.bucket
           WHERE o.probe=? AND o.bucket=? GROUP BY o.key,c.minutes ORDER BY o.key LIMIT 4097""", (probe, bucket))}


def scan(store, probe, now):
    # Wait five minutes to allow in-flight batches to arrive. Read without holding an ingestion lock.
    bucket = (now-300)//HOUR*HOUR-HOUR
    weekend = datetime.fromtimestamp(bucket, timezone.utc).weekday() >= 5
    results = []
    with store.db(write=False) as db:
        db.execute("BEGIN")
        if db.execute("SELECT 1 FROM compared WHERE probe=? AND bucket=?", (probe, bucket)).fetchone():
            return
        windows = []
        for days in range(15):
            date = bucket-days*DAY
            if (datetime.fromtimestamp(date, timezone.utc).weekday() >= 5) != weekend:
                continue
            quality = store.coverage(db, probe, date, date+HOUR)
            if quality["state"] != "recent" or quality["seconds"] < 3480 or quality["unattributed"]:
                if not days:
                    return
                continue
            summary = aggregate(db, probe, date)
            if len(summary) > 4096:
                return
            windows.append(summary)
            if len(windows) == 4:
                break
        if len(windows) < 4:
            return
        for key, current in windows[0].items():
            earlier = [w[key] for w in windows[1:] if key in w]
            if kind := change(current, earlier):
                row = db.execute("SELECT * FROM observations WHERE probe=? AND key=? AND bucket=? ORDER BY last DESC LIMIT 1",
                                 (probe, key, bucket)).fetchone()
                context = {k: row[k] for k in ("workload", "ip", "protocol", "port")}
                context.update(current=current, earlier=earlier)
                results.append((probe, key, kind, row["first"], row["last"], current[0], row["revision"],
                                row["instance"], json.dumps(context)))
    with store.db() as db:
        if not db.execute("INSERT OR IGNORE INTO compared VALUES(?,?)", (probe, bucket)).rowcount:
            return
        db.execute("DELETE FROM compared WHERE bucket<?", (now-35*DAY,))
        db.executemany("""INSERT INTO alerts(probe,key,kind,first,last,count,revision,instance,context)
                       VALUES(?,?,?,?,?,?,?,?,?)""", results)
    if results:
        store.emit("fleet_egress_change", probe=probe, opened=len(results), window=bucket)

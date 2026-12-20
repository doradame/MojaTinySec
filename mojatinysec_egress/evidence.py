# SPDX-License-Identifier: MIT
"""Fixed-scope observations for Fleet, the map and read-only Inspector pages."""

import ipaddress
import json
import os
import re
import stat
from datetime import datetime
from zoneinfo import ZoneInfo

from .baseline import active, require, review_interval, study
from .wire import ID, NAME, PROCESS, digest, encode, number, read_file

FILTERS = {"process", "workload", "method", "protocol", "destination", "port", "country", "asn", "risk", "conformance",
           "evidence", "zone", "instance"}
PATTERNS = {"process": PROCESS.pattern, "method": "unit|container|unknown", "protocol": "tcp|udp", "country": "[A-Z]{2}|-",
            "risk": "flagged|unknown|unlisted", "conformance": "expected|alert|no_baseline|unattributed|private_only|review",
            "workload": NAME.pattern, "instance": "[a-f0-9]{16}|-", "evidence": ID.pattern,
            "zone": "internet|internal|corporate|loopback|link_local|special"}
MAX_SIZE = 512*1024
TTL = 1800


def filters(options):
    result = {}
    for key in FILTERS:
        if not (v := options.get(key)):
            continue
        require(isinstance(v, str))
        if key == "destination":
            require("%" not in v)
            v = str(ipaddress.ip_address(v))
        elif key in ("asn", "port"):
            require(re.fullmatch(r"[0-9]{1,10}", v) and int(v) <= (65535 if key == "port" else 4294967295))
            v = str(int(v))
        else:
            require(re.fullmatch(PATTERNS[key], v))
        result[key] = v
    return result


def selection(probes, start, end, selected):
    require(probes and 0 < end-start <= 35*86400)
    params = [*sorted(probes), start, end]
    where = "probe IN (" + ",".join("?" for _ in probes) + ") AND first>=? AND last<?"
    for name, value in filters(selected).items():
        column = {"destination": "ip", "evidence": "key"}.get(name, name)
        if name == "process":
            where += " AND (probe,instance) IN (SELECT probe,instance FROM executables WHERE process=?)"
        else:
            where += " AND "+column+"=?"
        params.append(value)
    return where, params


def snapshot(store, db, probe, start, end, selected, now, mode):
    plan = study(db, probe)
    revision, rules = active(db, probe)
    if mode == "plan" and review_interval(plan, start, end, now):
        require(not selected)
    where, params = selection({probe}, start, end, selected)
    quality = store.coverage(db, probe, start, end)
    decisions = {r["evidence"]: r["action"] for r in db.execute(
        "SELECT evidence,action FROM decisions WHERE probe=? AND plan=?", (probe, plan["id"] if plan else ""))}
    timezone = ZoneInfo(plan["timezone"] if plan else "UTC")
    candidates = {}
    rows = db.execute(f"""SELECT * FROM observations WHERE {where}
                       ORDER BY (risk='flagged' OR conformance IN ('private_only','alert')) DESC, count,key,last
                       LIMIT 32769""", params)
    partial = False
    for i, row in enumerate(rows):
        if i >= 32768:
            partial = True
            break
        key = row["key"]
        if mode == "plan" and decisions.get(key) in ("reject", "expected", "alert", "remove"):
            continue
        if key not in candidates:
            if len(candidates) >= 128:
                partial = True
                continue
            candidates[key] = {k: row[k] for k in ("key", "workload", "method", "protocol", "ip", "port", "zone",
                                                   "country", "asn", "risk", "dataset", "first", "last", "conformance")}
            candidates[key].update(count=0, days=set(), bands={}, previous=rules.get(key, {}).get("action"),
                                   decision=decisions.get(key), mixed=False, flagged=False, conflict=False)
        item = candidates[key]
        item["count"] += row["count"]
        item["first"] = min(item["first"], row["first"])
        item["last"] = max(item["last"], row["last"])
        item["mixed"] |= any(row[k] != item[k] for k in ("zone", "country", "asn", "risk", "dataset"))
        item["flagged"] |= row["risk"] == "flagged"
        item["conflict"] |= row["conformance"] in ("private_only", "alert")
        when = datetime.fromtimestamp(row["first"], timezone)
        item["days"].add(when.date())
        band = "weekend" if when.weekday() > 4 else "weekday"
        if plan and any(lo <= row["first"] < hi for lo, hi in plan["maintenance"]):
            band = "maintenance"
        slot = f"{band}_{when.hour//6*6:02d}"
        item["bands"][slot] = item["bands"].get(slot, 0) + row["count"]
    for entry in candidates.values():
        entry["days"] = len(entry["days"])
    return {"v": 1, "probe": probe, "start": start, "end": end, "exported_at": now, "mode": mode,
            "filters": filters(selected), "base": revision, "plan": plan["id"] if plan else "",
            "role": plan["role"] if plan else "", "timezone": str(timezone), "private": plan["private"] if plan else [],
            "coverage": quality, "truncated": partial, "records": list(candidates.values())}


def cleanup(folder, now):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o022)
        for name in os.listdir(fd):
            if not re.fullmatch(r"egress-[a-f0-9]{64}[.]json", name):
                continue
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_mtime < now-TTL:
                os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)


def publish(folder, document):
    from mojatinysec_watchdog import write_document

    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022)
    require(len(encode(document)) <= MAX_SIZE)
    key = digest(document)
    write_document(folder / ("egress-"+key+".json"), document, mode=0o640)
    return key


def page(folder, args, now):
    require(set(args) <= {"probe", "snapshot", "offset"} and {"probe", "snapshot"} <= set(args))
    key = args["snapshot"]
    offset = args.get("offset", 0)
    require(isinstance(key, str) and re.fullmatch("[a-f0-9]{64}", key) and number(offset, 0, 127))
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(fd)
        require(not parent.st_mode & 0o022)
        # An isolated MCP reader and the trusted view publisher have different UIDs.
        data = json.loads(read_file("egress-"+key+".json", MAX_SIZE, directory=fd,
                                    owners=(0, parent.st_uid), forbidden=0o027))
    finally:
        os.close(fd)
    require(isinstance(data, dict) and digest(data) == key and data.get("probe") == args["probe"]
            and number(data.get("v"), 1, 2) and number(data.get("exported_at"), now-TTL, now+30))
    rows = data.pop("records")
    require(isinstance(rows, list) and offset <= len(rows) <= 128)
    return {**data, "snapshot": key, "offset": offset, "records": rows[offset:offset+8],
            "next": offset+8 if offset+8 < len(rows) else None, "fresh": True}


SCHEMA = {"name": "egress_evidence", "description": "Read one page of a Fleet-selected immutable observation window.",
          "inputSchema": {"type": "object", "required": ["probe", "snapshot"], "additionalProperties": False,
                          "properties": {"probe": {"type": "string"}, "snapshot": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                                         "offset": {"type": "integer", "minimum": 0, "maximum": 127}}},
          "annotations": {"readOnlyHint": True}}

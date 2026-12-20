# SPDX-License-Identifier: MIT
"""Disjoint observation detail and process-bound expectations, evaluated in Fleet."""

from datetime import datetime
from zoneinfo import ZoneInfo

from . import baseline, wire

SCHEMA = """
CREATE INDEX IF NOT EXISTS applied_at ON revisions(probe,created,revision);
CREATE TABLE IF NOT EXISTS connections(
 probe TEXT, evidence TEXT, legacy TEXT, bucket INTEGER, instance TEXT, workload TEXT, method TEXT,
 process TEXT, login TEXT, mux TEXT, protocol TEXT, ip TEXT, port INTEGER, zone TEXT,
 tls TEXT, sni TEXT, dns TEXT, scope TEXT, query TEXT, candidates INTEGER, ttl INTEGER,
 first INTEGER,last INTEGER,count INTEGER,status TEXT,revision INTEGER,risk TEXT,selector TEXT,
 PRIMARY KEY(probe,evidence,bucket,instance,revision,risk,status));
CREATE INDEX IF NOT EXISTS detail_range ON connections(probe,first,last);
CREATE INDEX IF NOT EXISTS detail_expire ON connections(bucket);
CREATE INDEX IF NOT EXISTS detail_rule ON connections(probe,selector,first);
"""


def at(db, probe, first, last, policies=None):
    rows = db.execute("SELECT revision,created FROM revisions WHERE probe=? AND created<=? "
                      "ORDER BY created DESC,revision DESC LIMIT 1", (probe, last)).fetchone()
    if not rows:
        return 0, {}
    if rows["created"] > first:
        return -1, {}
    revision = rows["revision"]
    if policies is None:
        return baseline.active(db, probe, revision)
    if revision not in policies:
        policies[revision] = baseline.active(db, probe, revision)
    return policies[revision]


def selector(row):
    return wire.digest(["name-v1", *[row[k] for k in (
        "probe", "workload", "method", "process", "protocol", "port", "sni")]])[:24]


def eligible(row):
    return bool(row["process"] and row["method"] != "unknown" and row["workload"] != "-"
                and row["tls"] == "visible" and row["sni"] and row["revision"] >= 0)


def verified(row):
    return row["dns"] == "matched" and (row["scope"] == "process" or
                                        row["scope"] == "workload" and row["method"] != "user_session")


def classify(row, rules, private):
    if (row["risk"] == "flagged" or row["zone"] == "internet" and row["workload"] in private
            or rules.get(row["legacy"], {}).get("action") == "alert"):
        return "investigate"
    if not eligible(row):
        return "unverified"
    if row["dns"] == "different" and row["scope"] in ("process", "workload"):
        return "investigate"
    rule = rules.get(row["selector"])
    if rule:
        if rule["action"] == "alert":
            return "alert"
        if rule["dns"] == "strict" and not verified(row):
            return "unverified"
        return "expected"
    return "review" if any(r.get("sni") and r["workload"] == row["workload"] and r["method"] == row["method"]
                           for r in rules.values()) else "no_baseline"


def record(db, item, entry, private, policy):
    _, first, last, count, method, workload, process, login, mux, tls, sni, dns, scope, query, candidates, ttl = entry
    row = dict(item, first=first, last=last, count=count, method=method, workload=workload, process=process,
               login=login, mux=mux, tls=tls, sni=sni, dns=dns, scope=scope, query=query, candidates=candidates,
               ttl=ttl, legacy=item["key"])
    row["revision"], rules = policy(first, last)
    row["selector"] = selector(row)
    row["evidence"] = wire.digest(["flow-names-v1", item["key"], item["zone"], *entry[4:-1]])[:24]
    row["status"] = classify(row, rules, private)
    db.execute("""INSERT INTO connections VALUES(:probe,:evidence,:legacy,:bucket,:instance,:workload,:method,
                :process,:login,:mux,:protocol,:ip,:port,:zone,:tls,:sni,:dns,:scope,:query,:candidates,:ttl,
                :first,:last,:count,:status,:revision,:risk,:selector)
                ON CONFLICT DO UPDATE SET first=min(first,:first),last=max(last,:last),
                count=count+:count,ttl=min(ttl,:ttl)""", row)
    return row["status"]


def groups(db, probe, start, end, plan, selected):
    """Build whole candidate sets before pagination. Keep domains inside Fleet."""
    where = "probe=? AND first>=? AND last<?"
    params = [probe, start, end]
    for field, column in (("process", "process"), ("workload", "workload"), ("protocol", "protocol"),
                          ("port", "port"), ("destination", "ip"), ("zone", "zone"), ("instance", "instance")):
        if field in selected:
            where += f" AND {column}=?"
            params.append(selected[field])
    baseline.require(set(selected) <= {"process", "workload", "protocol", "port", "destination", "zone", "instance"})
    rows = db.execute(f"""SELECT * FROM connections WHERE {where}
                       ORDER BY (status IN ('investigate','alert')) DESC,count,evidence LIMIT 32769""", params)
    timezone = ZoneInfo(plan["timezone"] if plan else "UTC")
    result = {}
    truncated = False
    for i, row in enumerate(rows):
        if i >= 32768:
            truncated = True
            break
        ref = row["selector"]
        if ref not in result:
            if len(result) >= 128:
                truncated = True
                continue
            obj = {k: row[k] for k in ("method", "workload", "process", "protocol", "ip", "port", "zone",
                                       "risk", "first", "last", "tls", "dns", "scope")}
            obj.update(selector=ref, counts={}, references=set(), count=0, days=set(), bands={}, previous=None,
                       mixed=False, flagged=False, conflict=False, strict=True, visible=True)
            result[ref] = obj
        obj = result[ref]
        obj["count"] += row["count"]
        obj["days"].add(datetime.fromtimestamp(row["first"], timezone).date())
        obj["first"] = min(obj["first"], row["first"])
        obj["last"] = max(obj["last"], row["last"])
        obj["flagged"] |= row["risk"] == "flagged"
        obj["conflict"] |= row["status"] in ("investigate", "alert")
        obj["strict"] &= verified(row)
        obj["visible"] &= eligible(row)
        obj["mixed"] |= any(obj[k] != row[k] for k in ("zone", "risk", "tls", "dns", "scope"))
        obj["references"].add(row["evidence"])
        obj["counts"][row["ip"]] = obj["counts"].get(row["ip"], 0)+row["count"]
        if max(len(obj["counts"]), len(obj["references"])) > 32:
            truncated = True
            break
    for obj in result.values():
        obj["days"] = len(obj["days"])
        obj["references"] = sorted(obj["references"])
        obj["key"] = wire.digest(["inspector/egress-v2", probe, obj])[:24]
    return list(result.values()), truncated


def limited(record, coverage, truncated):
    return (coverage["state"] != "recent" or coverage["uncovered"] > 120 or truncated
            or record["mixed"] or not record["visible"] or record["days"] < 2)


def decide(db, probe, actor, now, expected, reason, plan, start, end, proposal, action, coverage):
    revision, rules = baseline.active(db, probe)
    study = baseline.study(db, probe)
    baseline.require(study and study["id"] == plan and revision == expected and proposal["probe"] == probe
                     and proposal["plan"] == plan and proposal["base"] == expected)
    baseline.review_interval(study, start, end, now)
    records, truncated = groups(db, probe, start, end, study, {})
    matches = [r for r in records if r["key"] == proposal["evidence"]]
    baseline.require(len(matches) == 1 and matches[0] == proposal["observed"])
    record = matches[0]
    key = record["selector"]
    baseline.require(action in ("expected", "sni_only", "alert", "reject", "defer", "remove"))
    reason = baseline.note(reason)
    if action in ("expected", "sni_only", "alert"):
        baseline.require(record["visible"] and not truncated)
        if action != "alert":
            baseline.require(not limited(record, coverage, truncated) and not record["flagged"] and not record["conflict"]
                             and (action == "sni_only" or record["strict"] and proposal["choice"] == "expected")
                             and not (record["zone"] == "internet" and record["workload"] in study["private"]))
        sample = db.execute("SELECT * FROM connections WHERE probe=? AND selector=? AND first>=? AND last<? LIMIT 1",
                            (probe, key, start, end)).fetchone()
        baseline.require(sample and selector(sample) == key and eligible(sample))
        rule = {k: sample[k] for k in ("workload", "method", "protocol", "port", "process", "sni")}
        rules[key] = dict(rule, dns="sni_only" if action == "sni_only" else "strict",
                          action="alert" if action == "alert" else "expected")
    elif action == "remove":
        baseline.require(key in rules and "sni" in rules[key])
        del rules[key]
    baseline.require(len(rules) <= 512)
    old = db.execute("SELECT action FROM decisions WHERE probe=? AND plan=? AND evidence=?",
                     (probe, plan, key)).fetchone()
    baseline.require(not old or old[0] == "defer" or action == "remove" and old[0] in ("alert", "expected", "sni_only"))
    if old:
        db.execute("DELETE FROM decisions WHERE probe=? AND plan=? AND evidence=?", (probe, plan, key))
    db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?)",
               (probe, plan, key, actor, now, action, reason, wire.encode(proposal).decode()))
    if action not in ("reject", "defer"):
        db.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,?)", (probe, revision+1, now, baseline.note(actor, 128),
                   reason, wire.encode(rules).decode(), wire.encode({key: action}).decode()))


def snapshot(store, db, probe, actor, start, end, now):
    plan = baseline.study(db, probe)
    baseline.review_interval(plan, start, end, now)
    records, truncated = groups(db, probe, start, end, plan, {})
    coverage = store.coverage(db, probe, start, end)
    total = db.execute("SELECT coalesce(sum(count),0) FROM observations WHERE probe=? AND first>=? AND last<?",
                       (probe, start, end)).fetchone()[0]
    coverage["residual"] = max(0, total-sum(r["count"] for r in records))
    truncated |= coverage["residual"] > 0
    return {"v": 2, "probe": probe, "actor_ref": wire.digest(actor)[:24], "start": start, "end": end,
            "exported_at": now, "mode": "plan", "filters": {}, "base": baseline.active(db, probe)[0],
            "plan": plan["id"], "role": plan["role"], "timezone": plan["timezone"], "private": plan["private"],
            "coverage": coverage, "truncated": truncated, "records": records}


def validate_proposal(page, p):
    row = p["observed"]
    if row["flagged"] or row["conflict"] or (row["zone"] == "internet" and row["workload"] in page["private"]):
        baseline.require(p["choice"] == "investigate")
    elif not row["strict"] or limited(row, page["coverage"], page["truncated"]):
        baseline.require(p["choice"] == "ask")
    if p["choice"] == "expected":
        baseline.require(p["reason"] == "role_match" and p["confidence"] == "supported")

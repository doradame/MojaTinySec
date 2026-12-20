# SPDX-License-Identifier: MIT
"""Fleet owns the decisions. Inspector can only refer to exact, observed subjects."""

import json
import secrets
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .wire import ID, NAME, digest, encode, number

SCHEMA = """
CREATE TABLE IF NOT EXISTS learning(
 probe TEXT PRIMARY KEY,id TEXT UNIQUE,start INTEGER,end INTEGER,timezone TEXT,role TEXT,
 private TEXT,maintenance TEXT,actor TEXT,base INTEGER);
CREATE TABLE IF NOT EXISTS study_cycles(
 probe TEXT,plan TEXT,kind TEXT,observed INTEGER,reason TEXT,actor TEXT,created INTEGER,
 PRIMARY KEY(probe,plan,kind));
CREATE TABLE IF NOT EXISTS revisions(
 probe TEXT,revision INTEGER,created INTEGER,actor TEXT,reason TEXT,policy TEXT,change TEXT,
 PRIMARY KEY(probe, revision));
CREATE TABLE IF NOT EXISTS decision_history(
 id INTEGER PRIMARY KEY,probe TEXT,plan TEXT,evidence TEXT,actor TEXT,created INTEGER,action TEXT,reason TEXT,proposal TEXT);
CREATE TABLE IF NOT EXISTS decisions(
 probe TEXT,plan TEXT,evidence TEXT,actor TEXT,created INTEGER,action TEXT,reason TEXT,proposal TEXT,
 PRIMARY KEY(probe,plan,evidence));
CREATE TRIGGER IF NOT EXISTS retain_deferred BEFORE DELETE ON decisions
BEGIN
 INSERT INTO decision_history(probe,plan,evidence,actor,created,action,reason,proposal)
 VALUES(OLD.probe,OLD.plan,OLD.evidence,OLD.actor,OLD.created,OLD.action,OLD.reason,OLD.proposal);
END;
"""


def require(ok):
    if not ok:
        raise ValueError("invalid or outdated Egress decision")


def note(value, limit=500):
    require(isinstance(value, str) and value.strip() and len(value) <= limit and value.isprintable())
    return value.strip()


def active(db, probe, revision=None):
    if revision == 0:
        return 0, {}
    row = db.execute("SELECT revision,policy FROM revisions WHERE probe=? AND (? IS NULL OR revision=?) "
                     "ORDER BY revision DESC LIMIT 1", (probe, revision, revision)).fetchone()
    if not row:
        require(revision is None)
        return 0, {}
    return row[0], json.loads(row[1])


def learn(db, probe, actor, now, days, timezone, role, private, maintenance, previous):
    require(type(days) is int and days in (7, 14, 30) and isinstance(private, list) and len(private) <= 64
            and all(isinstance(n, str) and NAME.fullmatch(n) and n != "unknown" for n in private))
    try:
        ZoneInfo(note(timezone, 64))
    except ZoneInfoNotFoundError as e:
        raise ValueError("unknown timezone") from e
    end = now+days*86400
    require(isinstance(maintenance, list) and len(maintenance) <= 32
            and all(isinstance(t, list) and len(t) == 2 and number(t[0], now, end)
                    and number(t[1], t[0]+1, end) for t in maintenance))
    current = db.execute("SELECT id FROM learning WHERE probe=?", (probe,)).fetchone()
    require((current[0] if current else "") == previous)
    db.execute("DELETE FROM study_cycles WHERE probe=?", (probe,))
    plan = secrets.token_hex(12)
    db.execute("INSERT OR REPLACE INTO learning VALUES(?,?,?,?,?,?,?,?,?,?)",
               (probe, plan, now, end, timezone, note(role), json.dumps(private), json.dumps(maintenance),
                note(actor, 128), active(db, probe)[0]))
    return plan


def study(db, probe):
    row = db.execute("SELECT * FROM learning WHERE probe=?", (probe,)).fetchone()
    return dict(row, private=json.loads(row["private"]), maintenance=json.loads(row["maintenance"])) if row else None


def review_interval(study_row, start, end, now):
    require(study_row and study_row["end"] <= now and now-35*86400 <= start < end <= now)
    initial = (study_row["start"], study_row["end"]) == (start, end)
    require(initial or start >= study_row["end"])
    return initial


def classify(entry, rules, private):
    if entry["method"] == "unknown":
        return "unattributed"
    if entry["zone"] == "internet" and entry["workload"] in private:
        return "private_only"
    if entry["key"] in rules:
        return rules[entry["key"]]["action"]
    if any("sni" not in v and v["workload"] == entry["workload"] and v["method"] == entry["method"] for v in rules.values()):
        return "review"
    return "no_baseline"


def publish(db, probe, actor, now, expected, reason, changes, plan, *, restore=None, interval=None):
    revision, rules = active(db, probe)
    require(type(expected) is int and revision == expected)
    reason = note(reason)
    if restore is not None:
        require(number(restore, 0, revision-1) and not changes)
        rules = active(db, probe, restore)[1]
        diff = {"restore": restore}
    else:
        study_row = study(db, probe)
        require(study_row and study_row["id"] == plan and study_row["end"] <= now and 1 <= len(changes) <= 32)
        start, end = interval or (study_row["start"], study_row["end"])
        review_interval(study_row, start, end, now)
        diff = {}
        for change in changes:
            proposal, action = change["proposal"], change["action"]
            key = proposal["evidence"]
            require(ID.fullmatch(key) and key not in diff and proposal["probe"] == probe and proposal["base"] == expected
                    and proposal["plan"] == plan and proposal["choice"] in ("expected", "alert", "ask", "investigate")
                    and action in ("expected", "alert", "reject", "defer", "remove"))
            match = db.execute("SELECT * FROM observations WHERE probe=? AND key=? AND first>=? AND last<? "
                               "ORDER BY last DESC LIMIT 1", (probe, key, start, end)).fetchone()
            require(match and digest([match[k] for k in ("workload", "method", "protocol", "ip", "port")])[:24] == key)
            if action in ("expected", "alert"):
                require(match["method"] != "unknown" and not (action == "expected" and match["zone"] == "internet"
                        and match["workload"] in study_row["private"]))
                rules[key] = {k: match[k] for k in ("workload", "method", "protocol", "ip", "port")} | {"action": action}
            elif action == "remove":
                require(key in rules)
                del rules[key]
            old = db.execute("SELECT action FROM decisions WHERE probe=? AND plan=? AND evidence=?", (probe, plan, key)).fetchone()
            require(not old or old[0] == "defer")
            if old:
                db.execute("DELETE FROM decisions WHERE probe=? AND plan=? AND evidence=?", (probe, plan, key))
            db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?)",
                       (probe, plan, key, actor, now, action, reason, encode(proposal).decode()))
            diff[key] = action
        require(len(rules) <= 512)
        if all(v in ("reject", "defer") for v in diff.values()):
            return revision
    db.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,?)", (probe, revision+1, now, note(actor, 128),
                                                             reason, encode(rules).decode(), encode(diff).decode()))
    return revision+1

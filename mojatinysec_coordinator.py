# SPDX-License-Identifier: MIT
"""Fleet Guard coordinator and HTTP API."""

import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import stat
import time
from collections import Counter, OrderedDict
from contextlib import closing, contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore, Lock, local
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import mojatinysec_http as http_guard
import mojatinysec_mcp as mcp
import mojatinysec_pq as pq
import mojatinysec_pulse as pulse
import mojatinysec_response as response_gate
import mojatinysec_rules as rules
import mojatinysec_watchdog as watchdog
from mojatinysec_common import (
    MAX_SIGNALS,
    public_ip,
)
from mojatinysec_fleet import (
    ADMIN_IDENTITY,
    ADMIN_PROXY_HEADER,
    ADMISSION_LOG_INTERVAL,
    AUTH_FAILURE_BURST,
    AUTH_FAILURE_RATE,
    EDGE_PEER_HEADER,
    HEARTBEAT_BUCKET,
    HISTORY_SECONDS,
    HTTP_DEADLINE,
    INVITE_LIFETIME,
    LOCAL_BAN_BATCH,
    MAX_CONNECTIONS,
    MAX_GATEWAY_PEER_CONNECTIONS,
    MAX_HTTP_INPUT,
    MAX_LEASES,
    MAX_LOCAL_BAN_HISTORY,
    MAX_PEER_BUDGETS,
    MAX_PEER_CONNECTIONS,
    MAX_PROBES,
    MAX_PROOF_LEASES,
    MAX_QUARANTINE_HISTORY,
    MAX_REQUEST,
    MAX_RESPONSE,
    MAX_WITNESSES,
    PEER_REQUEST_BURST,
    PEER_REQUEST_RATE,
    REPORTEDIP_NAME,
    SIGNAL_LIFETIME,
    SIGNATURE,
    TLS_HANDSHAKE_TIMEOUT,
    TOKEN,
    QuorumProof,
    hash_token,
    hub_url,
    identity,
    name,
    probe_info,
    signal_receipt,
    token,
)

SCHEMA = """
CREATE TABLE metadata (url TEXT NOT NULL, admin TEXT NOT NULL,
                       quorum INTEGER NOT NULL, window INTEGER NOT NULL, ttl INTEGER NOT NULL);
CREATE TABLE probes (name TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, joined INTEGER NOT NULL,
                     seen INTEGER NOT NULL DEFAULT 0, mode TEXT NOT NULL DEFAULT 'observe',
                     applied INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE invites (token TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL,
                      expires INTEGER NOT NULL, redeemed TEXT);
CREATE TABLE signals (probe TEXT NOT NULL, ip TEXT NOT NULL, rule TEXT NOT NULL, seen INTEGER NOT NULL,
                      PRIMARY KEY (probe, ip));
CREATE INDEX signals_ip_seen ON signals (ip, seen);
CREATE INDEX signals_seen ON signals (seen);
CREATE TABLE leases (ip TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL,
                     evidence TEXT NOT NULL);
"""

HISTORY_SCHEMA = (
    """CREATE TABLE probe_history (bucket INTEGER NOT NULL, probe TEXT NOT NULL,
                                   mode TEXT NOT NULL, applied INTEGER NOT NULL,
                                   PRIMARY KEY (bucket, probe)) WITHOUT ROWID""",
    """CREATE TABLE quarantine_history (id INTEGER PRIMARY KEY, ip TEXT NOT NULL,
                                        created INTEGER NOT NULL, expires INTEGER NOT NULL,
                                        evidence TEXT NOT NULL, ended INTEGER, reason TEXT)""",
    "CREATE INDEX quarantine_history_expires ON quarantine_history (expires)",
    "CREATE INDEX quarantine_history_open ON quarantine_history (ip,created) WHERE ended IS NULL",
)


def ensure_history(db):
    db.execute(rules.SCHEMA)
    db.execute("CREATE TABLE IF NOT EXISTS rule_readers (username TEXT, probe TEXT, PRIMARY KEY(username,probe))")
    for statement in pq.SCHEMA:
        db.execute(statement)
    db.execute("CREATE TABLE IF NOT EXISTS service_reports (probe TEXT PRIMARY KEY, sampled INTEGER NOT NULL, "
               "summary TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS pulse_reports (probe TEXT PRIMARY KEY, sampled INTEGER NOT NULL, "
               "summary TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS watchdog_reports (probe TEXT PRIMARY KEY, sampled INTEGER NOT NULL, "
               "summary TEXT NOT NULL)")
    legacy = db.execute("SELECT sql FROM sqlite_schema WHERE name='watchdog_response'").fetchone()
    if legacy and "CHECK(slot=1)" in legacy[0]:
        db.execute("ALTER TABLE watchdog_response RENAME TO previous_response")
    db.execute("CREATE TABLE IF NOT EXISTS watchdog_response (slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 1 AND 4), "
               "probe TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL, budget_until INTEGER NOT NULL, "
               "command TEXT NOT NULL, outcome TEXT NOT NULL)")
    if legacy and "CHECK(slot=1)" in legacy[0]:
        db.execute("INSERT INTO watchdog_response SELECT * FROM previous_response")
        db.execute("DROP TABLE previous_response")
    db.execute("CREATE TABLE IF NOT EXISTS watchdog_admissions (digest TEXT PRIMARY KEY, accepted INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS local_ban_history (probe TEXT NOT NULL, seen INTEGER NOT NULL, "
               "ip TEXT NOT NULL, source TEXT NOT NULL, rule TEXT NOT NULL, "
               "PRIMARY KEY (seen,probe,ip,source,rule)) WITHOUT ROWID")
    db.execute("CREATE TABLE IF NOT EXISTS http_guard_reports (probe TEXT PRIMARY KEY, guards TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS probe_info_reports (probe TEXT PRIMARY KEY, info TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS retired_probes (probe TEXT PRIMARY KEY, revocations INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS probe_vote_blocks (probe TEXT PRIMARY KEY)")
    db.execute("CREATE TABLE IF NOT EXISTS probe_vote_since (probe TEXT PRIMARY KEY, granted INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS signal_attestations (probe TEXT NOT NULL, ip TEXT NOT NULL, "
               "seen INTEGER NOT NULL, signature TEXT NOT NULL, PRIMARY KEY (probe,ip)) WITHOUT ROWID")
    db.execute("CREATE INDEX IF NOT EXISTS signal_attestations_seen ON signal_attestations (seen)")
    db.execute("CREATE TRIGGER IF NOT EXISTS remove_signal_attestation AFTER DELETE ON signals BEGIN "
               "DELETE FROM signal_attestations WHERE probe=OLD.probe AND ip=OLD.ip; END")
    if db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='probe_history'").fetchone():
        return
    for statement in HISTORY_SCHEMA:
        db.execute(statement)
    db.execute("INSERT INTO quarantine_history (ip,created,expires,evidence) "
               "SELECT ip,created,expires,evidence FROM leases")


@contextmanager
def database(path, *, create=False):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        try:
            mode = os.fstat(fd).st_mode
            if not stat.S_ISREG(mode) or mode & 0o077:
                raise ValueError("Fleet Guard database must be a regular file with mode 0600")
        finally:
            os.close(fd)
        with closing(sqlite3.connect(path, timeout=3)) as db, db:
            db.row_factory = sqlite3.Row
            yield db
    except BaseException:
        if create:
            path.unlink(missing_ok=True)
        raise


def initialize(path, url, quorum, window, ttl, *, save_credential=None):
    url = hub_url(url)
    hostname = urlsplit(url).hostname
    if not re.fullmatch(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]*", hostname):
        raise ValueError("use the HTTPS FQDN covered by the coordinator certificate")
    if not 2 <= quorum <= 10 or not 30 <= window <= SIGNAL_LIFETIME or not 30 <= ttl <= 3600:
        raise ValueError("Fleet Guard needs quorum 2–10, window 30–3600s, and duration 30–3600s")
    password = secrets.token_urlsafe(32)
    with database(path, create=True) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO metadata VALUES (?, ?, ?, ?, ?)", (url, hash_token(password), quorum, window, ttl))
        ensure_history(db)
        if save_credential is not None:
            save_credential(password)
    return password


def create_invite(path, probe, now=None, *, observer=False, save_credential=None):
    now = int(time.time()) if now is None else now
    name(probe)
    secret = secrets.token_urlsafe(32)
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM invites WHERE expires <= ?", (now,))
        if db.execute("SELECT 1 FROM probes WHERE name=? AND revoked=0", (probe,)).fetchone():
            raise ValueError("that probe is already enrolled")
        if db.execute("SELECT COUNT(*) FROM invites").fetchone()[0] >= MAX_PROBES:
            raise ValueError("too many pending Fleet Guard invites")
        db.execute("INSERT OR REPLACE INTO invites VALUES (?, ?, ?, NULL)", (hash_token(secret), probe, now + INVITE_LIFETIME))
        ensure_history(db)
        db.execute("DELETE FROM probe_vote_since WHERE probe=?", (probe,))
        db.execute("DELETE FROM probe_vote_blocks WHERE probe=?", (probe,))
        if observer:
            db.execute("INSERT OR IGNORE INTO probe_vote_blocks VALUES (?)", (probe,))
        url = db.execute("SELECT url FROM metadata").fetchone()[0]
        encoded = base64.urlsafe_b64encode(json.dumps({"url": url, "invite": secret}, separators=(",", ":")).encode())
        invitation = "mts1." + encoded.decode().rstrip("=")
        if save_credential is not None:
            save_credential(invitation)
    return invitation


class ProfileError(ValueError):
    def __init__(self, lang, user, new, english, italian):
        self.lang, self.user, self.new = lang, user, new
        super().__init__(italian if lang == "it" else english)


class Denied(ValueError):
    pass


def redeem(path, invite, node_token, now, *, connection=None):
    digest = hash_token(token(invite))
    node_hash = hash_token(token(node_token))
    with database(path) if connection is None else nullcontext(connection) as db:
        row = invite_row(db, digest, now)
        if row["redeemed"] is None and connection is None:
            db.execute("BEGIN IMMEDIATE")
            row = invite_row(db, digest, now)
        probe = row["name"]
        if row["redeemed"]:
            if hmac.compare_digest(row["redeemed"], node_hash) and db.execute(
                    "SELECT 1 FROM probes WHERE name=? AND token=? AND revoked=0", (probe, node_hash)).fetchone():
                return probe
            raise Denied("invite already used")
        enrolled = db.execute("SELECT COUNT(*) FROM probes WHERE revoked=0").fetchone()[0]
        if enrolled >= MAX_PROBES:
            raise Denied("Fleet Guard probe limit reached")
        db.execute("INSERT INTO probes (name,token,joined) VALUES (?,?,?) "
                   "ON CONFLICT(name) DO UPDATE SET token=excluded.token, joined=excluded.joined, "
                   "seen=0, mode='observe', applied=0, revoked=0 WHERE probes.revoked!=0 AND probes.token!=excluded.token",
                   (probe, node_hash, now))
        if not db.execute("SELECT 1 FROM probes WHERE name=? AND token=? AND revoked=0", (probe, node_hash)).fetchone():
            raise Denied("probe already enrolled")
        db.execute("UPDATE invites SET redeemed=? WHERE token=?", (node_hash, digest))
    return probe


def invite_row(db, digest, now):
    row = db.execute("SELECT * FROM invites WHERE token=? AND expires>?", (digest, now)).fetchone()
    if row is None:
        raise Denied("invite expired or unknown")
    return row


def vote_impact(db, probe, now):
    leases = db.execute("SELECT ip,created,evidence FROM leases WHERE expires>? ORDER BY ip", (now,))
    return [(row["ip"], row["created"]) for row in leases
            if any(item["probe"] == probe for item in json.loads(row["evidence"]))]


def withdraw_votes(db, probe, now, reason, expected_impact=None):
    retract = vote_impact(db, probe, now)
    if expected_impact is not None and signal_receipt(retract) != expected_impact:
        raise ValueError("affected quarantines changed")
    db.execute("DELETE FROM signals WHERE probe=?", (probe,))
    db.executemany("UPDATE quarantine_history SET ended=?, reason=? WHERE ip=? AND created=? AND ended IS NULL",
                   ((now, reason, ip, created) for ip, created in retract))
    db.executemany("DELETE FROM leases WHERE ip=? AND created=?", retract)
    return len(retract)


def set_vote_permission(path, probe, allowed, now=None, *, expected_joined=None, expected_impact=None):
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time()) if now is None else now
        ensure_history(db)
        if expected_joined is not None:
            current = db.execute("SELECT joined,NOT EXISTS (SELECT 1 FROM probe_vote_blocks WHERE probe=name) "
                                 "FROM probes WHERE name=? AND revoked=0", (probe,)).fetchone()
            if current is None or current[0] != expected_joined or bool(current[1]) == allowed:
                raise ValueError("probe or voting status changed")
        if db.execute("SELECT 1 FROM probes WHERE name=? UNION ALL "
                      "SELECT 1 FROM invites WHERE name=? AND expires>?", (name(probe), probe, now)).fetchone() is None:
            raise ValueError("unknown probe")
        if allowed:
            if db.execute("DELETE FROM probe_vote_blocks WHERE probe=?", (probe,)).rowcount:
                db.execute("INSERT INTO probe_vote_since VALUES (?,?) ON CONFLICT(probe) DO UPDATE "
                           "SET granted=MAX(probe_vote_since.granted,excluded.granted)", (probe, now))
            return 0
        db.execute("INSERT OR IGNORE INTO probe_vote_blocks VALUES (?)", (probe,))
        return withdraw_votes(db, probe, now, "voting disabled", expected_impact)


def revoke(path, probe, now=None):
    now = int(time.time()) if now is None else now
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("UPDATE probes SET revoked=? WHERE name=? AND revoked=0", (now, name(probe))).rowcount != 1:
            raise ValueError("unknown or already revoked probe")
        ensure_history(db)
        db.execute("DELETE FROM invites WHERE name=?", (probe,))
        db.execute("DELETE FROM rule_inventory WHERE probe=?", (probe,))
        db.execute("DELETE FROM rule_readers WHERE probe=?", (probe,))
        db.execute("DELETE FROM probe_vote_blocks WHERE probe=?", (probe,))
        db.execute("DELETE FROM probe_vote_since WHERE probe=?", (probe,))
        db.execute("INSERT INTO retired_probes VALUES (?,1) ON CONFLICT(probe) DO UPDATE SET revocations=revocations+1", (probe,))
        if db.execute("SELECT 1 FROM sqlite_schema WHERE name='fleet_access'").fetchone():
            for user, data in db.execute("SELECT username,policy FROM fleet_access").fetchall():
                policy = json.loads(data)
                if policy["probes"].pop(probe, None) is not None:
                    db.execute("UPDATE fleet_access SET policy=? WHERE username=?", (json.dumps(policy), user))
                    db.execute("INSERT INTO fleet_access_log(stamp,actor,username,previous,policy) VALUES (?,?,?,?,?)",
                               (now, "system", user, data, json.dumps(policy)))
            db.execute("DELETE FROM fleet_access_log WHERE revision <= (SELECT MAX(revision)-500 FROM fleet_access_log)")
        db.execute("DELETE FROM pq_status WHERE probe=?", (probe,))
        db.execute("DELETE FROM http_guard_reports WHERE probe=?", (probe,))
        db.execute("DELETE FROM probe_info_reports WHERE probe=?", (probe,))
        db.execute("DELETE FROM pulse_reports WHERE probe=?", (probe,))
        db.execute("DELETE FROM service_reports WHERE probe=?", (probe,))
        db.execute("DELETE FROM watchdog_reports WHERE probe=?", (probe,))
        db.execute("UPDATE watchdog_response SET outcome='withdrawn' WHERE probe=? AND outcome='queued'", (probe,))
        return withdraw_votes(db, probe, now, "probe revoked")


def release(path, ip, now=None, *, expected_created=None):
    ip = public_ip(ip)
    now = int(time.time()) if now is None else now
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        ensure_history(db)
        if expected_created is not None and not db.execute(
                "SELECT 1 FROM leases WHERE ip=? AND created=? AND expires>?", (ip, expected_created, now)).fetchone():
            raise ValueError("quarantine changed or expired")
        db.execute("DELETE FROM signals WHERE ip=?", (ip,))
        db.execute("UPDATE quarantine_history SET ended=?, reason='released' WHERE ip=? AND ended IS NULL AND created=("
                   "SELECT created FROM leases WHERE ip=? AND expires>?)", (now, ip, ip, now))
        return db.execute("DELETE FROM leases WHERE ip=?", (ip,)).rowcount > 0


def validated_sync(payload, now):
    if (not isinstance(payload, dict) or set(payload) - {
            "clear_rules", "info_ref", "rule_delta", "local_bans", "http_guards", "probe_info", "quorum_proof", "vote_signatures", "watchdog", "watchdog_action", "pulse", "services", "egress"} != {
            "signals", "mode", "applied", "feed_version"}
            or payload["mode"] not in ("observe", "enforce")
            or type(payload["applied"]) is not int or not 0 <= payload["applied"] <= MAX_LEASES
            or not isinstance(payload["signals"], list) or len(payload["signals"]) > MAX_SIGNALS
            or payload["feed_version"] is not None
            and (not isinstance(payload["feed_version"], str) or not re.fullmatch(r"[a-f0-9]{0,64}", payload["feed_version"]))):
        raise ValueError("invalid Fleet Guard sync")
    if type(payload.get("quorum_proof", False)) is not bool:
        raise ValueError("invalid Fleet quorum proof request")
    signatures = payload.get("vote_signatures")
    if "vote_signatures" in payload and (not isinstance(signatures, list) or len(signatures) != len(payload["signals"])
            or any(not isinstance(value, str) or not SIGNATURE.fullmatch(value) for value in signatures)):
        raise ValueError("invalid Fleet vote signatures")
    events = []
    for index, event in enumerate(payload["signals"]):
        if not isinstance(event, dict) or set(event) != {"ip", "rule", "stamp"} or type(event["stamp"]) is not int:
            raise ValueError("invalid Fleet Guard signal")
        ip, rule, stamp = public_ip(event["ip"]), name(event["rule"]), event["stamp"]
        if now - SIGNAL_LIFETIME <= stamp <= now + 30 and (not signatures or stamp <= now):
            events.append((ip, rule, min(now, stamp), signatures[index] if signatures else None))
    info = probe_info(payload["probe_info"]) if "probe_info" in payload else None
    return events, http_guard.validate_report(payload.get("http_guards", [])), info


def authorized_probe(db, digest):
    row = db.execute("SELECT name FROM probes WHERE token=? AND revoked=0", (digest,)).fetchone()
    if row is None:
        raise Denied("probe is not authorized")
    return row["name"]


def proof_leases(db):
    votes = db.execute("""
        WITH selected AS (
            SELECT l.ip, l.expires FROM leases l
            WHERE EXISTS (
                SELECT 1 FROM signals s
                JOIN signal_attestations a ON a.probe=s.probe AND a.ip=s.ip AND a.seen=s.seen
                JOIN probes p ON p.name=s.probe AND p.revoked=0
                WHERE s.ip=l.ip AND NOT EXISTS (SELECT 1 FROM probe_vote_blocks b WHERE b.probe=s.probe)
                LIMIT 1 OFFSET 1
            )
            ORDER BY l.expires DESC, l.ip LIMIT ?
        ), witnessed AS (
            SELECT l.ip, l.expires, s.probe, s.rule, s.seen, a.signature,
                ROW_NUMBER() OVER (PARTITION BY l.ip ORDER BY s.seen DESC, s.probe) AS rank
            FROM selected l
            JOIN signals s ON s.ip=l.ip
            JOIN signal_attestations a ON a.probe=s.probe AND a.ip=s.ip AND a.seen=s.seen
            JOIN probes p ON p.name=s.probe AND p.revoked=0
            WHERE NOT EXISTS (SELECT 1 FROM probe_vote_blocks b WHERE b.probe=s.probe)
        )
        SELECT * FROM witnessed WHERE rank<=? ORDER BY ip, rank
    """, (MAX_PROOF_LEASES, MAX_WITNESSES))
    leases = {}
    for row in votes:
        entry = leases.setdefault(row["ip"], {"ip": row["ip"], "expires": row["expires"], "votes": []})
        entry["votes"].append([row["probe"], row["rule"], row["seen"], row["signature"]])
    return list(leases.values())


def schedule_watchdog_action(path, raw, now):
    action = response_gate.action_fields(raw)
    response_gate.check_action_time(action, now)
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        probe = db.execute("SELECT summary FROM probes JOIN watchdog_reports ON probe=name "
                           "WHERE name=? AND revoked=0 AND sampled BETWEEN ? AND ?",
                           (action["probe"], now - watchdog.SUMMARY_TTL, now)).fetchone()
        if not probe:
            raise ValueError("the node has no fresh enrolled watchdog observation")
        summary = watchdog.validate_summary(json.loads(probe["summary"]))
        if not any(watchdog.exposure_evidence(action["probe"], summary["desired_revision"], item)[0] == action["evidence"]
                   for item in watchdog.confirmed_exposures(summary)):
            raise ValueError("the node has no confirmed watchdog evidence matching the approval")
        limit = int(os.environ.get("FLEET_WATCHDOG_SLOTS", "1"))
        if not 1 <= limit <= 4:
            raise ValueError("Fleet Watchdog slots must be between 1 and 4")
        occupied = set()
        for row in db.execute("SELECT * FROM watchdog_response"):
            previous = json.loads(row["command"])
            if previous == action:
                return row["outcome"]
            if previous["id"] == action["id"]:
                raise ValueError("watchdog approval ID has already been used")
            if now < row["budget_until"]:
                occupied.add(row["slot"])
                if row["probe"] == action["probe"]:
                    raise ValueError("the probe watchdog response budget is in effect")
        if len(occupied) >= limit:
            raise ValueError("the fleet watchdog response budget is in effect")
        available = set(range(1, limit + 1)) - occupied
        slots = {r["slot"]: r["budget_until"] for r in db.execute("SELECT slot,budget_until FROM watchdog_response")}
        slot = min(available, key=lambda n: (slots.get(n, 0), n))
        db.execute("REPLACE INTO watchdog_response VALUES (?,?,?,?,?,?)",
                   (slot, action["probe"], action["expires_at"], now + response_gate.LOCAL_COOLDOWN,
                    json.dumps(action, separators=(",", ":")), "queued"))
        db.execute("DELETE FROM watchdog_admissions WHERE accepted<?", (now - 86400,))
        db.execute("INSERT INTO watchdog_admissions VALUES (?,?)", (hash_token(action["id"]), now))
    return "queued"


def watchdog_action_status(path, now, withdraw=None, *, probe=None):
    with database(path) as db:
        if withdraw is not None:
            db.execute("BEGIN IMMEDIATE")
        rows = db.execute("SELECT * FROM watchdog_response WHERE (? IS NULL OR probe=?) "
                          "ORDER BY budget_until DESC,slot DESC", (probe, probe)).fetchall()
        row = next((r for r in rows if withdraw is None or json.loads(r["command"])["id"] == withdraw), None)
        if row is None and withdraw is not None:
            raise ValueError("no matching watchdog action")
        if row is None:
            return {"state": "idle"}
        action = json.loads(row["command"])
        outcome = row["outcome"]
        if withdraw is not None:
            if action["id"] != withdraw or outcome not in ("queued", "withdrawn"):
                raise ValueError("only a matching queued watchdog action can be withdrawn")
            db.execute("UPDATE watchdog_response SET outcome='withdrawn' WHERE slot=?", (row["slot"],))
            outcome = "withdrawn"
        elif outcome in ("queued", "applied", "pending") and row["expires"] <= now:
            outcome = "deadline_elapsed"
        return {key: action[key] for key in ("id", "probe", "target", "revision", "evidence", "expires_at")} | {"state": outcome}


def sync_watchdog_action(db, probe, raw, now, reply):
    try:
        receipt = response_gate.transport_receipt(raw) if raw is not True else None
    except ValueError:
        return
    row = db.execute("SELECT command,outcome,expires FROM watchdog_response WHERE probe=?", (probe,)).fetchone()
    if row is None:
        return
    action = json.loads(row["command"])
    if receipt is not None and receipt["id"] == action["id"]:
        if row["outcome"] != receipt["state"] and row["outcome"] not in ("cancelled", "rejected", "failed", "expired"):
            db.execute("UPDATE watchdog_response SET outcome=? WHERE probe=?", (receipt["state"], probe))
            reply["watchdog_receipt_changed"] = {"probe": probe, **receipt}
    elif row["outcome"] == "queued" and row["expires"] > now:
        reply["watchdog_action"] = action


def sync(path, node_token, payload, now, *, optional_reply=None, signed=False, connection=None, voters=None):
    digest = hash_token(token(node_token))
    with database(path) if connection is None else nullcontext(connection) as db:
        probe = authorized_probe(db, digest)
        events, guards, info = validated_sync(payload, now)
        if voters and payload["signals"]:
            if probe in voters.keys:
                if not payload.get("vote_signatures") or any(
                        not voters.verify_cached(public_ip(event["ip"]), probe, event["rule"], event["stamp"], signature)
                        for event, signature in zip(payload["signals"], payload["vote_signatures"], strict=True)):
                    raise ValueError("unverified Fleet witness")
            elif "vote_signatures" in payload:
                raise ValueError("unknown Fleet witness")
        snapshot = watchdog.validate_summary(payload["watchdog"]) if "watchdog" in payload else None
        try:
            sample = pulse.validate(payload["pulse"], now) if "pulse" in payload else None
        except ValueError:
            if not signed or optional_reply is None:
                raise
            sample = None
            optional_reply["pulse_error"] = "invalid"
        report = None
        if "services" in payload:
            import mojatinysec_services as services

            try:
                report = services.validate(payload["services"], now)
                if report["sampled"] < now - services.TTL:
                    raise ValueError("stale service inventory")
            except ValueError:
                if not signed or optional_reply is None:
                    raise
                report = None
                optional_reply["services_error"] = "invalid"
        if snapshot is not None and snapshot["observed_at"] > now + 30:
            raise ValueError("exposure observation is ahead of coordinator clock")
        reports = payload.get("local_bans", [])
        if not isinstance(reports, list) or len(reports) > LOCAL_BAN_BATCH:
            raise ValueError("invalid local ban batch")
        local_bans = []
        for entry in reports:
            if (not isinstance(entry, dict) or set(entry) != {"ip", "rule", "source", "stamp"}
                    or type(entry["stamp"]) is not int or entry["stamp"] > now + 30):
                raise ValueError("invalid local ban event")
            if entry["stamp"] >= now - HISTORY_SECONDS:
                local_bans.append((entry["stamp"], public_ip(entry["ip"]), name(entry["source"]), name(entry["rule"])))
        if connection is None:
            db.execute("BEGIN IMMEDIATE")
        probe = authorized_probe(db, digest)
        if ("info_ref" in payload or "rule_delta" in payload) and (not signed or optional_reply is None):
            raise Denied("rule inventory requires a signed sync")
        if "clear_rules" in payload:
            if not signed or payload["clear_rules"] is not True or "rule_delta" in payload or info is None:
                raise Denied("invalid rule inventory withdrawal")
            db.execute("DELETE FROM rule_inventory WHERE probe=?", (probe,))
        if "info_ref" in payload:
            ref = payload["info_ref"]
            if info is not None or not isinstance(ref, str) or not rules.DIGEST.fullmatch(ref):
                raise ValueError("invalid inventory reference")
            record = db.execute("SELECT info FROM probe_info_reports WHERE probe=?", (probe,)).fetchone()
            if record and signal_receipt(json.loads(record[0])) == ref:
                optional_reply["info_ack"] = ref
        elif signed and info and optional_reply is not None:
            optional_reply["info_ack"] = signal_receipt(info)
        if "rule_delta" in payload and optional_reply and "info_ack" in optional_reply:
            try:
                optional_reply["rule_ack"] = rules.receive(db, probe, payload["rule_delta"], now)
            except ValueError:
                # Validation precedes the inventory write. Keep core sync available.
                optional_reply["rule_error"] = "invalid"
        db.execute("DELETE FROM rule_inventory WHERE sampled<?", (now - 86400,))
        if signed:
            sharing = 0 if "clear_rules" in payload else 1 if "rule_delta" in payload else None
            db.execute("INSERT INTO pq_status VALUES (?,?,?) ON CONFLICT(probe) DO UPDATE SET "
                       "verified=excluded.verified,sharing=COALESCE(excluded.sharing,pq_status.sharing)",
                       (probe, now, sharing))
        if report is not None:
            db.execute("INSERT INTO service_reports VALUES (?,?,?) ON CONFLICT(probe) DO UPDATE SET "
                       "sampled=excluded.sampled,summary=excluded.summary WHERE excluded.sampled > service_reports.sampled",
                       (probe, report["sampled"], services.encode(report).decode()))
            if optional_reply is not None:
                optional_reply["services_ack"] = signal_receipt(report)
        if sample is not None:
            db.execute("INSERT INTO pulse_reports VALUES (?,?,?) ON CONFLICT(probe) DO UPDATE SET "
                       "sampled=excluded.sampled,summary=excluded.summary WHERE excluded.sampled > pulse_reports.sampled",
                       (probe, sample["sampled"], json.dumps(sample, separators=(",", ":"))))
        if optional_reply is not None and "watchdog_action" in payload:
            sync_watchdog_action(db, probe, payload["watchdog_action"], now, optional_reply)
        if snapshot is not None and snapshot["observed_at"] >= now - watchdog.SUMMARY_TTL:
            db.execute("INSERT INTO watchdog_reports VALUES (?,?,?) ON CONFLICT(probe) DO UPDATE SET "
                       "sampled=excluded.sampled,summary=excluded.summary WHERE excluded.sampled > watchdog_reports.sampled",
                       (probe, snapshot["observed_at"], json.dumps(snapshot, separators=(",", ":"))))
        db.execute("DELETE FROM service_reports WHERE sampled<?", (now - 86400,))
        db.execute("DELETE FROM local_ban_history WHERE seen<?", (now - HISTORY_SECONDS,))
        if local_bans:
            db.executemany("INSERT OR IGNORE INTO local_ban_history (probe,seen,ip,source,rule) VALUES (?,?,?,?,?)",
                           ((probe, *entry) for entry in local_bans))
            db.execute("DELETE FROM local_ban_history WHERE (seen,probe,ip,source,rule) <="
                       "(SELECT seen,probe,ip,source,rule FROM local_ban_history "
                       "ORDER BY seen DESC,probe DESC,ip DESC,source DESC,rule DESC LIMIT 1 OFFSET ?)",
                       (MAX_LOCAL_BAN_HISTORY,))
        if events:
            if db.execute("SELECT 1 FROM probe_vote_blocks WHERE probe=?", (probe,)).fetchone():
                events = []
            elif grant := db.execute("SELECT granted FROM probe_vote_since WHERE probe=?", (probe,)).fetchone():
                events = [event for event in events if event[2] > grant["granted"]]
        db.execute("UPDATE probes SET seen=?, mode=?, applied=? WHERE name=?", (now, payload["mode"], payload["applied"], probe))
        if info is not None:
            db.execute("INSERT INTO probe_info_reports VALUES (?,?) ON CONFLICT(probe) DO UPDATE SET info=excluded.info "
                       "WHERE info!=excluded.info", (probe, json.dumps(info, sort_keys=True)))
        elif "info_ref" not in payload:
            db.execute("DELETE FROM probe_info_reports WHERE probe=?", (probe,))
        if guards:
            db.execute("INSERT INTO http_guard_reports VALUES (?,?) ON CONFLICT(probe) DO UPDATE SET guards=excluded.guards "
                       "WHERE guards!=excluded.guards", (probe, json.dumps(guards, sort_keys=True)))
        else:
            db.execute("DELETE FROM http_guard_reports WHERE probe=?", (probe,))
        db.execute("INSERT INTO probe_history (bucket,probe,mode,applied) VALUES (?,?,?,?) "
                   "ON CONFLICT(bucket,probe) DO UPDATE SET mode=excluded.mode, applied=excluded.applied "
                   "WHERE mode!=excluded.mode OR applied!=excluded.applied",
                   (now // HEARTBEAT_BUCKET * HEARTBEAT_BUCKET, probe, payload["mode"], payload["applied"]))
        db.execute("DELETE FROM probe_history WHERE bucket<?", (now - HISTORY_SECONDS,))
        db.execute("DELETE FROM quarantine_history WHERE expires<?", (now - HISTORY_SECONDS,))
        db.execute("DELETE FROM signals WHERE seen<?", (now - SIGNAL_LIFETIME,))
        db.execute("DELETE FROM signal_attestations WHERE seen<?", (now - SIGNAL_LIFETIME,))
        db.execute("DELETE FROM leases WHERE expires<=?", (now,))
        meta = db.execute("SELECT quorum,window,ttl FROM metadata").fetchone()
        fresh = set()
        for ip, rule, stamp, signature in events:
            changed = db.execute("INSERT INTO signals (probe,ip,rule,seen) VALUES (?,?,?,?) "
                                 "ON CONFLICT(probe,ip) DO UPDATE SET rule=excluded.rule, seen=excluded.seen "
                                 "WHERE excluded.seen>signals.seen", (probe, ip, rule, stamp)).rowcount
            if signature and (changed or db.execute("SELECT 1 FROM signals WHERE probe=? AND ip=? AND seen=? AND rule=?",
                                                     (probe, ip, stamp, rule)).fetchone()):
                db.execute("INSERT INTO signal_attestations VALUES (?,?,?,?) ON CONFLICT(probe,ip) DO UPDATE "
                           "SET seen=excluded.seen,signature=excluded.signature "
                           "WHERE excluded.seen>signal_attestations.seen", (probe, ip, stamp, signature))
            if changed and stamp >= now - meta["window"]:
                fresh.add(ip)
        if events:
            db.execute("DELETE FROM signals WHERE probe=? AND ip NOT IN "
                       "(SELECT ip FROM signals WHERE probe=? ORDER BY seen DESC,ip LIMIT 2048)", (probe, probe))
        count = db.execute("SELECT COUNT(*) FROM leases").fetchone()[0]
        created = []
        for ip in sorted(fresh):
            if count >= MAX_LEASES:
                break
            witnesses = [dict(row) for row in db.execute(
                "SELECT probe,rule,seen FROM signals WHERE ip=? AND seen>=? ORDER BY seen DESC,probe LIMIT ?",
                (ip, now - meta["window"], meta["quorum"]))]
            if len(witnesses) != meta["quorum"]:
                continue
            lease = (ip, now, now + meta["ttl"], json.dumps(witnesses))
            if db.execute("INSERT OR IGNORE INTO leases VALUES (?,?,?,?)", lease).rowcount:
                count += 1
                db.execute("INSERT INTO quarantine_history (ip,created,expires,evidence) VALUES (?,?,?,?)", lease)
                created.append({"ip": ip, "expires": lease[2], "evidence": witnesses})
        if created:
            db.execute("DELETE FROM quarantine_history WHERE id<=(SELECT id FROM quarantine_history "
                       "ORDER BY id DESC LIMIT 1 OFFSET ?)", (MAX_QUARANTINE_HISTORY,))
        if payload.get("quorum_proof"):
            return probe, proof_leases(db), created
        rows = db.execute("SELECT ip,expires FROM leases ORDER BY ip").fetchall()
    return probe, [dict(row) for row in rows], created


def audit(event, **fields):
    print(json.dumps({"event": event, "timestamp": time.time(), **fields}), flush=True)


def exposure_view(path, now, *, admissions=False):
    with database(path) as db:
        probes = [{"probe": row["name"], "last_sync": row["seen"],
                   "summary": json.loads(row["summary"]) if row["summary"] is not None else None}
                  for row in db.execute("SELECT name, seen, summary FROM probes LEFT JOIN watchdog_reports "
                                        "ON watchdog_reports.probe=name WHERE revoked=0 ORDER BY name LIMIT ?",
                                        (MAX_PROBES,))]
        view = {"exported_at": now, "probes": probes}
        if admissions:
            view["admissions"] = [row[0] for row in db.execute(
                "SELECT digest FROM watchdog_admissions WHERE accepted>=? ORDER BY accepted DESC LIMIT 400", (now-86400,))]
    return view


def export_exposure_view(state, output, *, admissions=False):
    parent = output.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        raise ValueError("Fleet exposure view needs an operator-owned directory without shared write access")
    if output.resolve() == state.resolve():
        raise ValueError("Fleet exposure view requires an output separate from the coordinator database")
    try:
        mcp.read_view(output)
    except FileNotFoundError:
        pass
    watchdog.write_document(output, exposure_view(state, int(time.time()), admissions=admissions), mode=0o640)


def exposure_view_worker(state, output, audit_log, stop, admissions=False):
    healthy = True
    while not stop.is_set():
        try:
            export_exposure_view(state, output, admissions=admissions)
        except (OSError, ValueError, RecursionError, sqlite3.Error):
            if healthy:
                audit_log.emit("fleet_watchdog_view_unavailable", 4)
            healthy = False
        else:
            if not healthy:
                audit_log.emit("fleet_watchdog_view_restored")
            healthy = True
        stop.wait(15)


def dashboard_data(path, now, days=1, *, probe="", ip="", rule=""):
    # Filter before the display cap so an older match is still discoverable.
    args = {"probe": probe, "ip": ip, "rule": rule, "now": now, "since": now - days * 86400,
            "hour": now - SIGNAL_LIFETIME, "week": now - HISTORY_SECONDS}
    event_filter = "".join(" AND " + field + "=:" + field for field in ("probe", "ip", "rule") if args[field])
    lease_filter = " AND ip=:ip" if ip else ""
    if probe or rule:
        lease_filter += " AND EXISTS (SELECT 1 FROM json_each(evidence) WHERE 1"
        for field in ("probe", "rule"):
            if args[field]:
                lease_filter += f" AND json_extract(value,'$.{field}')=:{field}"
        lease_filter += ")"

    interval = 3600 if days == 1 else 86400
    columns = 24 if days == 1 else 7
    first = now // interval * interval - (columns - 1) * interval
    periods = tuple(range(first, first + columns * interval, interval))
    with database(path) as db:
        db.execute("BEGIN")
        probes = [dict(row) for row in db.execute(
            "SELECT name,joined,seen,mode,applied,revoked,info,"
            "NOT EXISTS (SELECT 1 FROM probe_vote_blocks WHERE probe=name) AS can_vote "
            "FROM probes LEFT JOIN probe_info_reports ON name=probe "
            "ORDER BY (revoked!=0),name LIMIT 256")]
        active = [dict(row) for row in db.execute(
            "SELECT ip,created,expires,evidence FROM leases WHERE expires>:now" + lease_filter
            + " ORDER BY created DESC,ip LIMIT 100", args)]
        signals = [dict(row) for row in db.execute(
            "SELECT probe,ip,rule,seen FROM signals WHERE seen>=:hour" + event_filter
            + " ORDER BY seen DESC,probe,ip LIMIT 101", args)]
        total = db.execute("SELECT COUNT(*) FROM leases WHERE expires>:now" + lease_filter, args).fetchone()[0]
        meta = dict(db.execute("SELECT quorum,window,ttl FROM metadata").fetchone())
        heartbeats = {(row["probe"], row["period"]): (row["samples"], row["enforcing"], row["applied"])
                      for row in db.execute(
                          "SELECT probe,bucket / ? * ? AS period,COUNT(*) AS samples,"
                          "SUM(mode='enforce') AS enforcing,MAX(applied) AS applied "
                          "FROM probe_history WHERE bucket>=? AND bucket<=? GROUP BY probe,period",
                          (interval, interval, first, now))}
        archived = [dict(row) for row in db.execute(
            "SELECT ip,evidence,created,COALESCE(ended,expires) AS finished,COALESCE(reason,'expired') AS reason "
            "FROM quarantine_history WHERE (ended IS NOT NULL OR expires<=:now) AND expires>=:week AND "
            "COALESCE(ended,expires)>=:since" + lease_filter + " ORDER BY finished DESC,id DESC LIMIT 101", args)]
        local_bans = [dict(row) for row in db.execute(
            "SELECT seen,probe,ip,source,rule FROM local_ban_history WHERE seen BETWEEN :since AND :now"
            + event_filter + " ORDER BY seen DESC,probe DESC,ip DESC,source DESC,rule DESC LIMIT 101", args)]
        ban_totals = [tuple(row) for row in db.execute(
            "SELECT probe,seen/3600*3600,count(*) FROM local_ban_history WHERE seen BETWEEN :since AND :now"
            + event_filter + " GROUP BY probe,seen/3600", args)]
        receipt = db.execute("SELECT probe,expires,outcome FROM watchdog_response "
                             "WHERE (?='' OR probe=?) ORDER BY budget_until DESC,slot DESC LIMIT 1", (probe, probe)).fetchone()
        service_reports = [(row["probe"], json.loads(row["summary"])) for row in db.execute(
            "SELECT probe,summary FROM service_reports JOIN probes ON probe=name WHERE revoked=0 "
            "AND (?='' OR probe=?) ORDER BY probe", (probe, probe))]
        pulses = [(row["probe"], json.loads(row["summary"])) for row in db.execute(
            "SELECT probe,summary FROM pulse_reports JOIN probes ON probe=name WHERE revoked=0 ORDER BY probe")]
        watchdogs = [(row["probe"], json.loads(row["summary"])) for row in db.execute(
            "SELECT probe,summary FROM watchdog_reports JOIN probes ON probe=name WHERE revoked=0 ORDER BY probe")]
        guard_reports = db.execute(
            "SELECT probe,seen,guards FROM http_guard_reports JOIN probes ON probe=name "
            "WHERE revoked=0 ORDER BY probe").fetchall()
    names = [row["name"] for row in probes]
    if probe:
        probes = [row for row in probes if row["name"] == probe]
        heartbeats = {k: v for k, v in heartbeats.items() if k[0] == probe}
        pulses = [row for row in pulses if row[0] == probe]
        watchdogs = [row for row in watchdogs if row[0] == probe]
        guard_reports = [row for row in guard_reports if row["probe"] == probe]
        if receipt and receipt["probe"] != probe:
            receipt = None
    for row in probes:
        row["info"] = json.loads(row["info"]) if row["info"] is not None else None
    guards = [(row["probe"], row["seen"], guard) for row in guard_reports for guard in json.loads(row["guards"])]
    capped = [k for k, rows in (("signals", signals), ("archived", archived), ("local_bans", local_bans)) if len(rows) > 100]
    if total > len(active):
        capped.append("leases")
    return {"probes": probes, "leases": active, "signals": signals[:100], "total": total, "days": days,
            "names": names, "filters": {"probe": probe, "ip": ip, "rule": rule}, "capped": capped,
            "receipt": dict(receipt) if receipt else None,
            "periods": periods, "interval": interval, "heartbeats": heartbeats, "archived": archived[:100],
            "http_guards": guards, "local_bans": local_bans[:100], "ban_totals": ban_totals, "watchdogs": watchdogs, "pulses": pulses, "services": service_reports, **meta}


def dashboard(data, now, **options):
    from mojatinysec_console import render

    return render(data, now, **options)


def peer_network(value):
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.version, int(ip) if ip.version == 4 else int(ip) >> 80)


class PeerRate:
    def __init__(self, burst=PEER_REQUEST_BURST, rate=PEER_REQUEST_RATE):
        self.burst = burst
        self.rate = rate
        self.budgets = OrderedDict()

    def accept(self, peer, now):
        credit, previous = self.budgets.pop(peer, (self.burst, now))
        credit = min(self.burst, credit + (now - previous) * self.rate)
        allowed = credit >= 1
        self.budgets[peer] = (credit - 1 if allowed else credit, now)
        if len(self.budgets) > MAX_PEER_BUDGETS:
            self.budgets.popitem(last=False)
        return allowed


class Coordinator(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, port, path, bind="127.0.0.1", tls=None, dashboard_auth="basic", *, emit=None,
                 trusted_edge_peer=False, runtime=None):
        interface = ipaddress.ip_address(bind)
        if not interface.is_loopback and tls is None:
            raise ValueError("native TLS is required when binding Fleet Guard outside loopback")
        if dashboard_auth not in ("basic", "authelia"):
            raise ValueError("unknown Fleet Guard dashboard authentication mode")
        if dashboard_auth == "authelia" and (not interface.is_loopback or tls is not None):
            raise ValueError("Authelia dashboard authentication requires a private loopback listener behind Caddy")
        if trusted_edge_peer and dashboard_auth != "authelia":
            raise ValueError("gateway peer validation requires the private Authelia listener")
        if interface.version == 6:
            self.address_family = socket.AF_INET6
        self.path = path
        self.tls = tls
        self.dashboard_auth = dashboard_auth
        self.trusted_edge_peer = trusted_edge_peer
        self.access = None
        self.actions = None
        self.inspector = None
        if inspector := os.environ.get("FLEET_INSPECTOR_SOCKET"):
            from mojatinysec_inspector import Client

            with database(path) as db:
                url = db.execute("SELECT url FROM metadata").fetchone()[0]
            self.inspector = Client(inspector, os.environ.get("FLEET_INSPECTOR_CREDENTIAL", ""), url,
                                    trusted=trusted_edge_peer, basic=dashboard_auth == "basic")
        if operators := os.environ.get("FLEET_DASHBOARD_OPERATORS", ""):
            from mojatinysec_console import Actions

            if dashboard_auth != "authelia" or not trusted_edge_peer:
                raise ValueError("dashboard actions require the private Authelia gateway")
            with database(path) as db:
                url = db.execute("SELECT url FROM metadata").fetchone()[0]
            self.actions = Actions(operators, url)
        self.emit = emit or audit
        self.integrations = None
        if admins := os.getenv("FLEET_INTEGRATION_ADMINS"):
            if dashboard_auth != "authelia" or not trusted_edge_peer:
                raise ValueError("integration administration requires the private Authelia gateway")
            from mojatinysec_integrations import Integrations

            with database(path) as db:
                url = db.execute("SELECT url FROM metadata").fetchone()[0]
            self.integrations = Integrations(admins, url, path, self.emit, runtime)
            self.integrations.inspector = self.inspector
            self.emit = self.integrations.emit
        self.egress = None
        self.desk = None
        if os.environ.get("FLEET_EGRESS") == "1":
            try:
                from mojatinysec_egress.review import Desk
                from mojatinysec_egress.store import Store

                self.egress = Store(Path(path).with_suffix(".egress.sqlite3"), self.emit)
                self.egress.integrations = self.integrations
                self.desk = Desk(self, os.getenv("FLEET_EGRESS_VIEWERS", "{}"), os.getenv("FLEET_EGRESS_DIR"))
            except (ImportError, ValueError, OSError, sqlite3.Error, TypeError, RecursionError):
                self.egress = None
                self.emit("fleet_egress_unavailable")
        self.restricted_profiles = {}
        if os.getenv("FLEET_INVITE_SOCKET") and not os.getenv("FLEET_ACCESS_ADMINS"):
            raise ValueError("Fleet invitations require FLEET_ACCESS_ADMINS")
        if os.getenv("FLEET_REQUIRE_PROFILE", "0") != "0" and not os.getenv("FLEET_ACCESS_ADMINS"):
            raise ValueError("FLEET_REQUIRE_PROFILE requires FLEET_ACCESS_ADMINS")
        if managers := os.getenv("FLEET_ACCESS_ADMINS"):
            from mojatinysec_access import Access

            if not self.actions or os.getenv("FLEET_EGRESS") == "1" and not self.desk:
                raise ValueError("Access administration requires Fleet operators and configured services")
            self.access = Access(managers, url, self)
            self.actions.access = self.access
            if self.integrations:
                self.integrations.access = self.access
        elif dashboard_auth == "authelia":
            from mojatinysec_access import retained_networks

            self.restricted_profiles = retained_networks(path)
        self.voters = None
        self.unverified_relay_warned = False
        voter_config = os.environ.get("FLEET_VOTER_KEYS", "")
        if voter_config:
            raw = json.loads(voter_config)
            if not isinstance(raw, dict) or set(raw) != {"realm", "trusted_keys"}:
                raise ValueError("Fleet voter registry requires realm and trusted_keys")
            self.voters = QuorumProof(raw)
        with database(path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            ensure_history(db)
            db.execute("CREATE TABLE IF NOT EXISTS voter_registry (digest TEXT PRIMARY KEY)")
            digest = signal_receipt(raw) if self.voters else hash_token("")
            if not db.execute("SELECT 1 FROM voter_registry WHERE digest=?", (digest,)).fetchone():
                if self.voters or db.execute("SELECT 1 FROM voter_registry").fetchone():
                    db.execute("DELETE FROM signal_attestations")
                db.execute("DELETE FROM voter_registry")
                db.execute("INSERT INTO voter_registry VALUES (?)", (digest,))
        self.slots = BoundedSemaphore(MAX_CONNECTIONS)
        self.front = BoundedSemaphore(MAX_CONNECTIONS - 4)
        self.worker = local()
        self.peer_lock = Lock()
        self.peers = Counter()
        self.rate = PeerRate()
        self.auth_backoff = PeerRate(AUTH_FAILURE_BURST, AUTH_FAILURE_RATE) if tls else None
        self.admission_limited = Counter()
        self.admission_log_at = 0
        self.proxy_auth_failures = 0
        self.proxy_auth_log_at = 0
        self.reportedip_warning_at = 0
        super().__init__((bind, port), Handler)
        if self.integrations:
            self.integrations.start()
        if self.desk:
            self.desk.start()

    def server_close(self):
        if self.integrations:
            self.integrations.close()
        if self.desk:
            self.desk.close()
        super().server_close()

    def report_admission_limits(self, reason=None):
        now = time.monotonic()
        with self.peer_lock:
            if reason is not None:
                self.admission_limited[reason] += 1
            if not self.admission_limited or now < self.admission_log_at:
                return
            self.admission_log_at = now + ADMISSION_LOG_INTERVAL
            counts = dict(self.admission_limited)
            self.admission_limited.clear()
        self.emit("fleet_admission_limited", **counts)

    def service_actions(self):
        self.report_admission_limits()
        self.report_proxy_auth_failures()

    def report_proxy_auth_failures(self, failed=False):
        now = time.monotonic()
        with self.peer_lock:
            if failed:
                self.proxy_auth_failures += 1
            if not self.proxy_auth_failures or now < self.proxy_auth_log_at:
                return
            count, self.proxy_auth_failures = self.proxy_auth_failures, 0
            self.proxy_auth_log_at = now + ADMISSION_LOG_INTERVAL
        self.emit("fleet_dashboard_auth_failed", gateway=True, count=count)

    def admit_peer(self, peer, max_connections):
        with self.peer_lock:
            if self.peers[peer] >= max_connections:
                reason = "peer_concurrency"
            elif not self.rate.accept(peer, time.monotonic()):
                reason = "peer_rate"
            else:
                self.peers[peer] += 1
                return True
        self.report_admission_limits(reason)
        return False

    def release_peer(self, peer):
        with self.peer_lock:
            self.peers[peer] -= 1
            if not self.peers[peer]:
                del self.peers[peer]

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            self.report_admission_limits("global_concurrency")
            return
        if not self.front.acquire(blocking=False):
            self.slots.release()
            self.shutdown_request(request)
            self.report_admission_limits("preauth_concurrency")
            return
        if self.tls and not self.admit_peer(peer_network(address[0]), MAX_PEER_CONNECTIONS):
            self.front.release()
            self.slots.release()
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.front.release()
            self.release_slot(address)
            raise

    def release_slot(self, address):
        if self.tls:
            self.release_peer(peer_network(address[0]))
        self.slots.release()

    def authenticated(self):
        if self.worker.front:
            self.front.release()
            self.worker.front = False

    def process_request_thread(self, request, address):
        self.worker.front = True
        try:
            if self.tls:
                request.settimeout(TLS_HANDSHAKE_TIMEOUT)
                try:
                    request = self.tls.wrap_socket(request, server_side=True)
                except OSError:
                    self.close_request(request)
                    return
            super().process_request_thread(request, address)
        finally:
            self.authenticated()
            self.release_slot(address)

    def reportedip(self, version):
        if version is None:
            return {}
        path = self.path.with_name(REPORTEDIP_NAME)
        try:
            with path.open("rb") as file:
                content = file.read(MAX_RESPONSE // 2 + 1)
            if len(content) > MAX_RESPONSE // 2:
                raise ValueError("Fleet Guard ReportedIP snapshot is too large")
            digest = hashlib.sha256(content).hexdigest()
            return {"feed_version": digest, "reportedip": content.decode("utf-8") if digest != version else None}
        except FileNotFoundError:
            return {"feed_version": "", "reportedip": None}
        except (OSError, ValueError) as error:
            now = time.monotonic()
            with self.peer_lock:
                warn = now >= self.reportedip_warning_at
                if warn:
                    self.reportedip_warning_at = now + 60
            if warn:
                self.emit("fleet_reportedip_unavailable", level=4, detail=str(error)[:180])
            # Keep the probe's last accepted feed and its original expiries.
            return {"feed_version": version, "reportedip": None}


class DeadlineInput(io.RawIOBase):
    def __init__(self, connection, deadline):
        self.connection = connection
        self.deadline = deadline
        self.remaining = MAX_HTTP_INPUT

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining_time = self.deadline - time.monotonic()
        if remaining_time <= 0 or self.remaining <= 0:
            raise TimeoutError("Fleet Guard input budget exceeded")
        self.connection.settimeout(remaining_time)
        size = self.connection.recv_into(buffer, min(len(buffer), self.remaining))
        self.remaining -= size
        return size


class Handler(BaseHTTPRequestHandler):
    server_version = "MojaTinySec"
    sys_version = ""

    def setup(self):
        self.edge_peer = None
        self.dashboard_peer = None
        super().setup()
        self.deadline = time.monotonic() + HTTP_DEADLINE
        self.rfile.close()
        self.rfile = io.BufferedReader(DeadlineInput(self.connection, self.deadline))

    def parse_request(self):
        if not super().parse_request():
            return False
        if not self.server.trusted_edge_peer or not ipaddress.ip_address(self.client_address[0]).is_loopback:
            return True
        peers = self.headers.get_all(EDGE_PEER_HEADER) or []
        if not peers:
            self.respond(403, {"error": "gateway peer required"})
            return False
        try:
            if len(peers) != 1 or len(peers[0]) > 45 or "%" in peers[0]:
                raise ValueError
            peer = peer_network(peers[0])
            address = ipaddress.ip_address(peers[0])
            self.dashboard_peer = getattr(address, "ipv4_mapped", None) or address
        except ValueError:
            self.respond(400, {"error": "invalid gateway peer"})
            return False
        if not self.server.admit_peer(peer, MAX_GATEWAY_PEER_CONNECTIONS):
            self.respond(429, {"error": "gateway peer limit reached"}, headers=(("Retry-After", "1"),))
            return False
        self.edge_peer = peer
        return True

    def finish(self):
        try:
            super().finish()
        finally:
            if self.edge_peer is not None:
                self.server.release_peer(self.edge_peer)

    def log_message(self, *_):
        pass

    def write_timeout(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Fleet Guard request deadline exceeded")
        self.connection.settimeout(remaining)

    def flush_headers(self):
        self.write_timeout()
        super().flush_headers()

    def respond(self, status, body, mime="application/json", headers=()):
        content = (json.dumps(body, ensure_ascii=True) if mime == "application/json" else body).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            console = mime.startswith("text/html")
            self.send_header("Referrer-Policy", "same-origin" if console and (self.server.actions or self.server.inspector or self.server.integrations or self.server.desk) else "no-referrer")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            forms = "'self'" if console else "'none'"
            scripts = ""
            if console and self.command == "GET":
                from mojatinysec_console import REFRESH_HASH, REFRESH_TAG

                hashes = []
                if body.endswith(REFRESH_TAG + "</body></html>"):
                    hashes.append(REFRESH_HASH)
                if self.server.desk and '<section id="traffic-map"' in body:
                    from mojatinysec_egress.routes import script_hash

                    hashes.append(script_hash())
                    scripts = "; connect-src 'self'"
                if self.server.desk and '<section id="flow-names"' in body:
                    from mojatinysec_egress.name_panel import HASH

                    hashes.append(HASH)
                if hashes:
                    scripts += "; script-src " + " ".join(f"'sha256-{value}'" for value in hashes)
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                             "frame-ancestors 'none'; base-uri 'none'; form-action " + forms + scripts)
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            self.write_timeout()
            self.wfile.write(content)
        except (ConnectionError, ssl.SSLError):
            self.close_connection = True

    def dashboard_identity(self):
        if self.server.dashboard_auth != "authelia":
            return "admin" if self.basic_dashboard_auth() else None
        identities = self.headers.get_all(ADMIN_PROXY_HEADER) or []
        if (not ipaddress.ip_address(self.client_address[0]).is_loopback
                or len(identities) != 1 or not ADMIN_IDENTITY.fullmatch(identities[0])
                or identities[0].lower() in ("basic-reader", "system")):
            self.server.emit("fleet_dashboard_auth_failed", peer=self.client_address[0], gateway=True)
            self.respond(403, {"error": "dashboard requires the authenticated gateway"})
            return None
        admitted = True
        if self.server.access:
            admitted = self.server.access.admits(identities[0], self.dashboard_peer)
        elif profile := self.server.restricted_profiles.get(identities[0]):
            from mojatinysec_access import matches

            admitted = not profile["suspended"] and matches(profile.get("networks"), self.dashboard_peer)
        if not admitted:
            self.server.emit("fleet_dashboard_access_denied", actor=identities[0], gateway=True)
            self.respond(403, {"error": "Fleet access denied. Check profile and network. / Verifica profilo e rete."})
            return None
        return identities[0]

    def do_GET(self):
        from mojatinysec_console import export, query

        try:
            options = query(self.path, self.headers.get("Accept-Language", ""))
        except (ValueError, ImportError):
            self.respond(404, {"error": "not found"})
            return
        actor = self.dashboard_identity()
        if actor is None:
            return
        if self.server.access and "lang" not in dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)):
            options["lang"] = self.server.access.records.get(actor, {}).get("locale", options["lang"])
        now = int(time.time())
        try:
            info = None
            if self.server.integrations:
                from mojatinysec_integrations import View

                info = View(self.server.integrations, actor, now, options["lang"])
            if options.get("view") == "integrations" and not (info and info.admin):
                self.respond(404, {"error": "not found"})
                return
            manager = self.server.access
            access = "enabled" if manager and actor in manager.operators else ""
            if options.get("view") == "access":
                if not access or ("user" in options and options["user"] not in manager.records):
                    self.respond(404, {"error": "not found"})
                    return
                access = manager.render(actor, options, now, self.dashboard_peer)
            actions = self.server.actions
            form = actions.forms(actor, now, options["lang"]) if actions else None
            data = dashboard_data(self.server.path, now, days=7 if options.get("range") == "7d" else 1,
                                  **{k: options[k] for k in ("probe", "ip", "rule") if k in options})
            if options.get("export"):
                self.server.emit("fleet_dashboard_export", actor=actor, days=data["days"])
                self.respond(200, export(data, now), headers=(("Content-Disposition", 'attachment; filename="fleet.json"'),))
                return
            view = options.get("view", "all")
            if view in ("nodes", "rules"):
                with database(self.server.path) as db:
                    data["channels"] = {r[0]: (r[1], r[2]) for r in db.execute(
                        "SELECT name,verified,sharing FROM probes JOIN pq_peers ON name=pq_peers.probe "
                        "LEFT JOIN pq_status ON name=pq_status.probe WHERE revoked=0")}
            if view != "rules":
                scope = set()
            elif manager:
                scope = manager.rule_scope(actor)
            elif self.server.dashboard_auth == "basic":
                scope = set(data["names"])
            else:
                scope = set()
            data["rule_scope"] = scope
            # Keep the existing summary accessible. Only load authorized full definitions.
            if view == "rules" and options.get("probe") in scope:
                with database(self.server.path) as db:
                    data["rule_reports"] = rules.reports(db, {options["probe"]}, now)
            elif scope and options.get("rule") and not options.get("probe"):
                with database(self.server.path) as db:
                    data["rule_reports"] = rules.reports(db, scope, now, only_rule=options["rule"])
            if view == "inspector" and not self.server.inspector:
                self.respond(404, {"error": "not found"})
                return
            panel = ""
            if view == "integrations":
                panel = "enabled" if self.server.inspector else ""
            elif self.server.inspector:
                panel = self.server.inspector.panel(actor, options, now) if view in ("inspector", "all") else "enabled"
            desk = self.server.desk
            outbound = "enabled" if desk and desk.authorized(actor) else ""
            traffic = ""
            if view == "all" and outbound:
                from mojatinysec_egress.routes import overview

                try:
                    traffic = overview(desk, data, actor, options, now)
                except (sqlite3.Error, OSError):
                    self.server.emit("fleet_map_unavailable")
                    traffic = "<section>" + ("Mappa non disponibile" if options["lang"] == "it" else "Map unavailable") + "</section>"
            if view == "egress":
                if not outbound:
                    self.respond(404, {"error": "not found"})
                    return
                from mojatinysec_egress.panel import render

                outbound = render(desk, data, actor, options, now)
            content = dashboard(data, now, info=info, egress=outbound, traffic=traffic, access=access, selection=options, lang=options["lang"], view=view, action_form=form,
                                inspector=panel, case=options.get("case"))
        except (OSError, sqlite3.Error):
            self.respond(503, {"error": "coordinator unavailable"})
            return
        self.respond(200, content, "text/html; charset=utf-8")

    def dashboard_post(self):
        access = self.path == "/admin/access"
        inspector = self.path == "/admin/inspector"
        outbound = self.path == "/admin/egress"
        actions = self.server.inspector if inspector else self.server.desk if outbound else self.server.actions
        if access:
            actions = self.server.access
        if self.path == "/admin/integrations":
            actions = self.server.integrations
        if actions is None:
            self.respond(404, {"error": "not found"})
            return
        actor = self.dashboard_identity()
        if actor is None:
            return
        try:
            if ((not inspector and not actions.allowed(actor)) or self.headers.get_all("Origin") != [actions.origin]
                    or self.headers.get_all("Sec-Fetch-Site", ["same-origin"]) != ["same-origin"]
                    or self.headers.get_all("Content-Type") != ["application/x-www-form-urlencoded"]
                    or self.headers.get_all("Transfer-Encoding")):
                raise ValueError
            lengths = self.headers.get_all("Content-Length", [])
            limit = 8192 if inspector or outbound or access else 4096 if self.path == "/admin/integrations" else 1024
            if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,4}", lengths[0]) or not 1 <= int(lengths[0]) <= limit:
                raise ValueError
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError
            if self.server.access and not self.server.access.admits(actor, self.dashboard_peer):
                raise ValueError
            extra = {"peer": self.dashboard_peer} if access else {}
            content = actions.submit(self.server, actor, raw.decode("ascii"), int(time.time()), **extra)
            if inspector or ((outbound or access) and content.startswith("/?")):
                self.respond(303, {}, headers=(("Location", content),))
                return
        except ProfileError as error:
            self.server.emit("fleet_action_denied", actor=actor)
            self.respond(403, actions.error_page(error), "text/html; charset=utf-8")
        except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
            self.server.emit("fleet_action_denied", actor=actor)
            self.respond(403, {"error": "Action unavailable. Refresh Fleet Guard. / Aggiorna Fleet Guard e riprova."})
        except (sqlite3.Error, OSError):
            self.respond(503, {"error": "coordinator unavailable"})
        else:
            self.respond(200, content, "text/html; charset=utf-8")

    def basic_dashboard_auth(self):
        headers = self.headers.get_all("Authorization") or []
        auth = headers[0] if len(headers) == 1 else ""
        try:
            if not auth.startswith("Basic ") or len(auth) > 256:
                raise ValueError
            user, sep, password = base64.b64decode(auth[6:], validate=True).decode("ascii").partition(":")
            supplied = hash_token(token(password))
            if not sep or user != "admin":
                raise ValueError
            try:
                with database(self.server.path) as db:
                    row = db.execute("SELECT admin FROM metadata").fetchone()
                if row is None or not isinstance(row[0], str) or not re.fullmatch(r"[a-f0-9]{64}", row[0]):
                    raise ValueError("invalid Fleet dashboard verifier")
            except (OSError, sqlite3.Error, ValueError):
                self.respond(503, {"error": "coordinator unavailable"})
                return False
            if not hmac.compare_digest(row[0], supplied):
                raise ValueError
        except ValueError:
            if headers:
                # Direct TLS sees the connection source. A loopback HTTP proxy shares its address.
                if self.server.auth_backoff is not None:
                    peer = peer_network(self.client_address[0])
                    with self.server.peer_lock:
                        allowed = self.server.auth_backoff.accept(peer, time.monotonic())
                    if not allowed:
                        self.server.report_admission_limits("dashboard_auth")
                        self.respond(429, {"error": "too many failed sign-in attempts"},
                                     headers=(("Retry-After", "60"),))
                        return False
                    self.server.emit("fleet_dashboard_auth_failed", peer=self.client_address[0])
                else:
                    self.server.report_proxy_auth_failures(failed=True)
            self.respond(401, "Fleet Guard authentication required", "text/plain; charset=utf-8",
                         (("WWW-Authenticate", 'Basic realm="MojaTinySec Fleet Guard"'),))
            return False
        return True

    def do_POST(self):
        if self.path in ("/admin/action", "/admin/inspector", "/admin/egress", "/admin/integrations", "/admin/access"):
            self.dashboard_post()
            return
        if self.path not in ("/v1/join", "/v1/sync"):
            self.respond(404, {"error": "not found"})
            return
        proof = None
        try:
            lengths = self.headers.get_all("Content-Length") or []
            if (len(lengths) != 1 or self.headers.get("Transfer-Encoding")
                    or len(lengths[0]) > 5 or not lengths[0].isascii() or not lengths[0].isdecimal()
                    or not 0 < int(lengths[0]) <= MAX_REQUEST
                    or self.headers.get("Content-Type") != "application/json"):
                self.respond(400, {"error": "invalid request body"})
                return
            node_token = None
            if self.path == "/v1/sync":
                headers = self.headers.get_all("Authorization") or []
                if len(headers) != 1 or not headers[0].startswith("Bearer ") or not TOKEN.fullmatch(headers[0][7:]):
                    raise Denied("probe is not authorized")
                node_token = headers[0][7:]
            extensions = {}
            with database(self.server.path) as db:
                if node_token is not None:
                    authorized_probe(db, hash_token(node_token))
                body = self.rfile.read(int(lengths[0]))
                if len(body) != int(lengths[0]):
                    raise ValueError("incomplete Fleet Guard request")
                payload = json.loads(body)
                now = int(time.time())
                if node_token is None:
                    if not isinstance(payload, dict) or set(payload) != {"invite", "token"}:
                        raise ValueError
                    digest = hash_token(token(payload["invite"]))
                    invite_row(db, digest, now)
                else:
                    digest = hash_token(node_token)
                db.execute("BEGIN IMMEDIATE")
                sender = invite_row(db, digest, now)["name"] if node_token is None else authorized_probe(db, digest)
                try:
                    proof = pq.authenticate(db, sender, self.path, digest, self.headers.get_all(pq.HEADER) or [],
                                            body, now, self.server.path)
                except (ValueError, ImportError) as error:
                    raise Denied("Fleet signature required or invalid") from error
                self.server.authenticated()
                poll = self.server.desk and isinstance(payload, dict) and set(payload) == {"peer_blocks"}
                if poll:
                    from mojatinysec_egress import blocks

                    joined = db.execute("SELECT joined FROM probes WHERE name=?", (sender,)).fetchone()[0]
                    db.commit()  # Consume the nonce and release Fleet's writer before waiting for Egress.

                    @contextmanager
                    def poll_db():
                        # Check under the Egress writer so a delayed poll cannot replace a newer enrollment.
                        with self.server.egress.db() as outbound:
                            if not db.execute("SELECT 1 FROM probes WHERE name=? AND token=? AND joined=? AND revoked=0",
                                              (sender, digest, joined)).fetchone():
                                raise Denied("probe enrollment changed")
                            yield outbound

                    # Keep the existing store.db() interface for independently upgraded Egress packages.
                    answer = blocks.sync(SimpleNamespace(db=poll_db), sender, payload["peer_blocks"], now,
                                         hash_token(digest), joined)
                else:
                    db.execute("SAVEPOINT operation")
                    try:
                        if node_token is None:
                            probe = redeem(self.server.path, payload["invite"], payload["token"], now, connection=db)
                            answer = {"probe": probe}
                        else:
                            probe, leases, created = sync(self.server.path, node_token, payload, now, optional_reply=extensions,
                                                          signed=bool(proof), connection=db, voters=self.server.voters)
                    except (ValueError, KeyError, RecursionError):
                        db.execute("ROLLBACK TO operation")
                        db.commit()  # A signed, rejected request still consumes its nonce.
                        raise
            if node_token is None:
                self.server.emit("fleet_join", probe=probe)
            elif not poll:
                if payload.get("vote_signatures") and not self.server.voters and not self.server.unverified_relay_warned:
                    self.server.unverified_relay_warned = True
                    self.server.emit("fleet_witness_verification_receiver_only")
                if receipt := extensions.pop("watchdog_receipt_changed", None):
                    self.server.emit("fleet_watchdog_receipt", **receipt)
                for entry in created:
                    evidence = entry["evidence"]
                    self.server.emit("fleet_quarantine", **entry, witness_count=len(evidence),
                                     witnesses=",".join(item["probe"] for item in evidence))
                if self.server.egress and hasattr(self.server.egress, "flow_names"):
                    extensions["egress_features"] = ["flow-names-v1"]
                if self.server.egress and "egress" in payload:
                    accepted = self.server.egress.accept(probe, payload["egress"], now)
                    if accepted:
                        extensions["egress_ack"] = accepted
                answer = {"server_time": now, "leases": leases, "coordinator": identity(egress=bool(self.server.egress), flow_context=True, signed=bool(proof)),
                          **self.server.reportedip(payload["feed_version"]), **extensions}
                if "local_bans" in payload:
                    answer["local_bans_ack"] = signal_receipt(payload["local_bans"])
                if "pulse" in payload and "pulse_error" not in extensions:
                    answer["pulse_ack"] = signal_receipt(payload["pulse"])
                if "watchdog" in payload:
                    answer["watchdog_ack"] = signal_receipt(payload["watchdog"])
                if payload.get("quorum_proof"):
                    answer["quorum_proof"] = True
                # The existing receipt protocol lets signing probes retry until the clocks agree.
                if all(event["stamp"] <= now + (0 if "vote_signatures" in payload else 30)
                       for event in payload["signals"]):
                    answer["signal_ack"] = signal_receipt(payload["signals"])
                    if "vote_signatures" in payload:
                        answer["vote_signatures_ack"] = signal_receipt(payload["vote_signatures"])
        except Denied as error:
            self.server.emit("fleet_auth_denied", path=self.path, peer=self.client_address[0], detail=str(error))
            self.respond(403, {"error": "Fleet Guard authorization denied"})
        except (ValueError, KeyError, RecursionError):
            error_body = {"error": "invalid Fleet Guard request"}
            headers = ()
            if proof and self.path == "/v1/sync":
                signer, context = proof
                signature = pq.sign(signer, b"response-400", context, json.dumps(error_body).encode())
                headers = ((pq.HEADER, signature),)
            self.respond(400, error_body, headers=headers)
        except TimeoutError:
            raise
        except (sqlite3.Error, OSError):
            self.respond(503, {"error": "coordinator unavailable"})
        else:
            signed = ()
            if proof:
                signer, context = proof
                encoded = json.dumps(answer, ensure_ascii=True).encode("utf-8")
                signed = ((pq.HEADER, pq.sign(signer, b"response", context, encoded)),)
            self.respond(200, answer, headers=signed)


def serve(path, bind, port, cert, key, on_ready=None, dashboard_auth="basic", *, emit=None, trusted_edge_peer=False, runtime=None):
    if bool(cert) != bool(key):
        raise ValueError("provide both --tls-cert and --tls-key")
    tls = None
    if cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cert, key)
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        url = db.execute("SELECT url FROM metadata").fetchone()[0]
        ensure_history(db)
    with Coordinator(port, path, bind, tls, dashboard_auth, emit=emit, trusted_edge_peer=trusted_edge_peer, runtime=runtime) as server:
        server.emit("fleet_coordinator_started", bind=bind, port=port, url=url, tls=bool(tls),
                    dashboard_auth=dashboard_auth, **identity())
        if on_ready:
            on_ready()
        server.serve_forever()

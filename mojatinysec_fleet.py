# SPDX-License-Identifier: MIT
"""Fleet Guard coordinator, enrollment, and probe transport."""

import base64
import csv
import hashlib
import hmac
import html
import io
import ipaddress
import itertools
import json
import os
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
from collections import Counter, OrderedDict, deque
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Empty, Queue
from threading import BoundedSemaphore, Event, Lock, Thread
from urllib.parse import urlsplit

import mojatinysec_http as http_guard
import mojatinysec_mcp as mcp
import mojatinysec_pulse as pulse
import mojatinysec_response as response_gate
import mojatinysec_watchdog as watchdog

STATE = Path("/var/lib/mojatinysec-fleet/fleet.sqlite3")
REPORTEDIP_NAME = "reportedip-reputation.csv"
NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
MAX_PROBES = 128
MAX_LEASES = 4096
MAX_SIGNALS = 64
MAX_QUEUED_SIGNALS = 512
MAX_WITNESSES = 10
MAX_PROOF_LEASES = 128
MAX_PROOF_HISTORY = 8192
MAX_PROOF_STATE_BYTES = 2 * 1024 * 1024
MAX_BUDGET_STATE_BYTES = 512 * 1024
SIGNATURE = re.compile(r"[0-9a-f]{128}")
PUBLIC_KEY = re.compile(r"[0-9a-f]{64}")
MAX_REQUEST = 32 * 1024
MAX_HTTP_INPUT = MAX_REQUEST + 32 * 1024
TLS_HANDSHAKE_TIMEOUT = 5
HTTP_DEADLINE = 8
PROBE_REQUEST_TIMEOUT = 4
MAX_CONNECTIONS = 16
MAX_PEER_CONNECTIONS = 8
MAX_GATEWAY_PEER_CONNECTIONS = 12
PEER_REQUEST_RATE = 40
PEER_REQUEST_BURST = 80
MAX_PEER_BUDGETS = 2048
AUTH_FAILURE_BURST = 5
AUTH_FAILURE_RATE = 1 / 60
ADMISSION_LOG_INTERVAL = 30
MAX_RESPONSE = 2 * 1024 * 1024
SIGNAL_LIFETIME = 3600
INVITE_LIFETIME = 600
SYNC_INTERVAL = 5
ONLINE_AGE = 30
HEARTBEAT_BUCKET = 300
HISTORY_SECONDS = 7 * 86400
MAX_LOCAL_BAN_HISTORY = 8192
LOCAL_BAN_BATCH = 16
MAX_QUARANTINE_HISTORY = 8192
LIMITS = {
    "max_quarantines": (MAX_LEASES, 1, MAX_LEASES),
    "max_quarantine_ttl": (3600, 30, 3600),
    "max_quarantine_changes_per_minute": (MAX_LEASES, 1, MAX_LEASES),
    "max_continuous_quarantine": (86400, 30, 604800),
    "max_reportedip_ips": (200000, 1, 200000),
    "max_reportedip_changes": (20000, 1, 200000),
}
PROTOCOL = 1
PROBE_INFO = "probe-info-v1"
HTTP_GUARDS = "http-guards-v1"
SIGNAL_ACK = "signal-ack-v1"
QUORUM_PROOF = "quorum-proof-v1"
LOCAL_BANS = "local-ban-history-v1"
WATCHDOG = "watchdog-exposure-v1"
WATCHDOG_ACTIONS = response_gate.ACTION_CAPABILITY
PULSE = "pulse-v1"
CAPABILITIES = ("quarantines-v1", "signals-v1", "reportedip-v1", HTTP_GUARDS, PROBE_INFO, SIGNAL_ACK,
                QUORUM_PROOF, LOCAL_BANS, WATCHDOG, WATCHDOG_ACTIONS, PULSE)
CAPABILITY_LABELS = {
    "quarantines-v1": "Fleet quarantines",
    "signals-v1": "Rule votes",
    "reportedip-v1": "ReportedIP snapshots",
    LOCAL_BANS: "Local ban history",
    WATCHDOG: "Exposure watchdog",
    PULSE: "Pulse resource monitoring support",
    WATCHDOG_ACTIONS: "Signed watchdog response support",
    HTTP_GUARDS: "HTTP guard reports",
    PROBE_INFO: "Monitoring inventory",
    SIGNAL_ACK: "Signal acknowledgments",
    QUORUM_PROOF: "Signed quorum evidence",
}
MAX_INVENTORY = 24
VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}")
CAPABILITY = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
ADMIN_PROXY_HEADER = "X-MojaTinySec-Admin"
ADMIN_IDENTITY = re.compile(r"[A-Za-z0-9_.@+:-]{1,128}")
EDGE_PEER_HEADER = "X-MojaTinySec-Edge-Peer"


def build_version():
    folder = Path(__file__).resolve().parent
    entry = folder / "mojatinysec.py"
    if not entry.is_file():
        entry = folder / "mojatinysec"
    build = hashlib.sha256()
    for path in (entry, Path(__file__), Path(http_guard.__file__), folder / "mojatinysec_engine.py",
                 folder / "mojatinysec_files.py", folder / "mojatinysec_watchdog.py", folder / "mojatinysec_mcp.py",
                 folder / "mojatinysec_shadow.py", folder / "mojatinysec_response.py", folder / "mojatinysec_pulse.py"):
        build.update(hashlib.sha256(path.read_bytes()).digest())
    return "0.3.0-rc.1+" + build.hexdigest()[:12]


VERSION = build_version()


def identity():
    return {"version": VERSION, "protocol": PROTOCOL, "capabilities": list(CAPABILITIES)}


def peer_identity(raw):
    if (not isinstance(raw, dict) or set(raw) != {"version", "protocol", "capabilities"}
            or not isinstance(raw["version"], str) or not VERSION_PATTERN.fullmatch(raw["version"])
            or type(raw["protocol"]) is not int or not 1 <= raw["protocol"] <= 999
            or not isinstance(raw["capabilities"], list) or len(raw["capabilities"]) > 16
            or any(not isinstance(value, str) or not CAPABILITY.fullmatch(value) for value in raw["capabilities"])):
        raise ValueError("invalid Fleet Guard peer identity")
    return raw


def probe_info(raw):
    if not isinstance(raw, dict) or set(raw) != {"identity", "inventory"}:
        raise ValueError("invalid Fleet Guard probe information")
    peer_identity(raw["identity"])
    inv = raw["inventory"]
    if (not isinstance(inv, dict)
            or set(inv) != {"policy_mode", "trial", "sources", "source_count", "vote_rules",
                            "vote_rule_count", "local_rules", "local_rule_count", "reportedip", "http_guard_sources"}
            or inv["policy_mode"] not in ("observe", "enforce")
            or type(inv["trial"]) is not bool or type(inv["reportedip"]) is not bool
            or type(inv["http_guard_sources"]) is not int or not 0 <= inv["http_guard_sources"] <= http_guard.MAX_GUARDS):
        raise ValueError("invalid Fleet Guard probe inventory")
    for key, count in (("sources", "source_count"), ("local_rules", "local_rule_count"), ("vote_rules", "vote_rule_count")):
        if (not isinstance(inv[key], list) or len(inv[key]) > MAX_INVENTORY
                or type(inv[count]) is not int or inv[count] < len(inv[key])):
            raise ValueError("invalid Fleet Guard inventory list")
    for source in inv["sources"]:
        if (not isinstance(source, dict) or set(source) != {"name", "format", "ingress"}
                or source["format"] not in ("apache", "caddy", "json") or source["ingress"] not in ("direct", "proxied")):
            raise ValueError("invalid Fleet Guard inventory source")
        name(source["name"])
    for rule in inv["local_rules"] + inv["vote_rules"]:
        name(rule)
    return raw


def hash_token(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def signal_receipt(signals):
    encoded = json.dumps(signals, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hash_token(encoded)


def token(value):
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise ValueError("invalid Fleet Guard token")
    return value


def name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError("use a Fleet Guard name with 1–64 letters, digits, dots, colons, underscores or dashes")
    return value


def hub_url(value):
    if not isinstance(value, str) or not value.isascii() or re.search(r"[\s\\%]", value):
        raise ValueError("invalid Fleet Guard coordinator URL")
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.path not in ("", "/") or url.query or url.fragment
            or url.port is not None and not 1 <= url.port <= 65535
            or not re.fullmatch(r"[A-Za-z0-9.:-]+", url.hostname)):
        raise ValueError("Fleet Guard requires an HTTPS origin with no credentials or path")
    return value.rstrip("/")


def public_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected a public IPv4 or IPv6 address")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("expected a public IPv4 or IPv6 address") from None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError("expected a public IPv4 or IPv6 address")
    return str(ip)


def read_secret(path, limit=8192, *, systemd_credential=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        mode = info.st_mode
        # With DynamicUser, systemd may use a read ACL for the service and a 0440 mode.
        credential = (systemd_credential and stat.S_IMODE(mode) == 0o440
                      and info.st_uid in (0, os.geteuid())
                      and os.fstatvfs(file.fileno()).f_flag & os.ST_RDONLY)
        if not stat.S_ISREG(mode) or (mode & 0o077 and not credential):
            raise ValueError("Fleet Guard secrets require a regular file with mode 0600 or stricter")
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Fleet Guard secret file is too large")
    return data


@contextmanager
def new_secret_output(path):
    if path is None:
        yield None
        return
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(path.name, flags, 0o600, dir_fd=directory), "w", encoding="ascii") as output:
            def save(value):
                output.write(value + "\n")
                output.flush()
                os.fsync(output.fileno())
                os.fsync(directory)

            try:
                os.fchmod(output.fileno(), 0o600)
                yield save
            except BaseException:
                os.unlink(path.name, dir_fd=directory)
                raise
    finally:
        os.close(directory)


def credentials(path):
    try:
        raw = json.loads(read_secret(path))
        return hub_url(raw["url"]), token(raw["token"])
    except (ValueError, KeyError, TypeError):
        raise ValueError("invalid Fleet Guard probe credentials (use a private JSON file created by fleet join)") from None


def ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        raise ValueError("signed Fleet votes require the python3-cryptography package on the probe") from None
    return Ed25519PrivateKey, Ed25519PublicKey


def generate_vote_key(path):
    private = ed25519()[0].generate()
    from cryptography.hazmat.primitives import serialization

    seed = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb") as file:
        file.write(seed)
        file.flush()
        os.fsync(file.fileno())
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class QuorumProof:
    def __init__(self, raw):
        if not isinstance(raw, dict) or set(raw) - {"realm", "signer", "trusted_keys", "minimum_votes", "max_vote_age"}:
            raise ValueError("invalid Fleet quorum proof configuration")
        self.realm = name(raw.get("realm"))
        keys = raw.get("trusted_keys", {})
        self.minimum_votes = raw.get("minimum_votes", 2)
        self.max_vote_age = raw.get("max_vote_age", 1800)
        if type(self.minimum_votes) is not int or not 2 <= self.minimum_votes <= MAX_WITNESSES:
            raise ValueError("Fleet minimum_votes must be an integer from 2 to 10")
        if type(self.max_vote_age) is not int or not 30 <= self.max_vote_age <= SIGNAL_LIFETIME:
            raise ValueError("Fleet max_vote_age must be an integer from 30 to 3600")
        if (not isinstance(keys, dict) or len(keys) > MAX_PROBES
                or "trusted_keys" in raw and len(keys) < self.minimum_votes):
            raise ValueError("provide enough independently trusted Fleet keys for the local quorum")
        if not keys and "signer" not in raw:
            raise ValueError("configure a Fleet vote signer or independently trusted keys")
        private_key, public_key = ed25519()
        self.keys = {}
        used_keys = set()
        for label, key in keys.items():
            name(label)
            if not isinstance(key, str) or not PUBLIC_KEY.fullmatch(key) or key in used_keys:
                raise ValueError("each Fleet voter needs a distinct Ed25519 public key in lowercase hex")
            used_keys.add(key)
            self.keys[label] = public_key.from_public_bytes(bytes.fromhex(key))
        self.signer = None
        self.history = {}
        self.active = {}
        self.save_state = None
        self.verify_cached = lru_cache(maxsize=2048)(self.verify)
        if "signer" in raw:
            signer = raw["signer"]
            if (not isinstance(signer, dict) or set(signer) != {"probe", "key"}
                    or not isinstance(signer["key"], str) or not Path(signer["key"]).is_absolute()):
                raise ValueError("Fleet signer needs its enrolled probe name and an absolute private key path")
            self.signer = (name(signer["probe"]), private_key.from_private_bytes(read_secret(signer["key"])))

    def message(self, label, ip, rule, stamp):
        return json.dumps([QUORUM_PROOF, self.realm, label, ip, rule, stamp], separators=(",", ":")).encode("ascii")

    def sign(self, events):
        label, key = self.signer
        return [key.sign(self.message(label, event["ip"], event["rule"], event["stamp"])).hex() for event in events]

    def verify(self, ip, label, rule, stamp, signature):
        from cryptography.exceptions import InvalidSignature

        try:
            self.keys[label].verify(bytes.fromhex(signature), self.message(label, ip, rule, stamp))
        except InvalidSignature:
            return False
        return True

    def select(self, row, ip, now):
        votes = row.get("votes", [])
        if not isinstance(votes, list) or len(votes) > MAX_WITNESSES:
            return None
        trusted = {}
        for vote in votes:
            if not isinstance(vote, list) or len(vote) != 4:
                continue
            label, rule, stamp, signature = vote
            if (not isinstance(label, str) or label not in self.keys
                    or not isinstance(rule, str) or not NAME.fullmatch(rule)
                    or type(stamp) is not int or not now - self.max_vote_age < stamp <= now + 30
                    or not isinstance(signature, str) or not SIGNATURE.fullmatch(signature)):
                continue
            if stamp > trusted.get(label, 0) and self.verify_cached(ip, label, rule, stamp, signature):
                trusted[label] = stamp
        if len(trusted) < self.minimum_votes:
            return None
        return sorted(trusted.values(), reverse=True)[self.minimum_votes - 1]

    def restore_state(self, path, save):
        try:
            data = json.loads(read_secret(path, MAX_PROOF_STATE_BYTES))
        except FileNotFoundError:
            self.save_state = save
            return
        if not isinstance(data, dict) or set(data) != {"history", "active"}:
            raise ValueError("invalid Fleet proof state")
        history, active = data["history"], data["active"]
        if (not isinstance(history, dict) or len(history) > MAX_PROOF_HISTORY
                or not isinstance(active, dict) or len(active) > MAX_PROOF_LEASES):
            raise ValueError("invalid Fleet proof state")
        for ip, record in history.items():
            if (public_ip(ip) != ip or not isinstance(record, list) or len(record) != 2
                    or any(type(stamp) is not int or stamp <= 0 for stamp in record)):
                raise ValueError("invalid Fleet proof state")
        if any(ip not in history or type(expiry) is not int or expiry != history[ip][1] for ip, expiry in active.items()):
            raise ValueError("invalid active Fleet proofs in state")
        self.history = {ip: tuple(record) for ip, record in history.items()}
        self.active = active
        self.save_state = save

    def record(self, history, active):
        if self.save_state is not None and (history != self.history or active != self.active):
            self.save_state({"history": history, "active": active})
        self.history = history
        self.active = active

    def snapshot(self, candidates, rows, current):
        history = {ip: record for ip, record in self.history.items() if record[0] + self.max_vote_age > current}
        leases = {}
        for ip, requested in candidates.items():
            cutoff = self.select(rows[ip], ip, current)
            if cutoff is None:
                continue
            expires = min(requested, cutoff + self.max_vote_age)
            if ip in history:
                previous_cutoff, previous_expiry = history[ip]
                if cutoff <= previous_cutoff:
                    if cutoff != previous_cutoff or self.active.get(ip, 0) <= current:
                        continue
                    expires = min(expires, previous_expiry)
            history[ip] = cutoff, expires
            leases[ip] = expires
        if len(history) > MAX_PROOF_HISTORY:
            raise ValueError("Fleet quorum proof history is full")
        return leases, history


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
    db.execute("CREATE TABLE IF NOT EXISTS pulse_reports (probe TEXT PRIMARY KEY, sampled INTEGER NOT NULL, "
               "summary TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS watchdog_reports (probe TEXT PRIMARY KEY, sampled INTEGER NOT NULL, "
               "summary TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS watchdog_response (slot INTEGER PRIMARY KEY CHECK(slot=1), "
               "probe TEXT NOT NULL, expires INTEGER NOT NULL, budget_until INTEGER NOT NULL, "
               "command TEXT NOT NULL, outcome TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS local_ban_history (probe TEXT NOT NULL, seen INTEGER NOT NULL, "
               "ip TEXT NOT NULL, source TEXT NOT NULL, rule TEXT NOT NULL, "
               "PRIMARY KEY (seen,probe,ip,source,rule)) WITHOUT ROWID")
    db.execute("CREATE TABLE IF NOT EXISTS http_guard_reports (probe TEXT PRIMARY KEY, guards TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS probe_info_reports (probe TEXT PRIMARY KEY, info TEXT NOT NULL)")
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
        if observer:
            ensure_history(db)
            db.execute("INSERT OR IGNORE INTO probe_vote_blocks VALUES (?)", (probe,))
        url = db.execute("SELECT url FROM metadata").fetchone()[0]
        encoded = base64.urlsafe_b64encode(json.dumps({"url": url, "invite": secret}, separators=(",", ":")).encode())
        invitation = "mts1." + encoded.decode().rstrip("=")
        if save_credential is not None:
            save_credential(invitation)
    return invitation


def decode_invite(code):
    try:
        if not re.fullmatch(r"mts1\.[A-Za-z0-9_-]{1,1024}", code):
            raise ValueError
        value = code[5:]
        doc = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
        return hub_url(doc["url"]), token(doc["invite"])
    except (ValueError, KeyError, TypeError):
        raise ValueError("invalid Fleet Guard enrollment code") from None


class Denied(ValueError):
    pass


def redeem(path, invite, node_token, now):
    digest = hash_token(token(invite))
    node_hash = hash_token(token(node_token))
    with database(path) as db:
        row = invite_row(db, digest, now)
        if row["redeemed"] is None:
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
                   "seen=0, mode='observe', applied=0, revoked=0 WHERE probes.revoked=1", (probe, node_hash, now))
        if not db.execute("SELECT 1 FROM probes WHERE name=? AND token=?", (probe, node_hash)).fetchone():
            raise Denied("probe already enrolled")
        db.execute("UPDATE invites SET redeemed=? WHERE token=?", (node_hash, digest))
    return probe


def invite_row(db, digest, now):
    row = db.execute("SELECT * FROM invites WHERE token=? AND expires>?", (digest, now)).fetchone()
    if row is None:
        raise Denied("invite expired or unknown")
    return row


def withdraw_votes(db, probe, now, reason):
    db.execute("DELETE FROM signals WHERE probe=?", (probe,))
    leases = db.execute("SELECT ip,created,evidence FROM leases WHERE expires>?", (now,))
    retract = [(row["ip"], row["created"]) for row in leases
               if any(item["probe"] == probe for item in json.loads(row["evidence"]))]
    db.executemany("UPDATE quarantine_history SET ended=?, reason=? WHERE ip=? AND created=? AND ended IS NULL",
                   ((now, reason, ip, created) for ip, created in retract))
    db.executemany("DELETE FROM leases WHERE ip=? AND created=?", retract)
    return len(retract)


def set_vote_permission(path, probe, allowed, now=None):
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time()) if now is None else now
        ensure_history(db)
        if db.execute("SELECT 1 FROM probes WHERE name=? UNION ALL "
                      "SELECT 1 FROM invites WHERE name=? AND expires>?", (name(probe), probe, now)).fetchone() is None:
            raise ValueError("unknown probe")
        if allowed:
            if db.execute("DELETE FROM probe_vote_blocks WHERE probe=?", (probe,)).rowcount:
                db.execute("INSERT INTO probe_vote_since VALUES (?,?) ON CONFLICT(probe) DO UPDATE "
                           "SET granted=MAX(probe_vote_since.granted,excluded.granted)", (probe, now))
            return 0
        db.execute("INSERT OR IGNORE INTO probe_vote_blocks VALUES (?)", (probe,))
        return withdraw_votes(db, probe, now, "voting disabled")


def revoke(path, probe, now=None):
    now = int(time.time()) if now is None else now
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("UPDATE probes SET revoked=? WHERE name=? AND revoked=0", (now, name(probe))).rowcount != 1:
            raise ValueError("unknown or already revoked probe")
        ensure_history(db)
        db.execute("DELETE FROM invites WHERE name=?", (probe,))
        db.execute("DELETE FROM http_guard_reports WHERE probe=?", (probe,))
        db.execute("DELETE FROM probe_info_reports WHERE probe=?", (probe,))
        db.execute("DELETE FROM pulse_reports WHERE probe=?", (probe,))
        db.execute("DELETE FROM watchdog_reports WHERE probe=?", (probe,))
        db.execute("UPDATE watchdog_response SET outcome='withdrawn' WHERE probe=? AND outcome='queued'", (probe,))
        return withdraw_votes(db, probe, now, "probe revoked")


def release(path, ip, now=None):
    ip = public_ip(ip)
    now = int(time.time()) if now is None else now
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        ensure_history(db)
        db.execute("DELETE FROM signals WHERE ip=?", (ip,))
        db.execute("UPDATE quarantine_history SET ended=?, reason='released' WHERE ip=? AND ended IS NULL AND created=("
                   "SELECT created FROM leases WHERE ip=? AND expires>?)", (now, ip, ip, now))
        return db.execute("DELETE FROM leases WHERE ip=?", (ip,)).rowcount > 0


def validated_sync(payload, now):
    if (not isinstance(payload, dict) or set(payload) - {
            "local_bans", "http_guards", "probe_info", "quorum_proof", "vote_signatures", "watchdog", "watchdog_action", "pulse"} != {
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
        previous = db.execute("SELECT command,outcome,budget_until FROM watchdog_response WHERE slot=1").fetchone()
        if previous is not None:
            if json.loads(previous["command"]) == action:
                return previous["outcome"]
            if now < previous["budget_until"]:
                raise ValueError("the fleet watchdog response budget is in effect")
        db.execute("REPLACE INTO watchdog_response VALUES (1,?,?,?,?,?)",
                   (action["probe"], action["expires_at"], now + response_gate.LOCAL_COOLDOWN,
                    json.dumps(action, separators=(",", ":")), "queued"))
    return "queued"


def watchdog_action_status(path, now, withdraw=None):
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT command,outcome,expires FROM watchdog_response WHERE slot=1").fetchone()
        if row is None:
            return {"state": "idle"}
        action = json.loads(row["command"])
        outcome = row["outcome"]
        if withdraw is not None:
            if action["id"] != withdraw or outcome not in ("queued", "withdrawn"):
                raise ValueError("only a matching queued watchdog action can be withdrawn")
            db.execute("UPDATE watchdog_response SET outcome='withdrawn' WHERE slot=1")
            outcome = "withdrawn"
        elif outcome in ("queued", "applied", "pending") and row["expires"] <= now:
            outcome = "deadline_elapsed"
        return {key: action[key] for key in ("id", "probe", "target", "revision", "evidence", "expires_at")} | {"state": outcome}


def sync_watchdog_action(db, probe, raw, now, reply):
    try:
        receipt = response_gate.transport_receipt(raw) if raw is not True else None
    except ValueError:
        return
    row = db.execute("SELECT command,outcome,expires FROM watchdog_response WHERE slot=1 AND probe=?", (probe,)).fetchone()
    if row is None:
        return
    action = json.loads(row["command"])
    if receipt is not None and receipt["id"] == action["id"]:
        if row["outcome"] != receipt["state"] and row["outcome"] not in ("cancelled", "rejected", "failed", "expired"):
            db.execute("UPDATE watchdog_response SET outcome=? WHERE slot=1", (receipt["state"],))
            reply["watchdog_receipt_changed"] = {"probe": probe, **receipt}
    elif row["outcome"] == "queued" and row["expires"] > now:
        reply["watchdog_action"] = action


def sync(path, node_token, payload, now, *, optional_reply=None):
    digest = hash_token(token(node_token))
    with database(path) as db:
        authorized_probe(db, digest)
        events, guards, info = validated_sync(payload, now)
        snapshot = watchdog.validate_summary(payload["watchdog"]) if "watchdog" in payload else None
        sample = pulse.validate(payload["pulse"], now) if "pulse" in payload else None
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
        db.execute("BEGIN IMMEDIATE")
        probe = authorized_probe(db, digest)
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
        else:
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
            db.commit()
            return probe, proof_leases(db), created
        rows = db.execute("SELECT ip,expires FROM leases ORDER BY ip").fetchall()
    return probe, [dict(row) for row in rows], created


def audit(event, **fields):
    print(json.dumps({"event": event, "timestamp": time.time(), **fields}), flush=True)


def exposure_view(path, now):
    with database(path) as db:
        probes = [{"probe": row["name"], "last_sync": row["seen"],
                   "summary": json.loads(row["summary"]) if row["summary"] is not None else None}
                  for row in db.execute("SELECT name, seen, summary FROM probes LEFT JOIN watchdog_reports "
                                        "ON watchdog_reports.probe=name WHERE revoked=0 ORDER BY name LIMIT ?",
                                        (MAX_PROBES,))]
    return {"exported_at": now, "probes": probes}


def export_exposure_view(state, output):
    parent = output.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        raise ValueError("Fleet exposure view needs an operator-owned directory without shared write access")
    if output.resolve() == state.resolve():
        raise ValueError("Fleet exposure view requires an output separate from the coordinator database")
    try:
        mcp.read_view(output)
    except FileNotFoundError:
        pass
    watchdog.write_document(output, exposure_view(state, int(time.time())), mode=0o640)


def exposure_view_worker(state, output, audit_log, stop):
    healthy = True
    while not stop.is_set():
        try:
            export_exposure_view(state, output)
        except (OSError, ValueError, RecursionError, sqlite3.Error):
            if healthy:
                audit_log.emit("fleet_watchdog_view_unavailable", 4)
            healthy = False
        else:
            if not healthy:
                audit_log.emit("fleet_watchdog_view_restored")
            healthy = True
        stop.wait(15)


def dashboard_data(path, now, days=1):
    interval = 3600 if days == 1 else 86400
    columns = 24 if days == 1 else 7
    first = now // interval * interval - (columns - 1) * interval
    periods = tuple(range(first, first + columns * interval, interval))
    with database(path) as db:
        db.execute("BEGIN")
        probes = [dict(row) for row in db.execute(
            "SELECT name,seen,mode,applied,revoked,info,"
            "NOT EXISTS (SELECT 1 FROM probe_vote_blocks WHERE probe=name) AS can_vote "
            "FROM probes LEFT JOIN probe_info_reports ON name=probe "
            "ORDER BY (revoked!=0),name LIMIT 256")]
        active = [dict(row) for row in db.execute(
            "SELECT ip,created,expires,evidence FROM leases WHERE expires>? ORDER BY created DESC,ip LIMIT 100", (now,))]
        signals = [dict(row) for row in db.execute(
            "SELECT probe,ip,rule,seen FROM signals WHERE seen>=? ORDER BY seen DESC,probe,ip LIMIT 100", (now - SIGNAL_LIFETIME,))]
        total = db.execute("SELECT COUNT(*) FROM leases WHERE expires>?", (now,)).fetchone()[0]
        meta = dict(db.execute("SELECT quorum,window,ttl FROM metadata").fetchone())
        heartbeats = {(row["probe"], row["period"]): (row["samples"], row["enforcing"], row["applied"])
                      for row in db.execute(
                          "SELECT probe,bucket / ? * ? AS period,COUNT(*) AS samples,"
                          "SUM(mode='enforce') AS enforcing,MAX(applied) AS applied "
                          "FROM probe_history WHERE bucket>=? AND bucket<=? GROUP BY probe,period",
                          (interval, interval, first, now))}
        archived = [dict(row) for row in db.execute(
            "SELECT ip,evidence,created,COALESCE(ended,expires) AS finished,COALESCE(reason,'expired') AS reason "
            "FROM quarantine_history WHERE (ended IS NOT NULL OR expires<=?) AND expires>=? AND "
            "COALESCE(ended,expires)>=? ORDER BY finished DESC,id DESC LIMIT 100",
            (now, now - HISTORY_SECONDS, first))]
        local_bans = [dict(row) for row in db.execute(
            "SELECT seen,probe,ip,source,rule FROM local_ban_history WHERE seen BETWEEN ? AND ? "
            "ORDER BY seen DESC,probe DESC,ip DESC,source DESC,rule DESC LIMIT 100", (now - days * 86400, now))]
        pulses = [(row["probe"], json.loads(row["summary"])) for row in db.execute(
            "SELECT probe,summary FROM pulse_reports JOIN probes ON probe=name WHERE revoked=0 ORDER BY probe")]
        watchdogs = [(row["probe"], json.loads(row["summary"])) for row in db.execute(
            "SELECT probe,summary FROM watchdog_reports JOIN probes ON probe=name WHERE revoked=0 ORDER BY probe")]
        guard_reports = db.execute(
            "SELECT probe,seen,guards FROM http_guard_reports JOIN probes ON probe=name "
            "WHERE revoked=0 ORDER BY probe").fetchall()
    for probe in probes:
        probe["info"] = json.loads(probe["info"]) if probe["info"] is not None else None
    guards = [(row["probe"], row["seen"], guard) for row in guard_reports for guard in json.loads(row["guards"])]
    return {"probes": probes, "leases": active, "signals": signals, "total": total, "days": days,
            "periods": periods, "interval": interval, "heartbeats": heartbeats, "archived": archived,
            "http_guards": guards, "local_bans": local_bans, "watchdogs": watchdogs, "pulses": pulses, **meta}


def dashboard(data, now):
    def esc(value):
        return html.escape(str(value), quote=True)

    def clock(stamp):
        if not stamp:
            return "—"
        moment = datetime.fromtimestamp(stamp, timezone.utc)
        return f'<time datetime="{moment.isoformat()}">{moment:%b %d, %H:%M:%S}</time>'

    def table(title, headings, rows, empty):
        headers = "".join(f"<th scope=col>{esc(value)}</th>" for value in headings)
        entries = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
        if not entries:
            entries = f"<tr><td colspan={len(headings)}>{esc(empty)}</td></tr>"
        return f"<section><h2>{esc(title)}</h2><div class=scroll><table><thead><tr>{headers}</tr></thead><tbody>{entries}</tbody></table></div></section>"

    def evidence(row):
        return "<br>".join(f'{esc(item["probe"])} · {esc(item["rule"])}' for item in json.loads(row["evidence"]))

    def address_cell(row):
        return f'<code>{esc(row["ip"])}</code>'

    def inventory_cell(info):
        if info is None:
            return "—"
        peer = info["identity"]
        inv = info["inventory"]
        common = set(peer["capabilities"]).intersection(CAPABILITIES) if peer["protocol"] == PROTOCOL else set()
        supported = ", ".join(label for feature, label in CAPABILITY_LABELS.items() if feature in common) or "Basic sync"
        sources = [f'{esc(source["name"])} · {esc(source["format"])} · {esc(source["ingress"])}'
                   for source in inv["sources"]]
        rules = [esc(rule) for rule in inv["local_rules"]]
        votes = [esc(rule) for rule in inv["vote_rules"]]
        for values, total in ((sources, inv["source_count"]), (rules, inv["local_rule_count"]), (votes, inv["vote_rule_count"])):
            if total > len(values):
                values.append(f"{total - len(values)} more")
        return (f'<details class=inventory><summary>{inv["source_count"]} log sources · {inv["vote_rule_count"]} vote rules</summary>'
                f'<p><strong>Fleet v{peer["protocol"]}</strong><br>{esc(supported)}</p>'
                f'<p><strong>Log policy</strong><br>{esc(inv["policy_mode"])}</p>'
                f'<p><strong>Log sources</strong><br>{"<br>".join(sources) or "None"}</p>'
                f'<p><strong>Local rules</strong><br>{"<br>".join(rules) or "None"}</p>'
                f'<p><strong>Fleet vote rules</strong><br>{"Paused for trial<br>" if inv["trial"] else ""}'
                f'{"<br>".join(votes) or "None"}</p>'
                f'<p><strong>ReportedIP</strong><br>{"Requested" if inv["reportedip"] else "Off"}</p>'
                f'<p><strong>HTTP guard reporting</strong><br>'
                f'{inv["http_guard_sources"]} configured inputs</p></details>')

    probes = []
    online = 0
    active_probes = 0
    for row in data["probes"]:
        if row["revoked"]:
            state = "Revoked"
        elif not row["seen"]:
            state = "Pending"
        else:
            state = "Online" if row["seen"] >= now - ONLINE_AGE else "Offline"
        active_probes += not row["revoked"]
        online += state == "Online"
        info = row.get("info")
        version = f'<code>{esc(info["identity"]["version"])}</code>' if info else "Unreported"
        votes = "Enabled" if row.get("can_vote", True) and not row["revoked"] else "Disabled"
        probes.append((esc(row["name"]), f'<span class="state {state.lower()}">{state}</span>',
                       version, esc(row["mode"]), votes, inventory_cell(info), clock(row["seen"]), esc(row["applied"])))
    leases = [(address_cell(row), evidence(row), clock(row["created"]), clock(row["expires"])) for row in data["leases"]]
    archive = [(address_cell(row), esc(row["reason"].capitalize()), clock(row["created"]), clock(row["finished"]), evidence(row))
               for row in data["archived"]]
    signals = [(clock(row["seen"]), esc(row["probe"]), address_cell(row), esc(row["rule"]))
               for row in data["signals"]]
    guards = []
    for probe, seen, detail in data["http_guards"]:
        expiry = http_guard.expiry_epoch(detail["expires_at"])
        state = "Expired" if expiry <= now else "Last report stale" if seen < now - ONLINE_AGE else "Configured"
        revision = hashlib.sha256(json.dumps(detail, sort_keys=True).encode()).hexdigest()[:10]
        guards.append((esc(probe), esc(detail["proxy"]), esc(detail["id"]), f"<code>{revision}</code>",
                       esc(f'{detail["host"]} · {detail["method"]} {detail["path"]}'), state, clock(expiry)))
    path = "/" if data["days"] == 1 else "/?range=7d"
    content = dashboard_heartbeats(data, now)
    content += table("Probes", ("Probe", "Status", "Version", "Fleet mode", "Voting", "Monitoring", "Last sync UTC", "Fleet bans applied"),
                    probes, "No probes enrolled.")
    exposures = []
    for probe, summary in data["watchdogs"]:
        seen = summary["observed_at"]
        health = ", ".join(f"{source}: {status}" for source, status in summary["sources"].items())
        status = "Stale" if seen < now - watchdog.SUMMARY_TTL else summary["state"].capitalize()
        if status != "Stale" and (core := summary.get("health")):
            health += f'; Firewall: {core["firewall"]}; Logs: {core["logs"]}; Engine: {core["engine"]}'
        findings = []
        for item in summary["findings"]:
            mapping = f' → {item["target_port"]}' if item["kind"] == "docker" else ""
            freshness = "" if item["current"] else " (last confirmed)"
            findings.append(f'{item["finding"]} {item["kind"]} {item["protocol"]}/{item["port"]} '
                            f'({item["bind"]}){mapping}{freshness}')
        text = f'{summary["confirmed"]} confirmed'
        if len(findings) < summary["confirmed"] or summary["tracking_partial"]:
            text += f', showing {len(findings)} (limited)'
        details = f"<details><summary>{esc(text)}</summary>{'<br>'.join(map(esc, findings))}</details>" if findings else text
        exposures.append((esc(probe), clock(seen), status, esc(health), details))
    if exposures:
        content += table("Exposure watchdog", ("Probe", "Observed UTC", "Comparison", "Sources", "Findings"),
                         exposures, "No exposure snapshots.")
    if data.get("pulses"):
        rows = []
        for probe, sample in data["pulses"]:
            fresh = -30 <= now - sample["sampled"] <= pulse.TTL
            flags = ", ".join(sample["active"]) or "No alerts"
            if sample["unknown"]:
                flags += " · Unknown: " + ", ".join(sample["unknown"])
            rows.append((esc(probe), clock(sample["sampled"]), esc(flags) if fresh else "Stale",
                         *(esc(sample["metrics"].get(k, "—")) if fresh else "—" for k in pulse.LIMITS)))
        content += table("Pulse", ("Probe", "Sample UTC", "Status", "CPU %", "RAM %", "Swap %", "Root %",
                                   "Growth KiB/s", "I/O PSI %", "RX KiB/s", "TX KiB/s"), rows, "")
    content += table("Temporary HTTP guards", ("Probe", "Proxy", "Guard", "Revision", "Request", "Status", "Expires UTC"),
                     guards, "No HTTP guard configuration reported by probes.")
    content += table("Active quarantines", ("Address", "Confirmed by", "Started UTC", "Expires UTC"),
                     leases, "No active quarantines.")
    content += table("Local ban history", ("Applied UTC", "Probe", "Client address", "Log source", "Local rule"),
                     [(clock(row["seen"]), esc(row["probe"]), address_cell(row), esc(row["source"]), esc(row["rule"]))
                      for row in data["local_bans"]], "No local bans reported in this period.")
    content += table("Recent probe signals", ("Time UTC", "Probe", "Address", "Local rule"),
                     signals, "No probe signals in the last hour.")
    content += table("Quarantine history", ("Address", "Outcome", "Started UTC", "Ended UTC", "Confirmed by"),
                     archive, "No quarantines ended in this period.")
    return f"""<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width, initial-scale=1">
<title>Fleet Guard · MojaTinySec</title><style>
:root{{color-scheme:dark;--base:#101716;--surface:#182220;--edge:#354541;--muted:#a9bfba;
--accent:#a9ebd0;background:var(--base);color:#eaf1ee;font:15px system-ui,sans-serif}}
body{{margin:0}}main{{max-width:1200px;margin:auto;padding:36px clamp(16px,4vw,52px)}}
header,.section-title{{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}}
h1{{font-size:clamp(34px,6vw,49px);margin:0;letter-spacing:-.055em;line-height:1.04}}
h2{{font-size:18px;margin:0 0 14px;letter-spacing:-.02em}}.section-title h2{{margin:0}}
header p{{color:var(--muted);margin:0 0 7px;font-size:13px;font-weight:600}}
a{{display:inline-block;color:var(--accent);text-decoration:none;border:1px solid var(--edge);
padding:8px 13px;border-radius:7px}}a:hover,a[aria-current]{{background:#294439}}
a:focus-visible,.scroll:focus-visible{{outline:2px solid var(--accent);outline-offset:4px}}
dl{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(150px,100%),1fr));gap:10px;margin:27px 0 18px}}
dl div,section{{border:1px solid var(--edge);border-radius:11px;background:var(--surface)}}
dl div{{padding:15px 19px}}dt{{color:var(--muted);font-size:13px}}dd{{font-size:29px;font-weight:600;margin:2px 0 0}}
dd small{{font-size:16px;color:var(--muted);font-weight:400}}dd,time{{font-variant-numeric:tabular-nums}}
section{{padding:clamp(13px,3vw,21px);margin:14px 0}}.scroll{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;text-align:left;white-space:nowrap}}
th,td{{padding:10px 14px 10px 0;border-bottom:1px solid var(--edge);vertical-align:top}}
tbody tr:last-child>*{{border-bottom:0}}th{{font-size:13px;color:var(--muted);font-weight:600}}
code{{color:var(--accent)}}.state{{display:inline-block;border:1px solid currentColor;border-radius:99px;
padding:2px 8px;font-size:12px}}.online{{color:var(--accent)}}.offline,.pending{{color:#f2d394}}.revoked{{color:#ffb5a9}}
.inventory summary{{cursor:pointer;color:var(--accent)}}.inventory p{{margin:8px 0;white-space:normal}}
.timeline{{width:100%;border-collapse:separate;border-spacing:3px;letter-spacing:0}}
.timeline th,.timeline td{{border:0;padding:2px 1px}}.timeline thead th{{text-align:center;font-size:11px}}
.timeline thead th:first-child{{text-align:left}}
.timeline tr>:first-child{{position:sticky;left:0;background:var(--surface);z-index:1}}
.timeline tbody th{{min-width:100px;max-width:200px;overflow:hidden;text-overflow:ellipsis;padding-right:10px}}
.sample{{position:relative;display:block;min-width:21px;height:20px;border-radius:4px;background:#283330;border:1px solid #374743}}
.partial{{background:#677952;border-color:#839b66}}.regular{{background:#34795f;border-color:#4d9b7c}}
.legend{{margin:8px 0 14px;color:var(--muted);font-size:13px}}.legend span{{white-space:nowrap;margin-right:12px}}
.legend i{{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:4px}}
.legend .missing{{background:#384944}}
.sr-only{{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}}
@media(max-width:500px){{dl{{grid-template-columns:repeat(3,minmax(0,1fr));gap:7px}}
dl div{{display:flex;flex-direction:column;justify-content:space-between;padding:10px}}dt{{font-size:12px}}dd{{font-size:24px}}}}
</style><main><header><div><p>Coordinator {esc(VERSION)} · Fleet v{PROTOCOL}</p><h1>Fleet Guard</h1></div><a href="{path}">Refresh</a></header>
<dl><div><dt>Probes online</dt><dd>{online} <small>/ {active_probes}</small></dd></div>
<div><dt>Active quarantines</dt><dd>{data["total"]}</dd></div>
<div><dt>Probe quorum</dt><dd>{data["quorum"]}</dd></div></dl>{content}</main></html>"""


def dashboard_heartbeats(data, now):
    hourly = data["days"] == 1
    day_link = ' aria-current="page"' if hourly else ""
    week_link = "" if hourly else ' aria-current="page"'
    intro = f"""<section><div class=section-title><h2>Probe heartbeat history</h2>
<nav aria-label="History range"><a href="/"{day_link}>24 hours</a> <a href="/?range=7d"{week_link}>7 days</a></nav></div>"""
    if not data["heartbeats"]:
        return intro + '<p class=legend>No probe heartbeat recorded in this period.</p></section>'
    legend = """<p class=legend>UTC · Five-minute samples &nbsp; <span><i class=regular></i>Complete</span>
<span><i class=partial></i>Partial</span><span><i class=missing></i>No heartbeat recorded</span></p>"""
    labels = [datetime.fromtimestamp(period, timezone.utc) for period in data["periods"]]
    headings = "".join(f'<th scope=col title="{label:%b %d, %H:%M} UTC">{label.strftime("%H" if hourly else "%b %d")}</th>'
                       for label in labels)
    rows = []
    for probe in data["probes"]:
        label = html.escape(probe["name"], quote=True)
        cells = []
        for period in data["periods"]:
            samples, enforcing, applied = data["heartbeats"].get((probe["name"], period), (0, 0, 0))
            expected = (min(now, period + data["interval"] - 1) - period) // HEARTBEAT_BUCKET + 1
            state = "missing" if not samples else "regular" if samples == expected else "partial"
            title = (f"{samples} of {expected} intervals reported · {enforcing} in enforce mode · "
                     f"peak fleet bans applied in samples {applied}") if samples else "No heartbeat recorded"
            cells.append(f'<td title="{title}"><span class="sample {state}"><span class=sr-only>{title}</span></span></td>')
        rows.append(f'<tr><th scope=row title="{label}">{label}</th>{"".join(cells)}</tr>')
    return (intro + legend + '<div class=scroll role=region aria-label="Probe history table" tabindex=0>'
            '<table class=timeline><thead><tr><th scope=col>Probe</th>'
            + headings + '</tr></thead><tbody>' + "".join(rows) + '</tbody></table></div></section>')


def peer_network(value):
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.version, int(ip) if ip.version == 4 else int(ip) >> 64)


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
                 trusted_edge_peer=False):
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
        self.emit = emit or audit
        self.slots = BoundedSemaphore(MAX_CONNECTIONS)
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
        if self.tls and not self.admit_peer(peer_network(address[0]), MAX_PEER_CONNECTIONS):
            self.slots.release()
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.release_slot(address)
            raise

    def release_slot(self, address):
        if self.tls:
            self.release_peer(peer_network(address[0]))
        self.slots.release()

    def process_request_thread(self, request, address):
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
            return True
        try:
            if len(peers) != 1 or len(peers[0]) > 45 or "%" in peers[0]:
                raise ValueError
            peer = peer_network(peers[0])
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
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            self.write_timeout()
            self.wfile.write(content)
        except (ConnectionError, ssl.SSLError):
            self.close_connection = True

    def do_GET(self):
        if self.path not in ("/", "/?range=7d"):
            self.respond(404, {"error": "not found"})
            return
        if self.server.dashboard_auth == "authelia":
            identities = self.headers.get_all(ADMIN_PROXY_HEADER) or []
            if (not ipaddress.ip_address(self.client_address[0]).is_loopback
                    or len(identities) != 1 or not ADMIN_IDENTITY.fullmatch(identities[0])):
                self.server.emit("fleet_dashboard_auth_failed", peer=self.client_address[0], gateway=True)
                self.respond(403, {"error": "dashboard requires the authenticated gateway"})
                return
        elif not self.basic_dashboard_auth():
            return
        now = int(time.time())
        try:
            content = dashboard(dashboard_data(self.server.path, now, days=7 if self.path.endswith("7d") else 1), now)
        except sqlite3.Error:
            self.respond(503, {"error": "coordinator unavailable"})
            return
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
        if self.path not in ("/v1/join", "/v1/sync"):
            self.respond(404, {"error": "not found"})
            return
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
                with database(self.server.path) as db:
                    authorized_probe(db, hash_token(node_token))
            body = self.rfile.read(int(lengths[0]))
            if len(body) != int(lengths[0]):
                raise ValueError("incomplete Fleet Guard request")
            payload = json.loads(body)
            now = int(time.time())
            if self.path == "/v1/join":
                if not isinstance(payload, dict) or set(payload) != {"invite", "token"}:
                    raise ValueError
                probe = redeem(self.server.path, payload["invite"], payload["token"], now)
                self.server.emit("fleet_join", probe=probe)
                answer = {"probe": probe}
            else:
                extensions = {}
                probe, leases, created = sync(self.server.path, node_token, payload, now, optional_reply=extensions)
                if receipt := extensions.pop("watchdog_receipt_changed", None):
                    self.server.emit("fleet_watchdog_receipt", **receipt)
                for entry in created:
                    evidence = entry["evidence"]
                    self.server.emit("fleet_quarantine", **entry, witness_count=len(evidence),
                                     witnesses=",".join(item["probe"] for item in evidence))
                answer = {"server_time": now, "leases": leases, "coordinator": identity(),
                          "signal_ack": signal_receipt(payload["signals"]),
                          **self.server.reportedip(payload["feed_version"]), **extensions}
                if "local_bans" in payload:
                    answer["local_bans_ack"] = signal_receipt(payload["local_bans"])
                if "pulse" in payload:
                    answer["pulse_ack"] = signal_receipt(payload["pulse"])
                if "watchdog" in payload:
                    answer["watchdog_ack"] = signal_receipt(payload["watchdog"])
                if payload.get("quorum_proof"):
                    answer["quorum_proof"] = True
                # The existing receipt protocol lets signing probes retry until the clocks agree.
                if "vote_signatures" in payload and all(event["stamp"] <= now for event in payload["signals"]):
                    answer["vote_signatures_ack"] = signal_receipt(payload["vote_signatures"])
        except Denied as error:
            self.server.emit("fleet_auth_denied", path=self.path, peer=self.client_address[0], detail=str(error))
            self.respond(403, {"error": "Fleet Guard authorization denied"})
        except (ValueError, KeyError, RecursionError):
            self.respond(400, {"error": "invalid Fleet Guard request"})
        except TimeoutError:
            raise
        except (sqlite3.Error, OSError):
            self.respond(503, {"error": "coordinator unavailable"})
        else:
            self.respond(200, answer)


def serve(path, bind, port, cert, key, on_ready=None, dashboard_auth="basic", *, emit=None, trusted_edge_peer=False):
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
    with Coordinator(port, path, bind, tls, dashboard_auth, emit=emit, trusted_edge_peer=trusted_edge_peer) as server:
        server.emit("fleet_coordinator_started", bind=bind, port=port, url=url, tls=bool(tls),
                    dashboard_auth=dashboard_auth, **identity())
        if on_ready:
            on_ready()
        server.serve_forever()


class RequestRejected(ValueError):
    def __init__(self, status):
        super().__init__(f"Fleet Guard coordinator returned HTTP {status}")
        self.status = status


# Keep the worker code with the running probe so an install can replace files before the service restarts.
HTTPS_REQUEST_WORKER = """
import json
import signal
import sys
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


try:
    timeout, limit, url, payload, secret = json.load(sys.stdin)
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["Authorization"] = "Bearer " + secret
    message = Request(url, data=json.dumps(payload, separators=(",", ":")).encode(), headers=headers)
    with build_opener(RejectRedirects()).open(message, timeout=timeout) as response:
        content = response.read(limit + 1)
    if len(content) > limit:
        raise ValueError("Fleet Guard response exceeds size limit")
except HTTPError as error:
    error.close()
    print(error.code, file=sys.stderr)
    sys.exit(2)
except (OSError, ValueError, TypeError, RecursionError, HTTPException) as error:
    print(str(error)[:180], file=sys.stderr)
    sys.exit(1)
sys.stdout.buffer.write(content)
"""


def request(url, path, payload, secret=None):
    # A separate process bounds DNS and the complete HTTPS exchange without replacing urllib's TLS or proxy handling.
    if path not in ("/v1/join", "/v1/sync"):
        raise ValueError("unrecognized Fleet Guard request path")
    command = [sys.executable, "-I", "-S", "-c", HTTPS_REQUEST_WORKER]
    request_data = [PROBE_REQUEST_TIMEOUT, MAX_RESPONSE, hub_url(url) + path, payload, secret]
    message = json.dumps(request_data, separators=(",", ":")).encode()
    timeout_detail = "Fleet Guard request exceeded the overall deadline"
    try:
        result = subprocess.run(command, input=message, capture_output=True, timeout=PROBE_REQUEST_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise TimeoutError(timeout_detail) from None
    if result.returncode == -signal.SIGALRM:
        raise TimeoutError(timeout_detail)
    if result.returncode:
        detail = result.stderr[:180].decode("utf-8", errors="replace").strip()
        if result.returncode == 2 and re.fullmatch(r"[1-5][0-9]{2}", detail):
            raise RequestRejected(int(detail))
        raise OSError(detail or "Fleet Guard HTTPS request failed")
    return json.loads(result.stdout)


class SnapshotBudget:
    def __init__(self, limits):
        self.limits = {name: bounds[0] for name, bounds in LIMITS.items()} | limits
        self.leases = {}
        self.accepted = {}
        self.changes = deque()
        self.reportedip = {}
        self.save_state = None
        self.saved_state = None
        self.boot_id = None

    def restore_state(self, path, save, boot_id):
        try:
            data = json.loads(read_secret(path, MAX_BUDGET_STATE_BYTES))
        except FileNotFoundError:
            data = {"boot_id": boot_id, "leases": {}, "changes": []}
        if not isinstance(data, dict) or set(data) != {"boot_id", "leases", "changes"}:
            raise ValueError("invalid Fleet quarantine budget state")
        leases, changes = data["leases"], data["changes"]
        if (not isinstance(data["boot_id"], str) or not isinstance(leases, dict) or len(leases) > MAX_LEASES
                or not isinstance(changes, list) or len(changes) > MAX_LEASES):
            raise ValueError("invalid Fleet quarantine budget state")
        for ip, period in leases.items():
            if (public_ip(ip) != ip or not isinstance(period, list) or len(period) != 2
                    or any(type(stamp) is not int for stamp in period) or not 0 < period[0] < period[1]):
                raise ValueError("invalid Fleet quarantine budget lease")
        now = time.monotonic()
        previous = -1
        total = 0
        for row in changes:
            if (not isinstance(row, list) or len(row) != 2 or type(row[0]) not in (int, float)
                    or not 0 <= row[0] < float("inf") or row[0] < previous
                    or boot_id == data["boot_id"] and row[0] > now
                    or type(row[1]) is not int or not 1 <= row[1] <= MAX_LEASES):
                raise ValueError("invalid Fleet quarantine budget changes")
            previous = row[0]
            total += row[1]
        if total > MAX_LEASES:
            raise ValueError("invalid Fleet quarantine budget changes")
        self.accepted = {ip: tuple(period) for ip, period in leases.items()}
        self.changes = deque((stamp, count) for stamp, count in changes
                             if boot_id == data["boot_id"] and stamp > now - 60)
        self.boot_id = boot_id
        self.saved_state = data
        self.save_state = save

    def quarantine(self, leases, server_time, now, monotonic, commit=None):
        limits = self.limits
        if len(leases) > limits["max_quarantines"]:
            raise ValueError("quarantine count exceeds the local limit")
        latest_expiry = min(server_time, now) + limits["max_quarantine_ttl"]
        accepted = {}
        changed = 0
        for ip, expires in leases.items():
            if expires > latest_expiry:
                raise ValueError("quarantine TTL exceeds the local limit")
            previous_start, previous = self.accepted.get(ip, (0, 0))
            started = previous_start if previous > now else now
            if expires > started + limits["max_continuous_quarantine"]:
                raise ValueError("continuous quarantine exceeds the local limit")
            accepted[ip] = (started, expires)
            changed += expires > previous
        changes = deque((stamp, count) for stamp, count in self.changes if stamp > monotonic - 60)
        if changed and changed + sum(count for _, count in changes) > limits["max_quarantine_changes_per_minute"]:
            raise ValueError("quarantine additions and renewals exceed the local rate limit")
        if commit is not None:
            commit()
        if changed:
            changes.append((monotonic, changed))
        if self.save_state is not None:
            state = {"boot_id": self.boot_id, "leases": {ip: list(period) for ip, period in accepted.items()},
                     "changes": [list(change) for change in changes]}
            if state != self.saved_state:
                self.save_state(state)
                self.saved_state = state
        self.changes = changes
        self.leases = leases
        self.accepted = accepted
        return leases

    def check_reputation(self, feed, now):
        if len(feed) > self.limits["max_reportedip_ips"]:
            raise ValueError("ReportedIP snapshot exceeds the local address limit")
        prior = {ip for ip, expiry in self.reportedip.items() if expiry > now}
        if prior and len(prior.symmetric_difference(feed)) > self.limits["max_reportedip_changes"]:
            raise ValueError("ReportedIP snapshot change exceeds the local limit")

    def reputation(self, feed, now):
        self.check_reputation(feed, now)
        self.reportedip = feed
        return feed


class Probe:
    def __init__(self, url, secret, mode, reportedip, parse_feed, audit_log, *, http_guards=(), inventory=None,
                 limits=None, quorum_proof=None, budget=None, vote_guard=None, watchdog_snapshot=None, watchdog_actions=False):
        self.url = url
        self.secret = secret
        self.mode = mode
        self.reportedip = reportedip
        self.parse_feed = parse_feed
        self.audit = audit_log
        self.http_guards = http_guards
        self.pulse = self.pulse_ack = None
        self.watchdog_snapshot = watchdog_snapshot
        self.watchdog_ack = None
        self.watchdog_warn_at = 0
        self.watchdog_actions = watchdog_actions
        self.watchdog_action = Queue(maxsize=1)
        self.watchdog_receipt = None
        self.inventory = inventory
        self.quorum_proof = quorum_proof
        self.budget = budget if budget is not None else SnapshotBudget(limits or {})
        self.rejection_at = {}
        self.coordinator = None
        self.coordinator_seen = False
        self.signal_ack_required = False
        self.vote_signature_ack_required = False
        self.retry_extensions_at = 0
        self.legacy_guards = True
        self.local_bans = deque()
        self.inbox = deque()
        self.pending = []
        self.signal_lock = Lock()
        self.votes_paused = False
        self.vote_rules = None
        self.vote_guard = vote_guard
        self.outbox = Queue(maxsize=1)
        self.stopping = Event()
        self.proof_state_lock = Lock()
        self.applied = 0
        self.thread = Thread(target=self.run, name="fleet-guard", daemon=True)

    def start(self):
        self.thread.start()

    def close(self, *, reason="service_stopped"):
        with self.proof_state_lock, self.signal_lock:
            if self.stopping.is_set():
                return
            self.stopping.set()
            queued, unconfirmed = len(self.inbox), len(self.pending)
            self.inbox.clear()
            self.pending.clear()
        self.report_discarded(queued, unconfirmed, reason)

    def report_discarded(self, queued, unconfirmed, reason):
        if queued or unconfirmed:
            self.audit.emit("fleet_signals_discarded", 4, count=queued + unconfirmed,
                            queued=queued, unconfirmed=unconfirmed, reason=reason)

    def set_vote_policy(self, paused, rules=()):
        with self.signal_lock:
            self.votes_paused = paused
            if paused:
                return
            self.vote_rules = rules
            queued, unconfirmed = len(self.inbox), len(self.pending)
            self.inbox = deque(entry for entry in self.inbox if entry["rule"] in rules)
            self.pending = [entry for entry in self.pending if entry["rule"] in rules]
            queued -= len(self.inbox)
            unconfirmed -= len(self.pending)
        self.report_discarded(queued, unconfirmed, "vote_rules_changed")

    def clear_local_bans(self):
        with self.signal_lock:
            self.local_bans.clear()

    def local_ban(self, ip, source, rule, stamp):
        try:
            address = public_ip(str(ip))
        except ValueError:
            return True
        with self.signal_lock:
            if len(self.local_bans) >= MAX_QUEUED_SIGNALS:
                return False
            self.local_bans.append({"ip": address, "source": source, "rule": rule, "stamp": stamp})
        return True

    def signal(self, ip, rule, stamp):
        try:
            entry = {"ip": public_ip(str(ip)), "rule": rule, "stamp": int(stamp)}
        except ValueError:
            return True
        with self.signal_lock:
            if self.stopping.is_set() or len(self.inbox) >= MAX_QUEUED_SIGNALS:
                return False
            self.inbox.append(entry)
        return True

    def signal_batch(self, now):
        with self.signal_lock:
            while self.inbox and len(self.pending) < MAX_SIGNALS:
                self.pending.append(self.inbox.popleft())
            valid = [entry for entry in self.pending if entry["stamp"] >= now - SIGNAL_LIFETIME]
            expired = len(self.pending) - len(valid)
            self.pending = valid
            return self.pending.copy(), expired

    def retire_signal_batch(self):
        with self.signal_lock:
            self.pending.clear()

    def vote_payload(self, base):
        if not base["signals"]:
            return base
        if self.votes_paused or (self.vote_guard is not None and not self.vote_guard()):
            return {**base, "signals": []}
        with self.signal_lock:
            if self.votes_paused:
                signals = []
            elif self.vote_rules is None:
                return base
            else:
                signals = [entry for entry in base["signals"] if entry["rule"] in self.vote_rules]
        return {**base, "signals": signals}

    def exposure_summary(self):
        path = self.watchdog_snapshot
        if path is None:
            return None
        try:
            snapshot = watchdog.read_summary(path)
        except (OSError, ValueError, RecursionError):
            now = time.monotonic()
            if now >= self.watchdog_warn_at:
                self.watchdog_warn_at = now + 60
                self.audit.emit("watchdog_snapshot_unavailable", 4)
            return None
        if snapshot["observed_at"] < int(time.time()) - watchdog.SUMMARY_TTL:
            return None
        return snapshot

    def exchange(self, base, guards):
        base = self.vote_payload(base)
        extensions = {}
        if self.coordinator and self.coordinator["protocol"] == PROTOCOL and time.monotonic() >= self.retry_extensions_at:
            capabilities = self.coordinator["capabilities"]
            if self.inventory is not None and PROBE_INFO in capabilities:
                extensions["probe_info"] = {"identity": identity(), "inventory": self.inventory}
            if guards is not None and HTTP_GUARDS in capabilities:
                extensions["http_guards"] = guards
            if self.watchdog_actions and WATCHDOG_ACTIONS in capabilities:
                report = self.watchdog_receipt or True
                if len(json.dumps(base | extensions | {"watchdog_action": report}, separators=(",", ":")).encode()) <= MAX_REQUEST:
                    extensions["watchdog_action"] = report
            if self.quorum_proof and QUORUM_PROOF in capabilities:
                if self.quorum_proof.keys:
                    extensions["quorum_proof"] = True
                if self.quorum_proof.signer and base["signals"]:
                    extensions["vote_signatures"] = self.quorum_proof.sign(base["signals"])
        elif self.coordinator_seen and self.coordinator is None and self.legacy_guards and guards is not None:
            extensions["http_guards"] = guards
        ban_batch = []
        if (self.coordinator and self.coordinator["protocol"] == PROTOCOL
                and LOCAL_BANS in self.coordinator["capabilities"] and time.monotonic() >= self.retry_extensions_at):
            with self.signal_lock:
                ban_batch = list(itertools.islice(self.local_bans, LOCAL_BAN_BATCH))
            if ban_batch:
                extensions["local_bans"] = ban_batch
                if len(json.dumps(base | extensions, separators=(",", ":")).encode()) > MAX_REQUEST:
                    del extensions["local_bans"]
        exposure_receipt = None
        if (self.coordinator and self.coordinator["protocol"] == PROTOCOL
                and WATCHDOG in self.coordinator["capabilities"] and time.monotonic() >= self.retry_extensions_at):
            snapshot = self.exposure_summary()
            if snapshot is not None and (receipt := signal_receipt(snapshot)) != self.watchdog_ack:
                candidate = base | extensions | {"watchdog": snapshot}
                if len(json.dumps(candidate, separators=(",", ":")).encode()) <= MAX_REQUEST:
                    extensions["watchdog"] = snapshot
                    exposure_receipt = receipt
        sample = self.pulse
        if (sample and self.coordinator and self.coordinator["protocol"] == PROTOCOL
                and PULSE in self.coordinator["capabilities"] and time.monotonic() >= self.retry_extensions_at
                and sample["sampled"] >= int(time.time()) - pulse.TTL and signal_receipt(sample) != self.pulse_ack
                and len(json.dumps(base | extensions | {"pulse": sample}, separators=(",", ":")).encode()) <= MAX_REQUEST):
            extensions["pulse"] = sample
        signatures = extensions.get("vote_signatures")
        if signatures:
            self.vote_signature_ack_required = True
        try:
            response = request(self.url, "/v1/sync", base | extensions, self.secret)
        except RequestRejected as error:
            if error.status != 400 or not extensions or self.stopping.is_set():
                raise
            base = self.vote_payload(base)
            response = request(self.url, "/v1/sync", base, self.secret)
            self.retry_extensions_at = time.monotonic() + 60
            if self.coordinator is None:
                self.legacy_guards = False
            self.audit.emit("fleet_optional_sync_rejected", 4, extensions=sorted(extensions))
            signatures = None
            exposure_receipt = None
            ban_batch = []
        if not isinstance(response, dict):
            raise ValueError("invalid Fleet Guard sync response")
        if "watchdog_action" in extensions and "watchdog_action" in response:
            try:
                action = response_gate.action_fields(response["watchdog_action"])
                response_gate.check_action_time(action, int(time.time()))
                if self.watchdog_action.empty() and (self.watchdog_receipt or {}).get("id") != action["id"]:
                    self.watchdog_action.put_nowait(action)
            except ValueError as error:
                self.warn_snapshot_rejected("watchdog_action", error)
        if ban_batch and "local_bans" in extensions and response.get("local_bans_ack") == signal_receipt(ban_batch):
            with self.signal_lock:
                for entry in ban_batch:
                    if not self.local_bans or self.local_bans[0] is not entry:
                        break
                    self.local_bans.popleft()
        if "pulse" in extensions and response.get("pulse_ack") == signal_receipt(sample):
            self.pulse_ack = response["pulse_ack"]
        if exposure_receipt and response.get("watchdog_ack") == exposure_receipt:
            self.watchdog_ack = exposure_receipt
        signatures_confirmed = bool(signatures and response.get("vote_signatures_ack") == signal_receipt(signatures))
        coordinator = peer_identity(response["coordinator"]) if "coordinator" in response else None
        reports_ack = (coordinator is not None and coordinator["protocol"] == PROTOCOL
                       and SIGNAL_ACK in coordinator["capabilities"])
        if reports_ack or "signal_ack" in response:
            self.signal_ack_required = True
        if not self.coordinator_seen or self.coordinator != coordinator:
            self.coordinator_seen = True
            self.coordinator = coordinator
            self.watchdog_ack = self.pulse_ack = None
            self.retry_extensions_at = 0
            if coordinator is not None:
                self.legacy_guards = True
            self.audit.emit("fleet_coordinator_identified", version=coordinator["version"] if coordinator else None,
                            protocol=coordinator["protocol"] if coordinator else None,
                            capabilities=coordinator["capabilities"] if coordinator else [])
        return response, signatures_confirmed, base["signals"]

    def warn_snapshot_rejected(self, snapshot, error):
        now = time.monotonic()
        if now >= self.rejection_at.get(snapshot, 0):
            self.audit.emit("fleet_snapshot_rejected", 4, snapshot=snapshot, detail=str(error)[:180])
            self.rejection_at[snapshot] = now + 60

    def accept_quorum(self, response, leases, rows, server_time, current):
        if response.get("quorum_proof") is not True:
            self.warn_snapshot_rejected("quorum_proof", "waiting for signed quorum evidence")
            return self.budget.leases
        proof = self.quorum_proof
        verified, history = proof.snapshot(leases, rows, current)
        if len(verified) != len(leases):
            self.warn_snapshot_rejected("quorum_proof", "quarantines need a fresh trusted quorum")
        with self.proof_state_lock:
            if self.stopping.is_set():
                return self.budget.leases
            return self.budget.quarantine(verified, server_time, current, time.monotonic(),
                                          commit=lambda: proof.record(history, verified))

    def run(self):
        version = "" if self.reportedip else None
        feed = {}
        warning_at = 0
        ack_warning_at = 0
        guard_errors = set()
        while not self.stopping.is_set():
            pending, expired = self.signal_batch(int(time.time()))
            if expired:
                self.audit.emit("fleet_signals_expired", 4, count=expired)
            try:
                discovery_only = self.quorum_proof and self.quorum_proof.signer and not self.coordinator_seen
                signals = [] if discovery_only else pending
                payload = {"mode": self.mode, "applied": self.applied, "signals": signals, "feed_version": version}
                guards = None
                if self.http_guards:
                    guards, unavailable = http_guard.report_files(self.http_guards)
                    for path in unavailable - guard_errors:
                        self.audit.emit("http_guard_status_unavailable", 4, path=str(path))
                    guard_errors = unavailable
                if self.stopping.is_set():
                    return
                response, signatures_confirmed, signals = self.exchange(payload, guards)
                receipt_required = self.signal_ack_required or self.vote_signature_ack_required
                if receipt_required and signals:
                    if (response.get("signal_ack") == signal_receipt(signals)
                            and (not self.vote_signature_ack_required or signatures_confirmed)):
                        self.retire_signal_batch()
                    elif (monotonic := time.monotonic()) >= ack_warning_at:
                        self.audit.emit("fleet_signal_ack_unconfirmed", 4, count=len(signals))
                        ack_warning_at = monotonic + 60
                stamp = response["server_time"]
                current = int(time.time())
                rows = response["leases"]
                if type(stamp) is not int or abs(stamp - current) > 30 or not isinstance(rows, list) or len(rows) > MAX_LEASES:
                    raise ValueError("invalid Fleet Guard lease response or out-of-sync clocks")
                leases = {}
                proof_rows = {} if self.quorum_proof and self.quorum_proof.keys else None
                if proof_rows is not None and response.get("quorum_proof") is True and len(rows) > MAX_PROOF_LEASES:
                    raise ValueError("too many Fleet quorum proofs")
                for row in rows:
                    expiry = row["expires"]
                    ip = public_ip(row["ip"])
                    if type(expiry) is not int or expiry > stamp + 3600:
                        raise ValueError("invalid Fleet Guard lease expiry")
                    if expiry > current:
                        leases[ip] = expiry
                        if proof_rows is not None:
                            if ip in proof_rows:
                                raise ValueError("duplicate Fleet quorum proof")
                            proof_rows[ip] = row
                valid_snapshot = True
                try:
                    if proof_rows is not None:
                        leases = self.accept_quorum(response, leases, proof_rows, stamp, current)
                    else:
                        with self.proof_state_lock:
                            if self.stopping.is_set():
                                return
                            leases = self.budget.quarantine(leases, stamp, current, time.monotonic())
                except (OSError, ValueError) as error:
                    self.warn_snapshot_rejected("quarantines", error)
                    leases = self.budget.leases
                    valid_snapshot = False
                if self.reportedip:
                    try:
                        incoming = response["feed_version"]
                        if not isinstance(incoming, str) or (incoming and not re.fullmatch(r"[a-f0-9]{64}", incoming)):
                            raise ValueError("invalid Fleet Guard ReportedIP snapshot version")
                        if incoming != version:
                            content = response["reportedip"]
                            if incoming:
                                if not isinstance(content, str) or hashlib.sha256(content.encode()).hexdigest() != incoming:
                                    raise ValueError("Fleet Guard ReportedIP snapshot checksum mismatch")
                                candidate = self.parse_feed(content)
                            else:
                                candidate = {}
                            feed = self.budget.reputation(candidate, current)
                            version = incoming
                    except (ValueError, KeyError, TypeError, csv.Error) as error:
                        self.warn_snapshot_rejected("reportedip", error)
                        valid_snapshot = False
                if valid_snapshot and not receipt_required and signals:
                    self.retire_signal_batch()
                try:
                    self.outbox.get_nowait()
                except Empty:
                    pass
                self.outbox.put_nowait((leases, feed))
                warning_at = 0
            except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
                if self.stopping.is_set():
                    return
                if time.monotonic() >= warning_at:
                    self.audit.emit("fleet_sync_failed", 4, detail=str(error)[:180])
                    warning_at = time.monotonic() + 60
            self.stopping.wait(SYNC_INTERVAL)

# SPDX-License-Identifier: MIT
"""Fleet Guard enrollment, wire format and probe transport."""

import base64
import csv
import hashlib
import itertools
import json
import os
import re
import signal
import subprocess
import sys
import time
from collections import deque
from functools import lru_cache
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Lock, Thread
from urllib.parse import urlsplit

import mojatinysec_http as http_guard
import mojatinysec_pulse as pulse
import mojatinysec_response as response_gate
import mojatinysec_watchdog as watchdog
from mojatinysec_common import (
    LIMITS,
    MAX_INVENTORY,
    MAX_LEASES,
    MAX_SIGNALS,
    SYNC_INTERVAL,
    VERSION,
    ed25519,
    public_ip,
    read_secret,
)

REPORTEDIP_NAME = "reportedip-reputation.csv"
NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
MAX_PROBES = 128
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
MAX_PEER_CONNECTIONS = 4
MAX_GATEWAY_PEER_CONNECTIONS = 6
PEER_REQUEST_RATE = 40
PEER_REQUEST_BURST = 80
MAX_PEER_BUDGETS = 2048
AUTH_FAILURE_BURST = 5
AUTH_FAILURE_RATE = 1 / 60
ADMISSION_LOG_INTERVAL = 30
MAX_RESPONSE = 2 * 1024 * 1024
SIGNAL_LIFETIME = 3600
INVITE_LIFETIME = 600
ONLINE_AGE = 30
HEARTBEAT_BUCKET = 300
HISTORY_SECONDS = 7 * 86400
MAX_LOCAL_BAN_HISTORY = 8192
LOCAL_BAN_BATCH = 16
MAX_QUARANTINE_HISTORY = 8192
PROTOCOL = 1
PROBE_INFO = "probe-info-v1"
RULE_DETAILS = "rule-delta-v2"
HTTP_GUARDS = "http-guards-v1"
SIGNAL_ACK = "signal-ack-v1"
QUORUM_PROOF = "quorum-proof-v1"
LOCAL_BANS = "local-ban-history-v1"
WATCHDOG = "watchdog-exposure-v1"
WATCHDOG_ACTIONS = response_gate.ACTION_CAPABILITY
PULSE = "pulse-v1"
SERVICES = "services-v1"
EGRESS = "egress-v1"
FLOW_CONTEXT = "flow-context-v2"
FLOW_ENDPOINTS = "flow-endpoints-v1"
RULEBOOK = "ban-rules-v1"
CAPABILITIES = ("quarantines-v1", "signals-v1", "reportedip-v1", HTTP_GUARDS, PROBE_INFO, SIGNAL_ACK,
                QUORUM_PROOF, LOCAL_BANS, WATCHDOG, WATCHDOG_ACTIONS, PULSE, SERVICES, RULEBOOK)
CAPABILITY_LABELS = {
    "quarantines-v1": "Fleet quarantines",
    "signals-v1": "Rule votes",
    "reportedip-v1": "ReportedIP snapshots",
    LOCAL_BANS: "Local ban history",
    WATCHDOG: "Exposure watchdog",
    PULSE: "Pulse resource monitoring support",
    SERVICES: "VPS services and TLS",
    EGRESS: "Egress observation",
    WATCHDOG_ACTIONS: "Signed watchdog response support",
    HTTP_GUARDS: "HTTP guard reports",
    PROBE_INFO: "Monitoring inventory",
    RULEBOOK: "Ban rule summaries",
    RULE_DETAILS: "Signed rule inventory",
    SIGNAL_ACK: "Signal acknowledgments",
    QUORUM_PROOF: "Signed quorum evidence",
}
VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}")
CAPABILITY = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
ADMIN_PROXY_HEADER = "X-MojaTinySec-Admin"
ADMIN_IDENTITY = re.compile(r"[A-Za-z0-9_.@+:-]{1,128}")
EDGE_PEER_HEADER = "X-MojaTinySec-Edge-Peer"


def identity(*, egress=False, flow_context=False, signed=False):
    # Protocol 1 peers in the field reject more than 16 advertised features.
    caps = [*CAPABILITIES, *([EGRESS] if egress else [])]
    if signed:
        # The signed extension includes the v1 summary. Preserve all egress slots.
        caps[caps.index(RULEBOOK)] = RULE_DETAILS
    if egress and flow_context:
        caps.extend((FLOW_CONTEXT, FLOW_ENDPOINTS))
    return {"version": VERSION, "protocol": PROTOCOL, "capabilities": caps[:16]}


def peer_identity(raw):
    if (not isinstance(raw, dict) or set(raw) != {"version", "protocol", "capabilities"}
            or not isinstance(raw["version"], str) or not VERSION_PATTERN.fullmatch(raw["version"])
            or type(raw["protocol"]) is not int or not 1 <= raw["protocol"] <= 999
            or not isinstance(raw["capabilities"], list) or len(raw["capabilities"]) > 64
            or any(not isinstance(value, str) or not CAPABILITY.fullmatch(value) for value in raw["capabilities"])):
        raise ValueError("invalid Fleet Guard peer identity")
    return raw


def rulebook(config, rules, sources, trial):
    """Bounded policy metadata. No URLs, filesystem paths, raw events or credentials."""
    ports = {key: sorted(set(values)) for key, values in config.default_ports.items()}
    expose = config.fleet_report_services and not trial
    details = {}
    for position, rule in enumerate(config.rules, 1):
        if rule.name not in rules:
            continue
        selected = set(rule.sources)
        scope = [i for i, s in enumerate(sources) if not selected or s["name"] in selected]
        direct = sum(sources[i]["ingress"] == "direct" for i in scope)
        methods = list(dict.fromkeys(rule.methods))
        statuses = sorted(set(rule.statuses))
        details[rule.name] = {
            "order": position, "hits": rule.hits, "seconds": rule.window, "ban": rule.duration,
            "distinct": rule.distinct_paths, "exact": len(rule.paths), "prefix": len(rule.prefixes),
            "event": bool(rule.event), "direct": direct, "proxied": len(scope)-direct,
            "sources": [i for i in scope if i < MAX_INVENTORY],
            "methods": methods[:6], "statuses": statuses[:12],
            "partial": len(methods) > 6 or len(statuses) > 12,
            "vote": bool(direct and rule.name in config.fleet_rules)}
    return {"tcp": ports["tcp"][:24] if expose else [], "udp": ports["udp"][:24] if expose else [],
            "port_count": sum(map(len, ports.values())), "local_history": config.fleet_report_local_bans,
            "rules": details}


def validate_rulebook(summary, inv):
    def number(n, low=0, high=2**31-1):
        return type(n) is int and low <= n <= high

    def valid(condition):
        if not condition:
            raise ValueError("invalid Fleet ban rule summary")

    valid(isinstance(summary, dict) and set(summary) == {"tcp", "udp", "port_count", "local_history", "rules"}
          and type(summary["local_history"]) is bool and number(summary["port_count"]))
    for proto in ("tcp", "udp"):
        ports = summary[proto]
        valid(isinstance(ports, list) and len(ports) <= 24 and all(number(p, 1, 65535) for p in ports))
    valid(len(summary["tcp"]) + len(summary["udp"]) <= summary["port_count"])
    rules = summary["rules"]
    valid(isinstance(rules, dict) and set(rules) == set(inv["local_rules"]))
    for key, r in rules.items():
        valid(isinstance(r, dict) and set(r) == {"order", "hits", "seconds", "ban", "distinct", "exact", "prefix",
              "event", "direct", "proxied", "sources", "methods", "statuses", "partial", "vote"})
        valid(number(r["order"], 1, inv["local_rule_count"]) and number(r["hits"], 1, 100)
              and number(r["seconds"], 1, 3600) and number(r["ban"], 1, 604800)
              and all(number(r[k]) for k in ("direct", "proxied", "exact", "prefix"))
              and all(type(r[k]) is bool for k in ("event", "distinct", "vote", "partial")))
        valid(isinstance(r["methods"], list) and len(r["methods"]) <= 6 and all(name(m) for m in r["methods"])
              and isinstance(r["statuses"], list) and len(r["statuses"]) <= 12
              and all(number(s, 100, 599) for s in r["statuses"]))
        indices = r["sources"]
        valid(isinstance(indices, list) and len(indices) <= MAX_INVENTORY
              and all(number(i, 0, len(inv["sources"])-1) for i in indices) and indices == sorted(set(indices)))
        for ingress in ("direct", "proxied"):
            valid(sum(inv["sources"][i]["ingress"] == ingress for i in indices) <= r[ingress])
        missing = r["direct"] + r["proxied"] - len(indices)
        valid(0 <= missing <= inv["source_count"] - len(inv["sources"])
              and (not r["vote"] or r["direct"]) and (key in inv["vote_rules"]) == r["vote"]
              and (not r["distinct"] or 2 <= r["hits"] <= r["exact"] and not r["prefix"])
              and (r["exact"] or r["prefix"] or r["event"] or r["statuses"]))


def probe_info(raw):
    if not isinstance(raw, dict) or set(raw) != {"identity", "inventory"}:
        raise ValueError("invalid Fleet Guard probe information")
    peer_identity(raw["identity"])
    inv = raw["inventory"]
    if (not isinstance(inv, dict)
            or set(inv) - {"rulebook"} != {"policy_mode", "trial", "sources", "source_count", "vote_rules",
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
    if "rulebook" in inv:
        validate_rulebook(inv["rulebook"], inv)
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


def is_signed(secret):
    # Legacy credentials are plain strings. Keep the optional provider lazy.
    if type(secret) is str or secret is None:
        return False
    from mojatinysec_pq import Credential

    return isinstance(secret, Credential)


def credential(secret, raw):
    secret = token(secret)
    if "pq" in raw:
        from mojatinysec_pq import Credential

        return Credential(secret, raw["pq"])
    return secret


def credentials(path):
    try:
        raw = json.loads(read_secret(path))
        return hub_url(raw["url"]), credential(raw["token"], raw)
    except (ValueError, KeyError, TypeError):
        raise ValueError("invalid Fleet Guard probe credentials (use a private JSON file created by fleet join)") from None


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


def decode_invite(code):
    try:
        if not re.fullmatch(r"mts1\.[A-Za-z0-9_-]{1,1024}", code):
            raise ValueError
        value = code[5:]
        doc = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
        return hub_url(doc["url"]), token(doc["invite"])
    except (ValueError, KeyError, TypeError):
        raise ValueError("invalid Fleet Guard enrollment code") from None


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
    if is_signed(secret):
        return secret.exchange(hub_url(url), path, payload, PROBE_REQUEST_TIMEOUT, MAX_RESPONSE)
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
                 limits=None, quorum_proof=None, budget=None, vote_guard=None, watchdog_snapshot=None, watchdog_actions=False,
                 report_services=False, report_egress=False, signed_idle_seconds=SYNC_INTERVAL):
        self.url = url
        self.secret = secret
        self.mode = mode
        self.reportedip = reportedip
        self.parse_feed = parse_feed
        self.audit = audit_log
        self.http_guards = http_guards
        self.signed_idle_seconds = signed_idle_seconds
        self.pulse = self.pulse_ack = None
        self.report_services = report_services
        self.report_egress = report_egress
        self.flow_names = False
        self.egress_warn_at = 0
        self.services_ack = None
        self.services_warn_at = 0
        self.watchdog_snapshot = watchdog_snapshot
        self.watchdog_ack = None
        self.watchdog_warn_at = 0
        self.watchdog_actions = watchdog_actions
        self.watchdog_action = Queue(maxsize=1)
        self.watchdog_receipt = None
        self.inventory = inventory
        self.inventory_ack = None
        self.details_ack = None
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

    def service_inventory(self):
        import mojatinysec_services as services

        try:
            return services.read(int(time.time()))
        except (OSError, ValueError, RecursionError):
            now = time.monotonic()
            if now >= self.services_warn_at:
                self.services_warn_at = now + 300
                self.audit.emit("service_inventory_unavailable", 4)
            return None

    def exchange(self, base, guards):
        base = self.vote_payload(base)
        extensions = {}
        book = None
        report = self.inventory
        info_digest = None
        details = None
        if self.coordinator and self.coordinator["protocol"] == PROTOCOL and time.monotonic() >= self.retry_extensions_at:
            capabilities = self.coordinator["capabilities"]
            if report is not None and PROBE_INFO in capabilities:
                inventory = report.copy()
                summary = inventory.pop("rulebook", None)
                signed = RULE_DETAILS in capabilities and is_signed(self.secret)
                if signed or RULEBOOK in capabilities:
                    book = summary
                info = {"identity": identity(egress=self.report_egress, signed=signed), "inventory": inventory}
                if signed:
                    from mojatinysec_rules import Inventory

                    details = isinstance(report, Inventory)
                    if details != self.details_ack:
                        self.inventory_ack = self.details_ack = None
                    # Hash exactly what the manager persisted, including the optional summary.
                    full = dict(info, inventory=dict(inventory, rulebook=book)) if book is not None else info
                    info_digest = signal_receipt(full)
                # A change in sharing preference requires a fresh confirmation even
                # when the summary is identical. Never skip a pending withdrawal.
                if info_digest and self.inventory_ack == info_digest and self.details_ack == details:
                    extensions["info_ref"] = info_digest
                else:
                    extensions["probe_info"] = info
                    if details is False:
                        extensions["clear_rules"] = True
            if guards is not None and HTTP_GUARDS in capabilities:
                extensions["http_guards"] = guards
            if self.watchdog_actions and WATCHDOG_ACTIONS in capabilities:
                action_report = self.watchdog_receipt or True
                if len(json.dumps(base | extensions | {"watchdog_action": action_report}, separators=(",", ":")).encode()) <= MAX_REQUEST:
                    extensions["watchdog_action"] = action_report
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
        if (self.report_services and self.coordinator and self.coordinator["protocol"] == PROTOCOL
                and SERVICES in self.coordinator["capabilities"] and time.monotonic() >= self.retry_extensions_at):
            inventory = self.service_inventory()
            if (inventory and signal_receipt(inventory) != self.services_ack
                    and len(json.dumps(base | extensions | {"services": inventory}, separators=(",", ":")).encode()) <= MAX_REQUEST):
                extensions["services"] = inventory
        if details:
            delta = report.delta(time.monotonic())
            if delta and len(json.dumps(base | extensions | {"rule_delta": delta}, separators=(",", ":"))) <= MAX_REQUEST:
                extensions["rule_delta"] = delta
        outbox = None
        if (self.report_egress and self.coordinator and self.coordinator["protocol"] == PROTOCOL
                and EGRESS in self.coordinator["capabilities"] and time.monotonic() >= self.retry_extensions_at):
            try:
                from mojatinysec_egress import wire

                outbox, batch = wire.read(int(time.time()))
                if batch and "names" in batch:
                    batch = wire.negotiated(outbox, batch, self.coordinator["capabilities"], self.flow_names)
                if batch and batch["v"] == 2 and FLOW_CONTEXT not in self.coordinator["capabilities"]:
                    batch = wire.legacy(batch)
                elif batch and "sources" in batch and FLOW_ENDPOINTS not in self.coordinator["capabilities"]:
                    batch = {key: value for key, value in batch.items() if key != "sources"}
                if batch and len(wire.encode(base | extensions | {"egress": batch})) <= MAX_REQUEST:
                    extensions["egress"] = batch
            except (ImportError, OSError, ValueError, RecursionError):
                if time.monotonic() >= self.egress_warn_at:
                    self.egress_warn_at = time.monotonic() + 300
                    self.audit.emit("egress_queue_unavailable", 4)
        # Last priority. Older readers require the exact original inventory shape.
        if book is not None and "probe_info" in extensions:
            info["inventory"]["rulebook"] = book
            if len(json.dumps(base | extensions, separators=(",", ":")).encode()) > MAX_REQUEST:
                del info["inventory"]["rulebook"]
        signatures = extensions.get("vote_signatures")
        if (self.vote_signature_ack_required and not signatures and self.coordinator
                and QUORUM_PROOF in self.coordinator["capabilities"]):
            base = dict(base, signals=[])
        if signatures:
            self.vote_signature_ack_required = True
        try:
            response = request(self.url, "/v1/sync", base | extensions, self.secret)
        except RequestRejected as error:
            if error.status != 400 or not extensions or self.stopping.is_set():
                raise
            base = dict(base, signals=[]) if signatures else self.vote_payload(base)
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
        if "server_time" in response:
            stamp = response["server_time"]
            if type(stamp) is not int or abs(stamp - int(time.time())) > 30:
                raise ValueError("out-of-sync Fleet clocks")
        if info_digest:
            self.inventory_ack = info_digest if response.get("info_ack") == info_digest else None
            self.details_ack = details if self.inventory_ack else None
        for field in ("services", "pulse"):
            if field in extensions and field + "_error" in response:
                self.warn_snapshot_rejected(field, ValueError("manager rejected optional sample"))
        if "rule_delta" in extensions and "rule_error" in response:
            report.remote = None
            report.refresh = time.monotonic() + 60
            self.warn_snapshot_rejected("rule_inventory", ValueError("manager rejected rule inventory"))
        elif "rule_delta" in extensions and "rule_ack" in response:
            try:
                report.accept(response["rule_ack"], time.monotonic())
            except ValueError as error:
                self.warn_snapshot_rejected("rule_inventory", error)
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
        if "services" in extensions and response.get("services_ack") == signal_receipt(extensions["services"]):
            self.services_ack = response["services_ack"]
        if outbox and "egress" in extensions and response.get("egress_ack") == wire.digest(extensions["egress"]):
            try:
                # A core upgrade can precede the separately installed v1 extension.
                if hasattr(wire, "acknowledge"):
                    wire.acknowledge(outbox)
                elif os.getenv("MTS_EGRESS_ACK") != "1":
                    outbox.unlink(missing_ok=True)
                else:
                    raise ValueError("isolated receipt support missing")
            except (OSError, ValueError):
                if time.monotonic() >= self.egress_warn_at:
                    self.egress_warn_at = time.monotonic() + 300
                    self.audit.emit("egress_ack_failed", 4)
        if exposure_receipt and response.get("watchdog_ack") == exposure_receipt:
            self.watchdog_ack = exposure_receipt
        signatures_confirmed = bool(signatures and response.get("vote_signatures_ack") == signal_receipt(signatures))
        self.flow_names = response.get("egress_features") == ["flow-names-v1"]
        coordinator = peer_identity(response["coordinator"]) if "coordinator" in response else None
        reports_ack = (coordinator is not None and coordinator["protocol"] == PROTOCOL
                       and SIGNAL_ACK in coordinator["capabilities"])
        if reports_ack or "signal_ack" in response:
            self.signal_ack_required = True
        if not self.coordinator_seen or self.coordinator != coordinator:
            self.coordinator_seen = True
            self.coordinator = coordinator
            self.services_ack = self.watchdog_ack = self.pulse_ack = None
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

    def wait_for_sync(self, idle):
        # Even during a quiet interval, check local work at the usual cadence.
        receipt = self.watchdog_receipt
        elapsed = 0
        while not self.stopping.wait(SYNC_INTERVAL):
            elapsed += SYNC_INTERVAL
            if (not idle or elapsed >= self.signed_idle_seconds or not is_signed(self.secret)
                    or not self.coordinator or self.coordinator["protocol"] != PROTOCOL
                    or self.applied or not self.watchdog_action.empty() or self.watchdog_receipt is not receipt):
                return
            with self.signal_lock:
                if self.inbox or self.pending or self.local_bans:
                    return
            sample = self.pulse
            if sample and signal_receipt(sample) != self.pulse_ack:
                return
            if getattr(self.inventory, "refresh", float("inf")) <= time.monotonic():
                return
            if self.report_egress:
                try:
                    from mojatinysec_egress import wire

                    received = wire.receipts()
                    if any(p.name not in received for p in wire.pending(wire.OUTBOX)):
                        return
                except (ImportError, OSError, ValueError, AttributeError):
                    return

    def run(self):
        version = "" if self.reportedip else None
        feed = {}
        warning_at = 0
        ack_warning_at = 0
        guard_errors = set()
        while not self.stopping.is_set():
            idle = False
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
                stamp = response["server_time"]
                current = int(time.time())
                if type(stamp) is not int or abs(stamp - current) > 30:
                    raise ValueError("out-of-sync Fleet clocks")
                receipt_required = self.signal_ack_required or self.vote_signature_ack_required
                if receipt_required and signals:
                    if (response.get("signal_ack") == signal_receipt(signals)
                            and (not self.vote_signature_ack_required or signatures_confirmed)):
                        self.retire_signal_batch()
                    elif (monotonic := time.monotonic()) >= ack_warning_at:
                        self.audit.emit("fleet_signal_ack_unconfirmed", 4, count=len(signals))
                        ack_warning_at = monotonic + 60
                rows = response["leases"]
                if not isinstance(rows, list) or len(rows) > MAX_LEASES:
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
                idle = valid_snapshot and not (leases or pending or discovery_only or "rule_error" in response)
                warning_at = 0
            except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
                if self.stopping.is_set():
                    return
                if time.monotonic() >= warning_at:
                    self.audit.emit("fleet_sync_failed", 4, detail=str(error)[:180])
                    warning_at = time.monotonic() + 60
            self.wait_for_sync(idle)

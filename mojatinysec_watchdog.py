# SPDX-License-Identifier: MIT
"""Observe local ingress exposure without making enforcement decisions."""

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import selectors
import stat
import subprocess
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile

MAX_ENDPOINTS = 512
MAX_DESIRED_BYTES = 65536
MAX_COMMAND_BYTES = 262144
MAX_TRACKED = MAX_ENDPOINTS * 4
MAX_STATE_BYTES = 524288
MAX_SNAPSHOT_BYTES = 8192
MAX_SUMMARY_FINDINGS = 24
SUMMARY_TTL = 180
SOURCES = ("host_ipv4", "host_ipv6", "docker")
SOURCE_STATES = ("complete", "partial", "unavailable", "disabled")
HEALTH_STATES = {
    "firewall": ("enforcing", "observing", "degraded", "unknown"),
    "logs": ("healthy", "degraded", "disabled", "unknown"),
    "engine": ("connected", "disconnected", "unknown"),
    "publish_lock": ("verified", "drift", "not_configured", "unknown"),
}
FEED_NAMES = ("reputation", "reportedip", "spamhaus_drop", "crowdsec")
SECOND_NS = 1_000_000_000
SAMPLE_GAP_NS = 180 * SECOND_NS
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')


@dataclass(frozen=True, order=True)
class Endpoint:
    kind: str
    protocol: str
    port: int
    bind: str
    target_port: int = 0

    @property
    def source(self):
        return "docker" if self.kind == "docker" else f"host_ipv{ipaddress.ip_address(self.bind.split('%', 1)[0]).version}"

    def can_prove_absence(self, health):
        # A v6only:0 listener in the IPv6 dump also produces an IPv4 wildcard.
        dual = self.kind == "host" and self.bind.partition("%")[0] == "0.0.0.0"
        return health.get(self.source) == "complete" and (not dual or health.get("host_ipv6") == "complete")

    def report(self):
        fields = asdict(self)
        if not self.target_port:
            del fields["target_port"]
        return fields


def endpoint(kind, protocol, port, bind, target_port=0):
    if (kind not in ("host", "docker") or protocol not in ("tcp", "udp")
            or type(port) is not int or not 1 <= port <= 65535 or not isinstance(bind, str)):
        raise ValueError("invalid exposure endpoint")
    if type(target_port) is not int or (kind == "docker" and not 1 <= target_port <= 65535) or (
            kind == "host" and target_port != 0):
        raise ValueError("only a Docker endpoint requires a target_port")
    value, separator, interface = bind.partition("%")
    if separator and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
        raise ValueError("invalid exposure interface scope")
    ip = ipaddress.ip_address(value)
    mapped = getattr(ip, "ipv4_mapped", None)
    if ip.is_loopback or (mapped is not None and mapped.is_loopback):
        return None
    if mapped is not None:
        ip = mapped
    return Endpoint(kind, protocol, port, str(ip) + separator + interface, target_port)


def desired_endpoints(path):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            raise ValueError("desired exposure must be a regular file owned by root or the operator without shared write access")
        body = file.read(MAX_DESIRED_BYTES + 1)
    if len(body) > MAX_DESIRED_BYTES:
        raise ValueError("desired exposure file is too large")
    try:
        raw = json.loads(body)
    except RecursionError as error:
        raise ValueError("invalid desired exposure file") from error
    if not isinstance(raw, dict) or set(raw) != {"endpoints"}:
        raise ValueError("desired exposure must specify endpoints")
    rows = raw["endpoints"]
    if not isinstance(rows, list) or len(rows) > MAX_ENDPOINTS:
        raise ValueError(f"desired exposure supports up to {MAX_ENDPOINTS} endpoints")
    desired = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("each desired endpoint must be a JSON object")
        fields = {"kind", "protocol", "port", "bind"}
        if row.get("kind") == "docker":
            fields.add("target_port")
        if row.keys() != fields:
            raise ValueError("invalid fields in desired endpoint")
        target = endpoint(**row)
        if target is None or target in desired:
            raise ValueError("desired exposure requires distinct non-loopback endpoints")
        desired.add(target)
    return desired


def revision(desired):
    payload = json.dumps([item.report() for item in sorted(desired)], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def compare(desired, observed, health, observed_at):
    # Partial inventories still identify listeners positively. Only a complete inventory can prove absence.
    unexpected = observed - desired
    missing = {item for item in desired - observed if item.can_prove_absence(health)}
    incomplete = any(state not in ("complete", "disabled") for state in health.values())
    incomplete |= any(not item.can_prove_absence(health) for item in desired - observed)
    state = "drift" if unexpected or missing else "unknown" if incomplete else "matches"
    return {"observed_at": observed_at, "desired_revision": revision(desired), "state": state,
            "sources": health, "external_reachability": "unknown",
            "observed": [dict(item.report(), expected=item in desired) for item in sorted(observed)],
            "missing": [item.report() for item in sorted(missing)]}


def command_output(args, deadline):
    """Read a local inventory command with a single deadline and a bounded pipe."""
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            if child.stdout is None:
                raise RuntimeError("observation pipe unavailable")
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                output = bytearray()
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TimeoutError("observation command timed out")
                    chunk = os.read(child.stdout.fileno(), min(65536, MAX_COMMAND_BYTES + 1 - len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > MAX_COMMAND_BYTES:
                        raise ValueError("observation command output exceeds the size limit")
            status = child.wait(timeout=max(0, deadline - time.monotonic()))
            if status:
                raise subprocess.CalledProcessError(status, args, output=output.decode(errors="replace"))
            return output.decode(errors="replace" if args[0] == "ss" else "strict")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def load_tracks(path, revision_id):
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags), "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("watchdog state must be a private operator-owned regular file")
            raw = file.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return None, None, {}, {}
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("watchdog state exceeds the size limit")
    try:
        state = json.loads(raw)
        if state["revision"] != revision_id:
            return None, None, {}, {}
        rows, sampled_at, boot = state["tracks"], state["sampled_ns"], state["boot"]
        if (type(sampled_at) is not int or not isinstance(boot, str)
                or not isinstance(rows, list) or len(rows) > MAX_TRACKED):
            raise ValueError
        tracks = {}
        for label, item, active, pending in rows:
            target = endpoint(**item)
            if (label not in ("unexpected", "missing") or target is None
                    or type(active) is not bool or type(pending) is not bool):
                raise ValueError
            tracks[label, target] = active, pending
        health = state.get("sources", {})
        if not isinstance(health, dict):
            raise ValueError
        return sampled_at, boot, tracks, {"sources": health, "core": state.get("core_health")}
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise ValueError("invalid watchdog state") from error


def reconcile(previous, recent, desired, observed, health):
    candidates = {("unexpected", item) for item in observed - desired}
    candidates.update(("missing", item) for item in desired - observed if item.can_prove_absence(health))
    tracks, events = {}, []
    saturated = False
    # Retain previously announced findings before admitting new keys.
    for key in sorted(previous) + sorted(candidates - previous.keys()):
        label, item = key
        active, pending = previous.get(key, (False, False))
        if key in candidates:
            found = True
        elif (label == "missing" and item in observed) or item.can_prove_absence(health):
            found = False
        else:
            found = None
        if found is None or found == active:
            pending = False
        elif pending and recent:
            active, pending = found, False
            events.append((label, item, "opened" if active else "resolved"))
        else:
            pending = True
        if active or pending:
            if len(tracks) >= MAX_TRACKED:
                saturated = True
                continue
            tracks[key] = active, pending
    return tracks, events, saturated


@contextmanager
def state_lock(path):
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ValueError("watchdog state directory must be private and owned by the operator")
    lock_path = path.with_name(path.name + ".lock")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(lock_path, flags, 0o600), "wb") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("watchdog requires a private regular lock file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def record(path, desired, observed, report, *, snapshot=None):
    sampled_ns = time.monotonic_ns()
    boot = BOOT_ID.read_text(encoding="ascii").strip()
    with state_lock(path):
        revision_id = report["desired_revision"]
        sampled_at, previous_boot, previous, health = load_tracks(path, revision_id)
        gap = sampled_ns - sampled_at if sampled_at is not None and previous_boot == boot else None
        if gap is not None and gap < SECOND_NS:
            return []
        tracks, changes, saturated = reconcile(
            previous, gap is not None and gap <= SAMPLE_GAP_NS, desired, observed, report["sources"]
        )
        report["health_changed"] = health.get("sources") != report["sources"]
        payload = {"sampled_ns": sampled_ns, "boot": boot, "revision": revision_id, "sources": report["sources"],
                   "tracks": [[label, item.report(), *track] for (label, item), track in tracks.items()]}
        core = report.get("health")
        if core is not None:
            current = {name: core[name] for name in HEALTH_STATES}
            current["feed_files"] = {name: age is not None for name, age in core["feed_file_age_seconds"].items()}
            report["core_health_changed"] = health.get("core") != current
            payload["core_health"] = current
        if snapshot is not None:
            try:
                read_summary(snapshot)
            except FileNotFoundError:
                pass
        write_document(path, payload)
        if snapshot is not None:
            def current(label, item):
                if label == "unexpected":
                    return item in observed
                return item not in observed and item.can_prove_absence(report["sources"])

            def priority(key):
                label, item = key
                # A current exposure with complete evidence must survive unrelated outages.
                return (not current(label, item), label != "unexpected",
                        report["sources"][item.source] != "complete", item)

            active = sorted((key for key, (enabled, _) in tracks.items() if enabled), key=priority)
            summary = {
                "observed_at": report["observed_at"], "desired_revision": revision_id,
                "sources": report["sources"], "state": report["state"],
                "confirmed": len(active), "tracking_partial": saturated,
                "findings": [
                    {"finding": label, "current": current(label, item), **item.report()}
                    for label, item in active[:MAX_SUMMARY_FINDINGS]
                ],
            }
            if core is not None:
                summary["health"] = core
            write_document(snapshot, summary)
    if saturated:
        report["tracking"] = "partial"
    return [{"finding": label, "target": item.report(), "transition": transition,
             "event_id": hashlib.sha256(f"{revision_id}:{boot}:{sampled_ns}:{label}:{item!r}:{transition}".encode()).hexdigest()}
            for label, item, transition in changes]


def write_document(path, payload, mode=0o600):
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(payload, file, separators=(",", ":"))
            file.flush()
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def validate_summary(raw):
    fields = {"observed_at", "desired_revision", "sources", "state", "confirmed", "tracking_partial", "findings"}
    if not isinstance(raw, dict) or raw.keys() - {"health"} != fields:
        raise ValueError("invalid exposure summary")
    timestamp, revision_id = raw["observed_at"], raw["desired_revision"]
    if (type(timestamp) is not int or not 1 <= timestamp < 2**53
            or not isinstance(revision_id, str) or not re.fullmatch(r"[a-f0-9]{64}", revision_id)):
        raise ValueError("invalid exposure snapshot revision or timestamp")
    sources = raw["sources"]
    if (not isinstance(sources, dict) or sources.keys() != set(SOURCES)
            or any(value not in SOURCE_STATES for value in sources.values())
            or raw["state"] not in ("matches", "unknown", "drift") or type(raw["tracking_partial"]) is not bool):
        raise ValueError("invalid exposure source status")
    count, findings = raw["confirmed"], raw["findings"]
    if (type(count) is not int or not 0 <= count <= MAX_TRACKED or not isinstance(findings, list)
            or len(findings) != min(count, MAX_SUMMARY_FINDINGS)):
        raise ValueError("invalid confirmed exposure findings")
    normalized, seen = [], set()
    for entry in findings:
        if not isinstance(entry, dict):
            raise ValueError("invalid exposure finding")
        label = entry.get("finding")
        fields = {"finding", "current", "kind", "protocol", "port", "bind"}
        if entry.get("kind") == "docker":
            fields.add("target_port")
        if label not in ("unexpected", "missing") or entry.keys() != fields or type(entry["current"]) is not bool:
            raise ValueError("invalid exposure finding")
        item = endpoint(**{key: value for key, value in entry.items() if key not in ("finding", "current")})
        if item is None or (label, item) in seen:
            raise ValueError("invalid or duplicate exposure finding")
        seen.add((label, item))
        normalized.append({"finding": label, "current": entry["current"], **item.report()})
    if "health" in raw:
        validate_core_health(raw["health"])
    return {**raw, "findings": normalized}


def validate_core_health(raw):
    if (not isinstance(raw, dict) or raw.keys() - {"drop_packets"} != set(HEALTH_STATES) | {"feed_file_age_seconds"}
            or any(raw[name] not in allowed for name, allowed in HEALTH_STATES.items())):
        raise ValueError("invalid watchdog core health")
    feeds = raw["feed_file_age_seconds"]
    if (not isinstance(feeds, dict) or feeds.keys() - set(FEED_NAMES)
            or any(value is not None and (type(value) is not int or not 0 <= value < 2**53) for value in feeds.values())):
        raise ValueError("invalid watchdog feed file ages")
    if "drop_packets" in raw and (type(raw["drop_packets"]) is not int or not 0 <= raw["drop_packets"] < 2**64):
        raise ValueError("invalid watchdog firewall counter")


def confirmed_exposures(summary):
    for entry in summary["findings"]:
        if entry["finding"] == "unexpected" and entry["current"]:
            target = endpoint(**{key: value for key, value in entry.items() if key not in ("finding", "current")})
            if summary["sources"][target.source] == "complete":
                yield target


def exposure_evidence(probe, revision, target):
    evidence = {"probe": probe, "desired_revision": revision, "target": target.report()}
    encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest(), evidence


def read_summary(path, *, root_only=False):
    directory = os.open(path.parent, os.O_PATH | os.O_DIRECTORY)
    try:
        parent = os.fstat(directory)
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        descriptor = os.open(path.name, flags, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(descriptor, "rb") as file:
        info = os.fstat(file.fileno())
        trusted = info.st_uid in (0, os.geteuid()) or (
            os.geteuid() == 0 and parent.st_uid == info.st_uid and not parent.st_mode & 0o077
        )
        if root_only:
            trusted = parent.st_uid == info.st_uid == 0 and not parent.st_mode & 0o022
        if not stat.S_ISREG(info.st_mode) or not trusted or info.st_mode & 0o022:
            raise ValueError("watchdog exposure summary must have a trusted owner and private write access")
        body = file.read(MAX_SNAPSHOT_BYTES + 1)
    if len(body) > MAX_SNAPSHOT_BYTES:
        raise ValueError("watchdog exposure summary exceeds the size limit")
    return validate_summary(json.loads(body))

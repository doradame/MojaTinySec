# SPDX-License-Identifier: MIT
"""Bounded version 1 and 2 transport. All timestamps are UTC seconds."""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
from pathlib import Path

OUTBOX = Path("/var/lib/mojatinysec-egress")
MAX_BYTES = 8192
MAX_ROWS = 32
MAX_PARTS = 8
MAX_FILES = 360
MAX_AGE = 86400
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,62}")
PROCESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,30}")
ID = re.compile(r"[0-9a-f]{24}")
ACTIVITY = {"tcp4", "tcp6", "udp4", "udp6"}
METRICS = ACTIVITY | {"lost", "ambiguous", "excluded", "evicted", "partial", "unattributed", "records"}
ZONES = {"internet", "internal", "loopback", "link_local", "special", "corporate"}


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def number(n, lo, hi):
    return type(n) is int and lo <= n <= hi


def validate(batch, now):
    fields = {"v", "window", "start", "end", "part", "parts", "quality", "rows"}
    if (not isinstance(batch, dict) or set(batch) - {"names"} not in (fields, fields | {"incoming"}, fields | {"incoming", "sources"})
            or not number(batch["v"], 1, 2) or not isinstance(batch["window"], str) or not ID.fullmatch(batch["window"])
            or not number(batch["end"], now - MAX_AGE, now + 30)
            or not number(batch["start"], batch["end"]-120, batch["end"])
            or not number(batch["parts"], 1, MAX_PARTS) or not number(batch["part"], 0, batch["parts"]-1)
            or not isinstance(batch["rows"], list) or len(batch["rows"]) > MAX_ROWS or len(encode(batch)) > MAX_BYTES):
        raise ValueError("invalid or expired egress batch")
    q = batch["quality"]
    if (not isinstance(q, dict) or set(q) not in (METRICS, METRICS - ACTIVITY) or any(not number(n, 0, 2**31-1) for n in q.values())
            or not number(q["records"], 0, MAX_ROWS*MAX_PARTS)
            or batch["parts"] != max(1, (q["records"] + MAX_ROWS-1)//MAX_ROWS)
            or len(batch["rows"]) != min(MAX_ROWS, q["records"] - batch["part"]*MAX_ROWS)):
        raise ValueError("invalid egress coverage")
    if "incoming" in batch:
        incoming = batch["incoming"]
        if (batch["v"] != 2 or batch["part"] or not isinstance(incoming, dict) or len(incoming) > 25
                or any(not isinstance(code, str) or not re.fullmatch("[A-Z]{2}|-", code)
                       or not number(value, 1, 2**31-1) for code, value in incoming.items())):
            raise ValueError("invalid ingress counts")
    if "sources" in batch:
        sources = batch["sources"]
        if not isinstance(sources, list) or not 1 <= len(sources) <= MAX_ROWS:
            raise ValueError("invalid ingress endpoints")
        remaining = dict(batch["incoming"])
        seen = set()
        for row in sources:
            if not isinstance(row, list) or len(row) != 5:
                raise ValueError("invalid ingress endpoint")
            peer, protocol, port, country, count = row
            if (not isinstance(peer, str) or "%" in peer or not isinstance(country, str)
                    or protocol not in ("tcp", "udp") or not number(port, 1, 65535)
                    or not number(count, 1, remaining.get(country, 0)) or (peer, protocol, port) in seen):
                raise ValueError("invalid ingress peer")
            addr = ipaddress.ip_address(peer)
            if (str(addr) != peer or not addr.is_global or addr.is_reserved or addr.is_multicast
                    or addr.is_link_local or addr.is_loopback or getattr(addr, "is_site_local", False)):
                raise ValueError("invalid ingress address")
            seen.add((peer, protocol, port))
            remaining[country] -= count
    keys = set()
    widths = (10, 11) if batch["v"] == 2 else (10,)
    for r in batch["rows"]:
        if not isinstance(r, list) or len(r) not in widths or any(not isinstance(r[k], str) for k in (0, 1, 2, 3, 4, 6)):
            raise ValueError("invalid egress row")
        name, instance, method, proto, ip, port, zone, first, last, count = r[:10]
        if len(r) == 11 and (method == "unknown" or not isinstance(r[10], str) or not PROCESS.fullmatch(r[10])):
            raise ValueError("invalid executable name")
        if (not NAME.fullmatch(name) or not re.fullmatch(r"[a-f0-9]{16}|-", instance)
                or method not in ("unit", "container", "unknown") or (name == "unknown") != (method == "unknown")
                or (instance == "-") != (method == "unknown") or proto not in ("tcp", "udp")
                or "%" in ip or str(ipaddress.ip_address(ip)) != ip or not number(port, 1, 65535)
                or zone not in ZONES or not number(first, batch["start"], batch["end"])
                or not number(last, first, batch["end"]) or not number(count, 1, 2**31-1)
                or tuple(r[:7]) in keys):
            raise ValueError("invalid egress observation")
        keys.add(tuple(r[:7]))
    if "names" in batch:
        from . import names

        names.check(batch)
    return batch


def read_file(path, limit, *, directory=None, owners=None, forbidden=0o022):
    allowed = (0, os.geteuid()) if owners is None else owners
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in allowed
                or info.st_mode & forbidden or info.st_size > limit):
            raise ValueError("unsafe Egress file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit+1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ValueError("oversized Egress file")
    return data


BATCH = re.compile(r"[0-9]{12}-[0-9a-f]{24}-[0-7][.]json")
ACK_DIR = Path("/run/mojatinysec-egress-ack")


def atomic(folder, name, data, *, shared):
    directory = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        temporary = ".writing-" + secrets.token_hex(16)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(temporary, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                if shared:
                    os.fchmod(fd, 0o640)
                os.fsync(fd)
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        except OSError:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass
            raise
    finally:
        os.close(directory)


def receipts():
    # The worker may acknowledge existing batch names only. Never resolve a
    # pathname supplied by it or let a damaged receipt stop the producer.
    if os.getenv("MTS_EGRESS_ACK") != "1":
        return set()
    try:
        fd = os.open(ACK_DIR, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            raw = read_file("received", MAX_FILES*48, directory=fd,
                            owners=(os.fstat(fd).st_uid,), forbidden=0o027)
        finally:
            os.close(fd)
        names = raw.decode("ascii").splitlines()
        if len(names) <= MAX_FILES and all(BATCH.fullmatch(name) for name in names):
            return set(names)
    except (OSError, ValueError):
        pass
    return set()


def acknowledge(path):
    if os.getenv("MTS_EGRESS_ACK") != "1":
        path.unlink(missing_ok=True)
        return
    names = receipts().intersection(p.name for p in pending(path.parent))
    names.add(path.name)
    atomic(ACK_DIR, "received", "\n".join(sorted(names)[-MAX_FILES:]).encode(), shared=True)


def pending(folder):
    files = []
    with os.scandir(folder) as entries:
        for index, item in enumerate(entries):
            if index >= 4096:
                raise ValueError("unexpected egress directory size")
            if BATCH.fullmatch(item.name) and item.is_file(follow_symlinks=False):
                files.append(folder / item.name)
    return sorted(files)


def publish(folder, batches, now, limit=MAX_FILES):
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022 or info.st_uid != os.geteuid():
        raise ValueError("unsafe Egress outbox")
    acknowledged = receipts()
    files = []
    for path in pending(folder):
        if path.name in acknowledged:
            path.unlink(missing_ok=True)
        else:
            files.append(path)
    removed = 0
    for path in files:
        if len(files)-removed+len(batches) <= limit and int(path.name[:12]) >= now - MAX_AGE:
            break
        path.unlink(missing_ok=True)
        removed += 1
    for b in batches:
        b["quality"]["evicted"] = removed
        data = encode(validate(b, now))
        name = f'{b["end"]:012d}-{b["window"]}-{b["part"]}.json'
        atomic(folder, name, data, shared=bool(os.getegid() and info.st_gid == os.getegid()))
    return removed


def read(now, folder=OUTBOX):
    acknowledged = receipts()
    for path in pending(folder)[:MAX_FILES]:
        if path.name in acknowledged or int(path.name[:12]) < now - MAX_AGE:
            continue
        try:
            # A previous split installation could have had a group-writable queue.
            owners = (0,) if folder == OUTBOX else None
            return path, validate(json.loads(read_file(path, MAX_BYTES, owners=owners)), now)
        except (ValueError, RecursionError, OSError):
            continue
    return None, None


def split(rows, start, end, quality):
    parts = max(1, (len(rows)+MAX_ROWS-1)//MAX_ROWS)
    window = secrets.token_hex(12)
    version = 2 if any(len(row) > 10 for row in rows) else 1
    return [{"v": version, "window": window, "start": start, "end": end, "part": i, "parts": parts,
             "quality": {**dict.fromkeys(METRICS, 0), **quality, "records": len(rows)},
             "rows": rows[i*MAX_ROWS:(i+1)*MAX_ROWS]} for i in range(parts)]


def legacy(batch):
    # Extended instances already distinguish executables, even across a downgrade.
    return {k: v for k, v in batch.items() if k not in ("incoming", "sources", "names")} | {
        "v": 1, "rows": [r[:10] for r in batch["rows"]]}


def negotiated(path, batch, capabilities, enabled):
    """Persist the chosen projection before sending. Only the head item is in flight."""
    folder = Path(os.getenv("MTS_EGRESS_PROJECTION", str(ACK_DIR))) if os.getenv("MTS_EGRESS_ACK") == "1" else path.parent
    marker = folder / ".projection"
    modern = "flow-context-v2" in capabilities
    peers = modern and "flow-endpoints-v1" in capabilities
    mask = int(modern) + 2*int(peers) + 4*int(modern and enabled)
    key = digest(batch)
    try:
        previous = json.loads(read_file(marker, 128, owners=(os.geteuid(),)))
        if not isinstance(previous, list) or len(previous) != 2:
            raise ValueError("invalid Egress projection")
        if previous[0] == key:
            if not number(previous[1], 0, 7) or previous[1] & mask != previous[1]:
                raise ValueError("in-flight Egress capability unavailable")
            mask = previous[1]
    except FileNotFoundError:
        previous = None
    if previous != [key, mask]:
        atomic(folder, marker.name, encode([key, mask]), shared=False)
    if not mask & 1:
        return legacy(batch)
    return {k: v for k, v in batch.items() if (k != "sources" or mask & 2) and (k != "names" or mask & 4)}

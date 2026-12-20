# SPDX-License-Identifier: MIT
"""Observe the kernel conntrack NEW group. No dump, packet capture or firewall operations."""

import ctypes
import errno
import importlib
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import stat
import struct
import time
from collections import Counter
from contextlib import ExitStack

from . import wire
from .owners import UNKNOWN, Owners, config

LIMIT = wire.MAX_ROWS * wire.MAX_PARTS
INTERNAL = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
SHARED = ipaddress.ip_network("100.64.0.0/10")


def zone(ip, corporate):
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return "special"
    if any(addr in net for net in corporate):
        return "corporate"
    if any(addr in net for net in INTERNAL):
        return "internal"
    return "internet" if addr.is_global and addr not in SHARED else "special"


def attrs(packet):
    values = {}
    while packet:
        size, kind = struct.unpack_from("=HH", packet)
        if size < 4 or size > len(packet):
            raise ValueError("invalid conntrack attribute")
        values[kind & 0x3fff] = packet[4:size]
        packet = packet[(size+3) & ~3:]
    return values


def events(data, generations=None):
    while data:
        size, kind, flags = struct.unpack_from("=IHH", data)
        if size < 20 or size > len(data):
            raise ValueError("short netlink message")
        msg, data = data[:size], data[(size+3) & ~3:]
        if kind != 0x100 or not flags & 0x400 or msg[16] not in (2, 10):
            continue
        top = attrs(msg[20:])
        orig = attrs(top[1])
        ips, ports = attrs(orig[1]), attrs(orig[2])
        proto = {b"\x06": "tcp", b"\x11": "udp"}.get(ports[1])
        if not proto:
            continue
        if proto == "tcp" and attrs(attrs(top.get(4, b"")).get(1, b"")).get(1) != b"\x01":
            yield None
            continue
        idx = 1 if msg[16] == 2 else 3
        src, dest = (str(ipaddress.ip_address(ips[i])) for i in (idx, idx+1))
        sport, port = (struct.unpack("!H", ports[k])[0] for k in (2, 3))
        if port:
            key = (proto, src, sport, dest, port)
            if generations is not None:
                zone_id = int.from_bytes(top.get(18, orig.get(3, b"")), "big")
                generations[key] = zone_id, int.from_bytes(top.get(12, b""), "big")
            yield key


class Incoming:
    """Country totals by default. An explicit opt-in adds bounded public peers."""

    def __init__(self, reader, corporate, errors=(OSError, ValueError, AttributeError), *, endpoints=False):
        self.reader = reader
        self.errors = errors
        self.corporate = corporate
        self.counts = Counter()
        self.peers = Counter() if endpoints else None

    def observe(self, ip, proto=None, port=None):
        address = ipaddress.ip_address(ip)
        if (zone(ip, self.corporate) != "internet" or getattr(address, "is_site_local", False)
                or getattr(address, "ipv4_mapped", None) is not None):
            return
        try:
            row = self.reader.get(ip) or {}
            code = row.get("country_code") or row.get("country", {}).get("iso_code")
        except self.errors:
            code = None
        code = code if isinstance(code, str) and re.fullmatch("[A-Z]{2}", code) else "-"
        self.counts[code] += 1
        if self.peers is not None and proto and port:
            key = (ip, proto, port, code)
            if key in self.peers or len(self.peers) < 256:
                self.peers[key] += 1

    def attach(self, batch):
        batch["v"] = 2
        totals = dict(self.counts.most_common(24))
        remainder = self.counts.total() - sum(totals.values())
        if remainder:
            totals["-"] = totals.get("-", 0) + remainder
        batch["incoming"] = totals
        while len(wire.encode(batch)) > wire.MAX_BYTES and len(totals) > 1:
            smallest = min((k for k in totals if k != "-"), key=totals.get)
            totals["-"] = totals.get("-", 0) + totals.pop(smallest)
        if self.peers:
            peers = [[ip, proto, port, code, count]
                     for (ip, proto, port, code), count in self.peers.most_common(wire.MAX_ROWS)
                     if code in totals]
            self.peers.clear()
            while peers and len(wire.encode({**batch, "sources": peers})) > wire.MAX_BYTES-16:
                peers.pop()
            if peers:
                batch["sources"] = peers
        self.counts.clear()


class Window:
    def __init__(self, start, corporate, limit=LIMIT):
        self.start, self.corporate, self.limit = start, corporate, limit
        self.rows, self.quality = {}, Counter()
        self.unique = 0
        self.details = None

    def observe(self, key, owner, first, last, count, executable=""):
        proto, _, _, dest, port = key
        if executable and owner != UNKNOWN:
            owner = (owner[0], wire.digest([owner[1], executable])[:16], owner[2])
        k = (*owner, proto, dest, port, zone(dest, self.corporate))
        if owner == UNKNOWN:
            self.quality["unattributed"] += count
        if k in self.rows:
            row = self.rows[k]
            row[0], row[1], row[2] = min(row[0], first), max(row[1], last), row[2]+count
            return k
        self.unique += 1
        if len(self.rows) >= self.limit:
            # Reservoir sampling over incoming unmatched keys, independent of flow count.
            index = secrets.randbelow(self.unique)
            if index >= self.limit:
                self.quality["excluded"] += count
                return
            self.quality["excluded"] += self.rows.pop(tuple(self.rows)[index])[2]
        self.rows[k] = [first, last, count]
        if executable and owner != UNKNOWN:
            self.rows[k].append(executable)
        return k

    def batches(self, end):
        batches = wire.split([[*k, *v] for k, v in self.rows.items()], self.start, end, self.quality)
        if self.details:
            self.details.attach(batches)
        return batches


def subscribe():
    # NETLINK_NETFILTER, NFNLGRP_CONNTRACK_NEW only.
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 12)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
    sock.bind((0, 1))
    # Drop CAP_NET_ADMIN immediately. Keep only the optional proc read capabilities inherited from systemd.
    libc = ctypes.CDLL(None, use_errno=True)
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    caps = (ctypes.c_uint32 * 6)()
    if libc.capget(header, caps):
        raise OSError("cannot read capabilities")
    caps[0] &= (1 << 2) | (1 << 19)
    caps[1], caps[2], caps[3], caps[4], caps[5] = caps[0], 0, 0, 0, 0
    if libc.capset(header, caps):
        raise OSError("cannot drop network administration")
    sock.setblocking(False)
    return sock


def receive(sock, owners, pending, quality, now, short=False, incoming=None, join=None):
    try:
        data, _, flags, sender = sock.recvmsg(65536)
        stamp = time.monotonic_ns() if short else None
        if sender[0] != 0 or flags & socket.MSG_TRUNC:
            quality["lost"] += 1
            return
        generations = {} if join else None
        for key in events(data, generations):
            if key is None:
                quality["ambiguous"] += 1
            else:
                quality[key[0]+("6" if ":" in key[1] else "4")] += 1
            if incoming and key and key[1] not in owners.addresses and key[3] in owners.addresses:
                incoming.observe(key[1], key[0], key[4])
            if key is not None and key[1] in owners.addresses:
                if key not in pending and len(pending) >= 1024:
                    quality["excluded"] += 1
                    continue
                if join:
                    zone_id, generation = generations[key]
                    if zone_id or key in pending or key in join.openings:
                        if key in join.reused or len(join.reused) < 4096:
                            join.reused[key] = stamp/1e9
                        else:
                            join.drops += 1
                            join.uncertain_until = stamp/1e9+10
                    if generation and key in pending:
                        join.counters["tuple_reuse"] += 1
                row = pending.setdefault(key, [now, now, 0, stamp])
                row[1], row[2] = now, row[2]+1
    except (ValueError, KeyError, struct.error):
        quality["lost"] += 1
    except OSError as exc:
        if exc.errno not in (errno.ENOBUFS, errno.EAGAIN):
            raise
        if exc.errno == errno.ENOBUFS:
            quality["lost"] += 1
        return False
    return True


class ShortFlows:
    def __init__(self, stack):
        self.enabled = os.getenv("MTS_EGRESS_SHORT") == "1"
        self.handles = stack.enter_context(ExitStack())
        self.stats = Counter()
        self.read = None
        if self.enabled:
            try:
                from . import short
                self.read = short.attach(self.handles)
                self.reconcile = short.reconcile
            except ValueError:
                # Reject the optional object while keeping conntrack observation available.
                self.disable("object")
            except (OSError, AttributeError, ImportError):
                self.disable("attach")

    def disable(self, stage):
        self.handles.close()
        self.read = None
        print(json.dumps({"event": "egress_short_unavailable", "stage": stage}), flush=True)

    def supplement(self, pending, owners, live):
        if self.read:
            try:
                self.reconcile(self.read, pending, owners, live, self.stats)
            except OSError:
                self.disable("lookup")

    def report(self, window):
        if self.enabled and not self.read:
            window.quality["partial"] += 1
        if self.stats:
            print(json.dumps({"event": "egress_short_counts", **self.stats}), flush=True)
            self.stats.clear()


def flush(pending, owners, window, short=None, process_names=False, join=None):
    if join:
        join.drain(owners)
        join.finish(time.monotonic())
        if join.drops:
            window.quality["partial"] += 1
            join.counters["lost"] += join.drops
            join.drops = 0
    if pending:
        resolved, partial = owners.resolve(pending)
        window.quality["partial"] += int(partial)
        names, checked, contexts = {}, {}, {}
        if join:
            from .names import USERS, Details

            window.details = window.details or Details()
        if (process_names or join) and not partial:
            candidates = {key for key, owner in resolved.items() if owner != UNKNOWN and pending[key][2] == 1}
            if candidates:
                workloads = {resolved[key] for key in candidates}
                checked, incomplete = owners.proc_owners(candidates, budget=0.45, names=names, workloads=workloads)
                if join and not incomplete:
                    contexts = owners.context
                # A partial scan may have missed another owner of a shared socket.
                names = {key: name for key, name in names.items()
                         if not incomplete and key in checked and checked[key][0] == resolved[key][0]
                         and checked[key][2] == resolved[key][2]}
        if short:
            # Closed flows can get a workload, never a later socket's executable.
            short.supplement(pending, owners, resolved)
        for key, times in pending.items():
            owner = resolved.get(key, UNKNOWN)
            if join and (key in join.reused or times[3]/1e9 <= join.uncertain_until):
                owner = UNKNOWN
            user = join and owner[2] in USERS
            if user and (checked.get(key) != owner or key not in contexts):
                owner = ("-", owner[1], owner[2])
                names.pop(key, None)
            executable = names.get(key, "") if process_names and owner != UNKNOWN else ""
            row = window.observe(key, UNKNOWN if user else owner, *times[:3], executable)
            if join:
                join.add(window, row, key, owner, executable, contexts.get(key, ("", "")) if user else ("", ""),
                         times, key[1] in owners.namespaces[owners.host][1],
                         owners.holders.get(key) if executable else None)
        pending.clear()


def run():
    os.umask(0o077)
    settings = json.loads(wire.read_file("/etc/mojatinysec/egress.json", 65536, owners=(0,)))
    aliases, corporate = config(settings)
    with ExitStack() as stack:
        incoming = None
        if settings.get("incoming_countries"):
            try:
                maxminddb = importlib.import_module("maxminddb")
            except ImportError:
                print(json.dumps({"event": "ingress_country_unavailable", "reason": "reader"}), flush=True)
            else:
                errors = (OSError, ValueError, AttributeError, TypeError, OverflowError, maxminddb.InvalidDatabaseError)
                try:
                    path = "/etc/mojatinysec/egress-country.mmdb"
                    info = os.lstat(path)
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                        raise ValueError("unsafe country database")
                    reader = stack.enter_context(maxminddb.open_database(path))
                    incoming = Incoming(reader, corporate, errors, endpoints=settings.get("incoming_endpoints", False))
                except errors:
                    print(json.dumps({"event": "ingress_country_unavailable", "reason": "database"}), flush=True)
        short = ShortFlows(stack)
        sock = stack.enter_context(subscribe())
        if short.read:
            print(json.dumps({"event": "egress_short_attached"}), flush=True)
        users = join = delayed = None
        if "user_sessions" in settings or "flow_names" in settings:
            from .correlate import Correlator
            from .sessions import Sessions

            join = Correlator(settings)
            if "user_sessions" in settings:
                users = Sessions(settings["user_sessions"])
        owners = Owners(aliases, sessions=users)
        if not owners.addresses:
            raise RuntimeError("no local address inventory")
        pending = {}
        last_issue = None
        warn_at = 0.0
        window = Window(int(time.time()), corporate)
        start = tick = refresh = time.monotonic()
        while True:
            if select.select([sock], [], [], max(0, tick + 1 - time.monotonic()))[0]:
                for _ in range(64):
                    if not receive(sock, owners, pending, window.quality, int(time.time()), short.read is not None or join is not None, incoming, join):
                        break
            current = time.monotonic()
            if current - tick < 1:
                continue
            tick = current
            flush(pending, owners, window, short, settings.get("process_names", False), join)
            if current - refresh >= 10:
                owners.refresh()
                refresh = current
                if not owners.addresses:
                    raise RuntimeError("lost local address inventory")
            if owners.partial:
                window.quality["partial"] += 1
            current = time.monotonic()
            if delayed or current - start >= 60:
                if delayed:
                    if current < delayed[2]:
                        continue
                    ready, now, _, attached = delayed
                    delayed = None
                else:
                    now = int(time.time())
                    if abs((now - window.start) - (current - start)) > 2 or now-window.start > 120:
                        raise RuntimeError("Egress clock discontinuity")
                    short.report(window)
                    ready, attached = window, incoming
                    window = Window(now, corporate)
                    start = current
                    if incoming:
                        incoming = Incoming(attached.reader, corporate, attached.errors, endpoints=attached.peers is not None)
                    if join:
                        print(json.dumps({"event": "egress_name_coverage", **join.counters}), flush=True)
                        join.counters = dict.fromkeys(join.counters, 0)
                        delayed = ready, now, current+5, attached
                        continue
                batches = ready.batches(now)
                if attached:
                    attached.attach(batches[0])
                for batch in batches:
                    # Optional evidence must never invalidate a base part.
                    if "names" in batch:
                        try:
                            wire.validate(batch, now)
                        except (ValueError, TypeError):
                            batch.pop("names")
                            print('{"event":"egress_name_detail_omitted"}', flush=True)
                try:
                    removed = wire.publish(wire.OUTBOX, batches, now)
                except (OSError, ValueError):
                    if last_issue != ("queue",) or current >= warn_at:
                        print('{"event":"egress_incomplete","issues":["queue"]}', flush=True)
                        warn_at = current+900
                    last_issue = ("queue",)
                    continue
                issues = tuple(k for k in ("lost", "excluded", "partial") if ready.quality[k])
                if removed:
                    issues += ("evicted",)
                if not any(ready.quality[k] for k in wire.ACTIVITY):
                    issues += ("no_events",)
                if issues and (issues != last_issue or current >= warn_at):
                    print(json.dumps({"event": "egress_incomplete", "issues": issues, **batches[0]["quality"]}), flush=True)
                    warn_at = current+900
                last_issue = issues


if __name__ == "__main__":
    run()

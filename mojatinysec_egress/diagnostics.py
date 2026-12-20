# SPDX-License-Identifier: MIT
"""Map live host TCP/UDP tuples to cgroup v2 labels via Linux SOCK_DIAG."""

import ipaddress
import os
import socket
import struct
import time
from collections import defaultdict
from pathlib import Path

from .wire import NAME, digest


def groups(aliases, root=Path("/sys/fs/cgroup")):
    with os.scandir(root / "system.slice") as entries:
        for index, entry in enumerate(entries):
            if index >= 4096:
                raise TimeoutError
            unit = entry.name
            if unit.endswith(".service") and NAME.fullmatch(unit):
                kind, label = "unit", unit
            elif unit.startswith("docker-") and unit.endswith(".scope") and unit[7:-6] in aliases:
                kind, label = "container", aliases[unit[7:-6]]
            else:
                continue
            if entry.is_dir(follow_symlinks=False):
                yield entry.inode(), (label, digest([kind, unit, entry.inode()])[:16], kind)


def parse(packet, family, proto):
    while packet:
        size, msg, flags, seq = struct.unpack_from("=IHHI", packet)
        if not 16 <= size <= len(packet) or seq != 1 or flags & 0x10:
            raise ValueError("partial socket dump")
        data, packet = packet[16:size], packet[(size+3) & ~3:]
        if msg == 3:
            if data and struct.unpack_from("=i", data)[0]:
                raise ValueError("failed socket dump")
            yield None
            return
        if msg != 20 or len(data) < 72 or data[0] != family:
            raise ValueError("unavailable socket identity")
        sport, port = struct.unpack_from("!HH", data, 4)
        width = 4 if family == socket.AF_INET else 16
        ips = [ipaddress.ip_address(data[i:i+width]) for i in (8, 24)]
        src, dst = (str(getattr(ip, "ipv4_mapped", None) or ip) for ip in ips)
        attrs = data[72:]
        while attrs:
            length, tag = struct.unpack_from("=HH", attrs)
            if not 4 <= length <= len(attrs):
                raise ValueError("invalid socket metadata")
            if tag == 21 and length == 12 and port:
                yield (proto, src, sport, dst, port), struct.unpack_from("=Q", attrs, 4)[0]
            attrs = attrs[(length+3) & ~3:]


def sockets(family, proto, deadline):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as sock:
        header = struct.pack("=IHHII", 72, 20, 0x301, 1, 0)
        req = struct.pack("=BBBBI", family, 6 if proto == "tcp" else 17, 0, 0, 6)
        sock.sendto(header+req+bytes(48), (0, 0))
        for _ in range(128):
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            sock.settimeout(remaining)
            data, _, flags, sender = sock.recvmsg(65536)
            if sender[0] != 0 or flags & socket.MSG_TRUNC:
                raise ValueError("invalid socket dump")
            for item in parse(data, family, proto):
                if item is None:
                    return
                yield item
    raise TimeoutError


def resolve(keys, aliases, deadline, extra=None):
    matches = defaultdict(set)
    for proto, ipv6 in {(key[0], ":" in key[1]) for key in keys}:
        for key, cg in sockets(socket.AF_INET6 if ipv6 else socket.AF_INET, proto, deadline):
            if key in keys:
                matches[key].add(cg)
    if not matches:
        return {}
    labels = dict(groups(aliases))
    if extra:
        labels.update(extra)
    return {key: labels[cg] for key, ids in matches.items() if len(ids) == 1 and (cg := next(iter(ids))) in labels}

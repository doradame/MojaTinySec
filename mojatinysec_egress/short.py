# SPDX-License-Identifier: MIT
"""Optional short flow hints. Never create observations from this map alone."""

import ctypes as c
import errno
import ipaddress
import os
import struct
from contextlib import ExitStack
from pathlib import Path

from . import diagnostics
from .owners import UNKNOWN
from .wire import digest, read_file

SECOND = 1_000_000_000
MAX_AGE = SECOND
OBJECT = Path(__file__).with_name("short.bpf.o")


def api(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = args, result
    return fn


def attach(stack: ExitStack):
    # Require libbpf 1.x and FD-scoped links. No pins, legacy attach or shell commands.
    data = read_file(OBJECT, 1024*1024, owners=(0,))
    lib = c.CDLL("libbpf.so.1", use_errno=True)
    ptr, string, integer = c.c_void_p, c.c_char_p, c.c_int
    obj = api(lib, "bpf_object__open_mem", ptr, ptr, c.c_size_t, ptr)(data, len(data), None)
    if not obj:
        raise OSError("open")
    stack.callback(api(lib, "bpf_object__close", None, ptr), obj)
    if api(lib, "bpf_object__load", integer, ptr)(obj):
        raise OSError("load")
    prog = api(lib, "bpf_object__find_program_by_name", ptr, ptr, string)(obj, b"mts_short")
    table = api(lib, "bpf_object__find_map_by_name", ptr, ptr, string)(obj, b"recent")
    if (not prog or not table or api(lib, "bpf_map__key_size", c.c_uint, ptr)(table) != 44
            or api(lib, "bpf_map__value_size", c.c_uint, ptr)(table) != 24):
        raise OSError("layout")
    fd = api(lib, "bpf_map__fd", integer, ptr)(table)
    program = api(lib, "bpf_program__fd", integer, ptr)(prog)
    lookup = api(lib, "bpf_map_lookup_elem", integer, integer, ptr, ptr)
    create = api(lib, "bpf_link_create", integer, integer, integer, integer, ptr)
    target = os.open("/sys/fs/cgroup/system.slice", os.O_DIRECTORY | os.O_RDONLY)
    try:
        link = create(program, target, 1, None)  # BPF_CGROUP_INET_EGRESS
    finally:
        os.close(target)
    if link < 0:
        raise OSError("link")
    stack.callback(os.close, link)

    def read(key):
        value = (c.c_uint64 * 3)()
        if not lookup(fd, key, value):
            return tuple(value)
        if c.get_errno() != errno.ENOENT:
            raise OSError("lookup")
        return None

    return read


def lookup_id(read, key, stamp):
    proto, src, sport, dst, port = key
    addr = ipaddress.ip_address(src)
    suffix = struct.pack("!BBHH16s16sxx", addr.version, 6 if proto == "tcp" else 17,
                         sport, port, addr.packed, ipaddress.ip_address(dst).packed)
    candidates = set()
    for second in range(max(0, stamp-MAX_AGE)//SECOND, stamp//SECOND+1):
        row = read(struct.pack("=I", second) + suffix)
        if row is not None:
            first, cookie, group = row
            if stamp - first > MAX_AGE:
                continue  # Stale evidence cannot invalidate a current socket match.
            if not group or not cookie or stamp < first:
                return 0
            candidates.add((cookie, group))
    if not candidates:
        return None
    return next(iter(candidates))[1] if len(candidates) == 1 else 0


def reconcile(read, pending, owners, live, stats):
    groups = dict(diagnostics.groups(owners.aliases))
    for key, (_, _, count, stamp) in pending.items():
        group = lookup_id(read, key, stamp) if count == 1 else 0
        if group is None:
            stats["miss"] += count
            continue
        label = groups.get(group, UNKNOWN)
        if key[1] not in owners.namespaces[owners.host][1]:
            # Preserve the bridge instance ID and require the namespace and cgroup to agree.
            ids = [cid for cid, (_, ips) in owners.namespaces.items() if key[1] in ips]
            if len(ids) == 1 and ids[0] in owners.aliases:
                cid = ids[0]
                unit = "docker-" + cid + ".scope"
                if label == (owners.aliases[cid], digest(["container", unit, group])[:16], "container"):
                    label = (label[0], digest([cid])[:16], "container")
                else:
                    label = UNKNOWN
            else:
                label = UNKNOWN
        if label == UNKNOWN or key in live and live[key] != label:
            live[key] = UNKNOWN
            stats["rejected"] += count
        elif key not in live:
            live[key] = label
            stats["recovered"] += count
        else:
            stats["confirmed"] += count

# SPDX-License-Identifier: MIT
"""Best-effort identity for live sockets. Never read command lines or environment."""

import ipaddress
import os
import re
import struct
import sys
import time
from collections import defaultdict
from pathlib import Path

from . import diagnostics
from .wire import NAME, PROCESS, digest

UNKNOWN = ("unknown", "-", "unknown")
CONTAINER = re.compile(r"(?:docker-|/docker/)([0-9a-f]{64})(?:\.scope)?(?:/|$)")


def config(settings):
    if not isinstance(settings, dict):
        raise ValueError("invalid Egress settings")
    if "user_sessions" in settings or "flow_names" in settings:
        from . import names, sessions

        names.options(settings)
        sessions.settings(settings.get("user_sessions", {}))
    aliases = settings.get("containers", {})
    nets = settings.get("corporate", [])
    if (set(settings) - {"user_sessions", "flow_names", "containers", "corporate", "process_names", "incoming_countries", "incoming_endpoints"}
            or any(type(settings.get(k, False)) is not bool for k in ("process_names", "incoming_countries", "incoming_endpoints"))
            or settings.get("incoming_endpoints") and not settings.get("incoming_countries")
            or not isinstance(nets, list) or len(nets) > 64
            or not all(isinstance(n, str) for n in nets) or not isinstance(aliases, dict) or len(aliases) > 128
            or any(not re.fullmatch("[0-9a-f]{64}", k) or not isinstance(v, str) or not NAME.fullmatch(v)
                   or v == "unknown" for k, v in aliases.items())):
        raise ValueError("invalid Egress settings")
    return aliases, [ipaddress.ip_network(n, strict=True) for n in nets]


def identity(cgroup, aliases, started, exe, namespace):
    if match := CONTAINER.search(cgroup):
        cid = match[1]
        if cid in aliases:
            return aliases[cid], digest([cid, exe])[:16], "container"
        return UNKNOWN
    unit = cgroup.rsplit("/", 1)[-1]
    if cgroup.startswith("/system.slice/") and unit.endswith(".service") and NAME.fullmatch(unit):
        return unit, digest([namespace, started, exe])[:16], "unit"
    return UNKNOWN


def process(pid):
    stat = (pid / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()
    cg = next((line[3:] for line in (pid / "cgroup").read_text().splitlines() if line.startswith("0::")), "")
    return stat[19], cg, (pid / "ns/net").stat().st_ino


def local(net):
    addresses = set()
    with (net / "fib_trie").open() as f:
        last = ""
        for i, line in enumerate(f):
            if i >= 16384:
                raise ValueError("IPv4 table truncated")
            if line.lstrip().startswith("|-- "):
                last = line.split()[-1]
            elif line.endswith("/32 host LOCAL\n"):
                addresses.add(str(ipaddress.IPv4Address(last)))
    if (net / "if_inet6").exists():
        with (net / "if_inet6").open() as f:
            for i, line in enumerate(f):
                if i >= 4096:
                    raise ValueError("IPv6 table truncated")
                addresses.add(str(ipaddress.IPv6Address(int(line.split()[0], 16))))
    return addresses


def endpoint(value):
    addr, port = value.split(":")
    packed = b"".join(int(addr[i:i+8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(addr), 8))
    ip = ipaddress.ip_address(packed)
    return str(getattr(ip, "ipv4_mapped", None) or ip), int(port, 16)


def socket_rows(net, candidates, deadline):
    found = defaultdict(set)
    for proto in ("tcp", "udp"):
        if not any(k[0] == proto for k in candidates):
            continue
        for suffix in ("", "6"):
            path = net / (proto+suffix)
            if not path.exists():
                continue
            with path.open() as f:
                next(f, None)
                for i, line in enumerate(f):
                    if i >= 8192 or (i % 64 == 0 and time.monotonic() > deadline):
                        raise TimeoutError
                    fields = line.split()
                    if fields[9] == "0" or (proto == "tcp" and fields[3] not in ("01", "02")):
                        continue
                    key = (proto, *endpoint(fields[1]), *endpoint(fields[2]))
                    if key in candidates:
                        found[key].add(fields[9])
    return found


class Owners:
    sessions = None

    def __init__(self, aliases, proc=Path("/proc"), sessions=None):
        self.sessions = sessions
        self.context = {}
        self.aliases, self.proc = aliases, proc
        self.host = (proc / "self/ns/net").stat().st_ino
        self.namespaces = {}
        self.refresh()

    def pids(self, deadline):
        with os.scandir(self.proc) as entries:
            for index, entry in enumerate(entries):
                if index >= 4160 or time.monotonic() > deadline:
                    raise TimeoutError
                if entry.name.isdecimal():
                    yield Path(entry.path)

    def container_pids(self, deadline):
        # Cgroup v2 with Docker's systemd driver. Direct child discovery avoids
        # reading metadata for every unrelated process every ten seconds.
        root = Path("/sys/fs/cgroup/system.slice")
        if not root.is_dir() or Path("/sys/fs/cgroup/docker").exists():
            yield from self.pids(deadline)
            return
        with os.scandir(root) as entries:
            for index, entry in enumerate(entries):
                if index >= 4096 or time.monotonic() > deadline:
                    raise TimeoutError
                if not CONTAINER.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
                    continue
                try:
                    with (Path(entry.path) / "cgroup.procs").open() as stream:
                        pid = stream.readline(32).strip()
                    if pid.isdecimal():
                        yield self.proc / pid
                except FileNotFoundError:
                    continue

    def refresh(self):
        deadline = time.monotonic() + 0.85
        self.partial = False
        self.namespaces = {}
        try:
            if self.sessions:
                try:
                    self.sessions.refresh()
                except (OSError, ValueError):
                    self.sessions.labels.clear()
                    self.partial = True
            self.namespaces[self.host] = (self.proc / "self", local(self.proc / "self/net"))
            for pid in self.container_pids(deadline):
                try:
                    cg = (pid / "cgroup").read_text()
                    match = CONTAINER.search(cg)
                    if not match:
                        continue
                    cid = match[1]
                    if cid in self.namespaces:
                        continue
                    if len(self.namespaces) >= 65:
                        raise TimeoutError
                    ips = local(pid / "net") - self.namespaces[self.host][1]
                    if ips:
                        self.namespaces[cid] = (pid, ips)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except PermissionError:
                    self.partial = True
        except (OSError, ValueError, IndexError):
            self.partial = True
        self.addresses = set().union(*(ips for _, ips in self.namespaces.values()))

    def resolve(self, keys, budget=0.75):
        deadline = time.monotonic() + budget
        try:
            host_keys = {k for k in keys if k[1] in self.namespaces[self.host][1]}
            matches = diagnostics.resolve(host_keys, self.aliases, deadline,
                                          self.sessions.labels if self.sessions else None)
            candidates = defaultdict(set)
            for cid, (pid, ips) in self.namespaces.items():
                if cid == self.host:
                    continue
                subset = {k for k in keys if k[1] in ips}
                if not subset:
                    continue
                before = (pid / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()[19]
                found = socket_rows(pid / "net", subset, deadline)
                match = CONTAINER.search((pid / "cgroup").read_text())
                after = (pid / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()[19]
                if before != after or not match or match[1] != cid:
                    raise ValueError("container changed")
                for k, inodes in found.items():
                    candidates[k].add(cid if len(inodes) == 1 else None)
            for k, group in candidates.items():
                cid = next(iter(group))
                if len(group) == 1 and cid in self.aliases:
                    matches[k] = (self.aliases[cid], digest([cid])[:16], "container")
            return matches, False
        except (OSError, ValueError, IndexError, struct.error):
            return self.proc_owners(keys, max(0, deadline-time.monotonic()))[0], True

    def workload_pids(self, labels, deadline):
        units = {name for name, _, kind in labels if kind == "unit" and NAME.fullmatch(name)}
        containers = {name for name, _, kind in labels if kind == "container"}
        units.update(f"docker-{cid}.scope" for cid, alias in self.aliases.items() if alias in containers)
        root = Path("/sys/fs/cgroup/system.slice")
        remaining = 1024
        paths = [root / unit for unit in sorted(units)]
        if self.sessions:
            paths.extend(self.sessions.paths[k] for k in labels if k in self.sessions.paths)
        for group in paths:
            try:
                with (group / "cgroup.procs").open() as stream:
                    for line in stream:
                        if remaining <= 0 or time.monotonic() > deadline:
                            raise TimeoutError
                        remaining -= 1
                        if line.strip().isdecimal():
                            yield self.proc / line.strip()
            except FileNotFoundError:
                continue

    def proc_owners(self, keys, budget=0.075, *, names=None, workloads=None):
        deadline = time.monotonic() + budget
        matches = defaultdict(set)
        socket_ids = {}
        holders = defaultdict(set)
        contexts = {}
        self.context = {}
        self.holders = {}
        executables = defaultdict(set)
        try:
            for namespace, (pid, ips) in self.namespaces.items():
                ns = namespace
                subset = {k for k in keys if k[1] in ips}
                if not subset:
                    continue
                if not isinstance(ns, int):
                    if names is None or ns not in self.aliases:
                        continue
                    match = CONTAINER.search((pid / "cgroup").read_text())
                    if not match or match[1] != ns:
                        continue
                    ns = (pid / "ns/net").stat().st_ino
                if (pid / "ns/net").stat().st_ino != ns:
                    raise ValueError("namespace changed")
                for key, inodes in socket_rows(pid / "net", subset, deadline).items():
                    for inode in inodes:
                        matches[key].add(inode)
                        socket_ids[inode] = ns
            if not socket_ids:
                return {}, False
            labels = defaultdict(set)
            partial = False
            candidates = self.pids(deadline) if workloads is None else self.workload_pids(workloads, deadline)
            descriptors = 32768
            for pid in candidates:
                try:
                    before = process(pid)
                    with os.scandir(pid / "fd") as files:
                        for i, fd in enumerate(files):
                            descriptors -= 1
                            if descriptors < 0 or i >= 8192 or (i % 64 == 0 and time.monotonic() > deadline):
                                raise TimeoutError
                            try:
                                target = os.readlink(fd.path)
                            except FileNotFoundError:
                                continue
                            inode = target[8:-1]
                            if not target.startswith("socket:[") or inode not in socket_ids:
                                continue
                            exe = (pid / "exe").stat()
                            holders[inode].add((pid, before, exe.st_dev, exe.st_ino))
                            user = None
                            if self.sessions and before[1].startswith("/user.slice/"):
                                user, login, mux = self.sessions.verify(pid, before[1], deadline)
                                contexts[inode] = (login, mux)
                            if names is not None:
                                path = os.readlink(pid / "exe")
                                basename = os.path.basename(path)
                                check = (pid / "exe").stat()
                                if check != exe or not PROCESS.fullmatch(basename):
                                    basename = ""
                                executables[inode].add(basename)
                            after = process(pid)
                            if (before != after or after[2] != socket_ids[inode] or os.readlink(fd.path) != target
                                    or exe != (pid / "exe").stat()):
                                labels[inode].add(UNKNOWN)
                                continue
                            labels[inode].add(user or identity(after[1], self.aliases, after[0], [exe.st_dev, exe.st_ino], after[2]))
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except PermissionError:
                    partial = True
            result = {}
            for key, inodes in matches.items():
                inode = next(iter(inodes))
                if len(inodes) == 1 and len(labels[inode]) == 1 and len(holders[inode]) == 1:
                    self.holders[key] = next(iter(holders[inode]))
                    if inode in contexts:
                        self.context[key] = contexts[inode]
                    result[key] = next(iter(labels[inode]))
                    if names is not None and len(executables[inode]) == 1 and result[key] != UNKNOWN:
                        names[key] = next(iter(executables[inode]))
            return result, partial
        except (OSError, ValueError, IndexError):
            return {}, True

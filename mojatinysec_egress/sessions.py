# SPDX-License-Identifier: MIT
"""Bounded cgroup v2 discovery. Account bindings and paths never leave the observer."""

import os
import re
import time
from pathlib import Path

from .names import require
from .wire import NAME, digest

USER = re.compile(r"/user\.slice/user-([0-9]+)\.slice/(.+)")
ROOT = Path("/sys/fs/cgroup")


def settings(value):
    require(isinstance(value, dict) and len(value) <= 64)
    labels = set()
    for uid, entry in value.items():
        require(isinstance(uid, str) and re.fullmatch("0|[1-9][0-9]{0,9}", uid) and isinstance(entry, dict)
                and set(entry) == {"alias", "binding"} and isinstance(entry["alias"], str)
                and NAME.fullmatch(entry["alias"]) and len(entry["alias"]) <= 40
                and entry["alias"] not in labels | {"unknown"} and isinstance(entry["binding"], str)
                and re.fullmatch("[a-f0-9]{64}", entry["binding"]))
        labels.add(entry["alias"])
    return value


def binding(uid):
    # Local accounts only. Replacing passwd invalidates old approvals conservatively.
    with open("/etc/passwd") as stream:
        info = os.fstat(stream.fileno())
        rows = [line.split(":") for line in stream if line.split(":")[2:3] == [uid]]
    if len(rows) != 1:
        raise KeyError
    return digest([info.st_ino, info.st_ctime_ns, *rows[0][0:1], *rows[0][2:]])


def label(path, inode, aliases):
    match = USER.fullmatch(path)
    if not match:
        return None
    uid, tail = match.groups()
    alias = aliases.get(uid, "-")
    if re.fullmatch(r"session-[0-9]+\.scope(?:/.*)?", tail):
        method = "user_session"
    elif tail.startswith(f"user@{uid}.service/") and tail.endswith(".service"):
        method = "user_service"
        if alias != "-":
            alias += "." + digest(tail)[:16]
    else:
        return None
    return alias, digest([path, inode])[:16], method


class Sessions:
    def __init__(self, accounts, root=ROOT):
        self.accounts, self.root = accounts, root
        self.paths = {}
        self.labels = {}

    def refresh(self):
        self.paths.clear()
        self.labels.clear()
        aliases = {}
        for uid, entry in self.accounts.items():
            try:
                if binding(uid) == entry["binding"]:
                    aliases[uid] = entry["alias"]
            except (KeyError, OSError, OverflowError):
                continue
        queue = [(self.root / "user.slice", 0)]
        deadline = time.monotonic()+0.05
        scanned = 0
        while queue:
            path, depth = queue.pop()
            if depth > 12:
                raise TimeoutError
            try:
                with os.scandir(path) as entries:
                    for entry in entries:
                        scanned += 1
                        if scanned > 16384 or time.monotonic() > deadline:
                            raise TimeoutError
                        if entry.is_dir(follow_symlinks=False):
                            child = Path(entry.path)
                            queue.append((child, depth+1))
                            item = label("/"+str(child.relative_to(self.root)), entry.inode(), aliases)
                            if item:
                                self.paths[item] = child
                                self.labels[entry.inode()] = item
            except FileNotFoundError:
                continue

    def verify(self, pid, path, deadline):
        group = self.root / path.lstrip("/")
        item = self.labels.get(group.stat().st_ino)
        require(item and self.paths[item] == group)
        uid = USER.fullmatch(path)[1]
        ids = next((line.split()[1:] for line in (pid/"status").read_text().splitlines() if line.startswith("Uid:")), [])
        if ids != [uid]*4:
            item = ("-", *item[1:])
        login, mux = ancestry(pid, deadline)
        if item[2] == "user_session" and ssh_session(pid, path):
            login = "ssh_session"
        return item, login, mux


def ancestry(pid, deadline):
    login = mux = ""
    chain = []
    try:
        for i in range(16):
            if time.monotonic() >= deadline:
                return "", ""
            stat = (pid/"stat").read_text(errors="replace").rsplit(")", 1)[1].split()
            path = os.readlink(pid/"exe")
            chain.append((pid, stat[1], stat[19], path))
            if i and path in ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"):
                login = "ssh_ancestor"
            if i and path == "/usr/bin/tmux":
                mux = "tmux_ancestor"
            if int(stat[1]) <= 1:
                break
            pid = pid.parent/stat[1]
        for pid, parent, start, path in chain:
            stat = (pid/"stat").read_text(errors="replace").rsplit(")", 1)[1].split()
            if (stat[1], stat[19], os.readlink(pid/"exe")) != (parent, start, path):
                return "", ""
    except (OSError, ValueError, IndexError):
        return "", ""
    return login, mux


def ssh_session(pid, path):
    """Ask libsystemd for the PID's session, never infer SSH from a remote flag alone."""
    import ctypes as c

    lib = None
    session, service, kind = c.c_char_p(), c.c_char_p(), c.c_char_p()
    try:
        lib = c.CDLL("libsystemd.so.0")
        if lib.sd_pid_get_session(int(pid.name), c.byref(session)) < 0:
            return False
        return bool(session.value and b"/session-"+session.value+b".scope" in path.encode()
                    and lib.sd_session_get_service(session, c.byref(service)) >= 0 and service.value == b"sshd"
                    and lib.sd_session_get_type(session, c.byref(kind)) >= 0 and kind.value in (b"tty", b"unspecified"))
    except (AttributeError, OSError, ValueError):
        return False
    finally:
        if lib:
            for ptr in (session, service, kind):
                c.CDLL(None).free(ptr)

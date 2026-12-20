# SPDX-License-Identifier: MIT
"""Local, authenticated transport between the policy engine and firewall service."""

import json
import os
import socket
import sqlite3
import struct
import subprocess
import time
from pathlib import Path

SOCKET_PATH = Path("/run/mojatinysec/engine.sock")
MAX_MESSAGE = 16 * 1024 * 1024
PEER = struct.Struct("3i")
LENGTH = struct.Struct("!I")
POLL_BATCH = 16
POLL_BUDGET = 0.05


def peer_uid(connection):
    return PEER.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))[1]


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("policy engine exchange deadline exceeded")
    return seconds


def receive_exact(connection, size, deadline):
    data = bytearray(size)
    view = memoryview(data)
    while view:
        connection.settimeout(remaining(deadline))
        count = connection.recv_into(view)
        if not count:
            raise ConnectionError("incomplete policy engine message")
        view = view[count:]
    return data


def receive(connection, deadline):
    size, = LENGTH.unpack(receive_exact(connection, LENGTH.size, deadline))
    if not 0 < size <= MAX_MESSAGE:
        raise ValueError("policy engine message exceeds the size limit")
    data = json.loads(receive_exact(connection, size, deadline))
    if not isinstance(data, dict):
        raise ValueError("expected a policy engine message object")
    return data


def send(connection, message, deadline):
    payload = json.dumps(message, separators=(",", ":"), allow_nan=False).encode()
    if not 0 < len(payload) <= MAX_MESSAGE:
        raise ValueError("policy engine message exceeds the size limit")
    connection.settimeout(remaining(deadline))
    connection.sendall(LENGTH.pack(len(payload)) + payload)


class FirewallClient:
    def __init__(self, path=SOCKET_PATH):
        self.path = path

    def request(self, action, *, deadline=None, **fields):
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(2 if deadline is None else remaining(deadline))
            connection.connect(str(self.path))
            if peer_uid(connection) != 0:
                raise PermissionError("policy engine requires a root firewall service")
            send(connection, {"action": action, **fields}, time.monotonic() + 2 if deadline is None else deadline)
            response = receive(connection, time.monotonic() + 10 if deadline is None else deadline)
        if response.get("ok") is not True:
            raise OSError(response.get("detail", "firewall service denied the request"))
        return response


class FirewallSocket:
    def __init__(self, path, uid, gid):
        self.path = path
        self.uid = uid
        self.listener = socket.socket(socket.AF_UNIX)
        path.unlink(missing_ok=True)
        try:
            self.listener.bind(str(path))
            os.chown(path, -1, gid)
            path.chmod(0o660)
            self.listener.listen(POLL_BATCH)
            self.listener.setblocking(False)
        except OSError:
            self.close()
            raise

    def close(self):
        self.listener.close()
        self.path.unlink(missing_ok=True)

    def poll(self, dispatch):
        deadline = time.monotonic() + POLL_BUDGET
        for index in range(POLL_BATCH):
            try:
                connection, _ = self.listener.accept()
            except BlockingIOError:
                return index > 0
            with connection:
                self.respond(connection, dispatch)
            if time.monotonic() >= deadline:
                break
        return True

    def respond(self, connection, dispatch):
        try:
            if peer_uid(connection) != self.uid:
                return
            request = receive(connection, time.monotonic() + 1)
            response = {"ok": True, **dispatch(request)}
        except (OSError, ValueError, TypeError, KeyError, RecursionError, sqlite3.Error, subprocess.SubprocessError) as error:
            response = {"ok": False, "detail": str(error)[:300]}
        try:
            send(connection, response, time.monotonic() + 1)
        except (OSError, ValueError):
            pass

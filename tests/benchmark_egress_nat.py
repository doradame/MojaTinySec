# SPDX-License-Identifier: MIT
"""Fixed two-guest Docker NAT exercise. Run only on an isolated test network."""

import argparse
import json
import selectors
import socket
import time
from collections import Counter
from contextlib import ExitStack

HOST, PEER = "192.0.2.10", "192.0.2.20"
PORTS = {"nat.web": 43131, "nat.worker": 43132}
KINDS = {"tcp": socket.SOCK_STREAM, "udp": socket.SOCK_DGRAM}


def receive():
    expected = Counter({f"{name}/{port}/{HOST}": 10 for port in PORTS.values() for name in KINDS})
    counts = Counter()
    with ExitStack() as stack:
        events = stack.enter_context(selectors.DefaultSelector())
        for port in PORTS.values():
            for name, kind in KINDS.items():
                sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
                sock.bind((PEER, port))
                if name == "tcp":
                    sock.listen()
                events.register(sock, selectors.EVENT_READ, (name, port))
        print("ready", flush=True)
        deadline = time.monotonic() + 180
        while sum(counts.values()) < 40 and time.monotonic() < deadline:
            for event, _ in events.select(1):
                name, port = event.data
                if name == "tcp":
                    client, addr = event.fileobj.accept()
                    client.close()
                else:
                    _, addr = event.fileobj.recvfrom(4)
                counts[f"{name}/{port}/{addr[0]}"] += 1
    print(json.dumps(counts, sort_keys=True))
    if counts != expected:
        raise SystemExit("unexpected peer or incomplete traffic")


def send(alias):
    address = (PEER, PORTS[alias])
    # Allow ownership sampling before traffic and after the last socket closes.
    time.sleep(24)
    for _ in range(10):
        with socket.create_connection(address, timeout=3):
            pass
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.sendto(b"x", address)
        time.sleep(0.1)
    time.sleep(15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["receive", *PORTS])
    args = parser.parse_args()
    if args.role == "receive":
        receive()
    else:
        send(args.role)

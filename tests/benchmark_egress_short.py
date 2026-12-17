"""Exercise an already running observer in an isolated dual-stack VM."""
import json
import socket
import sys
import time
from collections import Counter
from pathlib import Path

from mojatinysec_egress import wire

UNIT = "mts-short-test.service"
PER_FAMILY = 20


def send(family, addr, proto):
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(family, kind) as server:
        server.settimeout(3)
        server.bind((addr, 0))
        if proto == "tcp":
            server.listen()
        target = server.getsockname()
        seen = set()
        for _ in range(PER_FAMILY):
            with socket.socket(family, kind) as client:
                client.settimeout(3)
                if proto == "tcp":
                    client.connect(target)
                    server.accept()[0].close()
                else:
                    client.sendto(b"x", target)
                    server.recvfrom(1)
                port = client.getsockname()[1]
                if port in seen:
                    raise RuntimeError("reused source port, repeat the fixture")
                seen.add(port)
            time.sleep(0.03)
        return proto, addr, target[1]


def measure(files, targets):
    counts = {key: Counter() for key in targets}
    for path in files:
        batch = wire.validate(json.loads(path.read_bytes()), int(time.time()))
        for row in batch["rows"]:
            key = tuple(row[3:6])
            if key in counts:
                status = {UNIT: "correct", "unknown": "unknown"}.get(row[0], "wrong")
                counts[key][status] += row[9]
    return {proto + ("6" if ":" in addr else "4"): dict(counter)
            for (proto, addr, _), counter in counts.items()}


def main():
    if sys.argv[1:] not in (["--isolated-lab"], ["--isolated-lab", "--expect-short"]) or (
            "/system.slice/"+UNIT not in Path("/proc/self/cgroup").read_text()):
        raise SystemExit("Run as mts-short-test.service with --isolated-lab in a disposable VM.")
    before = set(wire.pending(wire.OUTBOX))
    targets = [send(family, addr, proto) for family, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))
               for proto in ("tcp", "udp")]
    deadline = time.monotonic()+80
    while True:
        counts = measure(set(wire.pending(wire.OUTBOX))-before, targets)
        if all(sum(c.values()) >= PER_FAMILY for c in counts.values()) or time.monotonic() >= deadline:
            break
        time.sleep(2)
    print(json.dumps({"generated_per_family": PER_FAMILY, "counts": counts}))
    for name, result in counts.items():
        if sum(result.values()) != PER_FAMILY or result.get("wrong"):
            raise SystemExit(f"{name} missing, duplicate or misattributed flow")
        if "--expect-short" in sys.argv and result.get("correct", 0) < PER_FAMILY * .9:
            raise SystemExit(f"{name} below 90% attribution in this fixture")


if __name__ == "__main__":
    main()

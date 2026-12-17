# SPDX-License-Identifier: MIT
"""Bounded observe-mode Linux soak with rotation and distinct rule canaries."""

import argparse
import ipaddress
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def sample(pid):
    proc = Path("/proc") / str(pid)
    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    cpu = sum(map(int, stat[11:15])) / os.sysconf("SC_CLK_TCK")
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    io = dict(line.split(":") for line in (proc / "io").read_text().splitlines())
    return cpu, int(status["VmRSS"].split()[0]), int(status["VmHWM"].split()[0]), int(io["write_bytes"])


def request(ip, marker=False):
    return json.dumps({"logger": "http.log.access", "ts": time.time(), "status": 404 if marker else 200,
                       "request": {"remote_ip": ip, "method": "GET", "host": "app.test",
                                   "uri": "/.git/config" if marker else "/index.html"}}).encode() + b"\n"


def run(work, seconds, rate):
    path = work / "access"
    path.touch()
    cfg = {"mode": "observe", "scope": {"interfaces": ["lo"], "tcp": [443], "udp": []},
           "sources": [{"name": "edge", "path": str(path), "format": "caddy", "ingress": "direct"}],
           "allow": [], "geo": {"mode": "off"}, "pulse": {"enabled": True},
           "rules": [{"name": "git-config-probe", "paths": ["/.git/config"], "statuses": [404],
                      "ban_seconds": 3600}]}
    (work / "config").write_text(json.dumps(cfg))
    task = subprocess.Popen([sys.executable, "-B", "mojatinysec.py", "-c", str(work / "config"), "run"],
                            stdout=subprocess.PIPE, env={"PATH": os.defpath + ":/usr/sbin"})
    os.set_blocking(task.stdout.fileno(), False)
    pending = {}
    sent = rotations = 0
    delays = []
    buffer = b""

    def drain():
        nonlocal buffer
        if task.poll() is not None:
            raise RuntimeError("probe exited")
        if select.select([task.stdout], [], [], 0)[0]:
            buffer += os.read(task.stdout.fileno(), 65536)
        lines = buffer.split(b"\n")
        buffer = lines.pop()
        started = False
        for line in lines:
            if b'"started"' in line:
                started = True
            if b"git-config-probe" in line:
                event = json.loads(line)
                delays.append(time.monotonic() - pending.pop(event["ip"]))
        if pending and time.monotonic() - next(iter(pending.values())) > 5:
            raise RuntimeError("missing rule canary")
        return started

    try:
        until = time.monotonic() + 10
        while not drain():
            if time.monotonic() > until:
                raise RuntimeError("probe did not start")
            time.sleep(0.05)
        time.sleep(0.5)
        initial, rss, _, writes = sample(task.pid)
        start = time.monotonic()
        marker = 0
        base = ipaddress.IPv4Address("198.18.0.1")
        for step in range(seconds * 10):
            drain()
            if path.stat().st_size >= 4 * 1024**2:
                path.replace(work / "access.1")
                path.touch()
                rotations += 1
            with path.open("ab", buffering=0) as writer:
                writer.write(request("192.0.2.111") * (rate // 10))
                sent += rate // 10
                if step % 100 == 0 or step == seconds * 10 - 1:
                    ip = str(base + marker)
                    marker += 1
                    pending[ip] = time.monotonic()
                    writer.write(request(ip, True))
            if (step + 1) % 600 == 0:
                _, current, peak, _ = sample(task.pid)
                print(json.dumps({"seconds": (step + 1) // 10, "rss_kib": current,
                                  "peak_kib": peak, "seen": len(delays)}), flush=True)
            wait = start + (step + 1) / 10 - time.monotonic()
            if wait < -2:
                raise RuntimeError("generator cannot sustain target rate")
            time.sleep(max(0, wait))
        while pending:
            time.sleep(0.02)
            drain()
        cpu, current, peak, written = sample(task.pid)
        result = {"seconds": seconds, "requests": sent, "canaries": len(delays), "rotations": rotations,
                  "cpu_pct": round(100 * (cpu-initial) / (time.monotonic()-start), 3),
                  "rss_start_kib": rss, "rss_end_kib": current, "peak_kib": peak, "probe_write_bytes": written-writes,
                  "canary_max_ms": round(max(delays)*1000), "canary_p95_ms": round(sorted(delays)[int(.95*len(delays))]*1000)}
        print(json.dumps(result), flush=True)
        if len(delays) != marker or peak >= 65536 or result["cpu_pct"] >= 20 or max(delays) >= 5:
            raise SystemExit(1)
    finally:
        task.terminate()
        try:
            task.wait(timeout=10)
        except subprocess.TimeoutExpired:
            task.kill()
            task.wait()
            raise
        task.stdout.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--rate", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 259200 or not 10 <= args.rate <= 5000 or args.rate % 10 or os.geteuid() == 0:
        parser.error("run unprivileged for 1..259200 s at 10..5000 requests/s in multiples of ten")
    def stop(signum, frame):
        raise SystemExit(128+signum)

    signal.signal(signal.SIGTERM, stop)
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder), args.seconds, args.rate)

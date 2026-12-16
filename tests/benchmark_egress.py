"""Run in a dedicated, disposable systemd VM with the optional collector already installed."""

import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from mojatinysec_egress import wire

UNIT = "mojatinysec-egress.service"
GENERATOR = "mts-bench.service"
# TCG smoke limits for this fixed workload. Systemd enforces separate hard resource caps.
BUDGET = {"idle_cpu_pct": 1.5, "busy_cpu_pct": 5, "peak_kib": 32768, "write_bytes": 65536,
          "queue_files": 8, "payload_bytes": 65536, "publish_p95_s": 75}


def system(*args):
    return subprocess.check_output(["systemctl", *args], text=True).strip()


def usage(pid):
    proc = Path("/proc")/str(pid)
    stat = (proc/"stat").read_text().rsplit(")", 1)[1].split()
    rss = next(line for line in (proc/"status").read_text().splitlines() if line.startswith("VmHWM"))
    writes = dict(line.split(":") for line in (proc/"io").read_text().splitlines())
    return sum(map(int, stat[11:15])) / os.sysconf("SC_CLK_TCK"), int(rss.split()[1]), int(writes["write_bytes"])


def measure(pids, port):
    previous = {k: usage(p) for k, p in pids.items()}
    start = time.monotonic()
    phases = {}
    with socket.create_server(("127.0.0.1", port)) as service:
        for label in ("idle", "normal", "distinct", "short", "offline"):
            with ExitStack() as stack:
                if label in ("normal", "short"):
                    for _ in range(10 if label == "normal" else 30):
                        with ExitStack() as pair:
                            pair.enter_context(socket.create_connection(service.getsockname(), 3))
                            pair.enter_context(service.accept()[0])
                            if label == "normal":
                                stack.enter_context(pair.pop_all())
                elif label == "distinct":
                    for i in range(1, 81):
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                            sender.sendto(b"fixture", (f"127.44.0.{i}", port))
                time.sleep(25 if label == "offline" else 10)
            current = {k: usage(p) for k, p in pids.items()}
            end = time.monotonic()
            phases[label] = {k: {"cpu_pct": round((v[0]-previous[k][0])*100/(end-start), 3),
                                  "peak_kib": v[1], "writes": v[2]-previous[k][2]} for k, v in current.items()}
            phases[label]["duration"] = round(end-start, 3)
            start, previous = end, current
    return phases


def results(files, port):
    counts, matches, wrong, delays = 0, 0, 0, []
    for path in files:
        batch = wire.validate(json.loads(path.read_bytes()), int(time.time()))
        for row in batch["rows"]:
            if row[5] != port:
                continue
            counts += row[9]
            matches += row[9]*(row[0] == GENERATOR)
            wrong += row[9]*(row[0] not in ("unknown", GENERATOR))
            delays.extend([max(0, path.stat().st_mtime-row[7])]*row[9])
    return {"generated": 120, "observed": counts, "attributed": matches, "wrong": wrong,
            "queue_files": len(files), "payload_bytes": sum(f.stat().st_size for f in files),
            "publish_p95_s": round(sorted(delays)[math.ceil(.95*counts)-1], 2) if counts else None}


def main():
    if sys.argv[1:] != ["--isolated-lab"] or GENERATOR not in Path("/proc/self/cgroup").read_text():
        raise SystemExit("Dedicated VM only. Run as mts-bench.service with --isolated-lab.")
    if system("show", "-p", "ActiveState", "--value", UNIT) != "inactive":
        raise SystemExit("Start with the Egress service stopped")
    system("is-active", "mojatinysec-watchdog.timer")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)
        cfg = json.loads(Path("examples/config.json").read_text())
        cfg["pulse"] = {"enabled": True}
        cfg["scope"]["interfaces"] = ["lo"]
        cfg["sources"][0]["path"] = str(path / "access")
        (path/"access").touch()
        (path/"config").write_text(json.dumps(cfg))
        with (path/"events").open("w") as log:
            probe = subprocess.Popen([sys.executable, "-B", "mojatinysec.py", "-c", str(path/"config"), "run"], stdout=log)
        try:
            time.sleep(10)
            if '"started"' not in (path/"events").read_text():
                raise RuntimeError("Observe-mode probe failed")
            pids = {"probe": probe.pid, "driver": os.getpid()}
            print(json.dumps({"off": measure(pids, 45991)}), flush=True)
            before = set(wire.pending(wire.OUTBOX))
            system("start", UNIT)
            deadline = time.monotonic()+120
            while not set(wire.pending(wire.OUTBOX))-before:
                if time.monotonic() > deadline:
                    raise RuntimeError("no complete warm-up window")
                time.sleep(1)
            before = set(wire.pending(wire.OUTBOX))
            pids["egress"] = int(system("show", "-p", "MainPID", "--value", UNIT))
            on = measure(pids, 45992)
            sample = results(set(wire.pending(wire.OUTBOX))-before, 45992)
            print(json.dumps({"on": on, **sample}), flush=True)
            if sample["observed"] != sample["generated"] or sample["wrong"] or sample["attributed"] < 10:
                raise RuntimeError("incomplete or misattributed fixture")
            costs = {"idle_cpu_pct": on["idle"]["egress"]["cpu_pct"],
                     "busy_cpu_pct": max(p["egress"]["cpu_pct"] for p in on.values()),
                     "peak_kib": max(p["egress"]["peak_kib"] for p in on.values()),
                     "write_bytes": sum(p["egress"]["writes"] for p in on.values()), **sample}
            failed = [key for key, limit in BUDGET.items() if costs[key] > limit]
            if failed:
                raise RuntimeError(f"observer budget exceeded {failed}")
        finally:
            probe.terminate()
            system("stop", UNIT)
            probe.wait(timeout=20)


if __name__ == "__main__":
    main()

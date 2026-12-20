"""Linux release smoke benchmark. Run with PYTHONPATH=. python3 tests/benchmark_pulse.py."""

import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

import mojatinysec_pulse as pulse

# Ceilings for one Linux probe, observe mode, no feeds, Fleet or isolation.
CEILINGS = {"installed_bytes": 600 * 1024, "rss_kib": 65536, "idle_pct": 1.0, "load_pct": 20.0,
            "pulse_cpu_pct": 0.1, "pulse_peak_bytes": 2 * 1024**2, "pulse_write_bytes": 100 * 1024}


class Quiet:
    def emit(self, *args, **kwargs):
        pass


def writes():
    return int(dict(line.split(":") for line in Path("/proc/self/io").read_text().splitlines())["write_bytes"])


def collector(interfaces, workloads):
    audit = Quiet()
    start_writes = writes()
    config = {"enabled": True, "workloads": workloads}
    tracemalloc.start()
    monitor = pulse.Monitor(config, interfaces)
    for i in range(32):
        monitor.tick(i * pulse.INTERVAL, audit)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    start = time.process_time()
    for i in range(32, 96):
        monitor.tick(i * pulse.INTERVAL, audit)
    cpu = time.process_time() - start
    if not {"ram_pct", "disk_pct"} <= monitor.report["metrics"].keys():
        raise RuntimeError("Pulse did not sample this Linux host")
    return {"pulse_cpu_pct": 100 * cpu / (64 * pulse.INTERVAL), "pulse_peak_bytes": peak,
            "pulse_write_bytes": writes() - start_writes}


def probe(work, enabled):
    config = json.loads(Path("examples/config.json").read_text())
    path, events = work / "access", work / "events"
    path.write_bytes(b"")
    config["sources"][0]["path"] = str(path)
    config["scope"]["interfaces"] = ["lo"]
    if enabled:
        config["pulse"] = {"enabled": True}
    (work / "config").write_text(json.dumps(config))
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("NOTIFY_SOCKET", None)
    with events.open("wb") as stream:
        task = subprocess.Popen([sys.executable, "-E", "-s", "-B", str(work / "mojatinysec"), "-c", str(work / "config"), "run"],
                                env=env, stdout=stream)

    def wait_for(event):
        for _ in range(100):
            if task.poll() is not None:
                break
            if event in events.read_text():
                return
            time.sleep(0.05)
        raise RuntimeError(f"probe missing {event}: {events.read_text()[:512]}")

    def ticks():
        stat = Path(f"/proc/{task.pid}/stat").read_text().rsplit(")", 1)[1].split()
        return sum(map(int, stat[11:15])) / os.sysconf("SC_CLK_TCK")

    result = {}
    try:
        wait_for('"started"')
        time.sleep(0.5)
        for rate in (0, 1000):
            before, start = ticks(), time.monotonic()
            with path.open("ab", buffering=0) as writer:
                for step in range(100):
                    if rate:
                        line = json.dumps({"logger": "http.log.access", "ts": time.time(), "status": 200,
                                           "request": {"remote_ip": "192.0.2.111", "method": "GET",
                                                       "host": "app.test", "uri": "/index.html"}}).encode() + b"\n"
                        writer.write(line * (rate // 20))
                    time.sleep(max(0, start + (step + 1) / 20 - time.monotonic()))
                if rate:
                    threshold = next(r.get("hits", 1) for r in config["rules"] if r["name"] == "git-config-probe")
                    marker = line.replace(b"/index.html", b"/.git/config").replace(b'"status": 200', b'"status": 404')
                    writer.write(marker * threshold)
                    wait_for("git-config-probe")
            result["load_pct" if rate else "idle_pct"] = 100 * (ticks() - before) / (time.monotonic() - start)
        status = Path(f"/proc/{task.pid}/status").read_text().splitlines()
        result["rss_kib"] = int(next(line for line in status if line.startswith("VmHWM:")).split()[1])
    finally:
        task.terminate()
        task.wait(timeout=10)
    return result


def main():
    helper = runpy.run_path("examples/prepare-release")
    packages = {}
    for profile in helper["PROFILES"]:
        _, selected, _ = helper["host_plan"](Path.cwd(), profile, inspect_host=False)
        packages[profile] = {Path(dest).name: Path(src) for dest, (_, src) in selected.items()}
    sizes = {name: sum(p.stat().st_size for p in files.values()) for name, files in packages.items()}
    results = {"package": {"installed_bytes": sizes["standalone"]},
               "fleet_probe": {"installed_bytes": sizes["probe"]}}
    for workloads in (False, True):
        results["collector_workloads" if workloads else "collector"] = collector(["lo"], workloads)
    with tempfile.TemporaryDirectory() as folder:
        for dest, path in packages["standalone"].items():
            shutil.copyfile(path, Path(folder) / dest)
        for enabled in (False, True):
            results["probe_on" if enabled else "probe_off"] = probe(Path(folder), enabled)
    failed = [f"{name}.{key}" for name, result in results.items() for key, value in result.items()
              if value >= CEILINGS[key]]
    headroom = CEILINGS["installed_bytes"] - results["package"]["installed_bytes"]
    print(json.dumps({"results": results, "ceilings": CEILINGS,
                      "profile_bytes": sizes, "package_headroom_bytes": headroom, "failed": failed}, indent=2))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

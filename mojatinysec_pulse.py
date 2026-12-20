"""Small, in-memory Linux resource monitor. No policy or firewall inputs."""

import os
import time
from collections import deque
from pathlib import Path

INTERVAL = 30
TTL = 3 * INTERVAL
# Absolute alert, minimum adaptive alert, minimum distance above the local median.
LIMITS = {
    "cpu_pct": (95, 70, 30), "ram_pct": (95, 80, 15), "swap_pct": (90, 60, 25),
    "disk_pct": (95, 85, 10), "growth_kib_s": (16384, 1024, 1024),
    "io_pct": (30, 10, 10), "rx_kib_s": (102400, 10240, 10240), "tx_kib_s": (102400, 10240, 10240),
}
ERRORS = (OSError, ValueError, IndexError, KeyError, ArithmeticError)


def maximum(key):
    return 100 if key.endswith("_pct") else 2**40


def options(raw):
    flags = {"enabled", "report_to_fleet", "workloads"}
    if not isinstance(raw, dict) or set(raw) - flags - {"limits"} or any(
            type(raw[k]) is not bool for k in flags.intersection(raw)):
        raise ValueError("invalid pulse options")
    limits = raw.get("limits", {})
    if not isinstance(limits, dict) or any(
            k not in LIMITS or type(v) is not int or not 1 <= v <= maximum(k) for k, v in limits.items()):
        raise ValueError("invalid pulse limits")
    return raw if raw.get("enabled") else None


def validate(report, now):
    if (not isinstance(report, dict) or set(report) != {"sampled", "metrics", "active", "unknown"}
            or type(report["sampled"]) is not int or not now - TTL <= report["sampled"] <= now + 30
            or not isinstance(report["metrics"], dict)
            or any(k not in LIMITS or type(v) is not int or not 0 <= v <= maximum(k)
                   for k, v in report["metrics"].items())):
        raise ValueError("invalid Pulse sample")
    for key in ("active", "unknown"):
        entries = report[key]
        if (not isinstance(entries, list) or len(entries) > len(LIMITS)
                or any(not isinstance(k, str) or k not in LIMITS for k in entries) or len(set(entries)) != len(entries)):
            raise ValueError("invalid Pulse flags")
    if set(report["unknown"]).intersection(report["metrics"]) or (
            set(report["unknown"]).union(report["metrics"]) != set(LIMITS)):
        raise ValueError("inconsistent Pulse coverage")
    return report


def read(path, size=8192):
    with path.open("rb") as stream:
        return stream.read(size).decode("ascii", "replace")


def used(total, free):
    if not 0 <= free <= total or total <= 0:
        raise ValueError("invalid usage")
    return 100 * (total - free) // total


def network(proc, interfaces):
    found = {}
    if interfaces:
        for line in read(proc / "net/dev", 65536).splitlines()[2:]:
            name, _, data = line.rpartition(":")
            if name.strip() in interfaces:
                fields = data.split()
                found[name.strip()] = (int(fields[0]), int(fields[8]))
    if not found or found.keys() != set(interfaces):
        raise ValueError("network scope unavailable")
    return found


def collect(proc, interfaces, previous, elapsed):
    values, counters = {}, {}
    try:
        ticks = [int(x) for x in read(proc / "stat", 512).splitlines()[0].split()[1:9]]
        if len(ticks) == 8:
            counters["cpu"] = ticks
            if "cpu" in previous:
                delta = [a - b for a, b in zip(ticks, previous["cpu"], strict=True)]
                # Linux iowait can decrease independently of counter resets.
                delta[4] = max(0, delta[4])
                if min(delta) >= 0:
                    values["cpu_pct"] = used(sum(delta), sum(delta[3:5]))
    except ERRORS:
        pass
    try:
        mem = {p[0]: int(p[1]) for line in read(proc / "meminfo").splitlines() if len(p := line.split()) >= 2}
        values["ram_pct"] = used(mem["MemTotal:"], mem["MemAvailable:"])
        values["swap_pct"] = used(mem["SwapTotal:"], mem["SwapFree:"]) if mem["SwapTotal:"] else 0
    except ERRORS:
        pass
    try:
        fs = os.statvfs("/")
        values["disk_pct"] = used(fs.f_blocks, fs.f_bavail)
        counters["disk"] = (fs.f_blocks - fs.f_bfree) * fs.f_frsize
        if "disk" in previous:
            values["growth_kib_s"] = max(0, int((counters["disk"] - previous["disk"]) / elapsed / 1024))
    except ERRORS:
        pass
    try:
        pressure = read(proc / "pressure/io").split()
        if pressure[0] == "some" and pressure[1].startswith("avg10="):
            values["io_pct"] = int(float(pressure[1][6:]))
    except ERRORS:
        pass
    try:
        net = network(proc, interfaces)
        counters["net"] = net
        if "net" in previous:
            for index, key in enumerate(("rx_kib_s", "tx_kib_s")):
                diffs = [pair[index] - previous["net"][name][index] for name, pair in net.items()]
                if min(diffs) >= 0:
                    values[key] = int(sum(diffs) / elapsed / 1024)
    except ERRORS:
        pass
    return {k: v for k, v in values.items() if 0 <= v <= maximum(k)}, counters


def workloads(proc, cgroups, previous, elapsed):
    """Bounded local attribution. Do not copy command lines or access docker.sock."""
    until = time.monotonic() + 0.012
    current, top = {}, {}
    partial = False

    def record(kind, tag, name, cpu, rss):
        current[tag] = cpu
        rates = {"rss_kib" if kind == "process" else "memory_kib": rss}
        if tag in previous and cpu >= previous[tag]:
            rates["cpu_pct"] = int(100 * (cpu - previous[tag]) / elapsed)
        for key, value in rates.items():
            field = f"{kind}_{key}"
            if value > top.get(field, {}).get("value", 0):
                top[field] = {"id": name, "value": value}

    for folder in (cgroups / "system.slice", cgroups / "docker", proc):
        try:
            with os.scandir(folder) as entries:
                for index, entry in enumerate(entries):
                    if index >= 512 or time.monotonic() >= until:
                        partial = True
                        break
                    try:
                        name = entry.name
                        if folder == proc:
                            if not name.isdecimal():
                                continue
                            stat = read(proc / name / "stat", 2048).rsplit(")", 1)[1].split()
                            record("process", (name, stat[19]), name,
                                   (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
                                   int(stat[21]) * os.sysconf("SC_PAGE_SIZE") // 1024)
                        else:
                            ident = name.removeprefix("docker-").removesuffix(".scope")
                            if len(ident) != 64 or any(c not in "0123456789abcdef" for c in ident):
                                continue
                            group = folder / name
                            cpu = dict(line.split() for line in read(group / "cpu.stat").splitlines())
                            record("docker", ident, ident[:12], int(cpu["usage_usec"]) / 1e6,
                                   int(read(group / "memory.current")) // 1024)
                    except ERRORS:
                        partial = True
        except FileNotFoundError:
            continue
        except ERRORS:
            partial = True
    return {"top": top, "partial": partial}, current


class Signal:
    def __init__(self):
        self.history = deque(maxlen=20)
        self.active = False
        self.streak = 0
        self.threshold = 0

    def update(self, key, value, override):
        if value is None:
            self.streak = 0
            return None
        if not self.active:
            hard, floor, margin = LIMITS[key]
            self.threshold = override or hard
            if not override and len(self.history) >= 10:
                middle = len(self.history) // 2
                median = sorted(self.history)[middle]
                mad = sorted(abs(x - median) for x in self.history)[middle]
                self.threshold = min(hard, max(floor, median + max(margin, 6 * mad)))
            if value < self.threshold:
                self.streak = 0
                self.history.append(value)
            else:
                self.streak += 1
                if self.streak >= 3:
                    self.active, self.streak = True, 0
                    return "pulse_opened"
        else:
            self.streak = self.streak + 1 if value * 100 <= self.threshold * 95 else 0
            if self.streak >= 2:
                self.active, self.streak = False, 0
                return "pulse_resolved"
        return None


class Monitor:
    def __init__(self, config, interfaces, proc=Path("/proc"), cgroups=Path("/sys/fs/cgroup")):
        self.config, self.interfaces = config, interfaces
        self.proc, self.cgroups = proc, cgroups
        self.signals = {key: Signal() for key in LIMITS}
        self.last = self.report = self.details = None
        self.coverage = []
        self.next_notice = 0
        self.counters = {}
        self.tasks = {}

    def tick(self, now, audit):
        if self.last is not None and now - self.last < INTERVAL:
            return
        elapsed = now - self.last if self.last is not None else INTERVAL
        if elapsed > 2 * INTERVAL:
            self.counters, self.tasks = {}, {}
            for signal in self.signals.values():
                signal.streak = 0
                signal.history.clear()
        warm = self.last is not None and elapsed <= 2 * INTERVAL
        self.last = now
        values, self.counters = collect(self.proc, self.interfaces, self.counters, elapsed)
        if self.config.get("workloads"):
            self.details, self.tasks = workloads(self.proc, self.cgroups, self.tasks, elapsed)
        unknown = sorted(set(LIMITS) - values.keys())
        for key, signal in self.signals.items():
            event = signal.update(key, values.get(key), self.config.get("limits", {}).get(key))
            if event:
                audit.emit(event, 4 if signal.active else 6, metric=key, value=values[key], threshold=signal.threshold)
        self.report = {"sampled": int(time.time()), "metrics": values, "unknown": unknown,
                       "active": [k for k, s in self.signals.items() if s.active]}
        if warm and unknown != self.coverage and now >= self.next_notice:
            audit.emit("pulse_visibility", 4 if unknown else 6, unknown=",".join(unknown))
            self.coverage = unknown
            self.next_notice = now + 60

    def status(self):
        return {**self.report, **({"workloads": self.details} if self.details else {})}

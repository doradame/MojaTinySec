"""Measure isolated signing overhead with temporary keys. Includes no networking or curl subprocess."""
import json
import statistics
import time
from pathlib import Path

import mojatinysec as sec
import mojatinysec_fleet as fleet
import mojatinysec_pq as pq


def rss():
    return int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                    if line.startswith("VmRSS:")))


def measure():
    config = sec.Config(raw=json.loads(Path("examples/config.json").read_text()))
    bundle = json.dumps(sec.fleet_inventory(config)).encode()
    assert fleet.PROTOCOL == 1
    before = rss()
    key = pq.library().MLDSA65PrivateKey.generate()
    peer = key.public_key()
    context = b"fixture"
    timings = []
    for _ in range(250):
        start = time.process_time_ns()
        signature = pq.sign(key, b"request", context, bundle)
        pq.verify(peer, b"request", context, bundle, signature)
        timings.append((time.process_time_ns() - start) / 1e6)
    return {"samples": len(timings), "body_bytes": len(bundle), "signature_base64_bytes": len(signature),
            "rss_change_kib": rss() - before, "median_cpu_ms": round(statistics.median(timings), 3),
            "p95_cpu_ms": round(sorted(timings)[237], 3)}


if __name__ == "__main__":
    print(json.dumps(measure()))

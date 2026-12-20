# SPDX-License-Identifier: MIT
"""Offline parser and wire costs. Does not require network privileges."""

import argparse
import json
import resource
import statistics
import time

from test_flow_names import NAME, SIX, batch, dns, hello

from mojatinysec_egress import sensor, wire


def measure(mode, loops):
    start = time.process_time()
    query, request = dns(), hello(NAME.encode())
    elapsed = []
    for _ in range(loops):
        t = time.perf_counter_ns()
        if mode in ("dns", "both"):
            sensor.dns(query)
        if mode in ("tls", "both"):
            sensor.hello(request)
        elapsed.append(time.perf_counter_ns()-t)
    cpu = time.process_time()-start
    sample = batch(1800000000, SIX)
    base = {k: v for k, v in sample.items() if k != "names"}
    return {"mode": mode, "loops": loops, "cpu_ms": round(cpu*1000, 2),
            "parser_p95_us": round(statistics.quantiles(elapsed, n=20)[18]/1000, 2),
            "max_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "six_base_bytes": len(wire.encode(base)), "six_detail_bytes": len(wire.encode(sample))}


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("mode", choices=("base", "dns", "tls", "both"))
    cli.add_argument("--loops", type=int, default=10000)
    args = cli.parse_args()
    print(json.dumps(measure(args.mode, args.loops)))

"""Offline TLS replay and latency smoke. Run with PYTHONPATH=. python3 tests/benchmark_egress_sync.py."""

import json
import math
import os
import resource
import secrets
import ssl
import subprocess
import tempfile
import time
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch

import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
from mojatinysec_egress import wire


def replay(root):
    cert, key, state = root/"test.pem", root/"test.key", root/"fleet.db"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-days", "1", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=fleet.test",
                    "-addext", "subjectAltName=DNS:fleet.test"], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    now = int(time.time())
    hub.initialize(state, "https://fleet.test:8443", 2, 600, 900)
    _, invite = fleet.decode_invite(hub.create_invite(state, "demo", now))
    token = secrets.token_urlsafe(32)
    hub.redeem(state, invite, token, now)
    # Pin this isolated HTTPS worker to the loopback test server. Keep certificate validation enabled.
    worker = ("import socket\nresolve = socket.getaddrinfo\n"
              "socket.getaddrinfo = lambda host,*a,**kw: resolve('127.0.0.1',*a,**kw)\n" + fleet.HTTPS_REQUEST_WORKER)
    env = {"FLEET_EGRESS": "1", "NO_PROXY": "*", "no_proxy": "*", "SSL_CERT_FILE": str(cert)}
    queue = root/"outbox"
    queue.mkdir(mode=0o700)
    for i in range(4):
        t = now-60*(4-i)
        rows = [["shop.service", "b"*16, "unit", "tcp", f"192.0.2.{j}", 443, "internet", t, t+10, 1]
                for j in range(1, 81)]
        wire.publish(queue, wire.split(rows, t, t+60, {}), now)
    files = wire.pending(queue)
    size = sum(p.stat().st_size for p in files)
    original, first = files[0], files[0].read_bytes()
    read = wire.read
    audit = SimpleNamespace(emit=lambda *a, **kw: None)
    with (patch.dict(os.environ, env, clear=True), patch.object(fleet, "HTTPS_REQUEST_WORKER", worker),
          patch.object(wire, "read", lambda stamp: read(stamp, queue)),
          hub.Coordinator(0, state, tls=tls, emit=audit.emit) as server):
        task = Thread(target=server.serve_forever, kwargs={"poll_interval": .025})
        task.start()
        try:
            url = f"https://fleet.test:{server.server_port}"
            probe = fleet.Probe(url, token, "observe", None, None, audit, report_egress=True)
            data = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
            probe.exchange(data, None)
            assert fleet.EGRESS in probe.coordinator["capabilities"]
            samples = []
            start = time.process_time()
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            for i in range(len(files)+1):
                before = time.monotonic()
                reply = probe.exchange(data, None)[0]
                samples.append((time.monotonic()-before)*1000)
                assert not reply["leases"] and reply.get("egress_ack")
                if i == 0:
                    assert not original.exists()
                    original.write_bytes(first)
            cpu = time.process_time()-start
            workers = resource.getrusage(resource.RUSAGE_CHILDREN)
            with server.egress.db(write=False) as db:
                assert db.execute("SELECT SUM(count) FROM observations").fetchone()[0] == 320
            assert not wire.pending(queue)
            print(json.dumps({"syncs": len(samples), "unique_bytes": size, "retried_bytes": len(first),
                              "p95_ms": round(sorted(samples)[math.ceil(.95*len(samples))-1], 2),
                              "coordinator_and_driver_cpu_s": round(cpu, 4),
                              "workers_cpu_s": round(workers.ru_utime+workers.ru_stime-children.ru_utime-children.ru_stime, 4)}))
        finally:
            server.shutdown()
            task.join(3)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        replay(Path(work))

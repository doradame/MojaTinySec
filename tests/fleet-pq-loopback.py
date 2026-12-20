#!/usr/bin/env python3
"""Verify the deployed Caddy binary with throwaway TLS and ML-DSA identities on loopback only."""

import json
import os
import resource
import secrets
import socket
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import Mock, patch

import mojatinysec as sec
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
import mojatinysec_pq as pq
import mojatinysec_rules as rules


def run(root):
    assert {n for _, n in socket.if_nameindex()} == {"lo"}, "run in an empty network namespace"
    edge = "127.0.0.1:18443"
    url = f"https://{edge}"
    dbfile = root / "fleet.sqlite3"
    hub.initialize(dbfile, "https://hub.example.org", 2, 600, 900)
    with hub.database(dbfile) as db:
        db.execute("UPDATE metadata SET url=?", (url,))
    ca, key = root / "ca.pem", root / "ca.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(ca)], capture_output=True, check=True)
    for filename in ("fleet-pq.key", "probe"):
        pq.generate(root / filename)
    profile = root / "profile"
    profile.write_text(json.dumps({"private_key": str(root / "probe"), "manager_public_key": str(root / "fleet-pq.key.pub")}))
    profile.chmod(0o600)
    _, invite = fleet.decode_invite(hub.create_invite(dbfile, "pilot", int(time.time())))
    pq.pin(dbfile, "pilot", root / "probe.pub")
    fixture = json.loads(Path("examples/config.json").read_text())
    fixture["rules"] += json.loads(Path("examples/fleet-probe-rules.json").read_text())
    fixture["rules"][0]["hits"] = 4
    fixture["rules"].append({"name": "local-check", "paths": ["/private-section"], "hits": 4})
    fixture["fleet"] = {"credentials": "/not-transmitted", "report_rules": True, "rules": ["git-config-probe"]}
    server = hub.Coordinator(0, dbfile, emit=Mock(), dashboard_auth="authelia", trusted_edge_peer=True)
    conf = root / "Caddyfile"
    conf.write_text(f"""{{
    admin off
    auto_https off
    persist_config off
}}
{url} {{
    bind 127.0.0.1
    tls {ca} {key}
    @probe {{
        method POST
        path /v1/join /v1/sync
    }}
    handle @probe {{
        request_body {{
            max_size 32KiB
        }}
        reverse_proxy 127.0.0.1:{server.server_port} {{
            request_buffers 32KiB
            header_up -X-MojaTinySec-Admin
            header_up -Cookie
            header_up X-MojaTinySec-Edge-Peer {{http.request.remote.host}}
        }}
    }}
}}""")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    original = pq.transport
    stats = []

    def transport(dest, headers, body, timeout, limit, ignored):
        assert dest.startswith(url + "/v1/")
        result = original(dest, headers, body, timeout, limit, ca)
        if b'"rule_delta"' in body:
            assert json.loads(body)["watchdog_action"] is True
        stats.append((len(headers), len(body), len(result)))
        return result

    caddy = subprocess.Popen([os.environ["LAB_CADDY"], "run", "--config", str(conf)],
                             env={"HOME": str(root), "GOMAXPROCS": "1"}, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", 18443), timeout=.2):
                    break
            except OSError:
                time.sleep(.05)
        result = subprocess.run(["openssl", "s_client", "-connect", edge, "-tls1_3", "-groups", pq.GROUP,
                                 "-verify_return_error", "-verify_ip", "127.0.0.1", "-CAfile", str(ca)],
                                input="", capture_output=True, timeout=4, check=True, text=True)
        assert pq.GROUP in result.stdout, result.stderr
        print("Verified TLS 1.3", pq.GROUP, flush=True)
        secret = secrets.token_urlsafe(32)
        with patch.object(pq, "transport", transport):
            assert fleet.request(url, "/v1/join", {"token": secret, "invite": invite},
                                 pq.Credential(invite, str(profile))) == {"probe": "pilot"}
            probe = fleet.Probe(url, pq.Credential(secret, str(profile)), "observe", False, None, Mock(),
                                watchdog_actions=True, inventory=sec.fleet_inventory(sec.Config(raw=fixture)))
            for _ in range(4):
                probe.exchange({"mode": "observe", "signals": [], "applied": 0, "feed_version": None}, None)
            timings = []
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            for _ in range(40):
                start = time.perf_counter_ns()
                probe.exchange({"mode": "observe", "signals": [], "applied": 0, "feed_version": None}, None)
                timings.append((time.perf_counter_ns() - start) / 1e6)
            end = resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu = (end.ru_utime + end.ru_stime - children.ru_utime - children.ru_stime) * 1000
            print("Quiet sync sample", json.dumps({"exchanges": len(timings),
                  "median_elapsed_ms": round(statistics.median(timings), 3),
                  "p95_elapsed_ms": round(sorted(timings)[37], 3),
                  "mean_curl_cpu_ms": round(cpu / len(timings), 3)}))
        now = int(time.time())
        data = hub.dashboard_data(dbfile, now)
        with hub.database(dbfile) as db:
            data["rule_reports"] = rules.reports(db, {"pilot"}, now)
        data["rule_scope"] = {"pilot"}
        assert data["rule_reports"]["pilot"][2] == probe.inventory.doc
        print("Signed join + sync via Caddy. Eleven definitions, ten without a vote.")
        print("Request header, body and total response bytes", stats[:5])
        assert all(row[1] == stats[4][1] < stats[3][1] for row in stats[4:])
        if output := os.environ.get("LAB_RENDER"):
            Path(output).write_text(hub.dashboard(data, now, view="rules", lang="it"))
    finally:
        caddy.terminate()
        caddy.wait(timeout=5)
        server.shutdown()
        thread.join()
        server.server_close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))

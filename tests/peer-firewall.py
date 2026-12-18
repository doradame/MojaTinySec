# SPDX-License-Identifier: MIT
"""Run inside an empty network namespace on a disposable Linux guest."""

import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import mojatinysec as core
from mojatinysec_egress import blocks, wire


def run(*args, expected=0):
    result = subprocess.run(args, check=False, timeout=8, capture_output=True, text=True)
    if result.returncode != expected:
        raise RuntimeError(f"{args} returned {result.returncode} instead of {expected}: {result.stderr}")


def test(root, ns):
    host, peer = "8.8.8.1", "8.8.8.2"
    host6, peer6 = "2606:4700::1", "2606:4700::2"
    run("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "lab1")
    run("ip", "link", "set", "lab1", "netns", ns[-1])
    for prefix, dev, ip, v6 in (((), "lab0", host, host6), (ns, "lab1", peer, peer6)):
        run(*prefix, "ip", "addr", "add", ip+"/24", "dev", dev)
        run(*prefix, "ip", "-6", "addr", "add", v6+"/64", "dev", dev, "nodad")
        run(*prefix, "ip", "link", "set", dev, "up")

    def ping(addr, denied=False):
        prefix = ns if addr in (host, host6) else ()
        run(*prefix, "ping", "-c1", "-W1", addr, expected=int(denied))

    ping(host)
    ping(peer6)
    secret = root/"test.json"
    secret.write_text(json.dumps({"url": "https://fleet.example.test", "token": secrets.token_urlsafe(32)}))
    secret.chmod(0o600)
    config = {"interface": "lab0", "probe": "demo", "protect": ["1.1.1.1"], "credentials": str(secret)}
    with (patch.object(blocks, "settings", return_value=config), patch("socket.getaddrinfo", return_value=[
            (socket.AF_INET, 1, 6, "", ("1.1.1.1", 443)), (socket.AF_INET6, 1, 6, "", (peer6, 443, 0, 0))])):
        report = blocks.preflight(core)
        assert not report["table_present"] and report["missing_exemptions"] == 1
        config["protect"].append(peer6)
        assert blocks.preflight(core)["fleet_exempt"] and blocks.fingerprint(core) is None
        config["protect"].remove(peer6)
    rules = [["a"*24, "out", peer, 0], ["b"*24, "in", peer6, int(time.time())+600]]
    reports = []

    def request(url, path, body, token):
        reports.append(body["peer_blocks"])
        return {"probe": "demo", "time": int(time.time()), "rules": rules}

    def sync():
        with patch("mojatinysec_fleet.request", request):
            blocks.update(core, root, config)

    sync()
    ping(peer, True)
    ping(host6, True)
    ping(host)
    ping(peer6)
    sync()
    assert reports[-1] == wire.digest(rules)
    core.nft("flush", "chain", "inet", "mts_peer_blocks", "peer_out")
    sync()
    assert not reports[-1]
    ping(peer, True)
    config["protect"].append(peer)
    sync()
    assert not reports[-1]
    ping(peer)
    core.nft("delete", "table", "inet", "mts_peer_blocks")
    with patch("mojatinysec_fleet.request", side_effect=OSError("offline")):
        try:
            blocks.update(core, root, config)
        except OSError:
            pass
    ping(host6, True)
    ping(peer)
    config["protect"].remove(peer)
    rules.clear()
    sync()
    assert blocks.fingerprint(core) is None
    ping(host6)
    data = root/"country.csv"
    data.write_text("8.8.8.0,8.8.8.255,IT\n")
    script = blocks.ruleset(dict(config, dbip=str(data)), [["d"*24, "out", "IT", 103]], 100, core.dbip_ranges)
    core.nft("-f", "-", script=script)
    ping(peer, True)
    time.sleep(3)
    ping(peer)
    print("OK: IPv4 and IPv6 directions, replies, exemptions, repair, outage, removal and country timeout")


if __name__ == "__main__":
    if (not __debug__ or os.getuid() or socket.if_nameindex() != [(1, "lo")]
            or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino):
        raise SystemExit("Use sudo unshare -n in a disposable guest with an empty network namespace")
    with tempfile.TemporaryDirectory() as folder, subprocess.Popen(["unshare", "-n", "sleep", "180"]) as child:
        try:
            for _ in range(100):
                if os.stat(f"/proc/{child.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino:
                    break
                time.sleep(.02)
            else:
                raise RuntimeError("no second isolated namespace")
            test(Path(folder), ("nsenter", "-n", "-t", str(child.pid)))
        finally:
            child.terminate()

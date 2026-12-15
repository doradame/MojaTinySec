# SPDX-License-Identifier: MIT
"""Optional local service inventory. No network targets come from Fleet."""

import ipaddress
import json
import os
import re
import stat
import subprocess
import time
from datetime import datetime
from pathlib import Path

import mojatinysec_watchdog as watch

PATH = Path("/run/mojatinysec-services/report.json")
TTL = 900
MAX_BYTES = 12288
MAX_ROWS = 48
MAX_TLS = 4
MODES = ("active", "observe", "trial", "degraded", "unverified")
CONTROLS = ("allow", "geo_allow", "geo_deny", "local_bans", "fleet", "fleetrep", *watch.FEED_NAMES)
KINDS = ("unknown", "classical", "hybrid", "post-quantum")
TOKEN = re.compile(r"[a-zA-Z0-9._:+/-]{1,80}")
HOST = re.compile(r"[a-zA-Z0-9.:-]{1,253}")


def require(condition):
    if not condition:
        raise ValueError("invalid Fleet service inventory")


def validate(t, now):
    require(isinstance(t, dict) and t.keys() == {
        "sampled", "addresses", "address_state", "interfaces", "destinations", "firewall", "logs", "engine",
        "publish_lock", "sources", "bindings", "total", "tls"})
    require(type(t["sampled"]) is int and 0 < t["sampled"] <= now + 30)
    require(t["firewall"] in MODES and t["address_state"] in ("complete", "partial", "unavailable"))
    for name in ("logs", "engine", "publish_lock"):
        require(t[name] in watch.HEALTH_STATES[name])
    require(isinstance(t["sources"], dict) and set(t["sources"]) == set(watch.SOURCES)
            and all(s in watch.SOURCE_STATES for s in t["sources"].values()))
    for name, limit in (("interfaces", 32), ("destinations", 32), ("addresses", 32),
                        ("bindings", MAX_ROWS), ("tls", MAX_TLS)):
        require(isinstance(t[name], list) and len(t[name]) <= limit)
    for iface in t["interfaces"]:
        require(isinstance(iface, str) and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", iface))
    for value in t["addresses"] + t["destinations"]:
        require(isinstance(value, str) and "%" not in value and str(ipaddress.ip_address(value)) == value)
    require(type(t["total"]) is int and len(t["bindings"]) <= t["total"] <= 3 * watch.MAX_ENDPOINTS)
    for row in t["bindings"]:
        require(isinstance(row, list) and len(row) == 7)
        kind, protocol, port, bind, target, scope, controls = row
        require(watch.endpoint(kind, protocol, port, bind, target) is not None)
        require(scope in ("outside", "restricted", "selected") and isinstance(controls, list)
                and len(controls) <= len(CONTROLS) and all(c in CONTROLS for c in controls)
                and (scope != "outside" or not controls))
    for tls in t["tls"]:
        require(isinstance(tls, dict) and type(tls.get("verified")) is bool)
        fields = {"host", "port", "verified"}
        if tls["verified"]:
            fields.update(("protocol", "cipher", "exchange", "group", "key", "curve", "authentication", "signature", "expiry"))
            require(tls.keys() == fields and tls["exchange"] in KINDS and tls["authentication"] in KINDS)
            require(type(tls["expiry"]) is int and 0 < tls["expiry"] <= 253402300799)
            for key in ("protocol", "cipher", "group", "key", "curve", "signature"):
                require(isinstance(tls[key], str) and TOKEN.fullmatch(tls[key]))
        require(tls.keys() == fields and isinstance(tls["host"], str) and HOST.fullmatch(tls["host"])
                and type(tls["port"]) is int and 1 <= tls["port"] <= 65535)
    require(len(encode(t)) <= MAX_BYTES)
    return t


def encode(data):
    return json.dumps(data, separators=(",", ":")).encode()


def read(now):
    fd = os.open(PATH, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o027)
        body = stream.read(MAX_BYTES + 1)
    require(len(body) <= MAX_BYTES)
    data = validate(json.loads(body), now)
    if data["sampled"] < now - TTL:
        raise ValueError("stale service inventory")
    return data


def controls(config, target):
    """Match original ingress ports. A dedicated policy bypasses default filters."""
    ip = ipaddress.ip_address(target.bind.partition("%")[0])
    outside = ("outside", [])
    if not config.interfaces or ("%" in target.bind and target.bind.partition("%")[2] not in config.interfaces):
        return outside
    if config.destinations and not any(addr.version == ip.version and (ip.is_unspecified or ip == addr)
                                       for addr in config.destinations):
        return outside
    scope = "restricted" if config.destinations else "selected"
    for policy in config.port_policies.values():
        if target.port in policy.ports[target.protocol]:
            return scope, (["allow"] if policy.allow else []) + ["geo_" + policy.geo.mode]
    if target.port not in config.default_ports[target.protocol]:
        return outside
    chosen = ["allow"] if config.allow else []
    if config.geo_mode != "off":
        chosen.append("geo_" + config.geo_mode)
    chosen.extend(k for k, v in zip(watch.FEED_NAMES, config.reputation_paths, strict=True) if v)
    if config.fleet_kernel:
        chosen.append("fleet")
        if config.fleet_reportedip:
            chosen.append("fleetrep")
    chosen.append("local_bans")
    return scope, chosen


def certificate(check, host, port, ca_file):
    host = host.encode("idna").decode("ascii").lower()
    require(HOST.fullmatch(host) and 1 <= port <= 65535)
    row = {"host": host, "port": port, "verified": False}
    try:
        report = check(host, port, ca_file)
        leaf, kex = report["certificate"], report["key_exchange"]
        expiry = int(datetime.fromisoformat(leaf["expires_at"]).timestamp())
        result = {"protocol": report["protocol"], "cipher": report.get("cipher"), "group": kex["group"], "key": leaf["public_key"],
                  "curve": leaf["curve"], "signature": leaf["issuer_signature"]}
        return {**row, "verified": True, "exchange": kex["kind"], "authentication": leaf["authentication"],
                "expiry": expiry, **{k: v if v and TOKEN.fullmatch(v) else "unknown" for k, v in result.items()}}
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return row


def collect(sec, args):
    config = sec.Config(args.config)
    require(len(args.tls) <= MAX_TLS)
    if args.publish and not config.fleet_report_services:
        raise ValueError("enable fleet.report_services before publishing")
    checks = [certificate(sec.check_tls_endpoint, host, int(port), args.ca_file) for host, port in args.tls]
    observed, sources = sec.watchdog_inventory(args.docker_socket)
    now = int(time.time())
    try:
        raw = json.loads(watch.command_output(("ip", "-j", "address", "show"), time.monotonic() + 2))
        addresses = {ipaddress.ip_address(entry["local"]) for dev in raw for entry in dev.get("addr_info", [])
                     if entry.get("scope") == "global"}
        ips = sorted(str(a) for a in addresses if not a.is_loopback and not a.is_link_local)
        address_state = "partial" if len(ips) > 32 else "complete"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        ips, address_state = [], "unavailable"
    firewall, lock = "unverified", "unknown"
    path = sec.RUN_DIR / "active.json"
    try:
        live = json.loads(path.read_text())
        status = sec.firewall_status(deadline=time.monotonic() + 2)
        expected = sec.active_report(config, live.get("trial_expires_at"), live.get("rule_fingerprint"))
        same = all(live.get(k) == v for k, v in json.loads(json.dumps(expected)).items())
        if same and live == json.loads(path.read_text()):
            if config.mode == "observe" and status["state"] == "absent":
                firewall = "observe"
            elif config.mode == "enforce" and status["state"] == "active":
                firewall = "trial" if live.get("trial_expires_at") else "active"
                lock = "verified" if config.publish_lock else "not_configured"
            elif status["state"] in ("absent", "degraded"):
                firewall = "degraded"
        health = sec.watchdog_core_health(config, lock, now, observed=status)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        health = {"logs": "unknown", "engine": "unknown"}
    report = {"sampled": now, "addresses": ips[:32], "address_state": address_state,
              "interfaces": list(config.interfaces), "destinations": list(map(str, config.destinations)),
              "sources": sources, "firewall": firewall, "logs": health["logs"], "engine": health["engine"],
              "publish_lock": lock, "tls": checks, "total": len(observed), "bindings": []}
    for item in sorted(observed)[:MAX_ROWS]:
        scope, filters = controls(config, item)
        report["bindings"].append([item.kind, item.protocol, item.port, item.bind, item.target_port, scope, filters])
    while report["bindings"] and len(encode(report)) > MAX_BYTES:
        report["bindings"].pop()
    validate(report, now)
    if args.publish:
        parent = PATH.parent.stat()
        if parent.st_uid or parent.st_mode & 0o027 or not stat.S_ISDIR(parent.st_mode) or PATH.parent.is_symlink():
            raise ValueError("use a private root-owned service inventory directory")
        watch.write_document(PATH, report, mode=0o640)
    else:
        print(json.dumps(report, indent=2))
    return 0

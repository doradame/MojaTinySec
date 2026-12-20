# SPDX-License-Identifier: MIT
"""Explicit per-probe peer blocks, independent of automatic votes and observations."""

import fcntl
import ipaddress
import json
import os
import re
import socket
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

from mojatinysec_common import public_ip

from . import wire

DURATIONS = (900, 3600, 86400, 604800, 0)
DIRECTIONS = ("in", "out")
LIMIT = 32
TABLE = "inet mts_peer_blocks"
# Both endpoints of a supernet can be public while its middle includes a LAN.
NON_PUBLIC = tuple(map(ipaddress.ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "192.0.0.0/24", "192.88.99.0/24", "224.0.0.0/3",
    "::/3", "4000::/2", "8000::/1", "2001::/23", "2002::/16", "3fff::/20",
    "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
)))
EXCLUDED = {v: sorted((int(n.network_address), int(n.broadcast_address)) for n in NON_PUBLIC if n.version == v)
            for v in (4, 6)}
SCHEMA = """
CREATE TABLE IF NOT EXISTS peer_rules(
 id TEXT PRIMARY KEY,probe TEXT,direction TEXT,target TEXT,created INTEGER,expires INTEGER,
 actor TEXT,reason TEXT,removed INTEGER,removed_by TEXT);
CREATE INDEX IF NOT EXISTS peer_scope ON peer_rules(probe,removed,expires);
CREATE TABLE IF NOT EXISTS peer_enrollment(probe TEXT PRIMARY KEY,identity TEXT);
CREATE TABLE IF NOT EXISTS peer_receipts(probe TEXT PRIMARY KEY,seen INTEGER,applied TEXT);
"""


def target(value):
    if not isinstance(value, str) or "%" in value or len(value) > 64:
        raise ValueError("invalid block target")
    if value in ("ZZ", "XX"):
        raise ValueError("unknown location is not a country block target")
    if re.fullmatch("[A-Z]{2}", value):
        return value
    network = ipaddress.ip_network(value)
    if network.prefixlen < (8 if network.version == 4 else 16):
        raise ValueError("network too broad")
    if any(network.version == special.version and network.overlaps(special) for special in NON_PUBLIC):
        raise ValueError("network includes non-public addresses")
    for address in (network.network_address, network.broadcast_address):
        if public_ip(str(address)) != str(address) or address.is_link_local or address.is_loopback:
            raise ValueError("public networks only")
    return str(network.network_address) if network.num_addresses == 1 else str(network)


def active(db, probe, now):
    return db.execute("""SELECT id,direction,target,expires FROM peer_rules WHERE probe=? AND removed IS NULL
                         AND (expires=0 OR expires>?) ORDER BY id""", (probe, now)).fetchall()


def revision(db, probe, rules):
    return wire.digest([epoch(db, probe), [list(r) for r in rules]])


def change(db, probe, actor, action, signed, key, args, now):
    current = active(db, probe, now)
    db.execute("""DELETE FROM peer_rules WHERE rowid IN (SELECT rowid FROM peer_rules
                  WHERE removed<? OR (expires>0 AND expires<?) LIMIT 256)""", (now-35*86400, now-35*86400))
    if action == "unblock":
        if not any(row["id"] == signed for row in current):
            raise ValueError("block expired or already removed")
        db.execute("UPDATE peer_rules SET removed=?,removed_by=? WHERE id=? AND probe=?", (now, actor, signed, probe))
        return
    direction = args["direction"]
    peer = target(args["peer"].strip())
    seconds = int(args["duration"])
    reason = args["reason"].strip()
    if (signed != revision(db, probe, current) or len(current) >= LIMIT
            or direction not in DIRECTIONS or seconds not in DURATIONS or args.get("confirm") != "yes"
            or not reason.isprintable() or not 1 <= len(reason) <= 160
            or any(row["direction"] == direction and row["target"] == peer for row in current)):
        raise ValueError("invalid or outdated block")
    if action == "block":
        return {"direction": direction, "peer": peer, "duration": str(seconds), "reason": reason}
    if action != "confirm_block":
        raise ValueError("review the block first")
    db.execute("INSERT INTO peer_rules VALUES(?,?,?,?,?,?,?,?,NULL,NULL)",
               (key, probe, direction, peer, now, now+seconds if seconds else 0, actor, reason))


def epoch(db, probe):
    row = db.execute("SELECT identity FROM peer_enrollment WHERE probe=?", (probe,)).fetchone()
    return row[0] if row else None


def snapshot(db, probe, now, identity):
    if not identity or epoch(db, probe) != identity:
        return [], None
    receipt = db.execute("SELECT seen,applied FROM peer_receipts WHERE probe=?", (probe,)).fetchone()
    return [list(row) for row in active(db, probe, now)], receipt


def sync(store, probe, receipt, now, identity, joined):
    if not isinstance(receipt, str) or receipt and not re.fullmatch("[a-f0-9]{64}", receipt):
        raise ValueError("invalid firewall receipt")
    with store.db() as db:
        db.execute("UPDATE peer_rules SET removed=?,removed_by='invalid country' "
                   "WHERE probe=? AND removed IS NULL AND target IN ('ZZ','XX')", (now, probe))
        previous = epoch(db, probe)
        if previous != identity:
            # Names are reusable. A new enrollment must never inherit an old firewall.
            db.execute("""UPDATE peer_rules SET removed=?,removed_by='re-enrolled'
                          WHERE probe=? AND removed IS NULL AND (? OR created<?)""",
                       (now, probe, int(previous is not None), joined))
            db.execute("INSERT OR REPLACE INTO peer_enrollment VALUES (?,?)", (probe, identity))
        db.execute("INSERT OR REPLACE INTO peer_receipts VALUES(?,?,?)", (probe, now, receipt))
        rules = [list(row) for row in active(db, probe, now)]
    return {"probe": probe, "time": now, "rules": rules}


def country_members(config, wanted, dbip_ranges):
    """Scan once and keep exact ranges instead of expanding a feed into CIDRs."""
    if not wanted:
        return {}
    if not config.get("dbip"):
        raise ValueError("country blocks require a local dbip file")
    regions = {name: {4: [], 6: []} for name in wanted}
    for count, (name, first, last) in enumerate(dbip_ranges(Path(config["dbip"]), wanted), 1):
        if count > 262144:
            raise ValueError("too many country ranges")
        # A country CSV may span an entire reserved range between two public endpoints.
        start, end = int(first), int(last)
        ranges = regions[name][first.version]
        for low, high in EXCLUDED[first.version]:
            if low > end:
                break
            if start < low:
                ranges.append((start, low - 1))
            start = max(start, high + 1)
        if start <= end:
            ranges.append((start, end))
        if len(ranges) > 262144:
            raise ValueError("too many public country intervals")
    for families in regions.values():
        for family in families:
            families[family] = intervals(families[family], family)
    return regions


def intervals(ranges, version):
    ranges.sort()
    address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    merged = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]+1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [str(address(a)) if a == b else f"{address(a)}-{address(b)}" for a, b in merged]


def exemptions_for(config):
    interface = config["interface"]
    if not isinstance(interface, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
        raise ValueError("invalid uplink")
    protected = config["protect"]
    if not isinstance(protected, list) or not 1 <= len(protected) <= 128:
        raise ValueError("configure management and Fleet exemptions")
    if any(not isinstance(value, str) or "%" in value for value in protected):
        raise ValueError("invalid exemption")
    return [ipaddress.ip_network(value) for value in protected]


def ruleset(config, rules, now, dbip_ranges):
    exemptions = exemptions_for(config)
    interface = config["interface"]
    if not isinstance(rules, list) or len(rules) > LIMIT:
        raise ValueError("invalid block list")
    chains = {"in": [], "out": []}
    lines = [f"add table {TABLE}", f"delete table {TABLE}"]
    if not rules:
        return "\n".join(lines)+"\n"
    lines.append(f"add table {TABLE}")
    lines.append(f"add chain {TABLE} applied_{wire.digest(rules)}")
    for direction, hook, priority, interface_key, addr in (
            ("in", "prerouting", -110, "iifname", "saddr"), ("out", "postrouting", 90, "oifname", "daddr")):
        chain = "peer_"+direction
        lines.append(f"add chain {TABLE} {chain} {{ type filter hook {hook} priority {priority}; policy accept; }}")
        prefix = f"add rule {TABLE} {chain}"
        lines.append(f'{prefix} {interface_key} != "{interface}" return')
        lines.append(f"{prefix} ct direction reply return")
        lines.append(f"{prefix} ip6 {addr} fe80::/10 return")
        lines.append(f"{prefix} meta l4proto ipv6-icmp icmpv6 type {{ 133, 134, 135, 136, 137 }} return")
        for net in exemptions:
            family = "ip" if net.version == 4 else "ip6"
            lines.append(f"{prefix} {family} {addr} {net} return")
    valid = []
    total = 0
    identifiers = set()
    for row in rules:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError("invalid rule")
        identifier, direction, peer, expiry = row
        if (not isinstance(identifier, str) or not wire.ID.fullmatch(identifier) or direction not in DIRECTIONS
                or identifier in identifiers or target(peer) != peer or not wire.number(expiry, 0, now+604860)):
            raise ValueError("invalid peer block")
        identifiers.add(identifier)
        if expiry and expiry <= now:
            continue
        valid.append(row)
    countries = country_members(config, {r[2] for r in valid if len(r[2]) == 2}, dbip_ranges)
    for identifier, direction, peer, expiry in valid:
        if len(peer) == 2:
            members_by_family = countries[peer]
        else:
            net = ipaddress.ip_network(peer)
            members_by_family = {net.version: [str(net)]}
        for version, family in ((4, "ip"), (6, "ip6")):
            elements = members_by_family.get(version, [])
            total += len(elements)
            if total > 262144:
                raise ValueError("too many network intervals")
            if not elements:
                continue
            name = f"r{identifier}_{version}"
            timeout = f",timeout; timeout {expiry-now}s" if expiry else ""
            lines.append(f"add set {TABLE} {name} {{ type ipv{version}_addr; flags interval{timeout}; }}")
            for offset in range(0, len(elements), 1024):
                members = ", ".join(elements[offset:offset+1024])
                lines.append(f"add element {TABLE} {name} {{ {members} }}")
            addr = "saddr" if direction == "in" else "daddr"
            chains[direction].append(f"add rule {TABLE} peer_{direction} {family} {addr} @{name} counter drop")
    return "\n".join(lines+chains["in"]+chains["out"])+"\n"


def settings(path):
    from mojatinysec_fleet import NAME

    config = json.loads(wire.read_file(path, 16384, owners=(0,), forbidden=0o077))
    required = {"interface", "probe", "protect", "credentials"}
    if (not isinstance(config, dict) or not required <= config.keys() <= required | {"dbip"}
            or not all(isinstance(config[k], str) for k in config if k != "protect")
            or not NAME.fullmatch(config["probe"]) or not Path(config["credentials"]).is_absolute()
            or "dbip" in config and not Path(config["dbip"]).is_absolute()):
        raise ValueError("check peer-blocks.json fields and absolute paths")
    exemptions_for(config)
    socket.if_nametoindex(config["interface"])
    return config


def preflight(core):
    from mojatinysec_fleet import credentials

    config = settings("/etc/mojatinysec/peer-blocks.json")
    url, _ = credentials(Path(config["credentials"]))
    address = urlsplit(url)
    ips = {ipaddress.ip_address(row[4][0]) for row in socket.getaddrinfo(
        address.hostname, address.port or 443, type=socket.SOCK_STREAM)}
    exemptions = exemptions_for(config)
    missing = sum(not any(ip in net for net in exemptions) for ip in ips)
    if "dbip" in config:
        country_file(config)
    installed = fingerprint(core) is not None
    return {"probe": config["probe"], "interface": config["interface"], "exemptions": len(exemptions),
            "fleet_addresses": len(ips), "fleet_exempt": bool(ips) and not missing,
            "missing_exemptions": missing, "country_file": "dbip" in config, "table_present": installed,
            "next": "verify management and DNS exemptions" if ips and not missing else "add Fleet addresses to protect"}


def reconcile(core):
    state = Path("/var/lib/mojatinysec-peer-blocks")
    with (state / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        update(core, state, settings("/etc/mojatinysec/peer-blocks.json"))


def fingerprint(core):
    # Terse mode skips potentially very large country sets. Detect a missing
    # table, replaced chains or deleted rules without hashing live counters.
    table = core.nft("-j", "-t", "list", "table", *TABLE.split(), check=False)
    if table.returncode:
        if "No such file or directory" in table.stderr:
            return None
        table.check_returncode()
    def stable(obj):
        if "counter" in obj:
            obj["counter"] = None
        return obj
    entries = json.loads(table.stdout, object_hook=stable)["nftables"]
    return wire.digest([entry for entry in entries if "metainfo" not in entry])


def country_file(config):
    if not config.get("dbip"):
        raise ValueError("country blocks require a local dbip file")
    info = Path(config["dbip"]).lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022 or not info.st_size:
        raise ValueError("unsafe or empty country database")
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]


def policy(config, rules):
    feed = None
    if any(isinstance(row, list) and len(row) == 4 and isinstance(row[2], str) and len(row[2]) == 2 for row in rules):
        feed = country_file(config)
    return wire.digest(["public-country-v2", config, feed])


def update(core, state, config):
    from mojatinysec_fleet import RequestRejected, credentials, is_signed, request

    url, secret = credentials(Path(config["credentials"]))
    identity = wire.digest(["peer-cache", config["probe"], url, secret.token if is_signed(secret) else secret])
    cache = state / "applied"
    saved = {}
    if cache.exists():
        try:
            candidate = json.loads(wire.read_file(cache, 16384, owners=(0,), forbidden=0o077))
            if (isinstance(candidate, dict) and candidate.get("identity") == identity
                    and isinstance(candidate.get("rules"), list) and len(candidate["rules"]) <= LIMIT):
                saved = candidate
        except (ValueError, RecursionError):
            pass  # A damaged cache cannot prevent a fresh authenticated sync.
    previous = saved.get("rules", [])
    observed = fingerprint(core)
    now = int(time.time())
    unexpired = [r for r in previous if isinstance(r, list) and len(r) == 4
                 and wire.number(r[3], 0, now+604860) and (not r[3] or r[3] > now)]
    confirmed = observed is None and not previous
    if previous and previous == unexpired and observed and observed == saved.get("firewall"):
        try:
            confirmed = saved.get("policy") == policy(config, previous)
        except (ValueError, OSError):
            confirmed = False  # Still poll. An operator may have removed the country rule.
    try:
        reply = request(url, "/v1/sync", {"peer_blocks": wire.digest(previous) if confirmed else ""}, secret)
    except (OSError, RequestRejected) as exc:
        # In signed mode only a fresh verified response can reinstall a missing table.
        if is_signed(secret):
            raise
        # A transport outage or server failure is different from denied access.
        if (unexpired and observed is None and (isinstance(exc, OSError) or exc.status >= 500)
                and len(unexpired) <= LIMIT):
            policy(config, unexpired)
            core.nft("-f", "-", script=ruleset(config, unexpired, now, core.dbip_ranges))
        raise
    now = int(time.time())
    if (not isinstance(reply, dict) or reply.get("probe") != config["probe"]
            or not wire.number(reply.get("time"), now-60, now+60)):
        raise ValueError("unexpected Fleet response")
    rules = reply.get("rules")
    if not isinstance(rules, list) or len(rules) > LIMIT:
        raise ValueError("invalid block list")
    if confirmed and previous == rules and (saved or not cache.exists()):
        return
    version = policy(config, rules)
    script = ruleset(config, rules, now, core.dbip_ranges)
    core.nft("-f", "-", script=script)
    actual = fingerprint(core)
    if bool(actual) != bool(rules):
        raise ValueError("peer firewall read-back failed")
    saved = {"identity": identity, "rules": rules, "policy": version, "firewall": actual}
    wire.atomic(state, cache.name, wire.encode(saved), shared=False)
    print(json.dumps({"event": "peer_blocks_updated", "probe": config["probe"], "rules": len(rules)}), flush=True)

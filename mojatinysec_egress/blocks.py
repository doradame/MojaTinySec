# SPDX-License-Identifier: MIT
"""Explicit per-probe peer blocks, independent of automatic votes and observations."""

import fcntl
import ipaddress
import json
import re
import time
from pathlib import Path

from mojatinysec_common import public_ip

from . import wire

DURATIONS = (900, 3600, 86400, 604800, 0)
DIRECTIONS = ("in", "out")
LIMIT = 32
TABLE = "inet mts_peer_blocks"
SCHEMA = """
CREATE TABLE IF NOT EXISTS peer_rules(
 id TEXT PRIMARY KEY,probe TEXT,direction TEXT,target TEXT,created INTEGER,expires INTEGER,
 actor TEXT,reason TEXT,removed INTEGER,removed_by TEXT);
CREATE INDEX IF NOT EXISTS peer_scope ON peer_rules(probe,removed,expires);
CREATE TABLE IF NOT EXISTS peer_receipts(probe TEXT PRIMARY KEY,seen INTEGER,applied TEXT);
"""


def target(value):
    if not isinstance(value, str) or "%" in value or len(value) > 64:
        raise ValueError("invalid block target")
    if re.fullmatch("[A-Z]{2}", value):
        return value
    network = ipaddress.ip_network(value)
    if network.prefixlen < (8 if network.version == 4 else 16):
        raise ValueError("network too broad")
    for address in (network.network_address, network.broadcast_address):
        if public_ip(str(address)) != str(address) or address.is_link_local or address.is_loopback:
            raise ValueError("public networks only")
    return str(network.network_address) if network.num_addresses == 1 else str(network)


def active(db, probe, now):
    return db.execute("""SELECT id,direction,target,expires FROM peer_rules WHERE probe=? AND removed IS NULL
                         AND (expires=0 OR expires>?) ORDER BY id""", (probe, now)).fetchall()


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
    if (signed != wire.digest([list(row) for row in current]) or len(current) >= LIMIT
            or direction not in DIRECTIONS or seconds not in DURATIONS or args.get("confirm") != "yes"
            or not reason.isprintable() or not 1 <= len(reason) <= 160
            or any(row["direction"] == direction and row["target"] == peer for row in current)):
        raise ValueError("invalid or outdated block")
    db.execute("INSERT INTO peer_rules VALUES(?,?,?,?,?,?,?,?,NULL,NULL)",
               (key, probe, direction, peer, now, now+seconds if seconds else 0, actor, reason))


def sync(store, probe, receipt, now):
    if not isinstance(receipt, str) or receipt and not re.fullmatch("[a-f0-9]{64}", receipt):
        raise ValueError("invalid firewall receipt")
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO peer_receipts VALUES(?,?,?)", (probe, now, receipt))
        rules = [list(row) for row in active(db, probe, now)]
    return {"probe": probe, "time": now, "rules": rules}


def intervals(networks, version):
    """Combine contiguous CIDRs into exact nftables intervals without widening them."""
    ranges = sorted((int(net.network_address), int(net.broadcast_address))
                    for net in networks if net.version == version)
    address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    merged = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]+1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [str(address(a)) if a == b else f"{address(a)}-{address(b)}" for a, b in merged]


def ruleset(config, rules, now, dbip_blocks):
    interface = config["interface"]
    if not isinstance(interface, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
        raise ValueError("invalid uplink")
    protected = config["protect"]
    if not isinstance(protected, list) or not 1 <= len(protected) <= 128:
        raise ValueError("configure management and Fleet exemptions")
    exemptions = [ipaddress.ip_network(value) for value in protected]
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
        for net in exemptions:
            family = "ip" if net.version == 4 else "ip6"
            lines.append(f"{prefix} {family} {addr} {net} return")
    countries = {}
    total = 0
    for row in rules:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError("invalid rule")
        identifier, direction, peer, expiry = row
        if (not isinstance(identifier, str) or not wire.ID.fullmatch(identifier) or direction not in DIRECTIONS
                or target(peer) != peer or not wire.number(expiry, 0, now+604860)):
            raise ValueError("invalid peer block")
        if expiry and expiry <= now:
            continue
        if len(peer) == 2:
            if peer not in countries:
                nets = dbip_blocks(Path(config["dbip"]), {peer})
                countries[peer] = {family: intervals(nets, family) for family in (4, 6)}
                del nets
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


def reconcile(core):
    state = Path("/var/lib/mojatinysec-peer-blocks")
    with (state / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        config = json.loads(wire.read_file("/etc/mojatinysec/peer-blocks.json", 16384, owners=(0,)))
        update(core, state, config)


def update(core, state, config):
    from mojatinysec_fleet import credentials, request

    url, secret = credentials(Path(config["credentials"]))
    cache = state / "applied"
    previous = []
    saved = {}
    if cache.exists():
        saved = json.loads(wire.read_file(cache, 16384, owners=(0,)))
        if saved["probe"] == config["probe"] and saved["url"] == url:
            previous = saved["rules"]
    table = core.nft("-t", "list", "table", *TABLE.split(), check=False)
    if table.returncode and "No such file or directory" not in table.stderr:
        table.check_returncode()
    current = wire.digest(previous)
    confirmed = f"chain applied_{current} " in table.stdout if previous else bool(table.returncode)
    try:
        reply = request(url, "/v1/sync", {"peer_blocks": current if confirmed else ""}, secret)
    except OSError:
        # Recover after reboot during an outage. Expired elements stay excluded.
        if previous and table.returncode:
            core.nft("-f", "-", script=ruleset(config, previous, int(time.time()), core.dbip_blocks))
        raise
    now = int(time.time())
    if reply["probe"] != config["probe"] or not wire.number(reply["time"], now-60, now+60):
        raise ValueError("unexpected Fleet response")
    rules = reply["rules"]
    if not isinstance(rules, list) or len(rules) > LIMIT:
        raise ValueError("invalid block list")
    feed = None
    if any(isinstance(row, list) and len(row) == 4 and isinstance(row[2], str) and len(row[2]) == 2 for row in rules):
        feed = Path(config["dbip"]).stat().st_mtime_ns
    policy = wire.digest([config, feed])
    if confirmed and previous == rules and saved.get("policy") == policy:
        return
    script = ruleset(config, rules, now, core.dbip_blocks)
    core.nft("-f", "-", script=script)
    saved = {"probe": config["probe"], "url": url, "rules": rules, "policy": policy}
    wire.atomic(state, cache.name, wire.encode(saved), shared=False)

# SPDX-License-Identifier: MIT
"""Local authorization for temporary Watchdog ingress holds."""

import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import mojatinysec_watchdog as watchdog

LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}")
MAX_TARGETS = 32
MAX_EXEMPTIONS = 128
MAX_DURATION = 300
MIN_DURATION = 5
LOCAL_COOLDOWN = 900
KERNEL_TABLE = ("inet", "mojatinysec_watchdog")
REQUEST_ID = re.compile(r"[a-f0-9]{32}")


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("the response policy requires a single numeric port")
    return value


@dataclass(frozen=True)
class Target:
    name: str
    ingress: str
    interface: str
    address: str
    protocol: str
    port: int
    bridge: str | None = None

    def report(self):
        return {key: value for key, value in asdict(self).items() if value is not None}


class Policy:
    def __init__(self, raw, interfaces, destinations, allow=(), port_policies=()):
        if not isinstance(raw, dict) or raw.keys() - {"snapshot"} != {"protected", "targets"}:
            raise ValueError("watchdog_response requires explicit protected ports and approved targets")
        path = raw.get("snapshot")
        if "snapshot" in raw and (not isinstance(path, str) or not Path(path).is_absolute()):
            raise ValueError("watchdog response snapshot must use an absolute path")
        self.snapshot = Path(path) if path is not None else None
        protected, rows = raw["protected"], raw["targets"]
        if (not isinstance(protected, dict) or protected.keys() - {"tcp", "udp"} or not protected.get("tcp")
                or any(not isinstance(ports, list) or len(ports) > 256 for ports in protected.values())):
            raise ValueError("watchdog_response requires explicit protected TCP management ports")
        ports = {protocol: {port(value) for value in values} for protocol, values in protected.items()}
        if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_TARGETS:
            raise ValueError(f"approve between one and {MAX_TARGETS} exact response targets")
        self.targets = {}
        self.exemptions = {}
        bindings = set()
        for row in rows:
            target = parse_target(row, interfaces, destinations)
            if target.port in ports.get(target.protocol, ()) or (target.protocol == "tcp" and target.port == 22):
                raise ValueError(f"response target {target.name} overlaps a protected port")
            binding = (target.ingress, target.interface, target.address, target.protocol, target.port, target.bridge)
            if target.name in self.targets or binding in bindings:
                raise ValueError("response targets must have distinct names and bindings")
            bindings.add(binding)
            self.targets[target.name] = target
            exemptions = set(allow)
            for entry in port_policies:
                if target.port in entry.ports[target.protocol]:
                    exemptions.update(entry.allow)
            family = ipaddress.ip_address(target.address).version
            matching = ipaddress.collapse_addresses(block for block in exemptions if block.version == family)
            self.exemptions[target.name] = tuple(str(block) for block in matching)
            if len(self.exemptions[target.name]) > MAX_EXEMPTIONS:
                raise ValueError(f"response target {target.name} exceeds the allowlist budget")
        policy = {"protected": {key: sorted(values) for key, values in ports.items()},
                  "targets": [self.targets[name].report() for name in sorted(self.targets)],
                  "exemptions": self.exemptions, "snapshot": path}
        self.revision = hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def authorize(self, name, revision, seconds):
        if revision != self.revision:
            raise ValueError("watchdog response policy revision is stale")
        if not isinstance(name, str) or name not in self.targets:
            raise ValueError("target is outside the local watchdog response policy")
        if type(seconds) is not int or not MIN_DURATION <= seconds <= MAX_DURATION:
            raise ValueError(f"hold duration must be between {MIN_DURATION} and {MAX_DURATION} seconds")
        return self.targets[name]


def parse_target(row, interfaces, destinations):
    fields = {"name", "ingress", "interface", "address", "protocol", "port"}
    if not isinstance(row, dict):
        raise ValueError("response target must be an object")
    if row.get("ingress") == "docker":
        fields.add("bridge")
    if row.keys() != fields:
        raise ValueError("response target requires an exact ingress interface, address, protocol and port")
    name, interface, ingress = row["name"], row["interface"], row["ingress"]
    bridge = row.get("bridge")
    if (not isinstance(name, str) or not LABEL.fullmatch(name) or not isinstance(interface, str)
            or not INTERFACE.fullmatch(interface) or interface not in interfaces
            or ingress not in ("host", "docker") or row["protocol"] not in ("tcp", "udp")):
        raise ValueError("response target is outside the configured ingress scope")
    if ingress == "docker" and (not isinstance(bridge, str) or not INTERFACE.fullmatch(bridge) or bridge == interface):
        raise ValueError("Docker response target requires one exact destination bridge")
    if not isinstance(row["address"], str) or "%" in row["address"]:
        raise ValueError("response target requires a literal unicast destination address")
    ip = ipaddress.ip_address(row["address"])
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or (destinations and ip not in destinations):
        raise ValueError("response address is outside the configured ingress destinations")
    return Target(name, ingress, interface, str(ip), row["protocol"], port(row["port"]), bridge)


def preview(policy, name, seconds, *, mode, trial):
    if policy is None or mode != "enforce":
        raise ValueError("temporary response requires an explicitly enabled local enforcement policy")
    if trial:
        raise ValueError("temporary response is unavailable during a policy trial")
    target = policy.authorize(name, policy.revision, seconds)
    return {"decision": "permitted_by_policy", "policy_revision": policy.revision,
            "target": target.report(), "seconds": seconds, "connections": "new", "kernel_effect": "not_checked"}


def hold_rules(target, seconds, exemptions=()):
    """Build the dedicated one-hold transaction used by the local gate."""
    if type(seconds) is not int or not 1 <= seconds <= MAX_DURATION:
        raise ValueError("invalid ingress hold duration")
    family = "ip" if ipaddress.ip_address(target.address).version == 4 else "ip6"
    scope = f"ct state new iifname {json.dumps(target.interface)}"
    transport = f"meta l4proto {target.protocol}"
    if target.ingress == "docker":
        hook = "forward"
        scope += (f" oifname {json.dumps(target.bridge)} ct direction original ct status dnat"
                  f" ct original {family} daddr {target.address} {transport} ct original proto-dst @held")
    else:
        hook = "input"
        scope += f" {family} daddr {target.address} {transport} th dport @held"
    table = " ".join(KERNEL_TABLE)
    exempt_rule = ""
    if exemptions:
        elements = ", ".join(exemptions)
        exempt_rule = f"add rule {table} ingress {family} saddr {{ {elements} }} return\n"
    return (
        f"add table {table}\n"
        f"delete table {table}\n"
        f"add table {table}\n"
        f"add chain {table} ingress {{ type filter hook {hook} priority -11; policy accept; }}\n"
        f"add set {table} held {{ type inet_service; flags timeout; size 1; }}\n"
        f"add element {table} held {{ {target.port} timeout {seconds}s }}\n"
        f"{exempt_rule}"
        f"add rule {table} ingress {scope} counter drop\n"
    )


def positive_evidence(policy, target, now):
    if policy.snapshot is None:
        raise ValueError("temporary response requires a local watchdog snapshot")
    snapshot = watchdog.read_summary(policy.snapshot)
    if not 0 <= now - snapshot["observed_at"] <= watchdog.SUMMARY_TTL:
        raise ValueError("temporary response evidence is stale")
    destination = ipaddress.ip_address(target.address)
    for entry in snapshot["findings"]:
        if (entry["finding"] != "unexpected" or not entry["current"] or entry["kind"] != target.ingress
                or entry["protocol"] != target.protocol or entry["port"] != target.port):
            continue
        bind, _, interface = entry["bind"].partition("%")
        address = ipaddress.ip_address(bind)
        source = "docker" if target.ingress == "docker" else f"host_ipv{address.version}"
        if (snapshot["sources"][source] == "complete" and (not interface or interface == target.interface)
                and (address == destination or (address.version == destination.version and address.is_unspecified))):
            return
    raise ValueError("target lacks a current confirmed local exposure finding")


class LocalGate:
    def __init__(self, path, nft, destinations):
        self.path = path
        self.nft = nft
        self.destinations = destinations

    def load(self):
        try:
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            with os.fdopen(os.open(self.path, flags), "rb") as file:
                info = os.fstat(file.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ValueError("watchdog response receipt must be a private operator-owned file")
                body = file.read(4097)
        except FileNotFoundError:
            return None
        if len(body) > 4096:
            raise ValueError("watchdog response receipt exceeds the size limit")
        try:
            receipt = json.loads(body)
            if (not isinstance(receipt, dict) or receipt.keys() != {
                    "id", "target", "port", "policy_revision", "seconds", "cooldown_until",
                    "expires_at", "deadline_ns", "boot", "state", "cooldown_ns"}
                    or not isinstance(receipt["id"], str) or not REQUEST_ID.fullmatch(receipt["id"])
                    or not isinstance(receipt["target"], str) or not isinstance(receipt["boot"], str)
                    or not isinstance(receipt["policy_revision"], str)
                    or type(receipt["seconds"]) is not int or type(receipt["cooldown_until"]) is not int
                    or type(receipt["expires_at"]) is not int or type(receipt["deadline_ns"]) is not int
                    or type(receipt["cooldown_ns"]) is not int
                    or receipt["state"] not in ("pending", "applied", "cancelled")):
                raise ValueError
            port(receipt["port"])
        except (ValueError, KeyError, TypeError, RecursionError) as error:
            raise ValueError("invalid watchdog response receipt") from error
        return receipt

    def active(self, receipt):
        return (receipt is not None and receipt["state"] != "cancelled"
                and receipt["boot"] == watchdog.BOOT_ID.read_text("ascii").strip()
                and receipt["deadline_ns"] > time.monotonic_ns())

    def status(self, receipt=None):
        receipt = self.load() if receipt is None else receipt
        if receipt is None:
            return {"state": "idle"}
        result = {key: receipt[key] for key in ("id", "target", "state", "expires_at", "policy_revision")}
        if receipt["state"] != "cancelled" and not self.active(receipt):
            result["state"] = "expired"
        elif receipt["state"] == "applied":
            try:
                self.kernel_element(receipt["port"])
            except (OSError, subprocess.SubprocessError):
                result["state"] = "unverified"
        return result

    def kernel_element(self, target_port):
        return self.nft("get", "element", *KERNEL_TABLE, "held", "{", str(target_port), "}", timeout=5)

    def hold(self, policy, name, revision, seconds, request_id, *, mode, trial):
        if mode != "enforce" or policy is None or trial:
            raise ValueError("temporary response requires local enforcement outside a trial")
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            raise ValueError("invalid watchdog response request ID")
        target = policy.authorize(name, revision, seconds)
        parent = self.path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise ValueError("watchdog response state must use a private operator directory")
        now = int(time.time())
        previous = self.load()
        if previous is not None:
            if previous["id"] == request_id:
                if (previous["target"], previous["policy_revision"], previous["seconds"]) != (name, revision, seconds):
                    raise ValueError("watchdog response request ID is bound to another decision")
                return self.status(previous)
            same_boot = previous["boot"] == watchdog.BOOT_ID.read_text("ascii").strip()
            cooling_down = (time.monotonic_ns() < previous["cooldown_ns"] if same_boot
                            else now < previous["cooldown_until"])
            if self.active(previous) or cooling_down:
                raise ValueError("local watchdog response budget is in effect")
        positive_evidence(policy, target, now)
        if ipaddress.ip_address(target.address) not in self.destinations(target.interface):
            raise ValueError("watchdog response destination is no longer on the approved ingress interface")

        now, start = int(time.time()), time.monotonic_ns()
        receipt = {"id": request_id, "target": name, "port": target.port, "policy_revision": revision,
                   "seconds": seconds, "expires_at": now + seconds, "cooldown_until": now + LOCAL_COOLDOWN,
                   "cooldown_ns": start + LOCAL_COOLDOWN * watchdog.SECOND_NS,
                   "boot": watchdog.BOOT_ID.read_text("ascii").strip(), "deadline_ns": start + seconds * watchdog.SECOND_NS,
                   "state": "pending"}
        watchdog.write_document(self.path, receipt)
        remaining = (receipt["deadline_ns"] - time.monotonic_ns()) // watchdog.SECOND_NS
        self.nft("-f", "-", script=hold_rules(target, remaining, policy.exemptions[name]), timeout=5)
        self.kernel_element(target.port)
        receipt["state"] = "applied"
        watchdog.write_document(self.path, receipt)
        return self.status(receipt)

    def cancel(self, request_id):
        receipt = self.load()
        if receipt is None or receipt["id"] != request_id:
            raise ValueError("unknown watchdog response request ID")
        if receipt["state"] != "cancelled" and receipt["boot"] == watchdog.BOOT_ID.read_text("ascii").strip():
            tables = json.loads(self.nft("-j", "list", "tables", timeout=5).stdout)["nftables"]
            if any(row.get("table", {}).get("family") == KERNEL_TABLE[0]
                   and row["table"].get("name") == KERNEL_TABLE[1] for row in tables):
                self.nft("delete", "table", *KERNEL_TABLE, timeout=5)
        receipt["state"] = "cancelled"
        watchdog.write_document(self.path, receipt)
        return self.status(receipt)

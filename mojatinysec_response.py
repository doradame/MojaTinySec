# SPDX-License-Identifier: MIT
"""Local authorization for temporary Watchdog ingress holds."""

import hashlib
import ipaddress
import json
import math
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
DIGEST = re.compile(r"[a-f0-9]{64}")
SIGNATURE = re.compile(r"[a-f0-9]{128}")
ACTION_CAPABILITY = "watchdog-actions-v1"
ACTION_FIELDS = ("action", "id", "probe", "target", "revision", "evidence", "issued_at", "expires_at")
RECEIPT_STATES = ("applied", "pending", "rejected", "failed", "expired", "cancelled", "unverified")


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
    allow_ip_ban: bool = False

    def report(self):
        return {key: value for key, value in asdict(self).items() if value is not None and value is not False}


class Policy:
    def __init__(self, raw, interfaces, destinations, allow=(), port_policies=()):
        if not isinstance(raw, dict) or raw.keys() - {"snapshot", "remote"} != {"protected", "targets"}:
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
        self.remote = parse_grant(raw["remote"], self.targets) if "remote" in raw else None
        if self.remote is not None and self.snapshot is None:
            raise ValueError("the remote watchdog grant requires a local watchdog snapshot")
        policy = {"protected": {key: sorted(values) for key, values in ports.items()},
                  "targets": [self.targets[name].report() for name in sorted(self.targets)],
                  "exemptions": self.exemptions, "snapshot": path, "remote": self.remote}
        self.revision = hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def authorize(self, name, revision, seconds):
        if revision != self.revision:
            raise ValueError("watchdog response policy revision is stale")
        if not isinstance(name, str) or name not in self.targets:
            raise ValueError("target is outside the local watchdog response policy")
        if type(seconds) is not int or not MIN_DURATION <= seconds <= MAX_DURATION:
            raise ValueError(f"hold duration must be between {MIN_DURATION} and {MAX_DURATION} seconds")
        return self.targets[name]


def parse_grant(raw, targets):
    if (not isinstance(raw, dict) or raw.keys() != {"probe", "key", "targets"}
            or not isinstance(raw["probe"], str) or not LABEL.fullmatch(raw["probe"])
            or not isinstance(raw["key"], str) or not DIGEST.fullmatch(raw["key"])
            or not isinstance(raw["targets"], list) or not 1 <= len(raw["targets"]) <= MAX_TARGETS
            or any(not isinstance(value, str) or value not in targets for value in raw["targets"])
            or len(set(raw["targets"])) != len(raw["targets"])):
        raise ValueError("a remote watchdog grant requires an enrolled probe, a pinned public key and approved targets")
    return {**raw, "targets": sorted(raw["targets"])}


def action_fields(raw, *, signed=True):
    fields = (*ACTION_FIELDS, "signature") if signed else ACTION_FIELDS
    if not isinstance(raw, dict) or raw.keys() != set(fields):
        raise ValueError("invalid signed watchdog action")
    patterns = {"id": REQUEST_ID, "probe": LABEL, "target": LABEL, "revision": DIGEST, "evidence": DIGEST}
    if signed:
        patterns["signature"] = SIGNATURE
    issued, expiry = raw["issued_at"], raw["expires_at"]
    if (raw["action"] != "hold_port" or any(not isinstance(raw[key], str) or not pattern.fullmatch(raw[key])
                                            for key, pattern in patterns.items())
            or type(issued) is not int or type(expiry) is not int or not 0 < issued < expiry <= 2**53 - 1
            or not MIN_DURATION <= expiry - issued <= MAX_DURATION):
        raise ValueError("invalid signed watchdog action")
    return {key: raw[key] for key in fields}


def action_message(action):
    return json.dumps([ACTION_CAPABILITY, *(action[key] for key in ACTION_FIELDS)], separators=(",", ":")).encode("ascii")


def sign_hold(signer, request_id, probe, target, revision, evidence, issued, seconds):
    action = action_fields({"action": "hold_port", "id": request_id, "probe": probe, "target": target,
                            "revision": revision, "evidence": evidence, "issued_at": issued,
                            "expires_at": issued + seconds}, signed=False)
    return {**action, "signature": signer.sign(action_message(action)).hex()}


def check_action_time(action, now):
    if not action["issued_at"] <= now < action["expires_at"]:
        raise ValueError("watchdog action is expired or ahead of the local clock")


def transport_receipt(raw):
    if (not isinstance(raw, dict) or raw.keys() != {"id", "state"} or not isinstance(raw["id"], str)
            or not REQUEST_ID.fullmatch(raw["id"]) or raw["state"] not in RECEIPT_STATES):
        raise ValueError("invalid watchdog action receipt")
    return {"id": raw["id"], "state": raw["state"]}


def read_approval(path):
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_PATH)
    try:
        parent = os.fstat(directory)
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        descriptor = os.open(path.name, flags, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(descriptor, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != parent.st_uid or (info.st_mode | parent.st_mode) & 0o022:
            raise ValueError("approval file requires a trusted owner and private write access")
        if info.st_mode & 0o037:
            raise ValueError("approval file requires mode 0640 or more restrictive permissions")
        content = file.read(2049)
    if len(content) > 2048:
        raise ValueError("watchdog approval file exceeds the size limit")
    return action_fields(json.loads(content))


def verify_action(policy, raw, now):
    action = action_fields(raw)
    grant = policy.remote if policy is not None else None
    if grant is None or action["probe"] != grant["probe"] or action["target"] not in grant["targets"]:
        raise ValueError("watchdog action is outside the local remote grant")
    check_action_time(action, now)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise ValueError("watchdog signature verification requires python3-cryptography") from None
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(grant["key"]))
    try:
        key.verify(bytes.fromhex(action["signature"]), action_message(action))
    except InvalidSignature:
        raise ValueError("watchdog action signature is invalid") from None
    return action


def parse_target(row, interfaces, destinations):
    fields = {"name", "ingress", "interface", "address", "protocol", "port"}
    if not isinstance(row, dict):
        raise ValueError("response target must be an object")
    if row.get("ingress") == "docker":
        fields.add("bridge")
    if row.keys() - {"allow_ip_ban"} != fields or type(row.get("allow_ip_ban", False)) is not bool:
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
    return Target(name, ingress, interface, str(ip), row["protocol"], port(row["port"]), bridge,
                  row.get("allow_ip_ban", False))


def preview(policy, name, seconds, *, mode, trial):
    if policy is None or mode != "enforce":
        raise ValueError("temporary response requires an explicitly enabled local enforcement policy")
    if trial:
        raise ValueError("temporary response is unavailable during a policy trial")
    target = policy.authorize(name, policy.revision, seconds)
    return {"decision": "permitted_by_policy", "policy_revision": policy.revision,
            "target": target.report(), "seconds": seconds, "connections": "new", "kernel_effect": "not_checked"}


def public_source(value, target, exemptions):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("the response needs one public source address")
    ip = ipaddress.ip_address(value)
    if (not ip.is_global or ip.is_multicast or ip.is_reserved
            or ip.version != ipaddress.ip_address(target.address).version):
        raise ValueError("the response needs one public source address in the destination family")
    if any(ip in ipaddress.ip_network(block) for block in exemptions):
        raise ValueError("the public source is exempt from local bans")
    return str(ip)


def hold_rules(target, seconds, exemptions=(), source_ip=None, *, remaining_ms=None):
    """Build the dedicated one-hold transaction used by the local gate."""
    if type(seconds) is not int or not 1 <= seconds <= MAX_DURATION:
        raise ValueError("invalid ingress hold duration")
    timeout = f"{seconds}s"
    if remaining_ms is not None:
        if type(remaining_ms) is not int or not 1 <= remaining_ms <= 1000*seconds:
            raise ValueError("invalid ingress hold timeout")
        timeout = f"{remaining_ms}ms"
    family = "ip" if ipaddress.ip_address(target.address).version == 4 else "ip6"
    scope = f"ct state new iifname {json.dumps(target.interface)}"
    transport = f"meta l4proto {target.protocol}"
    if target.protocol == "tcp":
        transport += " tcp flags & (fin | syn | rst | ack) == syn"
    if source_ip is None:
        set_type, element, port_match = "inet_service", target.port, "@held"
    else:
        set_type, element, port_match = f"ipv{ipaddress.ip_address(source_ip).version}_addr", source_ip, target.port
    if target.ingress == "docker":
        hook = "forward"
        scope += (f" oifname {json.dumps(target.bridge)} ct direction original ct status dnat"
                  f" ct original {family} daddr {target.address} {transport} ct original proto-dst {port_match}")
        if source_ip is not None:
            scope += f" ct original {family} saddr @held"
    else:
        hook = "input"
        scope += f" {family} daddr {target.address} {transport} th dport {port_match}"
        if source_ip is not None:
            scope += f" {family} saddr @held"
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
        f"add set {table} held {{ type {set_type}; flags timeout; size 1; }}\n"
        f"add element {table} held {{ {element} timeout {timeout} }}\n"
        f"{exempt_rule}"
        f"add rule {table} ingress {scope} counter drop\n"
    )


def positive_evidence(policy, target, now, approval):
    if policy.snapshot is None:
        raise ValueError("temporary response requires a local watchdog snapshot")
    snapshot = watchdog.read_summary(policy.snapshot, root_only=approval is not None)
    if not 0 <= now - snapshot["observed_at"] <= watchdog.SUMMARY_TTL:
        raise ValueError("temporary response evidence is stale")
    destination = ipaddress.ip_address(target.address)
    for item in watchdog.confirmed_exposures(snapshot):
        if (item.kind, item.protocol, item.port) != (target.ingress, target.protocol, target.port):
            continue
        bind, _, interface = item.bind.partition("%")
        address = ipaddress.ip_address(bind)
        if ((interface and interface != target.interface)
                or not (address == destination or (address.version == destination.version and address.is_unspecified))):
            continue
        if approval is not None:
            reference, _ = watchdog.exposure_evidence(approval["probe"], snapshot["desired_revision"], item)
            if reference != approval["evidence"]:
                continue
        return
    raise ValueError("target lacks a current confirmed local exposure finding")


class LocalGate:
    def __init__(self, path, nft, destinations, covered=None):
        self.path = path
        self.nft = nft
        self.destinations = destinations
        self.covered = covered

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
                    "expires_at", "deadline_ns", "boot", "state", "cooldown_ns", "authority", "remote_issued", "source_ip"}
                    or not isinstance(receipt["id"], str) or not REQUEST_ID.fullmatch(receipt["id"])
                    or not isinstance(receipt["target"], str) or not isinstance(receipt["boot"], str)
                    or not isinstance(receipt["policy_revision"], str)
                    or type(receipt["seconds"]) is not int or type(receipt["cooldown_until"]) is not int
                    or type(receipt["expires_at"]) is not int or type(receipt["deadline_ns"]) is not int
                    or type(receipt["cooldown_ns"]) is not int
                    or type(receipt["remote_issued"]) is not int or receipt["authority"] not in ("local", "fleet")
                    or receipt["state"] not in ("pending", "applied", "cancelled")):
                raise ValueError
            port(receipt["port"])
            source = receipt["source_ip"]
            if source is not None and (not isinstance(source, str) or str(ipaddress.ip_address(source)) != source):
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError) as error:
            raise ValueError("invalid watchdog response receipt") from error
        return receipt

    def active(self, receipt):
        return (receipt is not None and receipt["state"] != "cancelled"
                and receipt["boot"] == watchdog.BOOT_ID.read_text("ascii").strip()
                and receipt["deadline_ns"] > time.monotonic_ns())

    def status(self, receipt=None, *, verify_kernel=True):
        receipt = self.load() if receipt is None else receipt
        if receipt is None:
            return {"state": "idle"}
        result = {key: receipt[key] for key in ("id", "target", "state", "expires_at", "policy_revision", "authority")}
        if receipt["source_ip"] is not None:
            result["source_ip"] = receipt["source_ip"]
        if receipt["state"] != "cancelled" and not self.active(receipt):
            result["state"] = "expired"
        elif receipt["state"] == "applied" and verify_kernel:
            try:
                self.kernel_element(receipt["source_ip"] or receipt["port"])
            except (OSError, subprocess.SubprocessError):
                result["state"] = "unverified"
        return result

    def kernel_element(self, value):
        return self.nft("get", "element", *KERNEL_TABLE, "held", "{", str(value), "}", timeout=5)

    def hold_remote(self, policy, request, *, mode, trial):
        approval = verify_action(policy, request, int(time.time()))
        return self.hold(policy, approval["target"], approval["revision"], approval["expires_at"] - approval["issued_at"],
                         approval["id"], mode=mode, trial=trial, approval=approval)

    def hold(self, policy, name, revision, seconds, request_id, *, mode, trial, approval=None, source_ip=None):
        if mode != "enforce" or policy is None or trial:
            raise ValueError("temporary response requires local enforcement outside a trial")
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            raise ValueError("invalid watchdog response request ID")
        target = policy.authorize(name, revision, seconds)
        if source_ip is not None:
            if approval is not None or not target.allow_ip_ban:
                raise ValueError("an address ban requires explicit local approval for this target")
            source_ip = public_source(source_ip, target, policy.exemptions[name])
        parent = self.path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise ValueError("watchdog response state must use a private operator directory")
        now = int(time.time())
        previous = self.load()
        authority = "fleet" if approval is not None else "local"
        if previous is not None:
            if previous["id"] == request_id:
                if ((previous["target"], previous["policy_revision"], previous["seconds"], previous["authority"],
                     previous["source_ip"]) != (name, revision, seconds, authority, source_ip)
                        or approval is not None and previous["expires_at"] != approval["expires_at"]):
                    raise ValueError("watchdog response request ID is bound to another decision")
                return self.status(previous)
            same_boot = previous["boot"] == watchdog.BOOT_ID.read_text("ascii").strip()
            cooling_down = (time.monotonic_ns() < previous["cooldown_ns"] if same_boot
                            else now < previous["cooldown_until"])
            if self.active(previous) or cooling_down:
                raise ValueError("local watchdog response budget is in effect")
            if approval is not None and approval["issued_at"] <= previous["remote_issued"]:
                raise ValueError("watchdog action is older than a processed approval")
        if source_ip is None:
            positive_evidence(policy, target, now, approval)
        if ipaddress.ip_address(target.address) not in self.destinations(target.interface):
            raise ValueError("watchdog response destination is no longer on the approved ingress interface")
        if self.covered is not None and self.covered(target):
            raise ValueError("verified Publish Lock already protects this ingress path")

        now, start = time.time(), time.monotonic_ns()
        expiry = approval["expires_at"] if approval is not None else math.ceil(now) + seconds
        usable = min(seconds, expiry - now)
        if usable < 1:
            raise ValueError("watchdog action expires before enforcement")
        receipt = {"id": request_id, "target": name, "port": target.port, "policy_revision": revision,
                   "seconds": seconds, "expires_at": expiry, "cooldown_until": int(now) + LOCAL_COOLDOWN,
                   "cooldown_ns": start + LOCAL_COOLDOWN * watchdog.SECOND_NS,
                   "boot": watchdog.BOOT_ID.read_text("ascii").strip(),
                   "deadline_ns": start + int(usable * watchdog.SECOND_NS), "state": "pending",
                   "authority": authority, "source_ip": source_ip,
                   "remote_issued": approval["issued_at"] if approval is not None else previous["remote_issued"] if previous else 0}
        watchdog.write_document(self.path, receipt)
        remaining = (receipt["deadline_ns"] - time.monotonic_ns()) // 1_000_000
        if approval is not None:
            remaining = min(remaining, int((expiry-time.time())*1000))
        if remaining < 1000:
            # No kernel transaction has started. Restore the prior replay and cooldown state.
            if previous is None:
                self.path.unlink()
            else:
                watchdog.write_document(self.path, previous)
            raise ValueError("watchdog action expires before enforcement")
        script = hold_rules(target, seconds, policy.exemptions[name], source_ip, remaining_ms=remaining)
        try:
            self.nft("-f", "-", script=script, timeout=5)
        except (subprocess.CalledProcessError, FileNotFoundError, PermissionError):
            # A rejected atomic batch can be retried. Keep pending on uncertain completion (timeout).
            if previous is None:
                self.path.unlink()
            else:
                watchdog.write_document(self.path, previous)
            raise
        self.kernel_element(source_ip or target.port)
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

# SPDX-License-Identifier: MIT
"""Local validation, signing helpers and installed build identity."""

import hashlib
import ipaddress
import os
import stat
from contextlib import contextmanager
from pathlib import Path

STATE = Path("/var/lib/mojatinysec-fleet/fleet.sqlite3")
MAX_LEASES = 4096
MAX_SIGNALS = 64
SYNC_INTERVAL = 5
LIMITS = {
    "max_quarantines": (MAX_LEASES, 1, MAX_LEASES),
    "max_quarantine_ttl": (3600, 30, 3600),
    "max_quarantine_changes_per_minute": (MAX_LEASES, 1, MAX_LEASES),
    "max_continuous_quarantine": (86400, 30, 604800),
    "max_reportedip_ips": (200000, 1, 200000),
    "max_reportedip_changes": (20000, 1, 200000),
}
MAX_INVENTORY = 24

ROOT = Path(__file__).resolve().parent
PROFILE = ("coordinator" if (ROOT / "mojatinysec_coordinator.py").is_file() else
           "probe" if (ROOT / "mojatinysec_fleet.py").is_file() else "standalone")


def build_version():
    entry = ROOT / "mojatinysec.py"
    modules = ["common", "engine", "files", "http", "watchdog", "response", "pulse", "services"]
    if PROFILE != "standalone":
        modules.append("fleet")
        modules.extend(m for m in ("pq", "rules") if (ROOT / f"mojatinysec_{m}.py").is_file())
    if PROFILE == "coordinator":
        modules.extend(("coordinator", "console", "inspector", "shadow", "mcp", "integrations", "ipinfo", "access", "guide", "invites"))
    build = hashlib.sha256()
    for path in [entry if entry.is_file() else ROOT / "mojatinysec", *(ROOT / f"mojatinysec_{m}.py" for m in modules)]:
        build.update(hashlib.sha256(path.read_bytes()).digest())
    return "0.3.0-rc.3.dev+" + build.hexdigest()[:12]


VERSION = build_version()


def public_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected a public IPv4 or IPv6 address")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("expected a public IPv4 or IPv6 address") from None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError("expected a public IPv4 or IPv6 address")
    return str(ip)


def read_secret(path, limit=8192, *, systemd_credential=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        mode = info.st_mode
        # With DynamicUser, systemd may use a read ACL for the service and a 0440 mode.
        credential = (systemd_credential and stat.S_IMODE(mode) == 0o440
                      and info.st_uid in (0, os.geteuid())
                      and os.fstatvfs(file.fileno()).f_flag & os.ST_RDONLY)
        if info.st_uid not in (0, os.geteuid()):
            raise ValueError("Fleet Guard secret must belong to root or the service account")
        if not stat.S_ISREG(mode) or (mode & 0o077 and not credential):
            raise ValueError("Fleet Guard secrets require a regular file with mode 0600 or stricter")
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Fleet Guard secret file is too large")
    return data


@contextmanager
def new_secret_output(path):
    if path is None:
        yield None
        return
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(path.name, flags, 0o600, dir_fd=directory), "w", encoding="ascii") as output:
            def save(value):
                output.write(value + "\n")
                output.flush()
                os.fsync(output.fileno())
                os.fsync(directory)

            try:
                os.fchmod(output.fileno(), 0o600)
                yield save
            except BaseException:
                os.unlink(path.name, dir_fd=directory)
                raise
    finally:
        os.close(directory)


def ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        raise ValueError("signed Fleet votes require the python3-cryptography package on the probe") from None
    return Ed25519PrivateKey, Ed25519PublicKey


def generate_vote_key(path):
    private = ed25519()[0].generate()
    from cryptography.hazmat.primitives import serialization

    seed = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb") as file:
        file.write(seed)
        file.flush()
        os.fsync(file.fileno())
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

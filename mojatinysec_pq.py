# SPDX-License-Identifier: MIT
"""Optional ML-DSA-65 authentication for Fleet HTTPS. No network key discovery."""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import selectors
import sqlite3
import subprocess
import time
from functools import lru_cache
from pathlib import Path

from mojatinysec_common import new_secret_output, read_secret

HEADER = "X-MojaTinySec-PQ"
SKEW = 30
GROUP = "X25519MLKEM768"
SCHEMA = (
    "CREATE TABLE IF NOT EXISTS pq_status (probe TEXT PRIMARY KEY, verified INTEGER NOT NULL, sharing INTEGER)",
    "CREATE TABLE IF NOT EXISTS pq_peers (probe TEXT PRIMARY KEY, public_key BLOB NOT NULL UNIQUE)",
    "CREATE TABLE IF NOT EXISTS pq_receipts (probe TEXT, nonce TEXT, stamp INTEGER NOT NULL, PRIMARY KEY(probe,nonce))",
    "CREATE INDEX IF NOT EXISTS pq_stamps ON pq_receipts(stamp)",
)


def library():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        raise ValueError("ML-DSA-65 requires cryptography >= 51 and a supported provider") from None
    return mldsa


def private(path):
    return library().MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(read_secret(path, 128).strip(), validate=True))


def public(path):
    return library().MLDSA65PublicKey.from_public_bytes(base64.b64decode(read_secret(path, 4096).strip(), validate=True))


def generate(path):
    key = library().MLDSA65PrivateKey.generate()
    with new_secret_output(path) as save:
        with new_secret_output(Path(str(path) + ".pub")) as save_public:
            save(base64.b64encode(key.private_bytes_raw()).decode())
            save_public(base64.b64encode(key.public_key().public_bytes_raw()).decode())


def fingerprint(raw):
    return hashlib.sha256(raw).hexdigest()


def key_status(state, probe):
    """Only public identifiers leave the service account."""
    from mojatinysec_coordinator import database
    from mojatinysec_fleet import name

    manager = private(state.with_name("fleet-pq.key")).public_key().public_bytes_raw()
    with database(state) as db:
        name(probe)
        row = None
        if db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='pq_peers'").fetchone():
            row = db.execute("SELECT public_key FROM pq_peers WHERE probe=?", (probe,)).fetchone()
    return {"manager_sha256": fingerprint(manager), "probe_sha256": fingerprint(row[0]) if row else None}


def pin(state, probe, path, *, replace=None, expected=None):
    from mojatinysec_coordinator import database, ensure_history
    from mojatinysec_fleet import name

    key = public(path).public_bytes_raw()
    if expected is not None and expected != fingerprint(key):
        raise ValueError("candidate key does not match the confirmed fingerprint")
    manager = private(state.with_name("fleet-pq.key"))
    if manager.public_key().public_bytes_raw() == key:
        raise ValueError("the manager and probe must have distinct keys")
    with database(state) as db:
        db.execute("BEGIN IMMEDIATE")
        ensure_history(db)
        if not db.execute("SELECT 1 FROM probes WHERE name=? AND revoked=0 UNION ALL "
                          "SELECT 1 FROM invites WHERE name=? AND redeemed IS NULL AND expires>?",
                          (name(probe), probe, int(time.time()))).fetchone():
            raise ValueError("enroll the probe or create a live invitation before pinning")
        current = db.execute("SELECT public_key FROM pq_peers WHERE probe=?", (name(probe),)).fetchone()
        if replace is None:
            if current and current[0] == key:
                return
            if current:
                raise ValueError("an existing pin requires explicit rotation")
            db.execute("INSERT INTO pq_peers VALUES (?,?)", (probe, key))
        else:
            if not current or replace != fingerprint(current[0]) or key == current[0] or expected is None:
                raise ValueError("rotation requires the current fingerprint and a different confirmed key")
            db.execute("UPDATE pq_peers SET public_key=? WHERE probe=?", (key, probe))
            db.execute("DELETE FROM pq_status WHERE probe=?", (probe,))
            db.execute("DELETE FROM rule_inventory WHERE probe=?", (probe,))


def sign(key, direction, context, content):
    signature = key.sign(context + b"\n" + content, context=b"MojaTinySec/Fleet/1/" + direction)
    return base64.b64encode(signature).decode("ascii")


def verify(key, direction, context, content, signature):
    from cryptography.exceptions import InvalidSignature

    try:
        key.verify(base64.b64decode(signature, validate=True), context + b"\n" + content,
                   context=b"MojaTinySec/Fleet/1/" + direction)
    except (InvalidSignature, ValueError, TypeError):
        raise ValueError("invalid ML-DSA-65 signature") from None


def binding(origin, path, digest, stamp, nonce):
    return f"POST\n{origin}\n{path}\n{digest}\n{stamp}\n{nonce}".encode("ascii")


@lru_cache(maxsize=1)
def manager_key(path, version):
    return private(path)


def authenticate(db, probe, path, digest, headers, body, now, state):
    """Pinning is per identity and persists across revocation. Never learn a key from the wire."""
    row = db.execute("SELECT public_key FROM pq_peers WHERE probe=?", (probe,)).fetchone()
    if row is None:
        if headers:
            raise ValueError("unregistered signing key")
        return None
    if len(headers) != 1 or not re.fullmatch(r"[0-9]{10}\.[a-f0-9]{48}\.[A-Za-z0-9+/=]{4400,4500}", headers[0]):
        raise ValueError("missing or malformed signature")
    stamp, nonce, signature = headers[0].split(".")
    if abs(now - int(stamp)) > SKEW:
        raise ValueError("stale signed request")
    origin = db.execute("SELECT url FROM metadata").fetchone()[0]
    context = binding(origin, path, digest, stamp, nonce)
    verify(library().MLDSA65PublicKey.from_public_bytes(row[0]), b"request", context, body, signature)
    path = state.with_name("fleet-pq.key")
    info = path.lstat()
    signer = manager_key(path, (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns))
    db.execute("DELETE FROM pq_receipts WHERE stamp<?", (now - SKEW,))
    if db.execute("INSERT OR IGNORE INTO pq_receipts VALUES (?,?,?)", (probe, nonce, int(stamp))).rowcount != 1:
        raise ValueError("replayed signed request")
    return signer, context + b"\n" + hashlib.sha256(body).digest()


class SignedReplyError(ValueError):
    """No authenticated success response. Do not retry with weaker settings."""


class Credential:
    """Keep signing material out of serialized credentials, HTTP headers and command lines."""

    def __init__(self, token, profile):
        self.token = token
        if not isinstance(profile, str) or not Path(profile).is_absolute():
            raise ValueError("expected absolute PQ profile path")
        config = json.loads(read_secret(profile))
        if (not isinstance(config, dict) or set(config) != {"private_key", "manager_public_key"}
                or any(not isinstance(p, str) or not Path(p).is_absolute() for p in config.values())):
            raise ValueError("invalid PQ profile")
        require_backend()
        self.signer = private(config["private_key"])
        self.manager = public(config["manager_public_key"])
        if self.signer.public_key().public_bytes_raw() == self.manager.public_bytes_raw():
            raise ValueError("the manager and probe must have distinct keys")

    def exchange(self, origin, path, payload, timeout, limit, *, ca=None):
        body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("ascii")
        stamp = str(int(time.time()))
        nonce = secrets.token_hex(24)
        context = binding(origin, path, fingerprint(self.token.encode("ascii")), stamp, nonce)
        signature = sign(self.signer, b"request", context, body)
        headers = f"Content-Type: application/json\nExpect:\n{HEADER}: {stamp}.{nonce}.{signature}\n"
        if path == "/v1/sync":
            headers += f"Authorization: Bearer {self.token}\n"
        try:
            raw = transport(origin + path, headers.encode("ascii"), body, timeout, limit, ca)
        except subprocess.TimeoutExpired:
            raise TimeoutError("Fleet signed transport timed out") from None
        head, sep, content = raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        rejected = re.match(br"HTTP/1[.][01] 400 ", lines[0])
        if not sep or not (rejected or re.match(br"HTTP/1[.][01] 200 ", lines[0])) or len(content) > limit:
            raise SignedReplyError("Fleet signed exchange failed")
        signatures = [v.strip() for line in lines[1:] for k, _, v in [line.partition(b":")]
                      if k.lower() == HEADER.lower().encode()]
        if len(signatures) != 1:
            raise ValueError("missing or ambiguous Fleet signature")
        direction = b"response-400" if rejected else b"response"
        verify(self.manager, direction, context + b"\n" + hashlib.sha256(body).digest(), content, signatures[0])
        if rejected:
            from mojatinysec_fleet import RequestRejected

            raise RequestRejected(400)
        return json.loads(content)


@lru_cache(maxsize=1)
def require_backend():
    try:
        result = subprocess.run(["/usr/bin/curl", "-q", "--version"], env={"LC_ALL": "C"},
                                capture_output=True, check=True, timeout=3)
    except subprocess.SubprocessError:
        raise ValueError("Fleet PQ cannot verify curl backend") from None
    version = re.search(rb" OpenSSL/(\d+)\.(\d+)", result.stdout.partition(b"\n")[0])
    if not version or (int(version[1]), int(version[2])) < (3, 5):
        raise ValueError("Fleet PQ requires curl with OpenSSL 3.5 or later")


def transport(url, headers, body, timeout, limit, ca):
    require_backend()
    # libcurl with the OpenSSL backend. Refuse redirects, implicit configuration and proxies.
    command = ["/usr/bin/curl", "-q", "--silent", "--globoff", "--http1.1", "--proto", "=https", "--noproxy", "*",
               "--tlsv1.3", "--tls-max", "1.3", "--curves", GROUP, "--max-time", str(timeout),
               "--include", "--max-filesize", str(limit), "--data-binary", "@-"]
    if ca:
        command.extend(["--cacert", str(ca)])
    with os.fdopen(os.memfd_create("fleet-headers"), "w+b") as file:
        file.write(headers)
        file.seek(0)
        command += ["--header", f"@/proc/self/fd/{file.fileno()}", "--url", url]
        with os.fdopen(os.memfd_create("fleet-body"), "w+b") as data:
            data.write(body)
            data.seek(0)
            return bounded_output(command, data, file.fileno(), limit + 16384, timeout + 1)


def bounded_output(command, data, header_fd, maximum, timeout):
    deadline = time.monotonic() + timeout
    output = bytearray()
    with subprocess.Popen(command, stdin=data, pass_fds=(header_fd,), stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={"LC_ALL": "C"}) as proc, selectors.DefaultSelector() as ready:
        try:
            ready.register(proc.stdout, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not ready.select(left):
                    raise TimeoutError("Fleet signed transport timed out")
                chunk = os.read(proc.stdout.fileno(), min(65536, maximum + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > maximum:
                    raise OSError("Fleet signed response too large")
            if proc.wait(timeout=max(0, deadline - time.monotonic())):
                raise OSError(f"Fleet hybrid TLS transport unavailable ({proc.returncode})")
        finally:
            if proc.poll() is None:
                proc.kill()
    return bytes(output)


def preflight(profile):
    """Validate the actual interpreter, TLS backend and key files without contacting Fleet."""
    client = Credential(None, str(profile))
    return {"manager_sha256": fingerprint(client.manager.public_bytes_raw()),
            "probe_sha256": fingerprint(client.signer.public_key().public_bytes_raw()),
            "required_group": GROUP}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("generate").add_argument("key", type=Path)
    commands.add_parser("check").add_argument("profile", type=Path)
    commands.add_parser("fingerprint").add_argument("public_key", type=Path)
    for action in ("status", "require", "rotate"):
        command = commands.add_parser(action)
        command.add_argument("state", type=Path)
        command.add_argument("probe")
        if action != "status":
            command.add_argument("public_key", type=Path)
            command.add_argument("--expected", required=action == "rotate", help="confirmed new SHA-256 fingerprint")
        if action == "rotate":
            command.add_argument("--current", required=True, help="confirmed current SHA-256 fingerprint")
    args = parser.parse_args()
    try:
        if args.action == "generate":
            generate(args.key)
        elif args.action == "check":
            print(json.dumps(preflight(args.profile)))
        elif args.action == "fingerprint":
            print(fingerprint(public(args.public_key).public_bytes_raw()))
        else:
            if args.action != "status":
                pin(args.state, args.probe, args.public_key, replace=getattr(args, "current", None), expected=args.expected)
            print(json.dumps(key_status(args.state, args.probe)))
    except sqlite3.IntegrityError:
        parser.error("this key is already assigned to another identity")
    except (OSError, sqlite3.Error, ValueError, RecursionError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

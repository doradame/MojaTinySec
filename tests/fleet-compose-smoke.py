#!/usr/bin/env python3
"""Verify the bundled SSO profile using images already loaded in Docker."""

import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mojatinysec_fleet import decode_invite


def smoke(images, work):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    fleet = "fleet.example.test"
    portal = "login.fleet.example.test"
    fleet_url = f"https://{fleet}:{port}"
    portal_url = f"https://{portal}:{port}"
    tls, state, auth_state, auth_private = (work / name for name in ("tls", "fleet", "auth", "private"))
    for path in (tls, state, auth_state, auth_private):
        path.mkdir(mode=0o700)

    cert = tls / "fullchain.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={fleet}", "-addext", f"subjectAltName=DNS:{fleet},DNS:{portal}",
        "-keyout", str(tls / "privkey.pem"), "-out", str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client_ca = work / "ca.pem"
    shutil.copyfile(cert, client_ca)
    for name in ("session-secret", "storage-key", "resend-key"):
        (auth_private / name).write_text(secrets.token_hex(32) + "\n")
    # This fixture only checks an anonymous browser and the token-authenticated probe.
    (auth_private / "users.yml").write_text(json.dumps({
        "users": {"fixture": {
            "displayname": "Fixture", "email": "fixture@example.test",
            "password": "$argon2id$v=19$m=65536,t=3,p=4$Zml4dHVyZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "groups": ["fleet-admins"],
        }},
    }))
    subprocess.run(["sudo", "-n", "chown", "10001:10001", str(tls), str(tls / "privkey.pem"), str(state)], check=True)
    subprocess.run(["sudo", "-n", "chown", "-R", "10003:10003", str(auth_private), str(auth_state)], check=True)

    override = work / "images.json"
    override.write_text(json.dumps({"services": {
        service: {"image": f"{images}-{service}:latest"}
        for service in ("gateway", "authelia", "coordinator")
    }}))
    env = {
        **os.environ,
        "FLEET_FQDN": fleet, "FLEET_AUTH_FQDN": portal, "FLEET_COOKIE_DOMAIN": fleet,
        "FLEET_MAIL_FROM": "fixture@example.test", "FLEET_BIND_IP": "127.0.0.1",
        "FLEET_HTTPS_PORT": str(port), "FLEET_CERT_DIR": str(tls), "FLEET_STATE_DIR": str(state),
        "FLEET_AUTH_STATE_DIR": str(auth_state), "FLEET_AUTH_SECRET_DIR": str(auth_private),
        "FLEET_REPORTEDIP": "0",
    }

    def compose(*args, capture=False, check=True):
        return subprocess.run([
            "docker", "compose", "-p", work.name.lower(), "-f", "fleet.sso.compose.yml", "-f", str(override), *args,
        ], check=check, env=env, text=True, stdout=subprocess.PIPE if capture else None).stdout

    def request(host, path, *, body=None, token=None):
        command = [
            "curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", "12",
            "--cacert", str(client_ca), "--resolve", f"{host}:{port}:127.0.0.1",
            "--dump-header", "-", "--output", str(work / "response"), f"https://{host}:{port}{path}",
        ]
        if body is not None:
            command += ["--header", "Content-Type: application/json", "--data-binary", "@-"]
        if token:
            header = work / "probe-header"
            header.write_text(f"Authorization: Bearer {token}\n")
            command += ["--header", f"@{header}"]
        response = subprocess.run(command, input=json.dumps(body), check=True, capture_output=True, text=True).stdout
        return int(response.splitlines()[0].split()[1]), response

    try:
        compose("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "90", "authelia")
        auth_id = compose("ps", "-q", "authelia", capture=True).strip()
        read_only = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.HostConfig.ReadonlyRootfs}}", auth_id], text=True,
        ).strip()
        if read_only != "true":
            raise RuntimeError("Authelia started with a writable root filesystem")
        compose("up", "-d", "--no-build", "--pull", "never", "gateway")
        compose("run", "-T", "--rm", "--pull", "never", "--no-deps", "coordinator", "init")
        compose("up", "-d", "--no-build", "--pull", "never", "coordinator")
        deadline = time.monotonic() + 30
        while True:
            try:
                status, headers = request(fleet, "/")
                if status == 302 and f"location: {portal_url}/" in headers.lower():
                    break
            except subprocess.CalledProcessError:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("The dashboard did not redirect to Authelia")
            time.sleep(0.5)
        if request(portal, "/")[0] != 200:
            raise RuntimeError("The Authelia login page did not load")
        code = compose("run", "-T", "--rm", "--pull", "never", "--no-deps", "coordinator", "invite", "fixture", capture=True)
        url, invite = decode_invite(code.splitlines()[-1])
        if url != fleet_url:
            raise RuntimeError("The invitation advertised an unexpected URL")
        credential = secrets.token_urlsafe(32)
        if request(fleet, "/v1/join", body={"invite": invite, "token": credential})[0] != 200:
            raise RuntimeError("The probe could not enroll through the gateway")
        compose("stop", "authelia")
        if request(fleet, "/")[0] != 502:
            raise RuntimeError("The gateway did not deny dashboard access during the Authelia outage")
        payload = {"signals": [], "feed_version": None, "mode": "observe", "applied": 0}
        if request(fleet, "/v1/sync", body=payload, token=credential)[0] != 200:
            raise RuntimeError("The enrolled probe could not sync during the Authelia outage")
        print("Authelia health and login, Fleet enrollment, and probe sync during SSO outage passed.")
    except Exception:
        compose("logs", "--tail", "30", check=False)
        raise
    finally:
        compose("down", check=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 tests/fleet-compose-smoke.py IMAGE_PROJECT")
    with tempfile.TemporaryDirectory(prefix="mojatinysec-smoke-") as directory:
        try:
            smoke(sys.argv[1], Path(directory))
        finally:
            subprocess.run(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", directory], check=True)

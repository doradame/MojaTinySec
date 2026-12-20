#!/usr/bin/env python3
"""Verify the bundled SSO profile using images already loaded in Docker."""

import base64
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.parser import Parser
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mojatinysec_fleet import PROBE_REQUEST_TIMEOUT, decode_invite, identity, signal_receipt


def smoke(images, work):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    fleet = "fleet.example.test"
    portal = "login.fleet.example.test"
    fleet_url = f"https://{fleet}:{port}"
    portal_url = f"https://{portal}:{port}"
    tls, state, auth_state, auth_private = (work / name for name in ("tls", "fleet", "auth", "private"))
    smtp = work / "smtp"
    for path in (tls, state, auth_state, auth_private, smtp):
        path.mkdir(mode=0o700)
    local_images = {service: f"{images}-{service}:latest" for service in ("gateway", "authelia", "coordinator")}
    subprocess.run(["docker", "image", "inspect", *local_images.values()],
                   check=True, stdout=subprocess.DEVNULL, timeout=10)

    subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--pull", "never",
                    f"{images}-invitations:latest", "--check"], check=True, timeout=30)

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
    shutil.copyfile(auth_private / "resend-key", smtp / "password")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-keyout", str(smtp / "key.pem"), "-out", str(smtp / "cert.pem"),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    auth_certificates = work / "auth-certificates"
    auth_certificates.mkdir()
    shutil.copyfile(smtp / "cert.pem", auth_certificates / "fixture.pem")
    auth_config = work / "authelia.yml"
    template = Path("examples/fleet-sso/authelia.yml").read_text()
    if template.count("smtp.resend.com") != 2 or "submissions://smtp.resend.com:465" not in template:
        raise RuntimeError("The Authelia SMTP configuration changed and the fixture needs review")
    fixture_config = template.replace("smtp.resend.com:465", "localhost:8465").replace("smtp.resend.com", "localhost")
    auth_config.write_text("certificates_directory: /fixture-ca\n" + fixture_config)
    credentials = subprocess.check_output([
        "docker", "run", "--rm", "--pull", "never", "--network", "none", "--entrypoint", "/app/authelia",
        local_images["authelia"],
        "crypto", "hash", "generate", "argon2", "--random", "--random.length", "24", "--random.charset", "alphanumeric",
    ], text=True, timeout=30)
    fixture_credentials = dict(line.split(": ", 1) for line in credentials.splitlines() if ": " in line)
    (auth_private / "users.yml").write_text(json.dumps({
        "users": {"fixture": {
            "displayname": "Fixture", "email": "fixture@example.test",
            "password": fixture_credentials["Digest"],
            "groups": ["fleet-admins"],
        }},
    }))
    subprocess.run(["sudo", "-n", "chown", "10001:10001", str(tls), str(tls / "privkey.pem"), str(state)], check=True)
    subprocess.run(["sudo", "-n", "chown", "-R", "10001:10001", str(smtp)], check=True)
    subprocess.run(["sudo", "-n", "chown", "-R", "10003:10003", str(auth_private), str(auth_state)], check=True)

    override = work / "images.json"
    services = {
        service: {"image": image, "pull_policy": "never"} for service, image in local_images.items()
    }
    services["authelia"]["volumes"] = [
        f"{auth_config}:/config/configuration.yml:ro", f"{auth_certificates}:/fixture-ca:ro",
    ]
    services["smtp"] = {
        "image": local_images["coordinator"], "pull_policy": "never",
        "entrypoint": ["python3", "/fixture.py"], "network_mode": "service:authelia",
        "read_only": True, "cap_drop": ["ALL"],
        "volumes": [f"{Path(__file__).with_name('fleet-smtp-fixture.py').resolve()}:/fixture.py:ro", f"{smtp}:/smtp"],
        "healthcheck": {
            "test": ["CMD-SHELL", "test -f /smtp/ready"],
            "interval": "2s", "timeout": "5s", "retries": 15,
        },
    }
    override.write_text(json.dumps({"services": services}))
    env = {
        **os.environ,
        "FLEET_FQDN": fleet, "FLEET_AUTH_FQDN": portal, "FLEET_COOKIE_DOMAIN": fleet,
        "FLEET_MAIL_FROM": "fleet-verify@example.test", "FLEET_BIND_IP": "127.0.0.1",
        "FLEET_HTTPS_PORT": str(port), "FLEET_CERT_DIR": str(tls), "FLEET_STATE_DIR": str(state),
        "FLEET_AUTH_STATE_DIR": str(auth_state), "FLEET_AUTH_SECRET_DIR": str(auth_private),
        "FLEET_REPORTEDIP": "0", "FLEET_DASHBOARD_OPERATORS": "fixture",
        "FLEET_INTEGRATION_ADMINS": "fixture", "FLEET_REMEMBER_30D": "1", "FLEET_GRAYLOG_TARGETS": "",
    }

    def compose(*args, capture=False, check=True):
        return subprocess.run([
            "docker", "compose", "-p", work.name.lower(), "-f", "fleet.sso.compose.yml", "-f", str(override), *args,
        ], check=check, env=env, text=True, stdout=subprocess.PIPE if capture else None).stdout

    cookies = work / "browser-cookies"

    def request(host, path, *, method=None, body=None, form=None, auth_header=None, session=False, save_session=False, timeout=12):
        command = [
            "curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", str(timeout),
            "--cacert", str(client_ca), "--resolve", f"{host}:{port}:127.0.0.1",
            "--include", f"https://{host}:{port}{path}",
        ]
        if body is not None:
            command += ["--header", "Content-Type: application/json", "--data-binary", "@-"]
        if form is not None:
            command += ["--header", "Content-Type: application/x-www-form-urlencoded", "--header", f"Origin: {fleet_url}",
                        "--data-binary", "@-"]
        if method:
            command += ["--request", method]
        if auth_header is not None:
            command += ["--header", f"@{auth_header}"]
        if session:
            command += ["--cookie", str(cookies)]
        if save_session:
            command += ["--cookie-jar", str(cookies)]
        response = subprocess.run(command, input=urlencode(form) if form is not None else json.dumps(body), check=True, capture_output=True, text=True).stdout
        headers, _, content = response.partition("\n\n")
        return int(headers.splitlines()[0].split()[1]), headers, content

    def dashboard_status(expected, *, session=False):
        status, headers, content = request(fleet, "/", session=session)
        return (status == expected and (expected != 302 or f"location: {portal_url}/" in headers.lower())
                and (expected != 200 or "Fleet Guard" in content))

    def password_sign_in(remember=False):
        cookies.unlink(missing_ok=True)
        cookies.touch(mode=0o600)
        status, _, content = request(portal, "/api/firstfactor", body={
            "username": "fixture", "password": fixture_credentials["Random Password"],
            "targetURL": fleet_url + "/", "keepMeLoggedIn": remember,
        }, session=True, save_session=True)
        if status != 200 or json.loads(content).get("status") != "OK" or not dashboard_status(302, session=True):
            raise RuntimeError("The password did not establish a session requiring a second factor")

    def totp(key, previous_counter=None):
        now = time.time()
        next_slot = (previous_counter + 1) * 30 + 1 if previous_counter is not None else now
        if now % 30 >= 27:
            next_slot = max(next_slot, (int(now) // 30 + 1) * 30 + 1)
        time.sleep(max(0, next_slot - now))
        counter = int(time.time()) // 30
        digest = hmac.digest(key, counter.to_bytes(8, "big"), "sha1")
        offset = digest[-1] & 15
        otp = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1000000
        return f"{otp:06d}", counter

    def sign_in(key, previous_counter, remember=False):
        password_sign_in(remember)
        otp, counter = totp(key, previous_counter)
        status, _, content = request(portal, "/api/secondfactor/totp", body={
            "token": otp, "targetURL": fleet_url + "/",
        }, session=True, save_session=True)
        if status != 200 or json.loads(content).get("status") != "OK":
            raise RuntimeError("The dashboard fixture could not complete its second factor")
        if remember:
            expiry = next(int(fields[4]) for line in cookies.read_text().splitlines()
                          if len(fields := line.split("\t")) == 7 and fields[5] == "fleet_admin_session")
            if abs(expiry - time.time() - 30 * 86400) > 120:
                raise RuntimeError("The remembered session did not receive a 30-day cookie")
        return counter

    def register_totp():
        password_sign_in()
        elevation = "/api/user/session/elevation"
        registration = "/api/secondfactor/totp/register"

        def verify(path, method, body, stage):
            status, _, content = request(portal, path, method=method, body=body, session=True, save_session=True)
            if status != 200 or json.loads(content).get("status") != "OK":
                raise RuntimeError(f"Authelia failed {stage} (HTTP {status})")
            return json.loads(content).get("data")

        verify(elevation, "POST", None, "to send the verification email")
        delivery = compose("exec", "-T", "smtp", "cat", "/smtp/received.eml", capture=True)
        message = Parser(policy=policy.default).parsestr(delivery)
        if message["Subject"] != "[Fleet Guard] Confirm your identity":
            raise RuntimeError("Unexpected verification email subject")
        plain = message.get_body(preferencelist=("plain",))
        code = re.search(r"(?m)^[A-Z0-9]{6,20}$", plain.get_content()) if plain else None
        if code is None:
            raise RuntimeError("No confirmation code in the verification email")
        verify(elevation, "PUT", {"otc": code[0]}, "to verify the emailed code")
        device = verify(registration, "PUT", {"algorithm": "SHA1", "length": 6, "period": 30},
                        "to generate the TOTP configuration")
        seed = parse_qs(urlsplit(device["otpauth_url"]).query)["secret"][0]
        key = base64.b32decode(seed + "=" * (-len(seed) % 8))
        otp, counter = totp(key)
        verify(registration, "POST", {"token": otp}, "to register the TOTP device")
        print("Authelia completed TOTP enrollment with a code delivered over authenticated SMTP TLS", flush=True)
        return key, counter

    probes = []
    build = identity()

    def enroll(name, modern):
        filename = f"{name}.invite"
        path = str(state / filename)
        output = compose("exec", "-T", "coordinator", "python3", "mojatinysec.py", "fleet", "invite", name,
                         "--output-file", f"/var/lib/mojatinysec-fleet/{filename}", capture=True)
        mode = subprocess.check_output(["sudo", "-n", "stat", "-c", "%a", path], text=True, timeout=10).strip()
        invitation = subprocess.check_output(["sudo", "-n", "cat", "--", path], text=True, timeout=10).strip()
        if mode != "600" or invitation in output:
            raise RuntimeError("The invitation was not delivered privately")
        url, invite = decode_invite(invitation)
        if url != fleet_url:
            raise RuntimeError("The invitation advertised an unexpected URL")
        token = secrets.token_urlsafe(32)
        status, _, content = request(fleet, "/v1/join", body={"invite": invite, "token": token})
        if status != 200 or json.loads(content) != {"probe": name}:
            raise RuntimeError(f"{name} could not enroll through the gateway")
        subprocess.run(["sudo", "-n", "rm", "--", path], check=True, timeout=10)
        header = work / f"{name}.header"
        header.touch(mode=0o600)
        header.write_text(f"Authorization: Bearer {token}\n")
        probes.append((name, header, modern))

    def sync_round(phase, expected_dashboard):
        def sync_probe(probe):
            name, header, modern = probe
            payload = {"signals": [], "feed_version": None, "mode": "observe", "applied": 0}
            if modern:
                payload["probe_info"] = {"identity": build, "inventory": {
                    "policy_mode": "observe", "trial": False,
                    "sources": [{"name": "fixture", "format": "json", "ingress": "direct"}], "source_count": 1,
                    "local_rules": ["fixture"], "local_rule_count": 1, "vote_rules": ["fixture"], "vote_rule_count": 1,
                    "reportedip": False, "http_guard_sources": 0,
                }}
                payload["quorum_proof"] = True
                if name == "current-1":
                    payload["signals"] = [{"ip": "8.8.8.8", "rule": "fixture", "stamp": int(time.time())}]
            started = time.monotonic()
            status, _, content = request(fleet, "/v1/sync", body=payload, auth_header=header,
                                         timeout=PROBE_REQUEST_TIMEOUT)
            elapsed = time.monotonic() - started
            if status != 200:
                raise RuntimeError(f"{name} received HTTP {status} during {phase}")
            answer = json.loads(content)
            if answer.get("coordinator") != build or answer.get("leases") != []:
                raise RuntimeError(f"{name} received an unexpected snapshot during {phase}")
            if modern and (answer.get("quorum_proof") is not True
                           or answer.get("signal_ack") != signal_receipt(payload["signals"])):
                raise RuntimeError(f"{name} received an unexpected sync receipt during {phase}")
            return elapsed

        with ThreadPoolExecutor(max_workers=len(probes) + 1) as clients:
            dashboard = clients.submit(dashboard_status, expected_dashboard, session=True)
            longest = max(clients.map(sync_probe, probes))
            if not dashboard.result():
                raise RuntimeError(f"Unexpected dashboard response during {phase}")
        if longest >= PROBE_REQUEST_TIMEOUT:
            raise RuntimeError(f"A probe took {longest:.2f}s during {phase} and exceeded the {PROBE_REQUEST_TIMEOUT}s budget")
        print(f"{phase}: {len(probes)} probe syncs succeeded, slowest {longest:.3f}s.", flush=True)

    try:
        compose("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "90", "authelia", "smtp")
        auth_id = compose("ps", "-q", "authelia", capture=True).strip()
        read_only = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.HostConfig.ReadonlyRootfs}}", auth_id], text=True,
        ).strip()
        if read_only != "true":
            raise RuntimeError("Authelia started with a writable root filesystem")
        compose("up", "-d", "--no-build", "--pull", "never", "gateway")
        compose("run", "-T", "--rm", "--no-deps", "coordinator", "init")
        compose("up", "-d", "--no-build", "--pull", "never", "coordinator")
        deadline = time.monotonic() + 30
        while True:
            try:
                if dashboard_status(302):
                    break
            except subprocess.CalledProcessError:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("The dashboard did not redirect to Authelia")
            time.sleep(0.5)
        status, _, page = request(portal, "/")
        if status != 200 or 'name="application-name" content="MojaTinySec Fleet Guard"' not in page:
            raise RuntimeError("The Fleet Guard branded Authelia page did not load")
        styles = re.findall(r'href="([^"]*static/css/[^"]+\.css)"', page)
        css = "\n".join(request(portal, "/" + path.lstrip("./"))[2] for path in styles)
        if ".fleet-portal" not in css or ".fleet-languages" not in css:
            raise RuntimeError("The Fleet Guard portal stylesheet did not load")
        key, registration_counter = register_totp()
        compose("stop", "smtp")
        previous_counter = sign_in(key, registration_counter)
        for number in range(1, 6):
            enroll(f"legacy-{number}", modern=False)
            enroll(f"current-{number}", modern=True)
        sync_round("Authelia healthy", 200)
        compose("stop", "authelia")
        sync_round("Authelia stopped", 502)
        compose("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "90", "authelia")
        sign_in(key, previous_counter, remember=True)
        recovered_at = int(time.time())
        sync_round("Authelia recovered", 200)
        status, headers, page = request(fleet, "/?lang=it&refresh=30", session=True)
        if status != 200 or 'data-seconds="30"' not in page or "script-src 'sha256-" not in headers:
            raise RuntimeError("The timed dashboard did not load with its script policy")
        status, _, page = request(fleet, "/?view=integrations&lang=en", session=True)
        if status != 200 or "<script>" in page or "Save integrations" not in page:
            raise RuntimeError("The authenticated integration settings did not load")
        # Exercise the actual gateway identity and CSRF checks with a disposable operator.
        for language, action, heading in (("it", "pause", "Sonde online"), ("en", "resume", "Online probes")):
            status, _, page = request(fleet, f"/?lang={language}&probe=legacy-1", session=True)
            if status != 200 or heading not in page:
                raise RuntimeError("The localized dashboard did not load")
            for stage in ("review", "apply"):
                forms = re.findall("<form class=action.*?</form>", page)
                fields = [dict(re.findall('name="([^"]+)" value="([^"]*)"', item)) for item in forms]
                form = next(f for f in fields if f["action"] == action and f["stage"] == stage and f["target"] == "legacy-1")
                status, _, page = request(fleet, "/admin/action", form=form, session=True)
                if status != 200:
                    raise RuntimeError("Dashboard confirmation failed")
        probe_dump = compose("exec", "-T", "coordinator", "python3", "-c", """
import json
import time

from mojatinysec_common import STATE
from mojatinysec_coordinator import dashboard_data

print(json.dumps(dashboard_data(STATE, int(time.time()))["probes"]))
""", capture=True)
        recorded = {probe["name"]: probe for probe in json.loads(probe_dump)}
        if set(recorded) != {name for name, _, _ in probes}:
            raise RuntimeError("The dashboard inventory did not contain all enrolled probes")
        for name, _, modern in probes:
            entry = recorded[name]
            version = entry["info"]["identity"] if entry["info"] else None
            if entry["seen"] < recovered_at or version != (build if modern else None):
                raise RuntimeError(f"{name} had an outdated heartbeat or an unexpected reported build")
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

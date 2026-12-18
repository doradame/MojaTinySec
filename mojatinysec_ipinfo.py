# SPDX-License-Identifier: MIT
"""Fleet-only IPinfo Lite. Offline queries never fall through to the API."""

import hashlib
import importlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from mojatinysec_common import public_ip

MAX_DB = 96 * 1024 * 1024
MAX_AGE = 8 * 86400
DOWNLOAD = "https://ipinfo.io/data/ipinfo_lite.mmdb"
HOSTS = {"ipinfo.io", "api.ipinfo.io", "dl.assets.ipinfo.io", "dl.ipinfo.io", "storage.googleapis.com"}


def public(value):
    try:
        ip = public_ip(value)
        addr = ipaddress.ip_address(ip)
        if addr.is_link_local or addr.is_loopback or (addr.version == 6 and addr.is_site_local):
            return None
        return ip
    except (ValueError, TypeError):
        return None


def normalize(data):
    if not isinstance(data, dict) or data.get("bogon"):
        return None

    def text(key, limit):
        value = data.get(key)
        return value.strip() if isinstance(value, str) and len(value) <= limit and value.isprintable() else ""

    code = text("country_code", 2)
    number = text("asn", 12)
    asn = int(number[2:]) if re.fullmatch(r"AS[0-9]{1,10}", number) else 0
    code = code if re.fullmatch("[A-Z]{2}", code) else "-"
    asn = asn if asn <= 4294967295 else 0
    if not asn and code == "-":
        return None
    return {"code": code, "country": text("country", 80), "continent": text("continent", 48),
            "asn": asn, "name": text("as_name", 160), "domain": text("as_domain", 253),
            "anycast": data.get("is_anycast") is True}


class Snapshot:
    def __init__(self, path, now):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or not 0 < info.st_size <= MAX_DB
                or info.st_uid not in (0, os.geteuid())):
            raise ValueError("unsafe IPinfo database")
        mmdb = importlib.import_module("maxminddb")
        self.reader = mmdb.open_database(str(path))
        try:
            meta = self.reader.metadata()
            self.built = int(meta.build_epoch)
            if ("ipinfo" not in meta.database_type.lower() or meta.ip_version != 6
                    or not self.fresh(now) or not normalize(self.reader.get("1.0.0.1"))):
                raise ValueError("invalid or expired IPinfo database")
        except Exception:
            self.reader.close()
            raise

    def fresh(self, now):
        return -3600 <= now - self.built <= MAX_AGE

    def lookup(self, value):
        ip = public(value)
        if not ip:
            return None
        try:
            if not hasattr(self.reader, "get_with_prefix_len"):
                return normalize(self.reader.get(ip))
            data, length = self.reader.get_with_prefix_len(ip)
            record = normalize(data)
            if record:
                record["network"] = str(ipaddress.ip_network((ip, length), strict=False))
            return record
        except Exception:  # MMDB implementations also raise library-specific decode errors.
            return None


class DownloadRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        dest = urlsplit(newurl)
        if (dest.scheme != "https" or dest.hostname not in HOSTS or dest.port not in (None, 443)
                or dest.username is not None or dest.password is not None):
            raise ValueError("invalid download redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(path, token, now, minimum=0):
    # This runs only on the maintenance thread. Never log URLs, redirects or response bodies.
    client = build_opener(ProxyHandler({}), DownloadRedirect())
    auth = "?token=" + token
    with client.open(DOWNLOAD + "/checksums" + auth, timeout=10) as stream:
        expected = json.loads(stream.read(4096))["checksums"]["sha256"]
    if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("missing IPinfo checksum")
    digest = hashlib.sha256()
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ipinfo-", delete=False) as out:
            temp = Path(out.name)
            with client.open(DOWNLOAD + auth, timeout=12) as stream:
                while chunk := stream.read(65536):
                    if out.tell() + len(chunk) > MAX_DB:
                        raise ValueError("oversized IPinfo database")
                    digest.update(chunk)
                    out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        if digest.hexdigest() != expected:
            raise ValueError("invalid IPinfo checksum")
        snapshot = Snapshot(temp, now)
        if snapshot.built < minimum:
            raise ValueError("older IPinfo snapshot")
        temp.replace(path)
        return snapshot
    finally:
        if temp:
            temp.unlink(missing_ok=True)


# Bound DNS, connect and read time together. The credential never enters argv or the environment.
LIVE_WORKER = """
import http.client, json, sys
ip, token = json.load(sys.stdin)
client = http.client.HTTPSConnection("api.ipinfo.io", timeout=2)
client.request("GET", "/lite/" + ip, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
response = client.getresponse()
if response.status != 200:
    sys.exit(2 if response.status in (401, 403) else 3 if response.status == 429 else 4)
sys.stdout.buffer.write(response.read(8193))
"""


def live(ip, token):
    if not ip or public(ip) != ip:
        raise ValueError("public addresses only")
    try:
        result = subprocess.run([sys.executable, "-I", "-S", "-c", LIVE_WORKER], timeout=4, check=False,
                                env={}, stderr=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                input=json.dumps([ip, token]).encode("ascii"))
        if result.returncode:
            return {2: "credentials", 3: "limited"}.get(result.returncode, "unavailable"), None
        if len(result.stdout) <= 8192:
            raw = json.loads(result.stdout)
            if isinstance(raw, dict) and public(raw.get("ip")) == ip:
                record = normalize(raw)
                return ("ok", record) if record else ("unknown", None)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        pass
    return "unavailable", None

# SPDX-License-Identifier: MIT
"""Temporary, exact HTTP request guards for local reverse proxies."""

from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat


PROXIES = ("caddy", "nginx", "apache2")
MAX_GUARDS = 8
MAX_LIFETIME = 86400
MAX_FILE = 8192
SNIPPET = "http-guard.conf"
MARKER = "# MojaTinySec HTTP guard "
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
METHOD = re.compile(r"[A-Z]{1,16}")
PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,255}")
EXPIRY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
DIRECTORY = re.compile(r"/[A-Za-z0-9._/-]+")


def hostname(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        raise ValueError("use a lowercase DNS hostname for the HTTP guard")
    labels = value.split(".")
    if len(labels) < 2 or not labels[-1][0:1].isalpha() or not all(LABEL.fullmatch(label) for label in labels):
        raise ValueError("use a lowercase DNS hostname for the HTTP guard")
    return value


def literal(value, pattern, message):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(message)
    return value


def expiry_epoch(value):
    literal(value, EXPIRY, "use a UTC expiry such as 2026-12-01T10:00:00Z")
    return int(datetime.fromisoformat(value[:-1] + "+00:00").timestamp())


@dataclass(frozen=True)
class Guard:
    id: str
    host: str
    method: str
    path: str
    expires_at: str

    @classmethod
    def parse(cls, raw):
        if not isinstance(raw, dict) or set(raw) != {"id", "host", "method", "path", "expires_at"}:
            raise ValueError("HTTP guard requires exactly id, host, method, path and expires_at")
        literal(raw["id"], ID, "use an HTTP guard ID of at most 48 lowercase letters, digits or dashes")
        hostname(raw["host"])
        literal(raw["method"], METHOD, "use one uppercase HTTP method")
        path = literal(raw["path"], PATH, "use one exact ASCII path without escapes, patterns or query parameters")
        if "//" in path or {".", ".."}.intersection(path.split("/")):
            raise ValueError("use a normalized HTTP guard path")
        expiry_epoch(raw["expires_at"])
        return cls(**raw)

    def matches(self, host, method, path):
        return host.partition(":")[0].lower().rstrip(".") == self.host and method == self.method and path == self.path


def read_file(path, *, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path} must be a regular file")
        if private and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError(f"{path} must be owned by the operator and use mode 0600 or stricter")
        raw = file.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError(f"{path} exceeds {MAX_FILE} bytes")
    return raw.decode("utf-8")


@dataclass(frozen=True)
class Target:
    proxy: str
    host: str
    directory: Path
    proxy_directory: str
    check: tuple
    reload: tuple

    @classmethod
    def load(cls, path):
        raw = json.loads(read_file(path, private=True))
        required = {"proxy", "host", "directory", "check", "reload"}
        if not isinstance(raw, dict) or not required <= raw.keys() <= required | {"proxy_directory"}:
            raise ValueError("HTTP guard target requires proxy, host, directory, check and reload")
        if raw["proxy"] not in PROXIES:
            raise ValueError("HTTP guard proxy must be caddy, nginx or apache2")
        hostname(raw["host"])
        directory = Path(literal(raw["directory"], DIRECTORY, "use an absolute HTTP guard directory"))
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("HTTP guard directory must be owned by the operator and protected from other writers")
        proxy_directory = raw.get("proxy_directory", str(directory))
        literal(proxy_directory, DIRECTORY, "use an absolute proxy directory without spaces")
        if {"..", "."}.intersection(proxy_directory.split("/")) or ".." in directory.parts:
            raise ValueError("use a normalized HTTP guard directory")
        commands = []
        for field in ("check", "reload"):
            command = raw[field]
            if (not isinstance(command, list) or not 1 <= len(command) <= 32
                    or not all(isinstance(arg, str) and arg and "\0" not in arg for arg in command)
                    or not command[0].startswith("/")):
                raise ValueError(f"{field} must be a command array with an absolute executable")
            commands.append(tuple(command))
        return cls(raw["proxy"], raw["host"], directory, proxy_directory.rstrip("/"), *commands)

    @property
    def snippet(self):
        return self.directory / SNIPPET


def epoch_before(expiry):
    """Make an anchored Nginx regex component for integer seconds below expiry."""
    digits = str(expiry)
    alternatives = [f"[0-9]{{1,{len(digits) - 1}}}"] if len(digits) > 1 else []
    for index, digit in enumerate(digits):
        if digit == "0":
            continue
        prefix = digits[:index]
        lower = "0" if digit == "1" else f"[0-{int(digit) - 1}]"
        remaining = len(digits) - index - 1
        suffix = f"[0-9]{{{remaining}}}" if remaining else ""
        alternatives.append(prefix + lower + suffix)
    return "(?:" + "|".join(alternatives) + ")"


def validate_report(raw):
    if not isinstance(raw, list) or len(raw) > MAX_GUARDS:
        raise ValueError("invalid HTTP guard report")
    for row in raw:
        if not isinstance(row, dict) or "proxy" not in row or row["proxy"] not in PROXIES:
            raise ValueError("invalid proxy in HTTP guard report")
        Guard.parse({key: value for key, value in row.items() if key != "proxy"})
    return raw


def snippet_report(content):
    first = content.split("\n", 1)[0]
    if not first.startswith(MARKER):
        raise ValueError("expected a MojaTinySec HTTP guard snippet")
    data = json.loads(first[len(MARKER):])
    return validate_report([] if data is None else [data])


def render(guard, proxy, proxy_directory=""):
    if guard is None:
        return MARKER + "null\n", {}
    metadata = json.dumps(asdict(guard) | {"proxy": proxy}, sort_keys=True, separators=(",", ":"))
    header = MARKER + metadata + "\n"
    expiry = expiry_epoch(guard.expires_at)
    route = re.escape(guard.path)
    if proxy == "caddy":
        tag = "mts_http_guard"
        return header + f'''@{tag} {{
    host {guard.host}
    path_regexp ^{route}$
    expression `{{http.request.method}} == "{guard.method}" && int({{time.now.unix}}) < {expiry}`
}}
respond @{tag} 503
''', {}
    if proxy == "nginx":
        pattern = rf"^{re.escape(guard.host)}\|{guard.method}\|{epoch_before(expiry)}\.[0-9]{{3}}\|{route}\z"
        return header + f'''set $mojatinysec_http_guard "$host|$request_method|$msec|$uri";
if ($mojatinysec_http_guard ~ '{pattern}') {{
    return 503;
}}
''', {}
    if proxy != "apache2":
        raise ValueError("unknown HTTP guard proxy")
    code = f'''require "apache2"

function mojatinysec_http_guard(r)
    if r.hostname and r.hostname:lower():gsub("%.$", "") == "{guard.host}"
        and r.method == "{guard.method}" and r.uri == "{guard.path}"
        and os.time() < {expiry} then
        r.err_headers_out["Cache-Control"] = "no-store"
        return 503
    end
    return apache2.DECLINED
end
'''
    filename = "http-guard-" + hashlib.sha256(code.encode()).hexdigest() + ".lua"
    return (header + f'LuaHookTranslateName "{proxy_directory}/{filename}" mojatinysec_http_guard early\n',
            {filename: code})


def report_files(paths):
    report = []
    unavailable = set()
    for path in paths:
        try:
            report.extend(snippet_report(read_file(path)))
        except (OSError, ValueError):
            unavailable.add(path)
    return report, unavailable

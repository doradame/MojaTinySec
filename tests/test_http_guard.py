import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import mojatinysec as sec
import mojatinysec_http as guard


class HttpGuardTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name)
        self.raw = {"id": "pause-upload", "host": "api.example.net", "method": "POST",
                    "path": "/api/upload.txt", "expires_at": "2027-01-02T03:04:05Z"}
        self.guard = guard.Guard.parse(self.raw)

    def test_literal_scope_and_report(self):
        for key, value in (("path", "/upload*"), ("path", "/./upload"), ("path", "/upload?x=1"),
                           ("host", "*.example.net"), ("method", "POST\nGET"), ("expires_at", "2027-01-02")):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                guard.Guard.parse(dict(self.raw, **{key: value}))
        for proxy in guard.PROXIES:
            snippet, assets = guard.render(self.guard, proxy, "/etc/http-guard")
            self.assertEqual(guard.snippet_report(snippet), [dict(self.raw, proxy=proxy)])
            self.assertEqual(bool(assets), proxy == "apache2")

    def test_nginx_expiry_excludes_exact_second(self):
        for expiry in (1000000000, 1200188890, 1796167801, 2000000001):
            pattern = re.compile(guard.epoch_before(expiry))
            for value in (1, 1000000, expiry - 1234567, expiry - 1, expiry, expiry + 1):
                self.assertEqual(bool(pattern.fullmatch(str(value))), value < expiry)

    def test_preview_counts_only_the_requested_operation(self):
        log = self.path / "access.jsonl"
        fixture = {"ts": time.time() - 5, "ip": "192.0.2.1", "peer_ip": "192.0.2.1",
                   "host": "API.EXAMPLE.NET:8443", "method": "POST", "path": "/api/upload.txt?x=1", "status": 201}
        rows = [fixture, dict(fixture, status=404), dict(fixture, path="/api/upload.txt/"),
                dict(fixture, method="GET"), dict(fixture, host="other.example.net")]
        log.write_text("".join(json.dumps(row) + "\n" for row in rows))
        config = sec.Config(raw={"sources": [{"name": "edge", "path": str(log), "format": "json"}]})
        report = sec.http_guard_preview(config, self.guard, ["edge"], 1)["sources"]["edge"]
        self.assertEqual(report["matches"], 2)
        self.assertEqual(report["matched_statuses"], {201: 1, 404: 1})

    def test_failed_reload_rolls_back_include_and_reloads_previous(self):
        target = guard.Target("nginx", self.guard.host, self.path, str(self.path), ("check",), ("reload",))
        previous, _ = guard.render(None, target.proxy)
        active, _ = guard.render(self.guard, target.proxy)
        target.snippet.write_text(previous)
        seen = []

        def command(verb):
            seen.append((verb, target.snippet.read_text()))
            if verb == "reload" and target.snippet.read_text() == active:
                raise subprocess.CalledProcessError(1, ["reload"])

        with patch.object(sec, "local_command", side_effect=command), self.assertRaises(subprocess.CalledProcessError):
            sec.reload_http_guard(target, previous, active, Mock())
        self.assertEqual(seen, [("check", active), ("reload", active), ("check", previous), ("reload", previous)])
        self.assertEqual(target.snippet.read_text(), previous)

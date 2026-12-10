import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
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

    def test_concurrent_include_edit_survives_validation_or_reload_failure(self):
        target = guard.Target("nginx", self.guard.host, self.path, str(self.path), ("check",), ("reload",))
        previous, _ = guard.render(None, target.proxy)
        active, _ = guard.render(self.guard, target.proxy)
        edited = previous + "# Operator edit during the update\n"

        for stage, verbs in (("check", ["check"]), ("reload", ["check", "reload"])):
            with self.subTest(stage=stage):
                target.snippet.write_text(previous)
                audit = Mock()
                seen = []

                def command(verb, seen=seen, stage=stage):
                    seen.append(verb)
                    if verb == stage:
                        target.snippet.write_text(edited)
                        if verb == "reload":
                            raise subprocess.CalledProcessError(1, ["reload"])

                with patch.object(sec, "local_command", side_effect=command), self.assertRaisesRegex(
                        ValueError, "guard include changed"):
                    sec.reload_http_guard(target, previous, active, audit)
                self.assertEqual(seen, verbs)
                self.assertEqual(target.snippet.read_text(), edited)
                audit.emit.assert_called_once_with("http_guard_include_changed", 3, proxy="nginx", host=self.guard.host,
                                                   detail="include contents differ")

    def test_failed_initial_write_keeps_previous_file_and_original_error(self):
        target = guard.Target("nginx", self.guard.host, self.path, str(self.path), ("check",), ("reload",))
        previous, _ = guard.render(None, target.proxy)
        active, _ = guard.render(self.guard, target.proxy)
        target.snippet.write_text(previous)
        with patch.object(sec, "write_guard_file", side_effect=OSError("staging failure")) as write, patch.object(
                sec, "local_command") as command, self.assertRaisesRegex(OSError, "staging failure"):
            sec.reload_http_guard(target, previous, active, Mock())
        write.assert_called_once_with(target.snippet, active)
        self.assertEqual(target.snippet.read_text(), previous)
        command.assert_not_called()

    def test_virtual_hosts_share_a_reload_lock_through_rollback(self):
        helper = self.path / "proxy.py"
        helper.write_text(r"""
from pathlib import Path
import sys
import time

root = Path(__file__).parent
host, action = sys.argv[1:]
staged = '"id"' in (root / host / 'http-guard.conf').read_text()
with (root / 'events').open('a') as events:
    events.write(f'{host} {action} {int(staged)}\n')
if host == 'first' and action == 'check' and staged:
    deadline = time.monotonic() + 8
    while not (root / 'release').exists() and time.monotonic() < deadline:
        time.sleep(0.02)
if host == 'first' and action == 'reload' and staged:
    sys.exit(1)
""")
        previous, _ = guard.render(None, "nginx")

        def apply(host):
            folder = self.path / host
            folder.mkdir()
            (folder / guard.SNIPPET).write_text(previous)
            policy_path = folder / "policy.json"
            dns = f"{host}.example.test"
            policy_path.write_text(json.dumps({**self.raw, "host": dns, "expires_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 120))}))
            target_path = folder / "target.json"
            target_path.write_text(json.dumps({"proxy": "nginx", "host": dns, "directory": str(folder),
                                               **{action: [sys.executable, str(helper), host, action]
                                                  for action in ("check", "reload")}}))
            target_path.chmod(0o600)
            return subprocess.Popen([sys.executable, sec.__file__, "http-guard", "apply",
                                     str(target_path), str(policy_path)], stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True)

        events = self.path / "events"
        with apply("first") as first:
            deadline = time.monotonic() + 4
            while not events.exists() and first.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(events.exists())
            with apply("second") as second:
                try:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        second.communicate(timeout=0.4)
                    self.assertEqual((self.path / "second" / guard.SNIPPET).read_text(), previous)
                finally:
                    (self.path / "release").touch()
                output, error = second.communicate(timeout=6)
                self.assertEqual(second.returncode, 0, output + error)
            output, error = first.communicate(timeout=6)
            self.assertEqual(first.returncode, 1, output + error)
        self.assertEqual(events.read_text().splitlines(), [
            "first check 1", "first reload 1", "first check 0", "first reload 0", "second check 1", "second reload 1",
        ])
        self.assertEqual((self.path / "first" / guard.SNIPPET).read_text(), previous)

    def test_sigterm_during_real_cli_validation_restores_previous_include(self):
        cli = Path(sec.__file__).resolve()
        target = self.path / "target.json"
        policy = self.path / "policy.json"
        ready = self.path / "checking"
        reloaded = self.path / "reloaded"
        snippet = self.path / guard.SNIPPET
        previous, _ = guard.render(None, "nginx")
        snippet.write_text(previous)
        policy.write_text(json.dumps({**self.raw, "expires_at": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 120))}))
        target.write_text(json.dumps({
            "proxy": "nginx", "host": self.guard.host, "directory": str(self.path),
            "check": [sys.executable, "-c", "import pathlib,sys,time; pathlib.Path(sys.argv[1]).touch(); time.sleep(20)", str(ready)],
            "reload": [sys.executable, "-c", "import pathlib,sys; pathlib.Path(sys.argv[1]).touch()", str(reloaded)],
        }))
        target.chmod(0o600)
        command = [sys.executable, str(cli), "http-guard", "apply", str(target), str(policy)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                deadline = time.monotonic() + 4
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), "guard check never reached the candidate")
                process.terminate()
                output, error = process.communicate(timeout=4)
                self.assertEqual(process.returncode, 130, output + error)
            finally:
                if process.poll() is None:
                    process.kill()
        self.assertIn("http_guard_include_restored", output)
        self.assertEqual(snippet.read_text(), previous)
        self.assertFalse(reloaded.exists())

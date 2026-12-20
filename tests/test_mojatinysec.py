import contextlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from zipfile import ZipFile

import mojatinysec


class MojaTinySecTests(unittest.TestCase):
    def test_reputation_drop_logging_keeps_drop_unconditional(self):
        raw = {"mode": "enforce", "scope": {"interfaces": ["eth0"], "tcp": [443]},
               "reputation": {"spamhaus_drop_file": "/tmp/drop.json"}}
        config = mojatinysec.Config(raw=raw)
        self.assertFalse(any(" log prefix " in rule for rule in mojatinysec.ingress_rules(config, False)))
        raw["reputation"]["log_drops"] = True
        config = mojatinysec.Config(raw=raw)
        rules = list(mojatinysec.ingress_rules(config, False))
        for family in (4, 6):
            log, drop = [rule for rule in rules if f"@drop{family} " in rule]
            match = log.split(" limit ", 1)[0]
            self.assertEqual(log, f'{match} limit rate 2/minute burst 2 packets log prefix "mojatinysec spamhaus_drop "')
            self.assertEqual(drop, f"{match} counter drop")

    def test_publish_lock_checks_original_port_on_forwarded_nat(self):
        config = mojatinysec.Config(raw={
            "mode": "enforce",
            "scope": {"interfaces": ["eth0"], "tcp": [443, 8443],
                      "destinations": ["192.0.2.1", "2001:db8::1"]},
            "publish_lock": {"enabled": True},
        })
        script = mojatinysec.Data(config).ruleset(config, trial=True)
        rules = [line for line in script.splitlines() if line.startswith(
            "add rule inet mojatinysec publish_lock")]
        self.assertEqual(len(rules), 8)
        for rule in rules:
            self.assertIn('iifname { "eth0" } ct direction original ct status dnat', rule)
            self.assertTrue(rule.split(" comment ", 1)[0].endswith("counter drop"))
            if "meta l4proto tcp" in rule:
                self.assertIn("ct original proto-dst != { 443, 8443 }", rule)
            else:
                self.assertNotIn("proto-dst", rule)
        self.assertIn('ct original ip6 daddr { 2001:db8::1 } oifname "br-*"', script)
        self.assertIn("type filter hook forward priority -10", script)
        rollback = mojatinysec.Config(raw={**config.raw, "publish_lock": {"enabled": False}})
        restored = mojatinysec.Data(rollback).ruleset(rollback)
        self.assertIn("flush chain inet mojatinysec publish_lock", restored)
        self.assertNotIn("add rule inet mojatinysec publish_lock", restored)

    def test_publish_lock_allows_empty_approval_list_but_requires_explicit_scope(self):
        raw = {"mode": "enforce", "publish_lock": {"enabled": True}, "scope": {"interfaces": ["eth0"]}}
        config = mojatinysec.Config(raw=raw)
        self.assertTrue(all("proto-dst" not in rule for rule in mojatinysec.publication_rules(config)))
        with self.assertRaises(ValueError):
            mojatinysec.Config(raw={**raw, "scope": {}})
        with self.assertRaises(ValueError):
            mojatinysec.Config(raw={**raw, "publish_lock": {"enabled": True, "bridges": ["*"]}})

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "access.jsonl"

    def config(self, **overrides):
        config = {
            "scope": {"interfaces": ["eth0"], "tcp": [80, 443]},
            "sources": [{"name": "edge", "path": str(self.log), "format": "json"}],
            "rules": [
                {"name": "probe", "paths": ["/.git/config"], "ban_seconds": 5},
                {"name": "auth", "paths": ["/login"], "methods": ["POST"],
                 "statuses": [401], "hits": 2, "window_seconds": 10},
            ],
        }
        config.update(overrides)
        self.config_path = self.root / "config.json"
        self.config_path.write_text(json.dumps(config))
        return mojatinysec.Config(self.config_path)

    @staticmethod
    def line(**fields):
        event = {"ts": time.time(), "ip": "192.0.2.10", "peer_ip": "192.0.2.10",
                 "path": "/.git/config", "method": "GET", "host": "edge.example", "status": 404}
        return json.dumps(event | fields).encode() + b"\n"

    def test_first_signal_is_aggregated_and_does_not_change_threshold(self):
        rule = {"name": "sample", "paths": ["/.git/config"], "log_first": True, "hits": 3}
        config = self.config(rules=[rule])
        source = config.sources[0]
        policy = mojatinysec.Policy(config)
        audit = Mock()
        event = mojatinysec.parse_line(source, self.line())
        self.assertIsNone(policy.match(source, event))
        self.assertIsNone(policy.match(source, event))
        policy.flush_signals(audit)
        policy.flush_signals(audit)
        audit.emit.assert_called_once_with("rule_first_match", 6, source="edge", rule="sample", count=1)
        self.assertEqual(policy.match(source, event).name, "sample")
        for invalid in ({"hits": 1}, {"log_first": "false"}):
            with self.assertRaises(ValueError):
                self.config(rules=[rule | invalid])

    def test_proxy_spoofing_and_encoded_paths(self):
        config = self.config(allow=["198.51.100.0/24"])
        source = config.sources[0]
        policy = mojatinysec.Policy(config)
        for line in (
            self.line(ip="198.51.100.20", peer_ip="198.51.100.20"),
            self.line(ip="192.0.2.22"),
            self.line(path="/404"),
        ):
            self.assertIsNone(policy.match(source, mojatinysec.parse_line(source, line)))
        line = self.line(path="/%2egit/config?secret=redacted")
        event = mojatinysec.parse_line(source, line)
        self.assertEqual(policy.match(source, event).name, "probe")

    def test_event_time_window(self):
        config = self.config()
        source = config.sources[0]
        policy = mojatinysec.Policy(config)
        for stamp, expected in ((100, None), (110, None), (112, "auth")):
            line = self.line(ts=stamp, method="POST", status=401, path="/login")
            rule = policy.match(source, mojatinysec.parse_line(source, line))
            self.assertEqual(rule.name if rule else None, expected)

    def test_logged_absolute_urls_use_the_same_rule_paths(self):
        config = self.config(rules=[{"name": "exact", "paths": ["/news"]},
                                    {"name": "prefix", "prefixes": ["/assets/"]}])
        source = config.sources[0]
        for path, target, name in (("https://edge.example/news?lang=en", "/news", "exact"),
                                   ("http://[2001:db8::1]:8080/assets/banner", "/assets/banner", "prefix")):
            with self.subTest(path=path):
                event = mojatinysec.parse_line(source, self.line(path=path))
                self.assertEqual(event.path, target)
                self.assertEqual(mojatinysec.Policy(config).match(source, event).name, name)
        self.assertEqual(mojatinysec.normalized_path("https://edge.example?lang=en"), "/")

    def test_optional_probe_rules_require_distinct_denied_paths_in_window(self):
        pack = Path(__file__).resolve().parents[1] / "examples/fleet-probe-rules.json"
        rules = json.loads(pack.read_text())
        config = self.config(rules=rules, allow=["198.51.100.0/24"])
        source = config.sources[0]
        policy = mojatinysec.Policy(config)
        for stamp, path, status, fields in (
            (100, "/.env", 404, {}),
            (105, "/.env?refresh=1", 403, {}),
            (110, "/%2eenv", 404, {}),
            (123, "/.env.backup", 200, {}),
            (125, "/.env.backup", 404, {"method": "POST"}),
            (130, "/.env.production", 404, {"ip": "198.51.100.2", "peer_ip": "198.51.100.2"}),
            (205, "/.env.production", 404, {}),
            (115, "/.env.backup", 404, {}),
            (201, "/wrong-page", 404, {}),
        ):
            event = mojatinysec.parse_line(source, self.line(ts=stamp, path=path, status=status, **fields))
            self.assertIsNone(policy.match(source, event), path)
        event = mojatinysec.parse_line(source, self.line(ts=202, path="/.env.local", status=403, method="HEAD"))
        self.assertEqual(policy.match(source, event).name, "secret-file-survey")
        with self.assertRaisesRegex(ValueError, "distinct exact paths"):
            self.config(rules=[dict(rules[0], paths=["/.env", "/%2eenv"])])

    def test_caddy_legacy_direct_and_current_proxied(self):
        record = {"logger": "http.log.access.edge", "ts": time.time(), "status": 404,
                  "request": {"remote_ip": "::ffff:192.0.2.10", "host": "edge.example",
                              "method": "GET", "uri": "/.git/config?token=private"}}
        direct = mojatinysec.Source("edge", self.log, "caddy", "direct")
        event = mojatinysec.parse_line(direct, json.dumps(record))
        self.assertEqual(event.client, event.peer)
        self.assertEqual(event.path, "/.git/config")
        record["request"]["client_ip"] = "2001:db8::1"
        proxied = mojatinysec.Source("edge", self.log, "caddy", "proxied")
        event = mojatinysec.parse_line(proxied, json.dumps(record))
        self.assertNotEqual(event.client, event.peer)

    def test_apache_log(self):
        source = mojatinysec.Source("edge", self.log, "apache", "direct")
        event = mojatinysec.parse_line(
            source, b"1700000000123\t192.0.2.10\t192.0.2.10\tedge.example\tGET\t/.git/config\t404\n")
        self.assertEqual(event.stamp, 1700000000.123)
        self.assertEqual(event.client, event.peer)
        self.assertEqual(event.path, "/.git/config")
        self.assertEqual(event.status, 404)

    def test_geo_and_reputation(self):
        archive = self.root / "geo.zip"
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("example-Locations-en.csv", "geoname_id,country_iso_code\n1,IT\n")
            bundle.writestr("example-Blocks-IPv4.csv", "network,geoname_id\n192.0.2.0/24,1\n")
            bundle.writestr("example-Blocks-IPv6.csv", "network,geoname_id\n2001:db8::/32,1\n")
        feed = self.root / "reputation.csv"
        now = int(time.time())
        feed.write_text(f"ip,score,expires_at\n192.0.2.55,97,{now + 600}\n192.0.2.56,100,{now - 1}\n")
        config = self.config(geo={"mode": "allow", "countries": ["IT"], "database": str(archive)},
                             reputation={"file": str(feed)}, allow=["203.0.113.8/32"])
        data = mojatinysec.Data(config)
        self.assertEqual(data.reason(config, mojatinysec.address("198.51.100.1"), now), "geo_allow")
        self.assertEqual(data.reason(config, mojatinysec.address("192.0.2.55"), now), "reputation")
        self.assertIsNone(data.reason(config, mojatinysec.address("192.0.2.56"), now))
        self.assertIsNone(data.reason(config, mojatinysec.address("2001:db8::1"), now))
        ruleset = data.ruleset(config)
        self.assertIn("priority -110", ruleset)
        self.assertIn("fib daddr type local tcp dport { 80, 443 }", ruleset)
        self.assertIn("ip6 saddr != @geo6 counter drop", ruleset)
        self.assertIn("203.0.113.8", ruleset)
        self.assertNotIn("flush set inet mojatinysec ban", ruleset)
        self.assertLess(ruleset.index("saddr @allow4"), ruleset.index("saddr != @geo4"))

    def test_follower_partial_oversize_rotate_truncate(self):
        self.log.write_bytes(b"old\n")
        source = self.config().sources[0]
        follower = mojatinysec.Follower(source)
        self.addCleanup(follower.close)
        audit = Mock()
        self.assertEqual(list(follower.read(audit)), [])
        with self.log.open("ab") as file:
            file.write(b"part")
        self.assertEqual(list(follower.read(audit)), [])
        with self.log.open("ab") as file:
            file.write(b"ial\n" + b"x" * (mojatinysec.MAX_LINE + 1) + b"\nafter\n")
        self.assertEqual(list(follower.read(audit)), [b"partial", b"", b"after"])
        self.log.rename(self.root / "rotated")
        self.log.write_bytes(b"new\n")
        self.assertEqual(list(follower.read(audit)), [])
        self.assertEqual(list(follower.read(audit)), [b"new"])
        self.log.write_bytes(b"x\n")
        self.assertEqual(list(follower.read(audit)), [])
        self.assertEqual(list(follower.read(audit)), [b"x"])

    def test_runtime_observation_and_enforcement_commands(self):
        for mode, action in (("observe", "would_ban"), ("enforce", "ban")):
            with self.subTest(mode=mode):
                config = self.config(mode=mode)
                audit = Mock()
                runtime = mojatinysec.Runtime(config, audit)
                self.log.write_bytes(b"")
                try:
                    with patch("mojatinysec.nft") as nft:
                        runtime.process()
                        self.log.write_bytes(self.line() + self.line(ip="192.0.2.11"))
                        runtime.process()
                        self.assertEqual(nft.call_count, int(mode == "enforce"))
                        if mode == "enforce":
                            self.assertIn("ban4 { 192.0.2.10 timeout 5s }", nft.call_args.kwargs["script"])
                    actions = [call.args[0] for call in audit.emit.call_args_list]
                    self.assertEqual(actions, [action])
                finally:
                    runtime.followers[0].close()

    def test_gelf_udp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(2)
            audit = mojatinysec.Audit({"host": "127.0.0.1", "port": receiver.getsockname()[1]})
            with contextlib.redirect_stdout(io.StringIO()) as local:
                audit.emit("ban", ip="192.0.2.10", rule="probe")
            self.addCleanup(audit.close)
            payload = json.loads(receiver.recv(2048))
            self.assertEqual(payload["_ip"], "192.0.2.10")
            self.assertEqual(payload["short_message"], "mojatinysec ban")
            self.assertEqual(json.loads(local.getvalue())["rule"], "probe")

    def test_replay_cli_never_calls_nft(self):
        self.config(mode="enforce")
        result = subprocess.run(
            [sys.executable, str(Path(mojatinysec.__file__)), "-c", str(self.config_path), "replay", "edge"],
            input=self.line(), capture_output=True, check=True,
        )
        self.assertEqual(json.loads(result.stdout)["event"], "would_ban")


if __name__ == "__main__":
    unittest.main()

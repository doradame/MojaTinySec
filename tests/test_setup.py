import contextlib
import errno
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mojatinysec


class SetupTests(unittest.TestCase):
    def inventory(self):
        published = [
            {"name": "/frontend", "mode": "default", "ports": {
                "443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9443"},
                            {"HostIp": "::", "HostPort": ""}],
                "443/udp": [{"HostIp": "::", "HostPort": "9443"}],
                "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                "5432/tcp": None,
            }},
            {"name": "/database", "mode": "default", "ports": {"5432/tcp": None}},
        ]
        host = (
            'tcp LISTEN 0 128 0.0.0.0:2022 0.0.0.0:* users:(("sshd",pid=9,fd=3))\n'
            'tcp LISTEN 0 128 [::]:10443 [::]:* users:(("nginx",pid=7,fd=3))\n'
        )
        groups = {}
        for item in [*mojatinysec.host_listeners(host), *mojatinysec.docker_listeners(published)]:
            groups.setdefault(item.key, []).append(item)
        return groups, {"ens3": ["192.0.2.20"]}, {"ens3"}, published, {}

    def run_setup(self, config, choices, **options):
        with patch("mojatinysec.discover", return_value=self.inventory()), \
             patch("mojatinysec.sys.stdin.isatty", return_value=True), \
             patch("builtins.input", side_effect=choices), \
             patch("mojatinysec.nft") as nft, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            mojatinysec.setup(config, None, False, Path("/var/run/docker.sock"), **options)
            nft.assert_not_called()
        return output.getvalue()

    def test_detection_uses_docker_host_ports_and_ignores_loopback(self):
        groups, *_ = self.inventory()
        self.assertEqual(mojatinysec.suggested_ports(groups),
                         {("tcp", 9443), ("tcp", 10443), ("udp", 9443)})
        self.assertEqual(groups[("tcp", 9443)][0].container_port, 443)
        self.assertTrue(groups[("tcp", 2022)][0].management)
        self.assertNotIn(("tcp", 5432), groups)

    def test_inventory_accepts_scoped_listener_addresses(self):
        listeners = (
            'udp UNCONN 0 0 [fe80::1234]%ens5:546 [::]:* users:(("dhclient",pid=10,fd=3))\n'
            'tcp LISTEN 0 128 127.0.0.1%lo:8080 0.0.0.0:*\n'
            'tcp LISTEN 0 128 [::]:8443 [::]:*\n'
        )

        def command(*args):
            return {"ss": listeners, "docker": "", "ip": "[]"}[args[0]]

        with patch("mojatinysec.sys.argv", ["mojatinysec", "setup", "--inventory"]), \
             patch("mojatinysec.local_command", side_effect=command), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            result = mojatinysec.main()
        self.assertEqual(result, 0, output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual(report["discovery_errors"], {})
        self.assertEqual({(row["protocol"], row["port"]): (row["bindings"][0]["bind"], row["suggested"])
                          for row in report["listeners"]},
                         {("udp", 546): ("fe80::1234", False),
                          ("tcp", 8080): ("127.0.0.1", False),
                          ("tcp", 8443): ("::", True)})

    def test_existing_policy_is_preserved_and_repeated_setup_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            original = {"allow": ["192.0.2.10/32"], "rules": [{"name": "probe", "paths": ["/probe"]}],
                        "geo": {"mode": "off"}, "graylog": {"host": "log.example"}}
            path.write_text(json.dumps(original))
            self.run_setup(path, ["web", "", "192.0.2.20", "done", "", "y"])
            saved = json.loads(path.read_text())
            self.assertEqual(saved["scope"], {"interfaces": ["ens3"], "tcp": [9443, 10443],
                                              "udp": [9443], "destinations": ["192.0.2.20"]})
            for key, value in original.items():
                self.assertEqual(saved[key], value)
            initial_inode = path.stat().st_ino
            output = self.run_setup(path, ["", "", "", "done", ""])
            self.assertIn("unchanged", output)
            self.assertEqual(path.stat().st_ino, initial_inode)

    def test_remove_source_keeps_remaining_rule_scopes_and_updates_fleet_votes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            source = {"format": "json", "ingress": "direct"}
            original = {
                "sources": [dict(source, name="edge", path="/logs/edge"),
                            dict(source, name="other", path="/logs/other")],
                "rules": [{"name": "edge-probe", "sources": ["edge"], "paths": ["/probe"]},
                          {"name": "both-probe", "sources": ["edge", "other"], "paths": ["/probe"]},
                          {"name": "global-probe", "paths": ["/probe"]}],
                "fleet": {"credentials": "/etc/mojatinysec/node.json", "rules": ["edge-probe", "both-probe"]},
            }
            path.write_text(json.dumps(original))
            output = self.run_setup(path, ["web", "", "", "remove edge", "done", "", "y"])
            updated = json.loads(path.read_text())
            self.assertIn("Removed rule edge-probe", output)
            self.assertEqual([item["name"] for item in updated["sources"]], ["other"])
            self.assertEqual(updated["rules"],
                             [dict(original["rules"][1], sources=["other"]), original["rules"][2]])
            self.assertEqual(updated["fleet"]["rules"], ["both-probe"])

    def test_proposal_does_not_change_installed_config(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text('{"mode":"observe"}\n')
            self.run_setup(config, ["tcp:9443", "", "", "edge", "/var/log/example.jsonl",
                                    "json", "proxied", "done", "", "y"], proposal=True)
            candidate = json.loads(config.with_name("proposed.json").read_text())
            self.assertEqual(candidate["mode"], "enforce")
            self.assertEqual(candidate["sources"][0]["ingress"], "proxied")
            self.assertEqual(candidate["scope"]["tcp"], [9443])
            self.assertEqual(config.read_text(), '{"mode":"observe"}\n')

    def test_explicit_empty_scope_remains_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            self.run_setup(config, ["none", "none", "", "done", "", "y"])
            saved = config.read_bytes()
            self.assertIn("unchanged", self.run_setup(config, ["", "", "", "done", ""]))
            self.assertEqual(config.read_bytes(), saved)

    def test_docker_discovery_requests_only_local_port_fields(self):
        def command(*args):
            if args[:6] == ("docker", "--host", "unix:///var/run/docker.sock", "container", "ls", "-q"):
                return "a1\n"
            if args[:5] == ("docker", "--host", "unix:///var/run/docker.sock", "container", "inspect"):
                self.assertIn("--format", args)
                self.assertNotIn(".Config.Env", args[-2])
                return '{"name":"/edge","mode":"host","ports":{}}\n'
            return "" if args[0] == "ss" else "[]"

        with patch("mojatinysec.local_command", side_effect=command):
            groups, _, _, containers, errors = mojatinysec.discover(Path("/var/run/docker.sock"))
        self.assertEqual(containers[0]["mode"], "host")
        self.assertEqual(groups, {})
        self.assertEqual(errors, {})

    def test_publish_lock_proposal_and_inventory_distinguish_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text('{"mode":"observe"}\n')
            self.run_setup(config, ["tcp:9443", "", "", "done", "", "y"], proposal=True, publish_lock=True)
            candidate = mojatinysec.Config(config.with_name("proposed.json"))
            self.assertTrue(candidate.publish_lock)
            with patch("mojatinysec.discover", return_value=self.inventory()):
                report = mojatinysec.publication_inventory(candidate, Path("/var/run/docker.sock"))
            approvals = {(row["protocol"], row["host_port"]): row["approval"]
                         for row in report["publications"]}
            self.assertEqual(approvals, {("tcp", 9443): "approved", ("tcp", 8080): "loopback",
                                         ("udp", 9443): "unapproved"})

    def test_reputation_choices_are_independent_and_removable(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            self.run_setup(config, ["web", "", "", "done", "reportedip spamhaus-drop crowdsec abuseipdb", "y"])
            chosen = mojatinysec.Config(config)
            self.assertEqual(chosen.reportedip, mojatinysec.REPORTEDIP_FILE)
            self.assertEqual(chosen.spamhaus_drop, mojatinysec.SPAMHAUS_DROP_FILE)
            self.assertEqual(chosen.crowdsec, mojatinysec.CROWDSEC_FILE)
            self.assertEqual(chosen.reputation, mojatinysec.ABUSEIPDB_FILE)
            self.assertNotIn(".key", config.read_text())
            self.run_setup(config, ["", "", "", "done", "reportedip", "y"])
            self.assertEqual(mojatinysec.Config(config).reputation_paths, (None, mojatinysec.REPORTEDIP_FILE, None, None))
            self.run_setup(config, ["", "", "", "done", "none", "y"])
            self.assertNotIn("reputation", json.loads(config.read_text()))

    def test_setup_can_save_with_inaccessible_logs_and_feeds(self):
        log_path = Path("/var/log/private/access.jsonl")
        denied = {log_path, mojatinysec.REPORTEDIP_FILE, mojatinysec.CROWDSEC_FILE, mojatinysec.ABUSEIPDB_FILE}
        original_stat = Path.stat

        def stat_path(path, *args, **kwargs):
            if path in denied:
                raise PermissionError(errno.EACCES, "Permission denied")
            return original_stat(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            with patch.object(Path, "stat", stat_path):
                output = self.run_setup(config, [
                    "web", "", "", "edge", str(log_path), "json", "direct", "done",
                    "reportedip crowdsec abuseipdb", "y",
                ])
            for path in denied:
                self.assertIn(f"Could not check {path}", output)
            self.assertNotIn("Seed ", output)
            self.assertIn("mojatinysec-reputation-update@reportedip.timer", output)
            saved = mojatinysec.Config(config)
            self.assertEqual(saved.sources[0].path, log_path)
            self.assertEqual(saved.reportedip, mojatinysec.REPORTEDIP_FILE)

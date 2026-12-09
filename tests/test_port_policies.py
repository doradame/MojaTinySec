import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import mojatinysec as sec


class PortPolicyTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.database = self.root / "country.csv"
        self.database.write_text("192.0.2.0,192.0.2.255,IT\n2001:db8:1::,2001:db8:1::23,IT\n")
        self.imaps = {
            "name": "imaps", "tcp": [993], "allow": ["198.51.100.3/32"],
            "geo": {"mode": "allow", "countries": ["IT"], "database": str(self.database), "format": "dbip"},
        }

    def config(self, **fields):
        raw = {"mode": "enforce", "scope": {"interfaces": ["lo"], "tcp": [443]},
               "port_policies": [self.imaps]}
        return sec.Config(raw=raw | fields)

    def test_dedicated_port_uses_its_own_geo_and_allow_sets(self):
        config = self.config(scope={"interfaces": ["lo"], "tcp": [443, 993]}, publish_lock={"enabled": True})
        script = sec.Data(config).ruleset(config, trial=True)
        self.assertIn("tcp dport { 443 } ip saddr @trialban4", script)
        self.assertIn("tcp dport { 993 } ip saddr != @geo_p1_4", script)
        self.assertIn("tcp dport { 993 } ip6 saddr @allow_p1_6", script)
        self.assertIn("add element inet mojatinysec allow_p1_4 { 198.51.100.3/32 }", script)
        self.assertNotIn("tcp dport { 993 } ip saddr @ban4", script)
        self.assertNotIn("tcp dport { 993 } ip saddr @allow4", script)
        self.assertIn("ct original proto-dst != { 443, 993 }", script)
        self.assertEqual(config.default_ports["tcp"], (443,))

    def test_publish_lock_does_not_infer_approval_from_a_dedicated_policy(self):
        config = self.config(publish_lock={"enabled": True})
        script = sec.publish_lock_script(config)
        self.assertIn("ct original proto-dst != { 443 }", script)
        self.assertNotIn("993", script)

    def test_port_only_enforcement_and_udp_port_distinction(self):
        udp = self.imaps | {"name": "udp-993", "tcp": [], "udp": [993]}
        config = self.config(scope={"interfaces": ["lo"]}, port_policies=[self.imaps, udp])
        self.assertFalse(any(config.default_ports.values()))
        script = sec.Data(config).ruleset(config)
        self.assertIn("tcp dport { 993 } ip saddr != @geo_p1_4", script)
        self.assertIn("udp dport { 993 } ip saddr != @geo_p2_4", script)
        other = self.imaps | {"name": "overlap"}
        with self.assertRaisesRegex(ValueError, "overlapping TCP"):
            self.config(port_policies=[self.imaps, other])

    def test_dedicated_database_changes_are_monitored_and_budgeted(self):
        config = self.config(refresh_limits={"cidr_coverage_percent": 20})
        runtime = sec.Runtime(config, Mock())
        sets = dict(runtime.monitored_sets())
        self.assertEqual(list(sets["geo_p1_4"]), [("192.0.2.0/24", None)])
        self.assertEqual(list(sets["allow_p1_4"]), [("198.51.100.3/32", None)])
        original_signature = sec.signature(config)
        candidate = self.root / "candidate.csv"
        candidate.write_text("192.0.2.0,192.0.3.255,IT\n2001:db8:1::,2001:db8:1::23,IT\n")
        report = sec.check_feed_replacement(config, "geo", candidate, False, port_policy="imaps", report=True)
        self.assertTrue(report["ipv4"]["exceeds_limit"])
        candidate.replace(self.database)
        self.assertNotEqual(sec.signature(config), original_signature)
        with self.assertRaisesRegex(ValueError, r"geo \(imaps\) IPv4 update"):
            sec.validate_data_update(config, runtime.data, sec.Data(config), 0)

    def test_explain_selects_the_active_port_policy(self):
        config = self.config()
        (self.root / "active.json").write_text(json.dumps(sec.active_report(config)))
        ip = sec.address("203.0.113.1")
        with patch.multiple(sec, RUN_DIR=self.root, firewall_exists=Mock(return_value=True), recent_audit=Mock(return_value=[])):
            self.assertEqual(sec.explain(config, ip)["decision"], "port_required")
            self.assertEqual(sec.explain(config, ip, 25)["decision"], "port_out_of_scope")
            with patch.object(sec, "kernel_member", return_value=None) as member:
                report = sec.explain(config, ip, 993)
                self.assertEqual(report["decision"], "geo_allow")
                self.assertEqual(report["port_policy"], "imaps")
                self.assertEqual([call.args[0] for call in member.call_args_list], ["allow_p1_", "geo_p1_"])
            with patch.object(sec, "kernel_member", side_effect=[None, None, "banned"]) as member:
                self.assertEqual(sec.explain(config, ip, 443)["decision"], "banned")
                self.assertEqual([call.args[0] for call in member.call_args_list], ["allow", "rep", "ban"])

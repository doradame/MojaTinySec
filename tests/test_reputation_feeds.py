from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import mojatinysec as sec


class ReputationFeedTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.reported = self.root / "reportedip.csv"
        self.drop = self.root / "drop.json"
        self.now = sec.utc_seconds("2026-11-29T09:00:00Z")
        self.config = sec.Config(raw={"mode": "enforce", "scope": {"interfaces": ["eth0"], "tcp": [443]},
                                      "allow": ["11.123.1.1/32"],
                                      "reputation": {"reportedip_file": str(self.reported),
                                                     "spamhaus_drop_file": str(self.drop)}})

    def reported_snapshot(self):
        content = (b"ip,confidence,categories,last_reported\n"
                   b"8.8.8.8,90,15;19,2026-11-29 04:00:00\n"
                   b"8.8.4.4,89,15,2026-11-29 04:00:00\n"
                   b"9.9.9.9,100,24,2026-11-29 04:00:00\n"
                   b"8.26.56.26,95,15,2026-11-21 04:00:00\n"
                   b"2606:4700:4700::1111,91,16,2026-11-22 10:00:00\n"
                   b"10.0.0.1,100,21,2026-11-29 04:00:00\n")
        metadata = {"generatedAt": "2026-11-29", "totalIPs": 6,
                    "checksums": {"blacklist-all.csv": sha256(content).hexdigest()}}
        return metadata, content

    def drop_snapshot(self, *prefixes, stamp=None):
        return ([{"cidr": prefix, "sblid": "SBL000"} for prefix in prefixes] +
                [{"type": "metadata", "timestamp": self.now if stamp is None else stamp,
                  "records": len(prefixes), "copyright": "Test", "terms": "https://example.org/terms/"}])

    def test_reportedip_preserves_attribution_and_per_entry_expiry(self):
        metadata, content = self.reported_snapshot()
        with patch.object(sec, "fetch_feed", side_effect=[json.dumps(metadata).encode(), content]), \
                patch.object(sec.time, "time", return_value=self.now):
            sec.update_reputation(self.config, "reportedip", Mock())
            entries = sec.reputation_entries(self.reported, 90)
        self.assertEqual(entries, {sec.address("8.8.8.8"): sec.utc_seconds("2026-12-02"),
                                   sec.address("2606:4700:4700::1111"): self.now + 3600})
        self.assertIn("CC BY 4.0", self.reported.read_text())
        self.assertEqual(self.reported.stat().st_mode & 0o777, 0o640)
        self.assertFalse(self.drop.exists())

    def test_reportedip_rejects_mismatched_snapshot_without_replacing_feed(self):
        metadata, content = self.reported_snapshot()
        self.reported.write_text("previous file")
        with patch.object(sec, "fetch_feed", side_effect=[json.dumps(metadata).encode(), content + b"\n"]), \
                self.assertRaisesRegex(ValueError, "checksum"):
            sec.update_reputation(self.config, "reportedip", Mock())
        self.assertEqual(self.reported.read_text(), "previous file")

    def test_drop_uses_same_scope_and_expiry_in_preview_and_kernel(self):
        self.reported.write_text(f"ip,score,expires_at\n8.8.8.8,91,{self.now + 600}\n")
        records4 = self.drop_snapshot("11.123.0.0/16", "11.123.1.0/24")
        records6 = self.drop_snapshot("2600:1234:5::/48")
        payloads = ["\n".join(map(json.dumps, records)).encode() for records in (records4, records6)]
        with patch.object(sec, "fetch_feed", side_effect=payloads), patch.object(sec.time, "time", return_value=self.now):
            sec.update_reputation(self.config, "spamhaus-drop", Mock())
            data = sec.Data(self.config)
            script = data.ruleset(self.config)
        self.assertEqual(json.loads(self.drop.read_text()), {"ipv4": records4, "ipv6": records6})
        for value in ("11.123.9.1", "2600:1234:5::abcd"):
            self.assertEqual(data.reason(self.config, sec.address(value), self.now), "spamhaus_drop")
            self.assertIsNone(data.reason(self.config, sec.address(value), self.now + sec.SPAMHAUS_DROP_LIFETIME))
        self.assertIsNone(data.reason(self.config, sec.address("11.124.0.1"), self.now))
        self.assertEqual(data.reason(self.config, sec.address("8.8.8.8"), self.now), "reportedip")
        self.assertIn("drop4 { type ipv4_addr; flags interval,timeout;", script)
        self.assertIn("11.123.0.0/16 timeout 172800s", script)
        self.assertNotIn("11.123.1.0/24 timeout", script)
        self.assertIn("2600:1234:5::/48 timeout 172800s", script)
        self.assertIn('iifname { "eth0" } fib daddr type local tcp dport { 443 } ip saddr @drop4', script)
        self.assertLess(script.index("saddr @allow4"), script.index("saddr @drop4"))
        self.assertIn("drop4", dict(data.feed_entries(self.config, 4)))

    def test_drop_rejects_overbroad_or_wrong_family_snapshots(self):
        for bad in ("0.0.0.0/0", "2600:1234:5::/48", "10.0.0.0/8", "224.0.0.0/4"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sec.drop_networks(self.drop_snapshot(bad), 4, self.now)
        stale = self.drop_snapshot("11.123.0.0/16", stamp=self.now - sec.SPAMHAUS_DROP_LIFETIME)
        self.assertEqual(sec.drop_networks(stale, 4, self.now), ((), self.now))

    def test_timer_skips_feeds_absent_from_config(self):
        config = sec.Config(raw={})
        with patch.object(sec, "fetch_feed") as fetch:
            for provider in ("reportedip", "spamhaus-drop"):
                sec.update_reputation(config, provider, Mock(), if_configured=True)
            fetch.assert_not_called()

    def test_abuseipdb_seeds_proposal_using_local_key_and_skips_inactive_timer(self):
        updater = Path(__file__).resolve().parents[1] / "examples/update-abuseipdb"
        main = runpy.run_path(str(updater))["main"]
        output = self.root / "abuseipdb-reputation.csv"
        installed = self.root / "config.json"
        proposal = self.root / "proposed.json"
        key = self.root / "abuseipdb.key"
        installed.write_text("{}")
        proposal.write_text(json.dumps({"reputation": {"file": str(output)}}))
        key.write_text("synthetic-test-key\n")
        key.chmod(0o600)
        download = Mock(return_value={"meta": {"generatedAt": "2026-11-29T08:00:00Z"},
                                      "data": [{"ipAddress": "192.0.2.10", "abuseConfidenceScore": 100}]})
        with patch.dict(main.__globals__, {"OUTPUT": output, "KEY_FILE": key, "CONFIG": installed, "download": download}), \
                patch.dict(os.environ, {}, clear=True), patch.object(sec.time, "time", return_value=self.now):
            with patch.object(sys, "argv", [str(updater), "--if-configured"]):
                main()
            download.assert_not_called()
            with patch.object(sys, "argv", [str(updater), "-c", str(proposal)]), patch("builtins.print"):
                main()
        download.assert_called_once_with("synthetic-test-key")
        self.assertIn("192.0.2.10,100,", output.read_text())

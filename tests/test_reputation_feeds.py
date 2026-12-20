import errno
import gzip
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from base64 import b64decode
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from struct import pack
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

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

    def test_public_feed_downloads_and_redirects_require_https(self):
        with patch.object(sec, "build_opener") as opener:
            with self.assertRaisesRegex(ValueError, "require HTTPS"):
                sec.fetch_feed("http://feed.example.test/list")
            opener.assert_not_called()
        handler = sec.HTTPSFeedRedirect()
        original = Request("https://feed.example.test/list")
        with self.assertRaisesRegex(ValueError, "redirects require HTTPS"):
            handler.redirect_request(original, None, 302, "Found", {}, "http://cdn.example.test/list")
        redirected = handler.redirect_request(original, None, 302, "Found", {}, "https://cdn.example.test/list")
        self.assertEqual(redirected.full_url, "https://cdn.example.test/list")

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

    def test_drop_updates_ipv4_while_retaining_expired_ipv6(self):
        expired = self.now - sec.SPAMHAUS_DROP_LIFETIME
        old4 = self.drop_snapshot("11.123.0.0/16", stamp=expired)
        old6 = self.drop_snapshot("2600:1234:5::/48", stamp=expired)
        self.drop.write_text(json.dumps({"ipv4": old4, "ipv6": old6}))
        new4 = self.drop_snapshot("11.124.0.0/16")
        payloads = ["\n".join(map(json.dumps, records)).encode() for records in (new4, old6)]
        audit = Mock()
        with patch.object(sec, "fetch_feed", side_effect=payloads), patch.object(sec.time, "time", return_value=self.now):
            sec.update_reputation(self.config, "spamhaus-drop", audit)
        self.assertEqual(json.loads(self.drop.read_text()), {"ipv4": new4, "ipv6": old6})
        self.assertEqual(sec.spamhaus_entries(self.drop, self.now)[6], ((), self.now))
        audit.emit.assert_any_call("reputation_update_partial", 4, provider="spamhaus-drop",
                                   skipped={"ipv6": "expired Spamhaus DROP IPv6 snapshot"})

    def test_drop_publication_is_locked_without_a_refresh_budget(self):
        with sec.publish_reputation(self.config, self.drop, "spamhaus-drop", False) as first:
            first.write("{}")
            with self.assertRaises(BlockingIOError):
                with sec.publish_reputation(self.config, self.drop, "spamhaus-drop", False):
                    self.fail("overlapping DROP publication acquired the lock")

    def test_drop_can_replace_malformed_snapshot_with_two_fresh_downloads(self):
        self.drop.write_text('{"ipv4": [], "ipv6": null}')
        snapshot = {"ipv4": self.drop_snapshot("11.123.0.0/16"),
                    "ipv6": self.drop_snapshot("2600:1234:5::/48")}
        payloads = ["\n".join(map(json.dumps, records)).encode() for records in snapshot.values()]
        with patch.object(sec, "fetch_feed", side_effect=payloads), patch.object(sec.time, "time", return_value=self.now):
            sec.update_reputation(self.config, "spamhaus-drop", Mock())
        self.assertEqual(json.loads(self.drop.read_text()), snapshot)

    def test_drop_rejects_overbroad_or_wrong_family_snapshots(self):
        for bad in ("0.0.0.0/0", "2600:1234:5::/48", "10.0.0.0/8", "224.0.0.0/4"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sec.drop_networks(self.drop_snapshot(bad), 4, self.now)
        stale = self.drop_snapshot("11.123.0.0/16", stamp=self.now - sec.SPAMHAUS_DROP_LIFETIME)
        self.assertEqual(sec.drop_networks(stale, 4, self.now), ((), self.now))

    def test_public_updaters_accept_same_snapshot_after_more_than_a_day(self):
        manifest, content = self.reported_snapshot()
        content = b"".join(content.splitlines(keepends=True)[:2])
        manifest.update(totalIPs=1, checksums={"blacklist-all.csv": sha256(content).hexdigest()})
        feeds = {
            "reportedip": (self.reported, [json.dumps(manifest).encode(), content], "snapshot date"),
            "spamhaus-drop": (self.drop, [
                "\n".join(map(json.dumps, self.drop_snapshot(prefix))).encode()
                for prefix in ("11.123.0.0/16", "2600:1234:5::/48")
            ], "expired Spamhaus DROP"),
        }
        for provider, (path, payloads, expired_message) in feeds.items():
            with self.subTest(provider=provider), patch.object(sec.time, "time") as clock:
                clock.return_value = self.now
                with patch.object(sec, "fetch_feed", side_effect=payloads):
                    sec.update_reputation(self.config, provider, Mock())
                original = path.read_bytes()
                clock.return_value += 25 * 3600
                with patch.object(sec, "fetch_feed", side_effect=payloads):
                    sec.update_reputation(self.config, provider, Mock())
                self.assertEqual(path.read_bytes(), original)
                clock.return_value += 3 * 86400
                with patch.object(sec, "fetch_feed", side_effect=payloads), self.assertRaisesRegex(ValueError, expired_message):
                    sec.update_reputation(self.config, provider, Mock())
                self.assertEqual(path.read_bytes(), original)

    def test_timer_skips_feeds_absent_from_config(self):
        config = sec.Config(raw={})
        with patch.object(sec, "fetch_feed") as fetch, patch.object(sec, "crowdsec_credentials") as credentials:
            for provider in ("reportedip", "spamhaus-drop", "crowdsec"):
                sec.update_reputation(config, provider, Mock(), if_configured=True)
            fetch.assert_not_called()
            credentials.assert_not_called()

    def test_crowdsec_download_targets_official_endpoint_and_decodes_gzip(self):
        payload = b"8.8.8.8\n2606:4700:4700::1111\n"
        compressed = io.BytesIO(gzip.compress(payload))
        compressed.status = 200
        compressed.headers = {"Content-Encoding": "gzip"}
        with patch.object(sec, "build_opener") as opener:
            opener.return_value.open.return_value = compressed
            self.assertEqual(sec.download_crowdsec("test01", "fixture", "test-clé"), payload)
        opener_handler = opener.call_args.args[0]
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://admin.api.crowdsec.net/v1/integrations/test01/content")
        self.assertEqual(b64decode(request.get_header("Authorization").split()[1]).decode(), "fixture:test-clé")
        self.assertIsNone(opener_handler.redirect_request(request, None, 302, "", {}, "https://example.org/"))

    def test_crowdsec_caps_compressed_bytes_even_for_empty_output(self):
        compressed = io.BytesIO(gzip.compress(b"") * 16)
        compressed.status = 200
        compressed.headers = {"Content-Encoding": "gzip"}
        with patch.object(sec, "build_opener") as opener, patch.object(sec, "MAX_FEED_BYTES", 64):
            opener.return_value.open.return_value = compressed
            with self.assertRaisesRegex(ValueError, "feed size limit"):
                sec.download_crowdsec("test01", "fixture", "fixture")

    def test_crowdsec_provider_error_omits_response_content(self):
        error = HTTPError("https://example.org/", 403, "Forbidden", {}, io.BytesIO(b"synthetic-private-data"))
        with patch.object(sec, "build_opener") as opener:
            opener.return_value.open.side_effect = error
            with self.assertRaisesRegex(ValueError, r"^CrowdSec request failed \(HTTP 403\)$"):
                sec.download_crowdsec("test01", "fixture", "fixture")

    def test_crowdsec_updates_exact_hosts_at_most_once_a_day(self):
        output = self.root / "crowdsec.csv"
        key = self.root / "crowdsec.json"
        sec.atomic_json(key, {"integration_id": "test01", "username": "fixture", "password": "fixture"}, mode=0o640)
        self.config = sec.Config(raw=self.config.raw | {"reputation": {"crowdsec_file": str(output)}})
        audit = Mock()
        payload = b"# sample\n8.8.8.8\n8.8.8.8/32\n2606:4700:4700::1111/128\n10.0.0.1\n"
        with patch.object(sec, "download_crowdsec", return_value=payload) as download, \
                patch.object(sec.time, "time", return_value=self.now) as clock:
            with self.assertRaisesRegex(ValueError, "0600"):
                sec.update_reputation(self.config, "crowdsec", audit, credentials_file=key)
            download.assert_not_called()
            key.chmod(0o600)
            sec.update_reputation(self.config, "crowdsec", audit, credentials_file=key)
            original = output.read_bytes()
            data = sec.Data(self.config)
            self.assertEqual(data.reason(self.config, sec.address("8.8.8.8"), self.now), "crowdsec")
            self.assertIsNone(data.reason(self.config, sec.address("8.8.8.9"), self.now))
            self.assertIn("saddr @crowdsec6 counter drop", data.ruleset(self.config))
            self.assertEqual(len(data.crowdsec), 2)
            self.assertIsNone(data.reason(self.config, sec.address("8.8.8.8"), self.now + 2 * sec.CROWDSEC_INTERVAL))
            clock.return_value += sec.CROWDSEC_INTERVAL - 1
            sec.update_reputation(self.config, "crowdsec", audit, credentials_file=key)
            download.assert_called_once()
            self.assertEqual(audit.emit.call_args.kwargs["reason"], "download_interval")
            clock.return_value += 1
            download.return_value = b"8.8.8.0/24\n"
            with self.assertRaisesRegex(ValueError, "Disable IP aggregation"):
                sec.update_reputation(self.config, "crowdsec", audit, credentials_file=key)
            self.assertEqual(output.read_bytes(), original)
            sec.update_reputation(self.config, "crowdsec", audit, credentials_file=key)
        self.assertEqual(download.call_count, 2)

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
                                      "data": [{"ipAddress": "8.8.8.8", "abuseConfidenceScore": 100}]})
        with patch.dict(main.__globals__, {"OUTPUT": output, "KEY_FILE": key, "CONFIG": installed, "download": download}), \
                patch.dict(os.environ, {}, clear=True), patch.object(sec.time, "time", return_value=self.now):
            with patch.object(sys, "argv", [str(updater), "--if-configured"]):
                main()
            download.assert_not_called()
            with patch.object(sys, "argv", [str(updater), "-c", str(proposal)]), patch("builtins.print"):
                main()
        download.assert_called_once_with("synthetic-test-key")
        self.assertIn("8.8.8.8,100,", output.read_text())

    def test_abuseipdb_checks_change_budget_before_replacement(self):
        project = Path(__file__).resolve().parents[1]
        updater = project / "examples/update-abuseipdb"
        main = runpy.run_path(str(updater))["main"]
        output = self.root / "abuseipdb-reputation.csv"
        policy = self.root / "config.json"
        key = self.root / "abuseipdb.key"
        now = int(time.time())
        original = f"ip,score,expires_at\n192.0.2.20,100,{now + 7200}\n"
        output.write_text(original)
        policy.write_text(json.dumps({"reputation": {"file": str(output)}, "refresh_limits": {"reputation_changes": 1}}))
        key.write_text("synthetic-test-key\n")
        key.chmod(0o600)
        payload = {"meta": {"generatedAt": datetime.fromtimestamp(now, timezone.utc).isoformat()},
                   "data": [{"ipAddress": "8.8.8.8", "abuseConfidenceScore": 100}]}

        def verify(command, *, check):
            return subprocess.run([command[0], str(project / "mojatinysec.py"), *command[2:]],
                                  check=check, capture_output=True)

        with patch.dict(main.__globals__, {"OUTPUT": output, "KEY_FILE": key, "CONFIG": policy,
                                          "download": Mock(return_value=payload),
                                          "subprocess": SimpleNamespace(run=verify)}):
            argv = [str(updater), "--if-configured"]
            with patch.object(sys, "argv", argv), self.assertRaises(subprocess.CalledProcessError):
                main()
            self.assertEqual(output.read_text(), original)
            with patch.object(sys, "argv", [*argv, "--approve-large-change"]), patch("builtins.print"):
                main()
            self.assertIn("8.8.8.8,100,", output.read_text())

    def test_abuseipdb_filters_non_global_hosts_and_merges_mapped_addresses(self):
        updater = Path(__file__).resolve().parents[1] / "examples/update-abuseipdb"
        feed_rows = runpy.run_path(str(updater))["feed_rows"]
        rows = [("8.8.8.8", 95), ("::ffff:8.8.8.8", 99), ("::ffff:10.0.0.1", 100), ("127.0.0.1", 100),
                ("fe80::1", 100), ("224.0.0.1", 100), ("100.64.0.1", 100), ("2001:4860:4860::8888", 98)]
        payload = {"meta": {"generatedAt": datetime.fromtimestamp(self.now, timezone.utc).isoformat()},
                   "data": [{"ipAddress": ip, "abuseConfidenceScore": score} for ip, score in rows]}
        self.assertEqual(feed_rows(payload, self.now), [("8.8.8.8", 99, self.now + 172800),
                                                       ("2001:4860:4860::8888", 98, self.now + 172800)])

    def test_feed_publication_preserves_the_existing_read_acl(self):
        self.reported.write_text("before")
        acl = pack("<I", 2) + b"".join(pack("<HHI", *entry) for entry in
                                      ((1, 6, 0xFFFFFFFF), (2, 4, 65534), (4, 0, 0xFFFFFFFF),
                                       (16, 4, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF)))
        try:
            os.setxattr(self.reported, "system.posix_acl_access", acl)
        except OSError as error:
            if error.errno == errno.ENOTSUP:
                self.skipTest("filesystem does not support POSIX access ACLs")
            raise
        before = self.reported.stat()
        with sec.publish_reputation(sec.Config(raw={}), self.reported, "reportedip", False) as out:
            out.write("after")
        self.assertNotEqual(self.reported.stat().st_ino, before.st_ino)
        self.assertEqual(self.reported.stat().st_gid, before.st_gid)
        self.assertEqual(os.getxattr(self.reported, "system.posix_acl_access"), acl)

    def test_feed_file_supports_relative_and_absolute_archive_links(self):
        target = self.root / "feed.csv"
        target.write_text("ip\n")
        subdir = self.root / "current"
        subdir.mkdir()
        for path, destination in ((self.root / "relative.csv", target.name),
                                  (self.root / "absolute.csv", target),
                                  (subdir / "relative.csv", "../feed.csv"),
                                  (subdir / "absolute.csv", target)):
            with self.subTest(path=path):
                path.symlink_to(destination)
                with sec.feed_file(path, 1024) as file:
                    self.assertEqual(file.read(), b"ip\n")

    def test_feed_file_rejects_an_untrusted_owner_and_chained_leaf_links(self):
        target = self.root / "feed.csv"
        target.write_text("ip\n")
        sibling = self.root / "current.csv"
        sibling.symlink_to(target.name)
        descriptor_stat = os.fstat

        def foreign_link(descriptor):
            info = descriptor_stat(descriptor)
            if stat.S_ISLNK(info.st_mode):
                return SimpleNamespace(st_uid=os.geteuid() + 1)
            return info

        with patch.object(sec.os, "fstat", side_effect=foreign_link), self.assertRaisesRegex(ValueError, "symlink owner"):
            with sec.feed_file(sibling, 1024):
                pass
        chained = self.root / "chained.csv"
        chained.symlink_to(sibling.name)
        with self.assertRaises(OSError):
            with sec.feed_file(chained, 1024):
                pass

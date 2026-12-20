import gzip
import json
import subprocess
import tempfile
import time
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import Mock, patch
from zipfile import ZipFile

import mojatinysec as sec


class ResilienceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / "access.jsonl"
        self.path.touch()
        self.raw = {
            "mode": "enforce",
            "scope": {"interfaces": ["eth0"], "tcp": [443]},
            "sources": [{"name": "edge", "path": str(self.path), "format": "json"}],
            "rules": [{"name": "probe", "paths": ["/test"], "ban_seconds": 60}],
        }
        patcher = patch.object(sec, "RUN_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def runtime(self, **settings):
        instance = sec.Runtime(sec.Config(raw=self.raw | settings), Mock())
        self.addCleanup(instance.followers[0].close)
        return instance

    def write(self, *addresses):
        with self.path.open("a") as log:
            for ip in addresses:
                log.write(json.dumps({"ts": time.time(), "ip": ip, "peer_ip": ip,
                                      "path": "/test", "status": 404}) + "\n")

    def test_rotating_ipv6s_reach_subnet_threshold(self):
        runtime = self.runtime(rules=[{"name": "probe", "paths": ["/test"], "hits": 3}])
        with patch.object(sec, "nft") as nft:
            runtime.process()
            self.write("2001:db8::1", "2001:db8:0:1::1", "2001:db8::2")
            runtime.process()
            nft.assert_not_called()
            self.write("2001:db8::3")
            runtime.process()
        self.assertIn("ban6net { 2001:db8:: timeout", nft.call_args.kwargs["script"])
        self.assertIn("ip6 saddr & ffff:ffff:ffff:ffff:: @ban6net",
                      runtime.data.ruleset(runtime.config))
        self.assertEqual(runtime.audit.emit.call_args.kwargs["ban_target"], "2001:db8::/64")

    def test_full_ip6_set_does_not_stop_following_or_block_ipv4(self):
        runtime = self.runtime()
        full = subprocess.CalledProcessError(1, "nft", stderr="No space left on device")
        with patch.object(sec, "nft", side_effect=[full, Mock(), Mock()]) as nft:
            runtime.process()
            self.write("2001:db8::9", "192.0.2.19")
            runtime.process()
            self.assertEqual(len(runtime.pending), 1)
            self.assertIn("192.0.2.19", nft.call_args.kwargs["script"])
            self.write("192.0.2.20")
            runtime.retry_bans.clear()
            nft.side_effect = None
            runtime.process()
            self.assertFalse(runtime.pending)
        events = [call.args[0] for call in runtime.audit.emit.call_args_list]
        self.assertEqual(events.count("ban"), 3)
        self.assertIn("ban_set_full", events)

    def test_nft_timeout_retries_with_existing_follower_position(self):
        runtime = self.runtime()
        timeout = subprocess.TimeoutExpired("nft", 30, stderr=b"timed out")
        with patch.object(sec, "nft", side_effect=[timeout, Mock()]):
            runtime.process()
            self.write("192.0.2.9")
            runtime.process()
            runtime.retry_bans.clear()
            runtime.process()
        events = [call.args[0] for call in runtime.audit.emit.call_args_list]
        self.assertEqual(events, ["ban_batch_failed", "ban"])
        self.assertFalse(runtime.pending)

    def test_report_local_ban_only_after_successful_firewall_retry(self):
        runtime = self.runtime()
        runtime.config.fleet_report_local_bans = True
        runtime.fleet_probe = Mock()
        runtime.fleet_probe.outbox.get_nowait.side_effect = sec.Empty
        with patch.object(sec, "nft", side_effect=[subprocess.TimeoutExpired("nft", 5), None]):
            runtime.process()
            self.write("8.8.8.8")
            runtime.process()
            runtime.fleet_probe.local_ban.assert_not_called()
            runtime.retry_bans.clear()
            runtime.process()
        ip, source, rule, _ = runtime.fleet_probe.local_ban.call_args.args
        self.assertEqual((str(ip), source, rule), ("8.8.8.8", "edge", "probe"))

    def test_capacity_retries_continue_between_rate_limited_audit_events(self):
        runtime = self.runtime()
        full = subprocess.CalledProcessError(1, "nft", stderr="No space left on device")
        with patch.object(sec, "nft", side_effect=full) as nft, patch.object(sec.time, "monotonic") as clock:
            clock.return_value = 100
            runtime.process()
            self.write("2001:db8::9")
            for instant in (100, 102, 104, 158, 160):
                clock.return_value = instant
                runtime.process()
        self.assertEqual(nft.call_count, 5)
        events = [call for call in runtime.audit.emit.call_args_list if call.args[0] == "ban_set_full"]
        self.assertEqual([event.kwargs["attempts"] for event in events], [1, 4])
        self.assertEqual(len(runtime.pending), 1)

    def test_table_recovery_restores_only_unexpired_bans(self):
        runtime = self.runtime()
        runtime.store = sec.BanStore()
        self.addCleanup(runtime.store.db.close)
        now = time.time()
        runtime.store.save([(False, sec.address("2001:db8::"), now + 30),
                            (False, sec.address("192.0.2.5"), now - 1),
                            (True, sec.address("192.0.2.7"), now + 30)])
        with patch.object(sec, "firewall_snapshot", return_value=None), patch.object(sec, "nft") as nft:
            runtime.check_firewall()
        script = nft.call_args.kwargs["script"]
        self.assertIn("ban6net { 2001:db8:: timeout", script)
        self.assertNotIn("192.0.2.5", script)
        self.assertNotIn("192.0.2.7", script)
        self.assertEqual(runtime.audit.emit.call_args.kwargs["bans"], 1)

    def test_unban_invalidates_ipv6_cooldown_and_snapshot(self):
        runtime = self.runtime()
        runtime.store = sec.BanStore()
        self.addCleanup(runtime.store.db.close)

        def transact(*args, script, **_kwargs):
            if "delete element inet mojatinysec ban6 {" in script:
                raise subprocess.CalledProcessError(1, args, stderr="No such file or directory")

        with patch.object(sec, "nft", side_effect=transact) as nft:
            runtime.process()
            self.write("2001:db8::5")
            runtime.process()
            self.assertEqual(len(runtime.store.active(False)), 1)
            result = runtime.command({"action": "unban", "ip": "2001:db8::6", "trial": False})
            self.assertEqual(result["ban_target"], "2001:db8::/64")
            self.assertFalse(runtime.store.active(False))
            self.assertIn("delete element inet mojatinysec ban6net", nft.call_args_list[-2].kwargs["script"])
            self.write("2001:db8::7")
            runtime.process()
            self.assertIn("add element inet mojatinysec ban6net", nft.call_args.kwargs["script"])

    def test_direct_docker_gateway_warns_and_never_queues_bans(self):
        runtime = self.runtime()
        runtime.local_peers = {sec.address("172.17.0.1")}
        with patch.object(sec, "nft") as nft:
            runtime.process()
            self.write("172.17.0.1")
            runtime.process()
            nft.assert_not_called()
        self.assertEqual(runtime.counts, Counter({("edge", "direct_local_peer"): 1}))
        audit = Mock()
        with patch.object(sec, "local_addresses", return_value=runtime.local_peers), patch.object(
                sec.socket, "if_nameindex", return_value=[(2, "eth0")]), patch.object(sec, "nft"):
            self.assertEqual(sec.doctor(runtime.config, runtime.data, audit), 0)
        audit.emit.assert_any_call("direct_local_peer", 4, source="edge", count=1)

    def test_private_peers_require_opt_in_per_source(self):
        source = self.raw["sources"][0]
        for allow in (False, True):
            with self.subTest(allow=allow):
                runtime = self.runtime(sources=[{**source, "allow_private_clients": allow}])
                with patch.object(sec, "nft") as nft:
                    runtime.process()
                    self.write("10.20.0.5", "100.64.0.2", "fd00::12")
                    runtime.process()
                self.assertEqual(runtime.counts[("edge", "direct_private_peer")], 3)
                self.assertEqual(nft.call_count, 2 if allow else 0)

    def test_backlogged_follower_drains_before_next_sleep(self):
        runtime = self.runtime(mode="observe", rules=[])
        sleeps = []

        def sleep(_):
            sleeps.append(True)
            if len(sleeps) == 1:
                self.write(*(["192.0.2.41"] * 100))
            else:
                runtime.running = False

        with patch.object(sec, "FOLLOW_CHUNK", 256), patch.dict(sec.os.environ, {"NOTIFY_SOCKET": ""}), \
             patch.object(sec.signal, "signal"), patch.object(sec.time, "sleep", side_effect=sleep), \
             patch.object(sec, "local_addresses", return_value=set()), \
             patch.object(sec, "parse_event", wraps=sec.parse_event) as parse, \
             patch.object(runtime, "expire_trial", wraps=runtime.expire_trial) as tick:
            runtime.run()
        self.assertEqual(len(sleeps), 2)
        self.assertEqual(parse.call_count, 100)
        self.assertGreater(tick.call_count, 2)

    def test_rotation_rejects_a_symlink_even_to_the_original_inode(self):
        follower = sec.Follower(self.runtime().config.sources[0])
        self.addCleanup(follower.close)
        audit = Mock()
        self.assertEqual(list(follower.read(audit)), [])
        renamed = self.path.with_suffix(".old")
        self.path.rename(renamed)
        self.path.symlink_to(renamed)
        self.assertEqual(list(follower.read(audit)), [])
        self.assertFalse(follower.more)
        audit.emit.assert_called_once()
        self.assertEqual(audit.emit.call_args.args[0], "source_unavailable")

    def test_window_includes_jitter_but_excludes_old_events(self):
        runtime = self.runtime(rules=[{"name": "probe", "paths": ["/test"], "hits": 3, "window_seconds": 10}])
        source = runtime.config.sources[0]
        for stamp in (100.002, 100.001, 90.002, 50):
            record = {"ts": stamp, "ip": "192.0.2.5", "peer_ip": "192.0.2.5", "path": "/test", "status": 404}
            self.assertIsNone(runtime.policy.match(source, sec.parse_line(source, json.dumps(record))))
        record["ts"] = 100
        self.assertEqual(runtime.policy.match(source, sec.parse_line(source, json.dumps(record))).name, "probe")

    def test_path_aliases_and_malformed_apache_utf8_reach_policy(self):
        runtime = self.runtime(rules=[
            {"name": "probe", "paths": ["/wp-login.php"]},
            {"name": "admin", "prefixes": ["/admin/"]},
        ])
        source = runtime.config.sources[0]
        for path, expected in (("//wp-login.php", "probe"), ("/./wp-login.php?drop", "probe"),
                               ("/tmp/%2e%2e/admin//users", "admin")):
            record = {"ts": 100, "ip": "192.0.2.5", "peer_ip": "192.0.2.5", "path": path, "status": 404}
            self.assertEqual(runtime.policy.match(source, sec.parse_line(source, json.dumps(record))).name,
                             expected)
        apache = sec.Source("edge", self.path, "apache", "direct")
        line = b"1700000000123\t192.0.2.5\t192.0.2.5\tedge.example\tGET\t/\xff/../wp-login.php\t404\n"
        event = sec.parse_line(apache, line)
        self.assertEqual(runtime.policy.match(apache, event).name, "probe")

    def test_graylog_reresolves_without_losing_the_last_address_on_dns_error(self):
        audit = sec.Audit({})
        audit.graylog = {"host": "graylog.example", "port": 12201}
        audit.outbox = sec.Queue()
        audit.local = Mock()
        for item in ({"event": 1}, {"event": 2}, {"event": 3}, {"event": 4}, None):
            audit.outbox.put(item)
        first, second = ("192.0.2.1", 12201), ("192.0.2.2", 12201)
        remote = Mock(family=sec.socket.AF_INET)
        responses = [[(sec.socket.AF_INET, sec.socket.SOCK_DGRAM, 17, "", first)],
                     OSError("DNS unavailable"),
                     [(sec.socket.AF_INET, sec.socket.SOCK_DGRAM, 17, "", second)]]
        with patch.object(sec.time, "monotonic", side_effect=[0, 300, 310, 330]), \
             patch.object(sec.socket, "getaddrinfo", side_effect=responses) as resolve, \
             patch.object(sec.socket, "socket", return_value=remote):
            audit.forward()
        self.assertEqual(resolve.call_count, 3)
        self.assertEqual([call.args[1] for call in remote.sendto.call_args_list],
                         [first, first, first, second])
        audit.local.assert_called_once_with("graylog_dns_refresh_failed", 4, {})
        remote.close.assert_called_once()

    def test_country_fallback_and_dbip_gzip(self):
        geolite = self.root / "geolite.zip"
        with ZipFile(geolite, "w") as archive:
            archive.writestr("X-Locations-en.csv", "geoname_id,country_iso_code\n1,IT\n2,DE\n")
            archive.writestr("X-Blocks-IPv4.csv",
                             "network,geoname_id,registered_country_geoname_id\n192.0.2.0/24,,1\n")
            archive.writestr("X-Blocks-IPv6.csv",
                             "network,geoname_id,registered_country_geoname_id\n2001:db8::/32,2,1\n")
        self.assertEqual(list(map(str, sec.geo_blocks(geolite, {"IT"}))), ["192.0.2.0/24"])
        dbip = self.root / "dbip.csv.gz"
        with gzip.open(dbip, "wt") as file:
            file.write("192.0.2.0,192.0.2.255,IT\n2001:db8::,2001:db8::ffff,IT\n")
        config = sec.Config(raw={"geo": {"mode": "allow", "countries": ["IT"],
                                        "database": str(dbip), "format": "dbip"}})
        self.assertEqual(sec.Data(config).geo, {4: ("192.0.2.0/24",), 6: ("2001:db8::/112",)})

    def test_path_decoding_depends_on_log_format_and_application(self):
        self.assertEqual(sec.normalized_path("/api/%2e%2e/login", decoded=True), "/api/%2e%2e/login")
        self.assertEqual(sec.normalized_path("/api/%2e%2e/login"), "/login")
        self.assertEqual(sec.normalized_path("/api;x/login;y"), "/api;x/login;y")
        self.assertEqual(sec.normalized_path("/api;x/login;y", strip_parameters=True), "/api/login")

    def test_deadline_is_independent_of_socket_reads(self):
        with self.assertRaises(TimeoutError), sec.download_deadline(0.01):
            time.sleep(0.2)

    def test_mixed_family_dbip_reload_keeps_last_good_policy(self):
        feed = self.root / "countries.csv"
        feed.write_text("192.0.2.0,192.0.2.255,IT\n")
        runtime = self.runtime(geo={"mode": "allow", "format": "dbip", "countries": ["IT"],
                                    "database": str(feed)})
        original = runtime.data
        feed.write_text("192.0.2.0,2001:db8::ffff,IT\n")
        with patch.object(sec, "nft") as nft, patch.object(sec, "local_addresses", return_value=set()):
            runtime.refresh()
            with patch.object(sec, "load_policy_data") as load:
                runtime.refresh()
                load.assert_not_called()
            nft.assert_not_called()
        self.assertIs(runtime.data, original)
        self.assertEqual(runtime.audit.emit.call_args.args[0], "data_reload_failed")
        self.assertIn("mixed IP address families", runtime.audit.emit.call_args.kwargs["detail"])
        self.assertIn("line 1", runtime.audit.emit.call_args.kwargs["detail"])

    def test_unban_rejects_non_boolean_trial_without_touching_bans(self):
        runtime = self.runtime()
        with patch.object(sec, "remove_ban") as remove:
            for value in ("false", 0, 1, None):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "must be a boolean"):
                    runtime.command({"action": "unban", "ip": "192.0.2.4", "trial": value})
            remove.assert_not_called()

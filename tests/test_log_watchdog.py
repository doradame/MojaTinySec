import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import mojatinysec as sec


class LogWatchdogTests(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "access.jsonl"
        self.path.touch()
        self.rotated = self.path.with_suffix(".jsonl.1")
        self.audit = Mock()
        self.now = 1800000000

    def config(self, **source):
        return sec.Config(raw={
            "sources": [{"name": "edge", "path": str(self.path), "format": "json", **source}],
            "rules": [{"name": "fixture", "paths": ["/fixture"], "ban_seconds": 60}],
        })

    def events(self, audit=None):
        return [call.args[0] for call in (audit or self.audit).emit.call_args_list]

    def rotate(self):
        self.path.rename(self.rotated)
        self.path.touch()
        os.utime(self.path, (self.now - 10, self.now - 10))

    def write(self, file, ip):
        record = {"ts": self.now, "ip": ip, "peer_ip": ip, "path": "/fixture", "status": 404}
        with file.open("a") as out:
            out.write(json.dumps(record) + "\n")
        os.utime(file, (self.now, self.now))

    def test_running_watchdog_recovers_live_events_from_renamed_file(self):
        runtime = sec.Runtime(self.config(), self.audit)
        self.addCleanup(runtime.followers[0].close)
        with patch.object(sec.time, "time", return_value=self.now), patch.object(sec.time, "monotonic") as clock:
            clock.return_value = 100
            runtime.process()
            self.rotate()
            runtime.process()
            self.write(self.rotated, "192.0.2.20")
            clock.return_value = 105
            runtime.process()
            status = runtime.log_source_status(105)["edge"]
            self.assertEqual(status, {"state": "rotation_stalled", "last_line_at": self.now,
                                      "last_line_age_seconds": 0, "following_rotated": True})
            self.assertEqual(self.events().count("would_ban"), 1)

            still_open = self.path.with_suffix(".jsonl.2")
            self.rotated.rename(still_open)
            self.rotate()
            self.write(still_open, "192.0.2.22")
            clock.return_value = 106
            runtime.process()
            self.assertEqual(self.events().count("would_ban"), 2)

            self.write(self.path, "192.0.2.21")
            clock.return_value = 110
            runtime.process()
            clock.return_value = 115
            runtime.process()
        self.assertEqual(self.events().count("would_ban"), 3)
        self.assertEqual(self.events().count("source_rotation_stalled"), 1)
        self.assertEqual(self.events().count("source_rotation_recovered"), 1)
        self.assertEqual(runtime.log_source_status(116)["edge"]["last_line_age_seconds"], 6)
        self.assertIsNone(runtime.followers[0].retired)

    def test_restart_fallback_is_opt_in_and_does_not_replay(self):
        self.rotate()
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self.rotated.write_bytes(b"existing row\n")
                os.utime(self.rotated, (self.now, self.now))
                source, = self.config(rotation_fallback=enabled).sources
                follower = sec.Follower(source)
                try:
                    self.assertEqual(list(follower.read(self.audit, self.now, 100)), [])
                    follower.watch(self.audit, 100)
                    self.assertEqual(list(follower.read(self.audit, self.now, 101)), [])
                    with self.rotated.open("ab") as log:
                        log.write(b"new row\n")
                    expected = [b"new row"] if enabled else []
                    self.assertEqual(list(follower.read(self.audit, self.now, 102)), expected)
                finally:
                    follower.close()

    def test_silence_warns_once_and_only_a_complete_line_clears_it(self):
        with patch.object(sec.time, "monotonic", return_value=100):
            follower = sec.Follower(self.config(silent_seconds=10).sources[0])
        self.addCleanup(follower.close)
        self.assertEqual(list(follower.read(self.audit, self.now, 100)), [])
        self.path.write_bytes(b"incomplete")
        self.assertEqual(list(follower.read(self.audit, self.now, 110)), [])
        follower.watch(self.audit, 110)
        follower.watch(self.audit, 115)
        self.assertEqual(self.events(), ["source_silent"])
        self.assertEqual(follower.status(115)["state"], "silent")
        with self.path.open("ab") as file:
            file.write(b" line\n")
        self.assertEqual(list(follower.read(self.audit, self.now, 116)), [b"incomplete line"])
        self.assertEqual(self.events(), ["source_silent", "source_resumed"])
        self.assertEqual(follower.status(118)["last_line_age_seconds"], 2)

    def test_doctor_checks_stalled_rotation_and_writer_access(self):
        self.rotate()
        self.write(self.rotated, "192.0.2.20")
        self.path.parent.chmod(0o750)
        config = self.config(writer_uid=self.path.parent.stat().st_uid + 1)
        self.assertEqual(sec.doctor(config, sec.Data(config), self.audit), 1)
        self.assertEqual(self.events(), ["source_writer_traverse", "source_rotation_stalled", "doctor"])
        self.assertEqual(self.audit.emit.call_args_list[1].args[1], 3)
        self.audit.reset_mock()
        config = self.config(writer_uid=config.sources[0].writer_uid, writer_gid=self.path.parent.stat().st_gid)
        self.rotated.unlink()
        self.rotated.symlink_to(self.path)
        self.assertEqual(sec.doctor(config, sec.Data(config), self.audit), 0)
        self.assertEqual(self.events(), ["source_empty", "doctor"])
        self.audit.reset_mock()
        self.write(self.path, "192.0.2.21")
        with patch.object(sec.time, "time", return_value=self.now + sec.SOURCE_SILENT_SECONDS + 1):
            self.assertEqual(sec.doctor(config, sec.Data(config), self.audit), 0)
        self.assertEqual(self.events(), ["source_stale", "doctor"])

    def test_split_profile_reports_health_and_ignores_stale_generations(self):
        config = self.config()
        firewall = sec.FirewallRuntime(config, self.audit, None)
        client = Mock()
        client.request.side_effect = lambda action, **fields: firewall.engine_command({"action": action, **fields})
        with patch.object(sec, "Audit", return_value=self.audit):
            worker = sec.RemoteRuntime(client.request("policy"), client)
        self.addCleanup(worker.followers[0].close)
        with patch.object(sec.time, "time", return_value=self.now), patch.object(sec.time, "monotonic") as clock:
            clock.return_value = 100
            worker.process()
            self.write(self.path, "192.0.2.20")
            worker.process()
            worker.policy_update()
        self.assertEqual(firewall.log_source_status(102)["edge"]["last_line_age_seconds"], 2)
        self.assertIsNone(firewall.log_source_status(116))
        firewall.engine_generation = "different"
        self.assertIsNone(firewall.log_source_status(102))
        with self.assertRaisesRegex(ValueError, "inventory"):
            firewall.engine_command({"action": "policy", "generation": "different", "log_sources": {"unknown": {}}})

    def test_new_engine_omits_health_from_requests_to_old_firewall(self):
        client = Mock()
        client.request.return_value = {"generation": "old"}
        worker = sec.RemoteRuntime({"generation": "old", "trial": False, "config": self.config().raw}, client)
        worker.policy_update()
        client.request.assert_called_once_with("policy", generation="old")

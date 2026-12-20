import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import mojatinysec as sec
import mojatinysec_pulse as pulse


class PulseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for folder in ("net", "pressure"):
            (self.root / folder).mkdir()
        (self.root / "meminfo").write_text("MemTotal: 100 kB\nMemAvailable: 45 kB\nSwapTotal: 0 kB\n")
        (self.root / "pressure/io").write_text("some avg10=15.48 avg60=4\n")
        self.audit = Mock()

    def counters(self, ticks, rx):
        (self.root / "stat").write_text(f"cpu {ticks} 0 0 {ticks} 0 0 0 0 333 444\n")
        (self.root / "net/dev").write_text(f"a\nb\n eth0: {rx} 0 0 0 0 0 0 0 {2*rx} 0\n lo: 100 0 0 0 0 0 0 0 100 0\n")

    def test_strict_opt_in(self):
        for config in ({}, {"pulse": {}}, {"pulse": {"enabled": False}}):
            self.assertIsNone(sec.Runtime(sec.Config(raw=config), self.audit).pulse)
        for value in (None, 1, [], {"extra": True}, {"enabled": 1}, {"report_to_fleet": 0}, {"workloads": "true"},
                      {"limits": {"ram_pct": 101}}, {"limits": {"rx_kib_s": False}}, {"limits": {"disk": 12}}):
            with self.assertRaises(ValueError):
                sec.Config(raw={"pulse": value})

    def test_linux_rates_and_resets(self):
        self.counters(10, 0)
        fs = SimpleNamespace(f_blocks=100, f_bavail=20, f_bfree=25, f_frsize=1024)
        with patch.object(os, "statvfs", return_value=fs):
            values, previous = pulse.collect(self.root, ["eth0"], {}, 30)
            self.assertEqual(values, {"ram_pct": 55, "swap_pct": 0, "io_pct": 15, "disk_pct": 80})
            previous["cpu"][4] = 45  # Linux can report a lower iowait counter next time.
            self.counters(50, 30720)
            fs.f_bfree = 5
            values, current = pulse.collect(self.root, ["eth0"], previous, 10)
            self.assertEqual(values, {"ram_pct": 55, "swap_pct": 0, "io_pct": 15, "disk_pct": 80, "cpu_pct": 50,
                                      "rx_kib_s": 3, "tx_kib_s": 6, "growth_kib_s": 2})
            self.counters(10, 0)
            values, _ = pulse.collect(self.root, ["eth0"], current, 10)
            self.assertNotIn("cpu_pct", values)
            self.assertNotIn("rx_kib_s", values)
            self.assertNotIn("tx_kib_s", values)
            (self.root / "meminfo").write_text("MemTotal: 0\nMemAvailable: 1\n")
            (self.root / "pressure/io").write_bytes(b"\xff")
            fs.f_blocks = 0
            self.assertEqual(pulse.collect(self.root, ["missing"], {}, 10)[0], {})

    def test_persistence_hysteresis_adaptation_and_override(self):
        signal = pulse.Signal()
        for value in [10] * 30 + [85, 90, None, 90, 90]:
            self.assertIsNone(signal.update("cpu_pct", value, None))
        self.assertEqual(len(signal.history), 20)
        self.assertEqual(signal.update("cpu_pct", 85, None), "pulse_opened")
        self.assertEqual(signal.threshold, 70)
        for value in (90, 10, 68, 60):
            self.assertIsNone(signal.update("cpu_pct", value, None))
        self.assertEqual(signal.update("cpu_pct", 60, None), "pulse_resolved")
        for _ in range(4):
            self.assertIsNone(signal.update("cpu_pct", 85, 90))
        self.assertFalse(signal.active)

    @patch.object(os, "statvfs", return_value=SimpleNamespace(f_blocks=100, f_bavail=90, f_bfree=90, f_frsize=1024))
    def test_gaps_unknown_and_alert_lifecycle(self, _fs):
        monitor = pulse.Monitor({"limits": {"ram_pct": 50}}, ["eth0"], self.root)
        for stamp in (0, 5, 30, 180, 210, 240, 270):
            monitor.tick(stamp, self.audit)
            pulse.validate(monitor.report, int(time.time()))
        self.assertEqual(monitor.report["active"], ["ram_pct"])
        (self.root / "meminfo").unlink()
        monitor.tick(300, self.audit)
        self.assertIn("ram_pct", monitor.report["unknown"])
        self.assertEqual(monitor.report["active"], ["ram_pct"])
        (self.root / "meminfo").write_text("MemTotal: 100\nMemAvailable: 80\nSwapTotal: 20\nSwapFree: 14\n")
        for stamp in (330, 360):
            monitor.tick(stamp, self.audit)
        self.assertEqual(monitor.report["metrics"]["swap_pct"], 30)
        self.assertFalse(monitor.report["active"])
        events = [call.args[0] for call in self.audit.emit.call_args_list]
        self.assertEqual(events.count("pulse_opened"), 1)
        self.assertEqual(events.count("pulse_resolved"), 1)
        self.assertEqual(events.count("pulse_visibility"), 3)

    def test_attribution_local_only_and_pid_reuse(self):
        proc = self.root / "123"
        proc.mkdir()
        group = self.root / "system.slice" / ("docker-" + "a" * 64 + ".scope")
        group.mkdir(parents=True)
        (group / "memory.current").write_text("2048")
        monitor = pulse.Monitor({"workloads": True}, [], self.root, self.root)
        for i in range(3):
            fields = ["0"] * 22
            fields[11], fields[19], fields[21] = str(i * 5000), str(i // 2), "100"
            (proc / "stat").write_text("123 (private ) name) " + " ".join(fields))
            (group / "cpu.stat").write_text(f"usage_usec {30000000*i}")
            monitor.tick(30*i, self.audit)
            top = monitor.status()["workloads"]["top"]
            self.assertEqual(top["process_rss_kib"]["id"], "123")
            self.assertEqual(top["docker_memory_kib"], {"id": "a" * 12, "value": 2})
            self.assertEqual("process_cpu_pct" in top, i == 1)
            if i:
                self.assertEqual(top["docker_cpu_pct"]["value"], 100)
            self.assertNotIn("private", str(top))
            self.assertNotIn("workloads", monitor.report)
        with patch.object(pulse.time, "monotonic", side_effect=[0, 1, 1]):
            self.assertTrue(pulse.workloads(self.root, self.root, {}, 30)[0]["partial"])

    def test_isolated_sampling_status_and_engine_transport(self):
        for share in (False, True):
            config = sec.Config(raw={"pulse": {"enabled": True, "report_to_fleet": share, "workloads": True}})
            host = sec.FirewallRuntime(config, self.audit, Mock())
            host.pulse.tick(0, self.audit)
            host.verification_revision = "r"
            reply = host.command({"action": "verification-status", "log_sources": True})
            context = {}
            with patch.object(sec, "exchange_control", return_value=dict(reply, ok=True)):
                sec.runtime_status({"verification_revision": "r"}, context)
            self.assertIn("workloads", context["pulse"])
            message = host.engine_command({"action": "policy", "generation": None})
            self.assertEqual("pulse" in message, share)
            self.assertNotIn("workloads", message.get("pulse", {}))
            firewall = Mock()
            firewall.request.return_value = message
            engine = sec.RemoteRuntime(message, firewall)
            self.assertIsNone(engine.pulse)
            engine.fleet_probe = Mock()
            engine.policy_update()
            self.assertEqual(engine.fleet_probe.pulse, host.pulse.report if share else None)

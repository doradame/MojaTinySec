import contextlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import mojatinysec as sec
import mojatinysec_watchdog as watch


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.desired = self.directory / "desired.json"
        self.desired.write_text('{"endpoints":[]}')
        self.state = self.directory / "state.json"
        self.health = {"host_ipv4": "complete", "host_ipv6": "complete", "docker": "disabled"}

    def test_exposure_priority_at_summary_boundary(self):
        new = watch.endpoint("host", "tcp", 5173, "0.0.0.0")
        for missing, extra in [(22, 1), (23, 1), (24, 1), (25, 2), (0, 27), (32, 32)]:
            with self.subTest(missing=missing, extra=extra):
                desired = {watch.endpoint("host", "tcp", 8000+i, "0.0.0.0") for i in range(missing)}
                observed = {watch.endpoint("host", "tcp", 5173+i, "0.0.0.0") for i in range(extra)}
                snapshot = self.directory / f"snapshot-{missing}"
                previous = None
                for elapsed in (10, 70, 130):
                    report = watch.compare(desired, observed, self.health, 1000 + elapsed)
                    with patch.object(watch.time, "monotonic_ns", return_value=elapsed * watch.SECOND_NS):
                        watch.record(self.directory / f"state-{missing}", desired, observed, report, snapshot=snapshot)
                    summary = watch.read_summary(snapshot)
                    self.assertLessEqual(snapshot.stat().st_size, 8192)
                    self.assertFalse(summary["tracking_partial"])
                    if elapsed == 10:
                        self.assertEqual(summary["confirmed"], 0)
                        continue
                    self.assertEqual(summary["confirmed"], missing + extra)
                    self.assertEqual(len(summary["findings"]), min(24, missing + extra))
                    self.assertIn(new, list(watch.confirmed_exposures(summary)))
                    self.assertEqual(list(watch.confirmed_exposures(summary)), sorted(observed)[:24])
                    if previous is not None:
                        self.assertEqual(summary["findings"], previous)
                    previous = summary["findings"]

    def test_current_exposure_precedes_previous_and_partial_findings(self):
        older = {watch.endpoint("host", "tcp", 1000+i, "::") for i in range(24)}
        docker = watch.endpoint("docker", "tcp", 80, "::", 8080)
        new = watch.endpoint("host", "tcp", 5173, "0.0.0.0")
        snapshot = self.directory / "snapshot"
        for t in (10, 70, 130, 190):
            observed = {docker} | (older if t < 130 else {new})
            health = dict(self.health, docker="partial", host_ipv6="complete" if t < 130 else "unavailable")
            report = watch.compare(set(), observed, health, 1000 + t)
            with patch.object(watch.time, "monotonic_ns", return_value=t * watch.SECOND_NS):
                watch.record(self.state, set(), observed, report, snapshot=snapshot)
        summary = watch.read_summary(snapshot)
        self.assertEqual(summary["confirmed"], 26)
        self.assertEqual(list(watch.confirmed_exposures(summary)), [new])
        self.assertEqual(summary["findings"][0]["port"], 5173)
        self.assertTrue(any(not row["current"] for row in summary["findings"]))

    def test_exact_widening_and_docker_target_change(self):
        local = watch.endpoint("host", "tcp", 9443, "192.0.2.10")
        widened = watch.endpoint("host", "tcp", 9443, "0.0.0.0")
        previous = watch.endpoint("docker", "udp", 9443, "::", 443)
        changed = watch.endpoint("docker", "udp", 9443, "::", 8443)
        report = watch.compare({local, previous}, {widened, changed}, {**self.health, "docker": "complete"}, 1000)
        self.assertEqual(report["state"], "drift")
        self.assertEqual(report["external_reachability"], "unknown")
        self.assertEqual(report["missing"], [previous.report(), local.report()])
        self.assertEqual(report["observed"], [dict(changed.report(), expected=False), dict(widened.report(), expected=False)])

    def test_binding_changes_between_link_local_interfaces(self):
        old = watch.endpoint("host", "udp", 546, "fe80::1%ens4")
        fixture = "udp UNCONN 0 0 [fe80::1]%ens5:546 [::]:*"
        with patch.object(watch, "command_output", side_effect=["", fixture]):
            observed, health = sec.watchdog_inventory(None)
        report = watch.compare({old}, observed, health, 1000)
        self.assertEqual(report["missing"], [old.report()])
        self.assertEqual(report["observed"][0]["bind"], "fe80::1%ens5")

    def test_collection_gaps_never_prove_absence(self):
        local = watch.endpoint("host", "tcp", 9443, "::")
        container = watch.endpoint("docker", "tcp", 9443, "::", 443)
        health = {**self.health, "host_ipv6": "unavailable"}
        report = watch.compare({local, container}, set(), health, 1000)
        self.assertEqual(report["state"], "unknown")
        self.assertEqual(report["missing"], [])

    def test_ipv4_wildcard_requires_both_families_to_prove_absence(self):
        concrete = watch.endpoint("host", "tcp", 9443, "192.0.2.10")
        for bind in ("0.0.0.0", "0.0.0.0%ens3"):
            target = watch.endpoint("host", "tcp", 443, bind)
            for status in ("partial", "unavailable", "disabled"):
                health = dict(self.health, host_ipv6=status)
                report = watch.compare({target}, set(), health, 1000)
                self.assertEqual((report["state"], report["missing"]), ("unknown", []))
                self.assertEqual(watch.compare({target, concrete}, set(), health, 1000)["missing"], [concrete.report()])
                self.assertEqual(watch.reconcile({}, True, {target}, set(), health)[0], {})
                for finding in ("missing", "unexpected"):
                    active = {(finding, target): (True, False)}
                    desired = {target} if finding == "missing" else set()
                    self.assertEqual(watch.reconcile(active, True, desired, set(), health)[:2], (active, []))
            self.assertEqual(watch.compare({target}, set(), self.health, 1000)["missing"], [target.report()])

    def test_missing_wildcard_becomes_uncertain_in_snapshot(self):
        target = watch.endpoint("host", "tcp", 443, "0.0.0.0")
        snapshot = self.directory / "snapshot.json"
        for tick in (10, 40, 70):
            health = dict(self.health, host_ipv6="unavailable" if tick == 70 else "complete")
            report = watch.compare({target}, set(), health, 1000+tick)
            with patch.object(watch.time, "monotonic_ns", return_value=tick*watch.SECOND_NS):
                watch.record(self.state, {target}, set(), report, snapshot=snapshot)
        summary = watch.read_summary(snapshot)
        self.assertEqual(summary["confirmed"], 1)
        self.assertFalse(summary["findings"][0]["current"])

    def test_private_explicit_desired_state(self):
        target = watch.endpoint("host", "tcp", 443, "2001:db8::1")
        self.desired.write_text(json.dumps({"endpoints": [dict(target.report(), bind="2001:0db8::0001")]}))
        self.assertEqual(watch.desired_endpoints(self.desired), {target})
        self.desired.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "shared write"):
            watch.desired_endpoints(self.desired)
        self.assertIsNone(watch.endpoint("host", "tcp", 443, "::ffff:127.0.0.10"))
        with self.assertRaises(ValueError):
            watch.endpoint("docker", "tcp", 443, "0.0.0.0")

    def test_debounce_recovery_collection_gap_and_clock_change(self):
        target = watch.endpoint("host", "tcp", 5173, "0.0.0.0")

        def sample(elapsed, observed, health=None, wall=1000):
            report = watch.compare(set(), observed, health or self.health, wall)
            with patch.object(watch.time, "monotonic_ns", return_value=elapsed * watch.SECOND_NS):
                return watch.record(self.state, set(), observed, report)

        self.assertEqual(sample(10, {target}), [])
        self.assertEqual(sample(10, {target}), [])
        events = sample(40, {target}, wall=900)
        self.assertEqual([(event["finding"], event["transition"]) for event in events], [("unexpected", "opened")])
        self.assertEqual(sample(70, {target}), [])
        self.assertEqual(sample(100, set(), {**self.health, "host_ipv4": "partial"}), [])
        self.assertEqual(sample(130, set()), [])
        events = sample(160, set())
        self.assertEqual([(event["finding"], event["transition"]) for event in events], [("unexpected", "resolved")])
        self.assertEqual(sample(190, set()), [])

    def test_fleet_summary_contains_only_confirmed_bounded_data(self):
        target = watch.endpoint("docker", "tcp", 5173, "0.0.0.0", 80)
        snapshot = self.directory / "snapshot.json"
        health = {**self.health, "docker": "complete"}
        for age in (10, 40):
            report = watch.compare(set(), {target}, health, 999 + age)
            with patch.object(watch.time, "monotonic_ns", return_value=age * watch.SECOND_NS):
                watch.record(self.state, set(), {target}, report, snapshot=snapshot)
            result = watch.read_summary(snapshot)
            self.assertEqual(result["observed_at"], 999 + age)
            self.assertEqual(result["confirmed"], int(age == 40))
        self.assertEqual(result["findings"], [dict(target.report(), finding="unexpected", current=True)])
        self.assertNotIn("observed", result)
        snapshot.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "private write"):
            watch.read_summary(snapshot)

    def test_core_health_changes_are_separate_from_exposure_and_feed_age(self):
        snapshot = self.directory / "snapshot.json"
        health = {"firewall": "unknown", "logs": "degraded", "engine": "connected", "drop_packets": 1000,
                  "publish_lock": "unknown", "feed_file_age_seconds": {"reportedip": 10, "crowdsec": None}}
        for sample in (40, 70):
            report = dict(watch.compare(set(), set(), self.health, 1000 + sample), health=health)
            with patch.object(watch.time, "monotonic_ns", return_value=sample * watch.SECOND_NS):
                watch.record(self.state, set(), set(), report, snapshot=snapshot)
            self.assertEqual(report["core_health_changed"], sample == 40)
            self.assertEqual(watch.read_summary(snapshot)["health"], health)
            health["feed_file_age_seconds"]["reportedip"] += 30
            health["drop_packets"] = 0
        summary = watch.read_summary(snapshot)
        summary["health"]["feed_file_age_seconds"]["reportedip"] = "/private/path"
        with self.assertRaisesRegex(ValueError, "feed file ages"):
            watch.validate_summary(summary)

    def test_one_shot_cli_treats_permission_failure_as_unknown(self):
        v4 = "tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\n"
        with (patch.object(sys, "argv", ["mojatinysec", "watchdog", "--desired", str(self.desired)]),
              patch.object(watch, "command_output", side_effect=[v4, PermissionError()]) as command,
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(sec.main(), 0)
        self.assertEqual(command.call_args_list[0].args[0], ("ss", "-4", "-H", "-lntup"))
        result = json.loads(output.getvalue())
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["sources"]["host_ipv6"], "unavailable")
        self.assertEqual(result["observed"], [])

    def test_docker_proxy_is_accounted_for_by_its_mapping(self):
        sockets = 'tcp LISTEN 0 128 0.0.0.0:5173 0.0.0.0:* users:(("docker-proxy",pid=1000,fd=1))\n'
        container = {"name": "/dev", "mode": "bridge",
                     "ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5173"}]}}
        with patch.object(watch, "command_output", side_effect=[sockets, "", "abcdef\n", json.dumps(container)]):
            observed, health = sec.watchdog_inventory(Path("/var/run/docker.sock"))
        self.assertEqual(observed, {watch.endpoint("docker", "tcp", 5173, "0.0.0.0", 80)})
        self.assertEqual(health["docker"], "complete")

    def test_zone_wildcard_and_dual_stack_require_per_socket_evidence(self):
        rows = ["udp UNCONN 0 0 *%ens3:68 *:*", "tcp LISTEN 0 10 [::]:5173 *:* v6only:0\n"
                "tcp LISTEN 0 10 [::]:9000 *:* v6only:1"]
        with patch.object(watch, "command_output", side_effect=rows):
            seen, health = sec.watchdog_inventory(None)
        self.assertEqual(health["host_ipv4"], "complete")
        self.assertIn(watch.endpoint("host", "udp", 68, "0.0.0.0%ens3"), seen)
        self.assertIn(watch.endpoint("host", "tcp", 5173, "0.0.0.0"), seen)
        self.assertNotIn(watch.endpoint("host", "tcp", 9000, "0.0.0.0"), seen)
        self.assertEqual(watch.endpoint("host", "tcp", 5173, "::ffff:192.0.2.1").bind, "192.0.2.1")

    def test_inventory_pipe_has_a_size_and_deadline_limit(self):
        with patch.object(watch, "MAX_COMMAND_BYTES", 64):
            args = (sys.executable, "-c", "print('x' * 200)")
            with self.assertRaisesRegex(ValueError, "size limit"):
                watch.command_output(args, time.monotonic() + 3)
        args = (sys.executable, "-c", "import time; time.sleep(2)")
        with self.assertRaises(TimeoutError):
            watch.command_output(args, time.monotonic() + 0.1)

import gzip
import hashlib
import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

import mojatinysec as sec

ROOT = Path(__file__).resolve().parents[1]


class FeedStatusTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.config = sec.Config(raw={"mode": "enforce", "scope": {"interfaces": ["eth0"], "tcp": [443]}})

    def snapshot(self, with_rules):
        items = [{"table": {"family": "inet", "name": "mojatinysec"}}]
        for name, (hook, priority) in sec.CHAINS.items():
            items.append({"chain": {"name": name, "type": "filter", "hook": hook,
                                    "prio": priority, "policy": "accept"}})
        if with_rules:
            for name, ids in sec.expected_rule_ids(self.config).items():
                for identifier in ids:
                    items.append({"rule": {"chain": name, "comment": identifier,
                                           "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]}})
        return items

    def runtime_with_store(self):
        runtime = sec.Runtime(self.config, Mock())
        with patch.object(sec, "RUN_DIR", self.directory):
            runtime.store = sec.BanStore()
        self.addCleanup(runtime.store.db.close)
        exchange = patch.object(sec, "exchange_control", side_effect=lambda request, **_: {
            "ok": True, **runtime.command(request)})
        exchange.start()
        self.addCleanup(exchange.stop)
        return runtime

    def record_set_matches(self, runtime):
        for name, _ in runtime.monitored_sets():
            runtime.apply_set_check(name, "matches", None)

    def test_status_and_recovery_detect_missing_rules_with_existing_chains(self):
        active = self.directory / "active.json"
        fingerprint = sec.firewall_expression_digest(self.snapshot(True))
        active.write_text(json.dumps(sec.active_report(self.config, fingerprint=fingerprint)))
        runtime = self.runtime_with_store()
        runtime.rule_fingerprint = fingerprint
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(
                sec, "firewall_snapshot", side_effect=[self.snapshot(False), self.snapshot(False),
                                                      self.snapshot(True), self.snapshot(True), self.snapshot(True)]), patch.object(
                sec, "apply_policy") as apply:
            report = sec.firewall_status()
            self.assertTrue(report["table_present"])
            self.assertFalse(report["active"])
            self.assertEqual(report["state"], "degraded")
            self.assertIn("ingress rules differ", report["issues"])
            runtime.check_firewall()
            apply.assert_called_once()
            runtime.check_firewall()
            apply.assert_called_once()
            report = sec.firewall_status()
            self.assertEqual(report["state"], "unverified")
            self.assertEqual(set(report["pending_sets"]), {name for name, _ in runtime.monitored_sets()})
            self.record_set_matches(runtime)
            self.assertEqual(sec.firewall_status()["state"], "active")

    def test_snapshot_lists_only_the_managed_chains_to_avoid_loading_set_entries(self):
        replies = []
        expected = []
        for chain, fixture in zip(sec.CHAINS, self.snapshot(False)[1:], strict=False):
            rule = {"rule": {"chain": chain, "expr": []}}
            replies.append(subprocess.CompletedProcess([], 0, json.dumps({"nftables": [fixture, rule]}), ""))
            expected.extend([fixture, rule])
        with patch.object(sec, "nft", side_effect=replies) as nft:
            self.assertEqual(sec.firewall_snapshot(), expected)
        self.assertEqual([call.args for call in nft.call_args_list], [
            ("-j", "-t", "list", "chain", "inet", "mojatinysec", chain) for chain in sec.CHAINS
        ])

    def test_snapshot_passes_the_shared_deadline_to_each_kernel_read(self):
        replies = [subprocess.CompletedProcess([], 0, json.dumps({"nftables": [entry]}), "")
                   for entry in self.snapshot(False)[1:]]
        with patch.object(sec.time, "monotonic", side_effect=[100, 103.75, 104]), patch.object(
                sec, "nft", side_effect=replies) as nft:
            sec.firewall_snapshot(deadline=104)
            with self.assertRaisesRegex(TimeoutError, "snapshot deadline"):
                sec.firewall_snapshot(deadline=104)
            self.assertEqual([call.kwargs["timeout"] for call in nft.call_args_list], [4, 0.25])

    def test_firewall_check_distinguishes_shutdown_from_an_unexpected_nft_interruption(self):
        runtime = sec.Runtime(self.config, Mock())
        error = subprocess.CalledProcessError(-signal.SIGTERM, ["nft", "list", "chain"])
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot", side_effect=error):
            runtime.check_firewall()
        runtime.audit.emit.assert_called_once_with("firewall_check_failed", 3, detail=str(error))
        runtime.audit.emit.reset_mock()

        def interrupted_snapshot():
            runtime.stop(signal.SIGTERM, None)
            raise error

        with patch.object(sec, "firewall_snapshot", side_effect=interrupted_snapshot):
            runtime.check_firewall()
        runtime.audit.emit.assert_not_called()

    def test_firewall_reconciliation_stops_after_shutdown_is_requested(self):
        runtime = sec.Runtime(self.config, Mock())

        def finish_snapshot():
            runtime.stop(signal.SIGTERM, None)
            return self.snapshot(False)

        with patch.object(sec, "firewall_snapshot", side_effect=finish_snapshot), patch.object(sec, "apply_policy") as apply:
            runtime.check_firewall()

        apply.assert_not_called()

    def test_snapshot_distinguishes_a_missing_table_and_one_without_managed_chains(self):
        missing = subprocess.CompletedProcess([], 1, "", "No such file or directory")
        with patch.object(sec, "nft", return_value=missing), patch.object(sec, "firewall_exists") as exists:
            exists.return_value = True
            self.assertEqual(sec.firewall_snapshot(), [])
            exists.return_value = False
            self.assertIsNone(sec.firewall_snapshot())
        denied = subprocess.CompletedProcess([], 1, "", "Operation not permitted")
        with patch.object(sec, "nft", return_value=denied), self.assertRaises(subprocess.CalledProcessError):
            sec.firewall_snapshot()

    def test_rule_verification_ignores_counters_and_checks_expressions(self):
        baseline = self.snapshot(True)
        runtime = self.runtime_with_store()
        runtime.rule_fingerprint = sec.firewall_expression_digest(baseline)
        observed = self.snapshot(True)
        row = next(item["rule"] for item in observed if "rule" in item)
        row["handle"] = 9
        row["expr"][0]["counter"] = {"packets": 12, "bytes": 2884}
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot", return_value=observed):
            self.record_set_matches(runtime)
            current = sec.firewall_status()
            self.assertEqual(current["state"], "active")
            self.assertEqual(current["rule_verification"], "expressions")
            row["expr"][1] = {"return": None}
            current = sec.firewall_status()
            self.assertEqual(current["state"], "degraded")
            self.assertIn("rule expressions differ", current["issues"])

    def test_missing_expression_baseline_is_degraded_until_policy_is_reapplied(self):
        runtime = self.runtime_with_store()
        baseline = self.snapshot(True)
        observed = self.snapshot(True)
        next(item["rule"] for item in observed if "rule" in item)["expr"][1] = {"return": None}
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec.time, "monotonic") as clock, patch.object(
                sec, "firewall_snapshot") as snapshot, patch.object(sec, "apply_policy") as apply:
            clock.return_value = 100
            snapshot.side_effect = subprocess.TimeoutExpired("nft", 5)
            runtime.capture_firewall_rules(self.config)
            runtime.write_active_state()

            snapshot.side_effect = None
            snapshot.return_value = observed
            report = sec.firewall_status()
            self.assertEqual(report["state"], "degraded")
            self.assertEqual(report["rule_verification"], "identifiers")
            self.assertIn("rule expression verification unavailable", report["issues"])
            runtime.check_firewall()
            apply.assert_not_called()

            clock.return_value += sec.REFRESH
            snapshot.side_effect = [observed, baseline, baseline, baseline]
            runtime.check_firewall()
            apply.assert_called_once()
            self.assertEqual(runtime.rule_fingerprint, sec.firewall_expression_digest(baseline))
            self.assertEqual(sec.firewall_status()["state"], "unverified")
            self.record_set_matches(runtime)
            self.assertEqual(sec.firewall_status()["state"], "active")

    def test_legacy_identifiers_only_status_is_unverified(self):
        active = sec.active_report(self.config)
        del active["rule_fingerprint"]
        (self.directory / "active.json").write_text(json.dumps(active))
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(
                sec, "firewall_snapshot", return_value=self.snapshot(True)):
            report = sec.firewall_status()
        self.assertEqual(report["state"], "unverified")
        self.assertFalse(report["active"])
        self.assertEqual(report["rule_verification"], "identifiers")

    def test_legacy_expression_baseline_without_set_inventory_is_unverified(self):
        baseline = self.snapshot(True)
        report = sec.active_report(self.config, fingerprint=sec.firewall_expression_digest(baseline))
        (self.directory / "active.json").write_text(json.dumps(report))
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot", return_value=baseline):
            report = sec.firewall_status()
        self.assertEqual(report["state"], "unverified")
        self.assertEqual(report["issues"], ["set verification inventory unavailable"])

    def test_saved_set_checks_require_a_responsive_verifier_for_the_same_revision(self):
        baseline = self.snapshot(True)
        runtime = self.runtime_with_store()
        runtime.rule_fingerprint = sec.firewall_expression_digest(baseline)
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot", return_value=baseline):
            self.record_set_matches(runtime)
            report = sec.firewall_status()
            self.assertEqual((report["state"], report["set_verifier"]), ("active", "running"))

            with patch.object(sec, "exchange_control", side_effect=TimeoutError):
                stalled = sec.firewall_status()
            self.assertEqual((stalled["state"], stalled["set_verifier"]), ("degraded", "unavailable"))
            self.assertTrue(stalled["rules_loaded"])
            self.assertEqual(stalled["set_checks"], report["set_checks"])

            with patch.object(sec, "exchange_control", return_value={"ok": True, "verification_revision": "new"}):
                changed = sec.firewall_status()
            self.assertEqual((changed["state"], changed["set_verifier"]), ("unverified", "unverified"))

            with patch.object(sec, "atomic_json", side_effect=OSError("cannot write status")):
                runtime.publish_active_state()
            self.assertEqual(sec.firewall_status()["state"], "unverified")

            legacy = runtime.active_state()
            sec.atomic_json(self.directory / "active.json", legacy)
            self.assertEqual(sec.firewall_status()["state"], "unverified")

    def test_status_reports_an_inaccessible_kernel_snapshot(self):
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(
                sec, "firewall_snapshot", side_effect=OSError("operation not permitted")):
            report = sec.firewall_status()
        self.assertEqual(report["state"], "degraded")
        self.assertIsNone(report["table_present"])
        self.assertIsNone(report["rules_loaded"])
        self.assertEqual(report["issues"], ["nftables snapshot unavailable: operation not permitted"])

    def test_observe_status_distinguishes_retained_rules_from_an_absent_table(self):
        observe = sec.Config(raw={"mode": "observe"})
        (self.directory / "active.json").write_text(json.dumps(sec.active_report(observe)))
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(
                sec, "firewall_snapshot", side_effect=[self.snapshot(True), self.snapshot(False), None]):
            retained = sec.firewall_status()
            empty = sec.firewall_status()
            absent = sec.firewall_status()

        self.assertEqual(retained["policy_mode"], "observe")
        self.assertTrue(retained["rules_loaded"])
        self.assertEqual(retained["state"], "degraded")
        self.assertIn("recorded policy is observe and MojaTinySec rules are still loaded in nftables", retained["issues"])
        self.assertTrue(empty["table_present"])
        self.assertFalse(empty["rules_loaded"])
        self.assertEqual(absent["policy_mode"], "observe")
        self.assertFalse(absent["table_present"])
        self.assertFalse(absent["rules_loaded"])

    def test_observe_startup_check_only_reports_existing_table_or_query_error(self):
        runtime = sec.Runtime(sec.Config(raw={}), Mock())
        with patch.object(sec, "firewall_exists", side_effect=[True, False, PermissionError("denied")]):
            runtime.report_observation_firewall()
            runtime.report_observation_firewall()
            runtime.report_observation_firewall()
        self.assertEqual([entry.args for entry in runtime.audit.emit.call_args_list], [
            ("firewall_table_present_in_observe", 4), ("observe_firewall_check_unavailable", 4),
        ])

    def test_unavailable_ban_journal_is_reported_alongside_pending_checks(self):
        runtime = sec.Runtime(self.config, Mock())
        baseline = self.snapshot(True)
        runtime.rule_fingerprint = sec.firewall_expression_digest(baseline)
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot", return_value=baseline):
            runtime.write_active_state()
            report = sec.firewall_status()
        self.assertEqual(report["state"], "degraded")
        self.assertEqual(report["pending_sets"], ["allow4", "rep4", "allow6", "rep6"])
        self.assertEqual(set(report["set_checks"]), {"ban4", "ban6", "ban6net"})
        self.assertEqual(report["set_checks"]["ban4"], {"state": "unverified", "checked_at": None})

    def test_daemon_rule_read_failure_stays_visible_until_the_daemon_rechecks(self):
        runtime = self.runtime_with_store()
        baseline = self.snapshot(True)
        runtime.rule_fingerprint = sec.firewall_expression_digest(baseline)
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot") as snapshot:
            self.record_set_matches(runtime)
            snapshot.side_effect = [OSError("temporary read failure"), baseline, baseline, baseline]
            runtime.check_firewall()
            report = sec.firewall_status()
            self.assertEqual(report["state"], "degraded")
            self.assertIn("firewall rule check failed: temporary read failure", report["issues"])
            runtime.check_firewall()
            self.assertEqual(sec.firewall_status()["state"], "active")

    def test_status_distinguishes_unapplied_fleet_snapshot_from_verified_sets(self):
        self.config = sec.Config(raw={**self.config.raw, "fleet": {
            "credentials": str(self.directory / "credentials.json"), "mode": "enforce", "reportedip": True,
        }})
        runtime = self.runtime_with_store()
        runtime.control = Mock()
        runtime.fleet_applied = runtime.fleet_snapshot
        baseline = self.snapshot(True)
        runtime.rule_fingerprint = sec.firewall_expression_digest(baseline)
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot", return_value=baseline), patch.object(
                runtime, "install_fleet", side_effect=[OSError("temporary write failure"), None]):
            self.record_set_matches(runtime)
            self.assertEqual(sec.firewall_status()["state"], "active")
            snapshot = ({"192.0.2.1": sec.time.time() + 60}, {})
            runtime.update_fleet(snapshot, 0)
            report = sec.firewall_status()
            self.assertEqual(report["state"], "degraded")
            for name in ("fleet4", "fleet6", "fleetrep4", "fleetrep6"):
                self.assertEqual(report["set_checks"][name], {"state": "unverified", "checked_at": None})
            runtime.update_fleet(snapshot, sec.common.SYNC_INTERVAL)
            self.assertEqual(sec.firewall_status()["state"], "active")

    def test_timed_prefix_set_verifies_coverage_and_expiry(self):
        desired = [("192.0.2.0/25", 120), ("192.0.2.128/25", 120)]
        coverage = {"range": ["192.0.2.0", "192.0.2.255"]}
        elements = [{"elem": {"val": coverage, "expires": 19}}]
        definition = {"name": "drop4", "type": "ipv4_addr", "flags": ["interval", "timeout"],
                      "size": 200000, "elem": elements}
        items = [{"set": definition}]
        self.assertEqual(sec.kernel_set_status("drop4", desired, items, 100, 103), ("matches", ()))
        definition["size"] = 10
        self.assertEqual(sec.kernel_set_status("drop4", desired, items, 100, 103)[0], "definition differs")
        definition["size"] = 200000
        elements[0]["elem"]["expires"] = 60
        self.assertEqual(sec.kernel_set_status("drop4", desired, items, 100, 103)[0], "expiry differs")
        elements[0] = coverage
        self.assertEqual(sec.kernel_set_status("drop4", desired, items, 100, 103)[0], "expiry differs")
        for prefix_length in (25, 23):
            elements[0] = {"prefix": {"addr": "192.0.2.0", "len": prefix_length}}
            self.assertEqual(sec.kernel_set_status("drop4", desired, items, 100, 103)[0], "contents differ")

    def test_exact_timed_sets_match_addresses_and_preserve_untracked_bans(self):
        desired = [("2001:db8::1", 106), ("2001:db8::2", 102)]
        elements = [{"elem": {"val": "2001:db8:0:0:0:0:0:1", "expires": 5}},
                    {"elem": {"val": "2001:db8::2", "expires": 1}}]
        definition = {"name": "ban6", "type": "ipv6_addr", "flags": "timeout", "size": 100000, "elem": elements}
        items = [{"set": definition}]
        self.assertEqual(sec.kernel_set_status("ban6", desired, items, 100, 100)[0], "matches")
        elements[1] = "2001:db8::3"
        self.assertEqual(sec.kernel_set_status("ban6", desired, items, 100, 100)[0], "contents differ")
        self.assertEqual(sec.kernel_set_status("ban6", desired, items, 100, 100, preserve_untracked=True)[0], "matches")
        del elements[0]
        self.assertEqual(sec.kernel_set_status("ban6", desired, items, 100, 100, preserve_untracked=True)[0],
                         "contents differ")

    def test_expiry_check_uses_dump_and_commit_timing(self):
        expected = [("192.0.2.1", 130)]
        elem = {"val": "192.0.2.1", "expires": 26}
        items = [{"set": {"name": "rep4", "type": "ipv4_addr", "flags": ["timeout"],
                          "size": 200000, "elem": [{"elem": elem}]}}]
        self.assertEqual(sec.kernel_set_status("rep4", expected, items, 100, 106)[0], "matches")
        elem["expires"] = 36
        self.assertEqual(sec.kernel_set_status("rep4", expected, items, 100, 106), ("expiry differs", tuple(expected)))
        self.assertEqual(sec.kernel_set_status("rep4", expected, items, 100, 106, write_delay=4)[0], "matches")
        elem["expires"] = 1
        self.assertEqual(sec.kernel_set_status("rep4", expected, items, 100, 106)[0], "expiry differs")
        del elem["expires"]
        self.assertEqual(sec.kernel_set_status("rep4", expected, items, 100, 106)[0], "expiry differs")

    def test_set_drift_reloads_and_stays_degraded_until_verified(self):
        runtime = self.runtime_with_store()
        runtime.rule_fingerprint = sec.firewall_expression_digest(self.snapshot(True))
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(
                sec.NftSetCheck, "read", return_value=False), patch.object(
                sec, "kernel_set_status", side_effect=[("contents differ", ()), ("matches", ())]), patch.object(sec, "apply_policy") as apply, patch.object(
                sec, "firewall_snapshot", return_value=self.snapshot(True)):
            self.record_set_matches(runtime)
            runtime.check_firewall_sets(0)
            runtime.set_check.thread.join(1)
            runtime.check_firewall_sets(1)
            apply.assert_called_once()
            report = sec.firewall_status()
            self.assertEqual(report["state"], "degraded")
            self.assertEqual(report["set_checks"]["allow4"]["state"], "awaiting recheck")
            runtime.set_check_index = 0
            runtime.check_firewall_sets(6)
            runtime.set_check.thread.join(1)
            runtime.check_firewall_sets(7)
            report = sec.firewall_status()
            self.assertEqual(report["state"], "unverified")
            self.assertIn("rep4", report["pending_sets"])
            self.record_set_matches(runtime)
            self.assertEqual(sec.firewall_status()["state"], "active")
            apply.assert_called_once()

    def test_running_set_check_does_not_block_control_or_repair_a_replaced_policy(self):
        runtime = sec.Runtime(self.config, Mock())
        arrived, release = Event(), Event()

        def delayed_read(_dump):
            arrived.set()
            if not release.wait(5):
                raise TimeoutError("test did not release the reader")
            return False

        with patch.object(sec.NftSetCheck, "read", side_effect=delayed_read), patch.object(
                sec, "apply_policy") as apply, patch.object(sec, "remove_ban", side_effect=lambda ip, *_: ip):
            runtime.check_firewall_sets(0)
            job = runtime.set_check
            self.addCleanup(job.close)
            try:
                self.assertTrue(arrived.wait(1))
                runtime.check_firewall_sets(1)
                self.assertIs(runtime.set_check, job)
                self.assertEqual(runtime.command({"action": "unban", "ip": "192.0.2.1", "trial": False})["event"], "unban")
                runtime.data = sec.Data(self.config)
            finally:
                release.set()
            job.thread.join(1)
            runtime.check_firewall_sets(2)
            self.assertIsNone(runtime.set_check)
            self.assertEqual(runtime.set_checks, {})
            apply.assert_not_called()

    def test_in_flight_ban_check_does_not_undo_an_unban(self):
        runtime = sec.Runtime(self.config, Mock())
        arrived, release = Event(), Event()

        def delayed_read(dump):
            arrived.set()
            if not release.wait(5):
                raise TimeoutError("test did not release the reader")
            items = [{"set": {"name": "ban4", "type": "ipv4_addr", "flags": ["timeout"], "size": 100000}}]
            dump.write(json.dumps({"nftables": items}).encode())
            return True

        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec.NftSetCheck, "read", side_effect=delayed_read), patch.object(
                sec, "apply_policy") as apply, patch.object(sec, "nft"):
            runtime.store = sec.BanStore()
            self.addCleanup(runtime.store.db.close)
            runtime.store.save([(False, sec.address("192.0.2.1"), sec.time.time() + 60)])
            runtime.set_check_index = [name for name, _ in runtime.monitored_sets()].index("ban4")
            runtime.check_firewall_sets(0)
            job = runtime.set_check
            self.addCleanup(job.close)
            try:
                self.assertTrue(arrived.wait(1))
                runtime.command({"action": "unban", "ip": "192.0.2.1", "trial": False})
            finally:
                release.set()
            job.thread.join(1)
            self.assertEqual(job.outcome, ("contents differ", None, ()))
            runtime.check_firewall_sets(1)
            self.assertEqual(runtime.set_checks, {})
            self.assertEqual(runtime.store.active(False), [])
            apply.assert_not_called()

    def test_expiry_repair_changes_only_still_matching_ban_leases(self):
        runtime = sec.Runtime(self.config, Mock())
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec.time, "time", return_value=100), patch.object(
                sec, "nft") as nft:
            runtime.store = sec.BanStore()
            self.addCleanup(runtime.store.db.close)
            runtime.store.save((False, sec.address(value), deadline) for value, deadline in
                               (("192.0.2.1", 105), ("192.0.2.2", 99), ("192.0.2.3", 140)))
            runtime.apply_set_check("ban4", "expiry differs", None,
                                    (("192.0.2.1", 105), ("192.0.2.2", 99), ("192.0.2.3", 103)))
        nft.assert_called_once_with("-f", "-", timeout=5, script=(
            "delete element inet mojatinysec ban4 { 192.0.2.1, 192.0.2.2 }\n"
            "add element inet mojatinysec ban4 { 192.0.2.1 timeout 5s }\n"))
        self.assertEqual(runtime.set_checks["ban4"]["state"], "awaiting recheck")
        runtime.audit.emit.assert_called_with("firewall_set_reloaded", 4, set_name="ban4", reason="expiry differs")
        runtime.audit.emit.reset_mock()
        with patch.object(sec, "nft") as nft:
            runtime.apply_set_check("ban4", "expiry differs", None, (("192.0.2.3", 103),))
        nft.assert_not_called()
        runtime.audit.emit.assert_not_called()

    def test_set_read_timeout_marks_the_set_unverified_without_repair(self):
        runtime = sec.Runtime(self.config, Mock())
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec.NftSetCheck, "read", side_effect=
                subprocess.TimeoutExpired("nft", sec.FIREWALL_SET_TIMEOUT)), patch.object(sec, "apply_policy") as apply:
            runtime.check_firewall_sets(0)
            runtime.set_check.thread.join(1)
            runtime.check_firewall_sets(1)
        self.assertEqual(runtime.set_checks["allow4"]["state"], "unverified")
        self.assertIn("firewall_set_check_failed", [event.args[0] for event in runtime.audit.emit.call_args_list])
        apply.assert_not_called()

    def test_ban_set_definition_change_and_recovery_report_once_per_transition(self):
        runtime = self.runtime_with_store()
        baseline = self.snapshot(True)
        runtime.rule_fingerprint = sec.firewall_expression_digest(baseline)
        expected = [("192.0.2.1", 110)]
        drift = [{"set": {"name": "ban4", "type": "ipv4_addr", "flags": "timeout", "size": 50}}]
        state, repairs = sec.kernel_set_status("ban4", expected, drift, 100, 100, preserve_untracked=True)
        self.assertEqual(state, "definition differs")
        with patch.object(sec, "RUN_DIR", self.directory), patch.object(sec, "firewall_snapshot", return_value=baseline), patch.object(
                sec, "apply_policy") as apply, patch.object(sec, "nft") as nft:
            self.record_set_matches(runtime)
            self.assertEqual(sec.firewall_status()["state"], "active")
            runtime.apply_set_check("ban4", state, None, repairs)
            runtime.apply_set_check("ban4", state, None, repairs)
            report = sec.firewall_status()
            self.assertEqual(report["state"], "degraded")
            self.assertIn("ban4 set definition differs", report["issues"])
            runtime.audit.emit.assert_called_once_with("firewall_set_repair_required", 3, set_name="ban4", reason=state)

            runtime.audit.emit.reset_mock()
            runtime.apply_set_check("ban4", "matches", None)
            runtime.apply_set_check("ban4", "matches", None)
            self.assertEqual(sec.firewall_status()["state"], "active")
            runtime.audit.emit.assert_called_once_with("firewall_set_verified", set_name="ban4", previous=state)
            apply.assert_not_called()
            nft.assert_not_called()

    def test_shutdown_stops_an_in_flight_set_reader(self):
        started = Event()
        start_process = subprocess.Popen

        def delayed_nft(_args, **kwargs):
            child = start_process([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)
            started.set()
            return child

        with patch.object(sec.subprocess, "Popen", side_effect=delayed_nft):
            job = sec.NftSetCheck("allow4", (), ())
            self.addCleanup(job.close)
            self.assertTrue(started.wait(1))
            job.close()
            self.assertLess(job.process.wait(timeout=1), 0)
            job.thread.join(1)
            self.assertFalse(job.thread.is_alive())

    def test_large_dump_is_checked_outside_the_daemon_and_returns_only_tracked_repairs(self):
        expiry = int(sec.time.time()) + 60
        elements = [{"elem": {"val": "192.0.2.1", "expires": 5}}, "192.0.2.2"]
        items = [{"set": {"name": "ban4", "type": "ipv4_addr", "flags": ["timeout"], "size": 100000,
                          "elem": elements}}]

        def read(dump):
            dump.write(json.dumps({"nftables": items}).encode())
            return True

        with patch.object(sec.NftSetCheck, "read", side_effect=read), patch.object(
                sec, "FIREWALL_INLINE_SET_BYTES", 0), patch.object(sec, "kernel_set_status") as compare:
            job = sec.NftSetCheck("ban4", (("192.0.2.1", expiry),), ())
            self.addCleanup(job.close)
            job.thread.join(10)
            self.assertEqual(job.outcome, ("expiry differs", None, (("192.0.2.1", expiry),)))
            items[:] = [{"set": {"name": "geo6", "type": "ipv6_addr", "flags": ["interval"],
                                 "elem": [{"prefix": {"addr": "2001:db8::", "len": 32}}]}}]
            job = sec.NftSetCheck("geo6", (("2001:db8::/32", None),), ())
            self.addCleanup(job.close)
            job.thread.join(10)
            self.assertEqual(job.outcome, ("matches", None, ()))
            compare.assert_not_called()

    def test_large_dump_decode_error_cannot_request_a_repair(self):
        def malformed_read(dump):
            dump.write(b"{")
            return True

        with patch.object(sec.NftSetCheck, "read", side_effect=malformed_read), patch.object(
                sec, "FIREWALL_INLINE_SET_BYTES", 0):
            job = sec.NftSetCheck("allow4", (), ())
            self.addCleanup(job.close)
            job.thread.join(10)
            state, detail, repairs = job.outcome
        self.assertEqual(state, "unverified")
        self.assertTrue(detail)
        self.assertEqual(repairs, ())

    def test_doctor_in_observation_rejects_missing_feed(self):
        config = self.directory / "config.json"
        config.write_text(json.dumps({"mode": "observe", "reputation": {"file": str(self.directory / "missing.csv")}}))
        result = subprocess.run([sys.executable, str(ROOT / "mojatinysec.py"), "-c", str(config), "doctor"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing.csv", json.loads(result.stdout)["detail"])

    def test_doctor_reports_writable_archive_and_link_parent(self):
        published = self.directory / "public"
        published.mkdir(mode=0o777)
        published.chmod(0o777)
        archive = self.directory / "archive.csv"
        archive.write_text("ip,score,expires_at\n")
        archive.chmod(0o666)
        link = published / "current.csv"
        link.symlink_to(archive)
        config = sec.Config(raw={"reputation": {"file": str(link)}})
        audit = Mock()
        self.assertEqual(sec.doctor(config, sec.Data(config), audit), 0)
        findings = {call.kwargs["entry"]: call.kwargs["kind"] for call in audit.emit.call_args_list
                    if call.args[0] == "feed_permissions_review"}
        self.assertEqual(findings[str(archive)], "file")
        self.assertEqual(findings[str(published)], "directory")

    def test_concurrent_feed_publication_keeps_the_current_policy(self):
        config = sec.Config(raw={"mode": "observe"})
        audit = Mock()
        runtime = sec.Runtime(config, audit)
        baseline = runtime.data
        with patch.object(sec, "signature", side_effect=[("before",), ("after",)]):
            runtime.refresh()
        self.assertIs(runtime.data, baseline)
        self.assertEqual(runtime.versions, ())
        self.assertEqual(audit.emit.call_args.args[0], "data_reload_failed")

    def test_dbip_rejects_input_over_the_decompressed_budget(self):
        archive = self.directory / "fixture.csv.gz"
        with gzip.open(archive, "wt") as file:
            file.write("192.0.2.0,192.0.2.255,IT\n" * 8)
        self.assertLess(archive.stat().st_size, 128)
        with patch.object(sec, "MAX_GEO_BYTES", 128), self.assertRaisesRegex(ValueError, "decompressed CSV"):
            sec.dbip_blocks(archive, {"IT"})

    def test_compressed_csv_decoder_errors_are_reported_as_invalid_feed_data(self):
        source = Mock()
        source.readinto.side_effect = sec.zlib.error("invalid compressed input")
        with self.assertRaisesRegex(ValueError, "invalid compressed CSV data"):
            list(sec.bounded_csv_lines(source, 128))

    def test_data_reload_limits_use_address_and_prefix_coverage_changes(self):
        config = sec.Config(raw={"refresh_limits": {"reputation_changes": 1, "cidr_coverage_percent": 20}})
        baseline = sec.Data(config)
        candidate = sec.Data(config)
        baseline.geo[4] = ("192.0.2.0/24",)
        candidate.geo[4] = ("192.0.2.0/25", "192.0.2.128/25")
        sec.validate_data_update(config, baseline, candidate, 100)
        candidate.geo[4] = ("192.0.2.0/23",)
        with self.assertRaisesRegex(ValueError, "coverage"):
            sec.validate_data_update(config, baseline, candidate, 100)
        candidate.geo[4] = baseline.geo[4]
        baseline.reputation = {sec.address("198.51.100.10"): 200}
        candidate.reputation = {sec.address("198.51.100.11"): 200}
        with self.assertRaisesRegex(ValueError, "address change"):
            sec.validate_data_update(config, baseline, candidate, 100)
        sec.validate_data_update(config, baseline, candidate, 201)

    def test_feed_change_report_explains_a_rejected_host_list_without_publishing(self):
        config = self.directory / "config.json"
        output = self.directory / "current.csv"
        candidate = self.directory / "proposed.csv"
        now = int(time.time())
        expiry = now + 3600
        previous = f"ip,score,expires_at\n192.0.2.1,100,{expiry}\n192.0.2.2,100,{expiry}\n192.0.2.3,100,{now - 10}\n"
        output.write_text(previous)
        candidate.write_text(f"ip,score,expires_at\n192.0.2.2,100,{expiry}\n"
                             f"203.0.113.1,100,{expiry}\n2001:db8:1::1,100,{expiry}\n")
        config.write_text(json.dumps({"allow": ["203.0.113.0/24", "2001:db8:1::/48"],
                                      "reputation": {"file": str(output)},
                                      "refresh_limits": {"reputation_changes": 2}}))
        command = [sys.executable, str(ROOT / "mojatinysec.py"), "-c", str(config), "check-feed",
                   "local-csv", str(candidate), "--report"]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1, result.stdout)
        report = json.loads(result.stdout)
        self.assertFalse(report["allowed"])
        self.assertEqual(report["limit_unit"], "hosts")
        self.assertEqual(report["changes"]["hosts"], {
            "previous": 2, "candidate": 3, "added": 2, "removed": 1, "limit": 2,
            "exceeds_limit": True, "allowlist_overlap": 2,
        })
        approved = subprocess.run([*command, "--approve-large-change"], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(approved.stdout), {**report, "allowed": True})
        self.assertEqual(output.read_text(), previous)
        output.unlink()
        seeded = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(seeded.stdout)["changes"]["hosts"]["previous"], 0)
        self.assertFalse(output.exists())

    def test_feed_change_report_counts_distinct_cidr_addresses_per_family(self):
        previous = self.directory / "current.csv.gz"
        candidate = self.directory / "proposed.csv.gz"
        with gzip.open(previous, "wt") as file:
            file.write("192.0.2.0,192.0.2.255,IT\n2001:db8::,2001:db8::ffff:ffff:ffff:ffff,IT\n")
        with gzip.open(candidate, "wt") as file:
            file.write("192.0.2.0,192.0.2.127,IT\n192.0.2.128,192.0.2.255,IT\n"
                       "198.51.100.0,198.51.100.255,IT\n2001:db8:1::,2001:db8:1:0:ffff:ffff:ffff:ffff,IT\n")
        config = sec.Config(raw={"geo": {"mode": "deny", "format": "dbip", "countries": ["IT"],
                                        "database": str(previous)},
                                 "allow": ["198.51.100.128/25", "2001:db8:1::/80"],
                                 "refresh_limits": {"cidr_coverage_percent": 100}})
        changes = sec.check_feed_replacement(config, "geo", candidate, False, report=True)
        self.assertEqual(changes["ipv4"], {"previous": 256, "candidate": 512, "added": 256, "removed": 0,
                                          "limit": 100, "change_percent": 100, "exceeds_limit": False,
                                          "allowlist_overlap": 128})
        self.assertEqual(changes["ipv6"], {"previous": 2**64, "candidate": 2**64, "added": 2**64, "removed": 2**64,
                                          "limit": 100, "change_percent": 200, "exceeds_limit": True,
                                          "allowlist_overlap": 2**48})
        with self.assertRaisesRegex(ValueError, "geo IPv6 update"):
            sec.check_feed_replacement(config, "geo", candidate, False)

    def test_scheduled_feed_change_preserves_on_disk_baseline_for_restart(self):
        output = self.directory / "reported.csv"
        previous = "ip,score,expires_at\n8.8.8.8,100,1704100000\n"
        output.write_text(previous)
        config = sec.Config(raw={"reputation": {"reportedip_file": str(output)},
                                 "refresh_limits": {"reputation_changes": 1}})
        content = b"ip,confidence,categories,last_reported\n1.1.1.1,100,21,2024-01-01T00:00:00Z\n"
        digest = hashlib.sha256(content).hexdigest()
        metadata = {"totalIPs": 1, "generatedAt": "2024-01-01T00:00:00Z",
                    "checksums": {"blacklist-all.csv": digest}}
        audit = Mock()
        def fetch(url):
            return json.dumps(metadata).encode() if url.endswith("/metadata.json") else content
        with patch.object(sec.time, "time", return_value=1704067300), patch.object(sec, "fetch_feed", side_effect=fetch):
            with self.assertRaisesRegex(ValueError, "address change limit"):
                sec.update_reputation(config, "reportedip", audit)
            self.assertEqual(output.read_text(), previous)
            self.assertEqual(set(map(str, sec.Data(config).reportedip)), {"8.8.8.8"})
            sec.update_reputation(config, "reportedip", audit, approve=True)
            self.assertEqual(set(map(str, sec.Data(config).reportedip)), {"1.1.1.1"})
        self.assertEqual(audit.emit.call_args.kwargs["source_sha256"], digest)
        self.assertTrue(audit.emit.call_args.kwargs["large_change_approved"])

    def test_dbip_can_seed_before_reputation_and_skips_existing_month(self):
        config = self.directory / "config.json"
        current = self.directory / "dbip-country-lite.csv.gz"
        config.write_text(json.dumps({"mode": "observe", "geo": {"mode": "allow", "format": "dbip",
                                                                 "countries": ["IT"], "database": str(current)},
                                      "reputation": {"file": str(self.directory / "missing.csv")}}))
        archive = self.directory / "fixture.csv.gz"
        with gzip.open(archive, "wt") as file:
            file.write("192.0.2.0,192.0.2.255,IT\n")
        fake_curl = self.directory / "curl"
        counter = self.directory / "requests"
        fake_curl.write_text('#!/bin/sh\nfor target do :; done\nprintf "request\\n" >> "$COUNT_FILE"\n'
                             'cp "$TEST_ARCHIVE" "$target"\n')
        fake_curl.chmod(0o755)
        script = (ROOT / "examples/update-dbip-country").read_text().replace(
            "directory=/etc/mojatinysec", "directory=" + shlex.quote(str(self.directory)))
        command = shlex.join([sys.executable, str(ROOT / "mojatinysec.py")])
        script = script.replace("/usr/local/sbin/mojatinysec", command)
        script = script.replace('"/usr/local/sbin"', repr(str(ROOT)))
        environment = {**os.environ, "PATH": str(self.directory) + ":" + os.environ["PATH"],
                       "TEST_ARCHIVE": str(archive), "COUNT_FILE": str(counter)}
        sentinel = self.directory / "keep"
        sentinel.write_text("unchanged")
        (self.directory / ".dbip-update.lock").symlink_to(sentinel)
        for _ in range(2):
            result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=environment, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sentinel.read_text(), "unchanged")
        self.assertEqual(counter.read_text(), "request\n")
        self.assertEqual(current.read_bytes(), archive.read_bytes())
        baseline = self.directory / "previous.csv.gz"
        baseline.write_bytes(archive.read_bytes())
        current.unlink()
        current.symlink_to(baseline.name)
        settings = json.loads(config.read_text())
        settings["refresh_limits"] = {"cidr_coverage_percent": 20}
        config.write_text(json.dumps(settings))
        with gzip.open(archive, "wt") as file:
            file.write("192.0.2.0,192.0.3.255,IT\n")
        command = ["sh", "-c", script, "updater"]
        result = subprocess.run(command, capture_output=True, text=True, env=environment, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("coverage change limit", result.stdout)
        self.assertEqual(current.readlink(), Path(baseline.name))
        result = subprocess.run([*command, "--approve-large-change"], capture_output=True, text=True, env=environment,
                                check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(current.read_bytes(), archive.read_bytes())

        # A mail-only host can use the same updater, including its publication budget.
        settings["scope"] = {"interfaces": ["lo"]}
        settings["port_policies"] = [{"name": "imaps", "tcp": [993], "geo": settings.pop("geo")}]
        config.write_text(json.dumps(settings))
        current.unlink()
        current.symlink_to(baseline.name)
        result = subprocess.run(command, capture_output=True, text=True, env=environment, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("geo (imaps) IPv4 update", result.stdout)
        self.assertEqual(current.readlink(), Path(baseline.name))
        result = subprocess.run([*command, "--approve-large-change"], capture_output=True, text=True, env=environment,
                                check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(current.read_bytes(), archive.read_bytes())

    def test_dbip_download_limits_apply_before_feed_approval(self):
        current = self.directory / "dbip-country-lite.csv.gz"
        previous = self.directory / "previous.csv.gz"
        previous.write_bytes(b"previous archive")
        current.symlink_to(previous.name)
        (self.directory / "config.json").write_text(json.dumps({
            "geo": {"mode": "deny", "format": "dbip", "countries": ["IT"], "database": str(current)},
        }))
        fake_curl = self.directory / "curl"
        fake_curl.write_text(f"#!{sys.executable}\n" + '''
import errno
import resource
import sys

arguments = sys.argv[1:]
assert arguments[0] == "--disable"
for option in ("--proto", "--proto-redir"):
    assert arguments[arguments.index(option) + 1] == "=https"
size = int(arguments[arguments.index("--max-filesize") + 1])
assert resource.getrlimit(resource.RLIMIT_FSIZE)[0] == size
with open(arguments[arguments.index("-o") + 1], "wb", buffering=0) as output:
    assert output.write(b"x" * (size + 1)) == size
    try:
        output.write(b"x")
    except OSError as error:
        assert error.errno == errno.EFBIG
        sys.exit(63)
raise AssertionError("the download exceeded its disk budget")
''')
        fake_curl.chmod(0o755)
        script = (ROOT / "examples/update-dbip-country").read_text().replace(
            "directory=/etc/mojatinysec", "directory=" + shlex.quote(str(self.directory)))
        script = script.replace("download_limit=134217728", "download_limit=8192")
        environment = {**os.environ, "PATH": str(self.directory) + ":" + os.environ["PATH"]}
        result = subprocess.run(["sh", "-c", script, "updater", "--approve-large-change"],
                                capture_output=True, text=True, env=environment, check=False)
        self.assertEqual(result.returncode, 63, result.stderr)
        self.assertEqual(current.readlink(), Path(previous.name))
        self.assertEqual(current.read_bytes(), b"previous archive")
        self.assertFalse(any(path.is_dir() for path in self.directory.glob(".dbip-update.*")))

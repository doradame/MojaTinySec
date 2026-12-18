import contextlib
import json
import os
import socket
import stat
import tempfile
import time
import unittest
from pathlib import Path
from subprocess import CalledProcessError
from unittest.mock import Mock, patch

import mojatinysec


class OperatorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.log = self.root / "access.jsonl"
        self.log.touch()
        self.installed = self.root / "config.json"
        self.base = {
            "mode": "observe",
            "scope": {"interfaces": ["lo"], "tcp": [443]},
            "sources": [{"name": "web", "path": str(self.log), "format": "json"}],
        }
        self.proposed = self.base | {
            "mode": "enforce",
            "scope": {"interfaces": ["lo"], "tcp": [443, 8443]},
            "rules": [{"name": "probe", "paths": ["/probe"], "ban_seconds": 5}],
        }
        self.installed.write_text(json.dumps(self.base))
        self.patches = patch.multiple(mojatinysec, RUN_DIR=self.root, CONFIG_PATH=self.installed)
        self.patches.start()
        self.addCleanup(self.patches.stop)

    def runtime(self):
        runtime = mojatinysec.Runtime(mojatinysec.Config(self.installed), Mock())
        self.addCleanup(lambda: [follower.close() for follower in runtime.followers])
        return runtime

    def test_clear_forgets_cached_leases_even_if_kernel_table_is_gone(self):
        saved = self.root / "fleet-leases.json"
        saved.write_text("{}")
        with (patch("sys.argv", ["mojatinysec", "-c", str(self.installed), "clear"]),
              patch.object(mojatinysec, "firewall_exists", return_value=False),
              patch.object(mojatinysec, "update_saved_bans")):
            self.assertEqual(mojatinysec.main(), 0)
        self.assertFalse(saved.exists())

    def test_fleet_capabilities_allow_future_peers_but_stay_within_old_limit(self):
        import mojatinysec_fleet as fleet
        identity = fleet.identity(egress=True)
        self.assertLessEqual(len(fleet.CAPABILITIES)+1, 16)
        self.assertIn(fleet.EGRESS, identity["capabilities"])
        identity["capabilities"] = [f"feature-{n}" for n in range(64)]
        self.assertEqual(fleet.peer_identity(identity), identity)
        identity["capabilities"].append("overflow")
        with self.assertRaises(ValueError):
            fleet.peer_identity(identity)

    def test_preview_replays_one_snapshot_for_both_configs(self):
        now = time.time()
        base = {"ts": now - 1, "ip": "192.0.2.4", "peer_ip": "192.0.2.4",
                "host": "demo.example", "path": "/probe", "status": 404}
        self.log.write_text("\n".join(json.dumps(row) for row in
                            (base, base | {"ts": now - 4000}, base | {"ip": "192.0.2.5"})) + "\n")
        with patch("mojatinysec.nft") as nft:
            report = mojatinysec.preview(mojatinysec.Config(raw=self.base), mojatinysec.Config(raw=self.proposed), 30, 5)
            nft.assert_not_called()
        self.assertEqual(report["changes"], {"added": 1})
        self.assertEqual(report["examples"][0]["ip"], "192.0.2.4")
        self.assertEqual(report["examples"][0]["after"][0]["rule"], "probe")
        self.assertEqual(report["after"]["scope"]["ports"]["tcp"], (443, 8443))
        self.assertEqual(report["after"]["direct_sites_observed"], ["demo.example"])

    def test_explain_checks_kernel_precedence_and_audit(self):
        config = mojatinysec.Config(raw=self.proposed)
        (self.root / "active.json").write_text(json.dumps(mojatinysec.active_report(config)))
        audit = [{"event": "ban", "rule": "probe", "expires_at": time.time() + 30, "site": "demo.example"}]
        with patch("mojatinysec.recent_audit", return_value=audit), patch("mojatinysec.firewall_exists", return_value=True):
            with patch("mojatinysec.kernel_member", side_effect=[None, None, "expires 25s"]) as member:
                report = mojatinysec.explain(config, mojatinysec.address("192.0.2.4"))
                self.assertEqual([call.args[0] for call in member.call_args_list], ["allow", "rep", "ban"])
                self.assertEqual(report["decision"], "banned")
                self.assertEqual(report["kernel_expires_in"], "25s")
                self.assertEqual(report["trigger"]["rule"], "probe")
            with patch("mojatinysec.kernel_member", return_value="192.0.2.4") as member:
                report = mojatinysec.explain(config, mojatinysec.address("192.0.2.4"))
                self.assertEqual(report["decision"], "exempt")
                self.assertEqual(member.call_count, 1)

    def test_publish_lock_bootstrap_loads_only_the_publication_chain(self):
        config = mojatinysec.Config(raw=dict(self.proposed, publish_lock={"enabled": True}))
        audit = Mock()
        with patch("mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.nft") as nft:
            mojatinysec.bootstrap_publish_lock(config, audit)
        nft.assert_called_once()
        script = nft.call_args.kwargs["script"]
        self.assertIn("add chain inet mojatinysec publish_lock", script)
        self.assertIn("ct original proto-dst != { 443, 8443 }", script)
        self.assertNotIn("ingress", script)
        self.assertNotIn("flush ruleset", script)
        self.assertEqual(mojatinysec.publish_lock_script(mojatinysec.Config(raw=self.base)), "")

    def test_running_bootstrap_checks_expression_fingerprint(self):
        config = mojatinysec.Config(raw=dict(self.proposed, publish_lock={"enabled": True}))
        snapshot = self.record_publish_lock(config)
        audit = Mock()
        with patch("mojatinysec.service_lock", side_effect=ValueError("in use")), patch(
                "mojatinysec.firewall_snapshot", return_value=snapshot), patch("mojatinysec.nft") as nft:
            mojatinysec.bootstrap_publish_lock(config, audit)
            audit.emit.assert_called_once_with("publish_lock_bootstrap_already_loaded")
            publish_rule = next(item["rule"] for item in snapshot if item.get("rule", {}).get("chain") == "publish_lock")
            publish_rule["expr"].pop()
            with patch.object(mojatinysec, "PUBLISH_LOCK_RECOVERY_WAIT", 0), self.assertRaisesRegex(
                    ValueError, "could not verify"):
                mojatinysec.bootstrap_publish_lock(config, audit)
            nft.assert_not_called()

    def record_publish_lock(self, config):
        rules = mojatinysec.expected_rule_ids(config)
        snapshot = [{"chain": {"name": name, "hook": hook, "prio": priority, "type": "filter", "policy": "accept"}}
                    for name, (hook, priority) in mojatinysec.CHAINS.items()]
        snapshot.extend({"rule": {"chain": name, "comment": tag, "expr": [{"counter": None}, {"drop": None}]}}
                        for name, tags in rules.items() for tag in tags)
        fingerprint = mojatinysec.firewall_expression_digest(snapshot)
        mojatinysec.atomic_json(self.root / "active.json", mojatinysec.active_report(config, fingerprint=fingerprint))
        return snapshot

    def test_running_bootstrap_retries_temporarily_absent_rules(self):
        config = mojatinysec.Config(raw=dict(self.proposed, publish_lock={"enabled": True}))
        audit = Mock()
        snapshot = self.record_publish_lock(config)
        with patch.object(mojatinysec, "service_lock", side_effect=ValueError("in use")), patch.object(
                mojatinysec, "firewall_snapshot", side_effect=[None, snapshot]) as live, patch.object(
                mojatinysec.time, "sleep") as sleep, patch.object(mojatinysec, "nft") as nft:
            mojatinysec.bootstrap_publish_lock(config, audit)
        self.assertEqual(live.call_count, 2)
        self.assertEqual(live.call_args_list[0].kwargs["deadline"], live.call_args_list[1].kwargs["deadline"])
        sleep.assert_called_once()
        nft.assert_not_called()
        self.assertEqual([event.args[0] for event in audit.emit.call_args_list], [
            "publish_lock_bootstrap_waiting", "publish_lock_bootstrap_already_loaded",
        ])

    def test_bootstrap_refuses_pending_trial_before_writing_rules(self):
        config = mojatinysec.Config(raw=dict(self.proposed, publish_lock={"enabled": True}))
        (self.root / "trial.json").write_text("{}")
        with patch.object(mojatinysec, "nft") as nft, self.assertRaisesRegex(ValueError, "pending MojaTinySec trial"):
            mojatinysec.bootstrap_publish_lock(config, Mock())
        nft.assert_not_called()

    def test_trial_expires_and_removes_trial_table_from_observe(self):
        runtime = self.runtime()
        with patch("mojatinysec.firewall_exists", side_effect=[False, True]), \
                patch("mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.nft") as nft:
            runtime.begin_trial(mojatinysec.Config(raw=self.proposed), 60)
            self.assertIn("@trialban4", nft.call_args.kwargs["script"])
            self.assertEqual(json.loads(self.installed.read_text()), self.base)
            runtime.expire_trial(runtime.trial.deadline + 1)
            nft.assert_called_with("delete", "table", "inet", "mojatinysec")
        self.assertFalse(runtime.enforce)
        self.assertFalse((self.root / "trial.json").exists())
        self.assertEqual(runtime.audit.emit.call_args.kwargs["reason"], "expired")

    def test_confirm_persists_candidate_and_clears_only_trial_bans(self):
        runtime = self.runtime()
        with patch("mojatinysec.firewall_exists", return_value=False), \
                patch("mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.nft") as nft:
            runtime.begin_trial(mojatinysec.Config(raw=self.proposed), 60)
            result = runtime.command({"action": "confirm"})
        transaction = nft.call_args.kwargs["script"]
        self.assertIn("flush set inet mojatinysec trialban4", transaction)
        self.assertNotIn("flush set inet mojatinysec ban4", transaction)
        self.assertNotIn("saddr @trialban4", transaction)
        self.assertEqual(result["event"], "trial_confirmed")
        self.assertEqual(json.loads(self.installed.read_text()), self.proposed)
        self.assertFalse((self.root / "trial.json").exists())

    def test_guarded_trial_requires_its_own_confirmation_id(self):
        runtime = self.runtime()
        with patch("mojatinysec.firewall_exists", return_value=False), patch(
                "mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.nft"):
            trial = runtime.command({"action": "ssh-trial", "candidate": self.proposed, "seconds": 60})
            with self.assertRaisesRegex(ValueError, "does not match the active trial"):
                runtime.command({"action": "confirm"})
            with self.assertRaisesRegex(ValueError, "does not match the active trial"):
                runtime.command({"action": "confirm", "trial_id": "0" * 32})
            self.assertEqual(json.loads(self.installed.read_text()), self.base)
            result = runtime.command({"action": "confirm", "trial_id": trial["trial_id"]})
        self.assertEqual(result["event"], "trial_confirmed")
        self.assertEqual(json.loads(self.installed.read_text()), self.proposed)
        self.assertEqual(runtime.audit.emit.call_args.kwargs["confirmation"], "ssh")

    def test_guarded_trial_keeps_the_existing_rollback(self):
        runtime = self.runtime()
        with patch("mojatinysec.firewall_exists", side_effect=[False, True]), patch(
                "mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.nft") as nft:
            trial = runtime.command({"action": "ssh-trial", "candidate": self.proposed, "seconds": 30})
            with patch.object(mojatinysec.time, "monotonic", return_value=runtime.trial.deadline + 1):
                with self.assertRaisesRegex(ValueError, "trial expired"):
                    runtime.command({"action": "confirm", "trial_id": trial["trial_id"]})
            self.assertEqual(runtime.command({"action": "rollback"})["event"], "trial_rolled_back")
            nft.assert_called_with("delete", "table", *mojatinysec.TABLE.split())
        self.assertEqual(json.loads(self.installed.read_text()), self.base)

    def test_trial_rollback_restores_the_installed_fleet_voting_policy(self):
        credentials = self.root / "fleet.json"
        credentials.write_text(json.dumps({"url": "https://fleet.example.test", "token": "a" * 43}))
        credentials.chmod(0o600)
        base = dict(self.base, rules=self.proposed["rules"], fleet={"credentials": str(credentials), "rules": ["probe"]})
        proposed = dict(self.proposed, fleet={"credentials": str(credentials)})
        self.installed.write_text(json.dumps(base))
        runtime = self.runtime()
        probe = runtime.fleet_probe = Mock()
        with patch("mojatinysec.firewall_exists", side_effect=[False, True]), \
                patch("mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.nft"):
            runtime.begin_trial(mojatinysec.Config(raw=proposed), 60)
            probe.set_vote_policy.assert_any_call(True)
            probe.set_vote_policy.assert_called_with(True, frozenset())
            runtime.command({"action": "rollback"})
        probe.set_vote_policy.assert_called_with(False, {"probe"})
        self.assertFalse(probe.inventory["trial"])

    def test_stopped_trial_replays_only_unexpired_leases_for_the_installed_coordinator(self):
        credentials = self.root / "node.json"
        credentials.write_text('{"url":"https://fleet.example.test","token":"fixture"}')
        credentials.chmod(0o600)
        settings = {"credentials": str(credentials), "mode": "enforce", "reportedip": True}
        base = dict(self.proposed, fleet=settings)
        self.installed.write_text(json.dumps(base))
        runtime = self.runtime()
        candidate = mojatinysec.Config(raw=dict(base, fleet=dict(settings, mode="observe")))
        with patch.object(mojatinysec.time, "time", return_value=1000), patch.object(
            mojatinysec, "nft"
        ) as nft, patch.object(mojatinysec, "firewall_snapshot", return_value=None), patch.object(
            runtime, "start_fleet"
        ), patch.object(runtime, "trial_check", return_value=0):
            runtime.update_fleet(({"8.8.8.8": 1060, "9.9.9.9": 1001}, {"1.1.1.1": 1020}), 0)
            runtime.begin_trial(candidate, 60)
            self.assertTrue((self.root / "trial.json").is_file())
            with patch.object(mojatinysec.time, "time", return_value=1005):
                mojatinysec.recover_trial(runtime.audit)
                script = nft.call_args.kwargs["script"]
                self.assertIn("8.8.8.8 timeout 55s", script)
                self.assertIn("1.1.1.1 timeout 15s", script)
                self.assertNotIn("9.9.9.9", script)
                self.assertEqual(mojatinysec.saved_fleet_leases(runtime.trial.fleet_scope, runtime.audit),
                                 ({"8.8.8.8": 1060}, {"1.1.1.1": 1020}))
        self.assertFalse((self.root / "trial.json").exists())
        credentials.write_text('{"url":"https://replacement.example.test","token":"fixture"}')
        scope = mojatinysec.fleet_lease_scope(mojatinysec.Config(self.installed))
        self.assertIsNone(mojatinysec.saved_fleet_leases(scope, runtime.audit))

    def test_trial_rejects_an_over_budget_update_to_a_shared_feed(self):
        feed = self.root / "reputation.csv"
        expiry = int(time.time()) + 600
        header = "ip,score,expires_at\n"
        feed.write_text(header + f"192.0.2.4,100,{expiry}\n")
        base = dict(self.base, reputation={"file": str(feed)}, refresh_limits={"reputation_changes": 1})
        proposed = dict(self.proposed, reputation=base["reputation"], refresh_limits=base["refresh_limits"])
        self.installed.write_text(json.dumps(base))
        runtime = self.runtime()
        replacement = header + f"192.0.2.5,100,{expiry}\n"
        feed.write_text(replacement)

        with patch("mojatinysec.firewall_exists", return_value=False), \
                patch("mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.nft") as nft:
            with self.assertRaisesRegex(ValueError, "address change limit"):
                runtime.begin_trial(mojatinysec.Config(raw=proposed), 60)
            nft.assert_not_called()
            self.assertFalse((self.root / "trial.json").exists())

            new_feed = self.root / "new-source.csv"
            new_feed.write_text(replacement)
            runtime.begin_trial(mojatinysec.Config(raw=dict(proposed, reputation={"file": str(new_feed)})), 60)
            self.assertIn("192.0.2.5 timeout", nft.call_args.kwargs["script"])

    def test_confirmation_waits_for_a_successfully_reloaded_feed(self):
        feed = self.root / "reputation.csv"
        expiry = int(time.time()) + 600
        initial = f"ip,score,expires_at\n192.0.2.4,100,{expiry}\n"
        feed.write_text(initial)
        base = dict(self.base, reputation={"file": str(feed)}, refresh_limits={"reputation_changes": 1})
        proposed = dict(self.proposed, reputation=base["reputation"], refresh_limits=base["refresh_limits"])
        self.installed.write_text(json.dumps(base))
        runtime = self.runtime()

        with patch("mojatinysec.firewall_exists", return_value=False), \
                patch("mojatinysec.firewall_snapshot", return_value=None), patch("mojatinysec.local_addresses"), \
                patch("mojatinysec.nft") as nft:
            runtime.begin_trial(mojatinysec.Config(raw=proposed), 60)
            nft.reset_mock()
            feed.write_text(initial.replace("192.0.2.4", "192.0.2.5"))
            runtime.refresh()
            self.assertEqual(runtime.audit.emit.call_args.args[0], "data_reload_failed")
            with self.assertRaisesRegex(ValueError, "policy data changed during the trial"):
                runtime.command({"action": "confirm"})
            nft.assert_not_called()
            self.assertEqual(json.loads(self.installed.read_text()), base)
            self.assertTrue((self.root / "trial.json").exists())

            feed.write_text(initial + f"192.0.2.5,100,{expiry}\n")
            runtime.refresh()
            self.assertEqual(runtime.audit.emit.call_args.args[0], "data_reloaded")
            self.assertEqual(runtime.command({"action": "confirm"})["event"], "trial_confirmed")
        self.assertEqual(json.loads(self.installed.read_text()), proposed)
        self.assertEqual(runtime.data.reputation[mojatinysec.address("192.0.2.4")], expiry)

    def test_service_stop_recovers_previous_enforced_policy(self):
        baseline = self.proposed | {"scope": self.base["scope"]}
        self.installed.write_text(json.dumps(baseline))
        runtime = self.runtime()
        runtime.data.reputation = {mojatinysec.address("192.0.2.4"): int(time.time()) + 100,
                                   mojatinysec.address("192.0.2.5"): int(time.time()) - 1}
        audit = Mock()
        with patch("mojatinysec.nft") as nft:
            runtime.begin_trial(mojatinysec.Config(raw=self.proposed), 60)
            mojatinysec.recover_trial(audit)
        transaction = nft.call_args.kwargs["script"]
        self.assertIn("tcp dport { 443 }", transaction)
        self.assertNotIn("8443", transaction)
        self.assertNotIn("flush set inet mojatinysec ban4", transaction)
        self.assertIn("192.0.2.4 timeout", transaction)
        self.assertNotIn("192.0.2.5 timeout", transaction)
        self.assertFalse((self.root / "trial.json").exists())
        self.assertEqual(json.loads(self.installed.read_text()), baseline)

    def test_failed_switch_restores_baseline(self):
        runtime = self.runtime()
        with patch("mojatinysec.firewall_exists", return_value=False), patch("mojatinysec.nft") as nft:
            nft.side_effect = [Mock(), CalledProcessError(1, "nft", stderr="apply failed")]
            with self.assertRaises(CalledProcessError):
                runtime.begin_trial(mojatinysec.Config(raw=self.proposed), 60)
        self.assertIsNone(runtime.trial)
        self.assertFalse(runtime.enforce)
        self.assertFalse((self.root / "trial.json").exists())

    def test_recovery_preserves_commit_after_interruption(self):
        runtime = self.runtime()
        with patch("mojatinysec.firewall_exists", return_value=False), patch("mojatinysec.nft") as nft:
            runtime.begin_trial(mojatinysec.Config(raw=self.proposed), 60)
            marker = self.root / "trial.json"
            mojatinysec.atomic_json(marker, json.loads(marker.read_text()) | {"confirming": True})
            mojatinysec.atomic_json(self.installed, self.proposed)
            nft.reset_mock()
            mojatinysec.recover_trial(Mock())
            nft.assert_not_called()
        state = json.loads((self.root / "active.json").read_text())
        self.assertIsNone(state["trial_expires_at"])
        self.assertEqual(state["mode"], "enforce")

    def test_control_socket_binds_privately_and_rejects_foreign_peers(self):
        with patch.object(mojatinysec, "RUN_DIR", self.root):
            control = mojatinysec.Control()
            self.addCleanup(control.close)
            self.assertEqual(stat.S_IMODE(os.stat(control.path).st_mode), 0o600)
            runtime = Mock()
            runtime.command.return_value = {}
            with patch.object(mojatinysec.engine, "peer_uid", return_value=os.getuid() + 1):
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(control.path))
                    client.sendall(b'{"action": "status"}\n')
                    control.poll(runtime)
                    client.settimeout(1)
                    with contextlib.suppress(ConnectionResetError):
                        self.assertEqual(client.recv(16), b"")
            runtime.command.assert_not_called()
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(str(control.path))
                client.sendall(b'{"action": "status"}\n')
                control.poll(runtime)
                client.settimeout(1)
                self.assertEqual(json.loads(client.recv(4096)), {"ok": True})
            runtime.command.assert_called_once()

    def test_control_rejects_invalid_frames_without_dispatching(self):
        control = mojatinysec.Control()
        self.addCleanup(control.close)
        runtime = Mock()
        frames = (b'{"action":"status"}', b'[]\n', b'{"action":1}\n', b'{"action":"status"}\n{}\n',
                  b'[' * 1200 + b'0' + b']' * 1200 + b'\n')
        for message in frames:
            with self.subTest(message=message[:40]), socket.socket(socket.AF_UNIX) as client:
                client.connect(str(control.path))
                client.sendall(message)
                client.shutdown(socket.SHUT_WR)
                control.poll(runtime)
                self.assertIs(json.loads(client.recv(4096))["ok"], False)
        runtime.command.assert_not_called()
        server, client = socket.socketpair()
        with server, client, patch.object(mojatinysec, "MAX_CONTROL", 8):
            client.sendall(b'{"action":"status"}\n')
            with self.assertRaisesRegex(ValueError, "message limit"):
                mojatinysec.read_control(server, time.monotonic() + 1)

    def test_control_applies_one_deadline_to_partial_reads(self):
        connection = Mock()
        connection.recv.return_value = b" "
        with patch.object(mojatinysec.time, "monotonic", side_effect=[10, 10.5, 11]):
            with self.assertRaises(TimeoutError):
                mojatinysec.read_control(connection, 11)
        self.assertEqual(connection.recv.call_count, 2)

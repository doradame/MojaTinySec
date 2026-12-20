import json
import os
import socket
import tempfile
import time
import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import Mock, patch

import mojatinysec as sec
import mojatinysec_engine as engine


class EngineTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.log = self.root / "access.log"
        self.log.touch()
        self.config = {
            "mode": "enforce", "scope": {"interfaces": ["lo"], "tcp": [8443]},
            "sources": [{"name": "edge", "path": str(self.log), "format": "json"}],
            "rules": [{"name": "probe", "sources": ["edge"], "paths": ["/health-test"], "ban_seconds": 60}],
            "allow": ["192.0.2.12/32"],
        }

    def local_dispatch(self):
        return sec.FirewallRuntime(sec.Config(raw=self.config), Mock(), None)

    def test_firewall_only_cli_keeps_worker_inputs_private(self):
        self.config["fleet"] = {"credentials": str(self.root / "node.json")}
        path = self.root / "config.json"
        path.write_text(json.dumps(self.config))

        def run(*args):
            with patch("sys.argv", ["mojatinysec", "-c", str(path), *args]):
                return sec.main()

        with (patch.object(sec, "Audit") as audit, patch.object(sec, "local_addresses", return_value=set()),
              patch.object(sec, "checked_credentials", side_effect=ValueError("private engine credentials")) as read,
              patch.object(sec.Follower, "open", side_effect=AssertionError("opened a worker input")),
              patch.object(sec, "nft") as nft):
            for command in ("check", "doctor"):
                self.assertEqual(run(command, "--firewall-only"), 0)
                self.assertEqual(audit.return_value.emit.call_args.kwargs["scope"], "firewall")
            read.assert_not_called()
            nft.assert_called_once()
            self.assertEqual(nft.call_args.args, ("-c", "-f", "-"))
            nft.side_effect = OSError("kernel rejected the transaction")
            self.assertEqual(run("doctor", "--firewall-only"), 1)
            self.assertEqual(run("check"), 1)
            read.assert_called_once()
            with patch.object(sec.Follower, "open", side_effect=PermissionError()):
                self.assertEqual(run("doctor"), 1)
                self.assertEqual(read.call_count, 2)

    def test_new_local_peer_does_not_block_queue_or_enter_history(self):
        self.config["fleet"] = {"credentials": str(self.root / "node.json"), "report_local_bans": True}
        firewall = self.local_dispatch()
        client = Mock()
        client.request.side_effect = lambda action, **fields: firewall.engine_command({"action": action, **fields})
        worker = sec.RemoteRuntime(client.request("policy"), client)
        worker.fleet_probe = Mock()
        source, rule = worker.config.sources[0], worker.config.rules[0]
        for ip in ("8.8.8.8", "9.9.9.9"):
            record = {"ts": 1000, "ip": ip, "peer_ip": ip, "host": "web.example",
                      "method": "GET", "path": "/health-test", "status": 404}
            event = sec.parse_line(source, json.dumps(record).encode())
            worker.pending[False, event.client] = (source, event, rule, 1060)
            worker.pending_count[4] += 1
        firewall.local_peers = {sec.address("8.8.8.8")}
        with patch.object(sec.time, "time", return_value=1000), patch.object(sec, "nft") as nft, patch.object(worker.audit, "emit"):
            worker.apply_pending()
        self.assertFalse(worker.pending)
        self.assertFalse(worker.retry_bans)
        self.assertEqual(worker.counts["edge", "pending_ban_exempt"], 1)
        self.assertNotIn(("direct", sec.address("8.8.8.8")), worker.recent)
        self.assertNotIn("8.8.8.8", nft.call_args.kwargs["script"])
        self.assertIn("9.9.9.9", nft.call_args.kwargs["script"])
        worker.fleet_probe.local_ban.assert_called_once_with(sec.address("9.9.9.9"), "edge", "probe", 1000)

    def test_ban_clock_skew_never_extends_the_configured_duration(self):
        firewall = self.local_dispatch()
        row = ["2001:4860::1", "edge", "probe", 1060.25]
        with patch.object(sec.time, "time", return_value=1000), patch.object(firewall, "install_bans") as install:
            self.assertEqual(firewall.install_engine_bans([row]), ["2001:4860::"])
            install.assert_called_once_with([(False, sec.address("2001:4860::"), 1060)], 1000)
            for expiry in (1065.1, float("inf"), float("nan"), True):
                with self.assertRaises(ValueError):
                    firewall.install_engine_bans([row, [*row[:3], expiry]])
            self.assertEqual(install.call_count, 1)

    def test_socket_wait_monitors_engine_and_operator_connections(self):
        runtime = self.local_dispatch()
        runtime.engine_socket = Mock()
        runtime.control = Mock()
        with patch.object(sec.select, "select") as select:
            runtime.wait(0.25)
        select.assert_called_once_with([runtime.engine_socket.listener, runtime.control.listener], [], [], 0.25)

    def test_socket_poll_drains_a_burst_of_authenticated_requests(self):
        firewall = engine.FirewallSocket(self.root / "engine.sock", os.getuid(), os.getgid())
        self.addCleanup(firewall.close)
        clients = []
        for index in range(3):
            client = socket.socket(socket.AF_UNIX)
            self.addCleanup(client.close)
            client.connect(str(firewall.path))
            engine.send(client, {"action": "fixture", "index": index}, time.monotonic() + 1)
            clients.append(client)
        with patch.object(engine, "POLL_BUDGET", 1):
            self.assertTrue(firewall.poll(lambda request: {"index": request["index"]}))
        for index, client in enumerate(clients):
            self.assertEqual(engine.receive(client, time.monotonic() + 1), {"ok": True, "index": index})
        self.assertFalse(firewall.poll(lambda request: self.fail("unexpected request")))

    def test_unban_cursor_retains_history_and_delivers_consecutive_changes(self):
        privileged = self.local_dispatch()
        client = Mock()
        client.request.side_effect = lambda action, **fields: privileged.engine_command({"action": action, **fields})
        worker = sec.RemoteRuntime(client.request("policy"), client)
        worker.policy_update()
        policy = worker.policy
        for ip in ("8.8.8.8", "9.9.9.9"):
            worker.recent["direct", sec.address(ip)] = time.time() + 60
            with patch.object(sec, "remove_ban", return_value=sec.address(ip)):
                privileged.command({"action": "unban", "ip": ip, "trial": False})
        self.assertEqual(privileged.engine_generation, worker.generation)
        with self.assertRaisesRegex(ValueError, "refresh pending"):
            client.request("bans", generation=worker.generation, rows=[], unban_cursor=0)
        worker.policy_update()
        self.assertIs(policy, worker.policy)
        self.assertEqual(worker.unban_cursor, 2)
        self.assertFalse(worker.recent)

    def test_engine_denies_disabled_watchdog_and_exhausted_budget(self):
        runtime = self.local_dispatch()
        with patch.object(sec, "nft") as nft:
            with self.assertRaisesRegex(ValueError, "inactive"):
                runtime.engine_command({"action": "watchdog-response", "generation": runtime.engine_generation})
            runtime.ban_budget = 0
            with self.assertRaisesRegex(ValueError, "budget"):
                runtime.install_engine_bans([["8.8.8.8", "edge", "probe", time.time() + 30]])
            nft.assert_not_called()

    def test_worker_requests_scoped_ban_and_helper_applies_only_owned_set(self):
        privileged = self.local_dispatch()
        client = Mock()
        client.request.side_effect = lambda action, **fields: privileged.engine_command({"action": action, **fields})
        policy = client.request("policy")
        worker = sec.RemoteRuntime(policy, client)
        for follower in worker.followers:
            follower.open()
            self.addCleanup(follower.close)
        record = {"ts": time.time(), "ip": "192.0.2.10", "peer_ip": "192.0.2.10",
                  "host": "web.example", "method": "GET", "path": "/health-test", "status": 404}
        self.log.write_text(json.dumps(record) + "\n")
        with patch.object(sec, "nft") as nft, patch.object(worker.audit, "emit"):
            worker.process()
        nft.assert_called_once()
        self.assertIn("add element inet mojatinysec ban4 { 192.0.2.10 timeout", nft.call_args.kwargs["script"])
        self.assertEqual(privileged.followers, [])
        self.assertEqual(client.request.call_args.args, ("bans",))

    def test_split_ban_history_only_reports_firewall_confirmed_targets(self):
        self.config["fleet"] = {"credentials": str(self.root / "probe.json"), "report_local_bans": True}
        privileged = self.local_dispatch()
        client = Mock()
        client.request.side_effect = lambda action, **fields: privileged.engine_command({"action": action, **fields})
        worker = sec.RemoteRuntime(client.request("policy"), client)
        worker.fleet_probe = Mock()
        source, rule = worker.config.sources[0], worker.config.rules[0]
        for ip, expiry in (("8.8.8.8", 1001), ("9.9.9.9", 1030)):
            record = {"ts": 1000, "ip": ip, "peer_ip": ip, "host": "web.example",
                      "method": "GET", "path": "/health-test", "status": 404}
            event = sec.parse_line(source, json.dumps(record).encode())
            worker.pending[False, event.client] = (source, event, rule, expiry)
            worker.pending_count[4] += 1
        with (patch.object(sec.time, "time", side_effect=[1000, 1002, 1002]),
              patch.object(sec, "nft") as nft, patch.object(worker.audit, "emit")):
            worker.apply_pending()
        self.assertIn("9.9.9.9", nft.call_args.kwargs["script"])
        self.assertNotIn("8.8.8.8", nft.call_args.kwargs["script"])
        worker.fleet_probe.local_ban.assert_called_once_with(sec.address("9.9.9.9"), "edge", "probe", 1000)
        self.assertEqual(worker.counts["edge", "pending_ban_expired"], 1)

    def test_unauthorized_firewall_operations_leave_kernel_untouched(self):
        runtime = self.local_dispatch()
        message = {"action": "bans", "generation": runtime.engine_generation}
        expiry = time.time() + 30
        with patch.object(sec, "nft") as nft:
            budget = runtime.ban_budget
            reply = runtime.engine_command(dict(message, rows=[["192.0.2.12", "edge", "probe", expiry]]))
            self.assertEqual(reply, {"applied_bans": [], "exempt_bans": ["192.0.2.12"]})
            self.assertEqual(runtime.ban_budget, budget)
            with self.assertRaisesRegex(ValueError, "configured direct source"):
                runtime.engine_command(dict(message, rows=[["192.0.2.10", "edge", "probe", expiry + 3600]]))
            with self.assertRaisesRegex(ValueError, "policy changed"):
                runtime.engine_command(dict(message, generation="previous", rows=[]))
            with self.assertRaisesRegex(ValueError, "unknown policy engine operation"):
                runtime.engine_command({"action": "policy-install", "generation": runtime.engine_generation})
            nft.assert_not_called()

    def test_split_firewall_keeps_renewal_limit_when_its_service_restarts(self):
        self.config["fleet"] = {"credentials": str(self.root / "probe.json"), "mode": "enforce",
                                "limits": {"max_continuous_quarantine": 40, "max_quarantine_ttl": 60}}
        with patch.dict(os.environ, {"STATE_DIRECTORY": str(self.root)}), patch.object(
                sec.time, "time", return_value=1000), patch.object(sec.time, "monotonic", return_value=100), patch.object(
                sec, "nft") as nft:
            original = self.local_dispatch()
            original.install_engine_fleet({"8.8.8.8": 1030}, {})
            nft.assert_called_once()
            nft.reset_mock()

        with patch.dict(os.environ, {"STATE_DIRECTORY": str(self.root)}), patch.object(
                sec.time, "time", return_value=1010), patch.object(sec.time, "monotonic", return_value=110), patch.object(
                sec, "nft") as nft:
            restarted = self.local_dispatch()
            self.assertEqual(restarted.fleet_snapshot, ({}, {}))
            with self.assertRaisesRegex(ValueError, "continuous"):
                restarted.install_engine_fleet({"8.8.8.8": 1041}, {})
            nft.assert_not_called()

    def test_trial_and_recovery_use_privileged_policy_without_opening_logs(self):
        baseline = dict(self.config, mode="observe")
        installed = self.root / "config.json"
        installed.write_text(json.dumps(baseline))
        runtime = sec.FirewallRuntime(sec.Config(raw=baseline), Mock(), None)
        old_generation = runtime.engine_generation
        with patch.multiple(sec, RUN_DIR=self.root, CONFIG_PATH=installed), patch.object(
            sec, "firewall_exists", side_effect=[False, True]
        ), patch.object(sec, "firewall_snapshot", return_value=None), patch.object(sec, "nft") as nft, patch.object(
            sec.Follower, "open", side_effect=AssertionError("privileged service opened access logs")
        ):
            runtime.begin_trial(sec.Config(raw=self.config), 60)
            self.assertNotEqual(runtime.engine_generation, old_generation)
            result = runtime.engine_command({"action": "policy", "generation": old_generation})
            self.assertTrue(result["trial"])
            self.assertEqual(result["config"], self.config)
            self.assertTrue(result["preflight_required"])
            with self.assertRaisesRegex(ValueError, "preflight"):
                runtime.command({"action": "confirm"})
            with self.assertRaisesRegex(ValueError, "policy changed"):
                runtime.engine_command({"action": "trial-ready", "generation": old_generation})
            runtime.engine_command({"action": "trial-ready", "generation": runtime.engine_generation})
            self.assertEqual(runtime.engine_generation, runtime.trial_ready)
            runtime.engine_command({"action": "trial-unavailable", "generation": runtime.engine_generation})
            nft.assert_called_with("delete", "table", "inet", "mojatinysec")
        self.assertIsNone(runtime.trial)
        self.assertEqual(json.loads(installed.read_text()), baseline)

    def test_unix_socket_checks_real_peer_credentials_before_dispatch(self):
        path = self.root / "engine.sock"
        dispatch = Mock(return_value={"generation": "current"})
        with self.subTest("authorized peer"):
            server = engine.FirewallSocket(path, os.geteuid(), os.getegid())
            try:
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.connect(str(path))
                    worker = Thread(target=server.poll, args=(dispatch,))
                    worker.start()
                    engine.send(connection, {"action": "policy"}, time.monotonic() + 2)
                    result = engine.receive(connection, time.monotonic() + 2)
                    worker.join(timeout=3)
                self.assertEqual(result, {"ok": True, "generation": "current"})
                dispatch.assert_called_once_with({"action": "policy"})
            finally:
                server.close()
        with self.subTest("UID outside the policy engine"):
            dispatch.reset_mock()
            server = engine.FirewallSocket(path, os.geteuid() + 1, os.getegid())
            try:
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.connect(str(path))
                    server.poll(dispatch)
                    connection.settimeout(1)
                    self.assertEqual(connection.recv(1), b"")
                dispatch.assert_not_called()
            finally:
                server.close()

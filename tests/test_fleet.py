import argparse
import base64
import contextlib
import io
import json
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPMessage
from importlib.util import find_spec
from pathlib import Path
from queue import Empty
from threading import Event, Thread
from types import SimpleNamespace
from unittest.mock import Mock, patch

import mojatinysec as sec
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet


class FleetTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name)
        self.state = self.path / "fleet.sqlite3"
        self.url = "https://fleet.example.net:8443"
        self.admin = hub.initialize(self.state, self.url, 2, 600, 120)
        self.now = int(time.time())

    def enroll(self, label):
        url, secret = fleet.decode_invite(hub.create_invite(self.state, label, self.now))
        self.assertEqual(url, self.url)
        probe = secrets.token_urlsafe(32)
        self.assertEqual(hub.redeem(self.state, secret, probe, self.now), label)
        return secret, probe

    def send(self, probe, *signals, offset=0):
        return hub.sync(self.state, probe, {"signals": list(signals), "feed_version": None,
                                              "mode": "observe", "applied": 0}, self.now + offset)

    def test_graylog_marker_from_instance_and_coordinator_cli(self):
        config = self.path / "instance.json"
        audit_path = self.path / "audit.json"
        self.assertEqual(sec.fleet_audit_settings(self.state), {})
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(3)
            for path, args, component in (
                (config, ["-c", str(config)], "instance"),
                (audit_path, ["fleet", "--state", str(self.state)], "fleet_coordinator"),
            ):
                path.write_text(json.dumps({"graylog": {"host": "127.0.0.1", "port": receiver.getsockname()[1],
                                                       "source": component}}))
                path.chmod(0o600)
                command = [sys.executable, sec.__file__, *args, "audit-test", "example-id"]
                result = subprocess.run(command, capture_output=True, check=True, timeout=30)
                self.assertEqual(json.loads(result.stdout)["event"], "graylog_test")
                payload = json.loads(receiver.recv(2048))
                self.assertEqual(payload["host"], component)
                self.assertEqual(payload["_component"], component)
                self.assertEqual(payload["_verification_id"], "example-id")
            audit_path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "0600"):
                sec.fleet_audit_settings(self.state)
            args = SimpleNamespace(state=self.state, audit_config=None, fleet_action="serve")
            with contextlib.redirect_stdout(io.StringIO()) as local:
                self.assertEqual(sec.fleet_audit(args).graylog, {})
            self.assertEqual(json.loads(local.getvalue())["event"], "fleet_audit_config_invalid")
            args.fleet_action = "audit-test"
            with self.assertRaisesRegex(ValueError, "invalid Fleet Guard audit configuration"):
                sec.fleet_audit(args)

    def sync_http(self, server, token, payload):
        listener = Thread(target=server.handle_request, daemon=True)
        listener.start()
        try:
            with contextlib.closing(HTTPConnection(*server.server_address, timeout=2)) as client:
                body = json.dumps(payload)
                client.request("POST", "/v1/sync", body,
                               {"Content-Type": "application/json", "Authorization": "Bearer " + token})
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                return json.loads(response.read())
        finally:
            listener.join(timeout=3)

    def test_signed_vote_retries_until_its_original_timestamp_is_accepted(self):
        _, node = self.enroll("alpha")
        event = {"ip": "8.8.8.8", "rule": "health", "stamp": self.now + 1}
        signatures = ["a" * 128]
        payload = {"signals": [event], "feed_version": None, "mode": "observe", "applied": 0,
                   "vote_signatures": signatures}
        with hub.Coordinator(0, self.state) as server:
            with patch.object(fleet.time, "time", return_value=self.now):
                early = self.sync_http(server, node, payload)
            self.assertNotIn("signal_ack", early)
            self.assertNotIn("vote_signatures_ack", early)
            with hub.database(self.state) as db:
                self.assertIsNone(db.execute("SELECT seen FROM signals WHERE probe='alpha'").fetchone())
            with patch.object(fleet.time, "time", return_value=self.now + 1):
                accepted = self.sync_http(server, node, payload)
        self.assertEqual(accepted["vote_signatures_ack"], fleet.signal_receipt(signatures))
        with hub.database(self.state) as db:
            attestation = db.execute("SELECT seen, signature FROM signal_attestations WHERE probe='alpha'").fetchone()
            self.assertEqual(tuple(attestation), (event["stamp"], signatures[0]))

    def test_unavailable_reportedip_does_not_interrupt_lease_sync(self):
        _, node = self.enroll("alpha")
        _, peer = self.enroll("bravo")
        event = {"ip": "8.8.8.8", "rule": "health", "stamp": self.now}
        self.send(node, event)
        self.send(peer, event)
        snapshot = self.state.with_name(fleet.REPORTEDIP_NAME)
        snapshot.mkdir()  # A local read failure, independent of the permissions of the test runner.
        version = "a" * 64
        payload = {"signals": [], "feed_version": version, "mode": "observe", "applied": 0}
        audit = Mock()
        with hub.Coordinator(0, self.state, emit=audit) as server:
            with patch.object(fleet.time, "time", return_value=self.now):
                for _ in range(2):
                    answer = self.sync_http(server, node, payload)
                    self.assertEqual(answer["feed_version"], version)
                    self.assertIsNone(answer["reportedip"])
                    self.assertEqual(answer["signal_ack"], fleet.signal_receipt([]))
                    self.assertEqual(answer["leases"], [{"ip": event["ip"], "expires": self.now + 120}])
        audit.assert_called_once()
        self.assertEqual(audit.call_args.args[0], "fleet_reportedip_unavailable")

    def test_disconnected_client_gets_no_second_response(self):
        handler = hub.Handler.__new__(hub.Handler)
        handler.close_connection = False
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.write_timeout = Mock()
        handler.wfile = Mock()
        handler.wfile.write.side_effect = BrokenPipeError
        handler.respond(200, {"ok": True})
        handler.send_response.assert_called_once_with(200)
        self.assertTrue(handler.close_connection)

    def test_coordinator_forwards_enrollment_without_credentials(self):
        _, invite = fleet.decode_invite(hub.create_invite(self.state, "node"))
        probe_token = secrets.token_urlsafe(32)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(3)
            audit = sec.Audit({"host": "127.0.0.1", "port": receiver.getsockname()[1]},
                              component="fleet_coordinator")
            self.addCleanup(audit.close)
            with hub.Coordinator(0, self.state, emit=audit.emit) as server:
                body = json.dumps({"invite": invite, "token": probe_token})
                request = Thread(target=server.handle_request, daemon=True)
                request.start()
                with contextlib.redirect_stdout(io.StringIO()) as local:
                    with contextlib.closing(HTTPConnection(*server.server_address, timeout=2)) as client:
                        client.request("POST", "/v1/join", body, {"Content-Type": "application/json"})
                        response = client.getresponse()
                        self.assertEqual(response.status, 200)
                        self.assertEqual(json.loads(response.read()), {"probe": "node"})
                request.join(timeout=2)
            message = receiver.recv(2048).decode()
            payload = json.loads(message)
            self.assertEqual(payload["_event"], "fleet_join")
            self.assertEqual(payload["_probe"], "node")
            for credential in (invite, probe_token):
                self.assertNotIn(credential, message)
                self.assertNotIn(credential, local.getvalue())

    def test_invite_is_expiring_and_reserved_after_first_use(self):
        invitation, probe = self.enroll("alpha")
        self.assertEqual(hub.redeem(self.state, invitation, probe, self.now + 1), "alpha")
        with self.assertRaises(hub.Denied):
            hub.redeem(self.state, invitation, secrets.token_urlsafe(32), self.now + 1)
        with self.assertRaises(hub.Denied):
            hub.redeem(self.state, invitation, probe, self.now + fleet.INVITE_LIFETIME)
        with hub.database(self.state) as db:
            self.assertEqual(db.execute("SELECT token FROM probes").fetchone()[0], fleet.hash_token(probe))
            self.assertEqual(db.execute("SELECT admin FROM metadata").fetchone()[0], fleet.hash_token(self.admin))

    def test_cli_writes_credentials_without_emitting_them(self):
        state = self.path / "new-fleet.sqlite3"
        password_file = self.path / "password"
        invite_file = self.path / "invite"
        command = [sys.executable, sec.__file__, "fleet", "--state", str(state)]

        def cli(*args, check=True):
            return subprocess.run(command + list(args), capture_output=True, text=True, timeout=10, check=check)

        refused = cli("init", "--dashboard-auth", "authelia", "--url", self.url,
                      "--output-file", str(password_file), check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(state.exists())
        self.assertFalse(password_file.exists())

        initialized = cli("init", "--dashboard-auth", "basic", "--url", self.url, "--output-file", str(password_file))
        password = fleet.token(fleet.read_secret(password_file).decode("ascii").strip())
        self.assertEqual(password_file.stat().st_mode & 0o777, 0o600)
        self.assertFalse(password in initialized.stdout + initialized.stderr)
        with hub.database(state) as db:
            self.assertEqual(db.execute("SELECT admin FROM metadata").fetchone()[0], fleet.hash_token(password))

        invite_file.symlink_to(password_file)
        refused = cli("invite", "probe", "--output-file", str(invite_file), check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertTrue(invite_file.is_symlink())
        self.assertTrue(password_file.read_text().strip() == password)
        with hub.database(state) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM invites").fetchone()[0], 0)

        invite_file.unlink()
        issued = cli("invite", "probe", "--output-file", str(invite_file))
        invitation = fleet.read_secret(invite_file).decode("ascii").strip()
        self.assertEqual(invite_file.stat().st_mode & 0o777, 0o600)
        self.assertFalse(invitation in issued.stdout + issued.stderr)
        url, token = fleet.decode_invite(invitation)
        self.assertEqual(url, self.url)

        refused = cli("invite", "probe", "--output-file", str(invite_file), check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertTrue(invite_file.read_text().strip() == invitation)
        self.assertEqual(hub.redeem(state, token, secrets.token_urlsafe(32), int(time.time())), "probe")
        legacy = cli("invite", "legacy-probe")
        self.assertEqual(fleet.decode_invite(legacy.stdout.splitlines()[-1])[0], self.url)

    def test_credential_write_failure_rolls_back_fleet_state(self):
        state = self.path / "new-fleet.sqlite3"
        output = self.path / "credential"
        with patch.object(fleet.os, "fsync", side_effect=OSError("fixture write failed")):
            with self.assertRaisesRegex(OSError, "fixture write failed"), sec.common.new_secret_output(output) as save:
                hub.initialize(state, self.url, 2, 600, 120, save_credential=save)
            self.assertFalse(state.exists())
            self.assertFalse(output.exists())

            with self.assertRaisesRegex(OSError, "fixture write failed"), sec.common.new_secret_output(output) as save:
                hub.create_invite(self.state, "probe", observer=True, save_credential=save)
            self.assertFalse(output.exists())
        with hub.database(self.state) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM invites").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM probe_vote_blocks").fetchone()[0], 0)

    def test_request_reads_share_one_deadline(self):
        connection = Mock()
        connection.recv_into.return_value = 1
        reader = hub.DeadlineInput(connection, 10)
        with patch.object(fleet.time, "monotonic", side_effect=[2, 9.5, 10]):
            self.assertEqual(reader.readinto(bytearray(8)), 1)
            self.assertEqual(reader.readinto(bytearray(8)), 1)
            with self.assertRaises(TimeoutError):
                reader.readinto(bytearray(8))
        self.assertEqual([call.args[0] for call in connection.settimeout.call_args_list], [8, 0.5])
        self.assertEqual(connection.recv_into.call_count, 2)

    def test_peer_rate_tracks_ipv6_prefixes_with_a_bounded_budget(self):
        quota = hub.PeerRate(burst=2, rate=1)
        peer = hub.peer_network("2001:db8:61::1")
        self.assertEqual(peer, hub.peer_network("2001:db8:61::2"))
        self.assertNotEqual(peer, hub.peer_network("2001:db8:62::1"))
        self.assertEqual(hub.peer_network("::ffff:192.0.2.1"), hub.peer_network("192.0.2.1"))
        with patch.object(hub, "MAX_PEER_BUDGETS", 2):
            self.assertTrue(quota.accept(peer, 10))
            self.assertTrue(quota.accept(peer, 10))
            self.assertFalse(quota.accept(peer, 10.5))
            self.assertTrue(quota.accept(peer, 11))
            self.assertTrue(quota.accept(hub.peer_network("192.0.2.1"), 11))
            self.assertTrue(quota.accept(hub.peer_network("192.0.2.2"), 11))
        self.assertEqual(len(quota.budgets), 2)

    def test_gateway_peer_limit_keeps_other_probe_syncs_available(self):
        _, node = self.enroll("alpha")
        payload = json.dumps({"signals": [], "mode": "observe", "applied": 0, "feed_version": None})
        audit = Mock()
        with hub.Coordinator(0, self.state, dashboard_auth="authelia", trusted_edge_peer=True, emit=audit) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            occupied = hub.peer_network("2001:db8:61::10")
            try:
                server.admit_peer(occupied, 1)
                for peer, expected in (("2001:db8:61::11", 429), ("2001:db8:62::11", 200), (None, 403)):
                    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + node}
                    if peer:
                        headers[fleet.EDGE_PEER_HEADER] = peer
                    with patch.object(hub, "MAX_GATEWAY_PEER_CONNECTIONS", 1), contextlib.closing(
                        HTTPConnection(*server.server_address, timeout=2)
                    ) as client:
                        client.request("POST", "/v1/sync", payload, headers)
                        response = client.getresponse()
                        self.assertEqual(response.status, expected)
                        if expected == 200:
                            self.assertEqual(json.loads(response.read())["leases"], [])
                audit.assert_called_once_with("fleet_admission_limited", peer_concurrency=1)
            finally:
                server.release_peer(occupied)
                server.shutdown()
                worker.join(timeout=3)

    def test_admission_report_flushes_counts_after_a_burst_without_more_requests(self):
        audit = Mock()
        with hub.Coordinator(0, self.state, emit=audit) as server, patch.object(fleet.time, "monotonic") as clock:
            clock.return_value = 100
            server.report_admission_limits("peer_concurrency")
            server.report_admission_limits("peer_concurrency")
            server.report_admission_limits("peer_rate")
            server.report_admission_limits("global_concurrency")
            server.service_actions()
            audit.assert_called_once_with("fleet_admission_limited", peer_concurrency=1)

            audit.reset_mock()
            clock.return_value += fleet.ADMISSION_LOG_INTERVAL
            server.service_actions()
            server.service_actions()
            audit.assert_called_once_with("fleet_admission_limited", peer_concurrency=1, peer_rate=1, global_concurrency=1)

    def test_unknown_probe_is_rejected_before_body_and_without_writer(self):
        handler = object.__new__(hub.Handler)
        handler.path = "/v1/sync"
        handler.server = SimpleNamespace(path=self.state, emit=Mock())
        handler.client_address = ("127.0.0.1", 12345)
        handler.headers = HTTPMessage()
        handler.headers.add_header("Content-Length", "2")
        handler.headers.add_header("Content-Type", "application/json")
        unknown = secrets.token_urlsafe(32)
        handler.headers.add_header("Authorization", f"Bearer {unknown}")
        handler.rfile = Mock()
        handler.respond = Mock()
        with hub.database(self.state) as db:
            db.execute("BEGIN IMMEDIATE")
            handler.do_POST()
            handler.respond.assert_called_once_with(403, {"error": "Fleet Guard authorization denied"})
            handler.rfile.read.assert_not_called()
            with self.assertRaises(hub.Denied):
                self.send(unknown)
            with self.assertRaises(hub.Denied):
                hub.redeem(self.state, secrets.token_urlsafe(32), unknown, self.now)

    def test_distinct_observations_create_scoped_time_limited_quarantine(self):
        _, a = self.enroll("alpha")
        _, b = self.enroll("beta")
        event = {"ip": "8.8.8.8", "rule": "probe", "stamp": self.now}
        _, leases, _ = self.send(a, event, event)
        self.assertEqual(leases, [])
        _, leases, created = self.send(b, event, offset=1)
        self.assertEqual(leases, [{"ip": "8.8.8.8", "expires": self.now + 121}])
        self.assertEqual({item["probe"] for item in created[0]["evidence"]}, {"alpha", "beta"})
        self.assertEqual(self.send(b, event, offset=122)[1], [])
        self.send(b, dict(event, stamp=self.now + 123), offset=123)
        self.assertEqual(hub.revoke(self.state, "alpha", self.now + 124), 1)
        self.assertEqual(self.send(b, offset=125)[1], [])
        with self.assertRaises(hub.Denied):
            self.send(a, event, offset=125)

    def test_coordinator_can_disable_votes_without_breaking_legacy_sync(self):
        _, voter = self.enroll("voter")
        _, invite = fleet.decode_invite(hub.create_invite(self.state, "observer", self.now, observer=True))
        observer = secrets.token_urlsafe(32)
        self.assertEqual(hub.redeem(self.state, invite, observer, self.now), "observer")
        signal = {"ip": "8.8.8.8", "rule": "probe", "stamp": self.now}
        self.send(voter, signal)
        self.assertEqual(self.send(observer, signal, offset=1)[1:], ([], []))
        self.assertEqual(hub.set_vote_permission(self.state, "observer", True, self.now + 2), 0)
        self.assertEqual(self.send(observer, signal, dict(signal, stamp=self.now + 2), offset=3)[1:], ([], []))
        self.assertEqual(hub.set_vote_permission(self.state, "observer", True, self.now + 4), 0)
        self.assertEqual(len(self.send(observer, dict(signal, stamp=self.now + 3), offset=4)[1]), 1)
        self.assertEqual(hub.set_vote_permission(self.state, "observer", False, self.now + 5), 1)
        self.assertEqual(self.send(observer, signal, offset=6)[1:], ([], []))
        data = hub.dashboard_data(self.state, self.now + 6)
        row = next(probe for probe in data["probes"] if probe["name"] == "observer")
        self.assertEqual(row["seen"], self.now + 6)
        self.assertFalse(row["can_vote"])
        self.assertEqual(data["archived"][0]["reason"], "voting disabled")

    @unittest.skipUnless(find_spec("cryptography"), "optional Ed25519 dependency")
    def test_signed_quorum_coexists_with_legacy_votes_and_enforces_freshness_locally(self):
        labels = ("alpha", "bravo", "charlie")
        tokens = {label: self.enroll(label)[1] for label in labels}
        keys = {}
        signers = {}
        for label in labels[:2]:
            key_path = self.path / f"{label}.key"
            keys[label] = sec.common.generate_vote_key(key_path)
            signers[label] = fleet.QuorumProof({"realm": "test-fleet", "signer": {"probe": label, "key": str(key_path)}})
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                sec.common.generate_vote_key(key_path)
        settings = {"realm": "test-fleet", "trusted_keys": keys, "max_vote_age": 60}
        with patch.dict(hub.os.environ, FLEET_VOTER_KEYS=json.dumps({"realm": "test-fleet", "trusted_keys": keys})):
            with hub.Coordinator(0, self.state) as server:
                self.assertEqual(set(server.voters.keys), set(keys))
        receiver = fleet.QuorumProof(settings)
        proof_state = self.path / "proof-state.json"
        def persist(content):
            sec.atomic_json(proof_state, content)
        receiver.restore_state(proof_state, persist)
        ip = "8.8.8.8"
        event = {"ip": ip, "rule": "probe", "stamp": self.now}
        default = {"signals": [event], "feed_version": None, "mode": "observe", "applied": 0}
        strict_sync = dict(default, signals=[], quorum_proof=True)
        with self.assertRaisesRegex(ValueError, "unverified"):
            hub.sync(self.state, tokens["alpha"], dict(default, vote_signatures=signers["bravo"].sign([event])),
                     self.now, voters=receiver)
        with hub.database(self.state) as db:
            self.assertFalse(db.execute("SELECT 1 FROM signal_attestations").fetchone())
        self.send(tokens["charlie"], event)
        def signed_sync(label):
            payload = dict(default, vote_signatures=signers[label].sign([event]))
            return hub.sync(self.state, tokens[label], payload, self.now, voters=receiver)[1]
        self.assertEqual(signed_sync("alpha"), [{"ip": ip, "expires": self.now + 120}])
        self.assertEqual(hub.sync(self.state, tokens["charlie"], strict_sync, self.now)[1], [])
        self.assertEqual(signed_sync("bravo"), [{"ip": ip, "expires": self.now + 120}])
        _, leases, _ = hub.sync(self.state, tokens["charlie"], strict_sync, self.now)
        self.assertEqual(len(leases), 1)
        by_ip = {row["ip"]: row for row in leases}
        candidate = {ip: self.now + 120}
        accepted, history = receiver.snapshot(candidate, by_ip, self.now)
        receiver.record(history, accepted)
        self.assertEqual(accepted, {ip: self.now + 60})
        wrong_realm = fleet.QuorumProof({"realm": "another-fleet", "trusted_keys": keys})
        self.assertEqual(wrong_realm.snapshot(candidate, by_ip, self.now)[0], {})
        with self.assertRaisesRegex(ValueError, "distinct Ed25519"):
            fleet.QuorumProof({"realm": "test-fleet", "trusted_keys": dict(keys, bravo=keys["alpha"])})
        recovered = fleet.QuorumProof(settings)
        recovered.restore_state(proof_state, persist)
        probe = fleet.Probe(self.url, tokens["charlie"], "observe", False, None, Mock(), quorum_proof=recovered)
        self.assertEqual(probe.accept_quorum({}, candidate, by_ip, self.now + 1, self.now + 1), {})
        self.assertEqual(probe.accept_quorum({"quorum_proof": True}, candidate, by_ip, self.now + 1, self.now + 1),
                         accepted)
        recovered.record(history, {})
        receiver.restore_state(proof_state, persist)
        self.assertEqual(receiver.snapshot(candidate, by_ip, self.now + 1)[0], {})
        self.assertEqual(receiver.snapshot(candidate, by_ip, self.now + 60)[0], {})
        hub.set_vote_permission(self.state, "bravo", False, self.now + 2)
        self.assertEqual(hub.sync(self.state, tokens["charlie"], strict_sync, self.now + 2)[1], [])

    @unittest.skipUnless(find_spec("cryptography"), "optional Ed25519 dependency")
    def test_signing_probe_waits_for_capability_and_receipt(self):
        key_path = self.path / "alpha.key"
        sec.common.generate_vote_key(key_path)
        proof = fleet.QuorumProof({"realm": "test-fleet", "signer": {"probe": "alpha", "key": str(key_path)}})
        audit = Mock()
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, audit, quorum_proof=proof)
        probe.signal("8.8.8.8", "probe", self.now)
        requests = []
        lease_ip = "1.1.1.1"
        expiry = self.now + 120

        def sync(_url, _path, payload, _secret):
            requests.append(json.loads(json.dumps(payload)))
            response = {"server_time": self.now, "leases": [{"ip": lease_ip, "expires": expiry}],
                        "coordinator": fleet.identity(),
                        "signal_ack": fleet.signal_receipt(payload["signals"])}
            match len(requests):
                case 3:
                    self.assertEqual(probe.outbox.get_nowait(), ({lease_ip: expiry}, {}))
                    response["coordinator"] = dict(fleet.identity(), capabilities=[fleet.SIGNAL_ACK])
                case 5:
                    response["vote_signatures_ack"] = fleet.signal_receipt(payload["vote_signatures"])
                case 6:
                    probe.close()
            return response
        with patch.object(fleet, "request", side_effect=sync), patch.object(probe.stopping, "wait"):
            probe.run()
        self.assertEqual(requests[0]["signals"], [])
        self.assertEqual(len(requests[1]["signals"]), 1)
        self.assertEqual(requests[1], requests[2])
        self.assertEqual(requests[3]["signals"], requests[1]["signals"])
        self.assertNotIn("vote_signatures", requests[3])
        self.assertEqual(requests[4], requests[1])
        self.assertEqual(requests[5]["signals"], [])
        audit.emit.assert_any_call("fleet_signal_ack_unconfirmed", 4, count=1)

    def test_clock_error_keeps_acknowledged_vote_for_retry(self):
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, Mock())
        probe.signal("8.8.8.8", "probe", self.now)
        requests = []
        def reply(_url, _path, payload, _secret):
            requests.append(payload["signals"])
            if len(requests) == 2:
                probe.close()
            return {"coordinator": fleet.identity(), "signal_ack": fleet.signal_receipt(payload["signals"]),
                    "server_time": int(time.time()) - (40 if len(requests) == 1 else 0), "leases": []}
        with patch.object(fleet, "request", side_effect=reply), patch.object(probe.stopping, "wait"):
            probe.run()
        self.assertTrue(requests[0])
        self.assertEqual(requests[0], requests[1])

    def test_probe_retries_unacknowledged_signals_and_accepts_separate_receipts(self):
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, Mock())
        probe.signal("8.8.8.8", "probe", self.now)
        batches = []

        def exchange(_url, _path, payload, _secret):
            batch = list(payload["signals"])
            batches.append(batch)
            ack = "unconfirmed" if len(batches) == 1 else fleet.signal_receipt(batch)
            leases = None if len(batches) == 2 else []
            if len(batches) == 3:
                probe.close()
            return {"coordinator": fleet.identity(), "signal_ack": ack, "server_time": int(time.time()), "leases": leases}

        with patch.object(fleet, "request", side_effect=exchange), patch.object(probe.stopping, "wait"):
            probe.run()
        self.assertEqual(len(batches[0]), 1)
        self.assertEqual(batches, [batches[0], batches[0], []])
        self.assertEqual(probe.outbox.get_nowait(), ({}, {}))
        self.assertNotIn("fleet_signals_discarded", [event.args[0] for event in probe.audit.emit.call_args_list])

    def test_https_worker_is_bounded_even_when_it_never_replies(self):
        worker = "import sys, time\nsys.stdin.read()\ntime.sleep(10)\n"
        started = time.monotonic()
        with patch.object(fleet, "HTTPS_REQUEST_WORKER", worker), patch.object(fleet, "PROBE_REQUEST_TIMEOUT", 0.2):
            with self.assertRaisesRegex(TimeoutError, "overall deadline"):
                fleet.request(self.url, "/v1/sync", {"signals": []}, "fixture-token")
        self.assertLess(time.monotonic() - started, 2)

    def test_closing_probe_accounts_for_queued_and_unconfirmed_signals_once(self):
        audit = Mock()
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, audit)
        exchanging = Event()
        release = Event()

        def exchange(_url, _path, payload, _secret):
            exchanging.set()
            release.wait(5)
            return {"coordinator": fleet.identity(), "signal_ack": fleet.signal_receipt(payload["signals"]),
                    "server_time": int(time.time()), "leases": []}

        self.assertTrue(probe.signal("8.8.8.8", "one", self.now))
        with patch.object(fleet, "request", side_effect=exchange):
            probe.start()
            try:
                self.assertTrue(exchanging.wait(2))
                self.assertTrue(probe.signal("1.1.1.1", "two", self.now))
                probe.close(reason="configuration_changed")
                probe.close()
                self.assertTrue(probe.thread.is_alive())
                self.assertFalse(probe.signal("1.1.1.1", "three", self.now))
                audit.emit.assert_called_once_with("fleet_signals_discarded", 4, count=2,
                                                   queued=1, unconfirmed=1, reason="configuration_changed")
            finally:
                release.set()
                probe.thread.join(2)
        self.assertFalse(probe.thread.is_alive())
        self.assertEqual(probe.signal_batch(self.now), ([], 0))

    def test_graylog_only_change_keeps_the_fleet_session_and_pending_signals(self):
        base = {"rules": [{"name": "probe", "paths": ["/probe"]}],
                "fleet": {"credentials": str(self.path / "fleet.json"), "rules": ["probe"]}}
        config = sec.Config(raw=base)
        older_audit, newer_audit = Mock(), Mock()
        runtime = sec.Runtime(config, older_audit)
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, older_audit)
        runtime.fleet_probe = probe
        probe.signal_ack_required = True
        self.assertTrue(probe.signal("8.8.8.8", "probe", self.now))
        snapshot = ({"8.8.4.4": self.now + 120}, {})
        runtime.fleet_snapshot = snapshot
        updated = sec.Config(raw={**base, "graylog": {"host": "graylog.example.test"}})

        with patch.object(sec, "Audit", return_value=newer_audit), patch.object(runtime, "start_fleet") as start:
            runtime.switch(updated, sec.Data(updated), ())
        start.assert_not_called()
        older_audit.close.assert_called_once()
        self.assertIs(runtime.fleet_probe, probe)
        self.assertIs(probe.audit, newer_audit)
        self.assertIs(runtime.fleet_snapshot, snapshot)
        self.assertTrue(probe.signal_ack_required)
        self.assertEqual(probe.signal_batch(self.now), ([{"ip": "8.8.8.8", "rule": "probe", "stamp": self.now}], 0))

    def test_trial_heartbeats_keep_leases_and_buffer_signals_until_voting_resumes(self):
        audit = Mock()
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, audit)
        probe.signal("8.8.8.8", "keep", self.now)
        probe.signal("1.1.1.1", "remove", self.now)
        probe.set_vote_policy(True)
        expiry = self.now + 120
        batches = []

        def exchange(_url, _path, payload, _secret):
            batch = list(payload["signals"])
            batches.append(batch)
            if len(batches) == 1:
                probe.set_vote_policy(False, {"keep"})
            elif len(batches) == 2:
                self.assertEqual(probe.outbox.get_nowait(), ({"8.8.4.4": expiry}, {}))
            else:
                probe.close()
            return {"coordinator": fleet.identity(), "signal_ack": fleet.signal_receipt(batch),
                    "server_time": self.now, "leases": [{"ip": "8.8.4.4", "expires": expiry}]}

        with patch.object(fleet, "request", side_effect=exchange), patch.object(probe.stopping, "wait"):
            probe.run()
        self.assertEqual(batches, [[], [{"ip": "8.8.8.8", "rule": "keep", "stamp": self.now}], []])
        audit.emit.assert_any_call("fleet_signals_discarded", 4, count=1, queued=0, unconfirmed=1,
                                   reason="vote_rules_changed")

    def test_optional_fallback_does_not_send_votes_after_a_trial_pauses_them(self):
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, Mock(),
                            inventory=sec.fleet_inventory(sec.Config(raw={})))
        probe.coordinator_seen = True
        probe.coordinator = dict(fleet.identity(), capabilities=[fleet.PROBE_INFO])
        signals = [{"rule": "probe", "ip": "8.8.8.8", "stamp": self.now}]
        base = {"signals": signals, "mode": "observe", "applied": 0, "feed_version": None}
        batches = []

        def exchange(_url, _path, payload, _secret):
            batches.append(payload["signals"])
            if len(batches) == 1:
                probe.set_vote_policy(True)
                raise fleet.RequestRejected(400)
            return {"coordinator": fleet.identity()}

        with patch.object(fleet, "request", side_effect=exchange):
            _, _, transmitted = probe.exchange(base, [])
        self.assertEqual(batches, [signals, []])
        self.assertEqual(transmitted, [])

    def test_split_probe_verifies_policy_generation_and_trial_before_sending(self):
        firewall = Mock()
        runtime = sec.RemoteRuntime({"config": {}, "generation": "current", "trial": False}, firewall)
        firewall.request.side_effect = [
            {"generation": "current", "trial": False},
            {"generation": "next", "trial": False},
            {"generation": "current", "trial": True},
            TimeoutError,
        ]
        self.assertEqual([runtime.fleet_vote_guard() for _ in range(4)], [True, False, False, False])
        for read in firewall.request.call_args_list:
            self.assertEqual((read.args, read.kwargs["generation"]), (("policy",), "current"))
            self.assertIsInstance(read.kwargs["deadline"], float)

    def test_stopping_during_optional_sync_skips_the_legacy_retry(self):
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, Mock(),
                            inventory=sec.fleet_inventory(sec.Config(raw={})))
        probe.coordinator_seen = True
        probe.coordinator = dict(fleet.identity(), capabilities=[fleet.PROBE_INFO])
        probe.signal("8.8.8.8", "probe", self.now)

        def finish_request(_url, _path, payload, _secret):
            self.assertIn("probe_info", payload)
            probe.close()
            raise fleet.RequestRejected(400)

        with patch.object(fleet, "request", side_effect=finish_request) as request:
            probe.run()
        request.assert_called_once()

    def test_missing_ack_does_not_retire_signals_or_prevent_lease_delivery(self):
        audit = Mock()
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, audit)
        batches = []
        lease_ip = "1.1.1.1"
        expiry = self.now + 120

        def exchange(_url, _path, payload, _secret):
            batch = list(payload["signals"])
            batches.append(batch)
            reply = {"server_time": self.now, "leases": [{"ip": lease_ip, "expires": expiry}]}
            match len(batches):
                case 1:
                    probe.signal("8.8.8.8", "probe", self.now)
                    reply.update(coordinator=fleet.identity(), signal_ack=fleet.signal_receipt(batch), leases=[])
                case 3:
                    self.assertEqual(probe.outbox.get_nowait(), ({lease_ip: expiry}, {}))
                    reply["coordinator"] = None
                case 4:
                    reply["signal_ack"] = fleet.signal_receipt(batch)
                case 5:
                    probe.close()
            return reply

        with patch.object(fleet, "request", side_effect=exchange), patch.object(probe.stopping, "wait"):
            probe.run()

        self.assertEqual(len(batches[1]), 1)
        self.assertEqual(batches, [[], batches[1], batches[1], batches[1], []])
        audit.emit.assert_any_call("fleet_signal_ack_unconfirmed", 4, count=1)

    def test_initial_legacy_peer_retires_signals_after_accepting_a_snapshot(self):
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, Mock(),
                            limits={"max_quarantines": 1})
        probe.signal("8.8.8.8", "probe", self.now)
        batches = []

        def exchange(_url, _path, payload, _secret):
            batches.append(list(payload["signals"]))
            if len(batches) == 3:
                probe.close()
            leases = []
            if len(batches) == 1:
                leases = [{"ip": ip, "expires": self.now + 120} for ip in ("1.1.1.1", "8.8.4.4")]
            return {"server_time": self.now, "leases": leases}

        with patch.object(fleet, "request", side_effect=exchange), patch.object(probe.stopping, "wait"):
            probe.run()

        self.assertEqual(len(batches[0]), 1)
        self.assertEqual(batches, [batches[0], batches[0], []])

    def test_unconfirmed_signals_expire_and_report_the_discard(self):
        audit = Mock()
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, audit)
        probe.signal("8.8.8.8", "probe", self.now)
        clock = self.now
        batches = []

        def exchange(_url, _path, payload, _secret):
            nonlocal clock
            batches.append(list(payload["signals"]))
            if len(batches) == 1:
                clock = self.now + fleet.SIGNAL_LIFETIME + 1
            else:
                probe.close()
            return {"coordinator": fleet.identity(), "server_time": clock, "leases": []}

        with (
            patch.object(fleet, "request", side_effect=exchange),
            patch.object(probe.stopping, "wait"),
            patch.object(fleet.time, "time", side_effect=lambda: clock),
        ):
            probe.run()

        self.assertEqual(len(batches[0]), 1)
        self.assertEqual(batches[1], [])
        audit.emit.assert_any_call("fleet_signals_expired", 4, count=1)

    def test_remote_budgets_limit_new_and_renewed_quarantines_and_feed_changes(self):
        quota = fleet.SnapshotBudget({"max_quarantines": 2, "max_quarantine_ttl": 60,
                                      "max_quarantine_changes_per_minute": 2, "max_continuous_quarantine": 90,
                                      "max_reportedip_ips": 2, "max_reportedip_changes": 1})
        first = {"8.8.8.8": 1060}
        second = {"8.8.8.8": 1061, "1.1.1.1": 1060}
        self.assertEqual(quota.quarantine(first, 1000, 1000, 0), first)
        with self.assertRaisesRegex(ValueError, "rate limit"):
            quota.quarantine(second, 1001, 1001, 1)
        self.assertEqual(quota.leases, first)
        self.assertEqual(quota.quarantine({"8.8.8.8": 1061}, 1001, 1001, 1), {"8.8.8.8": 1061})
        with self.assertRaisesRegex(ValueError, "continuous"):
            quota.quarantine({"8.8.8.8": 1091}, 1040, 1040, 40)
        with self.assertRaisesRegex(ValueError, "TTL"):
            quota.quarantine({"1.1.1.1": 1200}, 1100, 1100, 100)
        self.assertEqual(quota.quarantine({"1.1.1.1": 1160}, 1100, 1100, 100), {"1.1.1.1": 1160})
        self.assertEqual(quota.reputation(first, 1000), first)
        with self.assertRaisesRegex(ValueError, "change"):
            quota.reputation({"1.1.1.1": 2000}, 1001)
        self.assertEqual(quota.reputation({"1.1.1.1": 2000}, 1061), {"1.1.1.1": 2000})

    def test_quarantine_ttl_uses_the_receiving_probes_clock(self):
        quota = fleet.SnapshotBudget({"max_quarantine_ttl": 60})
        original = {"8.8.8.8": 1060}
        self.assertEqual(quota.quarantine(original, 1000, 1000, 0), original)
        with self.assertRaisesRegex(ValueError, "TTL"):
            quota.quarantine({"8.8.8.8": 1090}, 1030, 1001, 1)
        self.assertEqual(quota.leases, original)
        at_receiver_limit = {"8.8.8.8": 1061}
        self.assertEqual(quota.quarantine(at_receiver_limit, 1030, 1001, 1), at_receiver_limit)

    def test_quarantine_budget_restores_limits_without_reactivating_old_leases(self):
        path = self.path / "fleet-budget.json"
        limits = {"max_quarantine_ttl": 60, "max_continuous_quarantine": 90,
                  "max_quarantine_changes_per_minute": 1}
        original = {"8.8.8.8": 1060}

        def reopen(boot, monotonic):
            quota = fleet.SnapshotBudget(limits)
            with patch.object(fleet.time, "monotonic", return_value=monotonic):
                quota.restore_state(path, lambda state: sec.atomic_json(path, state), boot)
            return quota

        reopen("same-boot", 100).quarantine(original, 1000, 1000, 100)
        quota = reopen("same-boot", 105)
        self.assertEqual(quota.leases, {})
        with self.assertRaisesRegex(ValueError, "continuous"):
            quota.quarantine({"8.8.8.8": 1091}, 1040, 1040, 140)
        with self.assertRaisesRegex(ValueError, "rate limit"):
            quota.quarantine({"8.8.4.4": 1061}, 1010, 1010, 110)
        self.assertEqual(quota.leases, {})
        self.assertEqual(quota.quarantine(original, 1011, 1011, 111), original)

        rebooted = reopen("new-boot", 10)
        with self.assertRaisesRegex(ValueError, "continuous"):
            rebooted.quarantine({"8.8.8.8": 1091}, 1040, 1040, 10)
        replacement = {"8.8.4.4": 1061}
        self.assertEqual(rebooted.quarantine(replacement, 1040, 1040, 10), replacement)

    def test_quarantine_state_write_failure_keeps_the_accepted_baseline(self):
        path = self.path / "fleet-budget.json"
        quota = fleet.SnapshotBudget({"max_quarantine_ttl": 60})
        quota.restore_state(path, lambda state: sec.atomic_json(path, state), "fixture")
        original = {"8.8.8.8": 1060}
        quota.quarantine(original, 1000, 1000, 100)
        recorded = path.read_bytes()
        with patch.object(quota, "save_state", side_effect=OSError("state unavailable")):
            with self.assertRaisesRegex(OSError, "state unavailable"):
                quota.quarantine({"8.8.8.8": 1061}, 1001, 1001, 101)
        self.assertEqual(quota.leases, original)
        self.assertEqual(path.read_bytes(), recorded)

    def test_sources_must_be_public_exact_addresses_within_window(self):
        _, a = self.enroll("alpha")
        _, b = self.enroll("beta")
        with self.assertRaises(ValueError):
            self.send(a, {"ip": "8.8.8.0/24", "rule": "probe", "stamp": self.now})
        with self.assertRaises(ValueError):
            self.send(a, {"ip": "127.0.0.1", "rule": "probe", "stamp": self.now})
        original = {"ip": "2606:4700:4700::1111", "rule": "probe", "stamp": self.now}
        self.send(a, original)
        _, leases, _ = self.send(b, dict(original, stamp=self.now + 601), offset=601)
        self.assertFalse(leases)

    def test_heartbeat_history_coalesces_retains_mode_and_prunes(self):
        _, probe = self.enroll("alpha")
        start = (self.now // 3600 + 1) * 3600
        payload = {"signals": [], "feed_version": None, "mode": "observe", "applied": 0}
        hub.sync(self.state, probe, payload, start)
        hub.sync(self.state, probe, dict(payload, mode="enforce", applied=3), start + 5)
        hub.sync(self.state, probe, payload, start + 300)
        data = hub.dashboard_data(self.state, start + 300)
        self.assertEqual(data["heartbeats"], {("alpha", start): (2, 1, 3)})
        self.assertIn("2 of 2 intervals reported", hub.dashboard(data, start + 300))
        following_day = start + 86400
        self.assertNotIn(("alpha", start), hub.dashboard_data(self.state, following_day)["heartbeats"])
        self.assertIn(("alpha", start // 86400 * 86400),
                      hub.dashboard_data(self.state, following_day, days=7)["heartbeats"])
        hub.sync(self.state, probe, payload, start + fleet.HISTORY_SECONDS + 305)
        with hub.database(self.state) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM probe_history").fetchone()[0], 1)

    def test_http_guard_report_is_read_only_and_clears_on_rollback(self):
        _, node = self.enroll("alpha")
        guard = {"id": "pause-upload", "host": "api.example.net", "method": "POST",
                 "path": "/upload", "expires_at": "2027-01-02T03:04:05Z", "proxy": "apache2"}
        payload = {"signals": [], "feed_version": None, "mode": "observe", "applied": 0}
        _, leases, decisions = hub.sync(self.state, node, dict(payload, http_guards=[guard]), self.now)
        self.assertEqual((leases, decisions), ([], []))
        page = hub.dashboard(hub.dashboard_data(self.state, self.now), self.now)
        self.assertIn("api.example.net · POST /upload", page)
        with self.assertRaises(ValueError):
            hub.sync(self.state, node, dict(payload, http_guards=[dict(guard, path="/?x=1")]), self.now)
        hub.sync(self.state, node, dict(payload, http_guards=[]), self.now + 5)
        self.assertEqual(hub.dashboard_data(self.state, self.now + 5)["http_guards"], [])

    def test_inventory_lists_log_sources_and_eligible_fleet_rules(self):
        config = sec.Config(raw={
            "sources": [
                {"name": "edge", "path": "/private/edge.json", "format": "caddy"},
                {"name": "origin", "path": "/private/origin.json", "format": "json", "ingress": "proxied"},
            ],
            "fleet": {"credentials": "/private/key", "rules": ["edge-probe", "origin-probe"],
                      "reportedip": True, "http_guards": ["/private/nginx.conf"]},
            "rules": [
                {"name": "edge-probe", "sources": ["edge"], "paths": ["/.git/config"]},
                {"name": "origin-probe", "sources": ["origin"], "paths": ["/.git/config"]},
            ],
        })
        inventory = sec.fleet_inventory(config, trial=True)
        self.assertEqual(inventory["vote_rules"], ["edge-probe"])
        self.assertEqual(inventory["local_rules"], ["edge-probe", "origin-probe"])
        self.assertEqual(inventory["source_count"], 2)
        self.assertTrue(inventory["reportedip"])
        self.assertEqual(inventory["http_guard_sources"], 1)
        info = {"identity": fleet.identity(), "inventory": inventory}
        self.assertNotIn("/private", json.dumps(info))
        _, node = self.enroll("alpha")
        payload = {"signals": [], "feed_version": None, "mode": "observe", "applied": 0}
        hub.sync(self.state, node, dict(payload, probe_info=info), self.now)
        data = hub.dashboard_data(self.state, self.now)
        self.assertEqual(data["probes"][0]["info"], info)
        page = hub.dashboard(data, self.now)
        for label in (fleet.VERSION, "origin · json · proxied", "edge-probe", "Paused for trial"):
            self.assertIn(label, page)
        self.assertIn("origin-probe", page)
        rules = hub.dashboard(hub.dashboard_data(self.state, self.now, probe="alpha"), self.now, view="rules")
        self.assertIn("Vote paused", rules)
        self.assertIn("Observe only", rules)
        self.assertIn("No vote", rules)
        self.assertNotIn("Vote enabled", rules)
        with self.assertRaises(ValueError):
            hub.sync(self.state, node, dict(payload, probe_info={"identity": {"version": "<script>"}}), self.now)
        hub.sync(self.state, node, payload, self.now + 1)
        self.assertIsNone(hub.dashboard_data(self.state, self.now + 1)["probes"][0]["info"])

    def test_rule_guide_negotiation_privacy_and_validation(self):
        cfg = sec.Config(raw={
            "mode": "enforce", "scope": {"interfaces": ["eth0"], "tcp": [443, 993]},
            "port_policies": [{"name": "mail", "tcp": [993], "geo": {
                "mode": "allow", "countries": ["IT"], "database": "/private/country.csv", "format": "dbip"}}],
            "sources": [{"name": "web", "path": "/private/log", "format": "json"}],
            "fleet": {"credentials": "/private/creds", "report_services": True, "rules": ["login"]},
            "rules": [{"name": "login", "hits": 5, "statuses": [401], "paths": ["/private/login"],
                       "methods": ["POST"], "event": "internal-event"}]})
        inv = sec.fleet_inventory(cfg)
        self.assertEqual(inv["rulebook"]["tcp"], [443])
        self.assertNotIn("/private", json.dumps(inv))
        self.assertNotIn("internal-event", json.dumps(inv))
        self.assertFalse(sec.fleet_inventory(cfg, trial=True)["rulebook"]["tcp"])
        info = {"identity": fleet.identity(), "inventory": inv}
        _, token = self.enroll("alpha")
        base = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        hub.sync(self.state, token, dict(base, probe_info=info), self.now)
        data = hub.dashboard_data(self.state, self.now, probe="alpha")
        for lang, words in (("en", ("Ban rules", "Vote enabled", "5 matches", "Local ban on direct sources")),
                            ("it", ("Regole di ban", "Voto abilitato", "5 corrispondenze", "Ban locale"))):
            page = hub.dashboard(data, self.now, lang=lang, view="rules")
            for word in (*words, "login", "401", "POST", "TCP 443", "view=events"):
                self.assertIn(word, page)
        self.assertIn("Stale or missing", hub.dashboard(data, self.now+600, view="rules"))
        client = fleet.Probe(self.url, token, "observe", None, None, Mock(), inventory=inv)
        client.coordinator = dict(fleet.identity(), capabilities=[fleet.PROBE_INFO])
        reply = {"leases": [], "coordinator": fleet.identity(), "server_time": self.now}
        with patch.object(fleet, "request", return_value=reply) as send:
            client.exchange(base, None)
            old = send.call_args.args[2]["probe_info"]
            self.assertNotIn("rulebook", old["inventory"])
            client.exchange(base, None)
            self.assertEqual(send.call_args.args[2]["probe_info"]["inventory"], inv)
            limit = len(json.dumps(send.call_args.args[2], separators=(",", ":")).encode()) - 1
            with patch.object(fleet, "MAX_REQUEST", limit):
                client.exchange(base, None)
                self.assertEqual(send.call_args.args[2]["probe_info"], old)
            self.assertIn("rulebook", inv)
        hub.sync(self.state, token, dict(base, probe_info=old), self.now+1)
        legacy = hub.dashboard_data(self.state, self.now+1, probe="alpha")
        self.assertIn("Names only", hub.dashboard(legacy, self.now+1, view="rules"))
        for key, bad in (("hits", True), ("ban", 0), ("statuses", [600]), ("sources", [100]),
                         ("vote", False), ("methods", ["<script>"]), ("extra", "text")):
            with patch.dict(inv["rulebook"]["rules"]["login"], {key: bad}), self.assertRaises(ValueError):
                fleet.probe_info(info)

    def test_optional_extensions_follow_peer_capabilities_and_retry_legacy(self):
        probe = fleet.Probe(self.url, secrets.token_urlsafe(32), "observe", False, None, Mock(),
                            inventory=sec.fleet_inventory(sec.Config(raw={})))
        base = {"signals": [{"rule": "probe", "ip": "8.8.8.8", "stamp": self.now}],
                "mode": "observe", "applied": 0, "feed_version": None}
        meta = {"coordinator": dict(fleet.identity(), capabilities=[fleet.PROBE_INFO])}
        with patch.object(fleet, "request", side_effect=[meta, meta, fleet.RequestRejected(400), {}, fleet.RequestRejected(400), {}, {}]) as request:
            probe.exchange(base, [])
            probe.exchange(base, [])
            probe.exchange(base, [])
            probe.exchange(base, [])
            probe.exchange(base, [])
        bodies = [call.args[2] for call in request.call_args_list]
        self.assertEqual(bodies[0], base)
        self.assertEqual(set(bodies[1]) - set(base), {"probe_info"})
        self.assertEqual(bodies[2], bodies[1])
        self.assertEqual(bodies[3], base)
        self.assertEqual(set(bodies[4]) - set(base), {"http_guards"})
        self.assertEqual(bodies[5:], [base, base])
        self.assertIsNone(probe.coordinator)

    def test_old_database_migrates_and_keeps_quarantine_outcomes(self):
        _, a = self.enroll("alpha")
        _, b = self.enroll("bravo")
        released = {"ip": "8.8.8.8", "rule": "probe", "stamp": self.now}
        expired = dict(released, ip="8.8.4.4")
        self.send(a, released, expired)
        self.send(b, released, expired, offset=1)
        with hub.database(self.state) as db:
            db.execute("DROP TABLE probe_history")
            db.execute("DROP TABLE quarantine_history")
            db.execute("DROP TABLE http_guard_reports")
            db.execute("DROP TABLE probe_info_reports")
            db.execute("DROP TABLE probe_vote_since")
        self.assertTrue(hub.release(self.state, released["ip"], self.now + 2))
        revoked = dict(released, ip="2606:4700:4700::1111", stamp=self.now + 122)
        self.send(a, revoked, offset=122)
        self.send(b, revoked, offset=123)
        self.assertEqual(hub.revoke(self.state, "alpha", self.now + 124), 1)
        data = hub.dashboard_data(self.state, self.now + 124, days=7)
        self.assertFalse(data["leases"])
        self.assertEqual({row["ip"]: row["reason"] for row in data["archived"]},
                         {released["ip"]: "released", expired["ip"]: "expired", revoked["ip"]: "probe revoked"})
        self.assertIn("bravo", hub.dashboard(data, self.now + 124))

    def test_join_writes_observe_policy_and_secret_without_exposing_token(self):
        config = self.path / "config.json"
        config.write_text(json.dumps({"rules": [{"name": "probe", "paths": ["/never"]}]}))
        invitation = self.path / "invite"
        invitation.write_text(hub.create_invite(self.state, "alpha"))
        invitation.chmod(0o600)
        args = argparse.Namespace(rule=["probe"], reportedip=True, invite_file=invitation, coordinator=self.url)

        with patch.object(fleet, "request") as network:
            with self.assertRaisesRegex(ValueError, "expected Fleet Guard coordinator"):
                sec.fleet_join(config, argparse.Namespace(**{**vars(args), "coordinator": "https://other.example.net"}))
            network.assert_not_called()

        def redeem(url, path, payload):
            self.assertEqual(url, self.url)
            self.assertEqual(path, "/v1/join")
            return {"probe": hub.redeem(self.state, payload["invite"], payload["token"], self.now)}

        with patch.object(fleet, "request", side_effect=redeem), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(sec.fleet_join(config, args), 0)
        node = sec.Config(config)
        _, secret = fleet.credentials(node.fleet_credentials)
        self.assertNotIn(secret, config.read_text())
        self.assertNotIn(secret, output.getvalue())
        self.assertEqual(node.fleet_mode, "observe")
        self.assertEqual(node.fleet_rules, {"probe"})
        self.assertEqual(node.fleet_credentials.stat().st_mode & 0o777, 0o600)

    def test_observe_and_enforce_keep_allow_and_service_scope(self):
        raw = {"mode": "enforce", "scope": {"interfaces": ["eth0"], "tcp": [443]},
               "allow": ["8.8.4.4/32"], "fleet": {"credentials": "/etc/example.json", "reportedip": True}}
        cfg = sec.Config(raw=raw)
        self.assertNotIn("@fleet4", sec.Data(cfg).ruleset(cfg))
        raw["fleet"]["mode"] = "enforce"
        cfg = sec.Config(raw=raw)
        script = sec.Data(cfg).ruleset(cfg, fleet_snapshot=(
            {"8.8.8.8": self.now + 120}, {"2606:4700:4700::1111": self.now + 300}))
        self.assertLess(script.index("saddr @allow4"), script.index("saddr @fleet4"))
        self.assertIn('iifname { "eth0" } fib daddr type local tcp dport { 443 } ip saddr @fleet4', script)
        self.assertIn("add element inet mojatinysec fleetrep6 { 2606:4700:4700::1111 timeout ", script)
        probe = Mock()
        snapshot = ({"8.8.8.8": self.now + 120}, {})
        probe.outbox.get_nowait.side_effect = [Empty, snapshot, Empty]
        runtime = sec.Runtime(cfg, Mock())
        runtime.fleet_probe = probe
        with patch.object(sec, "nft") as nft:
            runtime.sync_fleet(10)
            runtime.sync_fleet(11)
            runtime.sync_fleet(12)
        self.assertEqual(nft.call_count, 2)  # Initial empty sets, then the lease.
        self.assertEqual(probe.applied, 1)

    def exposure_summary(self):
        return {"observed_at": self.now, "desired_revision": "a" * 64, "state": "drift", "confirmed": 1,
                "tracking_partial": False, "sources": {"host_ipv4": "complete", "host_ipv6": "partial", "docker": "disabled"},
                "findings": [{"finding": "unexpected", "current": True, "kind": "host", "protocol": "tcp", "port": 5173, "bind": "0.0.0.0"}]}

    def test_pulse_latest_only_schema_revocation_and_no_votes(self):
        _, node = self.enroll("alpha")
        sample = {"sampled": self.now, "metrics": {"cpu_pct": 96}, "active": ["cpu_pct"],
                  "unknown": sorted(set(fleet.pulse.LIMITS) - {"cpu_pct"})}
        payload = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        with hub.Coordinator(0, self.state) as server:
            answer = self.sync_http(server, node, dict(payload, pulse=sample))
        self.assertEqual(answer["pulse_ack"], fleet.signal_receipt(sample))
        for bad in (dict(sample, metrics={"cpu_pct": False}), dict(sample, sampled=self.now - 91),
                    dict(sample, sampled=self.now + 31), dict(sample, active=[{}]), dict(sample, workloads={}),
                    dict(sample, unknown=[]), dict(sample, active=["cpu_pct", "cpu_pct"])):
            with self.assertRaises(ValueError):
                hub.sync(self.state, node, dict(payload, pulse=bad), self.now)
        hub.sync(self.state, node, dict(payload, pulse=dict(sample, sampled=self.now-1, active=[])), self.now)
        data = hub.dashboard_data(self.state, self.now)
        self.assertEqual(data["pulses"], [("alpha", sample)])
        self.assertEqual(data["signals"], [])
        self.assertEqual(data["leases"], [])
        self.assertIn("cpu_pct", hub.dashboard(data, self.now))
        self.assertIn("Stale", hub.dashboard(data, self.now + 91))
        hub.revoke(self.state, "alpha", self.now + 200)
        self.assertEqual(hub.dashboard_data(self.state, self.now + 200)["pulses"], [])

    def test_pulse_negotiation_and_idempotent_ack(self):
        probe = fleet.Probe(self.url, "secret", "observe", False, None, Mock())
        payload = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        probe.pulse = {"sampled": self.now, "metrics": {}, "active": [], "unknown": list(fleet.pulse.LIMITS)}
        identity = fleet.identity()
        with patch.object(fleet, "request", return_value={"coordinator": dict(identity, capabilities=[])}) as request:
            probe.exchange(payload, None)
            self.assertNotIn("pulse", request.call_args.args[2])
            request.return_value = {"coordinator": identity}
            probe.exchange(payload, None)
            self.assertNotIn("pulse", request.call_args.args[2])
            probe.exchange(payload, None)
            self.assertEqual(request.call_args.args[2]["pulse"], probe.pulse)
            request.return_value = {"coordinator": identity, "pulse_ack": fleet.signal_receipt(probe.pulse)}
            probe.exchange(payload, None)
            self.assertEqual(request.call_args.args[2]["pulse"], probe.pulse)
            probe.exchange(payload, None)
            self.assertNotIn("pulse", request.call_args.args[2])

    def test_watchdog_snapshot_is_acknowledged_and_never_used_for_voting(self):
        _, node = self.enroll("alpha")
        snapshot = self.exposure_summary()
        payload = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        with hub.Coordinator(0, self.state) as server:
            answer = self.sync_http(server, node, dict(payload, watchdog=snapshot))
        self.assertEqual(answer["watchdog_ack"], fleet.signal_receipt(snapshot))
        older = dict(snapshot, observed_at=self.now - 1, findings=[], confirmed=0)
        hub.sync(self.state, node, dict(payload, watchdog=older), self.now + 2)
        hub.sync(self.state, node, payload, self.now + 3)
        data = hub.dashboard_data(self.state, self.now + fleet.watchdog.SUMMARY_TTL + 1)
        self.assertEqual(data["watchdogs"], [("alpha", snapshot)])
        self.assertEqual(data["signals"], [])
        self.assertEqual(data["leases"], [])
        dashboard = hub.dashboard(data, self.now + fleet.watchdog.SUMMARY_TTL + 1)
        self.assertIn("Stale", dashboard)
        self.assertIn("tcp/5173", dashboard)
        hub.revoke(self.state, "alpha", self.now + 200)
        self.assertEqual(hub.dashboard_data(self.state, self.now + 200)["watchdogs"], [])

    def test_watchdog_summary_negotiation_and_idempotent_receipt(self):
        path = self.path / "watchdog.json"
        snapshot = self.exposure_summary()
        path.write_text(json.dumps(snapshot))
        probe = fleet.Probe(self.url, "secret", "observe", False, None, sec.Audit({}), watchdog_snapshot=path)
        payload = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        identity = fleet.identity()
        with patch.object(fleet, "request", return_value={"coordinator": identity}) as request:
            probe.exchange(payload, None)
            self.assertNotIn("watchdog", request.call_args.args[2])
            probe.exchange(payload, None)
            self.assertEqual(request.call_args.args[2]["watchdog"], snapshot)
            request.return_value = {"coordinator": identity, "watchdog_ack": fleet.signal_receipt(snapshot)}
            probe.exchange(payload, None)
            self.assertEqual(request.call_args.args[2]["watchdog"], snapshot)
            probe.exchange(payload, None)
            self.assertNotIn("watchdog", request.call_args.args[2])

    def test_separate_watchdog_budgets_and_redacted_admissions(self):
        summary = self.exposure_summary()
        endpoint, = fleet.watchdog.confirmed_exposures(summary)
        with patch.dict(hub.os.environ, FLEET_WATCHDOG_SLOTS="2"):
            for number, label in enumerate(("alpha", "beta", "gamma"), 1):
                _, node = self.enroll(label)
                hub.sync(self.state, node, {"mode": "observe", "signals": [], "applied": 0, "feed_version": None,
                                            "watchdog": summary}, self.now)
                key, _ = fleet.watchdog.exposure_evidence(label, summary["desired_revision"], endpoint)
                action = {"action": "hold_port", "id": str(number)*32, "probe": label, "target": "dev-app",
                          "revision": "b"*64, "evidence": key, "issued_at": self.now,
                          "expires_at": self.now + 60, "signature": "a"*128}
                if number == 3:
                    with self.assertRaisesRegex(ValueError, "fleet watchdog response budget"):
                        hub.schedule_watchdog_action(self.state, action, self.now)
                    break
                self.assertEqual(hub.schedule_watchdog_action(self.state, action, self.now), "queued")
                with self.assertRaisesRegex(ValueError, "probe watchdog response budget"):
                    hub.schedule_watchdog_action(self.state, dict(action, id="f"*32), self.now)
        view = hub.exposure_view(self.state, self.now, admissions=True)
        self.assertIn(fleet.hash_token("1"*32), hub.mcp.validate_view(view)["admissions"])
        self.assertEqual(hub.watchdog_action_status(self.state, self.now, withdraw="1"*32)["state"], "withdrawn")
        self.assertEqual(hub.watchdog_action_status(self.state, self.now, probe="beta")["state"], "queued")

    def test_watchdog_action_reaches_only_enrolled_opt_in_probe_with_a_bounded_receipt(self):
        summary = self.exposure_summary()
        endpoint, = fleet.watchdog.confirmed_exposures(summary)
        evidence, _ = fleet.watchdog.exposure_evidence("alpha", summary["desired_revision"], endpoint)
        action = {"action": "hold_port", "id": "1" * 32, "probe": "alpha", "target": "dev-app",
                  "revision": "b" * 64, "evidence": evidence, "issued_at": self.now, "expires_at": self.now + 60,
                  "signature": "a" * 128}
        _, enrolled = self.enroll("alpha")
        _, another = self.enroll("other")
        payload = {"mode": "enforce", "signals": [], "applied": 0, "feed_version": None}
        with hub.Coordinator(0, self.state) as server:
            self.sync_http(server, enrolled, dict(payload, watchdog=summary))
            with self.assertRaisesRegex(ValueError, "matching the approval"):
                hub.schedule_watchdog_action(self.state, dict(action, evidence="c" * 64), self.now)
            self.assertEqual(hub.schedule_watchdog_action(self.state, action, self.now), "queued")
            self.assertEqual(hub.schedule_watchdog_action(self.state, action, self.now), "queued")
            with self.assertRaisesRegex(ValueError, "budget"):
                hub.schedule_watchdog_action(self.state, dict(action, id="2" * 32), self.now)
            opt_in = dict(payload, watchdog_action=True)
            self.assertNotIn("watchdog_action", self.sync_http(server, enrolled, payload))
            self.assertNotIn("watchdog_action", self.sync_http(server, another, opt_in))
            self.assertEqual(self.sync_http(server, enrolled, opt_in)["watchdog_action"], action)
            receipt = {"id": action["id"], "state": "applied"}
            self.sync_http(server, another, dict(payload, watchdog_action=receipt))
            self.assertEqual(hub.watchdog_action_status(self.state, self.now)["state"], "queued")
            self.sync_http(server, enrolled, dict(payload, watchdog_action=receipt))
            self.assertEqual(hub.watchdog_action_status(self.state, self.now)["state"], "applied")
            self.assertEqual(hub.watchdog_action_status(self.state, self.now + 60)["state"], "deadline_elapsed")
            self.assertNotIn("watchdog_action", self.sync_http(server, enrolled, opt_in))
            self.sync_http(server, enrolled, dict(payload, watchdog_action=dict(receipt, state="cancelled")))
            self.assertEqual(hub.watchdog_action_status(self.state, self.now)["state"], "cancelled")

    def test_local_bans_survive_vote_expiry_without_creating_votes(self):
        _, node = self.enroll("alpha")
        report = {"ip": "8.8.8.8", "stamp": self.now, "source": "edge", "rule": "login"}
        payload = {"mode": "enforce", "signals": [], "applied": 0, "feed_version": None, "local_bans": [report]}
        for offset in (0, 3):
            hub.sync(self.state, node, payload, self.now + offset)
        data = hub.dashboard_data(self.state, self.now + 86401, days=7)
        self.assertEqual(data["local_bans"], [{"probe": "alpha", "seen": self.now, "ip": "8.8.8.8",
                                                    "source": "edge", "rule": "login"}])
        self.assertEqual(data["signals"], [])
        self.assertEqual(data["leases"], [])
        self.assertIn("8.8.8.8", hub.dashboard(data, self.now + 86401))
        self.assertFalse(hub.dashboard_data(self.state, self.now + 86401)["local_bans"])
        self.send(node, offset=fleet.HISTORY_SECONDS + 1)
        with hub.database(self.state) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM local_ban_history").fetchone()[0], 0)

    def test_local_ban_migration_capacity_and_invalid_batch(self):
        _, node = self.enroll("alpha")
        with hub.database(self.state) as db:
            db.execute("DROP TABLE local_ban_history")
            hub.ensure_history(db)
            hub.ensure_history(db)
        entries = [{"ip": "8.8.8.8", "rule": "login", "source": "edge", "stamp": self.now - age}
                   for age in (2, 1, 0)]
        payload = {"mode": "enforce", "signals": [], "applied": 0, "feed_version": None}
        with self.assertRaises(ValueError):
            hub.sync(self.state, node, payload | {"local_bans": entries + [{}]}, self.now)
        self.assertFalse(hub.dashboard_data(self.state, self.now)["local_bans"])
        with patch.object(hub, "MAX_LOCAL_BAN_HISTORY", 2):
            hub.sync(self.state, node, payload | {"local_bans": entries}, self.now)
        rows = hub.dashboard_data(self.state, self.now)["local_bans"]
        self.assertEqual([row["seen"] for row in rows], [self.now, self.now - 1])

    def test_local_ban_negotiation_and_receipt(self):
        probe = fleet.Probe(self.url, "secret", "observe", False, None, sec.Audit({}))
        self.assertTrue(probe.local_ban("8.8.8.8", "web", "login", self.now))
        base = {"mode": "observe", "signals": [], "feed_version": None, "applied": 0}
        with patch.object(fleet, "request", return_value={"coordinator": fleet.identity()}) as request:
            probe.exchange(base, None)
            self.assertNotIn("local_bans", request.call_args.args[2])
            probe.exchange(base, None)
            batch = request.call_args.args[2]["local_bans"]
            self.assertEqual(len(probe.local_bans), 1)
            request.return_value = {"coordinator": fleet.identity(), "local_bans_ack": fleet.signal_receipt(batch)}
            probe.exchange(base, None)
            self.assertEqual(request.call_args.args[2]["local_bans"], batch)
            self.assertFalse(probe.local_bans)

    def test_dashboard_escapes_labels_and_public_http_bind_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "native TLS"):
            hub.Coordinator(0, self.state, "0.0.0.0")
        data = hub.dashboard_data(self.state, self.now)
        data["probes"] = [{"name": "<script>", "seen": self.now, "mode": "observe", "applied": 0, "revoked": 0}]
        page = hub.dashboard(data, self.now)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)

    def test_dashboard_decoding_releases_database_before_probe_sync(self):
        _, node = self.enroll("alpha")
        info = {"identity": fleet.identity(), "inventory": sec.fleet_inventory(sec.Config(raw={}))}
        encoded = json.dumps(info, sort_keys=True)
        with hub.database(self.state) as db:
            db.execute("INSERT INTO probe_info_reports VALUES (?,?)", ("alpha", encoded))
        decoding = Event()
        release_decode = Event()
        loads = json.loads

        def decode(value):
            if value == encoded:
                decoding.set()
                if not release_decode.wait(timeout=10):
                    raise TimeoutError("dashboard fixture was not released")
            return loads(value)

        with patch.object(fleet.json, "loads", side_effect=decode), ThreadPoolExecutor(max_workers=1) as pool:
            dashboard = pool.submit(hub.dashboard_data, self.state, self.now, days=7)
            try:
                self.assertTrue(decoding.wait(timeout=3))
                self.assertEqual(self.send(node, offset=1), ("alpha", [], []))
            finally:
                release_decode.set()
            self.assertEqual(dashboard.result(timeout=3)["probes"][0]["info"], info)
        probe = hub.dashboard_data(self.state, self.now + 1)["probes"][0]
        self.assertEqual(probe["seen"], self.now + 1)
        self.assertIsNone(probe["info"])

    def test_authelia_dashboard_requires_one_verified_identity(self):
        with self.assertRaisesRegex(ValueError, "private loopback"):
            hub.Coordinator(0, self.state, tls=object(), dashboard_auth="authelia")
        with hub.Coordinator(0, self.state, dashboard_auth="authelia") as server:
            worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            worker.start()
            try:
                with contextlib.closing(HTTPConnection(*server.server_address, timeout=2)) as client:
                    basic = base64.b64encode(f"admin:{self.admin}".encode()).decode()

                    def dashboard_status(*headers, path="/"):
                        client.putrequest("GET", path)
                        for name, value in headers:
                            client.putheader(name, value)
                        client.endheaders()
                        response = client.getresponse()
                        response.read()
                        return response.status

                    identity = (fleet.ADMIN_PROXY_HEADER, "admin@example.net")
                    self.assertEqual(dashboard_status(("Authorization", f"Basic {basic}")), 403)
                    self.assertEqual(dashboard_status(identity, identity), 403)
                    self.assertEqual(dashboard_status(identity), 200)
                    self.assertEqual(dashboard_status(path="/?range=7d"), 403)
                    self.assertEqual(dashboard_status(identity, path="/?range=7d"), 200)
            finally:
                server.shutdown()
                worker.join()


    def test_proxy_clients_keep_access_and_failures_are_audited(self):
        audit = Mock()
        with hub.Coordinator(0, self.state, emit=audit) as server:
            def request(headers, path="/", method="GET", body=None):
                worker = Thread(target=server.handle_request, daemon=True)
                worker.start()
                with contextlib.closing(HTTPConnection(*server.server_address, timeout=2)) as client:
                    client.request(method, path, body, headers)
                    status = client.getresponse().status
                worker.join(timeout=2)
                return status

            bearer = {"Authorization": "Bearer " + "x" * 43, "Content-Type": "application/json"}
            self.assertEqual(request(bearer, "/v1/sync", "POST", "{}"), 403)
            audit.assert_any_call("fleet_auth_denied", path="/v1/sync", peer="127.0.0.1",
                                  detail="probe is not authorized")

            self.assertEqual(request({}), 401)  # a plain challenge consumes no budget
            wrong = {"Authorization": "Basic " + base64.b64encode(b"admin:wrong").decode()}
            for _ in range(fleet.AUTH_FAILURE_BURST):
                self.assertEqual(request(wrong), 401)
            failures = [call for call in audit.call_args_list if call.args[0] == "fleet_dashboard_auth_failed"]
            self.assertEqual(len(failures), 1)
            self.assertEqual(failures[0].kwargs["count"], 1)
            self.assertEqual(request(wrong), 401)
            good = {"Authorization": "Basic " + base64.b64encode(f"admin:{self.admin}".encode()).decode()}
            self.assertEqual(request(good), 200)
            with patch.object(fleet.time, "monotonic", return_value=server.proxy_auth_log_at):
                server.service_actions()
            audit.assert_called_with("fleet_dashboard_auth_failed", gateway=True, count=fleet.AUTH_FAILURE_BURST)

    def test_direct_tls_backoff_limits_only_failed_credentials(self):
        audit = Mock()
        with hub.Coordinator(0, self.state, tls=Mock(), emit=audit) as server:
            handler = object.__new__(hub.Handler)
            handler.server = server
            handler.client_address = ("192.0.2.3", 12345)
            handler.respond = Mock()
            handler.headers = HTTPMessage()
            handler.headers["Authorization"] = "Basic " + base64.b64encode(b"admin:wrong").decode()
            for _ in range(fleet.AUTH_FAILURE_BURST):
                self.assertFalse(handler.basic_dashboard_auth())
                self.assertEqual(handler.respond.call_args.args[0], 401)
            self.assertFalse(handler.basic_dashboard_auth())
            self.assertEqual(handler.respond.call_args.args[0], 429)
            handler.headers.replace_header("Authorization", "Basic " + base64.b64encode(f"admin:{self.admin}".encode()).decode())
            self.assertTrue(handler.basic_dashboard_auth())
            handler.headers["Authorization"] = handler.headers["Authorization"]
            self.assertFalse(handler.basic_dashboard_auth())

    def test_systemd_credential_paths_are_resolved_by_the_native_coordinator(self):
        path = self.path / "audit.json"
        path.write_text(json.dumps({"graylog": {"host": "graylog.example.test", "transport": "tls",
                                                "ca_file": "credential:graylog-ca",
                                                "client_cert": "credential:graylog-cert",
                                                "client_key": "credential:graylog-key"}}))
        path.chmod(0o600)
        with patch.dict(sec.os.environ, {"CREDENTIALS_DIRECTORY": "/run/fixture"}):
            log = sec.fleet_audit_settings(self.state, path)
            self.assertEqual(log["ca_file"], "/run/fixture/graylog-ca")
            self.assertEqual(log["client_cert"], "/run/fixture/graylog-cert")
            self.assertEqual(log["client_key"], "/run/fixture/graylog-key")
        with patch.dict(sec.os.environ, {}, clear=True), self.assertRaisesRegex(ValueError, "systemd credential"):
            sec.fleet_audit_settings(self.state, path)
        path.chmod(0o440)
        with patch.dict(sec.os.environ, {"CREDENTIALS_DIRECTORY": str(self.path)}):
            with self.assertRaisesRegex(ValueError, "0600"):
                sec.fleet_audit_settings(self.state, path)
            with patch.object(fleet.os, "fstatvfs", return_value=SimpleNamespace(f_flag=sec.os.ST_RDONLY)):
                self.assertEqual(sec.fleet_audit_settings(self.state, path)["ca_file"], str(self.path / "graylog-ca"))
                with self.assertRaisesRegex(ValueError, "0600"):
                    fleet.read_secret(path)


if __name__ == "__main__":
    unittest.main()

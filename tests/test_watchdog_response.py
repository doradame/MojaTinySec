import contextlib
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import Mock, patch

import mojatinysec as sec
import mojatinysec_response as response


class ResponsePolicyTests(unittest.TestCase):
    def setUp(self):
        self.target = {"name": "dev-app", "ingress": "host", "interface": "eth0", "address": "192.0.2.10",
                       "protocol": "tcp", "port": 5173}
        self.config = {"mode": "enforce", "scope": {"interfaces": ["eth0"], "destinations": ["192.0.2.10"], "tcp": [443]},
                       "watchdog_response": {"protected": {"tcp": [2022], "udp": [51820]}, "targets": [self.target]}}

    def test_exact_authorization_and_revision(self):
        policy = sec.Config(raw=self.config).watchdog_response
        preview = response.preview(policy, "dev-app", 60, mode="enforce", trial=False)
        self.assertEqual(preview["target"], self.target)
        self.assertEqual(preview["kernel_effect"], "not_checked")
        with self.assertRaisesRegex(ValueError, "revision"):
            policy.authorize("dev-app", "a" * 64, 60)
        with self.assertRaisesRegex(ValueError, "outside"):
            policy.authorize("another-port", policy.revision, 60)
        with self.assertRaisesRegex(ValueError, "duration"):
            policy.authorize("dev-app", policy.revision, 301)
        with self.assertRaisesRegex(ValueError, "trial"):
            response.preview(policy, "dev-app", 60, mode="enforce", trial=True)
        with self.assertRaisesRegex(ValueError, "local enforcement"):
            response.preview(policy, "dev-app", 60, mode="observe", trial=False)

    def test_explicit_management_ports_and_scope_cannot_be_overridden(self):
        for changed in ({"port": 2022}, {"port": 22}, {"interface": "eth1"}, {"address": "0.0.0.0"},
                        {"address": "192.0.2.11"}, {"ingress": "docker", "bridge": "br-*"}):
            with self.subTest(changed=changed):
                policy = dict(self.config["watchdog_response"], targets=[dict(self.target, **changed)])
                with self.assertRaises(ValueError):
                    sec.Config(raw=dict(self.config, watchdog_response=policy))

    def test_hold_transaction_limits_one_exact_path_and_expires_in_kernel(self):
        target = sec.Config(raw=self.config).watchdog_response.targets["dev-app"]
        script = response.hold_rules(target, 60)
        self.assertIn('ct state new iifname "eth0" ip daddr 192.0.2.10 meta l4proto tcp', script)
        self.assertIn("tcp flags & (fin | syn | rst | ack) == syn th dport @held", script)
        self.assertIn("{ 5173 timeout 60s }", script)
        self.assertNotIn("flush ruleset", script)
        docker = response.parse_target(dict(self.target, ingress="docker", bridge="docker0", address="2001:db8::1"),
                                       ("eth0",), ())
        script = response.hold_rules(docker, 60)
        self.assertIn("hook forward", script)
        self.assertIn('oifname "docker0" ct direction original ct status dnat', script)
        self.assertIn("ct original ip6 daddr 2001:db8::1 meta l4proto tcp", script)
        self.assertIn("ct original proto-dst @held", script)

    def test_existing_allowlists_return_before_the_hold(self):
        config = dict(self.config, allow=["192.0.2.0/25", "2001:db8::/32"], port_policies=[
            {"name": "dev", "tcp": [5173], "allow": ["198.51.100.3"],
             "geo": {"mode": "deny", "countries": ["US"], "database": "/var/lib/mojatinysec/geo.csv"}},
        ])
        policy = sec.Config(raw=config).watchdog_response
        self.assertNotEqual(policy.revision, sec.Config(raw=self.config).watchdog_response.revision)
        target = policy.targets["dev-app"]
        script = response.hold_rules(target, 60, policy.exemptions["dev-app"])
        self.assertIn("ip saddr { 192.0.2.0/25, 198.51.100.3/32 } return", script)
        self.assertLess(script.index("return"), script.index("counter drop"))

    def test_cli_preview_performs_no_firewall_writes(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work) / "config.json"
            config.write_text(json.dumps(self.config))
            argv = ["mojatinysec", "-c", str(config), "watchdog-preview", "dev-app"]
            with (patch.object(sys, "argv", argv), patch.object(sec, "RUN_DIR", Path(work)),
                  patch.object(sec, "nft") as nft, contextlib.redirect_stdout(io.StringIO()) as output):
                self.assertEqual(sec.main(), 0)
                nft.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["decision"], "permitted_by_policy")

    def evidence(self, directory, *, current=True):
        snapshot = directory / "snapshot.json"
        snapshot.write_text(json.dumps({
            "observed_at": int(time.time()), "desired_revision": "a" * 64, "state": "drift", "confirmed": 1,
            "tracking_partial": False, "sources": {"host_ipv4": "complete", "host_ipv6": "partial", "docker": "disabled"},
            "findings": [{"finding": "unexpected", "current": current, "kind": "host", "protocol": "tcp",
                          "port": 5173, "bind": "0.0.0.0"}],
        }))
        policy = dict(self.config["watchdog_response"], snapshot=str(snapshot))
        return sec.Config(raw=dict(self.config, watchdog_response=policy)).watchdog_response

    def test_timing_never_extends_a_hold_or_charges_for_expiry_before_submission(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            policy = self.evidence(folder)
            nft = Mock()
            gate = response.LocalGate(folder / "receipt", nft, lambda _: {sec.address("192.0.2.10")})
            now = int(time.time()) + .75

            def hold():
                return gate.hold(policy, "dev-app", policy.revision, 5, "1"*32, mode="enforce", trial=False)

            with patch.object(time, "time", return_value=now), patch.object(time, "monotonic_ns", side_effect=[0, 4_900_000_000]):
                with self.assertRaisesRegex(ValueError, "expires before"):
                    hold()
            nft.assert_not_called()
            self.assertIsNone(gate.load())
            with patch.object(time, "time", return_value=now), patch.object(time, "monotonic_ns", side_effect=[0, 50_000_000, 55_000_000]):
                self.assertEqual(hold()["expires_at"], int(now)+6)
            self.assertIn("timeout 4950ms", nft.call_args_list[0].kwargs["script"])

    def test_definitive_kernel_rejection_can_retry_but_timeout_keeps_reservation(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            policy = self.evidence(directory)
            nft = Mock(side_effect=subprocess.CalledProcessError(1, ["nft"]))
            gate = response.LocalGate(directory / "receipt.json", nft, lambda _: {sec.address("192.0.2.10")})
            with self.assertRaises(subprocess.CalledProcessError):
                gate.hold(policy, "dev-app", policy.revision, 60, "1"*32, mode="enforce", trial=False)
            self.assertIsNone(gate.load())
            nft.side_effect = subprocess.TimeoutExpired(["nft"], 5)
            with self.assertRaises(subprocess.TimeoutExpired):
                gate.hold(policy, "dev-app", policy.revision, 60, "1"*32, mode="enforce", trial=False)
            self.assertEqual(gate.load()["state"], "pending")

    def test_local_hold_is_idempotent_and_cancellation_removes_only_its_table(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            policy = self.evidence(directory)
            nft = Mock()
            gate = response.LocalGate(directory / "receipt.json", nft,
                                      lambda interface: {sec.address("192.0.2.10")} if interface == "eth0" else set())
            request_id = "1" * 32
            decision = gate.hold(policy, "dev-app", policy.revision, 60, request_id, mode="enforce", trial=False)
            self.assertEqual(decision["state"], "applied")
            self.assertEqual(gate.hold(policy, "dev-app", policy.revision, 60, request_id,
                                       mode="enforce", trial=False), decision)
            transactions = [call for call in nft.call_args_list if call.args[:2] == ("-f", "-")]
            self.assertEqual(len(transactions), 1)
            self.assertIn("ct state new", transactions[0].kwargs["script"])
            with self.assertRaisesRegex(ValueError, "budget"):
                gate.hold(policy, "dev-app", policy.revision, 60, "2" * 32, mode="enforce", trial=False)
            with self.assertRaisesRegex(ValueError, "unknown"):
                gate.cancel("3" * 32)
            nft.return_value.stdout = '{"nftables":[{"table":{"family":"inet","name":"mojatinysec_watchdog"}}]}'
            self.assertEqual(gate.cancel(request_id)["state"], "cancelled")
            nft.assert_called_with("delete", "table", "inet", "mojatinysec_watchdog", timeout=5)

    def test_local_hold_rejects_last_known_only_or_wrong_interface(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            policy = self.evidence(directory, current=False)
            nft = Mock()
            gate = response.LocalGate(directory / "receipt.json", nft, lambda _: set())
            with self.assertRaisesRegex(ValueError, "current confirmed"):
                gate.hold(policy, "dev-app", policy.revision, 60, "1" * 32, mode="enforce", trial=False)
            policy = self.evidence(directory)
            with self.assertRaisesRegex(ValueError, "no longer on"):
                gate.hold(policy, "dev-app", policy.revision, 60, "1" * 32, mode="enforce", trial=False)
            nft.assert_not_called()

    def test_operator_ip_ban_is_exact_scoped_and_respects_allowlists(self):
        config = dict(self.config, allow=["8.8.8.0/24"])
        policy = sec.Config(raw=config).watchdog_response
        with tempfile.TemporaryDirectory() as work:
            nft = Mock()
            gate = response.LocalGate(Path(work) / "receipt.json", nft, lambda _: {sec.address("192.0.2.10")})
            request_id = "1" * 32
            with self.assertRaisesRegex(ValueError, "explicit local approval"):
                gate.hold(policy, "dev-app", policy.revision, 60, request_id, mode="enforce", trial=False,
                          source_ip="9.9.9.9")
            config["watchdog_response"] = dict(config["watchdog_response"], targets=[dict(self.target, allow_ip_ban=True)])
            policy = sec.Config(raw=config).watchdog_response
            for value in ("8.8.8.8", "192.168.10.1", "9.9.9.0/24", "2001:4860:4860::8888"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    gate.hold(policy, "dev-app", policy.revision, 60, request_id, mode="enforce", trial=False,
                              source_ip=value)
            nft.assert_not_called()
            result = gate.hold(policy, "dev-app", policy.revision, 60, request_id, mode="enforce", trial=False,
                               source_ip="9.9.9.9")
            self.assertEqual(result["source_ip"], "9.9.9.9")
            script, = (call.kwargs["script"] for call in nft.call_args_list if call.args[:2] == ("-f", "-"))
            self.assertIn("type ipv4_addr; flags timeout", script)
            self.assertIn("th dport 5173 ip saddr @held", script)
            with self.assertRaisesRegex(ValueError, "another decision"):
                gate.hold(policy, "dev-app", policy.revision, 60, request_id, mode="enforce", trial=False,
                          source_ip="9.9.9.10")

    @unittest.skipUnless(find_spec("cryptography"), "requires cryptography")
    def test_signed_hold_binds_probe_policy_evidence_and_absolute_deadline(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            self.evidence(directory)
            snapshot = directory / "snapshot.json"
            signing_key = directory / "key"
            public = sec.common.generate_vote_key(signing_key)
            raw = dict(self.config["watchdog_response"], snapshot=str(snapshot),
                       remote={"probe": "lab", "key": public, "targets": ["dev-app"]})
            policy = sec.Config(raw=dict(self.config, watchdog_response=raw)).watchdog_response
            observed = response.watchdog.read_summary(snapshot)
            item, = response.watchdog.confirmed_exposures(observed)
            evidence, _ = response.watchdog.exposure_evidence("lab", observed["desired_revision"], item)
            now = int(time.time())
            request = {"action": "hold_port", "id": "1" * 32, "probe": "lab", "target": "dev-app",
                       "revision": policy.revision, "evidence": evidence, "issued_at": now - 30, "expires_at": now + 30}
            sign = sec.common.ed25519()[0].from_private_bytes(signing_key.read_bytes()).sign
            request["signature"] = sign(response.action_message(request)).hex()
            nft = Mock()
            gate = response.LocalGate(directory / "receipt.json", nft, lambda _: {sec.address("192.0.2.10")})
            for change in ({"expires_at": now + 120}, {"probe": "other"}, {"expires_at": now}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    gate.hold_remote(policy, dict(request, **change), mode="enforce", trial=False)
            wrong_evidence = dict(request, evidence="b" * 64)
            wrong_evidence["signature"] = sign(response.action_message(wrong_evidence)).hex()
            with patch.object(response.watchdog, "read_summary", return_value=observed) as read:
                with self.assertRaisesRegex(ValueError, "current confirmed"):
                    gate.hold_remote(policy, wrong_evidence, mode="enforce", trial=False)
                with self.assertRaisesRegex(ValueError, "outside a trial"):
                    gate.hold_remote(policy, request, mode="enforce", trial=True)
                nft.assert_not_called()
                # A slow durable write or wall-clock correction consumes the signed budget.
                write = response.watchdog.write_document
                with patch.object(time, "time", return_value=now) as clock:
                    def delayed_write(path, data):
                        write(path, data)
                        clock.return_value = now + 29.25

                    with patch.object(response.watchdog, "write_document", side_effect=delayed_write):
                        with self.assertRaisesRegex(ValueError, "expires before"):
                            gate.hold_remote(policy, request, mode="enforce", trial=False)
                nft.assert_not_called()
                self.assertIsNone(gate.load())
                result = gate.hold_remote(policy, request, mode="enforce", trial=False)
                read.assert_called_with(snapshot, root_only=True)
            self.assertEqual((result["authority"], result["state"], result["expires_at"]),
                             ("fleet", "applied", now + 30))
            script, = (call.kwargs["script"] for call in nft.call_args_list if call.args[:2] == ("-f", "-"))
            self.assertNotIn("timeout 60s", script)
            nft.return_value.stdout = '{"nftables":[]}'
            gate.cancel(request["id"])
            self.assertEqual(gate.hold_remote(policy, request, mode="enforce", trial=False)["state"], "cancelled")
            self.assertEqual(sum(call.args[:2] == ("-f", "-") for call in nft.call_args_list), 1)

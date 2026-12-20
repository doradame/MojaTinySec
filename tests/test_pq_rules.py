"""Synthetic policies, disposable keys and loopback-only Fleet fixtures."""

import json
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import mojatinysec as sec
import mojatinysec_console as console
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
import mojatinysec_pq as pq
import mojatinysec_rules as rules

ROOT = Path(__file__).resolve().parents[1]
BASE = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}


def config(rows, votes=()):
    return sec.Config(raw={"rules": rows, "sources": [{"name": "edge", "format": "json", "path": "/private/log"}],
                           "fleet": {"credentials": "/private/key", "report_rules": True, "rules": list(votes)}})


def report(rows, votes=()):
    return sec.fleet_inventory(config(rows, votes))


def synthetic(n):
    return [{"name": f"lab-{i}", "paths": [f"/internal/{i}"], "hits": 2} for i in range(n)]


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name) / "db"
        self.now = int(time.time())
        hub.initialize(self.state, "https://hub.example.org", 2, 600, 900)
        _, invite = fleet.decode_invite(hub.create_invite(self.state, "pilot", self.now))
        self.secret = secrets.token_urlsafe(32)
        hub.redeem(self.state, invite, self.secret, self.now)

    def transfer(self, obj, lost=False):
        batches = []
        for _ in range(20):
            delta = obj.delta(self.now)
            if delta is None:
                return batches
            batches.append(delta["changes"])
            with hub.database(self.state) as db:
                reply = rules.receive(db, "pilot", delta, self.now)
                if lost and delta["changes"]:
                    lost = False
                    continue
                obj.accept(reply, self.now)
        self.fail("inventory did not converge")

    def test_initial_delta_restart_deletion_and_ack_loss(self):
        rows = synthetic(76)
        obj = report(rows, ["lab-0"])
        self.assertEqual(len(obj["local_rules"]), 24)
        self.assertNotIn("internal", json.dumps(obj))
        self.assertTrue(obj.doc["lab-0"]["vote"])
        self.assertFalse(obj.doc["lab-75"]["vote"])
        self.assertGreater(len(self.transfer(obj, True)), 2)
        self.assertIsNone(obj.delta(self.now + 1))
        self.assertEqual(self.transfer(report(rows, ["lab-0"])), [{}])
        rows[6]["hits"] = 4
        obj = report(rows, ["lab-0"])
        self.assertEqual(self.transfer(obj), [{}, {"lab-6": obj.doc["lab-6"]}])
        obj = report(rows[:-1], ["lab-0"])
        self.assertEqual(self.transfer(obj), [{}, {"lab-75": None, "@": obj.doc["@"]}])
        with hub.database(self.state) as db:
            state = rules.reports(db, {"pilot"}, self.now)["pilot"]
            self.assertEqual(state[2], obj.doc)
            self.assertNotIn("/private/", json.dumps(state))
            self.assertFalse(rules.reports(db, {"other"}, self.now))
            self.assertIsNone(rules.reports(db, {"pilot"}, self.now + rules.STALE + 1)["pilot"][2])
        hub.revoke(self.state, "pilot")
        with hub.database(self.state) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM rule_inventory").fetchone()[0], 0)

    def test_large_replacement_and_clock(self):
        rows = synthetic(13)
        for i, row in enumerate(rows):
            row["paths"] = ["/" + str(n) + "z" * (260 if i == 0 else 940) for n in range(11)]
        self.transfer(report(rows))
        rows[0]["paths"], rows[-1]["paths"] = rows[-1]["paths"], rows[0]["paths"]
        obj = report(rows)
        self.assertEqual(len(self.transfer(obj)), 3)
        with hub.database(self.state) as db:
            self.assertEqual(rules.reports(db, {"pilot"}, self.now)["pilot"][2], obj.doc)
            self.assertIsNone(rules.reports(db, {"pilot"}, self.now - 200)["pilot"][2])

    def test_optional_failure_keeps_sync(self):
        reply = {}
        info = {"identity": fleet.identity(signed=True), "inventory": report(synthetic(1))}
        hub.sync(self.state, self.secret, dict(BASE, probe_info=info, rule_delta={}), self.now + 1,
                 signed=True, optional_reply=reply)
        self.assertEqual(reply["rule_error"], "invalid")
        self.assertNotIn("rule_ack", reply)
        with hub.database(self.state) as db:
            self.assertEqual(db.execute("SELECT seen FROM probes").fetchone()[0], self.now + 1)
            self.assertFalse(rules.reports(db, {"pilot"}, self.now + 1))

    def test_signed_capabilities_and_summary_with_services(self):
        legacy = fleet.identity(egress=True, flow_context=True)["capabilities"]
        manager = fleet.identity(egress=True, flow_context=True, signed=True)
        caps = manager["capabilities"]
        self.assertIn(fleet.RULEBOOK, legacy)
        self.assertNotIn(fleet.RULE_DETAILS, legacy)
        self.assertLessEqual(len(caps), 16)
        self.assertEqual(set(caps), set(legacy) - {fleet.RULEBOOK} | {fleet.RULE_DETAILS})
        self.assertIn(fleet.FLOW_ENDPOINTS, caps)
        obj = report(synthetic(2))
        probe = fleet.Probe("https://hub.example.org", Mock(spec=pq.Credential), "observe", False, None, Mock(),
                            inventory=obj, watchdog_actions=True, report_services=True)
        probe.coordinator = manager
        services = {"fixture": True}
        with patch.object(probe, "service_inventory", return_value=services), patch.object(fleet, "request") as send:
            send.return_value = {"coordinator": manager}
            probe.exchange(BASE, None)
            body = send.call_args.args[2]
            self.assertEqual(body["probe_info"]["inventory"]["rulebook"], obj["rulebook"])
            self.assertNotIn("rulebook", services)
            self.assertTrue(body["watchdog_action"])
            self.assertIn("rule_delta", body)
            self.assertNotIn("/internal", json.dumps(body))
            acknowledged = fleet.signal_receipt(body["probe_info"])
            probe.inventory_ack = acknowledged
            probe.details_ack = True
            send.return_value = {"coordinator": manager, "info_ack": acknowledged}
            probe.exchange(BASE, None)
            self.assertEqual(send.call_args.args[2]["info_ref"], acknowledged)
            self.assertEqual(probe.inventory_ack, acknowledged)
            self.assertNotIn("probe_info", send.call_args.args[2])

    def test_watchdog_and_inventory(self):
        obj = report(synthetic(1))
        probe = fleet.Probe("https://hub.example.org", Mock(spec=pq.Credential), "observe", False, None, Mock(),
                            inventory=obj, watchdog_actions=True)
        probe.coordinator = fleet.identity(signed=True)
        with patch.object(fleet, "request", return_value={"coordinator": fleet.identity(signed=True), "rule_error": "invalid"}) as send:
            probe.exchange(BASE, None)
            self.assertIn("rule_delta", send.call_args.args[2])
            self.assertIs(send.call_args.args[2]["watchdog_action"], True)
            self.assertIsNone(obj.delta(time.monotonic()))

    def test_signed_peer_failure_never_reinstalls(self):
        from mojatinysec_egress import blocks, wire

        url = "https://hub.example.org"
        secret = Mock(spec=pq.Credential, token=self.secret)
        cfg = {"credentials": "/unused", "probe": "pilot"}
        cache = {"identity": wire.digest(["peer-cache", "pilot", url, self.secret]),
                 "rules": [["fixture", "out", "demo", self.now + 300]]}
        (self.state.parent / "applied").touch()
        core = Mock()
        with (patch.object(fleet, "credentials", return_value=(url, secret)),
              patch.object(blocks, "fingerprint", return_value=None),
              patch.object(blocks, "ruleset", return_value="fixture"),
              patch.object(wire, "read_file", return_value=json.dumps(cache).encode())):
            for failure in (OSError("offline"), pq.SignedReplyError("rejected"), TimeoutError()):
                with patch.object(fleet, "request", side_effect=failure), self.assertRaises(type(failure)):
                    blocks.update(core, self.state.parent, cfg)
                core.nft.assert_not_called()

    def test_signed_cadence(self):
        probe = fleet.Probe("https://hub.example.org", Mock(spec=pq.Credential), "observe", False, None, Mock())
        probe.coordinator = fleet.identity(signed=True)

        def elapsed(idle=True):
            with patch.object(probe.stopping, "wait", return_value=False) as wait:
                probe.wait_for_sync(idle)
                return sum(c.args[0] for c in wait.call_args_list)

        self.assertEqual(elapsed(), 5)
        probe.signed_idle_seconds = 15
        self.assertEqual(elapsed(), 15)
        self.assertEqual(elapsed(False), 5)
        for queue in (probe.inbox, probe.pending, probe.local_bans):
            queue.append("fixture")
            self.assertEqual(elapsed(), 5)
            queue.clear()
        probe.inventory = report(synthetic(1))
        self.assertEqual(elapsed(), 5)
        probe.inventory = None
        probe.secret = self.secret
        self.assertEqual(elapsed(), 5)
        self.assertEqual(config(synthetic(1)).fleet_signed_idle_seconds, 5)

    def test_pinning_requires_distinct_manager_key(self):
        try:
            pq.library()
        except ValueError:
            self.skipTest("cryptography with ML-DSA-65 required")
        key = self.state.with_name("fleet-pq.key")
        pub = key.with_name(key.name + ".pub")
        pq.generate(key)
        with self.assertRaises(ValueError):
            pq.pin(self.state, "pilot", pub)
        key.unlink()
        with self.assertRaises(FileExistsError):
            pq.generate(key)
        self.assertFalse(key.exists())
        with self.assertRaises(OSError):
            pq.pin(self.state, "pilot", pub)
        with hub.database(self.state) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM pq_peers").fetchone()[0], 0)

    def test_privacy_scope_and_catalog_diff(self):
        starter = json.loads((ROOT / "examples/config.json").read_text())["rules"][0]
        obj = report([dict(starter, hits=4), {"name": "local", "prefixes": ["/<demo>"], "event": "denied"}])
        self.transfer(obj)
        data = hub.dashboard_data(self.state, self.now)
        data["rule_scope"] = {"pilot"}
        with hub.database(self.state) as db:
            data["rule_reports"] = rules.reports(db, {"pilot"}, self.now)
        for lang, words in (("en", ("Customized", "Local only", "Outside catalog")),
                            ("it", ("Personalizzata", "Solo locale", "Fuori catalogo"))):
            data["filters"].update(probe="pilot", rule="")
            html = hub.dashboard(data, self.now, view="rules", lang=lang)
            for word in words:
                self.assertIn(word, html)
            self.assertNotIn("/&lt;demo&gt;", html)
            data["filters"]["rule"] = starter["name"]
            self.assertIn("3 → 4", hub.dashboard(data, self.now, view="rules", lang=lang))
            data["filters"]["rule"] = "local"
            html = hub.dashboard(data, self.now, view="rules", lang=lang)
            self.assertIn("/&lt;demo&gt;", html)
            self.assertIn("denied", html)
            self.assertNotIn("<demo>", html)
        self.assertNotIn("demo", json.dumps(console.export(data, self.now)))
        data["rule_scope"] = {"unrelated"}
        self.assertNotIn("demo", hub.dashboard(data, self.now, view="rules"))
        self.assertEqual(console.query("/?view=rules&lang=it", "")["view"], "rules")

    def test_untrusted_and_incomplete_updates(self):
        obj = report(synthetic(3))
        with self.assertRaises(hub.Denied):
            hub.sync(self.state, self.secret, dict(BASE, rule_delta=obj.delta(self.now)), self.now)
        with hub.database(self.state) as db:
            obj.accept(rules.receive(db, "pilot", obj.delta(self.now), self.now), self.now)
            delta = obj.delta(self.now)
            for change in ({"hits": True}, {"extra": "not allowed"}, {"paths": ["/private?key=value"]},
                           {"prefixes": ["/x\n"]}, {"methods": ["<bad>"]}):
                with self.assertRaises(ValueError):
                    rules.receive(db, "pilot", dict(delta, changes={"x": {**obj.doc["lab-0"], **change}}), self.now)
            rules.receive(db, "pilot", dict(delta, changes={"@": obj.doc["@"]}), self.now)
            self.assertEqual(rules.reports(db, {"pilot"}, self.now)["pilot"][0], "pending")
        with self.assertRaises(ValueError):
            report(synthetic(129))

    def test_no_detail_on_unsigned_or_old_channel(self):
        probe = fleet.Probe("https://hub.example.org", self.secret, "observe", False, None, Mock(),
                            inventory=report(synthetic(1)))
        probe.coordinator = fleet.identity(signed=True)
        with patch.object(fleet, "request", return_value={"coordinator": fleet.identity(signed=True)}) as send:
            probe.exchange(BASE, None)
            self.assertNotIn("rule_delta", send.call_args.args[2])
            self.assertNotIn("/internal", json.dumps(send.call_args.args[2]))
            probe.coordinator = dict(fleet.identity(signed=True), capabilities=[fleet.PROBE_INFO])
            probe.exchange(BASE, None)
            self.assertNotIn("rule_delta", send.call_args.args[2])

    def test_starter_and_optional_rules(self):
        raw = json.loads((ROOT / "examples/config.json").read_text())
        self.assertEqual(raw["mode"], "observe")
        catalog = rules.catalogue()
        self.assertEqual(len(catalog), 10)
        for rule in raw["rules"] + json.loads((ROOT / "examples/fleet-probe-rules.json").read_text()):
            cfg = config([rule])
            source = cfg.sources[0]
            key = rule["name"]
            self.assertEqual({f: report([rule]).doc[key][f] for f in rules.FIELDS}, catalog[key][1])
            n = rule["hits"]
            for case in ("match", "successful", "other", "expired", "duplicate", "other_method"):
                with self.subTest(rule=key, case=case):
                    policy = sec.Policy(cfg)
                    for i in range(n):
                        path = rule["paths"][i if rule.get("distinct_paths") and case != "duplicate" else 0]
                        event = {"ts": 1000+i, "ip": "198.51.100.11", "peer_ip": "198.51.100.11",
                                 "method": rule.get("methods", ["GET"])[0], "status": rule["statuses"][0], "path": path}
                        if case == "expired" and i == n - 1:
                            event["ts"] = 1300
                        if case == "successful":
                            event["status"] = 200
                        if case == "other":
                            event["path"] = "/catalogue"
                        if case == "other_method":
                            event["method"] = "PUT"
                        hit = policy.match(source, sec.parse_line(source, json.dumps(event).encode()))
                        eligible = (case == "match" or case == "duplicate" and not rule.get("distinct_paths")
                                    or case == "other_method" and "methods" not in rule)
                        self.assertEqual(hit.name if hit else None, key if eligible and i == n-1 else None)


class SignedLoopback(unittest.TestCase):
    def setUp(self):
        try:
            pq.library()
        except ValueError:
            self.skipTest("cryptography with ML-DSA-65 required")
        if ssl.OPENSSL_VERSION_INFO < (3, 5) or not Path("/usr/bin/curl").exists():
            self.skipTest("hybrid TLS loopback requires OpenSSL 3.5 and curl")
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.state = root / "fleet.sqlite3"
        self.ca = root / "ca.pem"
        tls_key = root / "test.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(tls_key), "-out", str(self.ca)], check=True, capture_output=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(self.ca, tls_key)
        hub.initialize(self.state, "https://hub.example.org", 2, 600, 900)
        self.server = hub.Coordinator(0, self.state, tls=self.context, emit=Mock())
        self.addCleanup(self.server.server_close)
        self.url = f"https://127.0.0.1:{self.server.server_port}"
        with hub.database(self.state) as db:
            db.execute("UPDATE metadata SET url=?", (self.url,))
        self.now = int(time.time())
        self.profile = root / "profile"
        pq.generate(root / "fleet-pq.key")
        pq.generate(root / "pilot")
        self.profile.write_text(json.dumps({"private_key": str(root / "pilot"),
                                           "manager_public_key": str(root / "fleet-pq.key.pub")}))
        self.profile.chmod(0o600)
        _, self.invite = fleet.decode_invite(hub.create_invite(self.state, "pilot", self.now))
        pq.pin(self.state, "pilot", root / "pilot.pub")
        self.token = secrets.token_urlsafe(32)
        self.client = pq.Credential(self.token, str(self.profile))
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.server.shutdown)

    def join(self):
        client = pq.Credential(self.invite, str(self.profile))
        answer = client.exchange(self.url, "/v1/join", {"token": self.token, "invite": self.invite},
                                 4, fleet.MAX_RESPONSE, ca=self.ca)
        self.assertEqual(answer, {"probe": "pilot"})

    def test_signed_optional_rejection_allows_only_a_signed_core_retry(self):
        self.join()
        probe = fleet.Probe(self.url, self.client, "observe", False, None, Mock())
        probe.coordinator = fleet.identity(signed=True)
        transport = pq.transport
        replies = []
        def send(url, headers, body, timeout, limit, ca):
            raw = transport(url, headers, body, timeout, limit, self.ca)
            replies.append(raw)
            return raw
        with patch.object(pq, "transport", side_effect=send):
            answer, _, _ = probe.exchange(BASE, [{"invalid": True}])
        self.assertEqual(answer["leases"], [])
        self.assertEqual([raw.split()[1] for raw in replies], [b"400", b"200"])
        self.assertTrue(all(pq.HEADER.lower().encode() in raw.lower() for raw in replies))
        with patch.object(pq, "transport", return_value=b"HTTP/1.1 400 Bad request\r\n\r\n{}") as attempt:
            probe.retry_extensions_at = 0
            with self.assertRaisesRegex(ValueError, "signature"):
                probe.exchange(BASE, [{"invalid": True}])
            attempt.assert_called_once()

    def test_bound_response_and_unknown_pin(self):
        with tempfile.TemporaryFile() as handle:
            with self.assertRaisesRegex(OSError, "too large"):
                pq.bounded_output(["/usr/bin/printf", "123456"], handle, handle.fileno(), 5, 1)
        with self.assertRaisesRegex(ValueError, "invitation"):
            pq.pin(self.state, "absent", self.state.with_name("pilot.pub"))

    def test_hybrid_tls_and_signed_exchange(self):
        self.join()
        probe = fleet.Probe(self.url, self.client, "observe", False, None, Mock(), inventory=report(synthetic(2)))
        original = pq.transport
        requests = []

        def send(url, headers, body, timeout, limit, ca):
            requests.append((url, headers, body, timeout, limit, self.ca))
            return original(*requests[-1])

        with patch.object(pq, "transport", send):
            for _ in range(4):
                probe.exchange(BASE, None)
        self.assertEqual([bool(json.loads(r[2]).get("rule_delta", {}).get("changes")) for r in requests],
                         [False, False, True, False])
        self.assertNotIn(b"/internal/", requests[-1][2])
        self.assertIn("info_ref", json.loads(requests[-1][2]))
        self.assertNotIn("probe_info", json.loads(requests[-1][2]))
        with hub.database(self.state) as db:
            self.assertEqual(rules.reports(db, {"pilot"}, self.now)["pilot"][2], probe.inventory.doc)
        raw = original(*requests[-1])
        self.assertIn(b"403", raw.splitlines()[0])
        url, headers, body, timeout, limit, ca = requests[-1]
        unsigned = headers.split(b"X-MojaTinySec")[0] + f"Authorization: Bearer {self.token}\n".encode()
        self.assertIn(b"403", original(url, unsigned, body, timeout, limit, ca).splitlines()[0])

        def corrupt(url, headers, body, timeout, limit, ca):
            return original(url, headers, body, timeout, limit, self.ca).replace(b"server_time", b"server_Time")

        with patch.object(pq, "transport", corrupt), self.assertRaises(ValueError):
            probe.exchange(BASE, None)

    def test_withdrawal_survives_lost_reply_and_both_modes_use_references(self):
        self.join()
        obj = report(synthetic(24))
        probe = fleet.Probe(self.url, self.client, "observe", False, None, Mock(), inventory=obj)
        original = pq.transport
        requests = []

        def send(url, headers, body, timeout, limit, ca):
            requests.append(json.loads(body))
            return original(url, headers, body, timeout, limit, self.ca)

        with patch.object(pq, "transport", send):
            for _ in range(4):
                probe.exchange(BASE, None)
            self.assertIn(fleet.RULE_DETAILS, requests[1]["probe_info"]["identity"]["capabilities"])
            self.assertIn("info_ref", requests[-1])
            probe.inventory = dict(obj)
            with patch.object(pq, "transport", side_effect=TimeoutError()), self.assertRaises(TimeoutError):
                probe.exchange(BASE, None)
            probe.exchange(BASE, None)
            self.assertTrue(requests[-1]["clear_rules"])
            self.assertNotIn("rule_delta", requests[-1])
            probe.exchange(BASE, None)
            self.assertIn("info_ref", requests[-1])
            self.assertNotIn("probe_info", requests[-1])
            with hub.database(self.state) as db:
                self.assertFalse(rules.reports(db, {"pilot"}, self.now))
                self.assertEqual(db.execute("SELECT sharing FROM pq_status").fetchone()[0], 0)
            probe.inventory = report(synthetic(24))
            probe.exchange(BASE, None)
            self.assertIn("rule_delta", requests[-1])

    def test_expired_service_report_does_not_interrupt_signed_sync(self):
        from test_services import ServiceReports

        import mojatinysec_services as services

        self.join()
        fixture = ServiceReports()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        sample = dict(fixture.report(), sampled=int(time.time()) - services.TTL - 1)
        expired = {"sampled": 1, "metrics": {}, "active": [], "unknown": list(hub.pulse.LIMITS)}
        response = self.client.exchange(self.url, "/v1/sync", dict(BASE, services=sample, pulse=expired),
                                        4, fleet.MAX_RESPONSE, ca=self.ca)
        self.assertIn("services_error", response)
        self.assertNotIn("services_ack", response)
        self.assertIn("pulse_error", response)
        self.assertNotIn("pulse_ack", response)
        self.assertEqual(response["signal_ack"], fleet.signal_receipt([]))
        self.assertEqual(hub.dashboard_data(self.state, self.now)["services"], [])

    def test_rotation_confirms_both_keys_and_never_opens_legacy_sync(self):
        self.join()
        previous = pq.key_status(self.state, "pilot")
        self.assertEqual(previous["probe_sha256"], pq.preflight(self.profile)["probe_sha256"])
        self.assertNotIn(self.token, repr(self.client))
        with self.assertRaises(TypeError):
            json.dumps(self.client)
        new = self.state.parent / "replacement"
        pq.generate(new)
        pub = new.with_suffix(".pub")
        candidate = pq.fingerprint(pq.public(pub).public_bytes_raw())
        old = previous["probe_sha256"]
        for kwargs in ({}, {"replace": old, "expected": old}, {"replace": candidate, "expected": candidate}):
            with self.assertRaises(ValueError):
                pq.pin(self.state, "pilot", pub, **kwargs)
        self.assertEqual(pq.key_status(self.state, "pilot"), previous)
        pq.pin(self.state, "pilot", pub, expected=candidate, replace=old)
        pq.pin(self.state, "pilot", pub, expected=candidate)
        with self.assertRaises(pq.SignedReplyError):
            self.client.exchange(self.url, "/v1/sync", BASE, 4, fleet.MAX_RESPONSE, ca=self.ca)
        self.profile.write_text(json.dumps(dict(json.loads(self.profile.read_text()), private_key=str(new))))
        replacement = pq.Credential(self.token, str(self.profile))
        self.assertIn("server_time", replacement.exchange(self.url, "/v1/sync", BASE, 4, fleet.MAX_RESPONSE, ca=self.ca))

    def test_wrong_identity_expired_changed_or_missing_signature(self):
        self.join()
        _, invitation = fleet.decode_invite(hub.create_invite(self.state, "other", self.now))
        other = secrets.token_urlsafe(32)
        hub.redeem(self.state, invitation, other, self.now)
        root = self.state.parent
        pq.generate(root / "other")
        pq.pin(self.state, "other", root / "other.pub")
        with self.assertRaises(pq.SignedReplyError):
            pq.Credential(other, str(self.profile)).exchange(self.url, "/v1/sync", BASE, 4, fleet.MAX_RESPONSE, ca=self.ca)

        original = pq.transport

        def alter(url, headers, body, timeout, limit, ca):
            return original(url, headers, body.replace(b"observe", b"enforce"), timeout, limit, self.ca)

        with patch.object(pq, "transport", alter), self.assertRaises(pq.SignedReplyError):
            self.client.exchange(self.url, "/v1/sync", BASE, 4, fleet.MAX_RESPONSE)
        stale = str(self.now - pq.SKEW - 1)
        nonce = secrets.token_hex(24)
        digest = fleet.hash_token(self.token)
        msg = pq.binding(self.url, "/v1/sync", digest, stale, nonce)
        tag = pq.sign(self.client.signer, b"request", msg, b"{}")
        with hub.database(self.state) as db, self.assertRaisesRegex(ValueError, "stale"):
            pq.authenticate(db, "pilot", "/v1/sync", digest, [f"{stale}.{nonce}.{tag}"], b"{}", self.now, self.state)
        with hub.database(self.state) as db:
            self.assertFalse(db.execute("SELECT COUNT(*) FROM probes WHERE seen>0").fetchone()[0])

    def test_timeout_maps_to_recoverable_error(self):
        with patch.object(pq, "transport", side_effect=subprocess.TimeoutExpired("curl", 5)), self.assertRaises(TimeoutError):
            self.client.exchange(self.url, "/v1/sync", BASE, 5, 1024)

    def test_reject_classical_only_and_untrusted_certificate(self):
        with self.assertRaises(OSError):
            self.client.exchange(self.url, "/v1/sync", BASE, 4, fleet.MAX_RESPONSE)
        self.context.set_ecdh_curve("prime256v1")
        with self.assertRaises(OSError):
            self.join()

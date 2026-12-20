import contextlib
import io
import json
import os
import socket
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import mojatinysec as sec
import mojatinysec_engine as engine
import mojatinysec_shadow as shadow


class ShadowTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.view = self.directory / "view.json"
        self.state = self.directory / "state.json"
        self.now = 1800000000

    def snapshot(self, now, *, current=True, has_finding=True, host_ipv4="complete"):
        findings = [{"kind": "host", "protocol": "tcp", "port": 5173, "bind": "0.0.0.0",
                     "current": current, "finding": "unexpected"}] if has_finding else []
        report = {"observed_at": now - 1, "desired_revision": "a" * 64, "state": "drift" if findings else "matches",
                  "sources": {"host_ipv4": host_ipv4, "host_ipv6": "complete", "docker": "disabled"},
                  "confirmed": len(findings), "tracking_partial": False, "findings": findings}
        self.view.write_text(json.dumps({"exported_at": now, "probes": [
            {"probe": "pilot", "last_sync": now, "summary": report}]}))
        self.view.chmod(0o640)

    def test_omission_is_not_resolution(self):
        for loss in ("debounce", "saturation", "truncation"):
            with self.subTest(loss=loss):
                state = self.directory / loss
                self.snapshot(self.now)
                self.assertTrue(shadow.assess(self.view, state, None, self.now)["reviews"])
                self.snapshot(self.now + 30, current=False, has_finding=loss == "debounce")
                view = json.loads(self.view.read_text())
                summary = view["probes"][0]["summary"]
                if loss == "truncation":
                    summary["confirmed"] = 25
                    summary["findings"] = [{"kind": "host", "protocol": "tcp", "port": i, "bind": "0.0.0.0",
                                                "current": True, "finding": "missing"} for i in range(1, 25)]
                summary["tracking_partial"] = loss == "saturation"
                self.view.write_text(json.dumps(view))
                self.assertFalse(shadow.assess(self.view, state, None, self.now + 30)["reviews"])
                self.snapshot(self.now + 60)
                self.assertFalse(shadow.assess(self.view, state, None, self.now + 60)["reviews"])

    def test_only_new_current_confirmed_evidence_is_reviewed(self):
        self.snapshot(self.now, current=False)
        self.assertEqual(shadow.assess(self.view, self.state, None, self.now)["reviews"], {})
        self.snapshot(self.now + 30)
        reviews = shadow.assess(self.view, self.state, None, self.now + 30)["reviews"]
        self.assertEqual(len(reviews), 1)
        self.assertEqual(next(iter(reviews.values()))["target"]["port"], 5173)
        self.snapshot(self.now + 60)
        self.assertEqual(shadow.assess(self.view, self.state, None, self.now + 60)["reviews"], {})
        self.snapshot(self.now + 90, has_finding=False)
        self.assertEqual(shadow.assess(self.view, self.state, None, self.now + 90)["reviews"], {})
        self.snapshot(self.now + 120)
        self.assertEqual(shadow.assess(self.view, self.state, None, self.now + 120)["reviews"], reviews)

    def test_unavailable_view_is_reported_once_and_model_is_never_called(self):
        with patch.object(shadow, "model_decision") as model:
            first = shadow.assess(self.view, self.state, self.directory / "model.sock", self.now)
            second = shadow.assess(self.view, self.state, self.directory / "model.sock", self.now + 30)
        self.assertEqual(first["view"], "unavailable")
        self.assertTrue(first["changed"])
        self.assertFalse(second["changed"])
        model.assert_not_called()

    def test_lost_approval_gets_one_retry_and_scheduled_approval_stays_consumed(self):
        for admitted in (False, True):
            state = self.directory / str(admitted)
            def assess(now, hashes, state=state):
                self.snapshot(now)
                self.view.write_text(json.dumps(dict(json.loads(self.view.read_text()), admissions=hashes)))
                candidates, _ = shadow.eligible(shadow.mcp.read_view(self.view), now)
                return shadow.assess(self.view, state, None, now, grants=candidates)
            first = assess(self.now, [])
            hashes = [shadow.hashlib.sha256(first["approval_id"].encode()).hexdigest()] if admitted else []
            retry = assess(self.now + 901, hashes)
            self.assertEqual("approval" in retry, not admitted)
            self.assertNotIn("approval", assess(self.now + 1802, []))

    def test_model_failure_leaves_evidence_pending_and_backs_off(self):
        self.snapshot(self.now)
        backend = self.directory / "model.sock"
        with patch.object(shadow, "model_decision", side_effect=TimeoutError) as model:
            first = shadow.assess(self.view, self.state, backend, self.now)
            second = shadow.assess(self.view, self.state, backend, self.now + 30)
        self.assertEqual(first["model"], "unavailable")
        self.assertEqual(second["reviews"], {})
        model.assert_called_once()

    def test_local_model_is_bounded_to_supplied_evidence(self):
        self.snapshot(self.now)
        candidates, _ = shadow.eligible(shadow.mcp.read_view(self.view), self.now)
        evidence_id = next(iter(candidates))
        path = self.directory / "model.sock"
        with socket.socket(socket.AF_UNIX) as server, ThreadPoolExecutor(max_workers=1) as pool:
            server.bind(str(path))
            server.listen()
            server.settimeout(4)
            self.assertEqual(path.stat().st_uid, os.geteuid())

            def respond(evidence):
                client, _ = server.accept()
                with client:
                    request = engine.receive(client, time.monotonic() + 2)
                    self.assertEqual(request, {"mode": "shadow", "evidence": candidates})
                    engine.send(client, {"recommendation": "hold_port", "reason": "Unexpected new binding",
                                         "evidence": [evidence]}, time.monotonic() + 2)

            legitimate = pool.submit(respond, evidence_id)
            self.assertEqual(shadow.model_decision(path, candidates)["evidence"], [evidence_id])
            legitimate.result(timeout=3)
            unknown = pool.submit(respond, "f" * 64)
            with self.assertRaisesRegex(ValueError, "supplied evidence"):
                shadow.model_decision(path, candidates)
            unknown.result(timeout=3)

    @unittest.skipUnless(find_spec("cryptography"), "requires cryptography")
    def test_autonomous_signer_only_emits_a_signed_bounded_standing_grant_once(self):
        grants_path = self.directory / "grants.json"
        key_path = self.directory / "signer"
        public = sec.common.generate_vote_key(key_path)
        approval_path = self.directory / "approval.json"
        grants = [{"probe": "pilot", "target": "development", "revision": "b" * 64,
                   "desired_revision": "a" * 64, "seconds": 60,
                   "binding": {"kind": "host", "protocol": "tcp", "port": 5173, "bind": "0.0.0.0"}}]
        grants_path.write_text(json.dumps(grants))
        grants_path.chmod(0o600)
        args = SimpleNamespace(view=self.view, state=self.state, grants=grants_path, key=key_path,
                               output=approval_path, model_socket=None)
        self.snapshot(self.now, current=False)
        with patch.object(time, "time", return_value=self.now), contextlib.redirect_stdout(io.StringIO()):
            sec.watchdog_auto_sign(args)
        self.assertFalse(approval_path.exists())
        self.snapshot(self.now + 30)
        with patch.object(time, "time", return_value=self.now + 30), contextlib.redirect_stdout(io.StringIO()):
            sec.watchdog_auto_sign(args)
        request = sec.watchdog_response.read_approval(approval_path)
        self.assertEqual((request["target"], request["revision"], request["expires_at"]),
                         ("development", "b" * 64, self.now + 90))
        grant = SimpleNamespace(remote={"probe": "pilot", "key": public, "targets": ["development"]})
        self.assertEqual(sec.watchdog_response.verify_action(grant, request, self.now + 30), request)
        approval_path.unlink()
        self.snapshot(self.now + 930)
        with patch.object(time, "time", return_value=self.now + 930), contextlib.redirect_stdout(io.StringIO()):
            sec.watchdog_auto_sign(args)
        self.assertFalse(approval_path.exists())

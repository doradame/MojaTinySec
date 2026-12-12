import json
import os
import socket
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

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

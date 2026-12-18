import io
import json
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mojatinysec as sec
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
import mojatinysec_mcp as mcp


class WatchdogMCPTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.view = self.directory / "view.json"
        self.now = 1800000000
        self.snapshot = {
            "observed_at": self.now - 4, "desired_revision": "a" * 64, "state": "drift", "confirmed": 1,
            "tracking_partial": False, "sources": {"host_ipv4": "complete", "host_ipv6": "partial", "docker": "disabled"},
            "findings": [{"finding": "unexpected", "current": True, "kind": "host", "protocol": "tcp", "port": 5173, "bind": "0.0.0.0"}],
        }

    def test_external_stdio_only_exposes_typed_reads(self):
        state = self.directory / "fleet.sqlite"
        _ = hub.initialize(state, "https://fleet.example.test", 2, 60, 120)
        inv = hub.create_invite(state, "pilot", self.now - 10)
        _, invite = fleet.decode_invite(inv)
        token = secrets.token_urlsafe(32)
        hub.redeem(state, invite, token, self.now - 9)
        policy = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None, "watchdog": self.snapshot}
        hub.sync(state, token, policy, self.now)
        hub.export_exposure_view(state, self.view)
        contents = self.view.read_text()
        self.assertNotIn(token, contents)
        self.assertNotIn(fleet.hash_token(token), contents)
        self.assertEqual(self.view.stat().st_mode & 0o777, 0o640)
        requests = [
            {"id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"method": "notifications/initialized"},
            {"id": 1, "method": "tools/list"},
            {"id": 2, "method": "tools/call", "params": {"name": "get_probe_state", "arguments": {"probe": "pilot"}}},
            {"id": 3, "method": "tools/call", "params": {"name": "shell", "arguments": {}}},
        ]
        content = "".join(json.dumps(dict(item, jsonrpc="2.0")) + "\n" for item in requests)
        result = subprocess.run([sys.executable, sec.__file__, "watchdog-mcp", "--view", str(self.view)],
                                input=content, capture_output=True, text=True, timeout=5, check=True)
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([item["id"] for item in replies], [0, 1, 2, 3])
        self.assertEqual({tool["name"] for tool in replies[1]["result"]["tools"]}, {"fleet_status", "get_probe_state"})
        self.assertEqual(replies[2]["result"]["structuredContent"]["summary"]["findings"], self.snapshot["findings"])
        self.assertTrue(replies[3]["result"]["isError"])

    def test_stale_view_does_not_report_connectivity_as_fresh(self):
        row = {"probe": "pilot", "last_sync": self.now, "summary": self.snapshot}
        self.view.write_text(json.dumps({"exported_at": self.now - 181, "probes": [row]}))
        self.view.chmod(0o640)
        result = mcp.query("fleet_status", {}, self.view, self.now)
        self.assertFalse(result["view_fresh"])
        self.assertEqual(result["probes"][0]["connection"], "unknown")
        self.assertEqual(result["probes"][0]["exposure"], "unknown")

    def test_export_refuses_to_replace_unrelated_file(self):
        self.view.write_text('{"keep":"policy"}')
        self.view.chmod(0o640)
        with self.assertRaisesRegex(ValueError, "exposure view"):
            hub.export_exposure_view(self.directory / "fleet.sqlite", self.view)
        self.assertEqual(self.view.read_text(), '{"keep":"policy"}')

    def test_mcp_rejects_an_oversize_frame_without_dispatch(self):
        output = io.StringIO()
        with patch.object(mcp, "MAX_FRAME", 16):
            self.assertEqual(mcp.serve(self.view, io.BytesIO(b"x" * 128 + b"\n"), output, "test"), 1)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"], -32700)

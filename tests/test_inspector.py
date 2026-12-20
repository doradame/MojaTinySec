import base64
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import Mock, patch
from urllib.parse import urlencode

import mojatinysec as sec
import mojatinysec_console as console
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
import mojatinysec_inspector as client


class InspectorTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.sock = self.root / "agent.sock"
        self.key = self.root / "credential"
        self.key.write_text(secrets.token_urlsafe(32))
        self.key.chmod(0o600)
        self.origin = "https://demo.example.org:8443"
        self.client = client.Client(str(self.sock), self.key, self.origin, trusted=True)
        self.now = int(time.time())
        self.case = "a"*24
        self.options = {"lang": "it", "view": "inspector", "probe": "demo", "case": self.case}

    def test_optional_private_service_and_bad_arguments(self):
        self.assertIn("non disponibile", self.client.panel("alice", self.options, self.now))
        for bad in ("/?case=" + self.case, "/?view=inspector&case=1&probe=a", "/?view=inspector&case=" + self.case,
                    "/?view=inspector&severity=other", "/?view=inspector&status=invalid"):
            with self.assertRaises(ValueError):
                console.query(bad, "")
        with patch.object(self.client, "call", return_value={"case": self.case, "probe": "different"}):
            self.assertIn("non disponibile", self.client.panel("alice", self.options, self.now))

    def test_client_never_injects_content_or_submits_unsigned_actions(self):
        detail = {"probe": "demo", "case": self.case, "write": True, "coverage": {"state": "fresh"},
                  "observation": {"binding": {"source": "docker", "kind": "docker", "port": 80, "bind": "::",
                                              "protocol": "tcp", "finding": "unexpected"},
                                  "state": "confirmed", "latest": {"sampled": self.now, "total": 1, "shown": 1,
                                                                  "sources": {"docker": "complete"}}},
                  "timeline": [], "conversation": [{"kind": "message", "payload": {"text": "<script>"},
                      "status": "done", "due": self.now, "result": {"state": "confirmed", "answer": "<img>", "evidence": 1}}]}
        with patch.object(self.client, "call", return_value=detail):
            result = self.client.panel("alice", self.options, self.now)
        self.assertIn("&lt;script&gt;", result)
        self.assertIn("&lt;img&gt;", result)
        self.assertNotIn("<script>", result)
        body = self.form(result, "messages")
        with self.assertRaises(ValueError):
            self.client.submit(None, "mallory", urlencode(body), self.now)
        with self.assertRaises(ValueError):
            self.client.submit(None, "alice", urlencode(body), self.now + 601)
        self.client.trusted = False
        with patch.object(self.client, "call", return_value=detail):
            self.assertNotIn("/admin/inspector", self.client.panel("alice", self.options, self.now))

    def test_signed_inputs_and_idempotent_replays(self):
        server = Mock()
        self.client.call = Mock()

        def submit(kind="messages", lang="it", key="c"*32, **kwargs):
            fields = {"probe": "demo", "case": self.case, "lang": lang, "key": key, "kind": kind,
                      "job": "d"*24 if kind == "cancel" else "", "expires": str(self.now+600)}
            fields["sig"] = console.Actions.signature(self.client.key, "alice", fields)
            return self.client.submit(server, "alice", urlencode(fields | kwargs), self.now)

        for text in ("", " ", "a"*601, "test\nagent", "Check again in 10081 minutes", "Ricontrolla tra 0 minuti"):
            with self.assertRaises(ValueError):
                submit(text=text)
        for minutes in ("0", "10081", "1.5", "-1", "9"*600):
            with self.assertRaises(ValueError):
                submit("reviews", minutes=minutes)
        with self.assertRaises(ValueError):
            submit(lang="fr", text="test")
        self.client.call.assert_not_called()
        self.assertEqual(submit(text="test"), submit(text="test"))
        with self.assertRaises(ValueError):
            submit(text="changed")
        self.client.call.assert_called_once()
        server.emit.assert_called_once()
        submit("reviews", key="b"*32, minutes="10080")
        self.assertEqual(self.client.call.call_args.args[3]["seconds"], 604800)
        self.client.call.side_effect = [OSError, {}]
        with self.assertRaises(OSError):
            submit("cancel", key="e"*32)
        self.assertEqual(submit("cancel", key="e"*32), submit("cancel", key="e"*32))
        self.assertEqual(server.emit.call_count, 3)

    @staticmethod
    def form(page, kind):
        for text in re.findall(r'<form class=action.*?</form>', page):
            fields = dict(re.findall('name="([^"]*)" value="([^"]*)"', text))
            if fields.get("kind") == kind:
                return fields
        raise AssertionError("missing form " + kind)

    @unittest.skipUnless(os.getenv("MOJAAGENT_DIR"), "set MOJAAGENT_DIR to the local MojaAgent checkout")
    def test_real_private_agent_with_mcp_and_dashboard(self):
        state = self.root / "fleet.sqlite"
        password = hub.initialize(state, self.origin, 2, 600, 900)
        _, invite = fleet.decode_invite(hub.create_invite(state, "demo", self.now))
        token = secrets.token_urlsafe(32)
        hub.redeem(state, invite, token, self.now)
        summary = {"observed_at": self.now, "desired_revision": "a"*64, "state": "drift", "confirmed": 1,
                   "tracking_partial": False, "sources": {"host_ipv4": "complete", "host_ipv6": "complete",
                                                         "docker": "disabled"},
                   "findings": [{"finding": "unexpected", "current": True, "kind": "host", "protocol": "tcp",
                                 "port": 5173, "bind": "0.0.0.0"}]}
        hub.sync(state, token, {"mode": "observe", "signals": [], "applied": 0, "feed_version": None,
                                  "watchdog": summary}, self.now)
        view = self.root / "view"
        hub.export_exposure_view(state, view)
        cfg = self.root / "agent.json"
        cfg.write_text(json.dumps({"socket": str(self.sock), "credential": str(self.key), "scope": "demo",
                                  "state": str(self.root / "cases"), "probes": ["demo"], "investigations": True,
                                  "actors": {"alice": {"probes": ["demo"], "write": True, "configure": True},
                                             "reader": {"probes": ["demo"]},
                                             "basic-reader": {"probes": ["demo"], "write": True}},
                                  "mcp": [sys.executable, "-B", sec.__file__, "watchdog-mcp", "--view", str(view)]}))
        proc = subprocess.Popen([sys.executable, "-B", "-m", "mojaagent", "serve", "--config", str(cfg)],
                                cwd=os.environ["MOJAAGENT_DIR"])
        self.addCleanup(proc.wait, 6)
        self.addCleanup(proc.terminate)
        with patch.dict(os.environ, FLEET_INSPECTOR_SOCKET=str(self.sock), FLEET_INSPECTOR_CREDENTIAL=str(self.key),
                        FLEET_INTEGRATION_ADMINS="alice,reader"):
            server = hub.Coordinator(0, state, dashboard_auth="authelia", trusted_edge_peer=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .025})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)

        def fetch(path, actor="alice", form=None, origin=self.origin):
            c = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                c.request("GET" if form is None else "POST", path, None if form is None else urlencode(form),
                          {fleet.EDGE_PEER_HEADER: "192.0.2.1", fleet.ADMIN_PROXY_HEADER: actor, "Origin": origin,
                           "Content-Type": "application/x-www-form-urlencoded"})
                r = c.getresponse()
                return r.status, r.read().decode()
            finally:
                c.close()

        for _ in range(60):
            self.assertIsNone(proc.poll())
            page = fetch("/?view=inspector&probe=demo")[1]
            found = re.search("case=([a-f0-9]{24})", page)
            if found:
                break
            time.sleep(.1)
        self.assertTrue(found)
        url = "/?view=inspector&lang=it&probe=demo&case=" + found[1]
        html = fetch(url)[1]
        self.assertIn("tcp/5173", html)
        self.assertNotIn("Chiedi a Inspector", fetch(url, "reader")[1])
        main = fetch("/?lang=it")[1]
        self.assertIn("Rapporto del mattino", main)
        self.assertIn("Chiedi a Inspector", main)
        self.assertNotIn("Chiedi a Inspector", fetch("/?lang=it", "reader")[1])
        message = dict(self.form(main, "messages"), text="Quali evidenze abbiamo?")
        path = "/admin/inspector"
        self.assertEqual(fetch(path, "reader", message)[0], 403)
        self.assertEqual(fetch(path, form=message, origin="null")[0], 403)
        self.assertEqual(fetch(path, form=message)[0], 303)
        self.assertEqual(fetch(path, form=message)[0], 303)
        review = dict(self.form(html, "messages"), text="Ricontrolla tra 10 minuti")
        self.assertEqual(fetch(path, form=review)[0], 303)
        html = fetch(url)[1]
        self.assertEqual(html.count(message["text"]), 1)
        self.assertIn(review["text"], html)
        self.assertIn("evidence-", html)
        self.assertIn("Indagine", html)
        self.assertIn("Next automatic check", fetch(url.replace("lang=it", "lang=en"))[1])
        self.assertNotIn("Valutazione privata", fetch(url, "reader")[1])
        feedback = dict(self.form(html, "feedback"), decision="expected", text="<b>private</b>", at="")
        self.assertEqual(fetch(path, "reader", feedback)[0], 403)
        self.assertEqual(fetch(path, form=feedback, origin="null")[0], 403)
        self.assertEqual(fetch(path, form=feedback)[0], 303)
        self.assertEqual(fetch(path, form=feedback)[0], 303)
        self.assertEqual(fetch(path, form=dict(feedback, decision="watch"))[0], 403)
        personal = fetch(url)[1]
        self.assertIn("&lt;b&gt;private&lt;/b&gt;", personal)
        self.assertNotIn("<b>private</b>", personal)
        self.assertNotIn("private&lt;", fetch(url, "reader")[1])
        self.assertIn("In silenzio · 1", fetch("/?lang=it")[1])
        self.assertIn("In silenzio · 0", fetch("/?lang=it", "reader")[1])
        forget = dict(self.form(personal, "feedback"), decision="forget", text="", at="")
        self.assertEqual(fetch(path, form=forget)[0], 303)
        self.assertNotIn("private&lt;", fetch(url)[1])
        if os.getenv("MTS_INSPECTOR_SCREEN"):
            for _ in range(40):
                html = fetch(url)[1]
                if "Evidenza registrata" in html:
                    break
                time.sleep(.1)
            Path(os.environ["MTS_INSPECTOR_SCREEN"]).write_text(html)
        with patch.dict(os.environ, FLEET_INSPECTOR_SOCKET=str(self.sock), FLEET_INSPECTOR_CREDENTIAL=str(self.key)):
            basic = hub.Coordinator(0, state, dashboard_auth="basic")
        basic_thread = Thread(target=basic.serve_forever, kwargs={"poll_interval": .025})
        basic_thread.start()
        self.addCleanup(basic.server_close)
        self.addCleanup(basic_thread.join, 3)
        self.addCleanup(basic.shutdown)
        settings = "/?view=integrations&lang=en"
        self.assertIn("Check agent version", fetch(settings, "reader")[1])
        ui = fetch(settings)[1]
        self.assertIn("Save MojaAgent settings", ui)
        self.assertIn('name="investigations" value="1" checked', ui)
        agent_form = next(form for form in re.findall(r'<form [^>]+>.*?</form>', ui, re.S)
                          if 'name="action" value="agent"' in form)
        fields = dict(re.findall('type=hidden name="([^"]*)" value="([^"]*)"', agent_form))
        self.assertIn("settings saved", fetch("/admin/integrations", form=fields)[1])
        self.assertNotIn('name="investigations" value="1" checked', fetch(settings)[1])
        self.assertEqual(fetch("/admin/integrations", form=fields)[0], 403)
        auth = "Basic "+base64.b64encode(f"admin:{password}".encode()).decode()
        c = HTTPConnection("127.0.0.1", basic.server_port, timeout=4)
        try:
            c.request("GET", url, headers={"Authorization": auth, fleet.ADMIN_PROXY_HEADER: "alice"})
            reply = c.getresponse()
            self.assertEqual(reply.status, 200)
            readonly = reply.read().decode()
            self.assertIn("tcp/5173", readonly)
            self.assertNotIn(message["text"], readonly)
            self.assertNotIn("/admin/inspector", readonly)
        finally:
            c.close()
        self.assertEqual(fetch(path, form=self.form(html, "cancel"))[0], 303)
        self.assertNotIn("Annulla verifica", fetch(url)[1])
        proc.terminate()
        proc.wait(timeout=6)
        status, html = fetch("/")
        self.assertEqual(status, 200)
        self.assertIn("Inspector unavailable", html)
        self.assertIn("Fleet Guard", html)

import html
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from html.parser import HTMLParser
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode

import mojatinysec as sec
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
from mojatinysec_egress import baseline, evidence, wire


class Model(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        props = request["response_format"]["schema"]["properties"]
        output = ({"reference": "1", "check": "verify_peer"} if "check" in props else
                  {k: {"choice": "expected", "reason": "role_match"} for k in props})
        response = json.dumps({"choices": [{"message": {"content": json.dumps(output)}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


class EgressDeskTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = int(time.time())
        self.state = self.root / "fleet.sqlite"
        self.origin = "https://test.example.org:8443"
        hub.initialize(self.state, self.origin, 2, 600, 900)
        _, invite = fleet.decode_invite(hub.create_invite(self.state, "demo", self.now))
        self.credential = secrets.token_urlsafe(32)
        hub.redeem(self.state, invite, self.credential, self.now)
        self.key = self.root / "credential"
        self.key.write_text(secrets.token_urlsafe(32))
        self.key.chmod(0o600)
        self.view = self.root / "view"
        hub.export_exposure_view(self.state, self.view)
        self.sock = self.root / "agent.sock"
        prefix = self.root / "prefix"
        prefix.write_text(json.dumps({"source": "fixture", "version": "1", "expires": self.now+86400,
                                      "networks": [["192.0.2.0/24", "IT", 64500, "unlisted"],
                                                   ["198.51.100.0/24", "CA", 64501, "flagged"]]}))
        with patch.dict(os.environ, FLEET_INSPECTOR_SOCKET=str(self.sock), FLEET_INSPECTOR_CREDENTIAL=str(self.key),
                        FLEET_EGRESS="1", FLEET_EGRESS_DIR=str(self.root), FLEET_EGRESS_DATA=str(prefix),
                        FLEET_DASHBOARD_OPERATORS="alice,bob", FLEET_EGRESS_VIEWERS=json.dumps(
                            {"alice": ["demo"], "bob": ["demo"], "reader": ["demo"], "other": ["unrelated"]})):
            self.server = hub.Coordinator(0, self.state, dashboard_auth="authelia", trusted_edge_peer=True)
        self.serve(self.server)
        self.desk = self.server.desk
        self.store = self.server.egress
        self.url = "/?view=egress&lang=it&probe=demo&days=7"

    def serve(self, server):
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .025})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)

    def fetch(self, url=None, actor="alice", form=None, origin=None):
        c = HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)
        try:
            c.request("GET" if form is None else "POST", "/admin/egress" if form else (url or self.url),
                      None if form is None else urlencode(form),
                      {fleet.EDGE_PEER_HEADER: "192.0.2.1", fleet.ADMIN_PROXY_HEADER: actor, "Origin": origin or self.origin,
                       "Content-Type": "application/x-www-form-urlencoded"})
            response = c.getresponse()
            self.response_headers = response.headers
            return response.status, response.read().decode()
        finally:
            c.close()

    @staticmethod
    def form(page, action):
        for form in re.findall(r'<form class=out-inputs method=post.*?</form>', page, re.S):
            fields = {k: html.unescape(v) for k, v in re.findall(r'type=hidden name="([^"]*)" value="([^"]*)"', form)}
            if fields.get("action") == action:
                return fields
        raise AssertionError("no form "+action)

    def sample(self, end, ports=(443, 8443)):
        rows = [["shop.service", "a"*16, "unit", "tcp", "192.0.2.1" if port == 443 else "198.51.100.3", port,
                 "internet", end-40, end-38, 2] for port in ports]
        return wire.split(rows, end-60, end, {})[0]

    def test_outbound_panel_parses_as_html(self):
        class Panel(HTMLParser):
            def __init__(self):
                super().__init__()
                self.classes = set()

            def handle_starttag(self, tag, attrs):
                self.classes.update(dict(attrs).get("class", "").split())

        for url in ("/?view=egress&lang=en", self.url):
            with self.subTest(url=url):
                status, page = self.fetch(url)
                self.assertEqual(status, 200)
                parser = Panel()
                parser.feed(page)
                parser.close()
                self.assertIn("out-panel", parser.classes)
                self.assertIn("out-search", parser.classes)

    def test_outbound_context_requires_independent_scope_and_active_probe(self):
        panel = self.server.inspector.outbound
        self.assertTrue(self.store.accept("demo", self.sample(self.now-50), self.now))
        stamp = self.now-60
        self.assertEqual(panel("other", "demo", stamp, self.now, True), "")
        text = panel("reader", "demo", stamp, self.now, True)
        self.assertIn("Avvisi in uscita", text)
        self.assertIn("Rete segnalata", text)
        self.assertIn("198.51.100.3", text)
        self.assertIn("incompleta", text)
        self.assertNotIn("198.51.100.3", panel("alice", "demo", stamp-1800, self.now, False))
        self.assertIn("Flagged network", panel("alice", "demo", stamp, self.now, False))
        with patch.object(self.store, "db", side_effect=OSError):
            self.assertIn("unavailable", panel("alice", "demo", stamp, self.now, False))
        with hub.database(self.state) as db:
            db.execute("UPDATE probes SET revoked=1 WHERE name='demo'")
        self.assertEqual(panel("alice", "demo", stamp, self.now, False), "")

    def test_study_cycle_is_scoped_signed_idempotent_and_bilingual(self):
        with self.store.db() as db:
            plan = baseline.learn(db, "demo", "alice", self.now-1800, 7, "UTC", "shop", [], [], "")
        page = self.fetch()[1]
        self.assertIn("Maturità della baseline", page)
        self.assertIn("Baseline maturity", self.fetch(self.url.replace("lang=it", "lang=en"))[1])
        self.assertNotIn('name="action" value="cycle"', self.fetch(actor="reader")[1])
        form = dict(self.form(page, "cycle"), cycle="backup", applicability="observed",
                    observed=time.strftime("%Y-%m-%dT%H:%M", time.gmtime(self.now-900)), reason="<b>verified</b>")
        for invalid in [{"observed": ""}, {"observed": "9999-12-01T10:00"}, {"reason": " "},
                        {"cycle": "other"}, {"applicability": "na"}, {"observed": "2020-04-04T00:00"}]:
            self.assertEqual(self.fetch(form={**form, **invalid})[0], 403)
        self.assertEqual(self.fetch(form=form, actor="reader")[0], 403)
        for _ in range(2):
            self.assertEqual(self.fetch(form=form)[0], 303)
        self.assertEqual(self.fetch(form=dict(form, reason="changed"))[0], 403)
        page = self.fetch()[1]
        self.assertIn("Copertura assente", page)
        self.assertIn("&lt;b&gt;verified&lt;/b&gt;", page)
        skip = dict(self.form(page, "cycle"), cycle="deploy", applicability="na", reason="No deploys")
        self.assertEqual(self.fetch(form=skip)[0], 303)
        self.assertIn("Non pertinente", self.fetch(actor="reader")[1])
        old = dict(self.form(self.fetch()[1], "cycle"), cycle="update", applicability="na", reason="unused")
        with self.store.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM study_cycles").fetchone()[0], 2)
            baseline.learn(db, "demo", "alice", self.now, 14, "UTC", "shop", [], [], plan)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM study_cycles").fetchone()[0], 0)
        self.assertEqual(self.fetch(form=old)[0], 403)

    def test_process_filter_directional_map_and_current_resolver(self):
        batch = self.sample(self.now-50)
        batch.update(v=2, incoming={"CA": 9})
        batch["rows"][0].append("codex")
        batch["rows"][1][1] = "b"*16
        for _ in range(2):
            self.assertTrue(self.store.accept("demo", batch, self.now))
        self.desk.resolver.matches = {"192.0.2.1": [("example.org", self.now-40), ("old.example.org", self.now-700)]}
        with patch.dict(os.environ, FLEET_EGRESS_COUNTRIES='{"demo":"FR"}'):
            status, page = self.fetch(self.url+"&process=codex")
            self.assertEqual(status, 200)
            self.assertIn("codex", page)
            self.assertIn("example.org", page)
            self.assertNotIn("old.example.org", page)
            self.assertNotIn('id="traffic-map"', page)
            self.assertNotIn("Ingressi", page)
            self.assertNotIn("script-src", self.response_headers["Content-Security-Policy"])
            self.assertNotIn("198.51.100.3", page)
            self.assertNotIn("example.org", self.fetch(actor="other")[1])
            self.assertEqual(self.fetch(self.url+"&process=%2Fetc")[0], 404)

    def test_traffic_map_on_overview_is_scoped_and_scripts_are_hash_bound(self):
        from mojatinysec_console import REFRESH_HASH
        from mojatinysec_egress.routes import script_hash

        # Avoid crossing the boundary of the server's UTC hour buckets.
        stamp = self.now - 120
        batch = self.sample(stamp)
        batch.update(v=2, incoming={"CA": 9})
        self.assertTrue(self.store.accept("demo", batch, self.now))
        self.assertTrue(self.store.accept("unrelated", batch, self.now))
        with patch.dict(os.environ, FLEET_EGRESS_COUNTRIES='{"demo":"FR","unrelated":"US"}'):
            status, page = self.fetch("/?view=all&lang=it&refresh=30")
            self.assertEqual(status, 200)
            policy = self.response_headers["Content-Security-Policy"]
            for digest in (script_hash(), REFRESH_HASH):
                self.assertIn("'sha256-"+digest+"'", policy)
            self.assertNotIn("script-src 'unsafe-inline'", policy)
            self.assertIn("Mappa degli endpoint", page)
            self.assertIn('id="flow-search"', page)
            payload = json.loads(html.unescape(re.search('data-traffic="([^"]+)"', page)[1]))
            self.assertEqual(payload["probes"], {"demo": "FR"})
            self.assertIn("connect-src 'self'", policy)
            self.assertIn('id="timeline"', page)
            self.assertIn('id="op-top"', page)
            self.assertIn('id="room"', page)
            self.assertEqual(set(payload["activity"]["latest"]), {"demo"})
            self.assertEqual({row[0] for row in payload["activity"]["hours"]}, {"demo"})
            self.assertEqual({row[0] for row in payload["activity"]["minutes"]}, {"demo"})
            hour = stamp//3600*3600-3600
            status, earlier = self.fetch(f"/?view=all&span={hour}-{hour}")
            self.assertEqual(status, 200)
            subset = json.loads(html.unescape(re.search('data-traffic="([^"]+)"', earlier)[1]))
            self.assertEqual(subset["span"], [hour, hour])
            self.assertFalse(subset["legacy"])
            self.assertEqual(subset["activity"]["minutes"], payload["activity"]["minutes"])
            for bad in ("span=1-3", "span=3600-0", "span=0-604800", "span=0-0&view=history", "span=0-0&export=json"):
                self.assertEqual(self.fetch("/?"+bad)[0], 404)
            self.assertCountEqual(payload["legacy"], [["demo", "CA", 9]])
            self.assertCountEqual([row[:6] for row in payload["rows"]],
                                  [["demo", "out", "192.0.2.1", "tcp", 443, 2],
                                   ["demo", "out", "198.51.100.3", "tcp", 8443, 2]])
            self.assertFalse(payload["hubs"])
            self.assertIn("IP Geolocation by DB-IP", page)
            self.assertNotIn('id="traffic-map"', self.fetch("/?view=all", actor="other")[1])
            self.assertNotIn("script-src", self.response_headers["Content-Security-Policy"])
            self.assertNotIn('id="traffic-map"', self.fetch("/?view=events")[1])

    def test_map_reserves_space_for_rare_directions(self):
        from mojatinysec_egress.routes import limit_routes

        for rare, busy in (("in", "out"), ("out", "in")):
            quiet = ["probe", rare, "192.0.2.1", "tcp", 80, 1]
            rows = [["probe", busy, "192.0.2.2", "tcp", n, n] for n in range(20, 1, -1)]
            result = limit_routes(rows + [quiet], 10)
            self.assertEqual(len(result), 10)
            self.assertIn(quiet, result)
            self.assertIn(rows[0], result)
            self.assertNotIn(rows[-1], result)

    def test_map_scopes_peers_by_probe_and_keeps_ports_distinct(self):
        batch = self.sample(self.now-90, ports=(443, 8443))
        batch["rows"][1][4] = "192.0.2.1"
        batch.update(v=2, incoming={"FR": 4}, sources=[["8.8.8.8", "udp", 123, "FR", 3]])
        self.assertTrue(self.store.accept("demo", batch, self.now))
        batch["sources"][0][0] = "9.9.9.9"
        self.assertTrue(self.store.accept("unrelated", batch, self.now))
        page = self.fetch("/?view=all&lang=en")[1]
        data = json.loads(html.unescape(re.search('data-traffic="([^"]+)"', page)[1]))
        self.assertEqual(len(data["rows"]), 3)
        self.assertEqual(data["legacy"], [["demo", "FR", 1]])
        self.assertEqual(set(data["anchors"]), {"FR"})
        self.assertEqual(len(data["anchors"]["FR"]), 2)
        self.assertIn('id="flow-aggregates"', page)
        self.assertIn(["demo", "in", "8.8.8.8", "udp", 123, 3], [r[:6] for r in data["rows"]])
        self.assertEqual(set(data["addresses"]), {"8.8.8.8", "192.0.2.1"})
        self.assertNotIn("9.9.9.9", page)

    def test_peer_poll_releases_fleet_writer_and_rechecks_enrollment(self):
        from mojatinysec_egress import blocks

        sync = blocks.sync
        released = []

        def revoke_during_poll(store, probe, receipt, now, identity, joined):
            with hub.database(self.state) as other:
                other.execute("PRAGMA busy_timeout=0")
                other.execute("BEGIN IMMEDIATE")
                other.execute("UPDATE probes SET revoked=? WHERE name='demo'", (self.now,))
            released.append(True)
            return sync(store, probe, receipt, now, identity, joined)

        client = HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)
        self.addCleanup(client.close)
        headers = {fleet.EDGE_PEER_HEADER: "192.0.2.1", "Authorization": "Bearer " + self.credential,
                   "Content-Type": "application/json"}
        with patch.object(blocks, "sync", side_effect=revoke_during_poll):
            client.request("POST", "/v1/sync", json.dumps({"peer_blocks": ""}), headers)
            self.assertEqual(client.getresponse().status, 403)
        self.assertEqual(released, [True])
        with self.store.db(write=False) as db:
            self.assertIsNone(blocks.epoch(db, "demo"))
            self.assertIsNone(db.execute("SELECT 1 FROM peer_receipts WHERE probe='demo'").fetchone())

    def test_scoped_peer_blocks_sync_retry_expiry_and_release(self):
        from mojatinysec_egress import blocks

        def poll(receipt, token):
            conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)
            try:
                conn.request("POST", "/v1/sync", json.dumps({"peer_blocks": receipt}),
                             {fleet.EDGE_PEER_HEADER: "192.0.2.1", "Authorization": "Bearer " + token, "Content-Type": "application/json"})
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()

        self.desk.block_admins = {"alice"}
        self.assertNotIn('value="block"', self.fetch()[1])
        self.assertEqual(poll("", secrets.token_urlsafe(32))[0], 403)
        self.assertEqual(poll("", self.credential)[1]["rules"], [])
        self.assertNotIn('value="block"', self.fetch(actor="bob")[1])
        form = dict(self.form(self.fetch()[1], "block"), direction="out", peer="IT",
                    duration="900", reason="test", confirm="yes")
        self.assertEqual(self.fetch(form=form, actor="bob")[0], 403)
        self.assertEqual(self.fetch(form=dict(form, peer="0.0.0.0/0"))[0], 403)
        status, preview = self.fetch(form=form)
        self.assertEqual(status, 200)
        self.assertIn("Conferma blocco", preview)
        self.assertEqual(poll("", self.credential)[1]["rules"], [])
        confirmed = self.form(preview, "confirm_block")
        with self.store.db() as db:
            db.execute("UPDATE peer_receipts SET seen=seen-180")
        self.assertEqual(self.fetch(form=confirmed)[0], 403)
        self.assertNotIn('value="block"', self.fetch()[1])
        self.assertEqual(poll("", self.credential)[1]["rules"], [])
        self.assertEqual(self.fetch(form=dict(confirmed, duration="0"))[0], 403)
        self.assertEqual(self.fetch(form=dict(confirmed, target=confirmed["target"].replace("IT", "FR")))[0], 403)
        self.desk.block_admins.clear()
        self.assertEqual(self.fetch(form=confirmed)[0], 403)
        self.desk.block_admins.add("alice")
        for _ in range(2):
            self.assertEqual(self.fetch(form=confirmed)[0], 303)
        rules = poll("", self.credential)[1]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0][1:3], ["out", "IT"])
        with self.store.db(write=False) as db:
            self.assertFalse(blocks.active(db, "demo", rules[0][3]))
        poll(wire.digest(rules), self.credential)
        page = self.fetch()[1]
        self.assertIn("Confermato dalla sonda", page)
        self.assertEqual(self.fetch(form=self.form(page, "unblock"))[0], 303)
        self.assertEqual(poll("", self.credential)[1]["rules"], [])

    def test_new_enrollment_drops_blocks_and_rejects_a_previous_confirmation(self):
        from mojatinysec_egress import blocks

        def poll(token):
            with hub.database(self.state) as db:
                row = db.execute("SELECT joined FROM probes WHERE name='demo'").fetchone()
            return blocks.sync(self.store, "demo", "", self.now, fleet.hash_token(fleet.hash_token(token)), row[0])

        self.desk.block_admins = {"alice"}
        poll(self.credential)
        def preview(peer):
            fields = dict(self.form(self.fetch()[1], "block"), direction="out", peer=peer,
                          duration="900", reason="reviewed", confirm="yes")
            return self.form(self.fetch(form=fields)[1], "confirm_block")
        old = preview("1.1.1.1")
        hub.revoke(self.state, "demo", self.now)
        _, invite = fleet.decode_invite(hub.create_invite(self.state, "demo", self.now))
        with self.assertRaises(hub.Denied):
            hub.redeem(self.state, invite, self.credential, self.now)
        new = secrets.token_urlsafe(32)
        hub.redeem(self.state, invite, new, self.now)
        self.assertEqual(self.fetch(form=old)[0], 403)
        self.assertFalse(poll(new)["rules"])
        self.assertEqual(self.fetch(form=old)[0], 403)
        self.assertFalse(self.desk.can_write("alice", "demo", block=True))
        self.assertNotIn("demo", self.desk.authorized("alice"))
        hub.revoke(self.state, "demo", self.now)
        _, invite = fleet.decode_invite(hub.create_invite(self.state, "demo", self.now))
        replacement = secrets.token_urlsafe(32)
        hub.redeem(self.state, invite, replacement, self.now)
        page = self.fetch()[1]
        self.assertNotIn('value="unblock"', page)
        self.assertNotIn('value="block"', page)
        self.assertFalse(poll(replacement)["rules"])

    def test_real_sync_egress_ack_is_independent_of_ingress(self):
        def sync(batch, token):
            conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)
            try:
                payload = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None, "egress": batch}
                conn.request("POST", "/v1/sync", json.dumps(payload),
                             {fleet.EDGE_PEER_HEADER: "192.0.2.1", "Authorization": "Bearer " + token, "Content-Type": "application/json"})
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()

        batch = self.sample(self.now-50)
        self.assertIn(sync(batch, secrets.token_urlsafe(32))[0], (401, 403))
        for _ in range(2):
            status, result = sync(batch, self.credential)
            self.assertEqual(status, 200)
            self.assertIn("egress-v1", result["coordinator"]["capabilities"])
            self.assertEqual(result["egress_ack"], wire.digest(batch))
            self.assertEqual(result["leases"], [])
        status, result = sync({"malformed": True}, self.credential)
        self.assertEqual(status, 200)
        self.assertNotIn("egress_ack", result)
        with self.store.db(write=False) as db:
            self.assertEqual(db.execute("SELECT SUM(count) FROM observations").fetchone()[0], 4)
        self.assertEqual(hub.dashboard_data(self.state, self.now)["signals"], [])

    def test_maintenance_and_safe_view_cleanup(self):
        from mojatinysec_egress.review import windows
        self.assertEqual(windows({"start0": "2027-01-01T00:00", "end0": "2027-01-01T00:30"}),
                         [[1798761600, 1798763400]])
        with self.assertRaises(ValueError):
            windows({"start0": "2027-01-01T00:00"})
        target = self.root / ("egress-"+"a"*64+".json")
        target.write_text("{}")
        other = self.root / ("egress-"+"b"*64+".json")
        other.symlink_to(target)
        evidence.cleanup(self.root, self.now+2000)
        self.assertFalse(target.exists())
        self.assertTrue(other.is_symlink())

    def test_map_scoping_filters_signatures_and_replay(self):
        self.store.receive("demo", self.sample(self.now-50), self.now)
        status, page = self.fetch()
        self.assertEqual(status, 200)
        self.assertIn("Impara questo server", page)
        self.assertNotIn("<svg", page)
        self.assertIn("Paesi di destinazione", page)
        self.assertIn("198.51.100.3", page)
        self.assertNotIn("198.51.100.3", self.fetch(actor="other")[1])
        self.assertNotIn("/admin/egress", self.fetch(actor="reader")[1])
        self.assertNotIn("198.51.100.3", self.fetch(self.url+"&country=IT")[1])
        self.assertEqual(self.fetch(self.url+"&country=IT&country=CA")[0], 404)
        form = dict(self.form(page, "learn"), role="<script>shop</script>", timezone="Europe/Rome", days="7")
        self.assertEqual(self.fetch(form=form, actor="bob")[0], 403)
        self.assertEqual(self.fetch(form=form, origin="null")[0], 403)
        self.assertEqual(self.fetch(form=form)[0], 303)
        self.assertEqual(self.fetch(form=form)[0], 303)
        self.assertEqual(self.fetch(form=dict(form, role="changed"))[0], 403)
        self.assertIn("&lt;script&gt;shop", self.fetch()[1])
        with self.store.db(write=False) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM reviews").fetchone()[0], 1)

    def test_immutable_mcp_pages_scope_and_expiry(self):
        self.store.receive("demo", self.sample(self.now-1, range(1, 21)), self.now)
        with self.store.db(write=False) as db:
            doc = evidence.snapshot(self.store, db, "demo", self.now-1000, self.now, {}, self.now, "ask")
        args = {"probe": "demo", "snapshot": evidence.publish(self.root, doc)}
        first = evidence.page(self.root, args, self.now)
        self.assertEqual(first["next"], 8)
        second = evidence.page(self.root, dict(args, offset=8), self.now)
        self.assertFalse({r["key"] for r in first["records"]} & {r["key"] for r in second["records"]})
        for mismatch in ({"probe": "other"}, {"offset": -1}, {"snapshot": "../view"}, {"query": "sql"}):
            with self.assertRaises(ValueError):
                evidence.page(self.root, args | mismatch, self.now)
        with self.assertRaises(ValueError):
            evidence.page(self.root, args, self.now+1801)

    def agent(self):
        port = os.getenv("MTS_LOCAL_MODEL_PORT")
        if not port:
            model = HTTPServer(("127.0.0.1", 0), Model)
            self.serve(model)
            port = model.server_port
        cfg = self.root / "agent.json"
        cfg.write_text(json.dumps({"socket": str(self.sock), "credential": str(self.key), "scope": "demo",
                                  "state": str(self.root / "cases"), "probes": ["demo"],
                                  "actors": {"alice": {"probes": ["demo"], "write": True}},
                                  "model": {"host": "127.0.0.1", "port": int(port), "model": "qwen", "tokens": 512},
                                  "mcp": [sys.executable, "-B", sec.__file__, "watchdog-mcp", "--view", str(self.view),
                                          "--egress-dir", str(self.root)]}))
        proc = subprocess.Popen([sys.executable, "-B", "-m", "mojaagent", "serve", "--config", str(cfg)],
                                cwd=os.environ["MOJAAGENT_DIR"])
        self.addCleanup(proc.wait, 6)
        self.addCleanup(proc.terminate)
        for _ in range(100):
            if self.sock.exists():
                return
            time.sleep(.025)
        self.fail("Inspector startup failed")

    def wait_result(self, mode):
        for _ in range(180):
            with self.store.db(write=False) as db:
                row = db.execute("SELECT * FROM reviews WHERE mode=? ORDER BY rowid DESC LIMIT 1", (mode,)).fetchone()
            if row["status"] != "pending":
                self.assertEqual(row["status"], "done")
                return json.loads(row["result"])[0]
            time.sleep(.25)
        self.fail("timeout waiting for Inspector")

    @unittest.skipUnless(os.getenv("MOJAAGENT_DIR"), "requires a MojaAgent checkout")
    def test_inspector_plan_human_decision_drift_question_and_restore(self):
        self.agent()
        start = self.now-7*86400-30
        with self.store.db() as db:
            baseline.learn(db, "demo", "alice", start, 7, "Europe/Rome", "Public shop service", [], [], "")
        self.store.receive("demo", self.sample(self.now-120, [443]), self.now)
        self.assertEqual(self.fetch(form=self.form(self.fetch()[1], "analyze"))[0], 303)
        result = self.wait_result("plan")
        self.assertEqual(result["items"][0]["choice"], "ask")
        alice = dict(self.form(self.fetch()[1], "decide"), decision="expected", reason="Verified shop API")
        bob = dict(self.form(self.fetch(actor="bob")[1], "decide"), decision="alert", reason="stale")
        self.assertEqual(self.fetch(form=alice)[0], 303)
        self.assertEqual(self.fetch(form=bob, actor="bob")[0], 403)
        self.store.receive("demo", self.sample(self.now-10, [8443]), self.now)
        page = self.fetch()[1]
        self.assertIn("Da valutare", page)
        if os.getenv("MTS_EGRESS_SCREEN"):
            Path(os.environ["MTS_EGRESS_SCREEN"]).write_text(self.fetch(self.url.replace("lang=it", "lang=en"))[1])
        question = dict(self.form(self.fetch(self.url+"&country=CA")[1], "ask"), question="What warrants review?")
        self.assertEqual(self.fetch(form=question)[0], 303)
        reply = self.wait_result("ask")
        self.assertEqual(reply["evidence"], wire.digest(["shop.service", "unit", "tcp", "198.51.100.3", 8443])[:24])
        self.assertNotIn("What warrants review?", self.fetch(actor="bob")[1])
        restore = dict(self.form(page, "restore"), revision="0", reason="Rollback test")
        self.assertEqual(self.fetch(form=restore)[0], 303)
        with self.store.db(write=False) as db:
            self.assertEqual(baseline.active(db, "demo"), (2, {}))

    @unittest.skipUnless(os.getenv("MOJAAGENT_DIR"), "requires a MojaAgent checkout")
    def test_name_profile_round_trip(self):
        from test_flow_names import NAME, SIX, batch, study

        self.agent()
        self.desk.name_viewers = {"alice"}
        self.desk.name_inspector = {"demo"}
        study(self.store, self.now-30)
        self.assertNotIn(NAME, self.fetch(actor="bob")[1])
        self.assertIn(NAME, self.fetch()[1])
        self.assertEqual(self.fetch(form=self.form(self.fetch()[1], "analyze_names"))[0], 303)
        result = self.wait_result("plan")
        self.assertEqual(result["profile"], "inspector/egress-v2")
        self.assertNotIn(NAME, json.dumps(result))
        self.assertEqual(result["items"][0]["choice"], "expected")
        form = dict(self.form(self.fetch()[1], "decide"), decision="expected", reason="Verified dependency")
        self.assertEqual(self.fetch(form=form)[0], 303)
        b = batch(int(time.time())+5, SIX)
        for _ in range(2):
            self.assertEqual(self.store.accept("demo", b, int(time.time())), wire.digest(b))
        self.assertNotIn(NAME, self.fetch(actor="bob")[1])
        with self.store.db() as db:
            self.assertEqual(dict(db.execute("SELECT status,sum(count) FROM connections WHERE revision=1 GROUP BY status")),
                             {"expected": 2, "review": 2, "unverified": 2})
        if os.getenv("MTS_NAME_SCREEN"):
            time.sleep(1.1)
            Path(os.environ["MTS_NAME_SCREEN"]).write_text(self.fetch(self.url.replace("days=7", "days=1"))[1])

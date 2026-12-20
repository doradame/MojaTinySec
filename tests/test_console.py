import json
import os
import re
import secrets
import tempfile
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import Mock, patch
from urllib.parse import urlencode

import mojatinysec_console as console
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet


class ConsoleTests(unittest.TestCase):
    def test_bounded_snapshot_preserves_unexpected_port_in_fleet_and_mcp(self):
        import mojatinysec_watchdog as watch

        desired = {watch.endpoint("host", "tcp", 8000+i, "0.0.0.0") for i in range(24)}
        seen = {watch.endpoint("host", "tcp", 5173, "0.0.0.0")}
        coverage = {"host_ipv4": "complete", "host_ipv6": "complete", "docker": "disabled"}
        snapshot = self.path.parent / "watchdog"
        for elapsed in (10, 70):
            report = watch.compare(desired, seen, coverage, self.now-70+elapsed)
            with patch.object(watch.time, "monotonic_ns", return_value=elapsed*watch.SECOND_NS):
                watch.record(self.path.parent / "state", desired, seen, report, snapshot=snapshot)
        summary = watch.read_summary(snapshot)
        hub.sync(self.path, self.nodes["alpha"], {"mode": "observe", "signals": [], "applied": 0,
                                                   "feed_version": None, "watchdog": summary}, self.now)
        self.serve()
        for lang, count in (("en", "25 confirmed · 24 shown"), ("it", "25 confermati · 24 visibili")):
            status, html = self.request("/?view=health&lang="+lang)
            self.assertEqual(status, 200)
            self.assertIn(count, html)
            self.assertIn("tcp/5173", html)
        view = hub.exposure_view(self.path, self.now)
        alpha = next(p for p in view["probes"] if p["probe"] == "alpha")
        self.assertEqual(alpha["summary"]["findings"][0]["port"], 5173)

    def test_empty_query_is_valid_without_relaxing_strict_parsing(self):
        for path in ("/", "/?"):
            self.assertEqual(console.query(path, "it-IT"), {"lang": "it"})
        with self.assertRaises(ValueError):
            console.query("/?view=health&", "en")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "db"
        self.origin = "https://fleet.example.org:8443"
        self.password = hub.initialize(self.path, self.origin, 2, 600, 900)
        self.now = int(time.time())
        self.ip = "8.8.8.8"
        self.audit = Mock()
        self.nodes = {}
        for name in ("alpha", "beta"):
            _, invite = fleet.decode_invite(hub.create_invite(self.path, name, self.now))
            token = secrets.token_urlsafe(32)
            self.nodes[name] = token
            hub.redeem(self.path, invite, token, self.now)
            event = {"ip": self.ip, "rule": "scanner", "stamp": self.now}
            hub.sync(self.path, token, {"mode": "observe", "signals": [event], "feed_version": None,
                                          "applied": 0}, self.now)

    def serve(self, operators="alice,bob"):
        with patch.dict(os.environ, FLEET_DASHBOARD_OPERATORS=operators):
            self.server = hub.Coordinator(0, self.path, dashboard_auth="authelia", trusted_edge_peer=True, emit=self.audit)
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": .025})
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.server.shutdown)

    def request(self, path="/", actor="alice", form=None, **headers):
        if actor:
            headers[fleet.ADMIN_PROXY_HEADER] = actor
        headers.setdefault(fleet.EDGE_PEER_HEADER, "192.0.2.1")
        method = "POST" if form is not None else "GET"
        if form is not None:
            headers.setdefault("Origin", self.origin)
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            form = urlencode(form)
        client = HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)
        try:
            client.request(method, path, body=form, headers=headers)
            response = client.getresponse()
            self.headers = response.headers
            return response.status, response.read().decode()
        finally:
            client.close()

    def post(self, form, **options):
        return self.request("/admin/action", form=form, **options)

    @staticmethod
    def extract(page, action):
        for form in re.findall('<form class=action.*?</form>', page):
            result = dict(re.findall('name="([^"]+)" value="([^"]*)"', form))
            if result["action"] == action:
                return result
        raise AssertionError("action not offered")

    def test_refresh_is_opt_in_hash_scoped_and_preserves_filters(self):
        self.serve()
        code, normal = self.request("/")
        self.assertEqual(code, 200)
        self.assertNotIn("<script", normal)
        self.assertNotIn("script-src", self.headers["Content-Security-Policy"])
        for interval in ("30", "60", "120"):
            code, timed = self.request("/?lang=it&view=events&probe=alpha&refresh="+interval)
            self.assertEqual(code, 200)
            self.assertIn("Aggiornamento automatico", timed)
            self.assertIn(console.REFRESH_TAG, timed)
            self.assertIn('data-seconds="'+interval+'"', timed)
            self.assertIn('name="refresh" value="'+interval+'"', timed)
            self.assertIn("script-src 'sha256-"+console.REFRESH_HASH+"'", self.headers["Content-Security-Policy"])
            self.assertIn("probe=alpha", timed)
        for query in ("refresh=1", "refresh=60&refresh=120", "view=integrations&refresh=30", "refresh=30%22"):
            self.assertEqual(self.request("/?"+query)[0], 404)

    def test_languages_auth_navigation_and_export(self):
        self.serve()
        self.assertEqual(self.request("/?export=json", actor=None)[0], 403)
        self.assertEqual(self.request("/?lang=it", actor=None)[0], 403)
        status, page = self.request("/?range=7d", **{"Accept-Language": "de, it-IT;q=0.9, en;q=0.5"})
        self.assertEqual(status, 200)
        for text in ('lang="it"', 'Sonde online', 'Quarantene attive', 'Esporta JSON', 'range=7d', 'lang=en', 'Sospendi voto'):
            self.assertIn(text, page)
        self.assertNotIn("<script", page)
        self.assertIn("frame-ancestors 'none'", self.headers["Content-Security-Policy"])
        self.assertEqual(self.headers["Cache-Control"], "no-store")
        self.assertEqual(console.language("it;q=0,en-GB"), "en")
        status, page = self.request("/?lang=en&view=events&ip=8.8.8.8", actor="reader", **{"Accept-Language": "it"})
        self.assertIn("Active quarantines", page)
        self.assertNotIn("class=action", page)
        self.assertNotIn("type=hidden name=\"signature\"", page)
        status, payload = self.request("/?export=json&probe=alpha&range=7d")
        self.assertEqual(status, 200)
        self.assertIn("attachment", self.headers["Content-Disposition"])
        data = json.loads(payload)
        self.assertEqual(data["days"], 7)
        self.assertEqual(len(data["probes"]), 1)
        self.assertEqual(len(data["leases"][0]["evidence"]), 2)
        self.assertNotIn("token", payload)
        self.assertNotIn("signature", payload)
        for secret in [*self.nodes.values(), self.password]:
            self.assertNotIn(secret, payload)
        for key in ("lang=it&lang=en", "probe=x%22", "ip=bad", "view=bad", "range=1y", "export=xml", "rule=%00", "action=pause"):
            self.assertEqual(self.request("/?" + key)[0], 404)

    def test_filters_before_cap_and_exact_witness_pairs(self):
        with hub.database(self.path) as db:
            db.executemany("INSERT INTO local_ban_history (seen,probe,ip,source,rule) VALUES (?,?,?,?,?)",
                           [(self.now - i, "alpha", "1.1.1.1", "edge", "other") for i in range(120)])
            db.execute("INSERT INTO local_ban_history (seen,probe,ip,source,rule) VALUES (?,?,?,?,?)",
                       (self.now - 200, "beta", self.ip, "nginx", "scanner"))
            db.execute("UPDATE leases SET evidence=?", (json.dumps([{"probe": "alpha", "rule": "one"},
                                                                    {"probe": "beta", "rule": "two"}]),))
        all_data = hub.dashboard_data(self.path, self.now)
        self.assertIn("local_bans", all_data["capped"])
        self.assertEqual(len(all_data["local_bans"]), 100)
        one = hub.dashboard_data(self.path, self.now, probe="beta", ip=self.ip, rule="scanner")
        self.assertEqual(len(one["local_bans"]), 1)
        self.assertEqual(one["total"], 0)
        self.assertEqual(hub.dashboard_data(self.path, self.now, probe="alpha", rule="two")["total"], 0)
        self.assertEqual(hub.dashboard_data(self.path, self.now, probe="beta", rule="two")["total"], 1)

    def test_writes_disabled_by_default_and_for_basic(self):
        with patch.dict(os.environ, FLEET_DASHBOARD_OPERATORS="alice"):
            with self.assertRaises(ValueError):
                hub.Coordinator(0, self.path)
            with self.assertRaises(ValueError):
                hub.Coordinator(0, self.path, dashboard_auth="authelia")
        self.serve("")
        self.assertNotIn("/admin/action", self.request()[1])
        self.assertEqual(self.post({})[0], 404)

    def test_confirmation_is_scoped_expires_and_cannot_be_replayed(self):
        self.serve()
        form = self.extract(self.request("/?lang=it")[1], "release")
        self.assertEqual(self.request("/admin/action")[0], 404)
        for options in ({"actor": "reader"}, {"actor": "bob"}, {"actor": None}, {"Origin": "null"},
                        {"Origin": "https://other.example.org"}, {"Sec-Fetch-Site": "cross-site"},
                        {"Content-Type": "text/plain"}):
            self.assertEqual(self.post(form, **options)[0], 403)
        self.assertEqual(self.post(dict(form, target="1.1.1.1"))[0], 403)
        self.assertEqual(self.post(dict(form, stage="apply"))[0], 403)
        self.assertEqual(self.post([*form.items(), ("target", "1.1.1.1")])[0], 403)
        expired = self.server.actions.forms("alice", self.now - 200, "it")("release", self.ip, self.now)
        self.assertEqual(self.post(self.extract(expired, "release"))[0], 403)
        status, page = self.post(form)
        self.assertEqual(status, 200)
        self.assertIn("blocchi locali", page)
        self.assertEqual(hub.dashboard_data(self.path, self.now)["total"], 1)
        confirm = self.extract(page, "release")
        self.assertEqual(self.post(confirm)[0], 200)
        self.assertEqual(self.post(confirm)[0], 403)
        self.assertEqual(hub.dashboard_data(self.path, self.now)["total"], 0)
        self.audit.assert_any_call("fleet_quarantine_released", actor="alice", ip=self.ip, removed=True)

    def test_changed_lease_and_reenrollment_reject_old_confirmations(self):
        self.serve()
        page = self.request()[1]
        release = self.extract(self.post(self.extract(page, "release"))[1], "release")
        pause = self.extract(self.post(self.extract(page, "pause"))[1], "pause")
        with hub.database(self.path) as db:
            db.execute("UPDATE leases SET created=created+1")
            db.execute("UPDATE probes SET joined=joined+1")
        self.assertEqual(self.post(release)[0], 403)
        self.assertEqual(self.post(pause)[0], 403)
        self.assertEqual(hub.dashboard_data(self.path, self.now)["total"], 1)

    def test_pause_must_match_reviewed_quarantines_even_if_count_is_unchanged(self):
        self.serve()
        form = self.extract(self.request("/?lang=it")[1], "pause")
        status, page = self.post(form)
        self.assertEqual(status, 200)
        self.assertIn("Quarantene interessate · 1", page)
        with hub.database(self.path) as db:
            db.execute("UPDATE leases SET ip='1.1.1.1'")
        self.assertEqual(self.post(self.extract(page, "pause"))[0], 403)
        data = hub.dashboard_data(self.path, self.now)
        self.assertTrue(data["probes"][0]["can_vote"])
        self.assertEqual(data["total"], 1)
        self.assertEqual(len(data["signals"]), 2)

    def test_visible_source_coverage_and_partial_tracking(self):
        data = hub.dashboard_data(self.path, self.now, probe="alpha")
        sources = {"host_ipv4": "complete", "host_ipv6": "complete", "docker": "disabled"}
        report = {"sources": sources, "state": "matches", "confirmed": 0, "findings": [], "tracking_partial": False,
                      "desired_revision": "0"*64, "observed_at": self.now}
        data["watchdogs"] = [("alpha", report)]
        html = console.render(data, self.now, view="health")
        self.assertIn("Docker · disabled", html)
        self.assertNotIn("Needs attention", html)
        report["state"] = "unknown"
        for state in ("disabled", "partial", "unavailable"):
            sources["docker"] = state
            html = console.render(data, self.now, view="health")
            self.assertIn("Incomplete check", html)
            self.assertIn("Docker · " + state, html)
        sources["docker"] = "complete"
        report["tracking_partial"] = True
        html = console.render(data, self.now, view="health")
        self.assertIn("Tracking saturated", html)
        self.assertIn("Docker complete on 1", html)
        html = console.render(data, self.now + 181, view="health", lang="it")
        self.assertIn("Copertura storica", html)
        self.assertIn("Docker completo su 0", html)

    def test_operator_origins_and_names(self):
        self.assertEqual(console.Actions("admin", "https://[::1]:8443").origin, "https://[::1]:8443")
        self.assertEqual(console.Actions("admin", "https://fleet.example.org:443").origin, "https://fleet.example.org")
        for invalid in ("*", "alice, bob", "admin,"):
            with self.assertRaises(ValueError):
                console.Actions(invalid, self.origin)

    def test_voting_uses_existing_withdrawal_semantics(self):
        self.serve()
        for action in ("pause", "resume"):
            review = self.extract(self.request()[1], action)
            status, confirm = self.post(review)
            self.assertEqual(status, 200)
            self.assertEqual(self.post(self.extract(confirm, action))[0], 200)
            data = hub.dashboard_data(self.path, self.now)
            self.assertEqual(data["total"], 0)
            self.assertEqual(bool(data["probes"][0]["can_vote"]), action == "resume")
            self.audit.assert_any_call("fleet_vote_permission_changed", actor="alice", probe="alpha",
                                       allowed=action == "resume", quarantines_removed=int(action == "pause"))

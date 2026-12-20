# SPDX-License-Identifier: MIT
import html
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
from unittest.mock import patch
from urllib.parse import urlencode

import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet

URL = "https://guard.example.org:8443"


class AccessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"fleet.sqlite"
        hub.initialize(self.path, URL, 2, 600, 900)
        self.enroll("alpha")
        self.enroll("beta")
        self.env = patch.dict(os.environ, FLEET_DASHBOARD_OPERATORS="owner,legacy",
                              FLEET_EGRESS="1", FLEET_INTEGRATION_ADMINS="owner",
                              FLEET_ACCESS_ADMINS="owner", FLEET_BLOCK_ADMINS="owner",
                              FLEET_EGRESS_VIEWERS=json.dumps({"owner": ["alpha"], "legacy": ["beta"]}))
        self.env.start()
        self.addCleanup(self.env.stop)
        self.start()

    def enroll(self, name):
        _, token = fleet.decode_invite(hub.create_invite(self.path, name))
        hub.redeem(self.path, token, secrets.token_urlsafe(32), int(time.time()))

    def start(self):
        self.server = hub.Coordinator(0, self.path, dashboard_auth="authelia", trusted_edge_peer=True)
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": .025})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, path="/?view=access&lang=it", *, actor="owner", data=None, origin=URL, peer="192.0.2.1", **extra):
        c = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            headers = {fleet.ADMIN_PROXY_HEADER: actor, "Origin": origin,
                       "Content-Type": "application/x-www-form-urlencoded"}
            if peer:
                headers[fleet.EDGE_PEER_HEADER] = peer
            headers.update(extra)
            if data is None:
                c.request("GET", path, headers=headers)
            else:
                c.request("POST", "/admin/access", urlencode(data), headers)
            reply = c.getresponse()
            return reply.status, reply.read().decode()
        finally:
            c.close()

    def fields(self, page):
        return {k: html.unescape(v) for k, v in re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page)}

    def form(self, user="", **kwargs):
        link = "user="+user if user else "new=1"
        status, page = self.request("/?view=access&lang=it&"+link)
        self.assertEqual(status, 200)
        return {**self.fields(page.rsplit('<form method="post" action="/admin/access"', 1)[-1]), "all": "none", "p0": "none", "p1": "none", **kwargs}

    def review(self, form):
        status, page = self.request(data=form)
        self.assertEqual(status, 200)
        self.assertIn("Conferma modifiche", page)
        return self.fields(page)

    def apply(self, form):
        approved = self.review(form)
        self.assertEqual(self.request(data=approved)[0], 303)

    def test_revocation_removes_live_and_stored_probe_grants(self):
        self.apply(self.form("legacy", operator="1", p0="block", p1="manage"))
        self.assertEqual(self.server.access.level("legacy", "alpha"), "block")
        hub.set_vote_permission(self.path, "alpha", False)
        hub.revoke(self.path, "alpha")
        self.enroll("alpha")
        self.assertEqual(self.server.access.level("legacy", "alpha"), "none")
        self.assertEqual(self.server.access.level("owner", "alpha"), "none")
        self.assertEqual(self.server.access.level("legacy", "beta"), "manage")
        with hub.database(self.path) as db:
            self.assertFalse(db.execute("SELECT 1 FROM probe_vote_blocks WHERE probe='alpha'").fetchone())

    def test_definitions_have_independent_reviewed_grants_and_no_export(self):
        from test_pq_rules import report, synthetic

        import mojatinysec_rules as rules

        obj = report(synthetic(2))
        now = int(time.time())
        with hub.database(self.path) as db:
            obj.accept(rules.receive(db, "beta", obj.delta(now), now), now)
            rules.receive(db, "beta", obj.delta(now), now)
        url = "/?view=rules&probe=beta&rule=lab-0"
        self.apply(self.form(username="reviewer", p1="read"))
        self.assertNotIn("/internal/0", self.request(url, actor="reviewer")[1])
        self.assertNotIn("/internal/0", self.request(url, actor="legacy")[1])
        approved = self.review(self.form("reviewer", d1="1"))
        self.assertEqual(self.request(data=dict(approved, d0="1"))[0], 403)
        self.assertEqual(self.request(data=approved)[0], 303)
        self.assertFalse(self.server.access.scope("reviewer"))
        page = self.request(url, actor="reviewer")[1]
        self.assertIn("/internal/0", page)
        self.assertNotIn("/internal/1", page)
        for view in (url + "&export=json", "/?view=rules&probe=beta", "/?view=rules&rule=lab-0"):
            self.assertNotIn("/internal/", self.request(view, actor="reviewer")[1])
        self.assertIn("1/1", self.request("/?view=rules&rule=lab-0", actor="reviewer")[1])
        self.apply(self.form("reviewer"))
        self.assertNotIn("/internal/0", self.request(url, actor="reviewer")[1])
        self.apply(self.form("reviewer", d1="1"))
        hub.revoke(self.path, "beta")
        self.enroll("beta")
        self.assertFalse(self.server.access.rule_scope("reviewer"))

    def test_rules_without_egress_and_unreadable_catalog(self):
        self.server.shutdown()
        self.server.server_close()
        with patch.dict(os.environ, FLEET_EGRESS="0"):
            self.start()
            self.assertIn("Leggi definizioni", self.request()[1])
            self.apply(self.form("owner", d0="1"))
            self.assertEqual(self.server.access.rule_scope("owner"), {"alpha"})
            with patch("mojatinysec_rules.catalogue", side_effect=PermissionError()):
                status, page = self.request("/?view=rules&lang=it&probe=alpha")
            self.assertEqual(status, 200)
            self.assertIn("Catalogo non disponibile", page)
            self.assertIn("Regole di ban", page)

    def test_only_access_admin_and_confirmation_bound_to_exact_grants(self):
        self.assertEqual(self.request(actor="legacy")[0], 404)
        self.assertNotIn("view=access", self.request("/", actor="legacy")[1])
        self.assertIn("Accessi", self.request("/?lang=it")[1])
        self.assertEqual(self.request("/?view=access&user=absent")[0], 404)
        self.assertEqual(self.request("/?view=access&export=json")[0], 404)
        form = self.form(username="test@example.org", p0="read")
        self.assertEqual(self.request(data=form, actor="legacy")[0], 403)
        self.assertEqual(self.request(data=form, origin="https://other.invalid")[0], 403)
        self.assertEqual(self.request(data={**form, "username": "owner"})[0], 403)
        self.assertEqual(self.request(data={**form, "p0": "bad"})[0], 403)
        confirmed = self.review(form)
        self.assertEqual(self.request(data={**confirmed, "operator": "1"})[0], 403)
        self.assertEqual(self.request(data={**confirmed, "all": "block"})[0], 403)
        self.assertEqual(self.request(data=confirmed)[0], 303)
        self.assertEqual(self.request(data=confirmed)[0], 403)
        self.assertIn("test@example.org", self.request()[1])
        self.assertEqual(self.server.desk.authorized("test@example.org"), {"alpha"})

    def test_internal_names_case_aliases_and_recovery_networks(self):
        for username in ("Owner", "system", "basic-reader"):
            self.assertNotEqual(self.request(data=self.form(username=username))[0], 303)
            self.assertNotIn("Conferma modifiche", self.request(data=self.form(username=username))[1])
        self.server.access.operators = {"owner", "legacy"}
        form = self.form("legacy", operator="1", networks="192.0.2.9")
        self.assertNotIn("Conferma modifiche", self.request(data=form)[1])

    def test_roles_per_probe_protected_owner_and_suspension(self):
        desk = self.server.desk
        self.assertTrue(desk.can_write("owner", "alpha", block=True))
        self.assertFalse(desk.can_write("owner", "beta"))
        self.assertEqual(self.request(data=self.form("owner", suspended="1"))[0], 403)
        self.apply(self.form("legacy", operator="1", integration="1", p0="read", p1="manage"))
        self.assertEqual(self.request("/?view=integrations", actor="legacy")[0], 200)
        self.assertEqual(self.request(actor="legacy")[0], 404)
        self.assertEqual(desk.authorized("legacy"), {"alpha", "beta"})
        with self.assertRaises(ValueError):
            desk.check("legacy", "alpha")
        desk.check("legacy", "beta")
        self.assertFalse(desk.can_write("legacy", "beta", block=True))
        for probe in ("alpha", "beta"):
            page = self.request("/?view=egress&probe="+probe, actor="legacy")[1]
            self.assertNotIn('id="peer-blocks"', page)
            self.assertEqual('action="/admin/egress"' in page, probe == "beta")
        self.apply(self.form("legacy", suspended="1"))
        self.assertEqual(self.request("/", actor="legacy")[0], 403)
        self.assertEqual(self.request("/?export=json", actor="legacy")[0], 403)
        self.assertFalse(desk.authorized("legacy"))
        self.assertFalse(self.server.integrations.allowed("legacy"))
        self.apply(self.form("legacy", p1="block"))
        self.assertFalse(self.server.actions.allowed("legacy"))
        self.assertFalse(desk.can_write("legacy", "beta"))
        self.assertEqual(desk.authorized("legacy"), {"beta"})

    def test_new_enrolment_and_restart(self):
        confirmed = self.review(self.form("legacy", operator="1", p0="read"))
        self.apply(self.form("owner", operator="1", integration="1", all="block"))
        self.enroll("gamma")
        self.assertEqual(self.request(data=confirmed)[0], 403)
        for _ in range(2):
            desk = self.server.desk
            self.assertEqual(desk.authorized("owner"), {"alpha", "beta", "gamma"})
            self.assertTrue(desk.can_write("owner", "gamma", block=True))
            self.assertEqual(desk.authorized("legacy"), {"beta"})
            if not _:
                self.server.shutdown()
                self.server.server_close()
                self.start()
        with hub.database(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM fleet_access_log").fetchone()[0], 1)
            db.execute("UPDATE probes SET revoked=1 WHERE name='gamma'")
        self.assertNotIn("gamma", desk.authorized("owner"))
        with self.assertRaises(ValueError):
            desk.check("owner", "gamma")

    def test_per_user_networks_apply_before_read_export_and_write(self):
        target = self.form("legacy", operator="1", networks="192.0.2.7, 2001:db8:1::/64 2001:db8:2::1")
        approved = self.review(target)
        self.assertEqual(self.request(data={**approved, "networks": ""})[0], 403)
        self.assertEqual(self.request(data=approved)[0], 303)
        for peer in ("192.0.2.7", "::ffff:192.0.2.7", "2001:db8:1::a", "2001:db8:2::1"):
            self.assertEqual(self.request("/?export=json", actor="legacy", peer=peer)[0], 200)
        for peer in ("192.0.2.8", None, "2001:db8:2::2", "2001:db8::1"):
            for path in ("/", "/?view=rules", "/?export=json"):
                self.assertEqual(self.request(path, actor="legacy", peer=peer,
                                              **{"X-Forwarded-For": "192.0.2.7"})[0], 403)
            self.assertEqual(self.request(actor="legacy", peer=peer, data=target)[0], 403)
        self.assertEqual(self.request("/", peer="192.0.2.7, 192.0.2.8", actor="legacy")[0], 400)
        self.assertEqual(self.request("/", actor="owner", peer="192.0.2.8")[0], 200)
        self.assertEqual(self.request(data=self.form("legacy", operator="1"))[0], 403)
        self.server.shutdown()
        self.server.server_close()
        self.start()
        self.assertEqual(self.request("/", actor="legacy", peer="2001:db8:2::2")[0], 403)
        self.apply(self.form("legacy", networks=""))
        self.assertEqual(self.request("/", actor="legacy", peer="2001:db8:2::2")[0], 200)

    def test_new_login_and_strict_profile_mode(self):
        self.assertEqual(self.request("/", actor="guest")[0], 200)
        self.server.shutdown()
        self.server.server_close()
        with patch.dict(os.environ, FLEET_REQUIRE_PROFILE="1"):
            self.start()
        self.assertEqual(self.request("/", actor="guest")[0], 403)
        self.apply(self.form(username="guest", networks="192.0.2.0/24"))
        self.assertEqual(self.request("/", actor="guest")[0], 200)
        self.assertEqual(self.request("/", actor="guest", peer="198.51.100.1")[0], 403)
        self.assertIn("add-user.py", self.request("/?view=access&user=guest")[1])

    def test_network_validation_and_admin_lockout(self):
        for invalid in ("192.0.2.3/24", "0.0.0.0/0", "::/0", "::ffff:192.0.2.3", "fe80::1%lo",
                        "host", "192.0.2.1 " * 33, "192.0.2.2", ","):
            with self.subTest(value=invalid):
                self.assertEqual(self.request(data=self.form("owner", networks=invalid))[0], 403)
        approved = self.review(self.form("owner", operator="1", networks="192.0.2.1"))
        self.assertEqual(self.request(data=approved, peer="192.0.2.2")[0], 403)
        self.assertEqual(self.request(data=approved)[0], 303)
        change = self.form(username="another")
        self.assertEqual(self.request(data=change, peer="192.0.2.2", **{"X-Forwarded-For": "192.0.2.1"})[0], 403)
        self.assertEqual(self.request(data=change)[0], 200)
        self.assertEqual(self.request(peer=None)[0], 403)
        self.assertEqual(self.request()[0], 200)

    def test_profile_language_prefers_explicit_url_then_profile_then_browser(self):
        headers = {"Accept-Language": "en-US"}
        self.assertIn('<html lang="en">', self.request("/", actor="legacy", **headers)[1])
        self.assertEqual(self.request(data=self.form("legacy", locale="fr"))[0], 403)
        approved = self.review(self.form("legacy", locale="it"))
        self.assertEqual(self.request(data={**approved, "locale": "en"})[0], 403)
        self.assertEqual(self.request(data=approved)[0], 303)
        self.assertIn('<html lang="it">', self.request("/", actor="legacy", **headers)[1])
        self.assertIn('<html lang="it">', self.request("/?view=rules", actor="legacy", **headers)[1])
        self.assertIn('<html lang="en">', self.request("/?lang=en", actor="legacy")[1])
        self.apply(self.form("legacy", locale=""))
        self.assertIn('<html lang="en">', self.request("/", actor="legacy", **headers)[1])

    def test_removing_editor_preserves_network_denial(self):
        self.apply(self.form("legacy", operator="1", networks="192.0.2.10"))
        with patch.dict(os.environ, FLEET_ACCESS_ADMINS=""):
            self.start()
            self.assertEqual(self.request("/", actor="legacy", peer="192.0.2.11")[0], 403)
            self.assertEqual(self.request("/", actor="legacy", peer="192.0.2.10")[0], 200)

    def test_disabled_without_explicit_bootstrap(self):
        with patch.dict(os.environ, FLEET_ACCESS_ADMINS=""):
            self.start()
            self.assertEqual(self.request()[0], 404)
            self.assertEqual(self.request(data={"stage": "apply"})[0], 404)
            self.assertTrue(self.server.desk.can_write("owner", "alpha", block=True))

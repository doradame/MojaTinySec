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

    def request(self, path="/?view=access&lang=it", *, actor="owner", data=None, origin=URL):
        c = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            headers = {fleet.ADMIN_PROXY_HEADER: actor, "Origin": origin,
                       "Content-Type": "application/x-www-form-urlencoded"}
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
        return {**self.fields(page), "all": "none", "p0": "none", "p1": "none", **kwargs}

    def review(self, form):
        status, page = self.request(data=form)
        self.assertEqual(status, 200)
        self.assertIn("Conferma modifiche", page)
        return self.fields(page)

    def apply(self, form):
        approved = self.review(form)
        self.assertEqual(self.request(data=approved)[0], 303)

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

    def test_disabled_without_explicit_bootstrap(self):
        with patch.dict(os.environ, FLEET_ACCESS_ADMINS=""):
            self.start()
            self.assertEqual(self.request()[0], 404)
            self.assertEqual(self.request(data={"stage": "apply"})[0], 404)
            self.assertTrue(self.server.desk.can_write("owner", "alpha", block=True))

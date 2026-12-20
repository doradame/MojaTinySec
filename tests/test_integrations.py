# SPDX-License-Identifier: MIT
import hashlib
import html
import io
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import Mock, patch
from urllib.parse import urlencode

import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
import mojatinysec_ipinfo as ipinfo
from mojatinysec_egress import wire
from mojatinysec_integrations import Integrations

RAW = {"ip": "1.0.0.1", "country_code": "AU", "country": "Australia", "asn": "AS13335",
       "as_name": "Example <b>network</b>", "as_domain": "example.test", "continent": "Oceania"}


def fields(page, kind):
    for form in re.findall(r'<form [^>]*action="/admin/integrations".*?</form>', page, re.S):
        data = {k: html.unescape(v) for k, v in re.findall('type=hidden name="([^"]*)" value="([^"]*)"', form)}
        if data.get("action") == kind:
            return data
    raise AssertionError("missing "+kind)


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / "fleet.sqlite"
        self.origin = "https://fleet.example.test:8443"
        self.now = int(time.time())
        self.audit = Mock()
        self.runtime = {"reportedip": False, "refresh": Mock(), "audit": Mock()}
        hub.initialize(self.path, self.origin, 2, 600, 900)
        _, invite = fleet.decode_invite(hub.create_invite(self.path, "demo", self.now))
        self.credential = secrets.token_urlsafe(32)
        hub.redeem(self.path, invite, self.credential, self.now)
        self.token = secrets.token_hex(12)
        self.settings = "/?view=integrations&lang=it"
        self.env = {"FLEET_INTEGRATION_ADMINS": "alice,bob", "FLEET_GRAYLOG_TARGETS": "tls://logs.example.test:12201",
                    "FLEET_EGRESS": "1", "FLEET_EGRESS_VIEWERS": '{"alice":["demo"],"reader":["demo"]}'}

    def start(self):
        with patch.dict(os.environ, self.env):
            server = hub.Coordinator(0, self.path, dashboard_auth="authelia", trusted_edge_peer=True,
                                     emit=self.audit, runtime=self.runtime)
        self.server = server
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .025})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        return server.integrations

    def request(self, path=None, form=None, actor="alice", origin=None):
        client = HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)
        try:
            client.request("GET" if form is None else "POST", path or ("/admin/integrations" if form else self.settings),
                           None if form is None else urlencode(form), {fleet.EDGE_PEER_HEADER: "192.0.2.1", fleet.ADMIN_PROXY_HEADER: actor,
                           "Content-Type": "application/x-www-form-urlencoded", "Origin": origin or self.origin})
            reply = client.getresponse()
            body = reply.read().decode()
            self.assertNotIn(self.token, body)
            return reply.status, body
        finally:
            client.close()

    def save(self, **options):
        form = dict(fields(self.request()[1], "save"), token=self.token, reportedip="inherit", graylog="inherit", source="")
        form.update(options)
        status, page = self.request(form=form)
        self.assertEqual(status, 200)
        self.assertIn("salvate", page)

    def test_isolated_administration_and_secret_lifecycle(self):
        with patch.dict(os.environ, self.env), self.assertRaises(ValueError):
            hub.Coordinator(0, self.path)
        svc = self.start()
        self.assertIsNone(self.server.actions)
        self.assertEqual(self.request(actor="reader")[0], 404)
        self.assertNotIn("Integrazioni", self.request("/?lang=it", actor="reader")[1])
        self.assertIn("Integrations", self.request("/?lang=en")[1])
        first = fields(self.request()[1], "save")
        form = dict(first, token=self.token, live="1", reportedip="inherit", graylog="inherit", source="")
        for actor, origin in [("reader", self.origin), ("bob", self.origin), ("alice", "https://other.example.test")]:
            self.assertEqual(self.request(form=form, actor=actor, origin=origin)[0], 403)
        self.assertFalse(svc.path.exists())
        self.assertEqual(self.request(form=form)[0], 200)
        self.assertEqual(svc.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.request(form=form)[0], 403)
        self.assertIn("Token salvato", self.request()[1])
        self.save(token="", live="1")
        self.assertEqual(svc.config["token"], self.token)
        restart = Integrations("alice", self.origin, self.path, self.audit)
        self.assertTrue(restart.config["live"])
        self.save(token="", forget="1")
        self.assertNotIn(self.token, svc.path.read_text())
        self.assertNotIn(self.token, str(self.audit.mock_calls))
        self.assertNotIn(self.token, self.request("/?export=json")[1])

    def test_destination_policy_and_local_only_refresh(self):
        svc = self.start()
        target = "tls://logs.example.test:12201"
        bad = dict(fields(self.request()[1], "save"), token="", graylog="udp://other.example.test:99",
                   reportedip="on", source="")
        self.assertIn("Nessuna modifica", self.request(form=bad)[1])
        self.assertFalse(svc.path.exists())
        self.save(token="", graylog=target, reportedip="on", source="demo")
        self.runtime["audit"].assert_called_once_with({"transport": "tls", "host": "logs.example.test",
                                                      "port": 12201, "source": "demo"}, component="fleet_coordinator")
        marker = fields(self.request()[1], "test")
        self.assertEqual(self.request(form=marker)[0], 200)
        self.assertIn("graylog_test", str(svc.log.emit.mock_calls))
        for _ in range(50):
            if self.runtime["refresh"].called:
                break
            time.sleep(.01)
        self.runtime["refresh"].assert_called_once()
        self.save(token="")
        self.assertIsNone(svc.log)

    def test_local_egress_map_and_deliberate_online_check(self):
        svc = self.start()
        snap = Mock(built=self.now)
        snap.lookup.return_value = ipinfo.normalize(RAW)
        with patch.object(ipinfo, "download", return_value=snap), patch.object(ipinfo, "live", return_value=("ok", ipinfo.normalize(RAW))) as request:
            self.save(offline="1", live="1")
            for _ in range(50):
                if svc.snapshot:
                    break
                time.sleep(.01)
            rows = [["shop.service", "a"*16, "unit", "tcp", "1.0.0.1", 443, "internet", self.now-40, self.now-38, 2]]
            batch = wire.split(rows, self.now-60, self.now, {})[0]
            store = self.server.egress
            self.assertTrue(store.accept("demo", batch, self.now))
            with store.db(write=False) as db:
                row = db.execute("SELECT country,asn,risk FROM observations").fetchone()
                self.assertEqual(tuple(row), ("AU", 13335, "unknown"))
            url = "/?view=egress&lang=it&probe=demo"
            page = self.request(url+"&refresh=30")[1]
            self.assertIn('data-seconds="30"', page)
            self.assertIn("AS13335", page)
            self.assertIn("Example &lt;b&gt;", page)
            self.assertNotIn("Example <b>", page)
            self.assertNotIn("Verifica ora", self.request(url, actor="reader")[1])
            self.assertNotIn("AS13335", self.request(url, actor="bob")[1])
            form = fields(page, "lookup")
            self.assertEqual(self.request(form=dict(form, target="8.8.8.8"))[0], 403)
            self.assertEqual(self.request(form=form, actor="bob")[0], 403)
            request.assert_not_called()
            result = self.request(form=form)[1]
            self.assertIn("Verifica IPinfo online", result)
            self.assertIn("AS13335", result)
            self.assertNotIn("<script>", result)
            pending = fields(self.request(url)[1], "lookup")
            hub.revoke(self.path, "demo", self.now)
            self.assertEqual(self.request(form=pending)[0], 403)
            self.assertEqual(self.request(form=form)[0], 403)
            request.assert_called_once_with("1.0.0.1", self.token)
            self.assertNotIn("1.0.0.1", str(self.audit.mock_calls))
            self.assertNotIn(self.token, str(self.audit.mock_calls))

    def test_ingress_refresh_expired_session_and_old_inspector(self):
        svc = self.start()
        self.save(live="1")
        hub.sync(self.path, self.credential, {"mode": "observe", "signals": [
            {"ip": "1.0.0.1", "rule": "scanner", "stamp": self.now}], "applied": 0, "feed_version": None}, self.now)
        url = "/?view=events&lang=it&refresh=30"
        with patch.object(ipinfo, "live") as lookup:
            page = self.request(url)[1]
            self.assertIn("Verifica ora", page)
            self.assertIn('data-seconds="30"', page)
            form = fields(page, "lookup")
            self.assertEqual(self.request(url, actor="")[0], 403)
            self.assertEqual(self.request(form=form, actor="")[0], 403)
            lookup.assert_not_called()
        svc.inspector = Mock()
        svc.inspector.call.side_effect = ValueError()
        status, page = self.request()
        self.assertEqual(status, 200)
        self.assertIn("Verifica versione", page)
        self.assertNotIn("<script>", page)

    def test_live_address_bounds_and_strict_result(self):
        for addr in ["localhost", "2001:db8::1", "fe80::2%eth0", "127.0.0.1", "169.254.169.254", "10.0.0.1",
                     "::ffff:192.168.10.8", "::1", "224.1.1.1", "100.64.1.2", "fec0::1"]:
            self.assertIsNone(ipinfo.public(addr))
        self.assertEqual(ipinfo.public("2606:4700:4700::1111"), "2606:4700:4700::1111")
        with patch.object(subprocess, "run") as worker:
            worker.return_value = Mock(returncode=0, stdout=json.dumps(RAW).encode())
            self.assertEqual(ipinfo.live("1.0.0.1", self.token)[0], "ok")
            self.assertNotIn(self.token, str(worker.call_args.args))
            self.assertEqual(ipinfo.live("8.8.8.8", self.token)[0], "unavailable")
            worker.return_value.stdout = b"a"*8193
            self.assertEqual(ipinfo.live("1.0.0.1", self.token)[0], "unavailable")
            worker.side_effect = subprocess.TimeoutExpired("worker", 4)
            self.assertEqual(ipinfo.live("1.0.0.1", self.token)[0], "unavailable")

    def test_checksum_reader_expiry_and_failed_replacement(self):
        path = self.root / "snapshot"
        path.write_bytes(b"old")
        sha = json.dumps({"checksums": {"sha256": hashlib.sha256(b"data").hexdigest()}}).encode()
        with patch.object(ipinfo, "build_opener") as client, patch.object(ipinfo.importlib, "import_module") as module:
            client.return_value.open.side_effect = [io.BytesIO(sha), io.BytesIO(b"bad"), io.BytesIO(sha), io.BytesIO(b"data")]
            with self.assertRaises(ValueError):
                ipinfo.download(path, self.token, self.now)
            self.assertEqual(path.read_bytes(), b"old")
            reader = module.return_value.open_database.return_value
            reader.metadata.return_value = Mock(database_type="ipinfo lite", ip_version=6, build_epoch=self.now)
            reader.get.return_value = RAW
            reader.get_with_prefix_len.return_value = RAW, 24
            snap = ipinfo.download(path, self.token, self.now)
            self.assertEqual(snap.lookup("1.0.0.1")["network"], "1.0.0.0/24")
            self.assertIsNone(snap.lookup("127.0.0.1"))
            self.assertFalse(snap.fresh(self.now+ipinfo.MAX_AGE+1))
        with self.assertRaises(ValueError):
            ipinfo.DownloadRedirect().redirect_request(None, None, 302, "", {}, "http://example.test/")

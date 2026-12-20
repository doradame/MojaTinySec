# SPDX-License-Identifier: MIT
"""Offline verification of the optional invitation worker and Access boundary."""
import json
import re
import runpy
import secrets
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from email import policy
from email.parser import BytesParser
from http.client import HTTPResponse
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "examples/fleet-sso"), str(ROOT / "tests")]
import fleet_mail  # noqa: E402
import invitations as worker  # noqa: E402
import test_access  # noqa: E402

LOGIN = "https://login.example.test"
RECIPIENT = "fixture@example.test"
SENDER = "fleet-verify@example.test"


class InviteTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.users = self.root / "users.yml"
        self.users.write_text("users:\n  owner:\n    email: owner@example.test\n    groups: [fleet-admins]\n")
        self.users.chmod(0o600)
        self.path = self.root / "invites.sqlite3"
        self.service = self.open()
        self.password = secrets.token_urlsafe(27)
        self.request = {"action": "send", "user": "lea", "mailbox": RECIPIENT, "lang": "it", "version": ""}
        self.sent = []
        mock = patch.object(fleet_mail, "deliver", self.sent.append)
        mock.start()
        self.addCleanup(mock.stop)
        self.deliver = mock.stop

    def open(self):
        return worker.Invitations(self.path, self.users, SENDER, "https://fleet.example.test:8443", LOGIN+":443")

    def state(self):
        return self.service.control({"action": "list"})["lea"]

    def send(self):
        self.service.control(self.request)
        self.assertTrue(self.service.send_one())
        return re.search(r"#([a-zA-Z0-9_-]{43})", self.sent[-1].get_body("plain").get_content())[1]

    def listen(self, handler):
        path = self.root / "service.sock"
        server = worker.Listener(path, handler, self.service)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return str(path)

    def test_delivery_hash_restart_expiry_and_renewal(self):
        now = int(time.time())
        first = self.send()
        row = self.state()
        self.assertEqual(row["status"], "pending")
        self.assertNotIn(first.encode(), self.path.read_bytes())
        self.assertNotIn(first, json.dumps(row))
        self.assertIn("Attiva il tuo account", self.sent[0]["Subject"])
        self.assertIn("/fleet-activate/it#"+first, self.sent[0].get_body("html").get_content())
        self.service = self.open()
        self.request.update(version=row["version"], lang="en")
        with self.assertRaises(ValueError):
            self.send()
        with patch.object(time, "time", return_value=now+90000):
            self.assertEqual(self.state()["status"], "expired")
            with self.assertRaises(ValueError):
                self.service.activate(first, self.password, "it")
            second = self.send()
            self.assertNotEqual(first, second)
            self.assertIn("Activate your account", self.sent[-1]["Subject"])
            with self.assertRaises(ValueError):
                self.service.activate(first, self.password, "it")
            self.service.control({"action": "revoke", "user": "lea", "version": self.state()["version"]})
            self.assertEqual(self.state()["status"], "revoked")
            with self.assertRaises(ValueError):
                self.service.activate(second, self.password, "en")

    def test_failure_duplicate_and_revocation_during_delivery(self):
        for field, value in (("mailbox", "owner@example.test"), ("user", "OWNER"), ("lang", "fr"),
                             ("mailbox", "bad@example.test\nBcc: other@example.test")):
            with self.assertRaises(ValueError):
                self.service.control(dict(self.request, **{field: value}))
        self.service.control(self.request)
        with patch.object(fleet_mail, "deliver", side_effect=OSError):
            self.assertTrue(self.service.send_one())
        self.assertEqual(self.state()["status"], "failed")
        self.request.update(version=self.state()["version"])
        with patch.object(time, "time", return_value=time.time()+70):
            self.service.control(self.request)
            with patch.object(fleet_mail, "deliver", lambda _: self.service.control({"action": "invalidate", "user": "lea"})):
                self.service.send_one()
            self.assertEqual(self.state()["status"], "revoked")
            self.assertNotIn("lea:", self.users.read_text())

    def test_bad_link_never_enters_writer_transaction_and_ipv6_uses_shared_budget(self):
        with patch.object(self.service, "transaction", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                self.service.activate("a"*43, self.password, "en")
        for i in range(12):
            self.assertTrue(self.service.admit(f"2001:db8:1:{i}::1"))
        self.assertFalse(self.service.admit("2001:db8:1:ff::1"))
        self.assertTrue(self.service.admit("2001:db8:2::1"))

    def test_activation_get_origin_one_use_and_replay(self):
        path = self.listen(worker.Activation)
        code = self.send()

        def request(post=True, origin=LOGIN, password=None):
            # The worker may reject the Origin as soon as the headers arrive.
            # Send this small fixture in one write so the body cannot race that close.
            body = urlencode({"code": code, "password": password or self.password, "confirm": self.password}) if post else ""
            message = (f'{"POST" if post else "GET"} /fleet-activate/it HTTP/1.1\r\n'
                       f"Host: localhost\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                       f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}")
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(4)
                client.connect(path)
                client.sendall(message.encode("ascii"))
                with HTTPResponse(client) as response:
                    response.begin()
                    self.assertEqual(response.getheader("Cache-Control"), "no-store")
                    self.assertIn("frame-ancestors 'none'", response.getheader("Content-Security-Policy"))
                    content = response.read().decode()
            self.assertNotIn(self.password, content)
            self.assertNotIn(code, content)
            return response.status

        self.assertEqual(request(False), 200)
        self.assertEqual(request(origin="https://elsewhere.test"), 400)
        self.assertEqual(request(password="short"), 400)
        self.assertEqual(self.state()["status"], "pending")
        self.assertEqual(request(), 200)
        self.assertEqual(request(), 400)
        self.assertEqual(self.state()["status"], "accepted")
        self.assertFalse(self.state()["mailbox"])
        self.assertNotIn(self.password, self.users.read_text())

    def test_admin_review_signature_scope_and_profile_change(self):
        path = self.listen(worker.Control)
        t = test_access.AccessTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.server.access.invite_socket = path
        t.apply(t.form(username="lea", locale="it"))
        self.assertNotIn('<form class="invite-form"', t.request("/?view=access&user=owner")[1])
        page = t.request("/?view=access&user=lea&lang=en")[1]
        form = t.fields(re.search(r'<form class="invite-form".*?</form>', page, re.S)[0])
        form["mailbox"] = RECIPIENT
        self.assertEqual(t.request(data=form, actor="legacy")[0], 403)
        status, review = t.request(data=form)
        self.assertEqual(status, 200)
        self.assertIn("Language · Italiano", review)
        approved = t.fields(review)
        self.assertEqual(t.request(data=dict(approved, mailbox="other@example.test"))[0], 403)
        self.assertEqual(t.request(data=approved)[0], 303)
        self.assertEqual(t.request(data=approved)[0], 403)
        self.assertEqual(self.state()["status"], "queued")
        self.service.send_one()
        self.assertEqual(self.state()["lang"], "it")
        t.server.access.defaults["lea"] = t.server.access.records["lea"]
        page = t.request("/?view=access&user=lea&lang=en")[1]
        self.assertIn("Revoke invitation", page)
        self.assertNotIn('name="mailbox"', page)
        t.apply(t.form("lea", suspended="1"))
        self.assertEqual(self.state()["status"], "revoked")
        self.assertEqual(t.request("/", actor="lea")[0], 403)

    def test_smtp_tls_multipart_offline(self):
        self.deliver()
        key, cert = self.root / "test.key", self.root / "test.crt"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                        "-out", cert], capture_output=True, check=True)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)
        fixture = runpy.run_path(str(ROOT / "tests/fleet-smtp-fixture.py"))["receive"]
        fixture.__globals__["ROOT"] = self.root
        keyfile = self.root / "smtp"
        keyfile.write_text(self.password)
        smtp = smtplib.SMTP_SSL

        with socket.create_server(("127.0.0.1", 0)) as sock:
            sock.settimeout(5)

            def receive():
                conn, _ = sock.accept()
                conn.settimeout(5)
                with server.wrap_socket(conn, server_side=True) as client:
                    fixture(client, self.password.encode())

            def local(host, port, context, timeout):
                self.assertEqual((host, port), ("smtp.resend.com", 465))
                context.load_verify_locations(cert)
                return smtp("localhost", sock.getsockname()[1], context=context, timeout=timeout)

            thread = threading.Thread(target=receive)
            thread.start()
            with patch.object(smtplib, "SMTP_SSL", local):
                message = fleet_mail.invitation(SENDER, RECIPIENT, "lea", "it", LOGIN, LOGIN+"/test", 1800000000)
                fleet_mail.deliver(message, keyfile)
            thread.join(6)
        result = BytesParser(policy=policy.default).parsebytes((self.root / "received.eml").read_bytes())
        for part in ("html", "plain"):
            self.assertIn(LOGIN+"/test", result.get_body((part,)).get_content())
        self.assertNotIn("<img", result.get_body(("html",)).get_content())


if __name__ == "__main__":
    unittest.main()

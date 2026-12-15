import io
import json
import shutil
import ssl
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch

import mojatinysec as sec


class SSHTrialTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(destination="fleet-lab", candidate=Path("/etc/mojatinysec/space here.json"),
                                    seconds=120, yes=True)
        self.trial_id = "a" * 32
        self.started = {"ok": True, "trial_id": self.trial_id, "trial_expires_at": time.time() + 120}

    def reply(self, **fields):
        return subprocess.CompletedProcess([], 0, json.dumps(fields), "")

    def test_confirmation_uses_new_ssh_without_a_shared_control_socket(self):
        with patch.object(sec.subprocess, "run", side_effect=[self.reply(**self.started),
                          self.reply(ok=True, event="trial_confirmed")]) as run, redirect_stdout(io.StringIO()):
            self.assertEqual(sec.ssh_policy_trial(self.args), 0)
        start, confirm = (call.args[0] for call in run.call_args_list)
        for command in (start, confirm):
            self.assertEqual(command[:4], ["ssh", "-T", "-S", "none"])
            self.assertIn("ControlMaster=no", command)
            self.assertIn("StrictHostKeyChecking=yes", command)
            self.assertEqual(command[-3:-1], ["--", self.args.destination])
        self.assertIn("'/etc/mojatinysec/space here.json'", start[-1])
        self.assertIn(f"confirm --trial-id {self.trial_id}", confirm[-1])

    def test_failed_fresh_login_leaves_the_trial_for_rollback(self):
        failed = subprocess.CompletedProcess([], 255, "", "ssh: connection timed out")
        with patch.object(sec.subprocess, "run", side_effect=[self.reply(**self.started), failed]) as run, \
                redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "unconfirmed trial rolls back"):
            sec.ssh_policy_trial(self.args)
        self.assertEqual(run.call_count, 2)

    def test_legacy_or_malformed_start_reply_never_confirms(self):
        with patch.object(sec.subprocess, "run", return_value=self.reply(ok=True, trial_expires_at=time.time())) as run, \
                self.assertRaisesRegex(ValueError, "did not return a guarded trial ID"):
            sec.ssh_policy_trial(self.args)
        run.assert_called_once()


@unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
class TLSCheckTests(unittest.TestCase):
    def test_verified_p256_certificate_reports_key_exchange_separately(self):
        with tempfile.TemporaryDirectory() as directory:
            key, cert = (Path(directory) / name for name in ("key.pem", "cert.pem"))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-days", "1", "-subj", "/CN=Fixture",
                            "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            with HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as server:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version = ssl.TLSVersion.TLSv1_3
                context.load_cert_chain(cert, key)
                server.socket = context.wrap_socket(server.socket, server_side=True)
                worker = Thread(target=server.serve_forever)
                worker.start()
                try:
                    report = sec.check_tls_endpoint("127.0.0.1", server.server_port, cert)
                    self.assertTrue(report["cipher"])
                    self.assertTrue(report["verified"])
                    self.assertEqual(report["protocol"], "TLSv1.3")
                    self.assertEqual(report["certificate"]["curve"], "P-256")
                    self.assertEqual(report["certificate"]["authentication"], "classical")
                    self.assertIn(report["key_exchange"]["kind"], ("hybrid", "classical"))
                    self.assertLess(report["certificate"]["days_until_expiry"], 30)
                    with self.assertRaisesRegex(ValueError, "hostname mismatch"):
                        sec.check_tls_endpoint("localhost", server.server_port, cert)
                    with self.assertRaisesRegex(ValueError, "self-signed certificate"):
                        sec.check_tls_endpoint("127.0.0.1", server.server_port, None)
                finally:
                    server.shutdown()
                    worker.join(5)

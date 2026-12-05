from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest


CLI = Path(__file__).resolve().parents[1] / "mojatinysec.py"


@unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL to generate test certificates")
class GraylogTLSTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.openssl("req", "-new", "-x509", "-nodes", "-newkey", "ec",
                     "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", "/CN=Moja TLS fixture CA",
                     "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                     "-days", "1", "-keyout", "ca.key", "-out", "ca.pem")
        for identity, usage in (("collector", "serverAuth"), ("sender", "clientAuth")):
            self.openssl("req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                         "-subj", f"/CN={identity}.example.test", "-keyout", f"{identity}.key", "-out", f"{identity}.csr")
            (self.directory / "extensions").write_text(
                f"keyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:{identity}.example.test\n"
            )
            self.openssl("x509", "-req", "-in", f"{identity}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                         "-CAcreateserial", "-extfile", "extensions", "-days", "1", "-out", f"{identity}.pem")

        self.context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=self.directory / "ca.pem")
        self.context.load_cert_chain(self.directory / "collector.pem", self.directory / "collector.key")
        self.context.verify_mode = ssl.CERT_REQUIRED

    def openssl(self, *args):
        subprocess.run(["openssl", *args], cwd=self.directory, check=True, capture_output=True, timeout=10)

    def send(self, port, component, name):
        settings = self.directory / ("instance.json" if component == "instance" else "audit.json")
        settings.write_text(json.dumps({"graylog": {
            "host": "127.0.0.1", "port": port, "transport": "tls", "server_name": name,
            "ca_file": str(self.directory / "ca.pem"),
            "client_cert": str(self.directory / "sender.pem"), "client_key": str(self.directory / "sender.key"),
        }}))
        settings.chmod(0o600)
        command = ["-c", str(settings)] if component == "instance" else [
            "fleet", "--state", str(self.directory / "fleet.sqlite")]
        return subprocess.run([sys.executable, str(CLI), *command, "audit-test", "tls-check"],
                              text=True, capture_output=True, timeout=10)

    def receive(self, listener):
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(4)
            with self.context.wrap_socket(connection, server_side=True) as tls:
                self.assertEqual(tls.getpeercert()["subjectAltName"], (("DNS", "sender.example.test"),))
                payload = bytearray()
                while not payload.endswith(b"\0"):
                    chunk = tls.recv(4096)
                    self.assertTrue(chunk, "GELF stream ended before its delimiter")
                    payload.extend(chunk)
                return json.loads(payload[:-1])

    def test_both_senders_verify_tls_and_preserve_local_output_on_name_mismatch(self):
        with ThreadPoolExecutor(max_workers=1) as pool, socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(4)
            port = listener.getsockname()[1]
            for component in ("instance", "fleet_coordinator"):
                with self.subTest(component=component):
                    received = pool.submit(self.receive, listener)
                    sent = self.send(port, component, "collector.example.test")
                    self.assertEqual(sent.returncode, 0, sent.stdout + sent.stderr)
                    message = received.result(timeout=5)
                    self.assertEqual(message["_component"], component)
                    self.assertEqual(message["_verification_id"], "tls-check")

            received = pool.submit(self.receive, listener)
            sent = self.send(port, "instance", "different.example.test")
            self.assertEqual(sent.returncode, 1, sent.stdout + sent.stderr)
            events = {json.loads(line)["event"] for line in sent.stdout.splitlines()}
            self.assertTrue({"graylog_test", "graylog_tls_unavailable"} <= events)
            with self.assertRaises(ssl.SSLError):
                received.result(timeout=5)

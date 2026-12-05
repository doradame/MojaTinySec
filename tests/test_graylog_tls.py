from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from queue import Queue
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Event, Thread
import unittest

from mojatinysec import Audit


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

    def settings(self, port, name):
        return {
            "host": "127.0.0.1", "port": port, "transport": "tls", "server_name": name,
            "ca_file": str(self.directory / "ca.pem"),
            "client_cert": str(self.directory / "sender.pem"), "client_key": str(self.directory / "sender.key"),
        }

    def send(self, port, component, name):
        settings = self.directory / ("instance.json" if component == "instance" else "audit.json")
        settings.write_text(json.dumps({"graylog": self.settings(port, name)}))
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

    def test_log_source_is_distinct_from_the_gelf_host_and_keeps_the_legacy_field(self):
        with ThreadPoolExecutor(max_workers=1) as pool, socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(4)
            received = pool.submit(self.receive, listener)
            settings = self.settings(listener.getsockname()[1], "collector.example.test")
            output = StringIO()
            audit = Audit({**settings, "source": "probe-fixture"}, component="instance")
            with redirect_stdout(output):
                audit.emit("ban", source="apache-fixture")
                audit.close(timeout=5)
            message = received.result(timeout=5)
            self.assertEqual(message["host"], "probe-fixture")
            self.assertEqual(message["_log_source"], "apache-fixture")
            self.assertEqual(message["_source"], "apache-fixture")
            self.assertEqual(json.loads(output.getvalue())["source"], "apache-fixture")

    def test_delivery_losses_include_events_discarded_during_tls_retry_backoff(self):
        with socket.socket() as unavailable, redirect_stdout(StringIO()) as output:
            unavailable.bind(("127.0.0.1", 0))
            options = self.settings(unavailable.getsockname()[1], "collector.example.test")
            audit = Audit(options, component="instance")
            for _ in range(3):
                audit.emit("ban")
            audit.close(timeout=5)

        events = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(sum(event["event"] == "graylog_tls_unavailable" for event in events), 1)
        self.assertEqual([event["dropped"] for event in events if event["event"] == "graylog_delivery_dropped"], [1, 2])
        self.assertFalse(audit.sent)

    def test_queue_full_warnings_report_the_number_of_discarded_events(self):
        with socket.socket(type=socket.SOCK_DGRAM) as receiver, redirect_stdout(StringIO()) as output:
            receiver.bind(("127.0.0.1", 0))
            audit = Audit({})
            audit.graylog = {"host": "127.0.0.1", "port": receiver.getsockname()[1]}
            audit.outbox = Queue(maxsize=1)
            for _ in range(4):
                audit.emit("ban")

            drain = Event()

            def forward():
                if drain.wait(timeout=4):
                    audit.forward()

            audit.worker = Thread(target=forward, daemon=True)
            audit.worker.start()
            audit.close(timeout=0)
            drain.set()
            audit.worker.join(timeout=4)
            self.assertFalse(audit.worker.is_alive(), "The retired worker remained alive after draining the full queue")

        events = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(sum(event["event"] == "ban" for event in events), 4)
        self.assertEqual([event["dropped"] for event in events if event["event"] == "graylog_queue_full"], [1, 2])

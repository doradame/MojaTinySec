import json
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext, redirect_stdout
from http.client import HTTPConnection
from io import StringIO
from pathlib import Path
from queue import Queue
from threading import Event, Thread
from unittest.mock import Mock, patch

import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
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
                              text=True, capture_output=True, timeout=10, check=False)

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

    def test_tls_reconnects_after_backoff_and_refreshes_the_remote_address(self):
        audit = Audit({})
        audit.graylog = self.settings(12201, "collector.example.test")
        restored, refreshed = Mock(), Mock()
        context = Mock()
        context.wrap_socket.side_effect = [restored, refreshed]
        clock = Mock()
        payloads = iter(((10, {"short_message": "offline"}), (11, {"short_message": "backoff"}),
                         (60, {"short_message": "restored"}), (1000, {"short_message": "refreshed"})))

        def next_payload():
            item = next(payloads, None)
            if item is not None:
                clock.return_value, payload = item
                return payload
            return None

        with (patch.object(audit, "next_payload", side_effect=next_payload),
              patch("mojatinysec.time.monotonic", clock),
              patch("mojatinysec.ssl.create_default_context", return_value=context),
              patch("mojatinysec.socket.create_connection",
                    side_effect=[OSError("offline"), nullcontext(None), nullcontext(None)]) as connect,
              redirect_stdout(StringIO()) as output):
            audit.forward_tls()
        self.assertEqual(connect.call_count, 3)
        restored.sendall.assert_called_once_with(b'{"short_message": "restored"}\0')
        refreshed.sendall.assert_called_once_with(b'{"short_message": "refreshed"}\0')
        restored.close.assert_called_once()
        refreshed.close.assert_called_once()
        self.assertTrue(audit.sent)
        events = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(sum(event.get("dropped", 0) for event in events), 2)

    def test_full_queue_and_shutdown_report_separate_loss_counts(self):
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
            audit.close(timeout=0)
            drain.set()
            audit.worker.join(timeout=4)
            self.assertFalse(audit.worker.is_alive(), "The retired worker remained alive after shutdown")
            self.assertFalse(audit.sent)

        events = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(sum(event["event"] == "ban" for event in events), 4)
        self.assertEqual([event["dropped"] for event in events if event["event"] == "graylog_queue_full"], [1, 2])
        self.assertEqual([event["dropped"] for event in events if event["event"] == "graylog_shutdown_dropped"], [1])

    def test_coordinator_sigterm_reports_events_left_during_a_stalled_tls_connection(self):
        state = self.directory / "fleet.sqlite3"
        hub.initialize(state, "https://fleet.example.test:8443", 2, 600, 120)
        _, invite = fleet.decode_invite(hub.create_invite(state, "fixture"))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]

        with socket.create_server(("127.0.0.1", 0)) as collector:
            collector.settimeout(4)
            config = self.directory / "audit.json"
            config.write_text(json.dumps({"graylog": self.settings(collector.getsockname()[1], "collector.example.test")}))
            config.chmod(0o600)
            command = [sys.executable, str(CLI), "fleet", "--state", str(state), "serve", "--port", str(port)]
            with subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as coordinator:
                try:
                    stalled, _ = collector.accept()
                    with stalled, closing(HTTPConnection("127.0.0.1", port, timeout=2)) as client:
                        payload = json.dumps({"invite": invite, "token": secrets.token_urlsafe(32)})
                        client.request("POST", "/v1/join", payload, {"Content-Type": "application/json"})
                        response = client.getresponse()
                        self.assertEqual(response.status, 200)
                        self.assertEqual(json.loads(response.read())["probe"], "fixture")
                        coordinator.terminate()
                        output, error = coordinator.communicate(timeout=3)
                    self.assertEqual(coordinator.returncode, 0, error)
                finally:
                    if coordinator.poll() is None:
                        coordinator.kill()

        events = [json.loads(line) for line in output.splitlines()]
        self.assertIn("fleet_join", {event["event"] for event in events})
        self.assertEqual([event["dropped"] for event in events if event["event"] == "graylog_shutdown_dropped"], [1])

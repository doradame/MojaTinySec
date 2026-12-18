import contextlib
import io
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import mojatinysec as sec
import mojatinysec_console as console
import mojatinysec_coordinator as hub
import mojatinysec_fleet as fleet
import mojatinysec_services as services
import mojatinysec_watchdog as watch


class ServiceReports(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.args = SimpleNamespace(config=self.root / "cfg", docker_socket=None, ca_file=None, publish=False,
                                    tls=[("example.org", "443"), ("error.example.org", "443")])
        self.raw = {"mode": "enforce", "scope": {"interfaces": ["eth0"], "tcp": [443, 993]},
                    "port_policies": [{"name": "mail", "tcp": [993], "geo": {
                        "mode": "allow", "countries": ["IT"], "database": "/private/countries", "format": "dbip"}}],
                    "reputation": {"reportedip_file": "/private/feed"},
                    "fleet": {"credentials": "/private/token", "mode": "enforce", "report_services": True}}
        self.args.config.write_text(json.dumps(self.raw))
        self.config = sec.Config(self.args.config)
        self.now = int(time.time())
        self.active = sec.active_report(self.config, fingerprint="f"*64)
        self.listeners = {watch.endpoint("host", "tcp", 993, "::"), watch.endpoint("host", "tcp", 22, "0.0.0.0"),
                          watch.endpoint("docker", "tcp", 443, "0.0.0.0", 8443)}
        self.status = {"state": "active", "counters": [], "table_present": True}
        self.sync = {"mode": "enforce", "signals": [], "applied": 0, "feed_version": None}
        self.db = self.root / "fleet"
        hub.initialize(self.db, "https://fleet.example.org", 2, 600, 900)
        _, invite = fleet.decode_invite(hub.create_invite(self.db, "demo", self.now))
        self.token = secrets.token_urlsafe(32)
        hub.redeem(self.db, invite, self.token, self.now)

    def report(self):
        (self.root / "active.json").write_text(json.dumps(self.active))
        cert = {"certificate": {"public_key": "id-ecPublicKey", "curve": "P-256", "authentication": "classical",
                                "expires_at": "2038-01-01T00:00:00+00:00", "issuer_signature": "sha256WithRSAEncryption"},
                "key_exchange": {"group": "X25519MLKEM768", "kind": "hybrid"}, "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384"}
        addresses = [{"addr_info": [{"scope": "global", "local": ip} for ip in ("192.0.2.1", "2001:db8::1")]}]
        coverage = dict.fromkeys(watch.SOURCES, "complete")
        with (patch.object(sec, "RUN_DIR", self.root),
              patch.object(sec, "check_tls_endpoint", side_effect=[cert, ValueError("private diagnostic")]),
              patch.object(sec, "watchdog_inventory", return_value=(self.listeners, coverage)),
              patch.object(sec, "firewall_status", return_value=self.status),
              patch.object(watch, "command_output", return_value=json.dumps(addresses)),
              contextlib.redirect_stdout(io.StringIO()) as output):
            services.collect(sec, self.args)
        self.assertNotIn("private", output.getvalue())
        return json.loads(output.getvalue())

    def test_inventory_and_crypto_end_to_end(self):
        report = self.report()
        self.assertEqual(report["firewall"], "active")
        rows = {r[2]: r for r in report["bindings"]}
        self.assertEqual(rows[993][-1], ["geo_allow"])
        self.assertEqual(rows[443][-1], ["reportedip", "fleet", "local_bans"])
        self.assertEqual(rows[22][-2:], ["outside", []])
        reply = {}
        hub.sync(self.db, self.token, {**self.sync, "services": report}, self.now, optional_reply=reply)
        self.assertEqual(reply["services_ack"], fleet.signal_receipt(report))
        data = hub.dashboard_data(self.db, self.now, probe="demo")
        self.assertEqual(data["leases"], [])
        self.assertEqual(data["signals"], [])
        self.assertNotIn("services", console.export(data, self.now))
        self.assertNotIn("services", hub.exposure_view(self.db, self.now)["probes"][0])
        html = console.render(data, self.now, lang="it", view="services")
        for value in ("192.0.2.1", "2001:db8::1", "[::]:993/tcp", "443/tcp → 8443", "Fuori ambito",
                      "P-256", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", "Classico", "Ibrido",
                      "Verifica fallita", "Paesi ammessi"):
            self.assertIn(value, html)
        self.assertIn("Stale", console.render(data, self.now + 901, view="services"))
        self.assertEqual(hub.dashboard_data(self.db, self.now, probe="other")["services"], [])
        hub.revoke(self.db, "demo", self.now)
        with hub.database(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM service_reports").fetchone()[0], 0)

    def test_policy_drift_and_destination_limits(self):
        self.active["scope"]["interfaces"] = ["other"]
        self.assertEqual(self.report()["firewall"], "unverified")
        self.raw["scope"]["destinations"] = ["192.0.2.3"]
        config = sec.Config(raw=self.raw)
        for ip, expected in (("::", "outside"), ("0.0.0.0", "restricted"), ("192.0.2.1", "outside")):
            item = watch.endpoint("host", "tcp", 443, ip)
            self.assertEqual(services.controls(config, item)[0], expected)
        self.active = sec.active_report(self.config, expiry=self.now + 120)
        self.assertEqual(self.report()["firewall"], "trial")
        self.status["state"] = "degraded"
        self.assertEqual(self.report()["firewall"], "degraded")

    def test_no_implicit_reporting_or_legacy_extension(self):
        probe = fleet.Probe("https://fleet.example.org", "unused", "observe", False, None, sec.Audit({}))
        report = self.report()
        with (patch.object(probe, "service_inventory", return_value=report) as read,
              patch.object(fleet, "request", return_value={"coordinator": fleet.identity()}) as request):
            probe.exchange(self.sync, None)
            probe.exchange(self.sync, None)
            read.assert_not_called()
            probe.report_services = True
            probe.coordinator = {**fleet.identity(), "capabilities": []}
            probe.exchange(self.sync, None)
            self.assertNotIn("services", request.call_args.args[2])
            read.assert_not_called()
            request.return_value["services_ack"] = fleet.signal_receipt(report)
            probe.exchange(self.sync, None)
            self.assertEqual(request.call_args.args[2]["services"], report)
            probe.exchange(self.sync, None)
            self.assertNotIn("services", request.call_args.args[2])
            probe.services_ack = None
            with patch.object(fleet, "MAX_REQUEST", 128):
                probe.exchange(self.sync, None)
                self.assertNotIn("services", request.call_args.args[2])

    def test_reject_invalid_telemetry_and_prune_old_data(self):
        report = self.report()
        for bad in ({"sampled": self.now - 1000}, {"sampled": self.now + 300},
                    {"tls": [dict(report["tls"][0], host="<script>")]}, {"tls": [None]},
                    {"bindings": [[]]}, {"addresses": ["private/path"]}, {"secret": "unsafe"}):
            with self.assertRaises(ValueError):
                hub.sync(self.db, self.token, {**self.sync, "services": report | bad}, self.now)
        hub.sync(self.db, self.token, {**self.sync, "services": report}, self.now)
        hub.sync(self.db, self.token, self.sync, self.now + 90000)
        self.assertEqual(hub.dashboard_data(self.db, self.now + 90000)["services"], [])

    def test_local_limits(self):
        self.listeners = {watch.endpoint("host", "tcp", i, "::") for i in range(1, 150)}
        report = self.report()
        self.assertEqual(report["total"], 149)
        self.assertEqual(len(report["bindings"]), services.MAX_ROWS)
        self.assertLessEqual(len(services.encode(report)), services.MAX_BYTES)
        self.args.publish = True
        self.raw["fleet"]["report_services"] = False
        self.args.config.write_text(json.dumps(self.raw))
        with self.assertRaisesRegex(ValueError, "report_services"):
            services.collect(sec, self.args)
        with patch.object(services, "PATH", self.root / "test"):
            services.PATH.write_text(json.dumps(report))
            services.PATH.chmod(0o666)
            with self.assertRaises(ValueError):
                services.read(self.now)

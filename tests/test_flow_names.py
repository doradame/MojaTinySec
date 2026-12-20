# SPDX-License-Identifier: MIT
"""Synthetic observations only. No privileges or public DNS needed."""

import ipaddress
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from mojatinysec_egress import baseline, collector, correlate, names, nominal, owners, sensor, sessions, wire
from mojatinysec_egress.store import Store

NAME = "chatgpt.com"
IP = "192.0.2.42"
HOST = "192.0.2.1"
KEY = ("tcp", HOST, 33000, IP, 443)
UNIT = "dev-tools.service", "a"*16, "unit"


def batch(stamp, cases):
    w = collector.Window(stamp-60, [])
    w.details = names.Details()
    for process, sni, ip, state in cases:
        key = (*KEY[:3], ip, 443)
        k = w.observe(key, UNIT, stamp-5, stamp-5, 1, process)
        dns = ("matched", "workload", sni, 1, 60)
        if state == "expired":
            dns = ("expired", "unknown", "", 0, 0)
        elif not sni:
            dns = ("candidate", "workload", NAME, 1, 60)
        w.details.add(k, stamp-5, stamp-5, 1, ("unit", UNIT[0], process, "", "",
                      "visible" if sni else "not_observed", sni, *dns))
    return wire.validate(w.batches(stamp)[0], stamp)


NORMAL = ("codex", NAME, IP, "")
SIX = [NORMAL, ("codex", "other.example", IP, ""), ("curl", NAME, IP, ""),
       ("codex", NAME, "192.0.2.44", ""), ("codex", NAME, IP, "expired"), ("codex", "", IP, "")]


def study(store, end):
    start = end-7*86400
    with store.db() as db:
        plan = baseline.learn(db, "demo", "alice", start, 7, "UTC", "Development tooling", [], [], "")
        quality = wire.encode(dict.fromkeys(wire.METRICS, 0)).decode()
        db.executemany("INSERT INTO windows VALUES('demo',?,?,?,?,1,1,0)",
                       ((str(t), t-60, t, quality) for t in range(start+60, end+1, 60)))
    for i in range(3):
        at = end-86400*(i+1)
        assert store.accept("demo", batch(at, [NORMAL, ("codex", NAME, "192.0.2.43", "")]), at)
    return plan


def vec(b, size=2):
    return len(b).to_bytes(size, "big")+b


def hello(host, ech=False):
    extension = b"\0\0"+vec(vec(b"\0"+vec(host))) if host else b""
    if ech:
        extension += b"\xfe\x0d\0\0"
    body = bytes(34)+b"\0\0\2\x13\1\1\0"+vec(extension)
    raw = b"\1"+vec(body, 3)
    return b"\x16\3\3"+vec(raw[:15])+b"\x16\3\3"+vec(raw[15:])


def dns(ip=IP, ttl=20, answer=True):
    ptr = b"\xc0\x0c"
    rr = 28 if ":" in ip else 1
    query = b"\x07chatgpt\x03com\0"+struct.pack("!HH", rr, 1)
    hdr = struct.pack("!6H", 17, 0x8180 if answer else 256, 1, 2 if answer else 0, 0, 0)
    if not answer:
        return hdr+query
    other = b"\x03cdn"+ptr
    return (hdr+query+ptr+struct.pack("!HHI", 5, 1, 12)+vec(other)
            +other+struct.pack("!HHI", rr, 1, ttl)+vec(ipaddress.ip_address(ip).packed))


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root/"observations", Mock())
        self.now = 1800000000

    def test_six_openings_and_delayed_delivery(self):
        end = self.now
        plan = study(self.store, end)
        with self.store.db() as db:
            page = nominal.snapshot(self.store, db, "demo", "alice", end-604800, end, end)
            self.assertNotIn(NAME, json.dumps(page))
            row, = page["records"]
            self.assertEqual(row["days"], 3)
            self.assertEqual(row["counts"], {IP: 3, "192.0.2.43": 3})
            prop = {"probe": "demo", "base": 0, "plan": plan, "observed": row, "evidence": row["key"], "choice": "expected",
                        "confidence": "supported", "reason": "role_match"}
            nominal.validate_proposal(page, prop)
            nominal.decide(db, "demo", "alice", end, 0, "Verified role", plan, end-604800, end,
                           prop, "expected", page["coverage"])
        b = batch(end+60, SIX)
        for _ in range(2):
            self.assertEqual(self.store.accept("demo", b, end+60), wire.digest(b))
        self.assertTrue(self.store.accept("demo", batch(end-10, [NORMAL]), end+61))
        with self.store.db() as db:
            self.assertEqual(dict(db.execute("SELECT status,sum(count) FROM connections WHERE revision=1 GROUP BY status")),
                             {"expected": 2, "review": 2, "unverified": 2})
            self.assertEqual(db.execute("SELECT sum(count) FROM observations WHERE revision=1").fetchone()[0], 6)
            self.assertEqual(db.execute("SELECT sum(count) FROM connections WHERE revision=0").fetchone()[0], 7)
            self.assertEqual(nominal.at(db, "demo", end-1, end+1), (-1, {}))
            self.assertEqual(baseline.publish(db, "demo", "alice", end+90, 1, "Restore", [], "", restore=0), 2)
            self.assertEqual(baseline.active(db, "demo"), (2, {}))

    def test_projection_and_invalid_counts(self):
        b = batch(self.now, SIX)
        file = self.root/"first.json"
        caps = ["flow-context-v2", "flow-endpoints-v1"]
        self.assertEqual(wire.negotiated(file, b, caps, True), b)
        with self.assertRaises(ValueError):
            wire.negotiated(file, b, caps, False)
        old = batch(self.now, SIX)
        self.assertEqual(wire.negotiated(file, old, [], False), wire.legacy(old))
        self.assertEqual(wire.negotiated(file, old, caps, True), wire.legacy(old))
        b["names"][0][3] += 1
        self.assertIsNone(self.store.accept("demo", b, self.now))
        with self.store.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM receipts").fetchone()[0], 0)

    def test_user_aliases(self):
        root = "/user.slice/user-0.slice/"
        service = sessions.label(root+"user@0.service/app.slice/build.service", 42, {"0": "dev"})
        self.assertEqual(service[2], "user_service")
        self.assertTrue(service[0].startswith("dev."))
        for n in (1, 2):
            scope = root+f"session-{n}.scope/child"
            self.assertEqual(sessions.label(scope, n, {})[0], "-")
            self.assertEqual(sessions.label(scope, n, {"0": "dev"})[::2], ("dev", "user_session"))
        self.assertIsNone(sessions.label(root+"other", 0, {}))
        with self.assertRaises(ValueError):
            owners.config({"user_sessions": {"123": "dev"}})

    def test_hello_records_and_overlap(self):
        raw = hello(b"ChatGPT.com")
        self.assertIsNone(sensor.hello(raw[:-2]))
        self.assertEqual(sensor.hello(raw), ("visible", NAME))
        self.assertEqual(sensor.hello(hello(b"")), ("absent", ""))
        self.assertEqual(sensor.hello(hello(b"outer.example", True)), ("outer_only", ""))
        stream = sensor.Stream(42, 0)
        stream.feed(47, raw[4:])
        stream.feed(43, raw[:6])
        stream.feed(43, raw[:6])
        self.assertEqual(stream.data, raw)
        with self.assertRaises(ValueError):
            stream.feed(43, b"z")

    def test_dns_chain_and_time(self):
        for ip in (IP, "2001:db8::1"):
            self.assertEqual(sensor.dns(dns(ip))[1], [(ip, 12)])
            self.assertEqual(sensor.dns(dns(ip, 0))[1], [])
        join = correlate.Correlator({"flow_names": {"dns": True, "tls": True, "send": True}})
        resolver = ("udp", HOST, 33333, "192.0.2.53", 53)
        question, answers = sensor.dns(dns())
        join.event(["answer", resolver, 3, question, answers], 4, {HOST})
        self.assertFalse(join.answers)
        join.event(["query", resolver, 1, question], 4, {HOST})
        join.event(["answer", resolver, 3, question, answers], 4, {HOST})
        self.assertEqual(join.dns(IP, 2, UNIT, NAME)[0], "missing")
        self.assertEqual(join.dns(IP, 4, UNIT, NAME)[:2], ("matched", "host"))
        join.pending_queries[resolver] = (1, UNIT)
        self.assertEqual(join.dns(IP, 4, UNIT, NAME)[:2], ("matched", "workload"))
        self.assertEqual(join.dns(IP, 15, UNIT, NAME)[0], "expired")

    def test_private_suffixes_and_send_switch(self):
        for send in (False, True):
            join = correlate.Correlator({"flow_names": {"tls": True, "send": send, "exclude": ["private.example"]}})
            join.event(["tls", KEY, 5, "visible", "sentinel.private.example"], 5, {HOST})
            window = collector.Window(100, [])
            who = Mock(context={}, host=1, namespaces={1: (1, {HOST})})
            who.resolve.return_value = ({KEY: UNIT}, False)
            who.proc_owners.return_value = ({KEY: UNIT}, False)
            with patch.object(join, "drain"):
                collector.flush({KEY: [110, 110, 1, 5*10**9]}, who, window, join=join)
            join.finish(11)
            b = wire.validate(window.batches(160)[0], 160)
            self.assertEqual("names" in b, send)
            self.assertNotIn("sentinel", json.dumps(b))
            if send:
                self.assertEqual(b["names"][0][9], "redacted")

    def test_uid_change_and_detached_tmux(self):
        cg = self.root/"user.slice/user-1000.slice/session-7.scope"
        cg.mkdir(parents=True)
        proc = self.root/"proc"
        proc.mkdir()
        path = "/user.slice/user-1000.slice/session-7.scope"
        for pid, parent, exe in (("221", "220", "/opt/codex"), ("220", "1", "/usr/bin/tmux")):
            folder = proc/pid
            folder.mkdir()
            (folder/"stat").write_text(f"{pid} (test) S {parent}"+" 1"*20)
            (folder/"exe").symlink_to(exe)
        current = proc/"221"
        (current/"status").write_text("Uid: 1000 1000 1000 1000")
        scopes = sessions.Sessions({"1000": {"alias": "dev-a", "binding": "a"*64}}, self.root)
        with patch.object(sessions, "binding", return_value="a"*64), patch.object(sessions, "ssh_session", return_value=False):
            scopes.refresh()
            item, login, mux = scopes.verify(current, path, float("inf"))
            self.assertEqual((item[0], login, mux), ("dev-a", "", "tmux_ancestor"))
            (current/"status").write_text("Uid: 1000 0 0 0")
            self.assertEqual(scopes.verify(current, path, float("inf"))[0][0], "-")
        with patch.object(sessions, "binding", return_value="b"*64):
            scopes.refresh()
            self.assertEqual(scopes.labels[cg.stat().st_ino][0], "-")

    def test_disjoint_user_detail_and_legacy_fallback(self):
        w = collector.Window(self.now-60, [])
        w.details = names.Details()
        for alias in ("dev-a", "dev-b"):
            key = w.observe(KEY, owners.UNKNOWN, self.now-1, self.now-1, 1)
            w.details.add(key, self.now-1, self.now-1, 1, ("user_session", alias, "codex", "ssh_session",
                          "tmux_ancestor", "visible", NAME, "matched", "workload", NAME, 1, 12))
        b = wire.validate(w.batches(self.now)[0], self.now)
        legacy = wire.validate(wire.legacy(b), self.now)
        self.assertEqual(legacy["rows"][0][9], 2)
        self.assertEqual(legacy["rows"][0][:3], list(owners.UNKNOWN))
        self.assertNotIn("codex", json.dumps(legacy))
        self.assertTrue(self.store.accept("demo", b, self.now))
        with self.store.db() as db:
            rows = db.execute("SELECT * FROM connections").fetchall()
            self.assertEqual(len({r["selector"] for r in rows}), 2)
            self.assertFalse(any(nominal.verified(r) for r in rows))

    def test_reuse_and_correlator_budget(self):
        join = correlate.Correlator({"flow_names": {"tls": True, "send": True}})
        window = collector.Window(100, [])
        window.details = names.Details()
        join.event(["tls", KEY, 5, "visible", NAME], 5, {HOST})
        for i in range(2):
            row = window.observe(KEY, UNIT, 101+i, 101+i, 1, "codex")
            join.add(window, row, KEY, UNIT, "codex", ("", ""), [101+i, 101+i, 1, 5*10**9+i], True)
        join.finish(12)
        join.finish(13)
        b = wire.validate(window.batches(160)[0], 160)
        self.assertEqual((b["names"][0][3], b["names"][0][9]), (2, "ambiguous"))
        self.assertNotIn(NAME, json.dumps(b))

    def test_large_evidence_preserves_base(self):
        w = collector.Window(100, [])
        w.details = names.Details()
        for i in range(256):
            row = w.observe((*KEY[:4], 8000+i), UNIT, 105, 105, 1, "codex")
            name = ".".join(["x"*60]*4)
            w.details.add(row, 105, 105, 1, ("unit", UNIT[0], "codex", "", "", "visible", name,
                                          "matched", "workload", name, 1, 20))
        batches = w.batches(160)
        self.assertEqual(len(batches), 8)
        self.assertEqual(sum(r[9] for b in batches for r in b["rows"]), 256)
        self.assertLess(sum(r[3] for b in batches for r in b["names"]), 256)
        self.assertTrue(all(len(wire.encode(wire.validate(b, 160))) <= 8192 for b in batches))

    def test_tcp_dns_and_reordering(self):
        events = []
        parser = sensor.Sensor([], True, events.append)
        client = ("tcp", HOST, 43000, "192.0.2.53", 53)
        server = ("tcp", client[3], 53, HOST, 43000)
        for key, seq, body in ((client, 10, vec(dns(answer=False))), (server, 50, vec(dns()))):
            for number, flags, part in ((seq, 2, b""), (seq+5, 16, body[4:]), (seq+1, 16, body[:4])):
                with patch.object(sensor, "packet", return_value=(key, number, flags, part)):
                    parser.read(b"", 1.0)
        self.assertEqual([e[0] for e in events], ["query", "answer"])
        self.assertEqual(events[1][-1], [(IP, 12)])
        parser.expire(7)
        self.assertFalse(parser.streams)

    def test_feature_discovery_and_lost_ack(self):
        import time

        import mojatinysec_fleet as fleet

        client = fleet.Probe("https://example.org", "key", "observe", None, None, Mock(), report_egress=True)
        request = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        reply = {"leases": [], "coordinator": fleet.identity(egress=True, flow_context=True),
                 "egress_features": ["flow-names-v1"], "server_time": int(time.time())}
        b = batch(self.now, SIX)
        path = self.root/"pending"
        path.write_bytes(wire.encode(b))
        with patch.object(fleet, "request", return_value=reply) as send, patch.object(wire, "read", return_value=(path, b)):
            client.exchange(request, [])
            self.assertNotIn("egress", send.call_args.args[2])
            client.exchange(request, [])
            self.assertEqual(send.call_args.args[2]["egress"], b)
            reply.pop("egress_features")
            client.exchange(request, [])
            client.exchange(request, [])
            self.assertNotIn("egress", send.call_args.args[2])
            self.assertTrue(path.exists())
            reply["egress_features"] = ["flow-names-v1"]
            reply["egress_ack"] = wire.digest(b)
            client.exchange(request, [])
            client.exchange(request, [])
            self.assertEqual(send.call_args.args[2]["egress"], b)
            self.assertFalse(path.exists())

    def test_risk_and_shared_dns_cannot_clear_a_warning(self):
        row = {"method": "unit", "workload": "dev.service", "risk": "flagged", "zone": "internet", "selector": "test",
                   "legacy": "old", "process": "curl", "tls": "visible", "sni": NAME, "revision": 2, "dns": "matched", "scope": "host"}
        rules = {"test": {"action": "expected", "dns": "strict"}, "old": {"action": "expected"}}
        self.assertEqual(nominal.classify(row, rules, []), "investigate")
        row["risk"] = "unlisted"
        self.assertEqual(nominal.classify(row, rules, []), "unverified")
        rules["test"]["dns"] = "sni_only"
        self.assertEqual(nominal.classify(row, rules, []), "expected")
        self.assertEqual(nominal.classify(row, rules, ["dev.service"]), "investigate")
        rules["old"]["action"] = "alert"
        self.assertEqual(nominal.classify(row, rules, []), "investigate")

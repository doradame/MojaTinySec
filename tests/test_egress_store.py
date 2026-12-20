import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import mojatinysec_fleet as fleet
from mojatinysec_egress import baseline, maturity, trends, wire
from mojatinysec_egress.enrich import Dataset
from mojatinysec_egress.store import Store


class HistoryTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.emit = Mock()
        self.now = 1800000000
        self.store = Store(self.root / "egress.db", self.emit)
        self.study = self.now - 7*86400
        self.name = "db.service"

    def batch(self, stamp, port=443, count=2):
        return wire.split([[self.name, "f"*16, "unit", "tcp", "192.0.2.1", port, "internet", stamp-32, stamp-8, count]],
                          stamp-60, stamp, {})[0]

    def ingest(self, stamp, **kwargs):
        batch = self.batch(stamp, **kwargs)
        self.assertEqual(self.store.accept("demo", batch, stamp), wire.digest(batch))
        return wire.digest([self.name, "unit", "tcp", "192.0.2.1", kwargs.get("port", 443)])[:24]

    def start(self, private=False):
        with self.store.db() as db:
            return baseline.learn(db, "demo", "alice", self.study, 7, "Europe/Rome", "Review database", [self.name]
                                  if private else [], [], "")

    def test_activity_counts_complete_parts_once_and_distinguishes_silence(self):
        from mojatinysec_egress.routes import activity

        stamp = self.now - 100
        rows = [self.batch(stamp, port=i+1)["rows"][0] for i in range(33)]
        first, second = wire.split(rows, stamp-60, stamp, {})
        first.update(v=2, incoming={"CA": 3}, sources=[["8.8.8.8", "udp", 53, "CA", 2]])
        data = {"days": 1, "ban_totals": [("demo", stamp//3600*3600, 340), ("hidden", stamp, 9)]}

        def read():
            return activity(self.store, {"demo"}, [], data, self.now)

        self.assertTrue(self.store.accept("demo", second, self.now))
        self.assertEqual(read()["minutes"], [])
        self.assertTrue(self.store.accept("demo", first, self.now))
        self.assertTrue(self.store.accept("demo", first, self.now))
        self.assertTrue(self.store.accept("hidden", first, self.now))
        self.assertEqual(read()["minutes"], [["demo", stamp//60*60, 3, 66, 1, 0]])
        self.assertEqual(read()["hours"], [["demo", stamp//3600*3600, 3, 66, 1, 0, 340]])
        empty = wire.split([], stamp, stamp+60, {})[0]
        self.assertTrue(self.store.accept("demo", empty, self.now))
        self.assertIn(["demo", (stamp+60)//60*60, None, 0, 1, 0], read()["minutes"])
        zero = wire.split([], stamp+60, stamp+100, {})[0]
        zero.update(v=2, incoming={})
        self.assertTrue(self.store.accept("demo", zero, self.now))
        self.assertIn(["demo", self.now//60*60, 0, 0, 1, 0], read()["minutes"])
        self.ingest(self.now+7500)
        with self.store.db(write=False) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM traffic_counts").fetchone()[0], 1)

    def test_hourly_silence_reported_zero_and_eviction(self):
        from mojatinysec_egress.routes import activity, flows

        hour = self.now//3600*3600
        stamp = hour-100
        scope = {"demo"}
        zero = wire.split([], stamp-60, stamp, {"evicted": 1})[0]
        zero.update(v=2, incoming={})
        self.assertTrue(self.store.accept("demo", zero, self.now))
        self.assertTrue(self.store.accept("demo", wire.split([], hour-60, hour, {})[0], self.now))
        graph = activity(self.store, scope, [], {"days": 1}, self.now)
        self.assertIn(["demo", hour-3600, 0, 0, 1, 1, 0], graph["hours"])
        self.assertIn(["demo", hour, None, 0, 1, 0, 0], graph["hours"])
        self.assertEqual(graph["reporting"], {"demo": stamp})
        self.assertEqual(flows(self.store, scope, self.now, 1), ([], []))

    def test_study_maturity_requires_clean_days_attribution_stability_and_cycles(self):
        self.start()
        self.ingest(self.study+120)
        self.ingest(self.now-90)

        def score(db, now=None):
            clean = []
            at = self.now if now is None else now
            self.store.coverage(db, "demo", self.study, min(at, self.now), clean=clean)
            return maturity.assess(db, baseline.study(db, "demo"), at, clean)

        with self.store.db() as db:
            plan = baseline.study(db, "demo")
            self.assertEqual(score(db)["good"], 0)
            db.executemany("INSERT INTO windows VALUES('demo',?,?,?,?,1,1,0)",
                           ((str(i), i-60, i, json.dumps(dict.fromkeys(wire.METRICS, 0)))
                            for i in range(self.study+60, self.now+1, 60)))
            result = score(db)
            self.assertEqual((result["good"], result["clean"], result["state"]), (7, 604800, "immature"))
            self.assertEqual(score(db, self.now-60)["state"], "learning")
            observed = datetime.fromtimestamp(self.study+7200, timezone.utc).strftime("%Y-%m-%dT%H:%M")
            for kind in maturity.CYCLES:
                maturity.record(db, plan, "alice", self.now,
                                {"observed": observed, "applicability": "observed", "cycle": kind, "reason": "verified"})
            self.assertEqual(score(db)["state"], "ready")
            self.assertEqual(score(db, self.now+181)["state"], "reassess")
            self.assertTrue(score(db, self.now+30*86400)["expired"])
            with patch.object(maturity, "LIMIT", 1):
                self.assertEqual(score(db)["state"], "reassess")
            db.execute("UPDATE observations SET method='unknown' WHERE first<?", (self.study+120,))
            self.assertEqual(score(db)["state"], "immature")
            db.execute("UPDATE observations SET method='unit'")
            db.execute("UPDATE windows SET received=0 WHERE start=?", (self.study+7200,))
            self.assertEqual((score(db)["confirmed"], score(db)["state"]), (0, "immature"))
            db.execute("UPDATE windows SET received=1")
            db.execute("UPDATE windows SET quality=? WHERE end<=?", (json.dumps(dict.fromkeys(wire.METRICS, 1)),
                                                                      self.study+7200))
            self.assertEqual(score(db)["good"], 6)
            db.execute("UPDATE windows SET quality=?", (json.dumps(dict.fromkeys(wire.METRICS, 0)),))
            self.assertEqual(baseline.active(db, "demo"), (0, {}))
        self.ingest(self.now+60, port=444)
        with self.store.db() as db:
            self.assertEqual(score(db, self.now+60)["changes"], 1)
            self.assertEqual(score(db, self.now+60)["state"], "reassess")
        self.ingest(self.now-180, port=888)
        with self.store.db() as db:
            self.assertEqual(score(db)["novelty"], 1)
            self.assertEqual(score(db)["state"], "reassess")
            db.execute("DELETE FROM observations")
            self.assertTrue(score(db)["quiet"])
            self.assertNotEqual(score(db)["state"], "ready")

    def test_deferred_review_keeps_previous_decision(self):
        plan = self.start()
        key = self.ingest(self.now-90)
        with self.store.db() as db:
            self.assertEqual(self.decide(db, plan, key, action="defer"), 0)
            self.assertEqual(self.decide(db, plan, key), 1)
            self.assertEqual(db.execute("SELECT action FROM decisions").fetchone()[0], "expected")
            self.assertEqual(tuple(db.execute("SELECT actor,action,reason FROM decision_history").fetchone()),
                             ("alice", "defer", "Ticket 123"))

    def test_scan_compares_complete_hours_once(self):
        bucket = self.now//3600*3600
        for day in reversed(range(14)):
            start = bucket-day*86400
            self.ingest(start+60, count=35 if day == 0 else 3)
            with self.store.db() as db:
                db.executemany("INSERT INTO windows VALUES('demo',?,?,?,'{}',1,1,0)",
                               [(str(t), t-60, t) for t in range(start+120, start+3601, 60)])
        for _ in range(2):
            trends.scan(self.store, "demo", bucket+3900)
        with self.store.db(write=False) as db:
            result = db.execute("SELECT count,context FROM alerts WHERE kind='volume_change'").fetchall()
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0][0], 35)
            self.assertEqual(json.loads(result[0][1])["earlier"], [[3, 1]]*3)

    def test_changes_require_comparable_windows(self):
        self.assertIsNone(trends.change((100, 25), [(2, 1)]*2))
        self.assertIsNone(trends.change((29, 1), [(2, 1)]*3))
        self.assertEqual(trends.change((30, 2), [(6, 2), (7, 2), (9, 3)]), "volume_change")
        self.assertEqual(trends.change((35, 29), [(28, 4), (30, 5), (28, 7)]), "cadence_change")
        self.assertIsNone(trends.change((35, 20), [(28, 4), (30, 5), (28, 7)]))

    def test_receipt_replay_restart_coverage_and_conflict(self):
        original = self.batch(self.now)
        self.ingest(self.now-180)
        ack = self.store.accept("demo", original, self.now)
        store = Store(self.store.path, self.emit)
        self.assertEqual(store.accept("demo", original, self.now+1), ack)
        original["rows"][0][-1] += 5
        self.assertIsNone(store.accept("demo", original, self.now+2))
        self.assertIsNone(store.accept("demo", {}, self.now))
        with store.db(write=False) as db:
            self.assertEqual(db.execute("SELECT SUM(count) FROM observations").fetchone()[0], 4)
            q = store.coverage(db, "demo", self.now-240, self.now)
            self.assertEqual((q["seconds"], q["gaps"], q["uncovered"]), (120, 1, 120))
            self.assertEqual(store.coverage(db, "other", self.study, self.now)["state"], "unknown")

    def decide(self, db, plan, key, revision=0, action="expected"):
        changes = [{"proposal": {"plan": plan, "probe": "demo", "base": revision,
                                 "choice": "ask", "evidence": key}, "action": action}]
        return baseline.publish(db, "demo", "alice", self.now, revision, "Ticket 123", changes, plan)

    def test_private_constraint_precedes_frequency_and_model(self):
        plan = self.start(True)
        for day in range(7):
            key = self.ingest(self.study+day*86400+60)
        with self.store.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM alerts WHERE kind='private_only'").fetchone()[0], 1)
            self.assertEqual(baseline.active(db, "demo"), (0, {}))
            with self.assertRaises(ValueError):
                self.decide(db, plan, key)
            self.assertEqual(self.decide(db, plan, key, action="reject"), 0)
            self.assertEqual(baseline.active(db, "demo"), (0, {}))

    def test_review_new_observations_without_reopening_a_rejection(self):
        from mojatinysec_egress import evidence
        plan = self.start()
        key = self.ingest(self.now-90)
        with self.store.db() as db:
            self.decide(db, plan, key, action="reject")
        self.ingest(self.now+60)
        new = self.ingest(self.now+120, port=444)
        with self.store.db() as db:
            snapshot = evidence.snapshot(self.store, db, "demo", self.now, self.now+180, {}, self.now+181, "plan")
            self.assertEqual([r["key"] for r in snapshot["records"]], [new])
            changes = [{"proposal": {"plan": plan, "probe": "demo", "base": 0, "choice": "ask", "evidence": new},
                        "action": "alert"}]
            self.assertEqual(baseline.publish(db, "demo", "alice", self.now+181, 0, "API", changes, plan,
                                              interval=(self.now, self.now+180)), 1)

    def test_partial_approval_conflict_reputation_and_rollback(self):
        plan = self.start()
        key = self.ingest(self.study+600)
        other = self.ingest(self.study+1200, port=444)
        with self.store.db() as db:
            self.assertEqual(self.decide(db, plan, key), 1)
        with self.assertRaises(ValueError), self.store.db() as db:
            self.decide(db, plan, other)
        data = self.root / "prefix.json"
        data.write_text(json.dumps({"source": "synthetic", "version": "2", "expires": self.now+86400,
                                    "networks": [["192.0.2.0/24", "IT", 64500, "flagged"]]}))
        self.store.data = Dataset(data)
        self.ingest(self.now+60)
        self.ingest(self.now+120, port=444)
        with self.store.db() as db:
            revision, rules = baseline.active(db, "demo")
            self.assertEqual((revision, list(rules)), (1, [key]))
            self.assertEqual(db.execute("SELECT count(*) FROM alerts WHERE kind='reputation'").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT count(*) FROM alerts WHERE kind='new_destination'").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT conformance FROM observations WHERE key=? AND revision=1",
                                        (key,)).fetchone()[0], "expected")
            self.assertEqual(db.execute("SELECT conformance FROM observations WHERE key=? AND revision=1",
                                        (other,)).fetchone()[0], "review")
            self.assertEqual(baseline.publish(db, "demo", "bob", self.now+180, 1, "Restore", [], "", restore=0), 2)
            self.assertEqual(baseline.active(db, "demo"), (2, {}))
            self.assertEqual(baseline.active(db, "demo", 1)[1], rules)

    def test_egress_sent_only_when_negotiated_and_fitting(self):
        batch = self.batch(self.now)
        file = self.root / "batch"
        file.write_text("pending")
        probe = fleet.Probe("https://example.org", "key", "observe", None, None, Mock(), report_egress=True)
        base = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        reply = {"leases": [], "coordinator": fleet.identity(egress=True), "server_time": int(time.time())}
        with patch.object(fleet, "request", return_value=reply) as send, patch.object(wire, "read", return_value=(file, batch)):
            probe.exchange(base, [])
            self.assertNotIn("egress", send.call_args.args[2])
            probe.exchange(base, [])
            self.assertEqual(send.call_args.args[2]["egress"], batch)
            self.assertTrue(file.exists())
            with patch.object(fleet, "MAX_REQUEST", len(wire.encode(base))+4):
                probe.exchange(base, [])
                self.assertNotIn("egress", send.call_args.args[2])
            reply["egress_ack"] = wire.digest(batch)
            probe.exchange(base, [])
            self.assertFalse(file.exists())
            file.write_text("pending")
            with patch.object(wire, "acknowledge"):
                del wire.acknowledge
                with patch.dict(os.environ, MTS_EGRESS_ACK="1"):
                    probe.exchange(base, [])
                    self.assertTrue(file.exists())
                    probe.audit.emit.assert_any_call("egress_ack_failed", 4)
                with patch.dict(os.environ, MTS_EGRESS_ACK="0"):
                    probe.exchange(base, [])
                    self.assertFalse(file.exists())

    def test_process_context_requires_peer_support(self):
        batch = self.batch(self.now)
        batch.update(v=2, incoming={"FR": 4})
        batch["rows"][0].append("python3")
        probe = fleet.Probe("https://example.org", "key", "observe", None, None, Mock(), report_egress=True)
        base = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        reply = {"leases": [], "coordinator": fleet.identity(egress=True, flow_context=True), "server_time": int(time.time())}
        self.assertIn(fleet.FLOW_CONTEXT, reply["coordinator"]["capabilities"])
        self.assertLessEqual(len(reply["coordinator"]["capabilities"]), 16)
        probe.coordinator = fleet.identity(egress=True)
        with patch.object(fleet, "request", return_value=reply) as send, patch.object(wire, "read", return_value=(None, batch)):
            probe.exchange(base, [])
            self.assertEqual(send.call_args.args[2]["egress"], wire.legacy(batch))
            probe.exchange(base, [])
            self.assertEqual(send.call_args.args[2]["egress"], batch)

    def test_inbound_detail_negotiated_separately(self):
        batch = self.batch(self.now)
        batch.update(v=2, incoming={"FR": 4}, sources=[["8.8.8.8", "tcp", 443, "FR", 3]])
        probe = fleet.Probe("https://example.org", "key", "observe", None, None, Mock(), report_egress=True)
        base = {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}
        reply = {"leases": [], "coordinator": fleet.identity(egress=True, flow_context=True), "server_time": int(time.time())}
        probe.coordinator = fleet.identity(egress=True, flow_context=True)
        probe.coordinator["capabilities"].remove(fleet.FLOW_ENDPOINTS)
        with patch.object(fleet, "request", return_value=reply) as send, patch.object(wire, "read", return_value=(None, batch)):
            probe.exchange(base, [])
            self.assertNotIn("sources", send.call_args.args[2]["egress"])
            self.assertEqual(send.call_args.args[2]["egress"]["incoming"], {"FR": 4})
            probe.exchange(base, [])
            self.assertEqual(send.call_args.args[2]["egress"], batch)

    def test_peer_feature_limits_preserve_old_readers(self):
        actual = fleet.identity(egress=True)
        self.assertEqual(actual["capabilities"], [*fleet.CAPABILITIES, fleet.EGRESS])
        self.assertLessEqual(len(actual["capabilities"]), 16)
        extended = dict(actual, capabilities=[f"future-{i}" for i in range(64)])
        self.assertEqual(fleet.peer_identity(extended), extended)
        with self.assertRaises(ValueError):
            fleet.peer_identity(dict(extended, capabilities=extended["capabilities"]+["overflow"]))

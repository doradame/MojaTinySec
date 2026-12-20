# SPDX-License-Identifier: MIT
"""Persistent requests for Inspector. Only authenticated Fleet operators publish decisions."""

import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from threading import Event, Thread
from urllib.parse import parse_qsl, urlencode

from mojatinysec_console import Actions, esc, page
from mojatinysec_coordinator import database
from mojatinysec_fleet import ADMIN_IDENTITY, NAME, hash_token

from . import baseline, blocks, evidence, maturity, nominal, routes, trends, wire
from . import context as correlation
from .baseline import note, require

SCHEMA = """
CREATE TABLE IF NOT EXISTS reviews(
 id TEXT PRIMARY KEY,probe TEXT,actor TEXT,mode TEXT,created INTEGER,due INTEGER,status TEXT,language TEXT,
 plan TEXT,base INTEGER,question TEXT,filters TEXT,start INTEGER,end INTEGER,snapshot TEXT,
 offset INTEGER,job TEXT,result TEXT,attempts INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS waiting ON reviews(status,due);
CREATE INDEX IF NOT EXISTS review_subject ON reviews(probe,created);
CREATE TABLE IF NOT EXISTS submissions(id TEXT PRIMARY KEY,created INTEGER,actor TEXT,hash TEXT);
"""


def schedule(db, key, probe, actor, mode, now, due, lang, plan, base, question, selected, start, end):
    require(db.execute("SELECT COUNT(*) FROM reviews WHERE status='pending'").fetchone()[0] < 256)
    require(db.execute("SELECT COUNT(*) FROM reviews WHERE actor=? AND created>?", (actor, now-60)).fetchone()[0] < 12)
    db.execute("""INSERT INTO reviews(id,probe,actor,mode,created,due,status,language,plan,base,question,filters,
                start,end,snapshot,offset,job,result) VALUES(?,?,?,?,?,?,'pending',?,?,?,?,?,?,?,'',0,'','[]')""",
               (key, probe, actor, mode, now, due, lang, plan, base, question, json.dumps(selected), start, end))


def windows(fields):
    result = json.loads(fields.get("maintenance") or "[]")
    for i in range(3):
        dates = [fields.get(f"{side}{i}", "") for side in ("start", "end")]
        if any(dates):
            require(isinstance(result, list) and all(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}", d)
                                                    for d in dates))
            result.append([int(datetime.fromisoformat(d).replace(tzinfo=timezone.utc).timestamp()) for d in dates])
    return result


def requested(fields):
    require(set(fields) == {"probe", "base", "plan", "lang", "action", "target", "key", "expires", "context"})
    require(NAME.fullmatch(fields["probe"]) and wire.ID.fullmatch(fields["key"]) and fields["lang"] in ("en", "it"))
    return fields["probe"], int(fields["base"]), fields["plan"]


class Desk:
    def __init__(self, server, readers, directory=None):
        self.server = server
        self.store = server.egress
        self.directory = Path(directory) if directory else None
        self.inspector = server.inspector
        self.policy = server.actions
        self.key = secrets.token_bytes(32)
        self.origin = self.policy.origin if self.policy else ""
        self.operators = self.policy.operators if self.policy else set()
        self.readers = json.loads(readers)
        require(isinstance(self.readers, dict) and all(ADMIN_IDENTITY.fullmatch(k) and isinstance(v, list)
                and len(v) <= 128 and all(isinstance(p, str) and NAME.fullmatch(p) for p in v)
                for k, v in self.readers.items()))
        with self.store.db(write=False) as db:
            db.executescript(SCHEMA+blocks.SCHEMA)
        self.block_admins = set(os.getenv("FLEET_BLOCK_ADMINS", "").split(",")) & self.operators
        self.name_viewers = set(os.getenv("FLEET_NAME_VIEWERS", "").split(",")) - {""}
        self.name_inspector = set(os.getenv("FLEET_NAME_INSPECTOR", "").split(",")) - {""}
        self.resolver = routes.Resolver()
        self.stop = Event()
        self.thread = None
        self.cleanup_at = 0
        self.enabled = bool(self.inspector and self.directory and self.operators)

        if self.inspector:
            self.inspector.outbound = partial(correlation.panel, self)

    def start(self):
        self.resolver.start(self.stop)
        self.thread = Thread(target=self.run, name="egress-review", daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=3)

    def allowed(self, actor):
        return bool(self.policy and self.policy.allowed(actor))

    def can_write(self, actor, probe, *, block=False):
        if not self.allowed(actor) or not probe:
            return False
        access = getattr(self.server, "access", None)
        if access:
            level = access.level(actor, probe)
            return level == "block" or (level == "manage" and not block)
        return probe in self.authorized(actor) and (not block or actor in self.block_admins)

    def enrollments(self, probes):
        if not probes:
            return {}
        with database(self.server.path) as db:
            return {name: hash_token(digest) for name, digest in db.execute(
                "SELECT name,token FROM probes WHERE revoked=0") if name in probes}

    def authorized(self, actor):
        if access := getattr(self.server, "access", None):
            return access.scope(actor)
        user = "basic-reader" if self.server.dashboard_auth == "basic" else actor
        with database(self.server.path) as db:
            retired = {row[0] for row in db.execute("SELECT probe FROM retired_probes")}
        return set(self.readers.get(user, [])) - retired

    def can_names(self, actor, probe):
        return bool(self.server.dashboard_auth == "authelia" and probe and actor in self.name_viewers and probe in self.authorized(actor))

    def check(self, actor, probe):
        require(self.can_write(actor, probe))
        with database(self.server.path) as db:
            require(db.execute("SELECT 1 FROM probes WHERE name=? AND revoked=0", (probe,)).fetchone())

    def preview(self, actor, fields, rule, now):
        it = fields["lang"] == "it"
        direction = {"in": ("Inbound", "Ingresso"), "out": ("Outbound", "Uscita")}[rule["direction"]][it]
        duration = {"900": "15 min", "3600": "1 h", "86400": "24 h", "604800": "7 d",
                    "0": "Fino a revoca" if it else "Until removed"}[rule["duration"]]
        values = {**fields, "action": "confirm_block", "expires": str(now + 180),
                  "target": json.dumps([fields["target"], rule], separators=(",", ":"), ensure_ascii=False)}
        values["sig"] = Actions.signature(self.key, actor, values)
        hidden = "".join(f'<input type=hidden name="{k}" value="{esc(v)}">' for k, v in values.items())
        back = esc("/?"+urlencode({"view": "egress", "probe": fields["probe"], "lang": fields["lang"]}))
        impact = ("Tutte le porte e i container sull’interfaccia configurata. Le risposte e le eccezioni locali restano escluse. "
                  "Il blocco è indipendente dalla modalità di osservazione. Verifica prima gli accessi di gestione, Fleet e DNS."
                  if it else "All ports and containers on the configured interface. Replies and local exemptions are excluded. "
                  "This block is independent of observe mode. Check management, Fleet and DNS access first.")
        return page(fields["lang"], f"""<main class="confirm"><section>
            <h2>{"Verifica blocco" if it else "Review block"} · {esc(fields["probe"])}</h2>
            <p>{direction} · <strong>{esc(rule["peer"])}</strong> · {duration}</p>
            <p>{esc(rule["reason"])}</p><p>{impact}</p>
            <form class=out-inputs method=post action="/admin/egress">{hidden}
            <button>{"Conferma blocco" if it else "Confirm block"}</button></form>
            <a href="{back}#peer-blocks">{"Annulla" if it else "Cancel"}</a></section></main>""")

    def submit(self, server, actor, body, now):
        pairs = parse_qsl(body, errors="strict", keep_blank_values=True, strict_parsing=True, max_num_fields=22)
        fields = dict(pairs)
        require(len(fields) == len(pairs))
        fingerprint = wire.digest(fields)
        signature = fields.pop("sig", "")
        args = {k: fields.pop(k) for k in ("reason", "decision", "role", "days", "timezone", "private",
                                             "maintenance", "cycle", "observed", "applicability", "question", "delay", "revision",
                                             "peer", "duration", "direction", "confirm", "start0", "end0", "start1", "end1", "start2", "end2") if k in fields}
        require(signature.isascii() and hmac.compare_digest(signature, Actions.signature(self.key, actor, fields))
                and now <= int(fields["expires"]) <= now+600)
        probe, base, plan = requested(fields)
        self.check(actor, probe)
        action, key, target = fields["action"], fields["key"], fields["target"]
        context = json.loads(fields["context"])
        location = "/?" + urlencode({"view": "egress", "probe": probe, "lang": fields["lang"], **context})
        with self.store.db() as db:
            old = db.execute("SELECT hash FROM submissions WHERE id=?", (key,)).fetchone()
            if old:
                require(old[0] == fingerprint)
                return location
            require(base == baseline.active(db, probe)[0] and plan == (baseline.study(db, probe) or {}).get("id", ""))
            db.execute("INSERT INTO submissions VALUES(?,?,?,?)", (key, now, actor, fingerprint))
            db.execute("DELETE FROM submissions WHERE created<?", (now-3600,))
            if action in ("block", "confirm_block", "unblock"):
                require(self.can_write(actor, probe, block=True))
                with database(server.path) as fleet_db:
                    node = fleet_db.execute("SELECT token FROM probes WHERE name=? AND revoked=0", (probe,)).fetchone()
                    require(node and hash_token(node[0]) == blocks.epoch(db, probe))
                if action != "unblock":
                    require(db.execute("SELECT 1 FROM peer_receipts WHERE probe=? AND seen BETWEEN ? AND ?",
                                       (probe, now-150, now)).fetchone())
                if action == "confirm_block":
                    require(not args)
                    target, args = json.loads(target)
                    args["confirm"] = "yes"
                proposed = blocks.change(db, probe, actor, action, target, key, args, now)
                if proposed:
                    db.rollback()
                    return self.preview(actor, fields, proposed, now)
                location += "#peer-blocks"
            elif action == "learn":
                role = args.get("role", "")
                private = [s.strip() for s in args.get("private", "").split(",") if s.strip()]
                maintenance = windows(args)
                new = baseline.learn(db, probe, actor, now, int(args.get("days", 0)), args.get("timezone", ""),
                                     role, private, maintenance, plan)
                db.execute("UPDATE reviews SET status='cancelled' WHERE probe=? AND mode='plan' AND status='pending'", (probe,))
                until = baseline.study(db, probe)["end"]
                schedule(db, key, probe, actor, "plan", now, until, fields["lang"], new, base, "", {}, now, until)
            elif action == "cycle":
                maturity.record(db, baseline.study(db, probe), actor, now, args)
            elif action in ("analyze", "changes", "analyze_names"):
                study = baseline.study(db, probe)
                require(study and study["end"] <= now)
                first, last = study["start"], study["end"]
                selected = {}
                if action == "analyze_names":
                    require(self.enabled and self.can_names(actor, probe) and probe in self.name_inspector)
                    selected = {"profile": "names"}
                if action == "changes":
                    first, last = max(last, now-int(context["days"])*86400), now
                    selected = evidence.filters(context)
                require(now-35*86400 <= first < last)
                schedule(db, key, probe, actor, "plan", now, now, fields["lang"], plan, base, "", selected, first, last)
            elif action == "ask":
                question = note(args.get("question", ""), 600)
                delay = int(args.get("delay") or 0)
                require(0 <= delay <= 10080)
                end = now + delay*60
                start = end-int(context.get("days", 1))*86400
                schedule(db, key, probe, actor, "ask", now, end, fields["lang"], plan, base, question,
                         evidence.filters(context), start, end)
            elif action == "cancel":
                require(db.execute("UPDATE reviews SET status='cancelled' WHERE id=? AND actor=? AND probe=? AND status='pending' "
                                   "AND job=''", (target, actor, probe)).rowcount)
            elif action == "restore":
                baseline.publish(db, probe, actor, now, base, args.get("reason"), [], "", restore=int(args.get("revision", -1)))
            elif action == "decide":
                review, _, ref = target.partition("/")
                row = db.execute("""SELECT result,start,end,actor,filters FROM reviews WHERE id=? AND probe=? AND plan=? AND base=?
                                AND status='done' AND mode='plan'""", (review, probe, plan, base)).fetchone()
                require(row)
                matches = [p for page in json.loads(row[0]) for p in page["items"] if p["evidence"] == ref]
                require(len(matches) == 1)
                if json.loads(row["filters"]).get("profile") == "names":
                    require(row["actor"] == actor and self.can_names(actor, probe))
                    coverage = self.store.coverage(db, probe, row["start"], row["end"])
                    nominal.decide(db, probe, actor, now, base, args.get("reason"), plan, row["start"], row["end"],
                                   matches[0], args.get("decision"), coverage)
                else:
                    baseline.publish(db, probe, actor, now, base, args.get("reason"),
                                     [{"proposal": matches[0], "action": args.get("decision")}], plan,
                                     interval=(row["start"], row["end"]))
            else:
                raise ValueError("unknown action")
        if action in ("confirm_block", "unblock"):
            server.emit("fleet_peer_block_requested", probe=probe, actor=actor, operation=action,
                        rule_id=key if action == "confirm_block" else target, duration=args.get("duration"),
                        direction=args.get("direction"))
        server.emit("fleet_egress_decision", probe=probe, actor=actor, operation=action, request=key, base=base)
        return location

    def run(self):
        while not self.stop.is_set():
            try:
                self.tick(int(time.time()))
            except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError, KeyError):
                self.server.emit("fleet_egress_review_unavailable")
                self.stop.wait(60)
            self.stop.wait(2)

    def tick(self, now):
        if self.cleanup_at <= now:
            self.cleanup_at = now+60
            with database(self.server.path) as fleet_db:
                probes = [r[0] for r in fleet_db.execute("SELECT name FROM probes WHERE revoked=0")]
            for probe in probes:
                if self.stop.is_set():
                    return
                trends.scan(self.store, probe, now)
            if self.directory:
                evidence.cleanup(self.directory, now)
        if not self.enabled:
            return
        with self.store.db() as db:
            db.execute("DELETE FROM reviews WHERE created<? AND status!='pending'", (now-35*86400,))
            row = db.execute("SELECT * FROM reviews WHERE status='pending' AND due<=? ORDER BY due LIMIT 1", (now,)).fetchone()
        if not row:
            return
        try:
            self.check(row["actor"], row["probe"])
            self.advance(row, now)
        except (ValueError, KeyError, TypeError, OSError, RecursionError, sqlite3.Error):
            with self.store.db() as db:
                db.execute("UPDATE reviews SET due=?,attempts=attempts+1,status=CASE WHEN attempts>=9 THEN 'incomplete' "
                           "ELSE 'pending' END WHERE id=? AND status='pending'", (now+min(600, 5*2**row["attempts"]), row["id"]))

    def advance(self, row, now):
        probe, actor, key = row["probe"], row["actor"], row["id"]
        snapshot, job, offset, result = row["snapshot"], row["job"], row["offset"], json.loads(row["result"])
        status = "pending"
        selected = json.loads(row["filters"])
        extended = selected.get("profile") == "names"
        if extended:
            require(self.can_names(actor, probe) and probe in self.name_inspector)
        if not snapshot:
            with self.store.db(write=False) as db:
                db.execute("BEGIN")
                if extended:
                    doc = nominal.snapshot(self.store, db, probe, actor, row["start"], row["end"], now)
                else:
                    doc = evidence.snapshot(self.store, db, probe, row["start"], row["end"], selected, now, row["mode"])
            require(doc["base"] == row["base"] and doc["plan"] == row["plan"])
            snapshot = evidence.publish(self.directory, doc)
            # Persist the immutable digest before attempting the idempotent API call.
        elif not job:
            body = {"snapshot": snapshot, "probe": probe, "offset": offset, "language": row["language"],
                    "mode": row["mode"], "text": row["question"], "key": wire.digest([key, offset])[:24]}
            job = self.inspector.call(actor, "POST", "egress", body)["id"]
            require(wire.ID.fullmatch(job))
        else:
            reply = self.inspector.call(actor, "GET", "jobs/"+job)
            require(now - max(row["created"], row["end"]) <= evidence.TTL)
            if reply["status"] == "done":
                item = reply["result"]
                require(item["snapshot"] == snapshot and item["offset"] == offset and item["base"] == row["base"]
                        and item["plan"] == row["plan"])
                page = evidence.page(self.directory, {"probe": probe, "snapshot": snapshot, "offset": offset}, now)
                require(page["v"] == (2 if extended else 1))
                if extended:
                    require(item.get("profile") == "inspector/egress-v2" and page["actor_ref"] == wire.digest(actor)[:24])
                observed = {r["key"]: r for r in page["records"]}
                require(item["examined"] == list(observed) and item["next"] == page["next"]
                        and item["coverage"] == page["coverage"] and item["truncated"] == page["truncated"])
                if row["mode"] == "plan":
                    require(1 <= len(item["items"]) <= 8 and [p["evidence"] for p in item["items"]] == list(observed))
                    for p in item["items"]:
                        require(p["probe"] == probe and p["snapshot"] == snapshot and p["base"] == row["base"]
                                and p["plan"] == row["plan"] and p["observed"] == observed[p["evidence"]]
                                and p["choice"] in ("ask", "expected", "alert", "investigate")
                                and p["confidence"] in ("limited", "supported") and isinstance(p["reason"], str))
                        if extended:
                            nominal.validate_proposal(page, p)
                else:
                    require(item["evidence"] in observed and item["observed"] == observed[item["evidence"]]
                            and isinstance(item["check"], str))
                result.append(item)
                if item["next"] is None or row["mode"] == "ask":
                    status = "done"
                else:
                    require(item["next"] == offset+8 and offset < 120)
                    offset += 8
                    job = ""
            elif reply["status"] not in ("queued", "running"):
                status = "incomplete"
        with self.store.db() as db:
            db.execute("""UPDATE reviews SET snapshot=?,job=?,offset=?,result=?,status=?,due=?,attempts=0
                       WHERE id=? AND status='pending'""", (snapshot, job, offset, wire.encode(result).decode(), status, now+2, key))
        if status != "pending":
            self.server.emit("fleet_egress_review", probe=probe, request=key, state=status)

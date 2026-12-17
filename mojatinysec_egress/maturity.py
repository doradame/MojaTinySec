# SPDX-License-Identifier: MIT
"""Advisory study checks on the coordinator. Never publishes policy."""

import json
import re
from datetime import datetime, timezone

from .baseline import note, require

DAY = 86400
CYCLES = ("backup", "update", "deploy")
LIMIT = 32768


def record(db, plan, actor, now, args):
    kind = args.get("cycle")
    require(plan and kind in CYCLES and plan["start"] <= now <= plan["start"]+35*DAY)
    observed = None
    stamp = args.get("observed")
    require(args.get("applicability") == ("observed" if stamp else "na"))
    if stamp:
        require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}", stamp))
        observed = int(datetime.fromisoformat(stamp).replace(tzinfo=timezone.utc).timestamp())
        require(plan["start"] <= observed < plan["end"] and observed <= now)
    reason = note(args.get("reason"), 160)
    db.execute("INSERT OR REPLACE INTO study_cycles VALUES(?,?,?,?,?,?,?)",
               (plan["probe"], plan["id"], kind, observed, reason, actor, now))


def assess(db, plan, now, clean):
    probe, start, end = plan["probe"], plan["start"], plan["end"]
    until = min(now, end)
    days = (end-start)//DAY
    daily = [0]*days
    for begin, last in clean:
        first = begin
        while first < last:
            day = (first-start)//DAY
            boundary = min(start+(day+1)*DAY, last)
            daily[day] += boundary-first
            first = boundary
    good = sum(value >= DAY*0.95 and until >= start+(i+1)*DAY for i, value in enumerate(daily))
    cycles = {}
    for row in db.execute("SELECT * FROM study_cycles WHERE probe=? AND plan=?", (probe, plan["id"])):
        stamp = row["observed"]
        covered = stamp is None or any(a <= stamp < b for a, b in clean)
        cycles[row["kind"]] = dict(row, covered=covered)
    confirmed = sum(r["covered"] for r in cycles.values())
    # Compare exact workload/method/protocol/IP/port keys. Do not mix the
    # viewer's filter with the study, or count an hourly bucket cut by an edge.
    total = known = 0
    early, late, after = set(), set(), set()
    limited = False
    rows = db.execute("""SELECT key,first,last,count,method FROM observations
                       WHERE probe=? AND first>=? AND last<=? LIMIT ?""", (probe, start, now, LIMIT+1))
    for index, row in enumerate(rows):
        if index == LIMIT:
            limited = True
            break
        if row["first"] >= end:
            after.add(row["key"])
        elif row["last"] < until:
            total += row["count"]
            if row["method"] != "unknown":
                known += row["count"]
            (late if row["first"] >= until-DAY else early).add(row["key"])
    changes = len(after - early - late)
    novelty = len(late - early)
    latest = db.execute("SELECT end,quality FROM windows WHERE probe=? AND end<=? AND parts=received "
                        "ORDER BY end DESC LIMIT 1", (probe, now)).fetchone()
    quality = json.loads(latest["quality"]) if latest else {}
    stale = latest is None or latest["end"] < now-180 or any(
        quality[k] for k in ("partial", "lost", "evicted", "excluded"))
    expired = now-start > 35*DAY
    if expired or limited or (now >= end and (stale or changes or novelty or not late)):
        state = "reassess"
    elif now < end:
        state = "learning" if good and total and not stale else "immature"
    elif good != days or not total or 100*known < 95*total or confirmed != len(CYCLES):
        state = "immature"
    else:
        state = "ready"
    return {"state": state, "good": good, "days": days, "clean": sum(daily), "total": total, "known": known,
                "novelty": novelty, "changes": changes, "limited": limited, "stale": stale, "expired": expired,
                "cycles": cycles, "confirmed": confirmed, "quiet": not late}

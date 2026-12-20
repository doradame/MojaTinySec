# SPDX-License-Identifier: MIT
"""Event-driven, read-only Watchdog triage."""

import hashlib
import json
import os
import re
import secrets
import socket
import stat
import time
from collections import Counter
from pathlib import Path

import mojatinysec_engine as engine
import mojatinysec_mcp as mcp
import mojatinysec_response as response
import mojatinysec_watchdog as watchdog

MAX_BATCH = 8
MAX_STATE_BYTES = 524288
ATTEMPT_INTERVAL = 60
MAX_MODEL_REPLY = 8192
MODEL_TIMEOUT = 4
RECOMMENDATIONS = ("observe", "review_exposure", "need_evidence", "hold_port")


def eligible(view, now, *, require_online=False):
    if not -30 <= now - view["exported_at"] <= watchdog.SUMMARY_TTL:
        return None
    candidates = {}
    observed_probes = set()
    for row in view["probes"]:
        summary = row["summary"]
        if require_online and not -30 <= now - row["last_sync"] <= 30:
            continue
        if not summary or not -30 <= now - summary["observed_at"] <= watchdog.SUMMARY_TTL:
            continue
        # Missing detail or a pending resolution cannot clear a previous review.
        if (not summary["tracking_partial"] and summary["confirmed"] == len(summary["findings"])
                and all(item["current"] for item in summary["findings"] if item["finding"] == "unexpected")
                and all(state in ("complete", "disabled") for state in summary["sources"].values())):
            observed_probes.add(row["probe"])
        for target in watchdog.confirmed_exposures(summary):
            reference, evidence = watchdog.exposure_evidence(row["probe"], summary["desired_revision"], target)
            candidates[reference] = evidence
    return candidates, observed_probes


def read_state(path):
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags), "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("the Shadow state must be a private operator-owned file")
            data = file.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return {"seen": {}, "attempt_after": 0, "view": "new"}
    if len(data) > MAX_STATE_BYTES:
        raise ValueError("Shadow state exceeds the size limit")
    try:
        raw = json.loads(data)
    except RecursionError as error:
        raise ValueError("invalid Shadow state") from error
    if (not isinstance(raw, dict) or raw.keys() - {"pending", "cursor"} != {"seen", "attempt_after", "view"}
            or not isinstance(raw.get("cursor", ""), str)
            or not isinstance(raw.get("pending", {}), dict) or len(raw.get("pending", {})) > MAX_BATCH
            or any(not re.fullmatch("[a-f0-9]{64}", key) or not isinstance(value, list) or len(value) != 3
                   or not isinstance(value[0], str) or not re.fullmatch("[a-f0-9]{32}", value[0])
                   or type(value[1]) is not int or type(value[2]) is not int or value[2] not in (1, 2)
                   for key, value in raw.get("pending", {}).items())
            or type(raw["attempt_after"]) is not int or raw["view"] not in ("new", "available", "unavailable")
            or not isinstance(raw["seen"], dict) or len(raw["seen"]) > 128 * watchdog.MAX_SUMMARY_FINDINGS
            or any(not re.fullmatch(r"[a-f0-9]{64}", key) or not isinstance(probe, str) or not mcp.NAME.fullmatch(probe)
                   for key, probe in raw["seen"].items())):
        raise ValueError("invalid Shadow state")
    return raw


def model_decision(path, evidence):
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in (0, os.geteuid()):
        raise ValueError("the model endpoint must be a trusted local Unix socket")
    deadline = time.monotonic() + MODEL_TIMEOUT
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(engine.remaining(deadline))
        connection.connect(str(path))
        if engine.peer_uid(connection) != info.st_uid:
            raise PermissionError("model socket peer did not match its owner")
        engine.send(connection, {"mode": "shadow", "evidence": evidence}, deadline)
        size, = engine.LENGTH.unpack(engine.receive_exact(connection, engine.LENGTH.size, deadline))
        if not 0 < size <= MAX_MODEL_REPLY:
            raise ValueError("model reply exceeds the size limit")
        reply = json.loads(engine.receive_exact(connection, size, deadline))
    if (not isinstance(reply, dict) or reply.keys() != {"recommendation", "reason", "evidence"}
            or reply["recommendation"] not in RECOMMENDATIONS or not isinstance(reply["reason"], str)
            or not 1 <= len(reply["reason"]) <= 500 or not reply["reason"].isprintable()
            or not isinstance(reply["evidence"], list) or not 1 <= len(reply["evidence"]) <= len(evidence)
            or any(not isinstance(key, str) or key not in evidence for key in reply["evidence"])
            or len(set(reply["evidence"])) != len(reply["evidence"])
            or (reply["recommendation"] == "hold_port" and len(reply["evidence"]) != 1)):
        raise ValueError("model reply did not reference the supplied evidence")
    return reply


def standing_grants(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_BATCH:
        raise ValueError(f"configure between one and {MAX_BATCH} autonomous exposure grants")
    grants = {}
    for grant in raw:
        if (not isinstance(grant, dict)
                or set(grant) != {"probe", "target", "revision", "desired_revision", "binding", "seconds"}
                or not isinstance(grant["desired_revision"], str)
                or not response.DIGEST.fullmatch(grant["desired_revision"])
                or type(grant["seconds"]) is not int or not isinstance(grant["binding"], dict)):
            raise ValueError("invalid autonomous exposure grant")
        try:
            endpoint = watchdog.endpoint(**grant["binding"])
        except TypeError as error:
            raise ValueError("autonomous exposure grant requires one exact binding") from error
        if endpoint is None:
            raise ValueError("autonomous exposure grant requires one non-loopback binding")
        reference, _ = watchdog.exposure_evidence(grant["probe"], grant["desired_revision"], endpoint)
        response.action_fields({"action": "hold_port", "id": "0" * 32, "probe": grant["probe"],
                                "target": grant["target"], "revision": grant["revision"], "evidence": reference,
                                "issued_at": 1, "expires_at": 1 + grant["seconds"]}, signed=False)
        if reference in grants:
            raise ValueError("autonomous exposure grants must select distinct evidence")
        grants[reference] = grant
    return grants


def assess(view_path, state_path, model_socket, now, *, grants=None):
    if Path(view_path).resolve() == Path(state_path).resolve():
        raise ValueError("the Shadow state and Fleet view require separate paths")
    mode = "shadow" if grants is None else "autonomous"
    try:
        view = mcp.read_view(view_path)
        observations = eligible(view, now, require_online=grants is not None)
    except (OSError, ValueError, RecursionError):
        observations = None

    with watchdog.state_lock(state_path):
        state = read_state(state_path)
        if observations is None:
            changed = state["view"] != "unavailable"
            if changed:
                state["view"] = "unavailable"
                watchdog.write_document(state_path, state)
            return {"mode": mode, "view": "unavailable", "changed": changed, "reviews": {}}

        candidates, complete_probes = observations
        counts = Counter()
        retained = {}
        for key, probe in state["seen"].items():
            if key not in candidates and probe in complete_probes:
                continue
            if counts[probe] < watchdog.MAX_SUMMARY_FINDINGS:
                counts[probe] += 1
                retained[key] = probe
        state["seen"] = retained
        new = candidates.keys() - retained.keys()
        pending = state.get("pending", {})
        if grants is not None:
            new.intersection_update(grants)
            for key, (identifier, issued, attempts) in list(pending.items()):
                if key not in grants or key not in retained:
                    del pending[key]
                elif hashlib.sha256(identifier.encode()).hexdigest() in view.get("admissions", ()):
                    del pending[key]  # Queued, even if subsequently cancelled. Never repeat.
                elif (attempts == 1 and key in candidates and "admissions" in view
                      and issued + response.LOCAL_COOLDOWN <= view["exported_at"] < issued + 86400):
                    new.add(key)
            state["pending"] = pending
        cursor = state.get("cursor", "")
        order = sorted(new, key=lambda key: (key <= cursor, key))
        fresh = {}
        reserved = counts.copy()
        for key in order:
            probe = candidates[key]["probe"]
            if key not in retained:
                if reserved[probe] >= watchdog.MAX_SUMMARY_FINDINGS:
                    continue
                reserved[probe] += 1
            fresh[key] = candidates[key]
            if len(fresh) == MAX_BATCH:
                break
        changed = state["view"] != "available"
        state["view"] = "available"
        result = {"mode": mode, "view": "available", "changed": changed, "reviews": {}}
        if fresh and model_socket is None and grants is None:
            result["reviews"] = fresh
        elif fresh and now >= state["attempt_after"]:
            # Record the attempt first so a crash cannot reset the inference budget.
            state["attempt_after"] = now + (ATTEMPT_INTERVAL if grants is None else response.LOCAL_COOLDOWN)
            state["cursor"] = next(iter(fresh))
            watchdog.write_document(state_path, state)
            if model_socket is None:
                # The exact standing grant is sufficient for deterministic reconciliation.
                selected = next(iter(fresh))
            else:
                try:
                    decision = model_decision(model_socket, fresh)
                except (OSError, ValueError, RecursionError):
                    return {**result, "model": "unavailable"}
                result["decision"] = decision
                selected = decision["evidence"][0] if decision["recommendation"] == "hold_port" else None
            if grants is not None:
                if selected:
                    fresh = {selected: fresh[selected]}
                    result["approval"] = selected
                    result["approval_id"] = secrets.token_hex(16)
                    state["cursor"] = selected
                    if "admissions" in view:
                        attempts = 2 if selected in pending else 1
                        pending[selected] = [result["approval_id"], now, attempts]
                elif model_socket:
                    fresh = {key: fresh[key] for key in decision["evidence"]}
            result["reviews"] = fresh
        if len(fresh) < min(len(new), MAX_BATCH):
            result["tracking"] = "partial"
        for key, review in result["reviews"].items():
            if result.get("decision", {}).get("recommendation") in ("observe", "need_evidence"):
                continue
            probe = review["probe"]
            if key in retained:
                continue
            if counts[probe] >= watchdog.MAX_SUMMARY_FINDINGS or len(retained) >= 128 * watchdog.MAX_SUMMARY_FINDINGS:
                result["tracking"] = "partial"
                continue
            counts[probe] += 1
            retained[key] = probe
        watchdog.write_document(state_path, state)
        return result

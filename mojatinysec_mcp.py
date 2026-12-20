# SPDX-License-Identifier: MIT
"""Read-only, stdio MCP access to a redacted Fleet exposure view."""

import json
import os
import re
import stat
import time
from pathlib import Path

import mojatinysec_watchdog as watchdog

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
MAX_FRAME = 16384
MAX_PROBES = 128
MAX_VIEW = MAX_PROBES * (watchdog.MAX_SNAPSHOT_BYTES + 128) + 32768
TOOL_SCHEMAS = [
    {"name": "fleet_status", "description": "List probe connectivity and the freshness of exposure observations.",
     "inputSchema": {"type": "object", "additionalProperties": False}, "annotations": {"readOnlyHint": True}},
    {"name": "get_probe_state", "description": "Read one probe's confirmed exposure findings and observation limits.",
     "inputSchema": {"type": "object", "required": ["probe"], "additionalProperties": False,
                     "properties": {"probe": {"type": "string", "pattern": NAME.pattern}}},
     "annotations": {"readOnlyHint": True}},
]


def validate_view(raw):
    if (not isinstance(raw, dict) or raw.keys() - {"admissions"} != {"exported_at", "probes"}
            or not isinstance(raw.get("admissions", []), list) or len(raw.get("admissions", [])) > 400
            or any(not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key) for key in raw.get("admissions", []))
            or type(raw["exported_at"]) is not int or not 1 <= raw["exported_at"] < 2**53
            or not isinstance(raw["probes"], list) or len(raw["probes"]) > MAX_PROBES):
        raise ValueError("invalid Fleet exposure view")
    probes = []
    labels = set()
    for entry in raw["probes"]:
        if not isinstance(entry, dict) or entry.keys() != {"probe", "last_sync", "summary"}:
            raise ValueError("invalid probe in exposure view")
        label, sync, summary = entry["probe"], entry["last_sync"], entry["summary"]
        if (not isinstance(label, str) or not NAME.fullmatch(label) or label in labels
                or type(sync) is not int or not 0 <= sync < 2**53):
            raise ValueError("invalid probe identity or timestamp in exposure view")
        labels.add(label)
        probes.append({**entry, "summary": watchdog.validate_summary(summary) if summary is not None else None})
    return {**raw, "probes": probes}


def read_view(path):
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_PATH)
    try:
        if os.fstat(directory).st_mode & 0o022:
            raise ValueError("Fleet exposure view directory has shared write access")
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        descriptor = os.open(path.name, flags, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(descriptor, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o027:
            raise ValueError("Fleet exposure view requires a regular private or group-readable file")
        data = file.read(MAX_VIEW + 1)
    if len(data) > MAX_VIEW:
        raise ValueError("Fleet exposure view exceeds the size limit")
    return validate_view(json.loads(data))


def probe_status(entry, view_fresh, now):
    summary = entry["summary"]
    if not view_fresh:
        connection = observation = "unknown"
    else:
        connection = ("pending" if not entry["last_sync"] else
                      "online" if 0 <= now - entry["last_sync"] <= 30 else "offline")
        observation = ("unreported" if summary is None else
                       "fresh" if -30 <= now - summary["observed_at"] <= watchdog.SUMMARY_TTL else "stale")
    return {"probe": entry["probe"], "last_sync": entry["last_sync"] or None,
            "connection": connection, "exposure": observation,
            "observed_at": summary["observed_at"] if summary else None}


def query(tool, args, view_path, now):
    if tool == "fleet_status" and args == {}:
        label = None
    elif (tool == "get_probe_state" and set(args) == {"probe"} and isinstance(args["probe"], str)
          and NAME.fullmatch(args["probe"])):
        label = args["probe"]
    else:
        raise ValueError("unknown read-only tool or invalid arguments")
    view = read_view(view_path)
    fresh = -30 <= now - view["exported_at"] <= watchdog.SUMMARY_TTL
    common = {"exported_at": view["exported_at"], "view_fresh": fresh}
    if label is None:
        return {**common, "probes": [probe_status(row, fresh, now) for row in view["probes"]]}
    for row in view["probes"]:
        if row["probe"] == label:
            return {**common, **probe_status(row, fresh, now), "summary": row["summary"]}
    raise ValueError("probe is absent from the exposure view")


def reply(stream, request_id, *, result=None, error=None):
    response = {"jsonrpc": "2.0", "id": request_id}
    if error is None:
        response["result"] = result
    else:
        response["error"] = {"code": error[0], "message": error[1]}
    stream.write(json.dumps(response, separators=(",", ":"), ensure_ascii=True) + "\n")
    stream.flush()


def serve(path, source, output, version, egress_dir=None):
    schemas = list(TOOL_SCHEMAS)
    if egress_dir:
        from mojatinysec_egress import evidence

        schemas.append(evidence.SCHEMA)
    initialized = ready = False
    while line := source.readline(MAX_FRAME + 1):
        if len(line) > MAX_FRAME or not line.endswith(b"\n"):
            reply(output, None, error=(-32700, "Invalid or oversized MCP message"))
            return 1
        try:
            request = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError):
            reply(output, None, error=(-32700, "Invalid MCP JSON"))
            continue
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            reply(output, None, error=(-32600, "Invalid MCP request"))
            continue
        method = request["method"]
        if "id" not in request:
            if initialized and method == "notifications/initialized":
                ready = True
            continue
        request_id, params = request["id"], request.get("params", {})
        if type(request_id) not in (int, str) or not isinstance(params, dict):
            reply(output, None, error=(-32600, "Invalid MCP request"))
            continue
        if method == "initialize":
            requested_version = params.get("protocolVersion")
            if initialized or not isinstance(requested_version, str):
                reply(output, request_id, error=(-32602, "Invalid initialization"))
                continue
            initialized = True
            reply(output, request_id, result={
                "protocolVersion": requested_version if requested_version in VERSIONS else VERSIONS[0],
                "capabilities": {"tools": {}}, "serverInfo": {"name": "mojatinysec-watchdog", "version": version},
            })
        elif method == "ping":
            reply(output, request_id, result={})
        elif not ready:
            reply(output, request_id, error=(-32002, "Initialize the MCP session first"))
        elif method == "tools/list":
            reply(output, request_id, result={"tools": schemas})
        elif method == "tools/call":
            args = params.get("arguments", {})
            if not isinstance(args, dict):
                reply(output, request_id, error=(-32602, "Expected tool arguments as an object"))
                continue
            try:
                if egress_dir and params.get("name") == "egress_evidence":
                    result = evidence.page(egress_dir, args, int(time.time()))
                else:
                    result = query(params.get("name"), args, Path(path), int(time.time()))
            except (OSError, ValueError, RecursionError):
                reply(output, request_id, result={"isError": True, "content": [
                    {"type": "text", "text": "No valid result for this read-only Fleet exposure query"}]})
            else:
                reply(output, request_id, result={"structuredContent": result,
                                                 "content": [{"type": "text", "text": json.dumps(result)}]})
        else:
            reply(output, request_id, error=(-32601, "Method unavailable"))
    return 0

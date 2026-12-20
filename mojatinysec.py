#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT
"""MojaTinySec service and command-line interface."""
import argparse
import base64
import csv
import fcntl
import gzip
import hashlib
import io
import ipaddress
import json
import math
import os
import posixpath
import pwd
import re
import secrets
import select
import shlex
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
import zipfile
import zlib
from bisect import bisect_right, insort
from collections import Counter, OrderedDict
from contextlib import closing, contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from getpass import getpass
from http.client import HTTPException
from itertools import dropwhile
from pathlib import Path
from queue import Empty, Full, Queue
from tempfile import NamedTemporaryFile, TemporaryFile
from threading import Event as ThreadEvent
from threading import Lock, Thread, current_thread, main_thread
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import mojatinysec_common as common
import mojatinysec_engine as engine
import mojatinysec_http as http_guard
import mojatinysec_pulse as pulse
import mojatinysec_response as watchdog_response
import mojatinysec_watchdog as watchdog
from mojatinysec_files import download_deadline, feed_file, feed_permission_findings, inherit_feed_access, set_owner

TABLE = "inet mojatinysec"
CHAINS = {"ingress": ("prerouting", -110), "publish_lock": ("forward", -10)}
CONFIG_PATH = Path("/etc/mojatinysec/config.json")
FEED_DIR = CONFIG_PATH.parent
REPORTEDIP_FILE = FEED_DIR / "reportedip-reputation.csv"
SPAMHAUS_DROP_FILE = FEED_DIR / "spamhaus-drop.json"
CROWDSEC_FILE = FEED_DIR / "crowdsec-reputation.csv"
CROWDSEC_CREDENTIALS = FEED_DIR / "crowdsec.json"
CROWDSEC_URL = "https://admin.api.crowdsec.net/v1/integrations/{}/content"
CROWDSEC_INTERVAL = 24 * 3600
ABUSEIPDB_FILE = FEED_DIR / "abuseipdb-reputation.csv"
REPORTEDIP_URL = "https://raw.githubusercontent.com/reportedip/reportedip-blacklist/main/"
SPAMHAUS_DROP_URL = "https://www.spamhaus.org/drop/drop_v{}.json"
REPORTEDIP_MIN_SCORE = 90
REPORTEDIP_WEB_CATEGORIES = {15, 16, 19, 21}
SPAMHAUS_DROP_LIFETIME = 48 * 3600
MAX_FEED_BYTES = 8 * 1024 * 1024
MAX_LOCAL_FEED_BYTES = 32 * 1024 * 1024
MAX_GEO_BYTES = 128 * 1024 * 1024
MAX_GEO_RANGES = 1000000
MAX_GEO_LOCATIONS = 200000
RUN_DIR = Path("/run/mojatinysec")
MAX_LINE = 65536
MAX_CONTROL = 1048576
CONTROL_TIMEOUT = 2
MAX_TRACKED = 50000
POLL = 0.25
FOLLOW_CHUNK = 256 * 1024
SOURCE_SILENT_SECONDS = 6 * 3600
SOURCE_HEALTH_INTERVAL = 5
SOURCE_ROTATION_GRACE = 5
SOURCE_STATES = ("unavailable", "rotation_stalled", "silent", "waiting", "reading")
REFRESH = 30
GRAYLOG_DNS_REFRESH = 300
GRAYLOG_RETRY = 30
FIREWALL_CHECK = 2
PUBLISH_LOCK_RECOVERY_WAIT = 8
FIREWALL_SET_CHECK = 5
FIREWALL_SET_TIMEOUT = 90
FIREWALL_COMPARE_TIMEOUT = 60
FIREWALL_INLINE_SET_BYTES = 256 * 1024
SET_VERIFY_COMMAND = "--verify-nft-set-v1"
SET_EXPIRY_MARGIN = 3
BAN_SET_LOG_INTERVAL = 60
BAN_BATCH = 128
MAX_PENDING_BANS = 4096
IPV6_BAN_MASK = "ffff:ffff:ffff:ffff::"
PRIVATE_RANGES = tuple(map(ipaddress.ip_network, (
    "64:ff9b::/96", "64:ff9b:1::/48",
    "10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
)))
COUNTRY = re.compile(r"[A-Z]{2}")
IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}")
BRIDGE_SELECTOR = re.compile(r"[A-Za-z0-9_.:-]{1,15}\*?")
DEFAULT_BRIDGES = ("docker0", "br-*")
MAX_PORT_POLICIES = 8


def require_profile(role):
    if common.PROFILE == "standalone" or role == "coordinator" and common.PROFILE != "coordinator":
        raise ValueError(f"installed profile is {common.PROFILE}. Reinstall with --profile {role} to use this feature")


def probe_module():
    require_profile("probe")
    import mojatinysec_fleet

    return mojatinysec_fleet


def coordinator_module():
    require_profile("coordinator")
    import mojatinysec_coordinator

    return mojatinysec_coordinator


def settings(obj, keys):
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    if extra := obj.keys() - set(keys.split()):
        raise ValueError("unknown field(s): " + ", ".join(sorted(extra)))
    return obj


def integer(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError(f"expected an integer between {lower} and {upper}")
    return value


def items(value):
    if not isinstance(value, list):
        raise ValueError("expected an array")
    return value


def strings(value, pattern=None):
    for item in items(value):
        if not isinstance(item, str) or not item or (pattern and not pattern.fullmatch(item)):
            raise ValueError(f"invalid string: {item!r}")
    return tuple(value)


def choice(value, *choices):
    if value not in choices:
        raise ValueError(f"expected one of: {', '.join(choices)}")
    return value


@lru_cache(maxsize=8192)
def address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid IP")
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def network(value):
    block = ipaddress.ip_network(value)
    if block.version == 6 and block.network_address.ipv4_mapped:
        mapped = block.network_address.ipv4_mapped
        return ipaddress.ip_network(f"{mapped}/{block.prefixlen - 96}")
    return block


def ban_target(ip):
    return ipaddress.IPv6Address(int(ip) & ~((1 << 64) - 1)) if ip.version == 6 else ip


def ban_label(ip):
    return f"{ip}/64" if ip.version == 6 else str(ip)


def ban_set(ip, trial):
    return ("trialban" if trial else "ban") + ("6net" if ip.version == 6 else "4")


def absolute(value):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError("expected an absolute path")
    return Path(value)


def graylog_settings(raw):
    log = settings(raw, "host port source transport ca_file server_name client_cert client_key")
    if not log:
        return log
    strings([log["host"]])
    integer(log.get("port", 12201), 1, 65535)
    if "source" in log:
        strings([log["source"]])
    transport = choice(log.get("transport", "udp"), "udp", "tls")
    tls_fields = log.keys() & {"ca_file", "server_name", "client_cert", "client_key"}
    if transport == "udp" and tls_fields:
        raise ValueError("Graylog TLS settings require graylog.transport: tls")
    for name in tls_fields - {"server_name"}:
        absolute(log[name])
    if "server_name" in tls_fields:
        strings([log["server_name"]])
    if ("client_cert" in tls_fields) != ("client_key" in tls_fields):
        raise ValueError("Graylog client authentication requires both certificate and key")
    return log


def normalized_path(value, *, decoded=False, strip_parameters=False):
    if value.lower().startswith(("http://", "https://")):
        target = urlsplit(value)
        if not target.hostname:
            raise ValueError("absolute request target requires a host")
        value = target.path or "/"
    path = value if decoded else unquote(value.split("?", 1)[0])
    if not path.startswith("/"):
        return path
    if strip_parameters:
        path = re.sub(r";[^/]*", "", path)
    normalized = posixpath.normpath("/" + path.lstrip("/"))
    if normalized != "/" and path.endswith(("/", "/.", "/..")):
        return normalized + "/"
    return normalized


@dataclass(frozen=True)
class Source:
    name: str
    path: Path
    format: str
    ingress: str
    allow_private_clients: bool = False
    silent_seconds: int = SOURCE_SILENT_SECONDS
    writer_uid: int | None = None
    writer_gid: int | None = None
    rotation_fallback: bool = False
    strip_path_parameters: bool = False

    @property
    def rotated_path(self):
        return self.path.with_name(self.path.name + ".1")


@dataclass(frozen=True)
class Rule:
    name: str
    sources: tuple
    paths: tuple
    prefixes: tuple
    methods: tuple
    statuses: tuple
    event: str | None
    hits: int
    window: int
    duration: int
    distinct_paths: bool = False
    log_first: bool = False


@dataclass(frozen=True)
class GeoPolicy:
    mode: str
    countries: frozenset
    path: Path | None
    format: str

    @classmethod
    def parse(cls, raw):
        geo = settings(raw, "mode countries database format")
        mode = choice(geo.get("mode", "off"), "off", "allow", "deny")
        countries = frozenset(strings(geo.get("countries", []), COUNTRY))
        format_name = choice(geo.get("format", "geolite2"), "geolite2", "dbip")
        if mode != "off" and not countries:
            raise ValueError("geo requires at least one country")
        return cls(mode, countries, absolute(geo["database"]) if mode != "off" else None, format_name)

    def ranges(self, path=None):
        read = dbip_blocks if self.format == "dbip" else geo_blocks
        path = self.path if path is None else path
        return by_family(read(path, self.countries) if path else [])


@dataclass(frozen=True)
class PortPolicy:
    name: str
    slot: int
    ports: dict
    allow: tuple
    geo: GeoPolicy

    def set_prefix(self, kind):
        return f"{kind}_p{self.slot}_"


def parse_ports(raw):
    return {protocol: tuple(integer(port, 1, 65535) for port in items(raw.get(protocol, [])))
            for protocol in ("tcp", "udp")}


class Config:
    def __init__(self, path=None, *, raw=None):
        if path is not None:
            with open(path, encoding="utf-8") as file:
                raw = json.load(file)
        config = settings(raw, "mode scope sources allow geo reputation rules graylog publish_lock fleet refresh_limits "
                          "port_policies watchdog_response pulse")
        self.pulse = pulse.options(config.get("pulse", {}))
        self.raw = config
        refresh = settings(config.get("refresh_limits", {}), "reputation_changes cidr_coverage_percent")
        self.refresh_limits = {name: integer(value, 1, 200000 if name == "reputation_changes" else 1000)
                               for name, value in refresh.items()}
        self.mode = choice(config.get("mode", "observe"), "observe", "enforce")
        scope = settings(config.get("scope", {}), "interfaces tcp udp destinations")
        self.interfaces = strings(scope.get("interfaces", []), INTERFACE)
        self.ports = parse_ports(scope)
        self.destinations = tuple(address(ip) for ip in strings(scope.get("destinations", [])))
        self.port_policies, assigned = {}, {"tcp": set(), "udp": set()}
        additional = items(config.get("port_policies", []))
        if len(additional) > MAX_PORT_POLICIES:
            raise ValueError(f"configure at most {MAX_PORT_POLICIES} port policies")
        if additional and not self.interfaces:
            raise ValueError("port policies require ingress interfaces")
        for slot, raw_policy in enumerate(additional, 1):
            entry = settings(raw_policy, "name tcp udp allow geo")
            name, = strings([entry["name"]], IDENTIFIER)
            if name in self.port_policies:
                raise ValueError("port policy names must be unique")
            ports = parse_ports(entry)
            if not any(ports.values()):
                raise ValueError(f"port policy {name} requires TCP or UDP ports")
            for protocol, values in ports.items():
                if assigned[protocol].intersection(values) or len(set(values)) != len(values):
                    raise ValueError(f"overlapping {protocol.upper()} ports in port policies")
                assigned[protocol].update(values)
            geo = GeoPolicy.parse(entry["geo"])
            if geo.mode == "off":
                raise ValueError(f"port policy {name} requires geo mode allow or deny")
            allow = tuple(network(block) for block in strings(entry.get("allow", [])))
            self.port_policies[name] = PortPolicy(name, slot, ports, allow, geo)
        self.default_ports = {protocol: tuple(port for port in ports if port not in assigned[protocol])
                              for protocol, ports in self.ports.items()}
        lock = settings(config.get("publish_lock", {}), "enabled bridges")
        self.publish_lock = lock.get("enabled", False)
        if type(self.publish_lock) is not bool:
            raise ValueError("publish_lock.enabled must be a boolean")
        self.publish_bridges = strings(lock.get("bridges", list(DEFAULT_BRIDGES)), BRIDGE_SELECTOR)
        if self.publish_lock and (not self.interfaces or not self.publish_bridges):
            raise ValueError("publish_lock requires ingress interfaces and at least one bridge selector")
        if (self.mode == "enforce" and not self.publish_lock
                and (not self.interfaces or not (any(self.ports.values()) or self.port_policies))):
            raise ValueError("enforce requires interfaces and TCP or UDP ports")
        self.allow = tuple(network(block) for block in strings(config.get("allow", [])))
        self.watchdog_response = (
            watchdog_response.Policy(config["watchdog_response"], self.interfaces, self.destinations,
                                     self.allow, self.port_policies.values())
            if "watchdog_response" in config else None
        )
        self.sources = []
        for item in items(config.get("sources", [])):
            source = settings(item, "name path format ingress allow_private_clients silent_seconds writer_uid writer_gid rotation_fallback strip_path_parameters")
            name = strings([source["name"]], IDENTIFIER)[0]
            private = source.get("allow_private_clients", False)
            if type(private) is not bool:
                raise ValueError("allow_private_clients must be a boolean")
            strip = source.get("strip_path_parameters", False)
            if type(strip) is not bool:
                raise ValueError("strip_path_parameters must be a boolean")
            fallback = source.get("rotation_fallback", False)
            if type(fallback) is not bool:
                raise ValueError("rotation_fallback must be a boolean")
            if "writer_gid" in source and "writer_uid" not in source:
                raise ValueError("writer_gid requires writer_uid")
            self.sources.append(Source(name, absolute(source["path"]),
                                       choice(source["format"], "apache", "caddy", "json"),
                                       choice(source.get("ingress", "direct"), "direct", "proxied"),
                                       private, integer(source.get("silent_seconds", SOURCE_SILENT_SECONDS), 0, 30 * 86400),
                                       **{field: integer(source[field], 0, 2**32 - 2)
                                          for field in ("writer_uid", "writer_gid") if field in source},
                                       rotation_fallback=fallback, strip_path_parameters=strip))
        names = {source.name for source in self.sources}
        paths = {source.path for source in self.sources}
        if len(names) != len(self.sources) or len(paths) != len(names):
            raise ValueError("source names and paths must be unique")
        if any(source.rotation_fallback and source.rotated_path in paths for source in self.sources):
            raise ValueError("a rotation fallback file cannot also be a configured log source")
        self.rules = []
        for item in items(config.get("rules", [])):
            rule = settings(item, "name sources paths prefixes methods statuses event hits window_seconds ban_seconds distinct_paths log_first")
            name = strings([rule["name"]], IDENTIFIER)[0]
            sources = strings(rule.get("sources", []), IDENTIFIER)
            if set(sources) - names:
                raise ValueError(f"unknown source in rule {name}")
            paths = strings(rule.get("paths", []))
            prefixes = strings(rule.get("prefixes", []))
            if any(not path.startswith("/") for path in paths + prefixes):
                raise ValueError(f"expected an absolute HTTP path in rule {name}")
            methods = strings(rule.get("methods", []), IDENTIFIER)
            statuses = tuple(integer(code, 100, 599) for code in items(rule.get("statuses", [])))
            event = strings([rule["event"]], IDENTIFIER)[0] if "event" in rule else None
            if not (paths or prefixes or statuses or event):
                raise ValueError(f"rule {name} needs paths, prefixes, statuses or event")
            hits = integer(rule.get("hits", 1), 1, 100)
            distinct_paths = rule.get("distinct_paths", False)
            log_first = rule.get("log_first", False)
            if type(log_first) is not bool or log_first and hits < 2:
                raise ValueError(f"log_first requires a boolean and a multi-hit rule in {name}")
            paths = tuple(map(normalized_path, paths))
            if type(distinct_paths) is not bool:
                raise ValueError(f"distinct_paths must be boolean in rule {name}")
            if distinct_paths and (prefixes or not 2 <= hits <= len(set(paths))):
                raise ValueError(f"rule {name} needs at least hits distinct exact paths and no prefixes")
            self.rules.append(Rule(name, sources, paths,
                                   tuple(map(normalized_path, prefixes)), methods, statuses, event,
                                   hits,
                                   integer(rule.get("window_seconds", 60), 1, 3600),
                                   integer(rule.get("ban_seconds", 900), 1, 604800), distinct_paths, log_first))
        if len({rule.name for rule in self.rules}) != len(self.rules):
            raise ValueError("rule names must be unique")
        self.geo_policy = GeoPolicy.parse(config.get("geo", {}))
        self.geo_mode, self.countries = self.geo_policy.mode, self.geo_policy.countries
        self.geo_path, self.geo_format = self.geo_policy.path, self.geo_policy.format
        rep = settings(config.get("reputation", {}),
                       "file min_score reportedip_file spamhaus_drop_file crowdsec_file log_drops")
        self.reputation = absolute(rep["file"]) if "file" in rep else None
        self.reportedip = absolute(rep["reportedip_file"]) if "reportedip_file" in rep else None
        self.spamhaus_drop = absolute(rep["spamhaus_drop_file"]) if "spamhaus_drop_file" in rep else None
        self.crowdsec = absolute(rep["crowdsec_file"]) if "crowdsec_file" in rep else None
        self.log_reputation_drops = rep.get("log_drops", False)
        if not isinstance(self.log_reputation_drops, bool):
            raise ValueError("reputation.log_drops must be a boolean")
        feed_paths = [path for path in self.reputation_paths if path]
        if len(set(feed_paths)) != len(feed_paths) or set(self.geo_paths).intersection(feed_paths):
            raise ValueError("reputation feeds require separate files")
        self.min_score = integer(rep.get("min_score", 95), 0, 100)
        self.graylog = graylog_settings(config.get("graylog", {}))
        options = settings(config.get("fleet", {}), "credentials mode rules reportedip http_guards limits quorum_proof "
                           "report_local_bans watchdog_snapshot report_services report_egress report_rules signed_idle_seconds")
        if options:
            require_profile("probe")
        self.fleet_credentials = absolute(options["credentials"]) if options else None
        self.fleet_mode = choice(options.get("mode", "observe"), "observe", "enforce")
        self.fleet_rules = frozenset(strings(options.get("rules", []), IDENTIFIER))
        self.fleet_report_local_bans = options.get("report_local_bans", False)
        if type(self.fleet_report_local_bans) is not bool:
            raise ValueError("fleet.report_local_bans must be boolean")
        self.fleet_reportedip = options.get("reportedip", False)
        self.fleet_signed_idle_seconds = integer(options.get("signed_idle_seconds", common.SYNC_INTERVAL),
                                                 common.SYNC_INTERVAL, 15)
        if self.fleet_signed_idle_seconds % common.SYNC_INTERVAL:
            raise ValueError("fleet.signed_idle_seconds must be 5, 10 or 15")
        self.fleet_report_rules = options.get("report_rules", False)
        if type(self.fleet_report_rules) is not bool:
            raise ValueError("fleet.report_rules must be boolean")
        self.fleet_report_services = options.get("report_services", False)
        self.fleet_report_egress = options.get("report_egress", False)
        if type(self.fleet_report_egress) is not bool:
            raise ValueError("fleet.report_egress must be boolean")
        if type(self.fleet_report_services) is not bool:
            raise ValueError("fleet.report_services must be boolean")
        self.fleet_watchdog_snapshot = absolute(options["watchdog_snapshot"]) if "watchdog_snapshot" in options else None
        limits = settings(options.get("limits", {}), " ".join(common.LIMITS))
        self.fleet_limits = {name: integer(value, *common.LIMITS[name][1:]) for name, value in limits.items()}
        if self.fleet_report_rules:
            from mojatinysec_rules import definitions

            definitions(self, False)
        self.fleet_quorum = (settings(options["quorum_proof"], "realm signer trusted_keys minimum_votes max_vote_age")
                             if "quorum_proof" in options else None)
        self.fleet_http_guards = tuple(map(absolute, strings(options.get("http_guards", []))))
        if len(set(self.fleet_http_guards)) != len(self.fleet_http_guards) or len(self.fleet_http_guards) > http_guard.MAX_GUARDS:
            raise ValueError("fleet.http_guards must list up to eight distinct snippet paths")
        if type(self.fleet_reportedip) is not bool or self.fleet_rules - {rule.name for rule in self.rules}:
            raise ValueError("fleet.reportedip must be boolean and fleet.rules must name existing rules")
        if self.fleet_mode == "enforce" and (self.mode != "enforce" or not self.interfaces or not any(self.default_ports.values())):
            raise ValueError("Fleet Guard enforcement requires an enforced ingress scope")

    @property
    def geo_paths(self):
        paths = (self.geo_path, *(policy.geo.path for policy in self.port_policies.values()))
        return tuple(dict.fromkeys(path for path in paths if path))

    @property
    def fleet_kernel(self):
        return bool(self.fleet_credentials and self.fleet_mode == "enforce")

    @property
    def fleet_snapshot_settings(self):
        return (self.fleet_credentials, self.fleet_reportedip, self.fleet_limits, self.fleet_quorum)

    @property
    def reputation_paths(self):
        return (self.reputation, self.reportedip, self.spamhaus_drop, self.crowdsec)


def by_family(blocks):
    return {
        family: tuple(map(str, ipaddress.collapse_addresses(
            block for block in blocks if block.version == family)))
        for family in (4, 6)
    }


class BoundedFeed(io.RawIOBase):
    def __init__(self, source, limit):
        self.source = source
        self.remaining = limit

    def readable(self):
        return True

    def readinto(self, buffer):
        try:
            read = self.source.readinto(memoryview(buffer)[:self.remaining + 1])
        except zlib.error as error:
            raise ValueError("invalid compressed CSV data") from error
        self.remaining -= read
        if self.remaining < 0:
            raise ValueError("decompressed CSV exceeds the feed size limit")
        return read


def bounded_csv_lines(file, limit):
    with io.TextIOWrapper(io.BufferedReader(BoundedFeed(file, limit)), encoding="utf-8-sig", newline="") as reader:
        while line := reader.readline(MAX_LINE + 1):
            if len(line) > MAX_LINE:
                raise ValueError("CSV line exceeds the feed line size limit")
            yield line


def geo_blocks(path, countries):
    found = set()
    blocks = []
    with feed_file(path, MAX_GEO_BYTES) as raw, zipfile.ZipFile(raw) as archive:
        def rows(suffix):
            matches = [name for name in archive.namelist() if name.endswith(suffix)]
            if len(matches) != 1:
                raise ValueError(f"expected one {suffix} in {path}")
            member = archive.getinfo(matches[0])
            if member.file_size > MAX_GEO_BYTES:
                raise ValueError("GeoIP ZIP member exceeds the decompressed feed size limit")
            with archive.open(member) as file:
                yield from csv.DictReader(bounded_csv_lines(file, MAX_GEO_BYTES))

        locations = {}
        for index, row in enumerate(rows("-Locations-en.csv")):
            if index >= MAX_GEO_LOCATIONS:
                raise ValueError("too many GeoIP location records")
            locations[row["geoname_id"]] = row["country_iso_code"]
        for family in (4, 6):
            for row in rows(f"-Blocks-IPv{family}.csv"):
                country = locations.get(row["geoname_id"] or row.get("registered_country_geoname_id"))
                if country in countries:
                    block = network(row["network"])
                    if block.version != family:
                        raise ValueError(f"wrong address family in {path}")
                    blocks.append(block)
                    if len(blocks) > MAX_GEO_RANGES:
                        raise ValueError("too many GeoIP ranges in the selected countries")
                    found.add(country)
    if missing := countries - found:
        raise ValueError("no GeoIP ranges for " + ", ".join(sorted(missing)))
    return blocks


def dbip_ranges(path, countries):
    found = set()
    try:
        with feed_file(path, MAX_GEO_BYTES) as raw:
            decoded = gzip.GzipFile(fileobj=raw) if path.suffix == ".gz" else nullcontext(raw)
            with decoded as file:
                rows = csv.reader(bounded_csv_lines(file, MAX_GEO_BYTES))
                for start, end, country in rows:
                    if country in countries:
                        first, last = ipaddress.ip_address(start), ipaddress.ip_address(end)
                        if first.version != last.version:
                            raise ValueError(f"mixed IP address families in DB-IP file {path}, line {rows.line_num}")
                        if last < first:
                            raise ValueError(f"reversed range in DB-IP file {path}, line {rows.line_num}")
                        if first.version == 6:
                            if first.ipv4_mapped and last.ipv4_mapped:
                                first, last = first.ipv4_mapped, last.ipv4_mapped
                            elif int(first) <= 0xffffffffffff and int(last) >= 0xffff00000000:
                                raise ValueError("DB-IP range crosses the IPv4-mapped prefix")
                        found.add(country)
                        yield country, first, last
    except EOFError as error:
        raise ValueError(f"incomplete DB-IP file: {path}") from error
    if missing := countries - found:
        raise ValueError("no GeoIP ranges for " + ", ".join(sorted(missing)))


def dbip_blocks(path, countries):
    blocks = []
    for _, first, last in dbip_ranges(path, countries):
        blocks.extend(ipaddress.summarize_address_range(first, last))
        if len(blocks) > MAX_GEO_RANGES:
            raise ValueError("too many DB-IP ranges in the selected countries")
    return blocks


def reputation_entries(path, min_score, *, now=None):
    if path:
        with feed_file(path, MAX_LOCAL_FEED_BYTES) as file:
            return parse_reputation(bounded_csv_lines(file, MAX_LOCAL_FEED_BYTES), min_score, str(path), now=now)
    return {}


def parse_reputation(file, min_score, origin, *, now=None):
    active = {}
    now = time.time() if now is None else now
    rows = csv.DictReader(dropwhile(lambda line: line.startswith("#"), file))
    if set(rows.fieldnames or []) != {"ip", "score", "expires_at"}:
        raise ValueError("reputation CSV requires ip,score,expires_at")
    for row in rows:
        if not all(row.values()) or None in row:
            raise ValueError(f"invalid reputation CSV row in {origin}")
        ip = address(row["ip"])
        score = integer(int(row["score"]), 0, 100)
        expires = int(row["expires_at"])
        if score >= min_score and expires > now:
            if expires > now + 30 * 86400:
                raise ValueError("reputation entries may expire at most 30 days ahead")
            active[ip] = max(expires, active.get(ip, 0))
            if len(active) > 200000:
                raise ValueError("reputation feed exceeds 200000 active IPs")
    return active


def fleet_reportedip(content):
    now = time.time()
    feed = parse_reputation(io.StringIO(content), REPORTEDIP_MIN_SCORE, "Fleet Guard ReportedIP")
    return {common.public_ip(str(ip)): expiry for ip, expiry in feed.items() if expiry <= now + 3 * 86400}


def drop_networks(records, family, now):
    if not 1 <= len(items(records)) <= 20001 or not all(isinstance(row, dict) for row in records):
        raise ValueError(f"unexpected Spamhaus DROP IPv{family} snapshot")
    metadata = records[-1]
    if (metadata.get("type") != "metadata" or metadata.get("records") != len(records) - 1
            or not metadata.get("copyright") or not metadata.get("terms")):
        raise ValueError(f"missing or incomplete Spamhaus DROP IPv{family} metadata")
    stamp = integer(metadata.get("timestamp"), 1, int(now) + 300)
    blocks = []
    for row in records[:-1]:
        value = row.get("cidr")
        if not isinstance(value, str) or "/" not in value or "%" in value:
            raise ValueError(f"invalid Spamhaus DROP IPv{family} prefix")
        block = ipaddress.ip_network(value)
        minimum = 8 if family == 4 else 16
        if block.version != family or block.prefixlen < minimum or not block.is_global or block.is_multicast:
            raise ValueError(f"unexpected Spamhaus DROP IPv{family} prefix: {block}")
        blocks.append(block)
    expiry = stamp + SPAMHAUS_DROP_LIFETIME
    return tuple(ipaddress.collapse_addresses(blocks)) if expiry > now else (), expiry


def read_spamhaus_snapshot(path):
    with feed_file(path, MAX_LOCAL_FEED_BYTES) as file:
        payload = file.read(MAX_LOCAL_FEED_BYTES + 1)
    if len(payload) > MAX_LOCAL_FEED_BYTES:
        raise ValueError("Spamhaus snapshot exceeds the local feed size limit")
    return settings(json.loads(payload), "ipv4 ipv6")


def spamhaus_entries(path, now):
    snapshot = read_spamhaus_snapshot(path)
    return {family: drop_networks(snapshot[f"ipv{family}"], family, now) for family in (4, 6)}


def timed_elements(entries, now):
    for target, expiry in entries:
        if expiry > now:
            yield f"{target} timeout {max(1, int(expiry - now))}s"


def element_batches(name, entries):
    batch = []
    for entry in entries:
        batch.append(entry)
        if len(batch) == 512:
            yield element("add", name, batch)
            batch.clear()
    if batch:
        yield element("add", name, batch)


class Data:
    def __init__(self, config):
        self.geo = config.geo_policy.ranges()
        self.allow = by_family(config.allow)
        loaded = {(config.geo_path, config.geo_format, config.countries): self.geo}
        self.port_geo = {}
        self.port_allow = {}
        for policy in config.port_policies.values():
            geo = policy.geo
            key = geo.path, geo.format, geo.countries
            if key not in loaded:
                loaded[key] = geo.ranges()
            self.port_geo[policy.name] = loaded[key]
            self.port_allow[policy.name] = by_family(policy.allow)
        self.reputation = reputation_entries(config.reputation, config.min_score)
        self.reportedip = reputation_entries(config.reportedip, REPORTEDIP_MIN_SCORE)
        self.crowdsec = reputation_entries(config.crowdsec, 100)
        self.drop = spamhaus_entries(config.spamhaus_drop, time.time()) if config.spamhaus_drop else {}
        self.geo_ranges = {family: range_index(map(network, entries)) for family, entries in self.geo.items()}
        self.drop_ranges = {family: range_index(blocks) for family, (blocks, _) in self.drop.items()}

    @property
    def geo_range_count(self):
        return sum(len(entries) for ranges in (self.geo, *self.port_geo.values()) for entries in ranges.values())

    def feed_counts(self):
        return {"reputation_ips": len(self.reputation), "reportedip_ips": len(self.reportedip),
                "spamhaus_drop_prefixes": sum(len(blocks) for blocks, _ in self.drop.values()),
                "crowdsec_ips": len(self.crowdsec)}

    def port_sets(self, config, family):
        for name, policy in config.port_policies.items():
            yield f"{policy.set_prefix('allow')}{family}", self.port_allow[name][family]
            yield f"{policy.set_prefix('geo')}{family}", self.port_geo[name][family]

    def feed_entries(self, config, family):
        yield f"rep{family}", ((str(ip), expiry) for ip, expiry in self.reputation.items() if ip.version == family)
        if config.reportedip:
            yield f"reported{family}", ((str(ip), expiry) for ip, expiry in self.reportedip.items()
                                         if ip.version == family)
        if config.spamhaus_drop:
            blocks, expiry = self.drop[family]
            yield f"drop{family}", ((str(block), expiry) for block in blocks)
        if config.crowdsec:
            yield f"crowdsec{family}", ((str(ip), expiry) for ip, expiry in self.crowdsec.items() if ip.version == family)

    def reason(self, config, ip, now):
        if config.geo_mode != "off":
            listed = in_ranges(ip, self.geo_ranges[ip.version])
            if listed == (config.geo_mode == "deny"):
                return "geo_" + config.geo_mode
        if self.reputation.get(ip, 0) > now:
            return "reputation"
        if self.reportedip.get(ip, 0) > now:
            return "reportedip"
        if ip.version in self.drop and self.drop[ip.version][1] > now and in_ranges(ip, self.drop_ranges[ip.version]):
            return "spamhaus_drop"
        if self.crowdsec.get(ip, 0) > now:
            return "crowdsec"
        return None

    def ruleset(self, config, trial=False, reset_trial=False, include_reputation=True, replace_chains=(),
                fleet_snapshot=None, replace_sets=(), previous_port_count=0):
        script = [f"add table {TABLE}"]
        for name, (hook, priority) in CHAINS.items():
            if name in replace_chains:
                script.append(f"flush chain {TABLE} {name}")
                script.append(f"delete chain {TABLE} {name}")
            script.append(f"add chain {TABLE} {name} {{ type filter hook {hook} priority {priority}; policy accept; }}")
            script.append(f"flush chain {TABLE} {name}")
        for name in replace_sets:
            script.append(f"delete set {TABLE} {name}")
        now = time.time()
        for family in (4, 6):
            kind = "ipv4_addr" if family == 4 else "ipv6_addr"
            for slot in range(len(config.port_policies) + 1, previous_port_count + 1):
                for prefix in ("allow", "geo"):
                    name = f"{prefix}_p{slot}_{family}"
                    # The prior policy may already be absent after a firewall reload.
                    script.append(f"add set {TABLE} {name} {{ type {kind}; flags interval; }}")
                    script.append(f"delete set {TABLE} {name}")
            for name, flags in (("allow", "flags interval;"), ("geo", "flags interval;"),
                                ("ban", "flags timeout; size 100000;"),
                                ("trialban", "flags timeout; size 100000;")):
                script.append(f"add set {TABLE} {name}{family} {{ type {kind}; {flags} }}")
                if name in ("allow", "geo") or (name == "trialban" and reset_trial):
                    script.append(f"flush set {TABLE} {name}{family}")
            if family == 6:
                for name in ("ban6net", "trialban6net"):
                    script.append(f"add set {TABLE} {name} {{ type ipv6_addr; flags timeout; size 100000; }}")
                if reset_trial:
                    script.append(f"flush set {TABLE} trialban6net")
            for name, entries in self.feed_entries(config, family):
                flags = "interval,timeout" if name == f"drop{family}" else "timeout"
                script.append(f"add set {TABLE} {name} {{ type {kind}; flags {flags}; size 200000; }}")
                script.append(f"flush set {TABLE} {name}")
                if include_reputation:
                    script.extend(element_batches(name, timed_elements(entries, now)))
            script.extend(element_batches(f"allow{family}", self.allow[family]))
            script.extend(element_batches(f"geo{family}", self.geo[family]))
            for name, entries in self.port_sets(config, family):
                script.append(f"add set {TABLE} {name} {{ type {kind}; flags interval; }}")
                script.append(f"flush set {TABLE} {name}")
                script.extend(element_batches(name, entries))

        if config.fleet_kernel:
            for family, kind in ((4, "ipv4_addr"), (6, "ipv6_addr")):
                for label in fleet_set_names(config):
                    script.append(f"add set {TABLE} {label}{family} {{ type {kind}; flags timeout; size 200000; }}")
            script.extend(fleet_elements(config, fleet_snapshot, now))
        for rules in policy_rules(config, trial).values():
            script.extend(f'{rule} comment "{rule_id(rule)}"' for rule in rules)
        return "\n".join(script) + "\n"


def range_index(blocks):
    bounds = [(int(block.network_address), int(block.broadcast_address)) for block in blocks]
    return tuple(start for start, _ in bounds), tuple(end for _, end in bounds)


def in_ranges(ip, bounds):
    starts, ends = bounds
    number = int(ip)
    index = bisect_right(starts, number) - 1
    return index >= 0 and number <= ends[index]


def ingress_rules(config, trial):
    if not config.interfaces:
        return
    interface_set = ", ".join(json.dumps(i) for i in sorted(set(config.interfaces)))
    for family, nft_family in ((4, "ip"), (6, "ip6")):
        scope = f"meta nfproto ipv{family} iifname {{ {interface_set} }} fib daddr type local"
        if config.destinations:
            destinations = ", ".join(sorted({str(ip) for ip in config.destinations if ip.version == family}))
            if not destinations:
                continue
            scope += f" {nft_family} daddr {{ {destinations} }}"
        for policy in config.port_policies.values():
            for proto, ports in policy.ports.items():
                if not ports:
                    continue
                ports_set = ", ".join(map(str, sorted(ports)))
                match = f"add rule {TABLE} ingress {scope} {proto} dport {{ {ports_set} }} {nft_family} saddr"
                operator = " !=" if policy.geo.mode == "allow" else ""
                yield f"{match} @{policy.set_prefix('allow')}{family} counter return"
                yield f"{match}{operator} @{policy.set_prefix('geo')}{family} counter drop"
        for proto, ports in config.default_ports.items():
            if not ports:
                continue
            ports_set = ", ".join(map(str, sorted(set(ports))))
            match = f"add rule {TABLE} ingress {scope} {proto} dport {{ {ports_set} }} {nft_family} saddr"
            yield f"{match} @allow{family} counter return"
            if config.geo_mode == "allow":
                yield f"{match} != @geo{family} counter drop"
            if config.geo_mode == "deny":
                yield f"{match} @geo{family} counter drop"
            feeds = (("rep", "reputation", config.reputation),
                     ("reported", "reportedip", config.reportedip),
                     ("drop", "spamhaus_drop", config.spamhaus_drop),
                     ("crowdsec", "crowdsec", config.crowdsec))
            for name, label, path in feeds:
                if name != "rep" and not path:
                    continue
                feed_match = f"{match} @{name}{family}"
                if path and config.log_reputation_drops:
                    yield f'{feed_match} limit rate 2/minute burst 2 packets log prefix "mojatinysec {label} "'
                yield f"{feed_match} counter drop"
            if config.fleet_kernel:
                for label in fleet_set_names(config):
                    yield f"{match} @{label}{family} counter drop"
            for name in ("ban", "trialban") if trial else ("ban",):
                yield f"{match} @{name}{family} counter drop"
                if family == 6:
                    yield f"{match} & {IPV6_BAN_MASK} @{name}6net counter drop"


def policy_rules(config, trial=False):
    return {"ingress": ingress_rules(config, trial),
            "publish_lock": publication_rules(config) if config.publish_lock else ()}


def rule_id(rule):
    return "mojatinysec:" + hashlib.sha256(rule.encode()).hexdigest()[:16]


def expected_rule_ids(config, trial=False):
    return {name: [rule_id(rule) for rule in rules] for name, rules in policy_rules(config, trial).items()}


def publication_rules(config):
    interfaces = ", ".join(json.dumps(name) for name in sorted(set(config.interfaces)))
    ingress = f"iifname {{ {interfaces} }} ct direction original ct status dnat"
    scopes = [ingress]
    if config.destinations:
        scopes = []
        for family, nft_family in ((4, "ip"), (6, "ip6")):
            destinations = ", ".join(sorted({str(ip) for ip in config.destinations if ip.version == family}))
            if destinations:
                scopes.append(f"meta nfproto ipv{family} {ingress} "
                              f"ct original {nft_family} daddr {{ {destinations} }}")

    for scope in scopes:
        for bridge in sorted(set(config.publish_bridges)):
            for protocol, ports in config.ports.items():
                match = f"{scope} oifname {json.dumps(bridge)} meta l4proto {protocol}"
                if ports:
                    approved = ", ".join(map(str, sorted(set(ports))))
                    match += f" ct original proto-dst != {{ {approved} }}"
                yield f"add rule {TABLE} publish_lock {match} counter drop"


def publish_lock_script(config, replace=False):
    if config.mode != "enforce" or not config.publish_lock:
        return ""
    name = "publish_lock"
    hook, priority = CHAINS[name]
    script = [f"add table {TABLE}"]
    if replace:
        script.extend((f"flush chain {TABLE} {name}", f"delete chain {TABLE} {name}"))
    script.extend((f"add chain {TABLE} {name} {{ type filter hook {hook} priority {priority}; policy accept; }}",
                   f"flush chain {TABLE} {name}"))
    script.extend(f'{rule} comment "{rule_id(rule)}"' for rule in publication_rules(config))
    return "\n".join(script) + "\n"


def bootstrap_publish_lock(config, audit):
    script = publish_lock_script(config)
    if not script:
        audit.emit("publish_lock_bootstrap_inactive")
        return
    deadline = time.monotonic() + PUBLISH_LOCK_RECOVERY_WAIT
    waited = False
    expected = expected_rule_ids(config)
    marker = RUN_DIR / "trial.json"
    trial_message = "complete or roll back the pending MojaTinySec trial before starting Docker"
    while not waited or time.monotonic() < deadline:
        if marker.exists():
            raise ValueError(trial_message)
        try:
            lock = service_lock()
        except ValueError:
            issues = running_publish_lock_issues(expected, deadline)
            if not issues:
                if marker.exists():
                    raise ValueError(trial_message) from None
                audit.emit("publish_lock_bootstrap_already_loaded")
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if not waited:
                audit.emit("publish_lock_bootstrap_waiting", 4, detail=", ".join(issues))
                waited = True
            time.sleep(min(POLL, remaining))
        else:
            with lock:
                if marker.exists():
                    raise ValueError(trial_message)
                _, replace = firewall_drift(firewall_snapshot(), None)
                if "publish_lock" in replace:
                    script = publish_lock_script(config, replace=True)
                nft("-f", "-", script=script)
            audit.emit("publish_lock_bootstrap_loaded")
            return
    raise ValueError("the running service could not verify the installed Publish Lock policy before the deadline")


def running_publish_lock_issues(expected, deadline):
    try:
        active = json.loads((RUN_DIR / "active.json").read_text())
        fingerprint = active.get("rule_fingerprint") if isinstance(active, dict) else None
        same_policy = (fingerprint and active.get("mode") == "enforce" and active.get("rule_ids") == expected
                       and not active.get("trial_expires_at"))
    except (OSError, ValueError):
        same_policy = False
    if not same_policy:
        raise ValueError("the running service could not verify the installed Publish Lock policy") from None
    try:
        issues, _ = firewall_drift(firewall_snapshot(deadline=deadline), expected, fingerprint)
    except (TimeoutError, subprocess.TimeoutExpired) as error:
        raise ValueError("the running service could not verify the installed Publish Lock policy before the deadline") from error
    return issues


def element(verb, name, entries):
    joined = ", ".join(entries)
    return f"{verb} element {TABLE} {name} {{ {joined} }}"


def fleet_set_names(config):
    return ("fleet", "fleetrep") if config.fleet_reportedip else ("fleet",)


def fleet_family_entries(rows, family):
    return ((ip, expiry) for ip, expiry in rows.items() if address(ip).version == family)


def fleet_elements(config, snapshot, now):
    for label, rows in zip(fleet_set_names(config), snapshot or ({}, {}), strict=False):
        for family in (4, 6):
            name = f"{label}{family}"
            yield f"flush set {TABLE} {name}"
            entries = fleet_family_entries(rows, family)
            yield from element_batches(name, timed_elements(entries, now))


def nft(*args, script=None, check=True, timeout=30):
    return subprocess.run(["nft", *args], input=script, text=True, capture_output=True,
                          check=check, timeout=timeout, env={**os.environ, "LC_ALL": "C"})


def firewall_exists(timeout=5):
    # Distinguish an absent table from an unavailable or unauthorized firewall.
    tables = json.loads(nft("-j", "list", "tables", timeout=timeout).stdout)["nftables"]
    return any(entry.get("table", {}).get("family") == "inet"
               and entry["table"].get("name") == "mojatinysec" for entry in tables)


def firewall_snapshot(*, deadline=None):
    def timeout():
        remaining = 5 if deadline is None else min(5, deadline - time.monotonic())
        if remaining <= 0:
            raise TimeoutError("nftables snapshot deadline exceeded")
        return remaining

    # Older nft versions can load large sets even for a terse table listing.
    snapshot = []
    for name in CHAINS:
        result = nft("-j", "-t", "list", "chain", *TABLE.split(), name, check=False, timeout=timeout())
        if result.returncode and "No such file or directory" in result.stderr:
            continue
        result.check_returncode()
        snapshot.extend(json.loads(result.stdout)["nftables"])
    if snapshot or firewall_exists(timeout=timeout()):
        return snapshot
    return None


def firewall_expression_digest(snapshot):
    observed = {name: [] for name in CHAINS}
    for item in snapshot:
        rule = item.get("rule")
        if not rule or rule["chain"] not in observed:
            continue
        expressions = []
        for expression in rule["expr"]:
            counter = expression.get("counter")
            cleaned = expression
            if isinstance(counter, dict):
                cleaned = {**expression, "counter": {
                    key: value for key, value in counter.items() if key not in ("packets", "bytes")
                }}
            expressions.append(cleaned)
        observed[rule["chain"]].append(expressions)
    return hashlib.sha256(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def interval_bounds(value):
    if isinstance(value, dict):
        if "elem" in value:
            return interval_bounds(value["elem"]["val"])
        if "range" in value:
            first, last = map(address, value["range"])
            if first.version != last.version or first > last:
                raise ValueError("invalid nftables address range")
            return first.version, int(first), int(last)
        value = f'{value["prefix"]["addr"]}/{value["prefix"]["len"]}'
    block = ipaddress.ip_network(value)
    return block.version, int(block.network_address), int(block.broadcast_address)


def merged_intervals(values):
    merged = []
    for family, first, last in sorted(map(interval_bounds, values)):
        if merged and merged[-1][0] == family and first <= merged[-1][2] + 1:
            merged[-1] = (family, merged[-1][1], max(last, merged[-1][2]))
        else:
            merged.append((family, first, last))
    return merged


def covers_intervals(cover, wanted):
    spans = iter(cover)
    current = next(spans, None)
    for family, first, last in wanted:
        while current is not None and (current[0], current[2]) < (family, first):
            current = next(spans, None)
        if current is None or current[0] != family or current[1] > first or current[2] < last:
            return False
    return True


def coverage_counts(previous, candidate):
    baseline = merged_intervals(previous)
    desired = merged_intervals(candidate)
    old_size = sum(last - first + 1 for _, first, last in baseline)
    new_size = sum(last - first + 1 for _, first, last in desired)
    shared = 0
    left = right = 0
    while left < len(baseline) and right < len(desired):
        old_family, old_start, old_end = baseline[left]
        new_family, new_start, new_end = desired[right]
        if old_family == new_family:
            shared += max(0, min(old_end, new_end) - max(old_start, new_start) + 1)
        if (old_family, old_end) <= (new_family, new_end):
            left += 1
        else:
            right += 1
    return old_size, new_size, shared


def feed_delta(previous, candidate, shared, limit, *, percentage=False):
    added, removed = candidate - shared, previous - shared
    changed = added + removed
    report = {"previous": previous, "candidate": candidate, "added": added, "removed": removed, "limit": limit}
    if percentage:
        report["change_percent"] = 100 * changed / previous if previous else None
        report["exceeds_limit"] = bool(limit and previous and 100 * changed > limit * previous)
    else:
        report["exceeds_limit"] = bool(limit and previous and changed > limit)
    return report


def host_feed_delta(previous, candidate, limit):
    return feed_delta(len(previous), len(candidate), len(set(previous).intersection(candidate)), limit)


def validate_data_update(config, previous, candidate, now, *, previous_config=None):
    previous_config = previous_config or config
    if limit := config.refresh_limits.get("reputation_changes"):
        for label in ("reputation", "reportedip", "crowdsec"):
            if (getattr(config, label) != getattr(previous_config, label)
                    or (label == "reputation" and config.min_score != previous_config.min_score)):
                continue
            before = {ip for ip, expiry in getattr(previous, label).items() if expiry > now}
            after = {ip for ip, expiry in getattr(candidate, label).items() if expiry > now}
            check_feed_hosts(label, before, after, limit)
    if limit := config.refresh_limits.get("cidr_coverage_percent"):
        same_geo = (config.geo_path, config.geo_format, config.countries) == (
            previous_config.geo_path, previous_config.geo_format, previous_config.countries)
        same_drop = config.spamhaus_drop == previous_config.spamhaus_drop
        for family in (4, 6):
            if same_geo:
                check_feed_coverage("geo", family, previous.geo[family], candidate.geo[family], limit)
            for name, policy in config.port_policies.items():
                old_policy = previous_config.port_policies.get(name)
                if old_policy and old_policy.geo == policy.geo:
                    check_feed_coverage(f"geo ({name})", family, previous.port_geo[name][family],
                                        candidate.port_geo[name][family], limit)
            if same_drop:
                old_drop, old_expiry = previous.drop.get(family, ((), 0))
                new_drop, new_expiry = candidate.drop.get(family, ((), 0))
                check_feed_coverage("spamhaus_drop", family,
                                    map(str, old_drop) if old_expiry > now else (),
                                    map(str, new_drop) if new_expiry > now else (), limit)


def check_feed_hosts(label, previous, candidate, limit):
    changes = host_feed_delta(previous, candidate, limit)
    if changes["exceeds_limit"]:
        raise ValueError(f"{label} update exceeds the configured address change limit "
                         f"({changes['added']} added, {changes['removed']} removed, limit {limit})")


def check_feed_coverage(label, family, previous, candidate, limit):
    changes = feed_delta(*coverage_counts(previous, candidate), limit, percentage=True)
    if changes["exceeds_limit"]:
        raise ValueError(f"{label} IPv{family} update exceeds the configured coverage change limit "
                         f"({changes['added']} added, {changes['removed']} removed, limit {limit}% of previous coverage)")


def matching_expiry(element, deadline, started, finished, write_delay):
    remaining = element.get("elem", {}).get("expires") if isinstance(element, dict) else None
    # nftables reports remaining whole seconds sampled during the dump. A write
    # adds a relative timeout, so the time spent committing it can shift the upper bound.
    return (type(remaining) is int and remaining >= 0
            and finished + remaining >= deadline - SET_EXPIRY_MARGIN
            and started + remaining <= deadline + write_delay + SET_EXPIRY_MARGIN)


def exact_set_status(elements, entries, family, started, finished, write_delay, preserve_untracked):
    kind = socket.AF_INET6 if family == 6 else socket.AF_INET
    # Consume addresses by their binary value, including equivalent IPv6 spellings.
    expected = {socket.inet_pton(kind, value): (value, deadline) for value, deadline in entries}
    repairs = []
    for row in elements:
        value = row["elem"]["val"] if isinstance(row, dict) else row
        entry = expected.pop(socket.inet_pton(kind, value), None)
        if entry is None:
            if not preserve_untracked:
                return "contents differ", ()
            continue
        _, expiry = entry
        if not preserve_untracked and expiry <= started - SET_EXPIRY_MARGIN:
            return "contents differ", ()
        if len(repairs) < BAN_BATCH and not matching_expiry(row, expiry, started, finished, write_delay):
            repairs.append(entry)
    if any(expiry > finished + SET_EXPIRY_MARGIN for _, expiry in expected.values()):
        return "contents differ", ()
    if repairs:
        return "expiry differs", tuple(repairs)
    return "matches", ()


def kernel_set_status(name, entries, items, started, finished, *, preserve_untracked=False, write_delay=0):
    if items is None:
        return "missing", ()
    definition = next((item["set"] for item in items if item.get("set", {}).get("name") == name), None)
    if definition is None:
        raise ValueError("nftables set was not returned")
    family = 6 if name.endswith(("6", "6net")) else 4
    permanent = name.startswith(("allow", "geo"))
    flags = {"interval"} if permanent else {"interval", "timeout"} if name.startswith("drop") else {"timeout"}
    actual_flags = definition.get("flags", [])
    if isinstance(actual_flags, str):
        actual_flags = [actual_flags]
    size = 100000 if name.startswith(("ban", "trialban")) else 200000
    if (definition.get("type") != f"ipv{family}_addr" or set(actual_flags) != flags
            or definition.get("timeout", 0) != 0
            or not permanent and definition.get("size") != size):
        return "definition differs", ()
    elements = definition.get("elem", [])
    if not isinstance(elements, list):
        elements = [elements]
    if flags == {"timeout"}:
        return exact_set_status(elements, entries, family, started, finished, write_delay, preserve_untracked)
    required = []
    allowed = []
    deadlines = set()
    for value, expires in entries:
        if expires is not None:
            deadlines.add(expires)
        if expires is None or expires > started - SET_EXPIRY_MARGIN:
            allowed.append(value)
        if expires is None or expires > finished + SET_EXPIRY_MARGIN:
            required.append(value)
    actual = merged_intervals(elements)
    if not covers_intervals(actual, merged_intervals(required)):
        return "contents differ", ()
    if not preserve_untracked and not covers_intervals(merged_intervals(allowed), actual):
        return "contents differ", ()
    if not permanent and elements:
        if len(deadlines) != 1:
            raise ValueError("a timed prefix set must have one feed deadline")
        deadline = deadlines.pop()
        if any(not matching_expiry(row, deadline, started, finished, write_delay) for row in elements):
            return "expiry differs", ()
    return "matches", ()


def verify_set_dump(name, entries, dump, started, finished, write_delay):
    items = json.load(dump)["nftables"] if dump is not None else None
    return kernel_set_status(name, entries, items, started, finished,
                             preserve_untracked=name.startswith(("ban", "trialban")), write_delay=write_delay)


def set_verify_command(arguments):
    # Keep this private verifier compatible with a running daemon during file replacement.
    name, descriptor, started, finished, delay = arguments
    with os.fdopen(int(descriptor), encoding="utf-8") as expected:
        rows = (line.rstrip("\n").split("\t", 1) for line in expected)
        entries = ((value, float(deadline) if deadline else None) for value, deadline in rows)
        outcome = verify_set_dump(name, entries, sys.stdin.buffer, float(started), float(finished), float(delay))
    print(json.dumps(outcome))
    return 0


class NftSetCheck:
    def __init__(self, name, entries, context, write_delay=0):
        self.name = name
        self.context = context
        self.outcome = None
        self.lock = Lock()
        self.cancelled = False
        self.process = None
        self.thread = Thread(target=self.run, args=(entries, write_delay), name="nft-set-check", daemon=True)
        self.thread.start()

    def execute(self, args, timeout, **options):
        with self.lock:
            if self.cancelled:
                raise OSError("set verification cancelled")
            self.process = subprocess.Popen(args, stderr=subprocess.PIPE, text=True,
                                            env={**os.environ, "LC_ALL": "C"}, **options)
        with self.process as process:
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise
            return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)

    def read(self, dump):
        args = ["nft", "-j", "list", "set", *TABLE.split(), self.name]
        result = self.execute(args, FIREWALL_SET_TIMEOUT, stdout=dump)
        if result.returncode and "No such file or directory" in result.stderr:
            return False
        result.check_returncode()
        return True

    def verify_large(self, entries, dump, started, finished, write_delay):
        # Send files by descriptor and keep the raw JSON and comparison allocations out of the daemon.
        with TemporaryFile(mode="w+t", encoding="utf-8") as expected:
            expected.writelines(f"{value}\t{deadline if deadline is not None else ''}\n" for value, deadline in entries)
            expected.seek(0)
            fd = expected.fileno()
            args = [sys.executable, "-EsB", os.path.abspath(__file__), SET_VERIFY_COMMAND,
                    self.name, str(fd), str(started), str(finished), str(write_delay)]
            result = self.execute(args, FIREWALL_COMPARE_TIMEOUT, stdin=dump, stdout=subprocess.PIPE, pass_fds=(fd,))
            result.check_returncode()
        state, repairs = json.loads(result.stdout)
        return state, tuple((value, deadline) for value, deadline in repairs)

    def run(self, entries, write_delay):
        local_ban = self.name.startswith(("ban", "trialban"))
        try:
            # Snapshot local bans before listing the kernel. Later additions are allowed.
            if local_ban:
                entries = tuple(entries)
            # Spool the dump so a large subprocess pipe buffer never accumulates in the daemon.
            with TemporaryFile() as dump:
                started = time.time()
                found = self.read(dump)
                finished = time.time()
                dump.seek(0)
                if found and os.fstat(dump.fileno()).st_size > FIREWALL_INLINE_SET_BYTES:
                    state, repairs = self.verify_large(entries, dump, started, finished, write_delay)
                else:
                    state, repairs = verify_set_dump(self.name, entries, dump if found else None,
                                                     started, finished, write_delay)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
            self.outcome = "unverified", error_text(error), ()
        else:
            self.outcome = state, None, repairs

    def close(self):
        with self.lock:
            self.cancelled = True
            if self.process is not None and self.process.poll() is None:
                self.process.kill()
        self.thread.join(timeout=POLL)


def firewall_drift(snapshot, expected, fingerprint=None):
    if snapshot is None:
        return ["table absent"], []
    issues = []
    definitions = {item["chain"]["name"]: item["chain"] for item in snapshot if "chain" in item}
    observed = {name: [] for name in CHAINS}
    for item in snapshot:
        if "rule" in item:
            rule = item["rule"]
            if rule["chain"] in observed:
                observed[rule["chain"]].append(rule.get("comment"))
    replace = []
    for name, (hook, priority) in CHAINS.items():
        definition = definitions.get(name)
        if definition is None:
            issues.append(f"{name} chain missing")
        elif (definition.get("type"), definition.get("hook"), definition.get("prio"),
              definition.get("policy")) != ("filter", hook, priority, "accept"):
            issues.append(f"{name} chain definition differs")
            replace.append(name)
        elif expected is not None and observed[name] != expected.get(name):
            issues.append(f"{name} rules differ")
    if not any(observed.values()):
        issues.append("no MojaTinySec rules loaded")
    if not issues and fingerprint is not None and firewall_expression_digest(snapshot) != fingerprint:
        issues.append("rule expressions differ")
    return issues, replace


def runtime_status(record, context=None):
    revision = record.get("verification_revision")
    if not isinstance(revision, str):
        return "unverified", None
    try:
        reply = exchange_control({"action": "verification-status", "log_sources": True}, timeout=1)
    except (OSError, ValueError):
        return "unavailable", None
    if isinstance(reply, dict) and reply.get("ok") is True and reply.get("verification_revision") == revision:
        if context is not None and isinstance(reply.get("pulse"), dict):
            context["pulse"] = reply["pulse"]
        return "running", reply.get("log_sources")
    return "unverified", None


def firewall_status(*, deadline=None):
    try:
        active = json.loads((RUN_DIR / "active.json").read_text())
        active = active if isinstance(active, dict) else {}
    except (OSError, ValueError):
        active = {}
    mode = active.get("mode")
    context = {"policy_mode": mode if mode in ("observe", "enforce") else None, "set_verifier": "unverified"}
    scope = active.get("scope")
    port_policies = scope.get("port_policies", []) if isinstance(scope, dict) else []
    if port_policies:
        context["port_policies"] = port_policies
    if isinstance(active.get("policy_engine"), dict):
        last_contact = active["policy_engine"].get("last_contact")
        status = "connected" if type(last_contact) is int and 0 <= time.time() - last_contact <= 15 else "disconnected"
        context["policy_engine"] = {"state": status, "last_contact": last_contact}
    verifier, sources = runtime_status(active, context)
    if isinstance(sources, dict):
        context["log_sources"] = sources
    try:
        snapshot = firewall_snapshot() if deadline is None else firewall_snapshot(deadline=deadline)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        return {"state": "degraded", "active": False, "table_present": None, "rules_loaded": None,
                "rule_verification": "unverified", "set_checks": {},
                "issues": [f"nftables snapshot unavailable: {error_text(error)}"], "counters": [], **context}
    if mode == "enforce":
        context["set_verifier"] = verifier
    if snapshot is None:
        return {"state": "absent", "active": False, "table_present": False, "rules_loaded": False,
                "issues": [], "counters": [], **context}
    if mode != "enforce":
        active = {}
    expected, fingerprint = active.get("rule_ids"), active.get("rule_fingerprint")
    issues, _ = firewall_drift(snapshot, expected, fingerprint)
    rules_loaded = any("rule" in item for item in snapshot)
    if mode == "observe" and rules_loaded:
        issues.append("recorded policy is observe and MojaTinySec rules are still loaded in nftables")
    if expected is not None and not fingerprint and "rule_fingerprint" in active:
        issues.append("rule expression verification unavailable")
    if detail := active.get("rule_check_error"):
        issues.append(f"firewall rule check failed: {detail}")
    set_checks = active.get("set_checks") or {}
    issues.extend(f"{name} set {check['state']}" for name, check in set_checks.items() if check["state"] != "matches")
    expected_sets = active.get("expected_sets")
    if not isinstance(expected_sets, list) or not all(isinstance(name, str) for name in expected_sets):
        expected_sets = []
    pending_sets = [name for name in expected_sets if name not in set_checks]
    verified = expected is not None and fingerprint and expected_sets and not pending_sets
    verifier = context["set_verifier"]
    if verifier == "unavailable":
        issues.append("firewall set verifier did not respond")
    state = "degraded" if issues else "active" if verified else "unverified"
    if state == "active" and verifier != "running":
        state = "unverified"
        issues.append("live firewall set verification revision unavailable")
    if fingerprint and not expected_sets:
        issues.append("set verification inventory unavailable")
    counters = []
    port_names = {policy["slot"]: policy["name"] for policy in port_policies}
    labels = {"geo": "GeoIP", "rep": "Reputation", "reported": "ReportedIP", "drop": "Spamhaus DROP", "crowdsec": "CrowdSec",
              "fleet": "Fleet quarantine", "fleetrep": "Fleet ReportedIP",
              "ban": "Temporary ban",
              "trialban": "Trial ban", "allow": "Trusted exemption"}
    for item in snapshot:
        if "rule" not in item:
            continue
        rule = item["rule"]
        chain = rule["chain"]
        expressions = rule["expr"]
        counter = next((entry["counter"] for entry in expressions if "counter" in entry), None)
        if counter is None:
            continue
        matches = [entry["match"] for entry in expressions if "match" in entry]
        reference = next((match["right"] for match in matches
                          if isinstance(match["right"], str) and match["right"].startswith("@")), "")
        reference_match = re.fullmatch(r"@([a-z]+)(?:_p([0-9]+)_)?([46])(?:net)?", reference)
        reason = "Publish Lock" if chain == "publish_lock" else "Other"
        family = None
        policy_name = None
        if reference_match:
            name, slot, family = reference_match.groups()
            reason = labels.get(name, reason)
            if slot is not None:
                policy_name = port_names.get(int(slot))
        protocol = next((match["left"]["payload"]["protocol"] for match in matches
                         if match["left"].get("payload", {}).get("field") == "dport"), None)
        if protocol is None and chain == "publish_lock":
            protocol = next((match["right"] for match in matches
                             if match["left"].get("meta", {}).get("key") == "l4proto"), None)
        counters.append({"reason": reason, "family": family, "protocol": protocol,
                         "action": "drop" if any("drop" in entry for entry in expressions) else "return",
                         "packets": counter["packets"], "bytes": counter["bytes"], "set": reference,
                         **({"port_policy": policy_name} if policy_name else {})})
    return {"state": state, "active": state == "active", "table_present": True, "rules_loaded": rules_loaded,
            "rule_verification": "expressions" if fingerprint else "identifiers" if expected is not None else "unverified",
            "set_checks": set_checks, "pending_sets": pending_sets,
            "issues": issues, "counters": counters, **context}


def print_firewall_status(report):
    state = report["state"]
    if engine_status := report.get("policy_engine"):
        print(f"Policy engine: {engine_status['state']}")
    if mode := report.get("policy_mode"):
        print(f"Recorded policy mode: {mode}")
    if sample := report.get("pulse"):
        age = int(time.time()) - sample["sampled"]
        state = "stale" if age > pulse.TTL or age < 0 else f"{age}s ago"
        print(f"Pulse ({state}): " + ", ".join(f"{k}={v}" for k, v in sample["metrics"].items()))
        print("  Active: " + (", ".join(sample["active"]) or "none") +
              " | Unknown: " + (", ".join(sample["unknown"]) or "none"))
    for name, source in report.get("log_sources", {}).items():
        age = source["last_line_age_seconds"]
        last_line = "waiting for first line" if age is None else f"last line {age}s ago"
        rotation = ", reading rotated file" if source["following_rotated"] else ""
        print(f"Log {name}: {source['state']}, {last_line}{rotation}")
    if state == "absent":
        print("MojaTinySec firewall table is absent")
        return
    print(f"MojaTinySec firewall state: {state}")
    for issue in report["issues"]:
        print(f"- {issue}")
    if pending := report.get("pending_sets"):
        print(f"- Awaiting set checks for {', '.join(pending)}")
    counters = report["counters"]
    if not counters:
        print("No active packet counters")
        return
    print(f"{'Reason':<19} {'Traffic':<10} {'Action':<7} {'Packets':>12} {'Bytes':>14}  Set")
    for entry in counters:
        family = f"IPv{entry['family']}" if entry["family"] else ""
        traffic = " ".join(str(value) for value in (family, entry["protocol"]) if value)
        reason = entry["reason"]
        if name := entry.get("port_policy"):
            reason += f" ({name})"
        print(f"{reason:<19} {traffic:<10} {entry['action']:<7} "
              f"{entry['packets']:>12} {entry['bytes']:>14}  {entry['set']}")


class Audit:
    def __init__(self, graylog, *, component=None):
        self.graylog = graylog
        self.hostname = graylog.get("source") or socket.gethostname()
        self.component = component
        self.journal_stdout = False
        if stream := os.environ.get("JOURNAL_STREAM"):
            try:
                info = os.fstat(1)
                self.journal_stdout = stream == f"{info.st_dev}:{info.st_ino}"
            except OSError:
                pass
        self.outbox = Queue(maxsize=1024) if graylog else None
        self.output_lock = Lock()
        self.forward_lock = Lock()
        self.losses = {}
        self.worker = None
        self.closing = False
        self.sent = False
        if self.outbox is not None:
            forward = self.forward_tls if graylog.get("transport") == "tls" else self.forward
            self.worker = Thread(target=forward, name="graylog", daemon=True)
            self.worker.start()

    def emit(self, event, level=6, **fields):
        if self.component:
            fields["component"] = self.component
        stamp = self.local(event, level, fields)
        if self.outbox is not None and not self.closing:
            payload = {"version": "1.1", "host": self.hostname, "timestamp": stamp,
                       "short_message": f"mojatinysec {event}", "level": level, "_event": event}
            payload.update({f"_{name}": value for name, value in fields.items()
                            if isinstance(value, (str, int, float))})
            if "_source" in payload:
                # Graylog maps GELF host to source and ignores the additional _source field.
                payload["_log_source"] = payload["_source"]
            if "_id" in payload:
                payload["_request_id"] = payload.pop("_id")
            try:
                with self.forward_lock:
                    if not self.closing:
                        self.outbox.put_nowait(payload)
            except Full:
                self.report_losses("graylog_queue_full")

    def report_losses(self, event, count=1, *, flush=False):
        with self.forward_lock:
            pending, report_at = self.losses.get(event, (0, 0))
            pending += count
            if not pending:
                return
            now = time.monotonic()
            if not flush and now < report_at:
                self.losses[event] = pending, report_at
                return
            self.losses[event] = 0, now + GRAYLOG_RETRY
        self.local(event, 4, {"dropped": pending})

    def next_payload(self):
        if self.closing and self.outbox.empty():
            return None
        return self.outbox.get()

    def forward(self):
        remote = None
        resolve_at = 0
        disconnected = False
        while (payload := self.next_payload()) is not None:
            now = time.monotonic()
            if now >= resolve_at:
                try:
                    family, kind, protocol, _, candidate = socket.getaddrinfo(
                        self.graylog["host"], self.graylog.get("port", 12201), type=socket.SOCK_DGRAM)[0]
                    if remote is None or remote.family != family:
                        replacement = socket.socket(family, kind, protocol)
                        try:
                            replacement.setblocking(False)
                        except OSError:
                            replacement.close()
                            raise
                        if remote:
                            remote.close()
                        remote = replacement
                    target = candidate
                    resolve_at = now + GRAYLOG_DNS_REFRESH
                except OSError:
                    resolve_at = now + GRAYLOG_RETRY
                    self.local("graylog_dns_refresh_failed" if remote else "graylog_unavailable", 4, {})
            if remote is None:
                disconnected = True
                self.report_losses("graylog_delivery_dropped")
                continue
            try:
                remote.sendto(json.dumps(payload).encode(), target)
            except OSError:
                if remote:
                    remote.close()
                    remote = None
                resolve_at = now + GRAYLOG_RETRY
                self.local("graylog_unavailable", 4, {})
                disconnected = True
                self.report_losses("graylog_delivery_dropped")
            else:
                self.sent = True
                if disconnected:
                    self.report_losses("graylog_delivery_dropped", 0, flush=True)
                    disconnected = False
        if remote is not None:
            remote.close()
        self.report_losses("graylog_delivery_dropped", 0, flush=True)

    def forward_tls(self):
        remote = None
        reconnect_at = 0
        refresh_at = 0
        host = self.graylog["host"]
        while (payload := self.next_payload()) is not None:
            now = time.monotonic()
            if now < reconnect_at:
                self.report_losses("graylog_delivery_dropped")
                continue
            if remote is not None and now >= refresh_at:
                remote.close()
                remote = None
            try:
                if remote is None:
                    context = ssl.create_default_context(cafile=self.graylog.get("ca_file"))
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
                    if "client_cert" in self.graylog:
                        context.load_cert_chain(self.graylog["client_cert"], self.graylog["client_key"], password=lambda: b"")
                    with socket.create_connection((host, self.graylog.get("port", 12201)), timeout=3) as raw:
                        remote = context.wrap_socket(raw, server_hostname=self.graylog.get("server_name", host))
                    refresh_at = now + GRAYLOG_DNS_REFRESH
                remote.sendall(json.dumps(payload).encode() + b"\0")
            except (OSError, ValueError) as error:
                if remote is not None:
                    remote.close()
                    remote = None
                reconnect_at = time.monotonic() + GRAYLOG_RETRY
                self.local("graylog_tls_unavailable", 4, {"detail": error_text(error)})
                self.report_losses("graylog_delivery_dropped")
            else:
                self.sent = True
                if reconnect_at:
                    self.report_losses("graylog_delivery_dropped", 0, flush=True)
                    reconnect_at = 0
        if remote is not None:
            remote.close()
        self.report_losses("graylog_delivery_dropped", 0, flush=True)

    def close(self, timeout=0.25):
        with self.forward_lock:
            if self.closing:
                return
            self.closing = True
            worker_running = self.worker is not None and self.worker.is_alive()
            if worker_running:
                try:
                    self.outbox.put_nowait(None)
                except Full:
                    pass
        if worker_running:
            self.worker.join(timeout=timeout)
        dropped = 0
        if self.outbox is not None:
            with self.forward_lock:
                while True:
                    try:
                        payload = self.outbox.get_nowait()
                    except Empty:
                        break
                    if payload is not None:
                        dropped += 1
                if self.worker is not None and self.worker.is_alive():
                    # The worker may be inside get() or busy with one payload.
                    self.outbox.put_nowait(None)
        if dropped:
            self.local("graylog_shutdown_dropped", 4, {"dropped": dropped})
        self.report_losses("graylog_queue_full", 0, flush=True)
        self.report_losses("graylog_delivery_dropped", 0, flush=True)

    def local(self, event, level, fields):
        stamp = time.time()
        prefix = f"<{level}>" if self.journal_stdout else ""
        with self.output_lock:
            print(prefix + json.dumps(dict(timestamp=stamp, event=event, level=level, **fields)), flush=True)
        return stamp


@dataclass(frozen=True)
class Event:
    stamp: float
    client: ipaddress.IPv4Address | ipaddress.IPv6Address
    peer: ipaddress.IPv4Address | ipaddress.IPv6Address
    host: str
    method: str
    path: str
    status: int
    kind: str


def parse_line(source, line):
    if source.format == "apache":
        fields = line.decode("utf-8", errors="replace").rstrip("\r\n").split("\t")
        stamp, ip, peer, host, method, path, status = fields
        record = {"ts": int(stamp) / 1000, "ip": ip, "peer_ip": peer,
                  "host": host, "method": method, "path": path, "status": status}
    else:
        record = json.loads(line)
    if not isinstance(record, dict):
        raise ValueError("expected an event object")
    if source.format == "caddy":
        if not str(record.get("logger", "")).startswith("http.log.access"):
            return None
        request = record["request"]
        peer = request["remote_ip"]
        client = request.get("client_ip", peer) if source.ingress == "direct" else request["client_ip"]
        record = {"ts": record["ts"], "ip": client, "peer_ip": peer,
                  "host": request["host"], "method": request["method"], "path": request["uri"],
                  "status": record["status"]}
    stamp = float(record["ts"])
    if not math.isfinite(stamp) or stamp <= 0:
        raise ValueError("invalid timestamp")
    client = address(record["ip"])
    peer = address(record["peer_ip"])
    host, method, path, kind = (record.get(key, default) for key, default in
                                (("host", ""), ("method", ""), ("path", ""), ("event", "access")))
    if not all(isinstance(value, str) for value in (host, method, path, kind)):
        raise ValueError("invalid event fields")
    # Apache %U is the parsed path, unlike the raw request target from other sources.
    path = normalized_path(path, decoded=source.format == "apache", strip_parameters=source.strip_path_parameters)
    return Event(stamp, client, peer, host[:253], method, path,
                 integer(int(record["status"]), 100, 599), kind)


class Policy:
    def __init__(self, config):
        self.rules = config.rules
        self.allow = config.allow
        self.history = OrderedDict()
        self.observed_history = OrderedDict()
        ingress = {source.ingress for source in config.sources}
        self.observed_limit = MAX_TRACKED if ingress == {"proxied"} else MAX_TRACKED // 4 if "proxied" in ingress else 0
        self.saturated = 0
        self.first_matches = Counter()

    def flush_signals(self, audit):
        for (source, rule), count in self.first_matches.items():
            audit.emit("rule_first_match", 6, source=source, rule=rule, count=count)
        self.first_matches.clear()

    def allowed(self, ip):
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            return True
        return any(ip in block for block in self.allow)

    def match(self, source, event):
        ip = event.client
        if self.allowed(ip):
            return None
        if source.ingress == "direct" and ip != event.peer:
            return None
        for rule in self.rules:
            if rule.sources and source.name not in rule.sources:
                continue
            if (rule.paths or rule.prefixes) and not (
                    event.path in rule.paths or (rule.prefixes and event.path.startswith(rule.prefixes))):
                continue
            if rule.methods and event.method not in rule.methods:
                continue
            if rule.statuses and event.status not in rule.statuses:
                continue
            if rule.event and event.kind != rule.event:
                continue
            if rule.hits == 1:
                return rule
            key = (rule.name, source.name, ban_target(ip))
            # Keep windows in event time even when reading a backlog.
            observed = source.ingress == "proxied"
            history = self.observed_history if observed else self.history
            limit = self.observed_limit if observed else MAX_TRACKED - self.observed_limit
            if key not in history and len(history) >= max(1, limit):
                history.popitem(last=False)
                self.saturated += 1
            stamps = history.setdefault(key, {} if rule.distinct_paths else [])
            history.move_to_end(key)
            if rule.distinct_paths:
                if rule.log_first and (not stamps or max(stamps.values()) <= event.stamp - rule.window):
                    self.first_matches[(source.name, rule.name)] += 1
                if self.count_distinct_paths(rule, stamps, event):
                    del history[key]
                    return rule
                continue
            newest = max(stamps[-1], event.stamp) if stamps else event.stamp
            cutoff = newest - rule.window
            if event.stamp <= cutoff:
                continue
            del stamps[:bisect_right(stamps, cutoff)]
            if rule.log_first and not stamps:
                self.first_matches[(source.name, rule.name)] += 1
            insort(stamps, event.stamp)
            if len(stamps) >= rule.hits:
                del history[key]
                return rule
        return None

    @staticmethod
    def count_distinct_paths(rule, stamps, event):
        newest = max(event.stamp, max(stamps.values(), default=0))
        cutoff = newest - rule.window
        if event.stamp <= cutoff:
            return False
        for path, stamp in list(stamps.items()):
            if stamp <= cutoff:
                del stamps[path]
        stamps[event.path] = max(event.stamp, stamps.get(event.path, 0))
        return len(stamps) >= rule.hits


def limited_lines(file):
    while line := file.readline(MAX_LINE + 1):
        if len(line) <= MAX_LINE:
            yield line
        else:
            while line and not line.endswith(b"\n"):
                line = file.readline(MAX_LINE + 1)
            yield b""


def log_identity(info):
    return info.st_dev, info.st_ino


def newer_rotated_log(source, active):
    try:
        rotated = source.rotated_path.lstat()
    except OSError:
        return None
    if (stat.S_ISREG(rotated.st_mode) and log_identity(rotated) != log_identity(active)
            and rotated.st_size and rotated.st_mtime_ns - active.st_mtime_ns >= SOURCE_ROTATION_GRACE * 10**9):
        return rotated
    return None


class LogCursor:
    def __init__(self, path, *, at_end=False, expected=None):
        # Nonblocking open prevents a misconfigured pipe from stalling every source.
        self.file = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb", buffering=0)
        try:
            self.info = os.fstat(self.file.fileno())
            self.identity = log_identity(self.info)
            if not stat.S_ISREG(self.info.st_mode):
                raise ValueError("source is not a regular file")
            if expected is not None and self.identity != log_identity(expected):
                raise ValueError("the rotated log changed during open")
            if at_end:
                self.file.seek(0, os.SEEK_END)
        except BaseException:
            self.file.close()
            raise
        self.pending = b""
        self.discard = False

    def close(self):
        self.file.close()

    def rewind(self):
        self.pending = b""
        self.discard = False
        self.file.seek(0)

    def lines(self, data):
        lines = data.split(b"\n")
        for line in lines[:-1]:
            if self.discard or len(self.pending) + len(line) > MAX_LINE:
                yield b""
            else:
                yield self.pending + line
            self.pending = b""
            self.discard = False
        if not self.discard:
            self.pending += lines[-1]
            if len(self.pending) > MAX_LINE:
                self.pending = b""
                self.discard = True


class Follower:
    def __init__(self, source):
        self.source = source
        self.current = None
        self.retired = None
        self.starting = True
        self.previous_error = None
        self.more = False
        self.current_has_lines = False
        self.following_rotated = False
        self.retired_at = 0
        self.retired_last_read_at = 0
        self.watch_at = 0
        self.started_at = time.monotonic()
        self.last_line_stamp = None
        self.last_line_at = None
        self.silent = False
        self.rotation_stalled = False

    @property
    def file(self):
        return self.current.file if self.current else None

    def close_retired(self):
        if self.retired is not None:
            self.retired.close()
        self.retired = None
        self.following_rotated = False

    def close(self):
        self.close_retired()
        if self.current is not None:
            self.current.close()
        self.current = None

    def open(self):
        self.current = LogCursor(self.source.path, at_end=self.starting)
        self.starting = False

    def read_current(self, monotonic):
        if self.current is None:
            self.open()
        data = self.current.file.read(FOLLOW_CHUNK)
        self.more = len(data) == FOLLOW_CHUNK
        if data:
            return data
        info = self.source.path.lstat()
        if log_identity(info) != self.current.identity:
            replacement = LogCursor(self.source.path)
            if replacement.identity == self.current.identity:
                replacement.close()
                return data
            if self.retired and self.retired.identity == replacement.identity:
                replacement.close()
                replacement, self.retired = self.retired, None
            if self.retired is not None and self.following_rotated and not self.current_has_lines:
                # Another rotation can replace an empty active file while the old writer is still running.
                self.current.close()
            else:
                self.close_retired()
                self.retired = self.current
                self.retired_at = self.retired_last_read_at = monotonic
            self.current = replacement
            self.current_has_lines = False
            self.more = replacement.info.st_size > replacement.file.tell()
        elif info.st_size < self.current.file.tell():
            self.current.rewind()
            self.more = info.st_size > 0
        return data

    def read(self, audit, now=None, monotonic=None):
        now = time.time() if now is None else now
        monotonic = time.monotonic() if monotonic is None else monotonic
        self.more = False
        try:
            data = self.read_current(monotonic)
        except (OSError, ValueError) as error:
            if self.previous_error != str(error):
                audit.emit("source_unavailable", 4, source=self.source.name, detail=error_text(error))
                self.previous_error = str(error)
            self.starting = False
            data = b""
        else:
            if self.previous_error:
                audit.emit("source_available", source=self.source.name)
                self.previous_error = None
        self.current_has_lines |= b"\n" in data
        if self.retired is not None:
            try:
                previous = self.retired.file.read(FOLLOW_CHUNK)
            except OSError as error:
                audit.emit("source_rotated_unavailable", 4, source=self.source.name, detail=error_text(error))
                self.close_retired()
            else:
                if b"\n" in previous:
                    self.following_rotated = True
                    self.record_line(audit, now, monotonic)
                self.more |= len(previous) == FOLLOW_CHUNK
                if previous:
                    self.retired_last_read_at = monotonic
                    yield from self.retired.lines(previous)
                elif self.current_has_lines and monotonic - self.retired_last_read_at >= SOURCE_ROTATION_GRACE:
                    self.close_retired()
        if data:
            if b"\n" in data:
                self.record_line(audit, now, monotonic)
            yield from self.current.lines(data)

    def record_line(self, audit, now, monotonic):
        self.last_line_stamp, self.last_line_at = int(now), monotonic
        if self.silent:
            self.silent = False
            audit.emit("source_resumed", source=self.source.name)

    def watch(self, audit, monotonic):
        if monotonic < self.watch_at:
            return
        self.watch_at = monotonic + SOURCE_HEALTH_INTERVAL
        source = self.source
        try:
            active = source.path.lstat()
            rotated = newer_rotated_log(source, active) if stat.S_ISREG(active.st_mode) else None
        except OSError:
            rotated = None
        if (rotated is not None and self.retired is None and source.rotation_fallback
                and not self.current_has_lines and self.current is not None
                and self.current.identity == log_identity(active)):
            try:
                self.retired = LogCursor(source.rotated_path, at_end=True, expected=rotated)
            except (OSError, ValueError) as error:
                if not self.rotation_stalled:
                    audit.emit("source_rotated_unavailable", 4, source=source.name, detail=error_text(error))
            else:
                self.retired_at = self.retired_last_read_at = monotonic
                self.following_rotated = True
        stalled = rotated is not None or (self.following_rotated and not self.current_has_lines
                                           and self.retired_last_read_at - self.retired_at >= SOURCE_ROTATION_GRACE)
        if stalled and not self.rotation_stalled:
            self.rotation_stalled = True
            audit.emit("source_rotation_stalled", 4, source=source.name, path=str(source.path),
                       following_rotated=self.following_rotated)
        elif self.rotation_stalled and not stalled and self.current_has_lines:
            self.rotation_stalled = False
            audit.emit("source_rotation_recovered", source=source.name, path=str(source.path))
        age = monotonic - (self.started_at if self.last_line_at is None else self.last_line_at)
        if source.silent_seconds and age >= source.silent_seconds and not self.silent:
            self.silent = True
            audit.emit("source_silent", 4, source=source.name, seconds_without_lines=int(age))

    def status(self, monotonic):
        age = None if self.last_line_at is None else int(max(0, monotonic - self.last_line_at))
        if self.previous_error:
            state = "unavailable"
        elif self.rotation_stalled:
            state = "rotation_stalled"
        elif self.silent:
            state = "silent"
        else:
            state = "waiting" if age is None else "reading"
        return {"state": state, "last_line_at": self.last_line_stamp,
                "last_line_age_seconds": age, "following_rotated": self.following_rotated}


def parse_event(source, line, counts):
    try:
        return parse_line(source, line)
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        counts[(source.name, "invalid_event")] += 1
        return None


def emit_decision(audit, action, source, event, rule, **fields):
    audit.emit(action, source=source.name, ip=str(event.client), site=event.host,
               rule=rule.name, status=event.status, ban_seconds=rule.duration,
               ban_target=ban_label(ban_target(event.client)), **fields)


def signature(config):
    versions = []
    for path in (*config.geo_paths, *config.reputation_paths):
        if path:
            info = path.stat()
            versions.append((info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size))
    return tuple(versions)


def load_policy_data(config, versions=None):
    if versions is None:
        versions = signature(config)
    data = Data(config)
    if signature(config) != versions:
        raise ValueError("policy data changed while being read; retry with a stable snapshot")
    return data, versions


def ban_statements(rows, now):
    groups = {}
    for trial, ip, expiry in rows:
        if expiry > now:
            groups.setdefault(ban_set(ip, trial), []).append(f"{ip} timeout {math.ceil(expiry - now)}s")
    for name, values in groups.items():
        for start in range(0, len(values), BAN_BATCH):
            yield element("add", name, values[start:start + BAN_BATCH])


class BanStore:
    def __init__(self):
        self.path = RUN_DIR / "bans.sqlite3"
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(self.path)
        try:
            self.db.execute("""CREATE TABLE IF NOT EXISTS bans (
                trial INTEGER NOT NULL, target TEXT NOT NULL, expiry REAL NOT NULL,
                PRIMARY KEY (trial, target)
            )""")
            self.db.execute("CREATE INDEX IF NOT EXISTS bans_expiry ON bans(expiry)")
        except sqlite3.Error:
            self.db.close()
            raise

    def save(self, rows):
        with self.db:
            self.db.executemany("""INSERT INTO bans VALUES (?, ?, ?)
                ON CONFLICT(trial, target) DO UPDATE SET expiry = excluded.expiry WHERE bans.expiry <= ?""",
                                ((trial, str(ip), expiry, time.time()) for trial, ip, expiry in rows))

    def active(self, include_trial):
        self.expire()
        return [(trial, address(ip), expiry) for trial, ip, expiry in self.db.execute(
            "SELECT trial, target, expiry FROM bans WHERE trial <= ?", (int(include_trial),))]

    def kernel_entries(self, name):
        trial = name.startswith("trialban")
        # The verifier uses its own short-lived read-only connection.
        with closing(sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, timeout=1)) as db:
            rows = db.execute("SELECT target, expiry FROM bans WHERE trial = ? AND expiry > ?",
                              (int(trial), time.time())).fetchall()
        for value, expiry in rows:
            if ban_set(address(value), trial) == name:
                yield value, expiry

    def expire(self):
        with self.db:
            self.db.execute("DELETE FROM bans WHERE expiry <= ?", (time.time(),))

    def remove(self, ip, trial):
        with self.db:
            self.db.execute("DELETE FROM bans WHERE trial = ? AND target = ?", (trial, str(ip)))

    def clear(self, trial_only=False):
        with self.db:
            self.db.execute("DELETE FROM bans WHERE trial >= ?", (int(trial_only),))


def update_saved_bans(operation):
    if (RUN_DIR / "bans.sqlite3").is_file():
        store = BanStore()
        try:
            return operation(store)
        finally:
            store.db.close()


def apply_policy(config, data, restored=(), **options):
    script = data.ruleset(config, **options)
    nft("-f", "-", script=script + "".join(line + "\n" for line in ban_statements(restored, time.time())))


def direct_problem(event, local_peers):
    if event.client != event.peer:
        return "client_peer_mismatch"
    if event.client in local_peers:
        return "direct_local_peer"
    if any(event.client in block for block in PRIVATE_RANGES):
        return "direct_private_peer"
    return None


def may_use_direct_peer(source, problem):
    return problem == "direct_private_peer" and source.allow_private_clients


def local_addresses(interface=None):
    try:
        scope = ("dev", interface) if interface is not None else ()
        interfaces = json.loads(local_command("ip", "-j", "address", "show", *scope))
        return {address(info["local"]) for iface in interfaces for info in iface.get("addr_info", [])
                if "local" in info}
    except (OSError, ValueError, subprocess.SubprocessError):
        return set()


@contextmanager
def atomic_writer(path, mode, *, preserve_access=False, owner=None):
    with NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            os.fchmod(file.fileno(), mode)
            yield file
            file.flush()
            if owner is not None:
                set_owner(file.fileno(), *owner)
            elif preserve_access:
                inherit_feed_access(file.fileno(), path, mode)
            os.fsync(file.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def atomic_json(path, value, mode=0o600):
    with atomic_writer(path, mode) as file:
        if path.name == "trial.json":
            json.dump(value, file, separators=(",", ":"))
        else:
            json.dump(value, file, indent=2)
        file.write("\n")


def fleet_snapshot_budget(limits, scope):
    budget = probe_module().SnapshotBudget(limits)
    if scope and (directory := os.environ.get("STATE_DIRECTORY")):
        identifier = hashlib.sha256(scope.encode()).hexdigest()
        state = absolute(directory) / f"fleet-budget-{identifier}.json"
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        budget.restore_state(state, lambda content: atomic_json(state, content), boot)
    return budget


class HTTPSFeedRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise ValueError("reputation feed redirects require HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_feed(url):
    if urlsplit(url).scheme != "https":
        raise ValueError("reputation feeds require HTTPS")
    with download_deadline(), build_opener(HTTPSFeedRedirect()).open(url, timeout=20) as response:
        content = response.read(MAX_FEED_BYTES + 1)
    if len(content) > MAX_FEED_BYTES:
        raise ValueError(f"reputation download exceeds {MAX_FEED_BYTES} bytes")
    return content


def utc_seconds(value):
    if not isinstance(value, str):
        raise ValueError("missing reputation timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int((stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=timezone.utc)).timestamp())


def reportedip_rows(content, metadata, now):
    if not isinstance(metadata, dict) or not isinstance(metadata.get("checksums"), dict):
        raise ValueError("invalid ReportedIP metadata")
    if hashlib.sha256(content).hexdigest() != metadata["checksums"].get("blacklist-all.csv"):
        raise ValueError("ReportedIP CSV checksum mismatch; the mirror may be publishing a new snapshot")
    stamp = utc_seconds(metadata["generatedAt"])
    expiry = stamp + 3 * 86400
    if stamp > now + 300 or expiry <= now:
        raise ValueError("ReportedIP snapshot date is out of range")
    rows = csv.DictReader(dropwhile(lambda line: line.startswith("#"),
                                    io.StringIO(content.decode("utf-8-sig"), newline="")))
    if rows.fieldnames != ["ip", "confidence", "categories", "last_reported"]:
        raise ValueError("unexpected ReportedIP CSV columns")
    count = integer(metadata.get("totalIPs"), 0, 200000)
    seen = set()
    accepted = []
    for row in rows:
        if not all(row.values()) or None in row:
            raise ValueError("invalid ReportedIP CSV row")
        ip = address(row["ip"])
        if ip in seen or len(seen) >= count:
            raise ValueError("unexpected ReportedIP CSV entry count")
        seen.add(ip)
        score = integer(int(row["confidence"]), 0, 100)
        categories = {int(value) for value in row["categories"].split(";")}
        last_reported = utc_seconds(row["last_reported"])
        if last_reported > now + 300:
            raise ValueError("future ReportedIP report timestamp")
        expires_at = min(last_reported + 7 * 86400, expiry)
        if (ip.is_global and not ip.is_multicast and score >= REPORTEDIP_MIN_SCORE
                and categories & REPORTEDIP_WEB_CATEGORIES and expires_at > now):
            accepted.append((str(ip), score, expires_at))
    if len(seen) != count:
        raise ValueError("incomplete ReportedIP CSV snapshot")
    return accepted


def crowdsec_credentials(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        mode = os.fstat(file.fileno()).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise ValueError("CrowdSec credentials require a regular file with mode 0600 or stricter")
        raw = file.read(4097)
    try:
        credentials = json.loads(raw) if len(raw) <= 4096 else None
    except ValueError:
        credentials = None
    if not isinstance(credentials, dict) or credentials.keys() != {"integration_id", "username", "password"}:
        raise ValueError("CrowdSec credentials require integration_id, username, and password")
    identifier, user, password = (credentials[key] for key in ("integration_id", "username", "password"))
    if (not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier)
            or not all(isinstance(value, str) and 1 <= len(value) <= 512 and value.isprintable()
                       for value in (user, password))
            or ":" in user):
        raise ValueError("invalid CrowdSec integration ID or credentials")
    return identifier, user, password


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download_crowdsec(identifier, user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    request = Request(CROWDSEC_URL.format(identifier), headers={"Authorization": "Basic " + token,
                                                              "Accept": "text/plain", "Accept-Encoding": "gzip"})
    try:
        with download_deadline(), build_opener(NoRedirect()).open(request, timeout=20) as response:
            if response.status == 204:
                return b""
            if response.status != 200:
                raise ValueError(f"CrowdSec returned unexpected HTTP {response.status}")
            encoding = response.headers.get("Content-Encoding", "identity").lower()
            if encoding == "gzip":
                with io.BufferedReader(BoundedFeed(response, MAX_FEED_BYTES)) as compressed, \
                        gzip.GzipFile(fileobj=compressed) as stream:
                    content = stream.read(MAX_FEED_BYTES + 1)
            elif encoding == "identity":
                content = response.read(MAX_FEED_BYTES + 1)
                length = response.headers.get("Content-Length")
                if length is not None and len(content) <= MAX_FEED_BYTES and len(content) != int(length):
                    raise ValueError("incomplete CrowdSec response")
            else:
                raise ValueError("unexpected CrowdSec response encoding")
    except HTTPError as error:
        error.close()
        raise ValueError(f"CrowdSec request failed (HTTP {error.code})") from None
    except (URLError, HTTPException, OSError, EOFError, zlib.error):
        raise ValueError("CrowdSec response could not be downloaded") from None
    if len(content) > MAX_FEED_BYTES:
        raise ValueError("CrowdSec response is too large")
    return content


def crowdsec_hosts(content):
    hosts = set()
    for line in content.splitlines():
        try:
            value = line.decode("ascii").strip()
            if not value or value.startswith("#"):
                continue
            ip, slash, length = value.partition("/")
            original = ipaddress.ip_address(ip)
            host = address(ip)
        except ValueError:
            raise ValueError("expected one IPv4 or IPv6 host per CrowdSec response line") from None
        if slash and length != str(original.max_prefixlen):
            raise ValueError("CrowdSec returned a network. Disable IP aggregation in the Raw IP List integration.")
        if host.is_global and not host.is_multicast:
            hosts.add(host)
            if len(hosts) > 200000:
                raise ValueError("CrowdSec response exceeds 200000 IPs")
    return sorted(hosts, key=lambda ip: (ip.version, int(ip)))


@contextmanager
def publish_reputation(config, output, provider, approve, *, owner=None):
    limit = config.refresh_limits.get("cidr_coverage_percent" if provider == "spamhaus-drop" else "reputation_changes")
    if not limit and provider != "spamhaus-drop":
        with atomic_writer(output, 0o640, preserve_access=True, owner=owner) as file:
            yield file
        return
    key = hashlib.sha256(os.fsencode(output.name)).hexdigest()[:24]
    lock_path = output.parent / f".reputation-update-{key}.lock"
    with os.fdopen(os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "wb") as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise ValueError("reputation update lock must be a regular file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with atomic_writer(output, 0o640, preserve_access=True, owner=owner) as file:
            yield file
            if limit:
                file.flush()
                check_feed_replacement(config, provider, Path(file.name), approve)


def check_feed_replacement(config, provider, candidate, approve, *, report=False, port_policy=None):
    policy = None
    if port_policy is not None:
        policy = config.port_policies.get(port_policy)
        if provider != "geo" or policy is None:
            raise ValueError("--port-policy requires geo and a configured port policy name")
    if provider in ("geo", "spamhaus-drop"):
        if provider == "geo":
            geo = policy.geo if policy else config.geo_policy
            output, read = geo.path, geo.ranges
            if policy:
                provider = f"geo ({policy.name})"
        else:
            output = config.spamhaus_drop
            now = time.time()

            def read(path):
                return {family: tuple(map(str, blocks)) for family, (blocks, _) in spamhaus_entries(path, now).items()}

        if not output:
            raise ValueError(f"{provider} is absent from the policy")
        updated = read(candidate)
        limit = config.refresh_limits.get("cidr_coverage_percent")
        if report or (limit and not approve):
            try:
                prior = read(output)
            except FileNotFoundError:
                prior = {4: (), 6: ()}
            if report:
                allow = by_family(policy.allow if policy else config.allow)
                return {f"ipv{family}": {
                    **feed_delta(*coverage_counts(prior[family], updated[family]), limit, percentage=True),
                    "allowlist_overlap": coverage_counts(allow[family], updated[family])[2],
                } for family in (4, 6)}
            for family in (4, 6):
                check_feed_coverage(provider, family, prior[family], updated[family], limit)
    else:
        output, score = {"local-csv": (config.reputation, config.min_score),
                         "crowdsec": (config.crowdsec, 100),
                         "reportedip": (config.reportedip, REPORTEDIP_MIN_SCORE)}[provider]
        if not output:
            raise ValueError(f"{provider} is absent from the policy")
        now = time.time()
        updated = reputation_entries(candidate, score, now=now)
        limit = config.refresh_limits.get("reputation_changes")
        if report or (limit and not approve):
            try:
                prior = reputation_entries(output, score, now=now)
            except FileNotFoundError:
                prior = {}
            if report:
                allow = {family: range_index(map(network, entries))
                         for family, entries in by_family(config.allow).items()}
                return {"hosts": {
                    **host_feed_delta(prior, updated, limit),
                    "allowlist_overlap": sum(in_ranges(ip, allow[ip.version]) for ip in updated),
                }}
            check_feed_hosts(provider, prior, updated, limit)


def update_crowdsec(config, output, audit, credentials_file, approve):
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    path = credentials_file or (Path(directory) / CROWDSEC_CREDENTIALS.name if directory else CROWDSEC_CREDENTIALS)
    if output.resolve() == path.resolve():
        raise ValueError("CrowdSec output and credentials require separate files")
    identifier, user, password = crowdsec_credentials(path)
    source = hashlib.sha256(identifier.encode("ascii")).hexdigest()[:24]
    pull_log = output.parent / f".crowdsec-{source}.last-pull"
    with os.fdopen(os.open(pull_log, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "r+") as state:
        try:
            fcntl.flock(state.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            audit.emit("reputation_update_skipped", provider="crowdsec", reason="download_in_progress")
            return
        if not stat.S_ISREG(os.fstat(state.fileno()).st_mode):
            raise ValueError("CrowdSec download state must be a regular file")
        now = int(time.time())
        previous = int(state.read(32).strip() or "0")
        if previous and now < previous + CROWDSEC_INTERVAL:
            audit.emit("reputation_update_skipped", provider="crowdsec", reason="download_interval",
                       next_attempt_at=previous + CROWDSEC_INTERVAL)
            return
        state.seek(0)
        state.write(f"{now}\n")
        state.truncate()
        state.flush()
        os.fsync(state.fileno())
        content = download_crowdsec(identifier, user, password)
        hosts = crowdsec_hosts(content)
        expires_at = now + 2 * CROWDSEC_INTERVAL
        with publish_reputation(config, output, "crowdsec", approve) as file:
            file.write("# CrowdSec Raw IP List snapshot. Entries expire 48 hours after download.\n")
            writer = csv.writer(file)
            writer.writerow(("ip", "score", "expires_at"))
            writer.writerows((str(ip), 100, expires_at) for ip in hosts)
        audit.emit("reputation_updated", provider="crowdsec", path=str(output), ips=len(hosts), expires_at=expires_at,
                   source_sha256=hashlib.sha256(content).hexdigest(), large_change_approved=approve)


def update_reputation(config, provider, audit, if_configured=False, credentials_file=None, *, approve=False,
                      owner=None):
    output = {"reportedip": config.reportedip, "spamhaus-drop": config.spamhaus_drop, "crowdsec": config.crowdsec}[provider]
    if not output:
        if if_configured:
            return
        raise ValueError(f"configure the {provider} reputation file before updating it")
    if provider == "crowdsec":
        update_crowdsec(config, output, audit, credentials_file, approve)
    elif provider == "reportedip":
        metadata = json.loads(fetch_feed(REPORTEDIP_URL + "metadata.json"))
        content = fetch_feed(REPORTEDIP_URL + "blacklist-all.csv")
        rows = reportedip_rows(content, metadata, time.time())
        with publish_reputation(config, output, provider, approve, owner=owner) as file:
            file.write("# ReportedIP / Patrick Schlesinger, CC BY 4.0: https://creativecommons.org/licenses/by/4.0/\n"
                       "# Source: https://github.com/reportedip/reportedip-blacklist\n"
                       "# Modified: selected recent web attack IPs and added local expiries.\n")
            writer = csv.writer(file)
            writer.writerow(("ip", "score", "expires_at"))
            writer.writerows(rows)
        audit.emit("reputation_updated", provider=provider, path=str(output), ips=len(rows),
                   source_date=metadata["generatedAt"], source_sha256=metadata["checksums"]["blacklist-all.csv"],
                   large_change_approved=approve)
    else:
        downloads = {family: fetch_feed(SPAMHAUS_DROP_URL.format(family)) for family in (4, 6)}
        details = {}
        skipped = {}
        with publish_reputation(config, output, provider, approve) as file:
            now = time.time()
            try:
                previous = read_spamhaus_snapshot(output)
            except (FileNotFoundError, ValueError):
                previous = {}
            snapshot = {}
            for family, content in downloads.items():
                key = f"ipv{family}"
                saved = previous.get(key)
                saved_expiry = 0
                if saved is not None:
                    try:
                        _, saved_expiry = drop_networks(saved, family, now)
                    except (ValueError, TypeError):
                        saved = None
                records = [json.loads(line) for line in content.splitlines() if line.strip()]
                blocks, expiry = drop_networks(records, family, now)
                timestamp = records[-1]["timestamp"]
                if expiry <= now:
                    skipped[key] = f"expired Spamhaus DROP IPv{family} snapshot"
                elif expiry < saved_expiry:
                    skipped[key] = f"older Spamhaus DROP IPv{family} snapshot"
                if key in skipped:
                    if saved is None:
                        raise ValueError(skipped[key])
                    snapshot[key] = saved
                    continue
                snapshot[key] = records
                details.update({f"{key}_prefixes": len(blocks),
                                f"{key}_source_sha256": hashlib.sha256(content).hexdigest(),
                                f"{key}_source_timestamp": timestamp})
            if not details:
                raise ValueError("; ".join(skipped.values()))
            json.dump(snapshot, file, indent=2)
            file.write("\n")
        if skipped:
            audit.emit("reputation_update_partial", 4, provider=provider, skipped=skipped)
        audit.emit("reputation_updated", provider=provider, path=str(output), large_change_approved=approve, **details)


def scope_report(config):
    report = {"interfaces": config.interfaces, "destinations": list(map(str, config.destinations)),
              "ports": config.ports}
    if config.port_policies:
        report["default_policy_ports"] = config.default_ports
        report["port_policies"] = [
            {"name": policy.name, "ports": policy.ports, "geo_mode": policy.geo.mode,
             "countries": sorted(policy.geo.countries), "slot": policy.slot}
            for policy in config.port_policies.values()
        ]
    if config.publish_lock:
        report["publish_lock"] = {"enabled": True, "bridges": config.publish_bridges}
    return report


def watchdog_publish_lock_covers(config, target):
    if (target.ingress != "docker" or not config.publish_lock or target.port in config.ports[target.protocol]
            or not any(target.bridge.startswith(bridge[:-1]) if bridge.endswith("*") else target.bridge == bridge
                       for bridge in config.publish_bridges)):
        return False
    return not running_publish_lock_issues(expected_rule_ids(config), time.monotonic() + 2)


def local_watchdog_gate(config=None):
    directory = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/mojatinysec"))
    covered = None if config is None else lambda target: watchdog_publish_lock_covers(config, target)
    return watchdog_response.LocalGate(directory / "watchdog-response.json", nft, local_addresses, covered)


def active_report(config, expiry=None, fingerprint=None):
    return {"mode": config.mode, "scope": scope_report(config), "geo_mode": config.geo_mode,
            "countries": sorted(config.countries), "trial_expires_at": expiry,
            "reputation": bool(config.reputation), "reportedip": bool(config.reportedip), "spamhaus_drop": bool(config.spamhaus_drop),
            "crowdsec": bool(config.crowdsec),
            "fleet": list(fleet_set_names(config)) if config.fleet_kernel else [],
            "rule_ids": expected_rule_ids(config, expiry is not None) if config.mode == "enforce" else None,
            "rule_fingerprint": fingerprint}


def recorded_port_count():
    try:
        record = json.loads((RUN_DIR / "active.json").read_text())
        policies = record["scope"].get("port_policies", [])
        return min(len(policies), MAX_PORT_POLICIES) if isinstance(policies, list) else 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return 0


def fleet_lease_scope(config):
    if not config.fleet_kernel:
        return None
    try:
        credentials = config.fleet_credentials.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(credentials.st_mode) or credentials.st_mode & 0o077:
        return None
    # The split firewall can identify the credential file without permission to read its token.
    revision = [credentials.st_dev, credentials.st_ino, credentials.st_size,
                credentials.st_ctime_ns, credentials.st_mtime_ns]
    path, reportedip, limits, proof = config.fleet_snapshot_settings
    policy = json.dumps([str(path), revision, reportedip, limits, proof], sort_keys=True).encode()
    return hashlib.sha256(policy).hexdigest()


def saved_fleet_leases(scope, audit):
    if scope is None:
        return None
    try:
        state = json.loads((RUN_DIR / "fleet-leases.json").read_text())
        if state["scope"] != scope:
            return None
        quarantines, reportedip = state["snapshot"]
        now = time.time()
        return ({common.public_ip(ip): expiry for ip, expiry in quarantines.items() if expiry > now},
                {common.public_ip(ip): expiry for ip, expiry in reportedip.items() if expiry > now})
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        audit.emit("fleet_lease_snapshot_unavailable", 4, detail=error_text(error))
        return None


def save_fleet_leases(scope, snapshot, audit):
    path = RUN_DIR / "fleet-leases.json"
    try:
        if scope is None:
            path.unlink(missing_ok=True)
        else:
            atomic_json(path, {"scope": scope, "snapshot": snapshot})
    except OSError as error:
        audit.emit("fleet_lease_snapshot_write_failed", 4, detail=error_text(error))
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def recover_trial(audit):
    marker = RUN_DIR / "trial.json"
    with service_lock():
        try:
            state = json.loads(marker.read_text())
        except FileNotFoundError:
            return
        try:
            config = Config(CONFIG_PATH)
            installed = config.raw
        except (OSError, ValueError, KeyError):
            config = None
            installed = None
        confirmation = RUN_DIR / "trial-confirm.json"
        if state.get("transaction") and confirmation.exists():
            receipt = json.loads(confirmation.read_text())
            if receipt.get("transaction") == state["transaction"]:
                state.update(confirming=True, confirmed=receipt["confirmed"])
        if state.get("confirming") and installed == state["candidate"]:
            recover_saved_bans(audit, lambda store: store.clear(trial_only=True))
            atomic_json(RUN_DIR / "active.json", state["confirmed"])
            marker.unlink()
            confirmation.unlink(missing_ok=True)
            return
        if state["ruleset"]:
            now = time.time()
            commands = [state["ruleset"]]
            feeds = state.get("feed_elements")
            if feeds is None:
                feeds = {f"rep{family}": entries for family, entries in state["reputation"].items()}
            for name, entries in feeds.items():
                commands.extend(line + "\n" for line in element_batches(name, timed_elements(entries, now)))
            if config is not None and config.fleet_kernel and state.get("fleet_scope"):
                scope = fleet_lease_scope(config)
                if scope == state["fleet_scope"]:
                    snapshot = saved_fleet_leases(scope, audit)
                    commands.extend(line + "\n" for line in fleet_elements(config, snapshot, now))
            rows = recover_saved_bans(audit, lambda store: store.active(False)) or []
            commands.extend(line + "\n" for line in ban_statements(rows, now))
            nft("-f", "-", script="".join(commands))
        elif firewall_exists():
            nft("delete", "table", *TABLE.split())
        recover_saved_bans(audit, lambda store: store.clear(trial_only=True))
        atomic_json(RUN_DIR / "active.json", state["active"])
        marker.unlink()
        confirmation.unlink(missing_ok=True)
        audit.emit("trial_rolled_back", 4, reason="service_stopped")


def recover_saved_bans(audit, operation):
    try:
        return update_saved_bans(operation)
    except (OSError, sqlite3.Error) as error:
        audit.emit("ban_snapshot_unavailable", 3, detail=str(error))
        return None


def notify_systemd(message):
    location = os.environ["NOTIFY_SOCKET"]
    if location.startswith("@"):
        location = "\0" + location[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.sendto(message, location)


class Control:
    def __init__(self):
        self.path = RUN_DIR / "control.sock"
        self.path.unlink(missing_ok=True)
        self.listener = socket.socket(socket.AF_UNIX)
        mask = os.umask(0o177)
        try:
            self.listener.bind(str(self.path))
            self.path.chmod(0o600)
            self.listener.listen(4)
            self.listener.setblocking(False)
        except OSError:
            self.close()
            raise
        finally:
            os.umask(mask)

    def close(self):
        self.listener.close()
        self.path.unlink(missing_ok=True)

    def poll(self, runtime, trial_deadline=None):
        try:
            connection, _ = self.listener.accept()
        except BlockingIOError:
            return
        with connection:
            try:
                if engine.peer_uid(connection) != os.geteuid():
                    return
                deadline = time.monotonic() + CONTROL_TIMEOUT
                if trial_deadline is not None:
                    deadline = min(deadline, trial_deadline)
                try:
                    request = read_control(connection, deadline)
                except TimeoutError:
                    # Release the loop promptly when a policy trial is due to expire.
                    return
                result = runtime.command(request)
                result = {"ok": True, **result}
            except (OSError, ValueError, KeyError, TypeError, RecursionError, zipfile.BadZipFile,
                    csv.Error, sqlite3.Error, subprocess.SubprocessError) as error:
                result = {"ok": False, "detail": error_text(error)}
            try:
                connection.settimeout(CONTROL_TIMEOUT)
                connection.sendall(json.dumps(result).encode() + b"\n")
            except OSError:
                pass


def read_control(connection, deadline):
    message = bytearray()
    while len(message) < MAX_CONTROL:
        connection.settimeout(engine.remaining(deadline))
        chunk = connection.recv(min(65536, MAX_CONTROL - len(message)))
        if not chunk:
            raise ValueError("incomplete control request")
        line, newline, extra = chunk.partition(b"\n")
        message.extend(line)
        if newline:
            if extra:
                raise ValueError("expected one control request per connection")
            request = json.loads(message)
            if not isinstance(request, dict) or not isinstance(request.get("action"), str):
                raise ValueError("expected a control request object with an action")
            return request
    raise ValueError("control request exceeds the message limit")


def exchange_control(request, *, timeout=75):
    payload = json.dumps(request).encode() + b"\n"
    if len(payload) > MAX_CONTROL:
        raise ValueError("trial configuration exceeds 1 MiB")
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(timeout)
        connection.connect(str(RUN_DIR / "control.sock"))
        connection.sendall(payload)
        with connection.makefile("rb") as response:
            return json.loads(response.readline(MAX_CONTROL if request.get("log_sources") is True else MAX_LINE))


TRIAL_WAIT = "waiting for policy engine trial preflight"


def control_request(**request):
    deadline = time.monotonic() + 8
    result = exchange_control(request)
    while (request.get("action") == "confirm" and not result["ok"] and result.get("detail") == TRIAL_WAIT
           and time.monotonic() < deadline):
        time.sleep(0.2)
        result = exchange_control(request)
    if not result["ok"]:
        raise ValueError(result["detail"])
    print(json.dumps(result, indent=2))


@dataclass
class Trial:
    config: Config
    data: Data
    deadline: float
    expires_at: float
    confirmation_id: str | None = None
    fleet_scope: str | None = None
    versions: tuple | None = None
    transaction: str | None = None


def checked_credentials(config):
    url, secret = probe_module().credentials(config.fleet_credentials)
    if config.fleet_signed_idle_seconds > common.SYNC_INTERVAL and not probe_module().is_signed(secret):
        raise ValueError("fleet.signed_idle_seconds above 5 requires signed Fleet credentials")
    if config.fleet_report_rules and not probe_module().is_signed(secret):
        raise ValueError("fleet.report_rules requires a signed PQ profile in the Fleet credentials file")
    return url, secret


def fleet_inventory(config, trial=False):
    sources = [{"name": source.name, "format": source.format, "ingress": source.ingress}
               for source in sorted(config.sources, key=lambda source: source.name)]
    direct = {source["name"] for source in sources if source["ingress"] == "direct"}
    local_rules = sorted(rule.name for rule in config.rules)
    rules = sorted(rule.name for rule in config.rules if rule.name in config.fleet_rules and direct
                   and (not rule.sources or direct.intersection(rule.sources)))
    limit = common.MAX_INVENTORY
    summary = {"policy_mode": config.mode, "trial": bool(trial), "source_count": len(sources), "sources": sources[:limit],
            "local_rule_count": len(local_rules), "local_rules": local_rules[:limit],
            "rulebook": probe_module().rulebook(config, local_rules[:limit], sources, trial),
            "vote_rule_count": len(rules), "vote_rules": rules[:limit], "reportedip": config.fleet_reportedip,
            "http_guard_sources": len(config.fleet_http_guards)}
    if config.fleet_report_rules:
        from mojatinysec_rules import Inventory

        return Inventory(summary, config, trial)
    return summary


class Runtime:
    reads_logs = True
    samples_host = True
    waits_for_fleet_snapshot = False
    audit_component = "instance"
    fleet_vote_guard = None

    def __init__(self, config, audit):
        self.config = config
        self.pulse = pulse.Monitor(config.pulse, config.interfaces) if config.pulse and self.samples_host else None
        self.audit = audit
        self.enforce = config.mode == "enforce"
        self.followers = [Follower(source) for source in config.sources] if self.reads_logs else []
        self.policy = Policy(config)
        self.counts = Counter()
        self.recent = OrderedDict()
        self.pending = OrderedDict()
        self.pending_count = Counter()
        self.retry_bans = {}
        self.batch_sizes = {}
        self.full_log_at = {}
        self.full_attempts = Counter()
        self.store = None
        self.local_peers = set()
        self.data, self.versions = load_policy_data(config)
        self.rejected_versions = None
        self.running = True
        self.trial = None
        self.retry_rollback_at = 0
        self.control = None
        self.fleet_probe = None
        self.fleet_snapshot = ({}, {})
        self.fleet_scope = fleet_lease_scope(config)
        self.fleet_received = False
        self.fleet_applied = None
        self.fleet_retry_at = 0
        self.watchdog_action_after = 0
        self.watchdog_warn_at = 0
        self.watchdog_expiry_after = 0
        self.watchdog_expired_id = None
        self.rule_fingerprint = None
        self.rule_verification_retry_at = 0
        self.rule_check_error = None
        self.verification_revision = None
        self.set_checks = {}
        self.set_check_index = 0
        self.set_check = None
        self.set_check_at = 0
        self.set_check_revision = object()
        self.ban_check_revisions = {}
        self.feed_write_delay = 0
        self.fleet_write_delay = 0
        self.ban_write_delay = 0

    def load_policy(self, config, data, restored=(), **options):
        started = time.monotonic()
        if len(self.config.port_policies) > len(config.port_policies):
            options["previous_port_count"] = len(self.config.port_policies)
        apply_policy(config, data, restored=restored, **options)
        delay = time.monotonic() - started
        self.feed_write_delay = self.fleet_write_delay = delay
        if restored:
            self.ban_write_delay = max(self.ban_write_delay, delay)
        self.set_check_revision = object()
        self.set_checks = {name: check for name, check in self.set_checks.items() if check["state"] != "matches"}

    def capture_firewall_rules(self, config, trial=False):
        self.set_check_revision = object()
        self.set_checks.clear()
        self.set_check_index = 0
        if config.mode != "enforce":
            self.rule_fingerprint = None
            return
        try:
            snapshot = firewall_snapshot()
            issues, _ = firewall_drift(snapshot, expected_rule_ids(config, trial))
            if issues:
                raise ValueError(", ".join(issues))
            self.rule_fingerprint = firewall_expression_digest(snapshot)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
            self.rule_fingerprint = None
            self.rule_verification_retry_at = time.monotonic() + REFRESH
            self.audit.emit("firewall_rule_verification_unavailable", 4, detail=error_text(error))

    def active_state(self):
        report = active_report(self.config, self.trial.expires_at if self.trial else None, self.rule_fingerprint)
        expected_sets = []
        checks = {}
        if self.enforce:
            for name, entries in self.monitored_sets():
                expected_sets.append(name)
                if entries is None:
                    checks[name] = {"state": "unverified", "checked_at": None}
                elif name in self.set_checks:
                    checks[name] = self.set_checks[name]
        return {**report, "expected_sets": expected_sets, "set_checks": checks,
                "rule_check_error": self.rule_check_error}

    def write_active_state(self):
        # A failed publication must leave the previous on-disk revision unconfirmed.
        self.verification_revision = None
        revision = secrets.token_hex(16)
        atomic_json(RUN_DIR / "active.json", {**self.active_state(), "verification_revision": revision})
        self.verification_revision = revision

    def publish_active_state(self):
        try:
            self.write_active_state()
        except OSError as error:
            self.audit.emit("firewall_status_write_failed", 4, detail=error_text(error))

    def monitored_sets(self):
        for family in (4, 6):
            yield f"allow{family}", ((value, None) for value in self.data.allow[family])
            if self.config.geo_mode != "off":
                yield f"geo{family}", ((value, None) for value in self.data.geo[family])
            for name, entries in self.data.port_sets(self.config, family):
                yield name, ((value, None) for value in entries)
            yield from self.data.feed_entries(self.config, family)
            if self.config.fleet_kernel:
                snapshots = self.fleet_applied if self.fleet_applied == self.fleet_snapshot else (None, None)
                for label, rows in zip(fleet_set_names(self.config), snapshots, strict=False):
                    yield f"{label}{family}", fleet_family_entries(rows, family) if rows is not None else None
        names = ("ban4", "ban6", "ban6net")
        if self.trial:
            names += ("trialban4", "trialban6", "trialban6net")
        for name in names:
            yield name, self.store.kernel_entries(name) if self.store else None

    def set_check_context(self, name):
        fleet_state = (self.fleet_snapshot, self.fleet_applied) if name.startswith("fleet") else ()
        return self.set_check_revision, self.data, self.trial, self.ban_check_revisions.get(name), *fleet_state

    def check_firewall_sets(self, monotonic):
        if self.set_check is not None:
            job = self.set_check
            if job.thread.is_alive():
                return
            self.set_check = None
            self.set_check_at = monotonic + FIREWALL_SET_CHECK
            if self.enforce and all(old is current for old, current in
                                    zip(job.context, self.set_check_context(job.name), strict=False)):
                outcome = job.outcome or ("unverified", "set verifier exited without a result")
                self.apply_set_check(job.name, *outcome)
            return
        if not self.enforce or monotonic < self.set_check_at:
            return
        pool = tuple((name, entries) for name, entries in self.monitored_sets() if entries is not None)
        name, entries = pool[self.set_check_index % len(pool)]
        self.set_check_index += 1
        delay = self.feed_write_delay
        if name.startswith("fleet"):
            delay = self.fleet_write_delay
        elif name.startswith(("ban", "trialban")):
            delay = self.ban_write_delay
        try:
            self.set_check = NftSetCheck(name, entries, self.set_check_context(name), delay)
        except RuntimeError as error:
            self.set_check_at = monotonic + FIREWALL_SET_CHECK
            self.apply_set_check(name, "unverified", error_text(error))

    def apply_set_check(self, name, state, detail, repairs=()):
        previous = self.set_checks.get(name, {}).get("state")
        local_ban = name.startswith(("ban", "trialban"))
        if detail is not None and state != previous:
            self.audit.emit("firewall_set_check_failed", 4, set_name=name, detail=detail)
        if local_ban and state == "definition differs":
            if state != previous:
                self.audit.emit("firewall_set_repair_required", 3, set_name=name, reason=state)
        elif state in ("contents differ", "expiry differs", "missing", "definition differs"):
            try:
                if local_ban and state == "expiry differs":
                    if not self.repair_ban_expiries(name, repairs):
                        return
                else:
                    trial = bool(self.trial)
                    replace_sets = (name,) if state == "definition differs" else ()
                    self.load_policy(self.config, self.data, restored=self.saved_bans(trial), trial=trial,
                                     replace_sets=replace_sets, **self.fleet_options(self.config))
                self.audit.emit("firewall_set_reloaded", 4, set_name=name, reason=state)
                state = "awaiting recheck"
            except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
                if state != previous:
                    self.audit.emit("firewall_set_repair_failed", 3, set_name=name, detail=error_text(error))
        elif state == "matches" and previous not in (None, "matches"):
            self.audit.emit("firewall_set_verified", set_name=name, previous=previous)
        self.set_checks[name] = {"state": state, "checked_at": int(time.time())}
        self.publish_active_state()

    def repair_ban_expiries(self, name, repairs):
        trial = name.startswith("trialban")
        started = time.monotonic()
        now = time.time()
        targets = []
        keep = []
        for value, deadline in repairs:
            row = self.store.db.execute("SELECT expiry FROM bans WHERE trial = ? AND target = ?",
                                        (int(trial), value)).fetchone()
            if (row is not None and row[0] != deadline) or (row is None and deadline > now):
                # The address has a newer lease or no longer belongs to this snapshot.
                continue
            target = str(address(value))
            targets.append(target)
            keep.append((target, deadline))
        if not targets:
            return False
        script = [element("delete", name, targets), *element_batches(name, timed_elements(keep, time.time()))]
        nft("-f", "-", script="\n".join(script) + "\n", timeout=5)
        self.ban_write_delay = max(self.ban_write_delay, time.monotonic() - started)
        return True

    def start_fleet(self):
        if not self.config.fleet_credentials:
            return
        try:
            url, secret = checked_credentials(self.config)
        except (OSError, ValueError) as error:
            self.audit.emit("fleet_credentials_unavailable", 3, detail=error_text(error))
            return
        try:
            budget = fleet_snapshot_budget(self.config.fleet_limits, f"probe:{url}")
        except (OSError, ValueError, RecursionError) as error:
            self.audit.emit("fleet_budget_state_unavailable", 3, detail=error_text(error))
            return
        try:
            proof = probe_module().QuorumProof(self.config.fleet_quorum) if self.config.fleet_quorum is not None else None
            if proof and proof.keys and (directory := os.environ.get("STATE_DIRECTORY")):
                scope = probe_module().hash_token(f"{url}/{proof.realm}")
                state = absolute(directory) / f"quorum-{scope}.json"
                proof.restore_state(state, lambda content: atomic_json(state, content))
        except (OSError, ValueError, RecursionError) as error:
            self.audit.emit("fleet_quorum_config_invalid", 3, detail=error_text(error))
            return
        if proof:
            if proof.keys and self.config.fleet_reportedip:
                self.audit.emit("fleet_reportedip_outside_quorum", 4)
            self.audit.emit("fleet_quorum_configured", signing=bool(proof.signer), verifying=bool(proof.keys),
                            trusted_keys=len(proof.keys), minimum_votes=proof.minimum_votes)
        self.fleet_probe = probe_module().Probe(url, secret, self.config.fleet_mode, self.config.fleet_reportedip,
                                       fleet_reportedip, self.audit, http_guards=self.config.fleet_http_guards,
                                       inventory=fleet_inventory(self.config, self.trial), quorum_proof=proof,
                                       budget=budget, vote_guard=self.fleet_vote_guard,
                                       watchdog_snapshot=self.config.fleet_watchdog_snapshot,
                                       report_services=self.config.fleet_report_services and not self.trial,
                                       report_egress=self.config.fleet_report_egress and not self.trial,
                                       signed_idle_seconds=self.config.fleet_signed_idle_seconds,
                                       watchdog_actions=self.watchdog_grant_enabled())
        self.fleet_probe.set_vote_policy(bool(self.trial), self.config.fleet_rules)
        self.fleet_probe.start()

    def fleet_options(self, config):
        if config.fleet_kernel and config.fleet_snapshot_settings == self.config.fleet_snapshot_settings:
            return {"fleet_snapshot": self.fleet_snapshot}
        return {}

    def sync_fleet(self, monotonic):
        if not self.fleet_probe:
            return
        try:
            snapshot = self.fleet_probe.outbox.get_nowait()
            self.fleet_received = True
        except Empty:
            if self.waits_for_fleet_snapshot and not self.fleet_received:
                return
            snapshot = self.fleet_snapshot
        self.update_fleet(snapshot, monotonic)
        self.sync_watchdog_actions(monotonic)

    def watchdog_grant_enabled(self):
        response = self.config.watchdog_response
        return (self.config.mode == "enforce" and not self.trial
                and response is not None and response.remote is not None)

    def sync_watchdog_actions(self, monotonic):
        probe = self.fleet_probe
        if not probe.watchdog_actions or monotonic < self.watchdog_action_after:
            return
        self.watchdog_action_after = monotonic + common.SYNC_INTERVAL
        if not self.watchdog_grant_enabled():
            return
        try:
            request = probe.watchdog_action.get_nowait()
        except Empty:
            request = None
        try:
            result = self.fleet_watchdog_action(request)
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
            if monotonic >= self.watchdog_warn_at:
                self.watchdog_warn_at = monotonic + 60
                self.audit.emit("watchdog_response_status_unavailable", 4, detail=error_text(error))
            return
        if ("id" in result and result.get("authority") == "fleet"
                and (request is not None or probe.watchdog_receipt is None or probe.watchdog_receipt["id"] == result["id"])):
            probe.watchdog_receipt = watchdog_response.transport_receipt(
                {"id": result["id"], "state": result["state"]})

    def fleet_watchdog_action(self, request):
        gate = local_watchdog_gate(self.config)
        if request is None:
            return gate.status()
        if not self.watchdog_grant_enabled():
            raise ValueError("the local remote watchdog grant is inactive")
        # A local edit is an immediate stop for remote requests, even before a daemon restart.
        if Config(CONFIG_PATH).raw != self.config.raw:
            raise ValueError("installed configuration changed before the watchdog action")
        action = watchdog_response.action_fields(request)
        try:
            result = gate.hold_remote(self.config.watchdog_response, action, mode=self.config.mode, trial=bool(self.trial))
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
            failed = isinstance(error, (OSError, subprocess.SubprocessError))
            result = {"id": action["id"], "state": "unverified" if failed else "rejected", "authority": "fleet"}
            now = time.monotonic()
            if now >= self.watchdog_warn_at:
                self.watchdog_warn_at = now + 60
                self.audit.emit("watchdog_response_decision", 4, **result, detail=error_text(error))
        else:
            self.audit.emit("watchdog_response_decision", **result, evidence=action["evidence"])
        return result

    def update_fleet(self, snapshot, monotonic):
        snapshot_changed = snapshot != self.fleet_snapshot
        if snapshot_changed:
            added = snapshot[0].keys() - self.fleet_snapshot[0].keys()
            for ip in sorted(added)[:20]:
                self.audit.emit("fleet_quarantine_received", ip=ip, expires_at=snapshot[0][ip],
                                mode=self.config.fleet_mode)
            self.audit.emit("fleet_synced", quarantines=len(snapshot[0]), reportedip_ips=len(snapshot[1]),
                            signed_quorum=self.config.fleet_quorum is not None
                            and "trusted_keys" in self.config.fleet_quorum)
            self.fleet_snapshot = snapshot
        if not self.config.fleet_kernel or self.fleet_applied == snapshot or monotonic < self.fleet_retry_at:
            if self.control and self.config.fleet_kernel and snapshot_changed:
                self.publish_active_state()
            return
        started = time.monotonic()
        now = time.time()
        try:
            self.install_fleet(snapshot, now)
        except (OSError, subprocess.SubprocessError) as error:
            self.fleet_retry_at = monotonic + common.SYNC_INTERVAL
            self.audit.emit("fleet_apply_failed", 3, detail=error_text(error))
            if self.control:
                self.publish_active_state()
            return
        self.fleet_write_delay = time.monotonic() - started
        self.fleet_applied = snapshot
        if self.control:
            self.publish_active_state()
        count = sum(expiry > now for expiry in snapshot[0].values())
        if self.fleet_probe:
            self.fleet_probe.applied = count
        self.audit.emit("fleet_applied", quarantines=count, reportedip_ips=len(snapshot[1]))

    def install_fleet(self, snapshot, now):
        changes = list(fleet_elements(self.config, snapshot, now))
        save = self.trial is None or self.fleet_scope == self.trial.fleet_scope
        # A stopped service must not replay leases withdrawn by the new transaction.
        if save and self.fleet_scope is not None:
            save_fleet_leases(None, None, self.audit)
        nft("-f", "-", script="\n".join(changes) + "\n", timeout=5)
        if save and self.fleet_scope is not None:
            save_fleet_leases(self.fleet_scope, snapshot, self.audit)

    def observe_fleet(self, source, event, now, monotonic):
        if not self.fleet_probe or (self.config.fleet_kernel and source.ingress == "direct"):
            return
        ip = str(event.client)
        key = ("fleet-observe", ip)
        if self.policy.allowed(event.client) or self.recent.get(key, 0) > monotonic:
            return
        for reason, entries in zip(("fleet", "fleet_reportedip"), self.fleet_snapshot, strict=False):
            if entries.get(ip, 0) > now:
                self.audit.emit("would_block", source=source.name, ip=ip, rule=reason, ingress=source.ingress)
                self.remember(key, monotonic + 60)
                break

    def switch(self, config, data, versions):
        if (config.pulse, config.interfaces) != (self.config.pulse, self.config.interfaces):
            self.pulse = pulse.Monitor(config.pulse, config.interfaces) if config.pulse and self.samples_host else None
            if self.fleet_probe:
                self.fleet_probe.pulse = None
        fleet_changed = config.fleet_snapshot_settings != self.config.fleet_snapshot_settings
        if self.fleet_probe and self.config.fleet_report_local_bans and not config.fleet_report_local_bans:
            self.fleet_probe.clear_local_bans()
        if fleet_changed:
            if self.fleet_probe:
                self.fleet_probe.close(reason="configuration_changed")
                self.fleet_probe = None
            self.fleet_snapshot = ({}, {})
            self.fleet_received = False
        if fleet_changed or config.fleet_kernel != self.config.fleet_kernel:
            self.fleet_scope = fleet_lease_scope(config)
        self.fleet_applied = None
        followers = {follower.source: follower for follower in self.followers}
        self.followers = ([followers.pop(source, None) or Follower(source) for source in config.sources]
                          if self.reads_logs else [])
        for follower in followers.values():
            follower.close()
        if config.graylog != self.config.graylog:
            self.audit.close()
            self.audit = Audit(config.graylog, component=self.audit_component)
            if self.fleet_probe:
                self.fleet_probe.audit = self.audit
        self.config = config
        self.enforce = config.mode == "enforce"
        self.policy = Policy(config)
        self.data = data
        self.versions = versions
        self.rejected_versions = None
        self.recent.clear()
        self.pending.clear()
        self.pending_count.clear()
        self.retry_bans.clear()
        self.batch_sizes.clear()
        if fleet_changed:
            self.start_fleet()
        elif self.fleet_probe:
            self.fleet_probe.mode = config.fleet_mode
            self.fleet_probe.applied = 0
            self.fleet_probe.http_guards = config.fleet_http_guards
            self.fleet_probe.watchdog_snapshot = config.fleet_watchdog_snapshot
            self.fleet_probe.report_services = config.fleet_report_services and not self.trial
            self.fleet_probe.signed_idle_seconds = config.fleet_signed_idle_seconds
            self.fleet_probe.report_egress = config.fleet_report_egress and not self.trial
            self.fleet_probe.watchdog_actions = self.watchdog_grant_enabled()
            self.fleet_probe.inventory = fleet_inventory(config, self.trial)
            self.fleet_probe.set_vote_policy(bool(self.trial), config.fleet_rules)

    def log_source_status(self, monotonic):
        return {follower.source.name: follower.status(monotonic) for follower in self.followers}

    def command(self, request):
        action = request["action"]
        if action == "verification-status":
            settings(request, "action log_sources")
            if "log_sources" in request and type(request["log_sources"]) is not bool:
                raise ValueError("log_sources must be a boolean")
            result = {"verification_revision": self.verification_revision if self.running else None}
            if self.running and request.get("log_sources") is True:
                result["log_sources"] = self.log_source_status(time.monotonic())
                if self.pulse and self.pulse.report:
                    result["pulse"] = self.pulse.status()
            return result
        if action in ("watchdog-status", "watchdog-hold", "watchdog-ban-ip", "watchdog-cancel"):
            return self.watchdog_command(action, request)
        if action in ("trial", "ssh-trial"):
            settings(request, "action candidate seconds")
            if not isinstance(request["candidate"], dict):
                raise ValueError("trial candidate must be a JSON object")
            return self.begin_trial(Config(raw=request["candidate"]), integer(request["seconds"], 10, 3600),
                                    guarded=action == "ssh-trial")
        if action == "unban":
            settings(request, "action ip trial")
            ip = address(request["ip"])
            trial = request["trial"]
            if type(trial) is not bool:
                raise ValueError("unban trial must be a boolean")
            target = remove_ban(ip, trial, self.store)
            self.ban_check_revisions[ban_set(target, trial)] = object()
            self.recent.pop(("direct", target), None)
            if (trial, target) in self.pending:
                self.pop_pending((trial, target))
            self.audit.emit("unban", ip=str(ip), ban_target=ban_label(target), trial=trial)
            return {"event": "unban", "ban_target": ban_label(target)}
        if action not in ("confirm", "rollback"):
            raise ValueError("unknown control action")
        settings(request, "action trial_id" if action == "confirm" else "action")
        if not self.trial:
            raise ValueError("no active trial")
        if action == "confirm":
            if time.monotonic() >= self.trial.deadline:
                raise ValueError("trial expired")
            if request.get("trial_id") != self.trial.confirmation_id:
                raise ValueError("confirmation does not match the active trial. Use the original ssh-trial command session")
        return self.finish_trial(action == "confirm", "operator")

    def watchdog_command(self, action, request):
        gate = local_watchdog_gate(self.config)
        if action == "watchdog-status":
            settings(request, "action")
            return gate.status()
        if action == "watchdog-cancel":
            settings(request, "action id")
            result = gate.cancel(request["id"])
        else:
            fields = "action id target revision seconds"
            source_ip = None
            if action == "watchdog-ban-ip":
                fields += " source_ip"
                source_ip = request.get("source_ip")
                if not isinstance(source_ip, str):
                    raise ValueError("the response needs one public source address")
            settings(request, fields)
            if Config(CONFIG_PATH).raw != self.config.raw:
                raise ValueError("the installed policy changed; restart before requesting a hold")
            result = gate.hold(self.config.watchdog_response, request["target"], request["revision"],
                               request["seconds"], request["id"], mode=self.config.mode, trial=bool(self.trial),
                               source_ip=source_ip)
        self.audit.emit("watchdog_response", action=action, **result)
        return result

    def report_watchdog_expiry(self, monotonic):
        if self.config.watchdog_response is None or monotonic < self.watchdog_expiry_after:
            return
        self.watchdog_expiry_after = monotonic + common.SYNC_INTERVAL
        try:
            status = local_watchdog_gate().status(verify_kernel=False)
        except (OSError, ValueError):
            return
        if status["state"] == "expired" and status["id"] != self.watchdog_expired_id:
            self.watchdog_expired_id = status["id"]
            self.audit.emit("watchdog_response_deadline_elapsed", **status)

    def begin_trial(self, candidate, seconds, *, guarded=False):
        marker = RUN_DIR / "trial.json"
        if self.trial or marker.exists():
            raise ValueError("a trial is already active")
        gate = local_watchdog_gate()
        if (self.config.watchdog_response is not None or gate.path.is_file()) and gate.active(gate.load()):
            raise ValueError("cancel the active watchdog hold before starting a policy trial")
        baseline = self.config
        if Config(CONFIG_PATH).raw != baseline.raw:
            raise ValueError("installed configuration changed; restart MojaTinySec before starting a trial")
        if candidate.mode != "enforce":
            raise ValueError("trial candidate must use enforce mode")
        if candidate.raw == baseline.raw:
            raise ValueError("candidate is identical to the installed policy")
        if not self.enforce and firewall_exists():
            raise ValueError("an existing MojaTinySec table is active in observe mode; clear it before a trial")
        data, versions = load_policy_data(candidate)
        validate_data_update(candidate, self.data, data, time.time(), previous_config=baseline)
        if self.trial_check(candidate, data):
            raise ValueError("candidate failed preflight")
        self.clear_trial_snapshot()
        fleet_scope = self.fleet_scope
        state = {"transaction": secrets.token_hex(16), "active": active_report(baseline, fingerprint=self.rule_fingerprint),
                 "candidate": candidate.raw, "confirmed": active_report(candidate),
                 "fleet_scope": fleet_scope,
                 "ruleset": self.data.ruleset(baseline, reset_trial=True, include_reputation=False,
                                              previous_port_count=len(candidate.port_policies))
                 if self.enforce else None,
                 "feed_elements": {name: list(entries) for family in (4, 6)
                                   for name, entries in self.data.feed_entries(baseline, family)}}
        atomic_json(marker, state)
        confirmation_id = secrets.token_hex(16) if guarded else None
        trial = Trial(baseline, self.data, time.monotonic() + seconds, time.time() + seconds,
                      confirmation_id, fleet_scope, self.versions, state["transaction"])
        self.trial = trial
        if self.fleet_probe:
            self.fleet_probe.set_vote_policy(True)
        try:
            self.load_policy(candidate, data, restored=self.saved_bans(False), trial=True, reset_trial=True,
                             **self.fleet_options(candidate))
            self.switch(candidate, data, versions)
            self.capture_firewall_rules(candidate, trial=True)
            self.write_active_state()
        except (OSError, ValueError, subprocess.SubprocessError):
            self.finish_trial(False, "activation_failed")
            raise
        self.audit.emit("trial_started", expires_at=trial.expires_at, seconds=seconds,
                        **({"confirmation": "ssh"} if guarded else {}))
        return {"trial_expires_at": trial.expires_at, "scope": scope_report(candidate),
                **({"trial_id": confirmation_id} if guarded else {})}

    def trial_check(self, candidate, data):
        return doctor(candidate, data, self.audit)

    def finish_trial(self, confirm, reason):
        trial = self.trial
        marker = RUN_DIR / "trial.json"
        if confirm:
            if Config(CONFIG_PATH).raw != trial.config.raw:
                raise ValueError("installed configuration changed during the trial")
            if signature(self.config) != self.versions:
                raise ValueError("policy data changed during the trial. Check the service journal and wait for a successful reload")
            # Trial bans are isolated. Confirmation retains the policy and existing production bans.
            self.load_policy(self.config, self.data, restored=self.saved_bans(False), reset_trial=True,
                             **self.fleet_options(self.config))
            self.capture_firewall_rules(self.config)
            # Keep rollback data intact until the installed config has been replaced atomically.
            atomic_json(RUN_DIR / "trial-confirm.json", {
                "transaction": trial.transaction, "confirmed": active_report(self.config, fingerprint=self.rule_fingerprint)})
            atomic_json(CONFIG_PATH, self.config.raw, mode=0o640)
            save_fleet_leases(self.fleet_scope, self.fleet_snapshot, self.audit)
        else:
            options = self.fleet_options(trial.config)
            if trial.config.fleet_kernel and not options:
                scope = fleet_lease_scope(trial.config)
                snapshot = saved_fleet_leases(scope, self.audit) if scope == trial.fleet_scope else None
                options = {"fleet_snapshot": snapshot}
            if trial.config.mode == "enforce":
                self.load_policy(trial.config, trial.data, restored=self.saved_bans(False), reset_trial=True,
                                 **options)
            elif firewall_exists():
                nft("delete", "table", *TABLE.split())
            self.switch(trial.config, trial.data, trial.versions)
            if (snapshot := options.get("fleet_snapshot")) is not None:
                self.fleet_applied = self.fleet_snapshot = snapshot
            self.capture_firewall_rules(self.config)
        self.clear_trial_snapshot()
        marker.unlink()
        (RUN_DIR / "trial-confirm.json").unlink(missing_ok=True)
        self.trial = None
        if self.fleet_probe:
            self.fleet_probe.inventory = fleet_inventory(self.config)
            self.fleet_probe.report_services = self.config.fleet_report_services
            self.fleet_probe.report_egress = self.config.fleet_report_egress
            self.fleet_probe.set_vote_policy(False, self.config.fleet_rules)
            self.fleet_probe.watchdog_actions = self.watchdog_grant_enabled()
        self.recent.clear()
        self.pending.clear()
        self.pending_count.clear()
        self.write_active_state()
        action = "trial_confirmed" if confirm else "trial_rolled_back"
        self.audit.emit(action, reason=reason,
                        **({"confirmation": "ssh"} if confirm and trial.confirmation_id is not None else {}))
        return {"event": action}

    def expire_trial(self, now):
        if self.trial and now >= max(self.trial.deadline, self.retry_rollback_at):
            try:
                self.finish_trial(False, "expired")
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                self.audit.emit("trial_rollback_failed", 3, detail=error_text(error))
                self.retry_rollback_at = now + 1

    def stop(self, signum, frame):
        self.running = False

    def wait(self, seconds):
        time.sleep(seconds)

    def report_observation_firewall(self):
        try:
            if firewall_exists():
                self.audit.emit("firewall_table_present_in_observe", 4)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            self.audit.emit("observe_firewall_check_unavailable", 4, detail=error_text(error))

    def refresh(self):
        config = self.config
        self.local_peers = local_addresses() or self.local_peers
        if self.store:
            try:
                self.store.expire()
            except sqlite3.Error as error:
                self.audit.emit("ban_snapshot_write_failed", 3, detail=str(error))
        try:
            versions = signature(config)
            if versions != self.versions and versions != self.rejected_versions:
                try:
                    candidate, versions = load_policy_data(config, versions)
                    validate_data_update(config, self.data, candidate, time.time())
                except (ValueError, KeyError, zipfile.BadZipFile, csv.Error):
                    self.rejected_versions = versions
                    raise
                self.rejected_versions = None
                self.install_refreshed_policy(config, candidate)
                self.data = candidate
                self.versions = versions
                if self.control:
                    self.publish_active_state()
                self.audit.emit("data_reloaded",
                                geo_ranges=candidate.geo_range_count,
                                **candidate.feed_counts())
        except (OSError, ValueError, KeyError, zipfile.BadZipFile, csv.Error, subprocess.SubprocessError) as error:
            self.audit.emit("data_reload_failed", 3, detail=error_text(error))

    def install_refreshed_policy(self, config, candidate):
        if self.enforce:
            self.load_policy(config, candidate, restored=self.saved_bans(bool(self.trial)), trial=bool(self.trial),
                             **self.fleet_options(config))
    def saved_bans(self, include_trial):
        try:
            return self.store.active(include_trial) if self.store else []
        except sqlite3.Error as error:
            self.audit.emit("ban_snapshot_unavailable", 3, detail=str(error))
            return []

    def clear_trial_snapshot(self):
        if self.store:
            try:
                self.store.clear(trial_only=True)
            except sqlite3.Error as error:
                self.audit.emit("ban_snapshot_write_failed", 3, detail=str(error))
                self.store.db.close()
                self.store = None

    def check_firewall(self):
        if not self.enforce or not self.running:
            return
        changed = False
        try:
            snapshot = firewall_snapshot()
            if not self.running:
                return
            trial = bool(self.trial)
            issues, replace = firewall_drift(snapshot, expected_rule_ids(self.config, trial), self.rule_fingerprint)
            now = time.monotonic()
            needs_baseline = self.rule_fingerprint is None and now >= self.rule_verification_retry_at
            if issues or needs_baseline:
                if needs_baseline:
                    self.rule_verification_retry_at = now + REFRESH
                rows = self.saved_bans(trial)
                self.load_policy(self.config, self.data, restored=rows, trial=trial, replace_chains=replace,
                                 **self.fleet_options(self.config))
                changed = True
                if self.rule_fingerprint is None:
                    self.capture_firewall_rules(self.config, trial)
                    if self.rule_fingerprint:
                        self.audit.emit("firewall_rule_verification_restored")
                if issues:
                    self.audit.emit("firewall_restored", 4, bans=len(rows), detail=", ".join(issues))
            if self.rule_check_error is not None:
                self.rule_check_error = None
                changed = True
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            if (not self.running and isinstance(error, subprocess.CalledProcessError)
                    and error.returncode in (-signal.SIGTERM, -signal.SIGINT)):
                return
            detail = error_text(error)
            if detail != self.rule_check_error:
                self.rule_check_error = detail
                self.audit.emit("firewall_check_failed", 3, detail=detail)
            # Retry publishing a failed check even if its diagnostic has not changed.
            changed = True
        if changed:
            self.publish_active_state()

    def process(self):
        now = time.time()
        monotonic = time.monotonic()
        for follower in self.followers:
            source = follower.source
            for line in follower.read(self.audit, now, monotonic):
                event = parse_event(source, line, self.counts)
                if event is None:
                    continue
                if not now - 300 <= event.stamp <= now + 30:
                    reason = "stale_event" if event.stamp < now - 300 else "future_event"
                    self.counts[(source.name, reason)] += 1
                    continue
                if source.ingress == "direct" and (problem := direct_problem(event, self.local_peers)):
                    self.counts[(source.name, problem)] += 1
                    if not may_use_direct_peer(source, problem):
                        continue
                target = ban_target(event.client)
                key = (source.ingress, target)
                trial = bool(self.trial)
                if (trial, target) in self.pending and source.ingress == "direct":
                    continue
                if self.recent.get(key, 0) > monotonic:
                    continue
                self.observe_fleet(source, event, now, monotonic)
                if (not self.enforce or source.ingress == "proxied") and not self.policy.allowed(event.client):
                    reason = self.data.reason(self.config, event.client, now)
                    if reason:
                        self.audit.emit("would_block", source=source.name, site=event.host,
                                        ip=str(event.client), rule=reason, ingress=source.ingress)
                        self.remember(key, monotonic + 60)
                        continue
                if rule := self.policy.match(source, event):
                    if (self.fleet_probe and not trial and source.ingress == "direct"
                            and rule.name in self.config.fleet_rules
                            and not self.report_vote(source, event, rule)):
                        self.counts[(source.name, "fleet_queue_full")] += 1
                    if self.enforce and source.ingress == "direct":
                        if self.pending_count[target.version] < MAX_PENDING_BANS:
                            self.pending[(trial, target)] = (source, event, rule, now + rule.duration)
                            self.pending_count[target.version] += 1
                        else:
                            self.counts[(source.name, "ban_queue_full")] += 1
                    else:
                        emit_decision(self.audit, "would_ban", source, event, rule,
                                      ingress=source.ingress, expires_at=now + rule.duration, trial=trial)
                        self.remember(key, monotonic + rule.duration)
            follower.watch(self.audit, monotonic)
        self.apply_pending()
        return any(follower.more for follower in self.followers)

    def report_vote(self, source, event, rule):
        return self.fleet_probe.signal(event.client, rule.name, event.stamp)

    def apply_pending(self):
        if not self.pending:
            return
        now = time.time()
        monotonic = time.monotonic()
        batches = {}
        for key, (source, _, _, expiry) in list(self.pending.items()):
            if expiry <= now:
                self.pop_pending(key)
                self.counts[(source.name, "pending_ban_expired")] += 1
                continue
            trial, target = key
            group = (trial, target.version)
            if self.retry_bans.get(group, 0) <= monotonic:
                batch = batches.setdefault(group, [])
                if len(batch) < self.batch_sizes.get(group, BAN_BATCH):
                    batch.append((trial, target, expiry))
        for group, rows in batches.items():
            try:
                installed, exempt = self.install_bans(rows, now)
            except (OSError, subprocess.SubprocessError) as error:
                self.retry_bans[group] = monotonic + FIREWALL_CHECK
                self.batch_sizes[group] = max(1, len(rows) // 2)
                detail = error_text(error)
                capacity = any(value in detail.lower() for value in ("no space left", "numerical result out of range"))
                if capacity:
                    self.full_attempts[group] += 1
                    if monotonic >= self.full_log_at.get(group, 0):
                        self.audit.emit("ban_set_full", 3, family=group[1], trial=group[0],
                                        count=len(rows), attempts=self.full_attempts.pop(group), detail=detail)
                        self.full_log_at[group] = monotonic + BAN_SET_LOG_INTERVAL
                else:
                    self.audit.emit("ban_batch_failed", 3, family=group[1], trial=group[0],
                                    count=len(rows), detail=detail)
                continue
            self.batch_sizes.pop(group, None)
            for trial, target, expiry in rows:
                source, event, rule, _ = self.pop_pending((trial, target))
                if installed is not None and str(target) not in installed:
                    reason = "pending_ban_exempt" if str(target) in exempt else "pending_ban_expired"
                    self.counts[(source.name, reason)] += 1
                    continue
                emit_decision(self.audit, "ban", source, event, rule, ingress=source.ingress,
                              expires_at=expiry, trial=trial)
                if (installed is not None and not trial and self.fleet_probe and self.config.fleet_report_local_bans
                        and not self.fleet_probe.local_ban(event.client, source.name, rule.name, int(now))):
                    self.counts[(source.name, "local_ban_history_queue_full")] += 1
                self.remember(("direct", target), monotonic + max(0, expiry - now))

    def install_bans(self, rows, now):
        started = time.monotonic()
        queued = max(0, time.time() - now)
        nft("-f", "-", script="\n".join(ban_statements(rows, now)) + "\n", timeout=5)
        self.ban_write_delay = max(self.ban_write_delay, time.monotonic() - started + queued)
        if self.store:
            try:
                self.store.save(rows)
            except sqlite3.Error as error:
                self.audit.emit("ban_snapshot_write_failed", 3, detail=str(error))
        return {str(target) for _, target, _ in rows}, set()

    def pop_pending(self, key):
        self.pending_count[key[1].version] -= 1
        return self.pending.pop(key)

    def remember(self, key, deadline):
        self.recent[key] = deadline
        self.recent.move_to_end(key)
        if len(self.recent) > MAX_TRACKED:
            self.recent.popitem(last=False)

    def run(self):
        signal.signal(signal.SIGINT, self.stop)
        signal.signal(signal.SIGTERM, self.stop)
        try:
            self.local_peers = local_addresses()
            if self.enforce or os.environ.get("NOTIFY_SOCKET"):
                try:
                    self.store = BanStore()
                except (OSError, sqlite3.Error) as error:
                    self.audit.emit("ban_snapshot_unavailable", 3, detail=str(error))
                self.clear_trial_snapshot()
                snapshot = saved_fleet_leases(self.fleet_scope, self.audit)
                if snapshot is None:
                    save_fleet_leases(None, None, self.audit)
                else:
                    self.fleet_applied = self.fleet_snapshot = snapshot
            if self.enforce:
                previous = recorded_port_count()
                options = {"previous_port_count": previous} if previous > len(self.config.port_policies) else {}
                if self.fleet_applied is not None:
                    options["fleet_snapshot"] = self.fleet_applied
                self.load_policy(self.config, self.data, restored=self.saved_bans(False), **options)
                self.capture_firewall_rules(self.config)
            if self.enforce or os.environ.get("NOTIFY_SOCKET"):
                self.control = Control()
                self.write_active_state()
            self.start_fleet()
            if os.environ.get("NOTIFY_SOCKET"):
                notify_systemd(b"READY=1")
            self.audit.emit("started", mode=self.config.mode, sources=len(self.followers),
                            geo_mode=self.config.geo_mode,
                            publish_lock=self.config.publish_lock,
                            geo_ranges=self.data.geo_range_count,
                            **self.data.feed_counts())
            if self.control and not self.enforce:
                self.report_observation_firewall()
            refresh_at = time.monotonic() + REFRESH
            firewall_at = time.monotonic() + FIREWALL_CHECK
            self.set_check_at = time.monotonic() + FIREWALL_SET_CHECK
            watchdog_at = 0
            watchdog_seconds = int(os.environ.get("WATCHDOG_USEC", "0")) / 3_000_000
            while self.running:
                start = time.monotonic()
                if self.control and watchdog_seconds and start >= watchdog_at:
                    notify_systemd(b"WATCHDOG=1")
                    watchdog_at = start + watchdog_seconds
                self.expire_trial(start)
                self.report_watchdog_expiry(start)
                if self.pulse:
                    self.pulse.tick(start, self.audit)
                    if self.fleet_probe and self.config.pulse.get("report_to_fleet"):
                        self.fleet_probe.pulse = self.pulse.report
                if self.control:
                    self.control.poll(self, max(self.trial.deadline, self.retry_rollback_at) if self.trial else None)
                if start >= firewall_at:
                    self.check_firewall()
                    firewall_at = start + FIREWALL_CHECK
                if start >= refresh_at:
                    self.policy.flush_signals(self.audit)
                    self.refresh()
                    for (source, event), count in self.counts.items():
                        self.audit.emit(event, 4, source=source, count=count)
                    self.counts.clear()
                    if self.policy.saturated:
                        self.audit.emit("tracking_limit", 4, evicted=self.policy.saturated)
                        self.policy.saturated = 0
                    refresh_at = start + REFRESH
                self.sync_fleet(start)
                self.check_firewall_sets(start)
                # Under backlog, start another bounded round with control and timers before reading.
                if not self.process():
                    self.wait(max(0, POLL - (time.monotonic() - start)))
        finally:
            if self.set_check is not None:
                self.set_check.close()
            if self.fleet_probe:
                self.fleet_probe.close()
            if self.control:
                self.control.close()
            if self.store:
                self.store.db.close()
            for follower in self.followers:
                follower.close()
            self.audit.emit("stopped")
            self.audit.close()


class FirewallRuntime(Runtime):
    reads_logs = False
    audit_component = "firewall"

    def __init__(self, config, audit, account):
        super().__init__(config, audit)
        self.account = account
        self.engine_socket = None
        self.engine_seen = 0
        self.engine_seen_at = None
        self.engine_report_at = 0
        self.engine_log_sources = None
        self.engine_generation = secrets.token_hex(16)
        self.reset_engine_updates()
        self.engine_fleet_budget = self.load_engine_fleet_budget(config)
        self.engine_fleet_after = 0
        self.engine_watchdog_after = 0
        self.ban_budget = 4096.0
        self.ban_budget_at = time.monotonic()

    def reset_engine_updates(self):
        self.trial_ready = None
        self.engine_unbans = []
        self.unban_seq = 0
        self.engine_cursor_supported = False

    def run(self):
        self.engine_socket = engine.FirewallSocket(RUN_DIR / "engine.sock", self.account.pw_uid, self.account.pw_gid)
        try:
            super().run()
        finally:
            self.engine_socket.close()

    def start_fleet(self):
        # The unprivileged process holds the credentials and owns all Fleet sessions.
        return

    def load_engine_fleet_budget(self, config):
        if not config.fleet_credentials:
            return None
        try:
            scope = f"firewall:{config.fleet_credentials}"
            return fleet_snapshot_budget(config.fleet_limits, scope)
        except (OSError, ValueError, RecursionError) as error:
            self.audit.emit("fleet_budget_state_unavailable", 3, detail=error_text(error))
            return None

    def trial_check(self, candidate, data):
        return doctor(candidate, data, self.audit, inspect_sources=False)

    def switch(self, config, data, versions):
        if config.fleet_snapshot_settings != self.config.fleet_snapshot_settings:
            self.engine_fleet_budget = self.load_engine_fleet_budget(config)
        super().switch(config, data, versions)
        self.engine_generation = secrets.token_hex(16)
        self.reset_engine_updates()
        self.engine_fleet_after = 0

    def finish_trial(self, confirm, reason):
        if confirm and self.trial_ready != self.engine_generation:
            raise ValueError(TRIAL_WAIT)
        result = super().finish_trial(confirm, reason)
        self.engine_generation = secrets.token_hex(16)
        self.reset_engine_updates()
        return result

    def command(self, request):
        result = super().command(request)
        if request["action"] == "unban":
            if self.engine_cursor_supported:
                self.unban_seq += 1
                self.engine_unbans.append([str(ban_target(address(request["ip"]))), request["trial"]])
                del self.engine_unbans[:-256]
            else:
                # A legacy worker only knows how to invalidate its pending cache by reloading.
                self.engine_generation = secrets.token_hex(16)
                self.reset_engine_updates()
        return result

    def process(self):
        handled = self.engine_socket.poll(self.engine_command)
        now = time.monotonic()
        if now >= self.engine_report_at:
            self.engine_report_at = now + 5
            self.publish_active_state()
        return handled

    def wait(self, seconds):
        listeners = [self.engine_socket.listener]
        if self.control:
            listeners.append(self.control.listener)
        select.select(listeners, [], [], seconds)

    def active_state(self):
        return {**super().active_state(), "policy_engine": {"last_contact": self.engine_seen_at}}

    def log_source_status(self, monotonic):
        if self.engine_log_sources is None:
            return None
        generation, received, sources = self.engine_log_sources
        if generation != self.engine_generation or monotonic - received > 3 * SOURCE_HEALTH_INTERVAL:
            return None
        elapsed = int(monotonic - received)
        result = {}
        for name, source in sources.items():
            age = source["last_line_age_seconds"]
            result[name] = {**source, "last_line_age_seconds": age + elapsed if age is not None else None}
        return result

    def record_engine_sources(self, sources):
        if not isinstance(sources, dict) or sources.keys() != {source.name for source in self.config.sources}:
            raise ValueError("unexpected log source inventory")
        for source in sources.values():
            fields = "state last_line_at last_line_age_seconds following_rotated"
            settings(source, fields)
            if (source.get("state") not in SOURCE_STATES or type(source.get("following_rotated")) is not bool
                    or not all(field in source for field in fields.split())):
                raise ValueError("invalid log source status")
            for name in ("last_line_at", "last_line_age_seconds"):
                if source[name] is not None:
                    integer(source[name], 0, 2**53 - 1)
        self.engine_log_sources = self.engine_generation, self.engine_seen, sources

    def sync_fleet(self, monotonic):
        if self.fleet_applied is not None or any(self.fleet_snapshot):
            self.update_fleet(self.fleet_snapshot, monotonic)

    def engine_command(self, request):
        action = request.get("action")
        generation = request.get("generation")
        if action == "policy":
            settings(request, "action generation log_sources unban_cursor")
            if time.monotonic() - self.engine_seen > 10:
                self.audit.emit("policy_engine_connected")
            self.engine_seen = time.monotonic()
            self.engine_seen_at = int(time.time())
            if generation == self.engine_generation and "log_sources" in request:
                self.record_engine_sources(request["log_sources"])
            reply = {"generation": self.engine_generation, "trial": bool(self.trial), "log_sources_supported": True}
            if self.pulse and self.config.pulse.get("report_to_fleet") and self.pulse.report:
                reply["pulse"] = self.pulse.report
            reply.update(unban_cursor=self.unban_seq, preflight_required=bool(self.trial and self.trial_ready != self.engine_generation))
            if generation == self.engine_generation and "unban_cursor" in request:
                self.engine_cursor_supported = True
                cursor = integer(request["unban_cursor"], 0, self.unban_seq)
                count = self.unban_seq - cursor
                if count:
                    reply["unbans"] = self.engine_unbans[-count:]
                    reply["reset_bans"] = count > len(self.engine_unbans)
            if generation != self.engine_generation:
                reply["config"] = self.config.raw
            return reply
        if generation != self.engine_generation:
            raise ValueError("the policy changed; read the current policy before submitting decisions")
        if action == "trial-ready":
            settings(request, "action generation")
            if not self.trial:
                raise ValueError("no active trial")
            self.trial_ready = generation
            return {}
        if action == "trial-unavailable":
            settings(request, "action generation")
            if self.trial:
                try:
                    self.finish_trial(False, "policy_engine_preflight_failed")
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    raise OSError(error_text(error)) from None
            return {}
        if action == "bans":
            settings(request, "action generation rows unban_cursor")
            if request.get("unban_cursor", 0) != self.unban_seq:
                raise ValueError("refresh pending unbans before submitting decisions")
            if not self.enforce:
                raise ValueError("local enforcement is disabled")
            exempt = []
            applied = self.install_engine_bans(request.get("rows"), exempt=exempt)
            return {"applied_bans": applied, **({"exempt_bans": exempt} if exempt else {})}
        if action == "fleet":
            settings(request, "action generation leases reportedip")
            if not self.config.fleet_kernel:
                raise ValueError("Fleet enforcement is disabled")
            self.install_engine_fleet(request.get("leases"), request.get("reportedip"))
            return {}
        if action == "watchdog-response":
            settings(request, "action generation request")
            if not self.watchdog_grant_enabled():
                raise ValueError("the local remote watchdog grant is inactive")
            now = time.monotonic()
            if now < self.engine_watchdog_after:
                raise ValueError("watchdog response polling too frequent")
            self.engine_watchdog_after = now + common.SYNC_INTERVAL
            return self.fleet_watchdog_action(request.get("request"))
        raise ValueError("unknown policy engine operation")

    def install_engine_bans(self, raw, *, exempt=None):
        if not isinstance(raw, list) or not 1 <= len(raw) <= BAN_BATCH:
            raise ValueError("invalid policy engine ban batch")
        now = time.time()
        sources = {source.name: source for source in self.config.sources if source.ingress == "direct"}
        rules = {rule.name: rule for rule in self.config.rules}
        rows = {}
        for item in raw:
            if not isinstance(item, list) or len(item) != 4:
                raise ValueError("invalid policy engine ban record")
            client, source, rule, expiry = item
            if (not all(isinstance(value, str) for value in (client, source, rule)) or source not in sources
                    or rule not in rules or rules[rule].sources and source not in rules[rule].sources
                    or len(client) > 45
                    or type(expiry) not in (int, float) or not 0 < expiry <= now + rules[rule].duration + 5):
                raise ValueError("ban must match a configured direct source and rule duration")
            ip = address(client)
            if (self.policy.allowed(ip) or ip in self.local_peers
                    or not sources[source].allow_private_clients and any(ip in prefix for prefix in PRIVATE_RANGES)):
                if exempt is not None:
                    exempt.append(str(ban_target(ip)))
                continue
            if expiry > now:
                # Allow small clock corrections without granting additional lifetime.
                rows[ban_target(ip)] = min(expiry, now + rules[rule].duration)
        if rows:
            # Bound actual nft work, including failed writes. Empty batches need no kernel budget.
            clock = time.monotonic()
            self.ban_budget = min(4096, self.ban_budget + max(0, clock - self.ban_budget_at) * 4096 / 60)
            self.ban_budget_at = clock
            cost = max(32, len(rows))
            if self.ban_budget < cost:
                raise ValueError("policy engine local ban budget exhausted")
            self.ban_budget -= cost
            try:
                self.install_bans([(bool(self.trial), ip, expiry) for ip, expiry in rows.items()], now)
            except subprocess.SubprocessError as error:
                raise OSError(error_text(error)) from None
            self.audit.emit("policy_engine_bans_applied", count=len(rows), trial=bool(self.trial))
        return [str(ip) for ip in rows]

    def engine_addresses(self, raw, now, label, count_limit, lifetime):
        if not isinstance(raw, dict) or len(raw) > count_limit:
            raise ValueError(f"{label} exceeds the local Fleet address limit")
        result = {}
        for ip, expiry in raw.items():
            if len(ip) > 45:
                raise ValueError(f"invalid {label} address")
            address = common.public_ip(ip)
            if type(expiry) is not int or not 0 < expiry <= now + lifetime:
                raise ValueError(f"invalid {label} expiry")
            if expiry > now:
                result[address] = expiry
        return result

    def install_engine_fleet(self, raw_leases, raw_feed):
        monotonic = time.monotonic()
        if monotonic < self.engine_fleet_after:
            raise ValueError("Fleet snapshot retry is too soon")
        self.engine_fleet_after = monotonic + 1
        now = int(time.time())
        budget = self.engine_fleet_budget
        if budget is None:
            raise ValueError("the local Fleet quarantine budget state is unavailable")
        limits = budget.limits
        leases = self.engine_addresses(raw_leases, now, "quarantines", limits["max_quarantines"],
                                       limits["max_quarantine_ttl"] + 30)
        leases = {ip: min(expiry, now + limits["max_quarantine_ttl"]) for ip, expiry in leases.items()}
        feed = self.engine_addresses(raw_feed, now, "ReportedIP",
                                     limits["max_reportedip_ips"] if self.config.fleet_reportedip else 0, 3 * 86400)
        # Check both parts before advancing either accepted baseline.
        if self.config.fleet_reportedip:
            budget.check_reputation(feed, now)
        budget.quarantine(leases, now, now, monotonic)
        budget.reportedip = feed
        snapshot = (leases, feed)
        self.update_fleet(snapshot, monotonic)
        if self.fleet_applied != snapshot:
            raise OSError("the firewall service is retrying this Fleet snapshot")


class RemoteRuntime(Runtime):
    samples_host = False
    waits_for_fleet_snapshot = True

    def __init__(self, message, firewall):
        config = Config(raw=message["config"])
        super().__init__(config, Audit(config.graylog, component="instance"))
        self.firewall = firewall
        self.generation = message["generation"]
        self.unban_cursor = message.get("unban_cursor")
        self.trial = message["trial"]
        self.votes = []
        self.warn_at = 0
        self.log_sources_supported = message.get("log_sources_supported") is True
        self.report_sources_at = 0

    def report_vote(self, source, event, rule):
        if len(self.votes) == common.MAX_SIGNALS:
            return False
        self.votes.append((source, event, rule))
        return True

    def send_votes(self):
        if not self.votes:
            return
        votes, self.votes = self.votes, []
        generation = self.generation
        if not self.poll_policy() or self.trial or generation != self.generation:
            return
        for source, event, rule in votes:
            if not super().report_vote(source, event, rule):
                self.counts[(source.name, "fleet_queue_full")] += 1

    def install_bans(self, rows, now):
        messages = []
        for trial, target, expiry in rows:
            source, event, rule, _ = self.pending[(trial, target)]
            messages.append([str(event.client), source.name, rule.name, expiry])
        fields = {} if self.unban_cursor is None else {"unban_cursor": self.unban_cursor}
        reply = self.firewall.request("bans", generation=self.generation, rows=messages, **fields)
        # Older firewall workers acknowledged the operation without listing the installed targets.
        installed = set(reply["applied_bans"]) if "applied_bans" in reply else None
        return installed, set(reply.get("exempt_bans", ()))

    def install_fleet(self, snapshot, now):
        self.firewall.request("fleet", generation=self.generation, leases=snapshot[0], reportedip=snapshot[1])

    def fleet_watchdog_action(self, request):
        return self.firewall.request("watchdog-response", generation=self.generation, request=request)

    def install_refreshed_policy(self, config, candidate):
        # The firewall service reads the local data independently.
        return

    def fleet_vote_guard(self):
        generation = self.generation
        try:
            message = self.firewall.request("policy", generation=generation, deadline=time.monotonic() + 1)
        except (OSError, ValueError, RecursionError):
            return False
        return (not self.trial and generation == self.generation == message.get("generation")
                and message.get("trial") is False)

    def policy_update(self):
        monotonic = time.monotonic()
        fields = {}
        if self.log_sources_supported and monotonic >= self.report_sources_at:
            fields["log_sources"] = self.log_source_status(monotonic)
            self.report_sources_at = monotonic + SOURCE_HEALTH_INTERVAL
        if self.unban_cursor is not None:
            fields["unban_cursor"] = self.unban_cursor
        message = self.firewall.request("policy", generation=self.generation, **fields)
        self.log_sources_supported = message.get("log_sources_supported") is True
        if message["generation"] == self.generation:
            if message.get("preflight_required"):
                self.check_trial_sources(self.config, message, self.data)
            if message.get("reset_bans"):
                self.recent.clear()
                self.pending.clear()
                self.pending_count.clear()
            for target, trial in message.get("unbans", ()):
                ip = address(target)
                self.recent.pop(("direct", ip), None)
                if (trial, ip) in self.pending:
                    self.pop_pending((trial, ip))
            self.unban_cursor = message.get("unban_cursor")
            if self.fleet_probe:
                self.fleet_probe.pulse = message.get("pulse") if self.config.pulse and self.config.pulse.get("report_to_fleet") else None
            return
        self.report_sources_at = 0
        if "unban" in message:
            target, trial = message["unban"]
            ip = address(target)
            self.recent.pop(("direct", ip), None)
            if (trial, ip) in self.pending:
                self.pop_pending((trial, ip))
            self.generation = message["generation"]
            return
        if message["trial"] and self.fleet_probe:
            self.fleet_probe.set_vote_policy(True)
        try:
            candidate = Config(raw=message["config"])
            data, versions = load_policy_data(candidate)
            self.check_trial_sources(candidate, message, data)
        except (OSError, ValueError, KeyError, zipfile.BadZipFile, csv.Error):
            if message["trial"]:
                self.firewall.request("trial-unavailable", generation=message["generation"])
            raise
        self.trial = message["trial"]
        self.switch(candidate, data, versions)
        self.generation = message["generation"]
        self.unban_cursor = message.get("unban_cursor")

    def check_trial_sources(self, config, message, data):
        if message["trial"] and doctor(config, data, self.audit, inspect_kernel=False):
            raise ValueError("the policy engine could not read the trial inputs")
        if message.get("preflight_required"):
            self.firewall.request("trial-ready", generation=message["generation"])

    def poll_policy(self):
        try:
            self.policy_update()
        except (OSError, ValueError, KeyError, zipfile.BadZipFile, csv.Error) as error:
            now = time.monotonic()
            if now >= self.warn_at:
                self.audit.emit("policy_engine_sync_failed", 4, detail=error_text(error))
                self.warn_at = now + 30
            return False
        return True

    def run(self):
        signal.signal(signal.SIGINT, self.stop)
        signal.signal(signal.SIGTERM, self.stop)
        self.local_peers = local_addresses()
        self.start_fleet()
        self.audit.emit("policy_engine_started", mode=self.config.mode, sources=len(self.followers))
        policy_at = refresh_at = 0
        try:
            while self.running:
                start = time.monotonic()
                if start >= policy_at:
                    policy_at = start + 1
                    self.poll_policy()
                if start >= refresh_at:
                    self.policy.flush_signals(self.audit)
                    self.refresh()
                    for (source, event), count in self.counts.items():
                        self.audit.emit(event, 4, source=source, count=count)
                    self.counts.clear()
                    if self.policy.saturated:
                        self.audit.emit("tracking_limit", 4, evicted=self.policy.saturated)
                        self.policy.saturated = 0
                    refresh_at = start + REFRESH
                self.sync_fleet(start)
                more = self.process()
                self.send_votes()
                if not more:
                    time.sleep(max(0, POLL - (time.monotonic() - start)))
        finally:
            if self.fleet_probe:
                self.fleet_probe.close()
            for follower in self.followers:
                follower.close()
            self.audit.close()


def run_policy_engine(check_only):
    with open("/proc/self/status", encoding="ascii") as status:
        capabilities = next(line for line in status if line.startswith("CapEff:")).split()[1]
    if not os.geteuid() or int(capabilities, 16):
        raise ValueError("the policy engine requires an unprivileged user without effective capabilities")
    firewall = engine.FirewallClient(RUN_DIR / "engine.sock")
    message = firewall.request("policy", generation=None)
    if check_only:
        config = Config(raw=message["config"])
        return doctor(config, Data(config), Audit({}), inspect_kernel=False)
    try:
        runtime = RemoteRuntime(message, firewall)
        runtime.check_trial_sources(runtime.config, message, runtime.data)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, csv.Error):
        if message["trial"]:
            firewall.request("trial-unavailable", generation=message["generation"])
        raise
    runtime.run()
    return 0


def replay(config, source, audit):
    policy = Policy(config)
    counts = Counter()
    previous = 0
    peers = local_addresses()
    for line in limited_lines(sys.stdin.buffer):
        event = parse_event(source, line, counts)
        if event is None:
            continue
        if event.stamp < previous:
            counts[(source.name, "out_of_order_event")] += 1
        previous = max(previous, event.stamp)
        if source.ingress == "direct" and (problem := direct_problem(event, peers)):
            counts[(source.name, problem)] += 1
            if not may_use_direct_peer(source, problem):
                continue
        if rule := policy.match(source, event):
            emit_decision(audit, "would_ban", source, event, rule, ingress=source.ingress)
    for (name, event), count in counts.items():
        audit.emit(event, 4, source=name, count=count)


class Simulation:
    def __init__(self, config, stamp, local_peers):
        self.config = config
        self.policy = Policy(config)
        self.data = Data(config)
        self.stamp = stamp
        self.local_peers = local_peers
        self.cooldown = {}
        self.decisions = {}
        self.activity = Counter()
        self.sites = set()

    def add(self, source, event):
        key = (source.ingress, ban_label(ban_target(event.client)))
        if source.ingress == "direct" and (problem := direct_problem(event, self.local_peers)):
            self.activity[problem] += 1
            if not may_use_direct_peer(source, problem):
                return
        if source.ingress == "direct" and event.host:
            self.sites.add(event.host)
        if self.policy.allowed(event.client) or self.cooldown.get(key, 0) > event.stamp:
            return
        reason = self.data.reason(self.config, event.client, self.stamp)
        duration = None
        if reason is None:
            rule = self.policy.match(source, event)
            if not rule:
                return
            reason, duration = rule.name, rule.duration
            self.cooldown[key] = event.stamp + duration
        decision = (reason, duration)
        self.activity[reason] += 1
        self.decisions.setdefault(key, {}).setdefault(
            decision, {"rule": reason, "ban_seconds": duration, "source": source.name, "site": event.host}
        )

    def summary(self):
        return {"scope": scope_report(self.config), "direct_sites_observed": sorted(self.sites),
                "rule_hits": self.activity, "unique_client_ingresses": len(self.decisions)}


def preview_log(source, now, minutes, budget):
    counts = Counter()
    fd = os.open(source.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("source is not a regular file")
        size = file.seek(0, os.SEEK_END)
        file.seek(max(0, size - budget))
        snapshot = io.BytesIO(file.read(budget))
    if size > budget:
        snapshot.readline()
    events = []
    for line in limited_lines(snapshot):
        if not line.endswith(b"\n") and snapshot.tell() == snapshot.getbuffer().nbytes:
            counts[(source.name, "partial_line")] += 1
            continue
        event = parse_event(source, line, counts)
        if event and now - minutes * 60 <= event.stamp <= now:
            events.append(event)
    return events, {"events": len(events), "tail_limited": size > budget,
                    "input_issues": {name: count for (_, name), count in counts.items()}}


def preview(current, candidate, minutes, limit):
    now = time.time()
    peers = local_addresses()
    simulations = Simulation(current, now, peers), Simulation(candidate, now, peers)
    sources = {}
    for simulation in simulations:
        for source in simulation.config.sources:
            sources.setdefault((source.path, source.format, source.ingress), []).append((simulation, source))
    events = []
    stats = {}
    for (path, format_name, ingress), consumers in sources.items():
        source = consumers[0][1]
        label = f"{path} ({format_name}, {ingress})"
        try:
            budget = min(4 << 20, (32 << 20) // len(sources))
            rows, stats[label] = preview_log(source, now, minutes, budget)
            events.extend((event, consumers) for event in rows)
        except (OSError, ValueError) as error:
            stats[label] = {"error": error_text(error)}
    for event, consumers in sorted(events, key=lambda row: row[0].stamp):
        for simulation, source in consumers:
            simulation.add(source, event)
    before, after = simulations
    changes = Counter()
    examples = []
    for key in sorted(before.decisions.keys() | after.decisions.keys()):
        old = before.decisions.get(key, {})
        new = after.decisions.get(key, {})
        if old.keys() == new.keys():
            changes["unchanged"] += 1
            continue
        change = "changed" if old and new else "added" if new else "removed"
        changes[change] += 1
        if len(examples) < limit:
            ingress, ip = key
            examples.append({"ip": ip, "ingress": ingress, "change": change,
                             "before": list(old.values()), "after": list(new.values())})
    return {"window_minutes": minutes, "log_samples": stats, "changes": changes, "examples": examples,
            "before": before.summary(), "after": after.summary()}


def recent_audit(ip):
    targets = {str(ip), ban_label(ban_target(ip))}
    result = subprocess.run(
        ["journalctl", "-u", "mojatinysec.service", "-u", "mojatinysec-engine.service", "--since", "7 days ago", "--no-pager",
         "-o", "cat", "--grep", "|".join(re.escape(json.dumps(target)) for target in sorted(targets)), "-n", "30"],
        capture_output=True, text=True, timeout=10, check=False
    )
    if result.returncode and (result.stderr or result.returncode != 1):
        result.check_returncode()
    records = []
    for line in result.stdout.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and (record.get("ip") in targets or record.get("ban_target") in targets):
            records.append(record)
    return records


def kernel_element(set_name, ip):
    result = nft("get", "element", *TABLE.split(), set_name,
                 "{", str(ip), "}", check=False)
    if result.returncode == 0:
        return result.stdout.strip()
    if "No such file or directory" in result.stderr:
        return None
    raise ValueError(result.stderr.strip())


def kernel_member(name, ip):
    if name in ("ban", "trialban") and ip.version == 6:
        target = ban_target(ip)
        entry = kernel_element(ban_set(target, name == "trialban"), target)
        if entry:
            return entry
    return kernel_element(f"{name}{ip.version}", ip)


def remove_ban(ip, trial, store):
    target = ban_target(ip)
    names = [(ban_set(target, trial), target)]
    if ip.version == 6:
        names.append(("trialban6" if trial else "ban6", ip))
    for name, key in names:
        try:
            nft("-f", "-", script=element("delete", name, [str(key)]) + "\n")
        except subprocess.CalledProcessError as error:
            if "No such file or directory" not in (error.stderr or ""):
                raise
    if store:
        store.remove(target, trial)
    else:
        update_saved_bans(lambda saved: saved.remove(target, trial))
    return target


def explain(config, ip, port=None, protocol="tcp"):
    report = {"ip": str(ip), "decision": None, "configured": active_report(config)}
    try:
        report["audit"] = recent_audit(ip)
    except (OSError, subprocess.SubprocessError) as error:
        report["audit_error"] = error_text(error)
    if any(record.get("ingress") == "proxied" for record in report.get("audit", [])):
        report["proxied_ingress"] = "enforce this client at the CDN or trusted reverse proxy"
    try:
        active_path = RUN_DIR / "active.json"
        active = json.loads(active_path.read_text()) if active_path.exists() else None
        report["active"] = active
        if not firewall_exists():
            report["decision"] = "no_mojatinysec_table"
            return report
        if not active or active["mode"] != "enforce":
            report["decision"] = "kernel_scope_unknown"
            return report
        scope = active["scope"]
        if scope.get("publish_lock"):
            report["decision_scope"] = "source_ip_only"
        destinations = scope["destinations"]
        if destinations and not any(address(value).version == ip.version for value in destinations):
            report["decision"] = "address_family_out_of_scope"
            return report
        if port is None and scope.get("port_policies"):
            report["decision"] = "port_required"
            return report
        if port is not None:
            report.update(port=port, protocol=protocol)
            for policy in scope.get("port_policies", []):
                if port not in policy["ports"][protocol]:
                    continue
                slot = integer(policy["slot"], 1, MAX_PORT_POLICIES)
                report["port_policy"] = policy["name"]
                entry = kernel_member(f"allow_p{slot}_", ip)
                if entry:
                    report.update(decision="exempt", kernel_entry=entry)
                    return report
                mode = policy["geo_mode"]
                entry = kernel_member(f"geo_p{slot}_", ip)
                report["decision"] = "geo_" + mode if bool(entry) == (mode == "deny") else "no_mojatinysec_block"
                if entry:
                    report["kernel_entry"] = entry
                return report
            if port not in scope.get("default_policy_ports", scope["ports"])[protocol]:
                report["decision"] = "port_out_of_scope"
                return report
        for name in ("allow", "geo", "rep", "reported", "drop", "crowdsec", "fleet", "fleetrep", "ban", "trialban"):
            if name == "trialban" and active["trial_expires_at"] is None:
                continue
            if (name == "reported" and not active.get("reportedip")) or (name == "drop" and not active.get("spamhaus_drop")):
                continue
            if name == "crowdsec" and not active.get("crowdsec"):
                continue
            if name in ("fleet", "fleetrep") and name not in active.get("fleet", []):
                continue
            mode = active["geo_mode"]
            if name == "geo" and mode == "off":
                continue
            entry = kernel_member(name, ip)
            matches = not entry if name == "geo" and mode == "allow" else bool(entry)
            if not matches:
                continue
            report["decision"] = {"allow": "exempt", "geo": "geo_" + mode, "rep": "reputation",
                                  "reported": "reportedip", "drop": "spamhaus_drop", "crowdsec": "crowdsec",
                                  "fleet": "fleet", "fleetrep": "fleet_reportedip",
                                  "ban": "banned", "trialban": "trial_banned"}[name]
            if entry:
                report["kernel_entry"] = entry
                if expiry := re.search(r"\bexpires\s+(\S+)", entry):
                    report["kernel_expires_in"] = expiry.group(1)
            if name in ("ban", "trialban"):
                legacy = ip.version == 6 and re.search(rf"\bset {name}6\b", entry)
                report["ban_target"] = str(ip) if legacy else ban_label(ban_target(ip))
                for record in reversed(report.get("audit", [])):
                    if (record.get("event") == "ban" and bool(record.get("trial")) == (name == "trialban")
                            and record.get("expires_at", 0) > time.time()):
                        report["trigger"] = record
                        break
            return report
        report["decision"] = "no_mojatinysec_block"
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        report["decision"] = "kernel_unavailable"
        report["kernel_error"] = error_text(error)
    return report


def error_text(error):
    detail = getattr(error, "stderr", None) or str(error)
    if isinstance(detail, bytes):
        detail = detail.decode(errors="replace")
    return detail.strip()[:600]


def doctor(config, data, audit, *, inspect_sources=True, inspect_kernel=True):
    errors = 0
    for path in dict.fromkeys(path for path in (*config.geo_paths, *config.reputation_paths) if path):
        try:
            for entry, info, kind in feed_permission_findings(path):
                audit.emit("feed_permissions_review", 4, path=str(path), entry=str(entry), kind=kind,
                           uid=info.st_uid, gid=info.st_gid, mode=f"{stat.S_IMODE(info.st_mode):04o}")
        except (OSError, ValueError) as error:
            audit.emit("feed_permissions_unverified", 4, path=str(path), detail=error_text(error))
    if inspect_sources and config.fleet_credentials:
        try:
            checked_credentials(config)
            if config.fleet_quorum is not None:
                proof = probe_module().QuorumProof(config.fleet_quorum)
                if proof.keys and config.fleet_reportedip:
                    audit.emit("fleet_reportedip_outside_quorum", 4)
        except (OSError, ValueError) as error:
            audit.emit("fleet_config_invalid", 3, detail=error_text(error))
            errors += 1
    interfaces = {name for _, name in socket.if_nameindex()}
    peers = local_addresses()
    for name in sorted(set(config.interfaces) - interfaces):
        audit.emit("interface_missing", 3, interface=name)
        errors += 1
    for source in config.sources if inspect_sources else ():
        check_writer_traverse(source, audit)
        follower = Follower(source)
        try:
            follower.open()
            errors += check_log_freshness(source, follower.current.info, audit, time.time())
            if source.ingress == "direct":
                file = follower.file
                file.seek(max(0, file.tell() - 131072))
                observed = Counter()
                parse_errors = Counter()
                for line in limited_lines(io.BytesIO(file.read(131072))):
                    event = parse_event(source, line, parse_errors)
                    if event and (problem := direct_problem(event, peers)):
                        observed[problem] += 1
                for problem, count in observed.items():
                    audit.emit(problem, 4, source=source.name, count=count)
        except (OSError, ValueError) as error:
            audit.emit("source_unavailable", 3, source=source.name, detail=error_text(error))
            errors += 1
        finally:
            follower.close()
    if inspect_kernel and config.mode == "enforce":
        try:
            nft("-c", "-f", "-", script=data.ruleset(config))
        except (OSError, subprocess.SubprocessError) as error:
            audit.emit("firewall_check_failed", 3, detail=error_text(error))
            errors += 1
    scope = "firewall" if not inspect_sources else "engine" if not inspect_kernel else "full"
    audit.emit("doctor", level=3 if errors else 6, errors=errors, mode=config.mode, scope=scope)
    return int(bool(errors))


def check_log_freshness(source, active, audit, now):
    rotated = newer_rotated_log(source, active)
    if rotated is not None:
        audit.emit("source_rotation_stalled", 3, source=source.name, path=str(source.path),
                   rotated_path=str(source.rotated_path),
                   detail="The rotated log is newer than the active log. Check writer access and log reopen.")
        return 1
    fields = {"source": source.name, "path": str(source.path)}
    if active.st_size == 0:
        audit.emit("source_empty", 4, **fields)
    elif source.silent_seconds and now - active.st_mtime >= source.silent_seconds:
        audit.emit("source_stale", 4, age_seconds=int(now - active.st_mtime), **fields)
    return 0


def check_writer_traverse(source, audit):
    directory = source.path.parent
    try:
        info = directory.stat()
    except OSError:
        return
    execute = stat.S_IXOTH
    if source.writer_uid == info.st_uid:
        execute = stat.S_IXUSR
    elif source.writer_gid == info.st_gid:
        execute = stat.S_IXGRP
    if not info.st_mode & execute:
        fields = {}
        if source.writer_uid is not None:
            fields["writer_uid"] = source.writer_uid
        if source.writer_gid is not None:
            fields["writer_gid"] = source.writer_gid
        audit.emit("source_writer_traverse", 4, source=source.name, directory=str(directory),
                   detail="Check log directory search permission for the writer after rotation, "
                          "including its namespace, groups and ACLs.", **fields)


WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888}
WEB_PROCESSES = {"apache2", "caddy", "haproxy", "httpd", "nginx", "traefik"}
SSH_PROCESSES = {"sshd", "dropbear"}
DOCKER_PORT_TEMPLATE = (
    '{"name":{{json .Name}},"mode":{{json .HostConfig.NetworkMode}},'
    '"ports":{{json .NetworkSettings.Ports}}}'
)


@dataclass(frozen=True)
class Listener:
    protocol: str
    port: int
    bind: str
    owner: str
    container_port: int | None = None

    @property
    def key(self):
        return self.protocol, self.port

    @property
    def loopback(self):
        ip = self.bind.partition("%")[0]
        return ip not in ("", "*") and address(ip).is_loopback

    @property
    def management(self):
        return self.port == 22 or self.container_port == 22 or self.owner in SSH_PROCESSES

    @property
    def suggests_web(self):
        if self.loopback or self.management:
            return False
        if self.protocol == "udp":
            return self.container_port == 443 or self.port == 443
        if self.container_port is not None:
            return self.container_port in WEB_PORTS
        return self.owner in WEB_PROCESSES or self.port in (80, 443, 8080, 8443)

    def describe(self):
        bind = f"[{self.bind}]" if ":" in self.bind else self.bind or "*"
        host = f"{bind}:{self.port}"
        return (f"{host} → {self.owner}:{self.container_port}" if self.container_port
                else f"{host} ({self.owner})")


def local_command(*args):
    return subprocess.run(args, capture_output=True, text=True, errors="replace" if args[0] == "ss" else "strict",
                          timeout=8, check=True).stdout


def host_listeners(output, *, preserve_zone=False):
    for line in output.splitlines():
        columns = line.split(None, 6)
        if len(columns) < 6 or columns[0] not in ("tcp", "udp"):
            continue
        bind, _, port = columns[4].rpartition(":")
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            continue
        names = re.findall(r'\("([A-Za-z0-9_.-]+)",pid=', columns[6]) if len(columns) == 7 else []
        owner = next((name for name in names if name in SSH_PROCESSES), names[0] if names else "host listener")
        # ss can put the zone identifier after the closing IPv6 bracket.
        ip, separator, zone = bind.partition("%")
        bind = ip.strip("[]")
        if preserve_zone and separator:
            bind += separator + zone.rstrip("]")
        yield Listener(columns[0], int(port), bind, owner)
        # The host default is not evidence of this individual socket's IPv4 reachability.
        if ip.strip("[]") in ("*", "::") and len(columns) == 7 and "v6only:0" in columns[6].split():
            yield Listener(columns[0], int(port), "0.0.0.0" + bind[len(ip.strip("[]")):], owner)


def docker_listeners(containers):
    for container in containers:
        for target, bindings in (container["ports"] or {}).items():
            port, _, protocol = target.partition("/")
            if protocol not in ("tcp", "udp") or not port.isdecimal():
                continue
            for binding in bindings or []:
                host_port = binding["HostPort"]
                if not host_port.isdecimal() or not 1 <= int(host_port) <= 65535:
                    continue
                yield Listener(protocol, int(host_port), binding["HostIp"],
                               container["name"].lstrip("/"), int(port))


def publication_approval(config, item):
    raw = item.bind.partition("%")[0]
    bind = address(raw) if raw not in ("", "*") else None
    if item.loopback:
        return "loopback"
    if config.destinations and bind and not any(
            bind == ip or (bind.is_unspecified and bind.version == ip.version) for ip in config.destinations):
        return "out_of_scope"
    return "approved" if item.port in config.ports[item.protocol] else "unapproved"


def publication_inventory(config, docker_socket):
    _, _, _, containers, errors = discover(docker_socket)
    rows = [{"container": item.owner, "host_ip": item.bind, "host_port": item.port,
             "container_port": item.container_port, "protocol": item.protocol,
             "approval": publication_approval(config, item)}
            for item in sorted(set(docker_listeners(containers)), key=lambda row: (row.key, row.describe()))]
    return {"mode": config.mode, "publish_lock": config.publish_lock, "scope": scope_report(config),
            "publications": rows, "docker_error": errors.get("docker"),
            "coverage": "Configured approval. Enforcement requires forwarded DNAT to a matching bridge."}


def inspect_docker(docker_socket, command, *, maximum=None):
    # Select the local daemon explicitly and request only fields needed for port discovery.
    docker = ("docker", "--host", "unix://" + str(docker_socket))
    ids = command(*docker, "container", "ls", "-q").split()
    containers = []
    error = None
    if maximum is not None and len(ids) > maximum:
        ids = ids[:maximum]
        error = "container inventory truncated"
    for start in range(0, len(ids), 128):
        try:
            output = command(*docker, "container", "inspect", "--format", DOCKER_PORT_TEMPLATE,
                             *ids[start:start + 128])
        except subprocess.CalledProcessError as failure:
            error = error_text(failure)
            output = failure.stdout or ""
        containers.extend(json.loads(line) for line in output.splitlines() if line)
    return containers, error


def discover(docker_socket):
    errors = {}

    def read(label, operation, default):
        try:
            return operation()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            errors[label] = error_text(error)
            return default

    containers, docker_error = read("docker", lambda: inspect_docker(docker_socket, local_command), ([], None))
    if docker_error is not None:
        errors["docker"] = docker_error
    listeners = read("listeners", lambda: list(host_listeners(local_command("ss", "-H", "-lntup"))), [])
    published = list(docker_listeners(containers))
    listeners = [item for item in listeners if item.owner != "docker-proxy"
                 or not any(other.key == item.key and other.bind == item.bind for other in published)]
    interfaces = read("interfaces", lambda: json.loads(local_command("ip", "-j", "address", "show")), [])
    defaults = set()
    for family in ("-4", "-6"):
        routes = read(f"default_routes_{family[1:]}", lambda family=family: json.loads(
            local_command("ip", "-j", family, "route", "show", "default")), [])
        defaults.update(route["dev"] for route in routes if "dev" in route)
    interfaces = {
        item["ifname"]: [info["local"] for info in item.get("addr_info", [])
                         if info.get("scope") == "global" and "local" in info]
        for item in interfaces if "LOOPBACK" not in item.get("flags", [])
    }
    groups = {}
    for item in sorted(set(listeners + published), key=lambda item: (item.key, item.describe())):
        groups.setdefault(item.key, []).append(item)
    return groups, interfaces, defaults, containers, errors


def watchdog_inventory(docker_socket):
    observed, proxies, health = set(), set(), {}
    for family, wildcard in ((4, "0.0.0.0"), (6, "::")):
        label = f"host_ipv{family}"
        try:
            options = "-lntupe" if family == 6 else "-lntup"
            data = watchdog.command_output(("ss", f"-{family}", "-H", options), time.monotonic() + 2)
            rows = set()
            for item in host_listeners(data, preserve_zone=True):
                addr, sep, zone = item.bind.partition("%")
                bind = wildcard + sep + zone if addr in ("", "*") else item.bind
                target = watchdog.endpoint("host", item.protocol, item.port, bind)
                if target:
                    rows.add(target)
                    if item.owner == "docker-proxy":
                        proxies.add(target)
            observed.update(sorted(rows)[:watchdog.MAX_ENDPOINTS])
            health[label] = "partial" if len(rows) > watchdog.MAX_ENDPOINTS else "complete"
        except (OSError, ValueError, subprocess.SubprocessError):
            health[label] = "unavailable"

    if docker_socket is None:
        health["docker"] = "disabled"
        return observed, health
    deadline = time.monotonic() + 3
    try:
        containers, error = inspect_docker(docker_socket, lambda *args: watchdog.command_output(args, deadline),
                                           maximum=watchdog.MAX_ENDPOINTS)
        rows = set()
        for item in docker_listeners(containers):
            if item.bind in ("", "*"):
                error = "Docker binding address family is unknown"
                continue
            target = watchdog.endpoint("docker", item.protocol, item.port, item.bind, item.container_port)
            if target:
                rows.add(target)
        published = sorted(rows)[:watchdog.MAX_ENDPOINTS]
        observed.update(published)
        observed.difference_update(
            target for item in published
            if (target := watchdog.Endpoint("host", item.protocol, item.port, item.bind)) in proxies
        )
        health["docker"] = "partial" if error or len(rows) > watchdog.MAX_ENDPOINTS else "complete"
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        health["docker"] = "unavailable"
    return observed, health


def watchdog_core_health(config, lock, now, *, observed=None):
    if observed is None:
        observed = firewall_status(deadline=time.monotonic() + 2)
    state = observed["state"]
    kernel = "unknown"
    if config.mode == "observe" and state == "absent":
        kernel = "observing"
    elif config.mode == "enforce" and state == "active":
        kernel = "enforcing"
    elif observed["table_present"] is not None and state in ("absent", "degraded"):
        kernel = "degraded"
    sources = observed.get("log_sources")
    logs = "disabled" if not config.sources else "unknown"
    if config.sources and isinstance(sources, dict) and sources.keys() == {source.name for source in config.sources}:
        states = {source["state"] for source in sources.values()}
        if states.intersection(("unavailable", "rotation_stalled", "silent")):
            logs = "degraded"
        elif states == {"reading"}:
            logs = "healthy"
    feeds = {}
    for name, path in zip(watchdog.FEED_NAMES, config.reputation_paths, strict=True):
        if path is not None:
            try:
                info = path.lstat()
                valid = stat.S_ISREG(info.st_mode) and info.st_size and 0 <= now - int(info.st_mtime) < 2**53
                feeds[name] = now - int(info.st_mtime) if valid else None
            except OSError:
                feeds[name] = None
    health = {"firewall": kernel, "logs": logs, "engine": observed.get("policy_engine", {}).get("state", "unknown"),
              "publish_lock": lock, "feed_file_age_seconds": feeds}
    if observed["table_present"] is True:
        health["drop_packets"] = min(2**64 - 1, sum(row["packets"] for row in observed["counters"] if row["action"] == "drop"))
    return health


def watchdog_auto_sign(args):
    paths = (args.view, args.state, args.grants, args.key, args.output)
    if len({path.resolve() for path in paths}) != len(paths):
        raise ValueError("autonomous approval needs separate input and output files")
    for path in (args.grants, args.key, args.output):
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise ValueError("autonomous approvals need operator-owned directories without shared write access")
    import mojatinysec_shadow as shadow

    grants = shadow.standing_grants(json.loads(common.read_secret(args.grants)))
    key = common.ed25519()[0].from_private_bytes(common.read_secret(args.key, limit=32))
    result = shadow.assess(args.view, args.state, args.model_socket, int(time.time()), grants=grants)
    if evidence := result.pop("approval", None):
        grant = grants[evidence]
        action = watchdog_response.sign_hold(key, result.pop("approval_id"), grant["probe"], grant["target"],
                                             grant["revision"], evidence, int(time.time()), grant["seconds"])
        watchdog.write_document(args.output, action, mode=0o640)
        result["approval_id"] = action["id"]
        result["expires_at"] = action["expires_at"]
    if result["reviews"] or result["changed"] or result.get("model"):
        print(json.dumps(result, indent=2))
    return 0


def watchdog_report(args):
    if (args.journal or args.snapshot) and not args.state:
        raise ValueError("watchdog journal and snapshot options require a persistent state file")
    if args.snapshot and (args.snapshot.parent.resolve() != args.state.parent.resolve()
                          or args.snapshot.resolve() in (args.state.resolve(), args.desired.resolve(),
                                                         Path(args.config).resolve())
                          or args.snapshot.name == args.state.name + ".lock"):
        raise ValueError("the watchdog snapshot requires a separate file beside the state file")
    desired = watchdog.desired_endpoints(args.desired)
    observed, health = watchdog_inventory(args.docker_socket)
    report = watchdog.compare(desired, observed, health, int(time.time()))
    if args.verify_firewall:
        try:
            config = Config(args.config)
            lock = "not_configured"
            if config.mode == "enforce" and config.publish_lock:
                issues = running_publish_lock_issues(expected_rule_ids(config), time.monotonic() + 2)
                lock = "drift" if issues else "verified"
            report["publish_lock"] = {"state": lock, "interfaces": config.interfaces,
                                      "destinations": list(map(str, config.destinations))}
            for row in report["observed"]:
                if row["kind"] == "docker":
                    item = Listener(row["protocol"], row["port"], row["bind"], "", row["target_port"])
                    row["publication_approval"] = publication_approval(config, item)
            report["health"] = watchdog_core_health(config, lock, report["observed_at"])
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            report["publish_lock"] = {"state": "unknown"}
            report["health"] = {**dict.fromkeys(watchdog.HEALTH_STATES, "unknown"), "feed_file_age_seconds": {}}
    if args.state:
        if args.state.resolve() == args.desired.resolve() or args.state.resolve() == Path(args.config).resolve():
            raise ValueError("use a separate watchdog state path")
        report["events"] = watchdog.record(args.state, desired, observed, report, snapshot=args.snapshot)
    if args.journal:
        audit = Audit({}, component="watchdog")
        if report.get("health_changed"):
            audit.emit("watchdog_observation_health", 4 if report["state"] == "unknown" else 6,
                       **report["sources"])
        if report.get("core_health_changed"):
            core = report["health"]
            warning = core["firewall"] in ("unknown", "degraded") or core["logs"] == "degraded"
            audit.emit("watchdog_core_health", 4 if warning else 6, **core)
        if report.get("tracking") == "partial":
            audit.emit("watchdog_tracking_limit", 4)
        for event in report["events"]:
            audit.emit("watchdog_exposure_" + event["transition"], 4 if event["transition"] == "opened" else 6,
                       finding=event["finding"], event_id=event["event_id"], desired_revision=report["desired_revision"],
                       **event["target"])
    else:
        print(json.dumps(report, indent=2))
    return 0


def suggested_ports(groups):
    return {key for key, rows in groups.items() if any(row.suggests_web for row in rows)
            and not any(row.management for row in rows)}


def ask(prompt, parse, default):
    while True:
        value = input(f"{prompt} [{default}] > ").strip() or default
        try:
            return parse(value)
        except ValueError as error:
            print(error)


def numbered(value, choices):
    if value == "none":
        return []
    selected = []
    for item in value.replace(",", " ").split():
        if not item.isascii() or not item.isdecimal() or not 1 <= int(item) <= len(choices):
            raise ValueError("Choose the displayed numbers, separated by spaces or commas.")
        selected.append(choices[int(item) - 1])
    return list(dict.fromkeys(selected))


def interface_selection(value, choices):
    if value == "none":
        return []
    selected = []
    for item in value.replace(",", " ").split():
        if item.isascii() and item.isdecimal():
            selected.extend(numbered(item, choices))
        else:
            selected.extend(strings([item], INTERFACE))
    return list(dict.fromkeys(selected))


def destination_selection(value):
    if value == "all":
        return []
    return sorted({str(address(item)) for item in value.replace(",", " ").split()})


def port_selection(value, choices, suggested):
    if value == "web":
        return suggested
    if value == "none":
        return set()
    selected = set()
    for item in value.replace(",", " ").split():
        if ":" in item:
            protocol, port = item.split(":", 1)
            if protocol not in ("tcp", "udp") or not port.isascii() or not port.isdecimal():
                raise ValueError("Use a displayed number or a port such as tcp:8443.")
            selected.add((protocol, integer(int(port), 1, 65535)))
        else:
            selected.update(numbered(item, choices))
    return selected


def setup_file_status(path):
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as error:
        print(f"Could not check {path} from setup: {error.strerror or error}. Check it before enforcement.")
        return None


def setup_sources(raw):
    sources = {source["name"]: source for source in raw.get("sources", [])}
    while True:
        if sources:
            print("\nAccess logs")
            for source in sources.values():
                print(f"  {source['name']}  {source['format']}  {source['path']}")
        name, remove = ask("Log source name to add or update, remove NAME, or done", source_selection, "done")
        if name == "done" and not remove:
            prune_source_rules(raw, raw.get("sources", []), sources)
            return list(sources.values())
        if remove:
            if sources.pop(name, None) is None:
                print(f"No log source named {name}.")
            continue
        previous = sources.get(name, {})
        path = ask("Absolute host log path", lambda value: str(absolute(value)), previous.get("path", ""))
        format_name = ask("Log format (apache, caddy, json)", lambda value: choice(value, "apache", "caddy", "json"),
                          previous.get("format", "caddy"))
        ingress = ask("Client connection (direct or proxied)", lambda value: choice(value, "direct", "proxied"),
                      previous.get("ingress", "direct"))
        if any(other != name and source["path"] == path for other, source in sources.items()):
            print("This log path is already assigned to another source.")
            continue
        sources[name] = {**previous, "name": name, "path": path, "format": format_name, "ingress": ingress}
        if setup_file_status(Path(path)) is False:
            print("Log file is not present yet. Configure the proxy and run doctor before enforcement.")


def source_selection(value):
    remove = value.startswith("remove ")
    name = strings([value[7:].strip() if remove else value], IDENTIFIER)[0]
    return name, remove


def prune_source_rules(raw, previous_sources, sources):
    removed = {source["name"] for source in previous_sources} - sources.keys()
    if not removed:
        return
    kept, retired = [], set()
    for rule in raw.get("rules", []):
        former = rule.get("sources", [])
        if not removed.intersection(former):
            kept.append(rule)
            continue
        remaining = [name for name in former if name not in removed]
        if remaining:
            kept.append({**rule, "sources": remaining})
            print(f"Updated source list for rule {rule['name']}.")
        else:
            retired.add(rule["name"])
            print(f"Removed rule {rule['name']} because all its sources were removed.")
    if "rules" in raw:
        raw["rules"] = kept
    if "rules" in raw.get("fleet", {}):
        options = raw["fleet"]
        raw["fleet"] = {**options, "rules": [name for name in options["rules"] if name not in retired]}


def reputation_selection(value):
    selected = set(value.replace(",", " ").split())
    if selected in ({"keep"}, {"none"}):
        return selected
    if selected - {"reportedip", "spamhaus-drop", "crowdsec", "abuseipdb", "custom"} or {"abuseipdb", "custom"} <= selected:
        raise ValueError("Select one or more listed feeds. Choose either AbuseIPDB or a custom CSV for the local file.")
    return selected


def setup_reputation(raw):
    print("\nReputation feeds")
    print("  reportedip     Recent web attackers, no key")
    print("  spamhaus-drop  Listed IPv4 and IPv6 networks, no key")
    print("  crowdsec       Raw IP List with locally stored integration credentials")
    print("  abuseipdb      Blacklist API with a locally stored key")
    print("  custom         Local IP CSV")
    current = raw.get("reputation", {})
    for field in ("reportedip_file", "spamhaus_drop_file", "crowdsec_file", "file"):
        if field in current:
            print(f"  Configured {field}: {current[field]}")
    selected = ask("Choose feeds by name, keep, or none", reputation_selection, "keep")
    if selected == {"keep"}:
        return
    result = {field: current[field] for field in ("min_score", "log_drops") if field in current}
    if "reportedip" in selected:
        result["reportedip_file"] = current.get("reportedip_file", str(REPORTEDIP_FILE))
    if "spamhaus-drop" in selected:
        result["spamhaus_drop_file"] = current.get("spamhaus_drop_file", str(SPAMHAUS_DROP_FILE))
    if "crowdsec" in selected:
        result["crowdsec_file"] = current.get("crowdsec_file", str(CROWDSEC_FILE))
    if "abuseipdb" in selected:
        result["file"] = str(ABUSEIPDB_FILE)
    if "custom" in selected:
        previous = current.get("file", str(FEED_DIR / "reputation.csv"))
        result["file"] = ask("Absolute path to the local reputation CSV", lambda value: str(absolute(value)), previous)
    if result.keys() - {"min_score", "log_drops"}:
        raw["reputation"] = result
    else:
        raw.pop("reputation", None)


def print_feed_setup(config, output):
    timers = []
    config_arg = shlex.quote(str(output.resolve()))
    for provider, path in (("reportedip", config.reportedip), ("spamhaus-drop", config.spamhaus_drop)):
        if not path:
            continue
        timers.append(f"mojatinysec-reputation-update@{provider}.timer")
        if setup_file_status(path) is False:
            print(f"Seed {provider}: sudo mojatinysec -c {config_arg} update-reputation {provider}")
    if config.crowdsec:
        timers.append("mojatinysec-crowdsec-update.timer")
        if setup_file_status(config.crowdsec) is False:
            print("For CrowdSec, save the Raw IP List credentials locally in /etc/mojatinysec/crowdsec.json with mode 0600.")
            print(f"Seed CrowdSec: sudo mojatinysec -c {config_arg} update-reputation crowdsec")
    if config.reputation == ABUSEIPDB_FILE:
        timers.append("mojatinysec-abuseipdb-update.timer")
        if setup_file_status(ABUSEIPDB_FILE) is False:
            print("For AbuseIPDB, store the key locally in /etc/mojatinysec/abuseipdb.key with mode 0600.")
            print(f"Seed AbuseIPDB: sudo mojatinysec-update-abuseipdb -c {config_arg}")
    if timers:
        print("For daily updates after adoption, run sudo systemctl enable --now " + " ".join(timers))


def setup(config_path, output, inventory_only, docker_socket, proposal=False, publish_lock=False):
    groups, interfaces, defaults, containers, errors = discover(docker_socket)
    suggested = suggested_ports(groups)
    if inventory_only:
        print(json.dumps({
            "listeners": [
                {"protocol": proto, "port": port, "suggested": (proto, port) in suggested,
                 "bindings": [vars(row) for row in rows]}
                for (proto, port), rows in groups.items()
            ],
            "interfaces": interfaces, "default_routes": sorted(defaults),
            "containers": containers, "discovery_errors": errors,
        }, indent=2))
        return 0

    if not sys.stdin.isatty():
        raise ValueError("setup needs a terminal. Use setup --inventory for read-only JSON output.")
    installed = Config(config_path) if config_path.exists() else Config(raw={})
    proposal = proposal or installed.mode == "enforce"
    output = output or (config_path.with_name("proposed.json") if proposal else config_path)
    if proposal and output.resolve() == config_path.resolve():
        raise ValueError("write an enforcement proposal to a separate file using --output")
    original_output = Config(output).raw if output.exists() else None
    previous = Config(raw=original_output) if original_output is not None else installed
    raw = previous.raw.copy()
    configured = {(proto, port) for proto, ports in previous.ports.items() for port in ports}
    dedicated = {(proto, port): name for name, policy in previous.port_policies.items()
                 for proto, ports in policy.ports.items() for port in ports}
    choices = sorted(groups.keys() | configured | dedicated.keys())
    print("MojaTinySec setup")
    for name, detail in errors.items():
        print(f"  {name}: {detail}")
    for container in containers:
        if container["mode"] == "host":
            print(f"  {container['name']} uses host networking. Look for its ports under host listeners.")
        elif not any(row.owner == container["name"].lstrip("/") for rows in groups.values() for row in rows):
            print(f"  {container['name']} has no discovered TCP or UDP host-port mapping.")
    print("\nHost ports")
    for index, key in enumerate(choices, 1):
        rows = groups.get(key, ())
        labels = []
        if key in suggested:
            labels.append("web candidate")
        if key in configured:
            labels.append("configured")
        if key in dedicated:
            labels.append(f"port policy {dedicated[key]}")
        if any(row.management for row in rows):
            labels.append("SSH or management")
        if rows and all(row.loopback for row in rows):
            labels.append("loopback only")
        details = "; ".join(row.describe() for row in rows) or "no listener discovered"
        if labels:
            details += " (" + ", ".join(labels) + ")"
        print(f"  {index:2}. {key[1]}/{key[0]}  {details}")
    default_ports = " ".join(str(index) for index, key in enumerate(choices, 1) if key in configured)
    if not default_ports:
        scope_has_ports = bool(previous.raw.get("scope", {}).keys() & {"tcp", "udp"})
        default_ports = "none" if scope_has_ports else "web"
    selected = ask("Ports to protect (numbers, tcp:PORT, web, or none)",
                   lambda value: port_selection(value, choices, suggested), default_ports)
    for key in sorted(selected):
        management = any(row.management for row in groups.get(key, ())) or key[1] == 22
        if management and not ask(f"Include management port {key[1]}/{key[0]}? (y/n)", yes_no, "n"):
            selected.remove(key)
    choices = sorted(set(interfaces) | set(previous.interfaces))
    print("\nIngress interfaces")
    for index, name in enumerate(choices, 1):
        details = ", ".join(interfaces.get(name, ())) or "no global address discovered"
        print(f"  {index:2}. {name}  {details}" + (" (default route)" if name in defaults else ""))
    default_interfaces = (previous.interfaces if "interfaces" in previous.raw.get("scope", {})
                          else sorted(defaults & interfaces.keys()))
    picked = " ".join(str(choices.index(name) + 1) for name in default_interfaces if name in choices) or "none"
    selected_interfaces = ask("Ingress interfaces (numbers, interface names, or none)",
                              lambda value: interface_selection(value, choices), picked)
    scope = raw.get("scope", {}).copy()
    destinations = ask("Destination IPs (space separated, or all)", destination_selection,
                       " ".join(scope.get("destinations", [])) or "all")
    scope.update(interfaces=sorted(selected_interfaces),
                 **{proto: sorted(port for protocol, port in selected if protocol == proto) for proto in ("tcp", "udp")})
    if destinations or "destinations" in scope:
        scope["destinations"] = destinations
    raw.update(mode="enforce" if proposal else "observe", scope=scope, sources=setup_sources(raw))
    if publish_lock:
        raw["publish_lock"] = {**raw.get("publish_lock", {}), "enabled": True}
    setup_reputation(raw)
    config = Config(raw=raw)
    print("\nResulting scope")
    print(json.dumps(scope_report(config), indent=2))
    print("Each selected port applies across the chosen interfaces and destination addresses.")
    if config.publish_lock:
        print("Publish Lock covers forwarded Docker bridge DNAT. Check userspace proxy and routed paths separately.")
    if original_output == raw:
        print(f"Configuration is unchanged at {output}.")
        print_feed_setup(config, output)
        return 0
    if not ask(f"Save {config.mode} configuration to {output}? (y/n)", yes_no, "n"):
        print("Configuration unchanged.")
        return 0
    if (Config(output).raw if output.exists() else None) != original_output:
        raise ValueError(f"{output} changed during setup. Run setup again to review the current file.")
    atomic_json(output, raw, mode=0o640)
    print(f"Saved {output}. The running service and firewall were not changed.")
    print_feed_setup(config, output)
    if config.mode == "enforce":
        print(f"Review with mojatinysec preview {output}, then use trial when ready.")
    else:
        print(f"Check log access and interfaces with mojatinysec -c {output} doctor.")
    return 0


def yes_no(value):
    return choice(value.lower(), "y", "n") == "y"


def fleet_join(config_path, args):
    config = Config(config_path)
    node_path = config_path.with_name("fleet-node.json")
    if config.fleet_credentials:
        raise ValueError("a Fleet Guard probe is already configured")
    proposed = dict(config.raw, fleet={"credentials": str(node_path), "mode": "observe",
                                       "rules": sorted(set(args.rule)), "reportedip": args.reportedip})
    Config(raw=proposed)
    if not args.invite_file and not sys.stdin.isatty():
        raise ValueError("run fleet join in a terminal or use --invite-file with a mode 0600 file")
    code = (common.read_secret(args.invite_file).decode("ascii") if args.invite_file else getpass("Fleet invitation: ")).strip()
    url, invitation = probe_module().decode_invite(code)
    if args.coordinator and url != probe_module().hub_url(args.coordinator):
        raise ValueError("the invitation does not match the expected Fleet Guard coordinator")
    bind = probe_module().hash_token(invitation)
    lock_path = node_path.with_name(".fleet-join.lock")
    with os.fdopen(os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if Config(config_path).raw != config.raw:
            raise ValueError("the policy changed during Fleet Guard enrollment")
        try:
            node = json.loads(common.read_secret(node_path))
        except FileNotFoundError:
            node = {"url": url, "token": secrets.token_urlsafe(32), "pending": bind}
            if getattr(args, "pq", None):
                node["pq"] = str(args.pq)
            atomic_json(node_path, node)
        if not isinstance(node, dict) or node.get("pending") != bind or node.get("url") != url:
            raise ValueError("existing Fleet Guard credentials belong to a different enrollment")
        secret = probe_module().token(node["token"])
        if node.get("pq") != (str(args.pq) if getattr(args, "pq", None) else None):
            raise ValueError("the PQ profile must match the pending enrollment")
        request = probe_module().request
        payload = {"invite": invitation, "token": secret}
        joined = (request(url, "/v1/join", payload, probe_module().credential(invitation, node))
                  if "pq" in node else request(url, "/v1/join", payload))
        label = probe_module().name(joined["probe"])
        if Config(config_path).raw != config.raw:
            raise ValueError("the policy changed during enrollment; use the same invitation to retry")
        atomic_json(config_path, proposed, mode=0o640)
        atomic_json(node_path, {k: node[k] for k in ("url", "token", "pq") if k in node})
    print(f"Joined Fleet Guard as {label} in observation mode. Run doctor and restart MojaTinySec.")
    return 0


def refresh_fleet_feed(path, audit):
    if current_thread() is not main_thread():
        # Signal deadlines belong to the main thread. Isolate a background refresh from Fleet requests.
        try:
            subprocess.run([sys.executable, "-E", "-s", __file__, "fleet", "--state", str(path), "refresh-reportedip"],
                           check=True, timeout=175, stdin=subprocess.DEVNULL)
        except subprocess.SubprocessError as error:
            raise OSError("Fleet feed refresh failed or timed out") from error
        return
    config = Config(raw={"reputation": {"reportedip_file": str(path.with_name(probe_module().REPORTEDIP_NAME))}})
    if os.geteuid() == 0:
        state = path.parent.stat()
        owner = (state.st_uid, state.st_gid)
    else:
        owner = (-1, -1)
    update_reputation(config, "reportedip", audit, owner=owner)


def fleet_feed_worker(path, audit):
    snapshot = path.with_name(probe_module().REPORTEDIP_NAME)
    while True:
        try:
            now = int(time.time()) // 86400
            if not os.access(snapshot, os.R_OK) or int(snapshot.stat().st_mtime) // 86400 < now:
                refresh_fleet_feed(path, audit)
        except (OSError, ValueError, KeyError, csv.Error) as error:
            audit.emit("fleet_reportedip_update_failed", 4, detail=error_text(error))
        time.sleep(3600)


def fleet_audit_settings(state, path=None):
    if path is None and state.name == "audit.json":
        return {}
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    systemd_credential = bool(directory and path is not None and path.parent == Path(directory))
    try:
        raw = json.loads(common.read_secret(path or state.with_name("audit.json"), systemd_credential=systemd_credential))
    except FileNotFoundError:
        if path is not None:
            raise
        return {}
    log = settings(raw, "graylog").get("graylog", {})
    if isinstance(log, dict):
        for field in ("ca_file", "client_cert", "client_key"):
            value = log.get(field)
            if isinstance(value, str) and value.startswith("credential:"):
                name = value.removeprefix("credential:")
                if not directory or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
                    raise ValueError("Graylog requires a valid systemd credential name and directory")
                log[field] = str(absolute(directory) / name)
    return graylog_settings(log)


def fleet_audit(args):
    try:
        graylog = fleet_audit_settings(args.state, args.audit_config)
    except (OSError, ValueError, KeyError, RecursionError):
        if args.fleet_action == "audit-test":
            raise ValueError("invalid Fleet Guard audit configuration") from None
        audit = Audit({}, component="fleet_coordinator")
        audit.emit("fleet_audit_config_invalid", 3)
        return audit
    return Audit(graylog, component="fleet_coordinator")


def audit_test(audit, verification_id):
    if not audit.graylog:
        raise ValueError("Graylog forwarding is not configured")
    audit.emit("graylog_test", verification_id=verification_id)
    audit.close(timeout=7)
    if not audit.sent:
        audit.local("graylog_test_send_failed", 3, {"verification_id": verification_id})
        return 1
    return 0


def audit_test_argument(commands):
    command = commands.add_parser("audit-test", help="send a verification marker to the configured Graylog input")
    command.add_argument("verification_id", type=lambda value: strings([value], IDENTIFIER)[0])


def watchdog_approval_worker(state, path, audit, stopped):
    queued = None
    warning_at = 0
    while not stopped.is_set():
        try:
            action = watchdog_response.read_approval(path)
            now = int(time.time())
            if action["id"] != queued and action["issued_at"] <= now < action["expires_at"]:
                outcome = coordinator_module().schedule_watchdog_action(state, action, now)
                queued = action["id"]
                audit.emit("fleet_watchdog_scheduled", state=outcome, **{key: action[key] for key in
                           ("id", "probe", "target", "revision", "evidence", "expires_at")})
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError, sqlite3.Error) as error:
            if time.monotonic() >= warning_at:
                warning_at = time.monotonic() + 60
                audit.emit("fleet_watchdog_approval_unavailable", 4, detail=error_text(error))
        stopped.wait(common.SYNC_INTERVAL)


def fleet_command(args, audit):
    state = args.state
    if args.fleet_action == "watchdog-export":
        coordinator_module().export_exposure_view(state, args.output)
        return 0
    if args.fleet_action == "watchdog-schedule":
        action = watchdog_response.read_approval(args.file)
        outcome = coordinator_module().schedule_watchdog_action(state, action, int(time.time()))
        audit.emit("fleet_watchdog_scheduled", state=outcome, **{key: action[key] for key in
                   ("id", "probe", "target", "revision", "evidence", "expires_at")})
        return 0
    if args.fleet_action in ("watchdog-action-status", "watchdog-withdraw"):
        withdraw = args.id if args.fleet_action == "watchdog-withdraw" else None
        outcome = coordinator_module().watchdog_action_status(state, int(time.time()), withdraw=withdraw,
                                                             probe=getattr(args, "probe", None))
        if withdraw is not None:
            audit.emit("fleet_watchdog_withdrawn", **outcome)
        else:
            print(json.dumps(outcome, indent=2))
        return 0
    if args.fleet_action == "join":
        return fleet_join(Path(args.config).absolute(), args)
    if args.fleet_action == "vote-keygen":
        print(common.generate_vote_key(args.key_file))
        return 0
    if args.fleet_action == "init":
        if args.dashboard_auth == "authelia" and args.output_file is not None:
            raise ValueError("--output-file for fleet init requires basic dashboard authentication")
        state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with common.new_secret_output(args.output_file) as save:
            password = coordinator_module().initialize(state, args.url, args.quorum, args.window, args.duration, save_credential=save)
        if args.dashboard_auth == "authelia":
            print("Fleet Guard initialized. Sign in to the dashboard through Authelia.")
        elif args.output_file is not None:
            print(f"Dashboard password for admin saved to {args.output_file}")
        else:
            print("Dashboard username: admin")
            print(f"Dashboard password: {password}")
    elif args.fleet_action == "serve":
        reportedip = args.reportedip or os.environ.get("FLEET_REPORTEDIP") == "1"
        export_stop = ThreadEvent()

        def ready():
            if reportedip and not os.getenv("FLEET_INTEGRATION_ADMINS"):
                Thread(target=fleet_feed_worker, args=(state, audit), name="fleet-reportedip", daemon=True).start()
            if args.watchdog_view:
                Thread(target=coordinator_module().exposure_view_worker, args=(state, args.watchdog_view, audit, export_stop, bool(args.watchdog_approval)),
                       name="fleet-watchdog-view", daemon=True).start()
            if args.watchdog_approval:
                Thread(target=watchdog_approval_worker, args=(state, args.watchdog_approval, audit, export_stop),
                       name="fleet-watchdog-approval", daemon=True).start()

        def terminate(_signum, _frame):
            raise SystemExit(0)

        on_ready = ready if reportedip or args.watchdog_view or args.watchdog_approval else None
        previous_handler = signal.signal(signal.SIGTERM, terminate)
        try:
            coordinator_module().serve(state, args.bind, args.port, args.tls_cert, args.tls_key, on_ready,
                        dashboard_auth=args.dashboard_auth, emit=audit.emit, trusted_edge_peer=args.trusted_edge_peer,
                        runtime={"audit": Audit, "reportedip": reportedip, "refresh": refresh_fleet_feed})
        finally:
            export_stop.set()
            signal.signal(signal.SIGTERM, previous_handler)
    elif args.fleet_action == "audit-test":
        return audit_test(audit, args.verification_id)
    elif args.fleet_action == "invite":
        with common.new_secret_output(args.output_file) as save:
            invite = coordinator_module().create_invite(state, args.name, observer=args.observer, save_credential=save)
        audit.emit("fleet_invite_created", probe=args.name, lifetime=probe_module().INVITE_LIFETIME)
        if args.output_file is not None:
            print(f"Fleet invitation saved to {args.output_file}")
        else:
            print(invite)
    elif args.fleet_action == "vote-permission":
        allowed = args.permission == "allow"
        withdrawn = coordinator_module().set_vote_permission(state, args.name, allowed)
        audit.emit("fleet_vote_permission_changed", probe=args.name, allowed=allowed, quarantines_removed=withdrawn)
    elif args.fleet_action == "revoke":
        withdrawn = coordinator_module().revoke(state, args.name)
        audit.emit("fleet_probe_revoked", probe=args.name, quarantines_removed=withdrawn)
    elif args.fleet_action == "release":
        removed = coordinator_module().release(state, args.ip)
        audit.emit("fleet_quarantine_released", ip=args.ip, removed=removed)
    elif args.fleet_action == "refresh-reportedip":
        with coordinator_module().database(state) as db:
            db.execute("SELECT url FROM metadata").fetchone()
        refresh_fleet_feed(state, audit)
    return 0


def fleet_arguments(commands):
    summary = {"standalone": "requires --profile probe or coordinator", "probe": "enroll this probe",
               "coordinator": "coordinate private security probes"}[common.PROFILE]
    command = commands.add_parser("fleet", help=summary, description=summary)
    command.add_argument("--version", action="version", version=f"MojaTinySec {common.VERSION}")
    command.add_argument("--state", type=absolute, default=common.STATE, help="coordinator database")
    command.add_argument("--audit-config", type=absolute, help="private audit JSON (default: audit.json beside the database)")
    actions = command.add_subparsers(dest="fleet_action", required=True)
    actions.add_parser("vote-keygen", help="create a private vote key and print its public key").add_argument(
        "key_file", type=absolute)
    join = actions.add_parser("join", help="enroll this probe in observation mode")
    join.add_argument("--rule", action="append", default=[], help="name an existing rule allowed to produce fleet signals")
    join.add_argument("--reportedip", action="store_true", help="consume the coordinator's public ReportedIP snapshot")
    join.add_argument("--invite-file", type=absolute, help="read the invitation from a private file")
    join.add_argument("--pq", type=absolute, help="require hybrid TLS and pinned ML-DSA-65 for enrollment and sync")
    join.add_argument("--coordinator", help="check the invitation against this HTTPS origin before joining")
    if common.PROFILE != "coordinator":
        actions.add_parser("serve", help="requires --profile coordinator")
        return
    audit_test_argument(actions)
    exporter = actions.add_parser("watchdog-export", help="export a redacted read-only Fleet view")
    exporter.add_argument("--output", type=absolute, required=True, help="output path in a private operator directory")
    schedule = actions.add_parser("watchdog-schedule", help="queue one signed temporary hold for an enrolled probe")
    schedule.add_argument("--file", type=absolute, required=True, help="private file from watchdog-sign")
    status = actions.add_parser("watchdog-action-status", help="show the latest watchdog request and the probe's receipt")
    status.add_argument("--probe", help="filter by enrolled name")
    actions.add_parser("watchdog-withdraw", help="stop delivery of one queued watchdog request").add_argument("id")
    initialize = actions.add_parser("init", help="initialize a coordinator and generate its dashboard password")
    initialize.add_argument("--url", default=os.environ.get("FLEET_PUBLIC_URL"),
                            help="public HTTPS URL using the certificate FQDN")
    initialize.add_argument("--quorum", type=int, default=2)
    initialize.add_argument("--window", type=int, default=600, help="confirmation window in seconds")
    initialize.add_argument("--duration", type=int, default=900, help="quarantine duration in seconds")
    serve = actions.add_parser("serve", help="start the coordinator and dashboard")
    serve.add_argument("--bind", default="127.0.0.1", help="local IP address to listen on")
    serve.add_argument("--port", type=lambda value: integer(int(value), 1, 65535), default=8878)
    serve.add_argument("--tls-cert", type=absolute, help="certificate chain in PEM format")
    serve.add_argument("--tls-key", type=absolute, help="certificate private key in PEM format")
    serve.add_argument("--reportedip", action="store_true", help="refresh the public ReportedIP snapshot daily")
    serve.add_argument("--watchdog-view", type=absolute, default=os.environ.get("FLEET_WATCHDOG_VIEW"), help="optionally refresh a redacted local MCP view")
    serve.add_argument("--watchdog-approval", type=absolute, help="optionally ingest a signed approval from a local file")
    serve.add_argument("--trusted-edge-peer", action="store_true",
                       help="use the source address overwritten by the trusted loopback Authelia gateway")
    for command in (initialize, serve):
        command.add_argument("--dashboard-auth", choices=("basic", "authelia"),
                             default=os.environ.get("FLEET_DASHBOARD_AUTH", "basic"),
                             help="built-in Basic authentication or the private Authelia gateway")
    invite = actions.add_parser("invite", help="generate a one-use invitation")
    invite.add_argument("name")
    invite.add_argument("--observer", action="store_true", help="enroll a probe without Fleet voting permission")
    for action, credential in ((initialize, "Basic dashboard password"), (invite, "invitation")):
        action.add_argument("--output-file", type=absolute, help=f"write the {credential} to a new mode 0600 file")
    votes = actions.add_parser("vote-permission", help="allow or deny an enrolled probe's Fleet votes")
    votes.add_argument("name")
    votes.add_argument("permission", choices=("allow", "deny"))
    actions.add_parser("revoke", help="revoke a probe").add_argument("name")
    actions.add_parser("release", help="release a quarantined IP across the fleet").add_argument("ip")
    actions.add_parser("refresh-reportedip", help="download the public ReportedIP snapshot for fleet probes")


def http_guard_arguments(commands):
    command = commands.add_parser("http-guard", help="review and apply a temporary HTTP request guard")
    actions = command.add_subparsers(dest="guard_action", required=True)
    preview = actions.add_parser("preview", help="count matching requests in recent access logs")
    preview.add_argument("policy", type=Path)
    preview.add_argument("--source", action="append", default=[], help="select a configured log source")
    preview.add_argument("--minutes", type=int, default=60)
    for action, help_text in (("init", "create the inactive proxy include"), ("status", "inspect the proxy include"),
                              ("apply", "validate and reload with an approved guard"),
                              ("rollback", "validate and reload without the guard")):
        parser = actions.add_parser(action, help=help_text)
        parser.add_argument("target", type=Path)
        if action == "apply":
            parser.add_argument("policy", type=Path)


def http_guard_preview(config, guard, sources, minutes):
    selected = [source for source in config.sources if not sources or source.name in sources]
    if not selected or set(sources) - {source.name for source in selected}:
        raise ValueError("select at least one configured HTTP access log source")
    report = {}
    now = time.time()
    budget = min(4 << 20, (32 << 20) // len(selected))
    for source in selected:
        try:
            events, summary = preview_log(source, now, minutes, budget)
            statuses = Counter(event.status for event in events if guard.matches(event.host, event.method, event.path))
            report[source.name] = {**summary, "matches": sum(statuses.values()), "matched_statuses": dict(sorted(statuses.items()))}
        except (OSError, ValueError) as error:
            report[source.name] = {"error": error_text(error)}
    return {"guard": guard.id, "host": guard.host, "method": guard.method, "path": guard.path,
            "window_minutes": minutes, "sources": report}


def write_guard_file(path, content):
    with atomic_writer(path, 0o644) as file:
        file.write(content)


@contextmanager
def http_guard_reload_lock(proxy):
    uid = os.geteuid()
    runtime = Path(f"/run/user/{uid}")
    directory = Path("/run/mojatinysec-http") if not uid else (
        runtime if runtime.is_dir() else Path.home()) / ".mojatinysec-http"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError("HTTP guard reload lock directory must be private and operator-owned")
    path = directory / f"{proxy}.lock"
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "w") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            raise ValueError("HTTP guard reload lock must be a private operator-owned file")
        # A proxy can reload includes for several virtual hosts in one operation.
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def reload_http_guard(target, previous, content, audit):
    def check_include(expected, *, allow_previous=False):
        try:
            observed = http_guard.read_file(target.snippet)
        except (OSError, ValueError) as error:
            observed = None
            detail = error_text(error)
        else:
            detail = "include contents differ"
        if observed == expected:
            return True
        if allow_previous and observed == previous:
            return False
        audit.emit("http_guard_include_changed", 3, proxy=target.proxy, host=target.host, detail=detail)
        raise ValueError("guard include changed during update; inspect the file and verify the running proxy")

    check_include(previous)
    write_completed = False
    reload_started = False
    try:
        write_guard_file(target.snippet, content)
        write_completed = True
        local_command(*target.check)
        check_include(content)
        reload_started = True
        local_command(*target.reload)
        check_include(content)
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        if not check_include(content, allow_previous=not write_completed):
            raise
        write_guard_file(target.snippet, previous)
        if reload_started:
            try:
                local_command(*target.check)
                check_include(previous)
                local_command(*target.reload)
                check_include(previous)
            except (OSError, subprocess.SubprocessError) as error:
                audit.emit("http_guard_restore_reload_failed", 3, proxy=target.proxy, host=target.host,
                           detail=error_text(error))
                raise ValueError("guard include restored on disk; verify the running proxy and reload it") from error
        audit.emit("http_guard_include_restored", 4, proxy=target.proxy, host=target.host)
        raise


def http_guard_command(args, audit):
    guard = None
    if args.guard_action in ("preview", "apply"):
        guard = http_guard.Guard.parse(json.loads(http_guard.read_file(args.policy)))
    if args.guard_action == "preview":
        print(json.dumps(http_guard_preview(Config(args.config), guard, args.source,
                                           integer(args.minutes, 1, 1440)), indent=2))
        return 0
    target = http_guard.Target.load(args.target)
    lock_path = target.directory / ".http-guard.lock"
    reload_lock = http_guard_reload_lock(target.proxy) if args.guard_action != "status" else nullcontext()
    with reload_lock, os.fdopen(os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.guard_action == "init" and not target.snippet.exists():
            content, _ = http_guard.render(None, target.proxy)
            write_guard_file(target.snippet, content)
        previous = http_guard.read_file(target.snippet)
        current = http_guard.snippet_report(previous)
        if current and (current[0]["host"], current[0]["proxy"]) != (target.host, target.proxy):
            raise ValueError("the existing guard include belongs to a different target")
        if args.guard_action in ("status", "init"):
            state = "inactive"
            if current:
                state = "expired" if http_guard.expiry_epoch(current[0]["expires_at"]) <= time.time() else "configured"
            print(json.dumps({"proxy": target.proxy, "host": target.host, "snippet": str(target.snippet),
                              "state": state, "configured": current}, indent=2))
            return 0
        if guard:
            remaining = http_guard.expiry_epoch(guard.expires_at) - time.time()
            if guard.host != target.host or not 0 < remaining <= http_guard.MAX_LIFETIME:
                raise ValueError("guard must match the target hostname and expire within the next 24 hours")
        content, assets = http_guard.render(guard, target.proxy, target.proxy_directory)
        for name, script in assets.items():
            path = target.directory / name
            if not path.exists():
                write_guard_file(path, script)
            elif http_guard.read_file(path) != script:
                raise ValueError(f"generated guard asset differs from the existing {name}")

        def terminate(_signum, _frame):
            raise KeyboardInterrupt

        previous_handler = signal.signal(signal.SIGTERM, terminate)
        try:
            reload_http_guard(target, previous, content, audit)
        finally:
            signal.signal(signal.SIGTERM, previous_handler)
        audit.emit("http_guard_reloaded", proxy=target.proxy, host=target.host,
                   configured=http_guard.snippet_report(content))
    return 0


def ssh_trial_request(destination, *arguments, timeout):
    command = shlex.join(("/usr/local/sbin/mojatinysec", *arguments))
    remote = f'if [ "$(id -u)" = 0 ]; then exec {command}; else exec sudo -n {command}; fi'
    # Open a fresh authenticated transport even when the operator uses SSH multiplexing.
    result = subprocess.run(["ssh", "-T", "-S", "none", "-o", "ControlMaster=no", "-o", "BatchMode=yes",
                             "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5",
                             "-o", "ClearAllForwardings=yes", "--", destination, remote],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[:600]
        raise OSError(detail or f"SSH exited with status {result.returncode}")
    try:
        reply = json.loads(result.stdout)
    except ValueError:
        raise ValueError("expected a JSON reply from the remote MojaTinySec command") from None
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise ValueError("remote MojaTinySec did not acknowledge the command")
    return reply


def ssh_policy_trial(args):
    seconds = integer(args.seconds, 10, 3600)
    if not args.yes and not sys.stdin.isatty():
        raise ValueError("run ssh-trial in a terminal or use --yes to authorize confirmation before starting")
    try:
        result = ssh_trial_request(args.destination, "trial", "--guard-ssh", "--seconds", str(seconds),
                                   str(args.candidate), timeout=85)
        trial_id = result.get("trial_id")
        if not isinstance(trial_id, str) or not re.fullmatch(r"[a-f0-9]{32}", trial_id):
            raise ValueError("remote service did not return a guarded trial ID")
        deadline = datetime.fromtimestamp(result["trial_expires_at"], timezone.utc)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, subprocess.SubprocessError) as error:
        raise ValueError(f"Could not verify the SSH trial start. Any unconfirmed trial will roll back at expiry. "
                         f"{error_text(error)}") from None
    print(f"Trial active on {args.destination} until {deadline:%Y-%m-%d %H:%M:%S UTC}.", flush=True)
    if not args.yes and input("Keep this policy if a fresh SSH login succeeds? [y/N] ").strip().lower() not in ("y", "yes"):
        print("Trial left unconfirmed. The service will roll it back at expiry.")
        return 0
    try:
        result = ssh_trial_request(args.destination, "confirm", "--trial-id", trial_id, timeout=85)
        if result.get("event") != "trial_confirmed":
            raise ValueError("remote service did not acknowledge trial confirmation")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise ValueError(f"Could not verify confirmation over a fresh SSH connection. "
                         f"Check the target journal when access returns. An unconfirmed trial rolls back at expiry. "
                         f"{error_text(error)}") from None
    print(f"Policy confirmed on {args.destination} over a fresh SSH connection.")
    return 0


def openssl_field(output, pattern):
    match = re.search(pattern, output, re.MULTILINE | re.IGNORECASE)
    return match[1].strip() if match else None


def check_tls_endpoint(host, port, ca_file):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        hostname = host.rstrip(".").encode("idna").decode("ascii")
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if len(hostname) > 253 or not re.fullmatch(rf"{label}(?:\.{label})*", hostname, re.IGNORECASE):
            raise ValueError("use a hostname or IP address without a scheme, port, or path") from None
        endpoint = f"{hostname}:{port}"
        identity = ["-servername", hostname, "-verify_hostname", hostname]
    else:
        endpoint = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
        identity = ["-verify_ip", str(ip).split("%", 1)[0]]
    try:
        handshake = subprocess.run(["openssl", "s_client", "-connect", endpoint, *identity,
                                    "-verify_return_error", "-showcerts", "-no_ign_eof",
                                    *(["-CAfile", str(ca_file)] if ca_file else [])], stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, errors="replace", timeout=12,
                                   env={**os.environ, "LC_ALL": "C"}, check=False)
    except FileNotFoundError:
        raise ValueError("tls-check requires the OpenSSL command-line client") from None
    if handshake.returncode:
        detail = openssl_field(handshake.stderr, r"^verify error:(.+)$") or handshake.stderr.strip()[:400]
        raise ValueError(f"TLS handshake or certificate verification failed. {detail}")
    pem = re.search(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", handshake.stdout)
    if pem is None or openssl_field(handshake.stdout, r"^[ \t]*Verify return code:\s*(\d+)") != "0":
        raise ValueError("OpenSSL did not return a verified peer certificate")
    leaf = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-text"], input=pem[0] + "\n",
                          capture_output=True, text=True, errors="replace", check=True, timeout=5,
                          env={**os.environ, "LC_ALL": "C"}).stdout
    key = openssl_field(leaf, r"^\s*Public Key Algorithm:\s*(.+)$")
    curve = openssl_field(leaf, r"^\s*NIST CURVE:\s*(.+)$") or openssl_field(leaf, r"^\s*ASN1 OID:\s*(.+)$")
    if curve in ("prime256v1", "secp256r1"):
        curve = "P-256"
    expires = openssl_field(leaf, r"^notAfter=(.+)$")
    if not key or not expires:
        raise ValueError("OpenSSL did not report the leaf certificate key and expiry")
    expiry = ssl.cert_time_to_seconds(expires)
    version = (openssl_field(handshake.stdout, r"^[ \t]*Protocol\s*:\s*(TLSv[\d.]+)")
               or openssl_field(handshake.stdout, r"^New,\s*(TLSv[\d.]+)"))
    cipher = (openssl_field(handshake.stdout, r"^[ \t]*(?:Cipher|Ciphersuite)\s*:\s*([A-Za-z0-9_-]+)")
              or openssl_field(handshake.stdout, r"^New,.*?Cipher is ([A-Za-z0-9_-]+)"))
    group = openssl_field(handshake.stdout, r"^[ \t]*Negotiated TLS1\.3 group:\s*(\S+)")
    if group is None:
        group = openssl_field(handshake.stdout, r"^[ \t]*(?:Server|Peer) Temp Key:\s*(?:ECDH,\s*)?([^,\s]+)")
    if (group or "").upper() in {"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024"}:
        exchange = "hybrid"
    elif re.fullmatch(r"MLKEM(?:512|768|1024)", group or "", re.IGNORECASE):
        exchange = "post-quantum"
    elif (group or "").lower() in {"x25519", "x448", "prime256v1", "secp256r1", "secp384r1", "secp521r1", "dh"}:
        exchange = "classical"
    else:
        exchange = "unknown"
    key_type = key.lower()
    if key_type in {"id-ecpublickey", "rsaencryption", "rsassapss", "ed25519", "ed448", "dsaencryption"}:
        leaf_auth = "classical"
    elif re.match(r"(?:id-)?(?:ml-dsa|mldsa|slh-dsa|slhdsa)[-0-9]", key_type):
        leaf_auth = "post-quantum"
    else:
        leaf_auth = "unknown"
    guidance = []
    if exchange == "classical":
        guidance.append("For traffic that must stay confidential for years, consider a TLS 1.3 hybrid group at the proxy and retest from your actual clients.")
    if exchange == "unknown":
        guidance.append("This OpenSSL client could not classify the negotiated key exchange. Check from a client that reports the negotiated group.")
    if leaf_auth == "classical":
        label = curve or key
        guidance.append(f"The leaf key uses classical authentication ({label}). Post-quantum authentication depends on the entire certificate chain and client support.")
    days = max(0, int((expiry - time.time()) // 86400))
    if days < 30:
        guidance.append(f"The leaf certificate expires in {days} full days. Check renewal at the TLS endpoint.")
    return {"host": host, "port": port, "verified": True, "protocol": version, "cipher": cipher,
            "key_exchange": {"group": group, "kind": exchange},
            "certificate": {"public_key": key, "curve": curve, "authentication": leaf_auth,
                            "issuer_signature": openssl_field(leaf, r"^\s*Signature Algorithm:\s*(.+)$"),
                            "expires_at": datetime.fromtimestamp(expiry, timezone.utc).isoformat(),
                            "days_until_expiry": days}, "guidance": guidance}


def tls_check_command(args):
    try:
        report = check_tls_endpoint(args.host, integer(args.port, 1, 65535), args.ca_file)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        report = {"host": args.host, "port": args.port, "verified": False, "error": error_text(error)}
    if args.json:
        print(json.dumps(report, indent=2))
    elif report["verified"]:
        exchange, cert = report["key_exchange"], report["certificate"]
        print(f"Certificate verified for {args.host} on port {args.port}. Expires {cert['expires_at']}.")
        print(f"TLS key exchange  {report['protocol'] or 'unknown'} · {exchange['group'] or 'unknown'} ({exchange['kind']})")
        print(f"Leaf key  {cert['curve'] or cert['public_key']} ({cert['authentication']})")
        if report["cipher"]:
            print(f"Cipher suite  {report['cipher']}")
        if cert["issuer_signature"]:
            print(f"Leaf issuer signature  {cert['issuer_signature']}")
        for item in report["guidance"]:
            print(item)
    else:
        print(report["error"], file=sys.stderr)
    return int(not report["verified"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"MojaTinySec {common.VERSION}")
    parser.add_argument("--profile", action="version", version=common.PROFILE, help="show installed host profile")
    parser.add_argument("-c", "--config", default=str(CONFIG_PATH))
    commands = parser.add_subparsers(dest="command", required=True)
    fleet_arguments(commands)
    http_guard_arguments(commands)
    audit_test_argument(commands)
    peer = commands.add_parser("peer-blocks", help="reconcile the separately authorized Fleet peer firewall")
    peer.add_argument("--check", action="store_true", help="check the uplink, Fleet DNS and local exemptions without applying rules")
    check_cmd = commands.add_parser("check", help="validate configuration and local data")
    feed_check = commands.add_parser("check-feed", help="validate a proposed replacement for one configured feed")
    feed_check.add_argument("provider", choices=("geo", "local-csv", "reportedip", "spamhaus-drop", "crowdsec"))
    feed_check.add_argument("candidate", type=Path)
    feed_check.add_argument("--approve-large-change", action="store_true", help="approve a change beyond local update limits")
    feed_check.add_argument("--report", action="store_true", help="show the change and local allowlist overlap as JSON")
    feed_check.add_argument("--port-policy", help="check the GeoIP database for a named port policy")
    feed_check.add_argument("--dbip-target", type=Path, help=argparse.SUPPRESS)
    doctor_cmd = commands.add_parser("doctor", help="validate log access, interfaces and nftables without applying rules")
    for command in (check_cmd, doctor_cmd):
        command.add_argument("--firewall-only", action="store_true",
                             help="isolated firewall inputs only. Run engine --check as the worker for logs and Fleet keys")
    services_cmd = commands.add_parser("services", help="inspect VPS bindings, protection and selected TLS endpoints")
    services_cmd.add_argument("--tls", nargs=2, action="append", default=[], metavar=("HOST", "PORT"))
    services_cmd.add_argument("--ca-file", type=Path)
    services_cmd.add_argument("--docker-socket", type=absolute)
    services_cmd.add_argument("--publish", action="store_true", help="write the local report for an opted-in probe")
    tls_check = commands.add_parser("tls-check", help="verify a TLS certificate and report the negotiated key exchange")
    tls_check.add_argument("host", help="hostname or literal IP of the endpoint")
    tls_check.add_argument("--port", type=int, default=443)
    tls_check.add_argument("--ca-file", type=Path, help="use a custom PEM trust store")
    tls_check.add_argument("--json", action="store_true", help="print the endpoint report as JSON")
    update_cmd = commands.add_parser("update-reputation", help="download and validate a configured reputation feed")
    update_cmd.add_argument("provider", choices=("reportedip", "spamhaus-drop", "crowdsec"))
    update_cmd.add_argument("--if-configured", action="store_true", help="skip a feed absent from the configuration")
    update_cmd.add_argument("--credentials-file", type=absolute, help="use a protected CrowdSec credentials file")
    update_cmd.add_argument("--approve-large-change", action="store_true", help="publish a reviewed feed change beyond local update limits")
    commands.add_parser("ruleset", help="print the generated nftables transaction")
    run_cmd = commands.add_parser("run", help="start the service")
    run_cmd.add_argument("--engine-user", help="delegate log processing and Fleet to this unprivileged system user")
    engine_cmd = commands.add_parser("engine", help="run the unprivileged policy engine")
    engine_cmd.add_argument("--check", action="store_true", help="verify access to the active policy inputs")
    status_cmd = commands.add_parser("status", help="show live firewall counters and log source health")
    status_formats = status_cmd.add_mutually_exclusive_group()
    status_formats.add_argument("--full", action="store_true", help="dump the full nftables table")
    status_formats.add_argument("--json", action="store_true", help="emit status as JSON")
    commands.add_parser("clear", help="remove the ingress table, saved bans and cached Fleet leases after stopping the service")
    unban = commands.add_parser("unban", help="remove a temporary ban")
    unban.add_argument("ip")
    unban.add_argument("--trial", action="store_true", help="remove a ban generated during a trial")
    replay_cmd = commands.add_parser("replay", help="simulate rules from chronological access logs on stdin")
    replay_cmd.add_argument("source")
    explain_cmd = commands.add_parser("explain", help="show kernel decisions, scope and audit for one IP")
    explain_cmd.add_argument("ip")
    explain_cmd.add_argument("--port", type=int, help="evaluate the selected destination port")
    explain_cmd.add_argument("--protocol", choices=("tcp", "udp"), default="tcp")
    preview_cmd = commands.add_parser("preview", help="compare a proposed policy against recent access logs")
    preview_cmd.add_argument("candidate")
    preview_cmd.add_argument("--minutes", type=int, default=60)
    preview_cmd.add_argument("--limit", type=int, default=25)
    trial_cmd = commands.add_parser("trial", help="temporarily apply an enforcement policy")
    trial_cmd.add_argument("candidate")
    trial_cmd.add_argument("--seconds", type=int, default=300)
    trial_cmd.add_argument("--guard-ssh", action="store_true", help=argparse.SUPPRESS)
    confirm_cmd = commands.add_parser("confirm", help="persist the active trial policy")
    confirm_cmd.add_argument("--trial-id", help=argparse.SUPPRESS)
    ssh_trial = commands.add_parser("ssh-trial", help="confirm a trial only over a fresh authenticated SSH connection")
    ssh_trial.add_argument("destination", help="SSH host or alias from the management machine")
    ssh_trial.add_argument("candidate", type=absolute, help="absolute candidate path on the remote host")
    ssh_trial.add_argument("--seconds", type=int, default=120, help="trial duration in seconds (default: 120)")
    ssh_trial.add_argument("--yes", action="store_true", help="confirm automatically if the new SSH connection succeeds")
    commands.add_parser("rollback", help="end an active trial immediately")
    commands.add_parser("recover-trial", help="restore an interrupted trial after the service stops")
    setup_cmd = commands.add_parser("setup", help="discover listeners and build a configuration interactively")
    setup_cmd.add_argument("--inventory", action="store_true", help="print the local inventory as JSON")
    setup_cmd.add_argument("--proposal", action="store_true", help="prepare an enforce candidate for trial")
    setup_cmd.add_argument("--publish-lock", action="store_true", help="turn selected ports into a Docker DNAT allowlist")
    setup_cmd.add_argument("--output", type=Path, help="write the proposed JSON to this path")
    setup_cmd.add_argument("--docker-socket", type=absolute, default=Path("/var/run/docker.sock"),
                           help="local Docker Unix socket")
    publications_cmd = commands.add_parser("publications", help="compare Docker mappings with the configured allowlist")
    publications_cmd.add_argument("--docker-socket", type=absolute, default=Path("/var/run/docker.sock"),
                                  help="local Docker Unix socket")
    if common.PROFILE == "coordinator":
        mcp_cmd = commands.add_parser("watchdog-mcp", help="serve a read-only Fleet exposure view over MCP stdio")
        mcp_cmd.add_argument("--view", type=absolute, required=True, help="redacted view produced by fleet watchdog-export")
        mcp_cmd.add_argument("--egress-dir", type=absolute, help="optional read-only Inspector snapshots")
        shadow_cmd = commands.add_parser("watchdog-shadow", help="review changed Fleet exposure evidence in Shadow")
        shadow_cmd.add_argument("--view", type=absolute, required=True, help="redacted view produced by Fleet")
        shadow_cmd.add_argument("--state", type=absolute, required=True, help="private state file for review receipts")
        shadow_cmd.add_argument("--model-socket", type=absolute, help="optional local model backend socket")
    response_cmd = commands.add_parser("watchdog-preview", help="preview a named temporary response against local policy")
    response_cmd.add_argument("target", help="one target approved in watchdog_response")
    response_cmd.add_argument("--seconds", type=int, default=60, help="preview duration in seconds")
    response_cmd.add_argument("--kernel-check", action="store_true", help="ask nftables to validate without applying")
    hold_cmd = commands.add_parser("watchdog-hold", help="request an approved temporary local ingress hold")
    ban_ip_cmd = commands.add_parser("watchdog-ban-ip", help="temporarily block one public source for an approved ingress")
    for action_command in (hold_cmd, ban_ip_cmd):
        action_command.add_argument("target", help="one target approved in watchdog_response")
        action_command.add_argument("--revision", required=True, help="response policy revision returned by preview")
        action_command.add_argument("--seconds", type=int, default=60, help="requested duration in seconds")
        action_command.add_argument("--id", default=None, help="optional retry ID for the same response")
    ban_ip_cmd.add_argument("source_ip", help="single public IPv4 or IPv6 source")
    cancel_hold = commands.add_parser("watchdog-cancel", help="remove one locally tracked watchdog hold")
    cancel_hold.add_argument("id", help="the request ID returned with the hold")
    commands.add_parser("watchdog-status", help="report the last local hold and its verified status")
    commands.add_parser("watchdog-keygen", help="create a dedicated offline action-signing key").add_argument(
        "key_file", type=absolute)
    sign_action = commands.add_parser("watchdog-sign", help="approve a short-lived Fleet hold with an offline key")
    sign_action.add_argument("--key", type=absolute, required=True)
    sign_action.add_argument("--probe", required=True, help="one enrolled probe name")
    sign_action.add_argument("--target", required=True, help="one response target approved locally on that probe")
    sign_action.add_argument("--revision", required=True, help="response policy revision returned by probe preview")
    sign_action.add_argument("--evidence", required=True, help="confirmed exposure reference from Shadow")
    sign_action.add_argument("--seconds", type=int, default=60, help="absolute lifetime from the time of signing")
    sign_action.add_argument("--output", type=absolute, required=True, help="new private file for the signed action")
    if common.PROFILE == "coordinator":
        auto_sign = commands.add_parser("watchdog-auto-sign", help="sign one hold within an explicit local standing grant")
        auto_sign.add_argument("--view", type=absolute, required=True, help="redacted view produced by Fleet")
        auto_sign.add_argument("--state", type=absolute, required=True, help="dedicated private autonomous signer state")
        auto_sign.add_argument("--grants", type=absolute, required=True, help="operator-owned private grants JSON")
        auto_sign.add_argument("--key", type=absolute, required=True, help="dedicated private action signer key")
        auto_sign.add_argument("--output", type=absolute, required=True, help="local file for signed approvals only")
        auto_sign.add_argument("--model-socket", type=absolute, help="optionally require a typed model recommendation")
    watchdog_cmd = commands.add_parser("watchdog", help="compare local exposure with an operator-approved baseline")
    watchdog_cmd.add_argument("--desired", type=absolute, default=CONFIG_PATH.with_name("watchdog.json"),
                             help="operator-approved desired exposure JSON")
    watchdog_cmd.add_argument("--docker-socket", type=absolute, help="optionally collect from this local Docker socket")
    watchdog_cmd.add_argument("--verify-firewall", action="store_true", help="include live Publish Lock rule verification")
    watchdog_cmd.add_argument("--state", type=absolute, help="optionally record reconciled drift in a private local state file")
    watchdog_cmd.add_argument("--journal", action="store_true", help="emit transitions as audit events instead of a snapshot")
    watchdog_cmd.add_argument("--snapshot", type=absolute, help="publish a bounded local summary for the Fleet probe")
    boot_cmd = commands.add_parser("publish-lock-rules", help="print or apply the static Publish Lock chain")
    boot_cmd.add_argument("--apply", action="store_true", help="apply the installed static policy before Docker starts")
    args = parser.parse_args()
    audit = Audit({})
    try:
        if args.command == "peer-blocks":
            require_profile("probe")
            try:
                from mojatinysec_egress import blocks
            except ImportError as error:
                raise ValueError("install the matching Egress probe add-on before using peer-blocks") from error
            if args.check:
                report = blocks.preflight(sys.modules[__name__])
                print(json.dumps(report))
                return int(not report["fleet_exempt"])
            blocks.reconcile(sys.modules[__name__])
            return 0
        if args.command == "ssh-trial":
            return ssh_policy_trial(args)
        if args.command == "services":
            import mojatinysec_services

            return mojatinysec_services.collect(sys.modules[__name__], args)
        if args.command == "tls-check":
            return tls_check_command(args)
        if args.command in ("watchdog-mcp", "watchdog-shadow", "watchdog-auto-sign"):
            require_profile("coordinator")
        if args.command == "fleet":
            require_profile("probe" if args.fleet_action in ("join", "vote-keygen") else "coordinator")
            if args.fleet_action not in ("join", "vote-keygen", "watchdog-export", "watchdog-action-status"):
                audit = fleet_audit(args)
            return fleet_command(args, audit)
        if args.command == "http-guard":
            return http_guard_command(args, audit)
        if args.command == "setup":
            return setup(Path(args.config), args.output, args.inventory, args.docker_socket,
                         args.proposal, args.publish_lock)
        if args.command == "watchdog":
            return watchdog_report(args)
        if args.command == "watchdog-mcp":
            import mojatinysec_mcp as mcp

            return mcp.serve(args.view, sys.stdin.buffer, sys.stdout, common.VERSION, args.egress_dir)
        if args.command == "watchdog-shadow":
            import mojatinysec_shadow as shadow

            print(json.dumps(shadow.assess(args.view, args.state, args.model_socket, int(time.time()))))
            return 0
        if args.command == "watchdog-keygen":
            print(common.generate_vote_key(args.key_file))
            return 0
        if args.command == "watchdog-auto-sign":
            return watchdog_auto_sign(args)
        if args.command == "watchdog-sign":
            key = common.ed25519()[0].from_private_bytes(common.read_secret(args.key, limit=32))
            request = watchdog_response.sign_hold(key, secrets.token_hex(16), args.probe, args.target,
                                                 args.revision, args.evidence, int(time.time()), args.seconds)
            with common.new_secret_output(args.output) as save:
                save(json.dumps(request, separators=(",", ":")))
            print(request["id"])
            return 0
        if args.command in ("watchdog-status", "watchdog-hold", "watchdog-ban-ip", "watchdog-cancel"):
            if Path(args.config) != CONFIG_PATH:
                raise ValueError("watchdog response commands use the installed MojaTinySec service")
            request = {"action": args.command}
            if args.command in ("watchdog-hold", "watchdog-ban-ip"):
                request.update(id=args.id or secrets.token_hex(16), target=args.target,
                               revision=args.revision, seconds=args.seconds)
                if args.command == "watchdog-ban-ip":
                    request["source_ip"] = args.source_ip
            elif args.command == "watchdog-cancel":
                request["id"] = args.id
            try:
                control_request(**request)
            except (FileNotFoundError, ConnectionRefusedError):
                if args.command in ("watchdog-hold", "watchdog-ban-ip"):
                    raise
                with service_lock():
                    gate = local_watchdog_gate()
                    result = gate.cancel(args.id) if args.command == "watchdog-cancel" else gate.status()
                print(json.dumps(result, indent=2))
            return 0
        if args.command == "status":
            if args.full:
                if firewall_exists():
                    print(nft("list", "table", *TABLE.split()).stdout, end="")
                else:
                    print("MojaTinySec firewall table is absent")
            else:
                report = firewall_status()
                if args.json:
                    print(json.dumps(report))
                else:
                    print_firewall_status(report)
                if report["table_present"] is None:
                    return 1
            return 0
        if args.command == "clear":
            with service_lock():
                if firewall_exists():
                    nft("delete", "table", *TABLE.split())
                    audit.emit("firewall_cleared")
                update_saved_bans(lambda store: store.clear())
                save_fleet_leases(None, None, audit)
            return 0
        if args.command == "unban":
            ip = address(args.ip)
            try:
                control_request(action="unban", ip=str(ip), trial=args.trial)
            except (ConnectionRefusedError, FileNotFoundError):
                with service_lock():
                    target = remove_ban(ip, args.trial, None)
                    audit.emit("unban", ip=str(ip), ban_target=ban_label(target), trial=args.trial)
            return 0
        if args.command == "recover-trial":
            recover_trial(audit)
            return 0
        if args.command in ("trial", "confirm", "rollback"):
            if Path(args.config) != CONFIG_PATH:
                raise ValueError("trial commands control the installed MojaTinySec systemd service")
            if args.command == "trial":
                candidate = Config(args.candidate)
                control_request(action="ssh-trial" if args.guard_ssh else "trial", candidate=candidate.raw,
                                seconds=integer(args.seconds, 10, 3600))
            elif args.command == "confirm" and args.trial_id is not None:
                control_request(action="confirm", trial_id=args.trial_id)
            else:
                control_request(action=args.command)
            return 0
        if args.command == "engine":
            return run_policy_engine(args.check)
        config = Config(args.config)
        if args.command == "watchdog-preview":
            decision = watchdog_response.preview(config.watchdog_response, args.target, args.seconds,
                                                 mode=config.mode, trial=(RUN_DIR / "trial.json").exists())
            if args.kernel_check:
                target = config.watchdog_response.targets[args.target]
                exemptions = config.watchdog_response.exemptions[args.target]
                nft("-c", "-f", "-", script=watchdog_response.hold_rules(target, args.seconds, exemptions), timeout=5)
                decision["kernel_effect"] = "transaction_validated"
            print(json.dumps(decision, indent=2))
            return 0
        if args.command == "check-feed":
            if args.dbip_target:
                if args.provider != "geo" or args.report or args.port_policy is not None:
                    raise ValueError("the DB-IP updater requires a GeoIP check without report or port selection")
                policies = [(None, config.geo_policy)]
                policies.extend((name, policy.geo) for name, policy in config.port_policies.items())
                names = [name for name, geo in policies if geo.path == args.dbip_target and geo.format == "dbip"]
                if not names:
                    raise ValueError("no enabled DB-IP policy uses the managed database")
                for name in names:
                    check_feed_replacement(config, "geo", args.candidate, args.approve_large_change, port_policy=name)
                audit.emit("feed_candidate_ok", provider="geo", large_change_approved=args.approve_large_change)
                return 0
            changes = check_feed_replacement(config, args.provider, args.candidate, args.approve_large_change,
                                             report=args.report, port_policy=args.port_policy)
            if args.report:
                allowed = args.approve_large_change or not any(change["exceeds_limit"] for change in changes.values())
                print(json.dumps({"provider": args.provider, "allowed": allowed,
                                  "limit_unit": "percent" if "ipv4" in changes else "hosts",
                                  "changes": changes}))
                return int(not allowed)
            audit.emit("feed_candidate_ok", provider=args.provider, large_change_approved=args.approve_large_change)
            return 0
        if args.command == "audit-test":
            audit = Audit(config.graylog, component="instance")
            return audit_test(audit, args.verification_id)
        if args.command == "update-reputation":
            if any(path and path.resolve() == Path(args.config).resolve() for path in config.reputation_paths):
                raise ValueError("a reputation file cannot be the configuration file")
            if args.credentials_file and args.provider != "crowdsec":
                raise ValueError("--credentials-file is only used by the CrowdSec updater")
            audit = Audit(config.graylog, component="instance")
            update_reputation(config, args.provider, audit, args.if_configured, args.credentials_file,
                              approve=args.approve_large_change)
        elif args.command == "publications":
            print(json.dumps(publication_inventory(config, args.docker_socket), indent=2))
        elif args.command == "publish-lock-rules":
            if args.apply:
                bootstrap_publish_lock(config, audit)
            else:
                print(publish_lock_script(config), end="")
        elif args.command == "replay":
            source = next((source for source in config.sources if source.name == args.source), None)
            if not source:
                raise ValueError(f"unknown source: {args.source}")
            replay(config, source, audit)
        elif args.command == "explain":
            port = integer(args.port, 1, 65535) if args.port is not None else None
            print(json.dumps(explain(config, address(args.ip), port, args.protocol), indent=2))
        elif args.command == "preview":
            report = preview(config, Config(args.candidate), integer(args.minutes, 1, 1440),
                             integer(args.limit, 0, 1000))
            print(json.dumps(report, indent=2))
        elif args.command == "doctor":
            if config.geo_paths or any(config.reputation_paths):
                print("Doctor: loading policy data. Large GeoIP databases may take a while.",
                      file=sys.stderr, flush=True)
            data = Data(config)
            if config.mode == "enforce":
                checks = "interfaces and nftables" if args.firewall_only else "log access and freshness, interfaces and nftables"
                print(f"Doctor is checking {checks}.", file=sys.stderr, flush=True)
            return doctor(config, data, audit, inspect_sources=not args.firewall_only)
        elif args.command == "run":
            audit = Audit(config.graylog, component="firewall" if args.engine_user else "instance")
            if args.engine_user:
                try:
                    account = pwd.getpwnam(args.engine_user)
                except KeyError:
                    raise ValueError("create the unprivileged policy engine account before enabling isolation") from None
                if os.geteuid() != 0 or not account.pw_uid or not account.pw_gid:
                    raise ValueError("the firewall service requires root and a separate unprivileged engine account")
                with service_lock():
                    FirewallRuntime(config, audit, account).run()
            elif config.mode == "enforce" or os.environ.get("NOTIFY_SOCKET"):
                with service_lock():
                    Runtime(config, audit).run()
            else:
                Runtime(config, audit).run()
        else:
            data = Data(config)
            if args.command == "check" and not args.firewall_only and config.fleet_credentials:
                checked_credentials(config)
                if config.fleet_quorum is not None:
                    probe_module().QuorumProof(config.fleet_quorum)
            if args.command == "ruleset":
                print(data.ruleset(config), end="")
            else:
                audit.emit("config_ok", mode=config.mode, scope="firewall" if args.firewall_only else "full",
                           sources=len(config.sources),
                           rules=len(config.rules), geo_ranges=data.geo_range_count,
                           **data.feed_counts())
    except (EOFError, KeyboardInterrupt):
        return 130
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, csv.Error, sqlite3.Error, subprocess.SubprocessError) as error:
        audit.emit("error", 3, detail=error_text(error))
        return 1
    finally:
        fleet_admin = args.command == "fleet" and args.fleet_action not in ("serve", "join", "audit-test")
        audit.close(timeout=7 if fleet_admin or args.command == "update-reputation" else 0.25)
    return 0


def service_lock():
    # Keep the inode stable across daemon restarts and CLI operations.
    directory = RUN_DIR
    directory.mkdir(mode=0o755, exist_ok=True)
    lock = os.fdopen(os.open(directory / "lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        raise ValueError("an enforcement process already holds /run/mojatinysec/lock") from None
    return lock


if __name__ == "__main__":
    if sys.argv[1:2] == [SET_VERIFY_COMMAND]:
        try:
            sys.exit(set_verify_command(sys.argv[2:]))
        except (OSError, ValueError, KeyError, TypeError) as error:
            sys.exit(error_text(error))
    sys.exit(main())

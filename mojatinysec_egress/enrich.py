# SPDX-License-Identifier: MIT
"""Optional operator-supplied prefix data, loaded locally without IP lookups."""

import ipaddress
import json
import re

from .baseline import note, require
from .wire import number, read_file


class Dataset:
    def __init__(self, path=None):
        self.networks = {}
        self.source = "unavailable"
        self.version = "-"
        self.expires = 0
        if not path:
            return
        data = json.loads(read_file(path, 4*1024*1024))
        require(isinstance(data, dict) and set(data) == {"source", "version", "expires", "networks"}
                and isinstance(data["networks"], list) and len(data["networks"]) <= 32768)
        self.source = note(data["source"], 100)
        self.version = note(data["version"], 48)
        self.expires = data["expires"]
        require(number(self.expires, 1, 2**40))
        for row in data["networks"]:
            require(isinstance(row, list) and len(row) == 4 and isinstance(row[0], str) and isinstance(row[1], str))
            cidr, country, asn, risk = row
            net = ipaddress.ip_network(cidr)
            require(re.fullmatch(r"[A-Z]{2}|-", country) and number(asn, 0, 4294967295)
                    and risk in ("flagged", "unlisted", "unknown"))
            index = self.networks.setdefault((net.version, net.prefixlen), {})
            require(int(net.network_address) not in index)
            index[int(net.network_address)] = (country, asn, risk)
        self.keys = sorted(self.networks, reverse=True)

    def lookup(self, ip, now):
        if now < self.expires:
            addr = ipaddress.ip_address(ip)
            for family, length in self.keys:
                if family == addr.version:
                    shift = addr.max_prefixlen - length
                    result = self.networks[family, length].get((int(addr) >> shift) << shift)
                    if result:
                        return (*result, self.version)
        return "-", 0, "unknown", "-"

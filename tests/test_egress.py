import ipaddress
import os
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from mojatinysec_egress import collector, diagnostics, owners, wire


def attr(kind, data):
    return struct.pack("=HH", 4+len(data), kind) + data + bytes(-len(data) % 4)


def message(src, dst, proto="tcp", state=1, port=443):
    family = 10 if ":" in src else 2
    k = 3 if family == 10 else 1
    ips = attr(k, ipaddress.ip_address(src).packed) + attr(k+1, ipaddress.ip_address(dst).packed)
    ports = attr(1, bytes([6 if proto == "tcp" else 17])) + attr(2, struct.pack("!H", 32100)) + attr(3, struct.pack("!H", port))
    body = attr(1, attr(1, ips)+attr(2, ports))
    if proto == "tcp":
        body += attr(4, attr(1, attr(1, bytes([state]))))
    return struct.pack("=IHHIIBBH", 20+len(body), 256, 0x600, 0, 0, family, 0, 0)+body


class CollectorTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.now = 1800000000
        self.window = collector.Window(self.now, [])
        self.local = "10.1.1.3"
        self.key = ("tcp", self.local, 34500, "192.0.2.3", 443)

    def test_acknowledgements_are_separate_and_only_prune_exact_batches(self):
        ack = self.root / "ack"
        ack.mkdir()
        (self.root / ".writing").mkdir()
        for i in range(2*wire.MAX_FILES+1):
            (self.root / f"junk-{i}").touch()
        with patch.object(wire, "ACK_DIR", ack), patch.dict(os.environ, MTS_EGRESS_ACK="1"):
            wire.publish(self.root, self.window.batches(self.now+60), self.now+60)
            first, _ = wire.read(self.now+60, self.root)
            wire.acknowledge(first)
            self.assertTrue(first.exists())
            self.assertEqual(wire.read(self.now+60, self.root), (None, None))
            self.assertEqual(wire.publish(self.root, self.window.batches(self.now+61), self.now+61), 0)
            self.assertFalse(first.exists())
            second, _ = wire.read(self.now+61, self.root)
            (ack / "received").write_text("../unexpected")
            self.assertEqual(wire.receipts(), set())
            (ack / "received").unlink()
            (ack / "received").symlink_to(second)
            wire.publish(self.root, self.window.batches(self.now+62), self.now+62)
            self.assertTrue(second.is_file())
            self.assertEqual(len(wire.pending(self.root)), 2)

    def test_secure_file_and_durable_queue_publish(self):
        from mojatinysec_egress.enrich import Dataset

        path = self.root / "data"
        path.write_text("[]")
        with self.assertRaises(ValueError):
            Dataset(path)
        with self.assertRaises(ValueError):
            wire.read_file(path, 1)
        with self.assertRaises(ValueError):
            wire.read_file(path, 2, owners=(-1,))
        pointer = self.root / "link"
        pointer.symlink_to(path)
        with self.assertRaises(OSError):
            Dataset(pointer)
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            wire.read_file(path, 2)
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(ValueError):
            Dataset(path)
        with patch.object(os, "fsync", side_effect=OSError):
            with self.assertRaises(OSError):
                wire.publish(self.root, self.window.batches(self.now+60), self.now+60)
        self.assertEqual(wire.pending(self.root), [])
        self.assertFalse(list(self.root.glob(".writing-*")))
        with patch.object(os, "fsync") as sync:
            wire.publish(self.root, self.window.batches(self.now+60), self.now+60)
            self.assertEqual(sync.call_count, 2)

    def test_ingress_and_midstream_are_excluded(self):
        packets = (message("192.0.2.2", self.local) + message(self.local, "192.0.2.2", state=3)
                   + message(self.local, "192.0.2.3") + message("::1", "2001:db8::1", "udp", port=53))
        link = Mock()
        link.recvmsg.return_value = (packets, [], 0, (0, 1))
        inventory = Mock(addresses={self.local, "::1"})
        inventory.resolve.return_value = {}, False
        pending = {}
        collector.receive(link, inventory, pending, self.window.quality, self.now)
        collector.flush(pending, inventory, self.window)
        batch = wire.validate(self.window.batches(self.now+60)[0], self.now+60)
        self.assertEqual([(r[3], r[4]) for r in batch["rows"]], [("tcp", "192.0.2.3"), ("udp", "2001:db8::1")])
        self.assertEqual(batch["quality"]["ambiguous"], 1)
        self.assertEqual(batch["quality"]["unattributed"], 2)
        link.recvmsg.return_value = (packets, [], socket.MSG_TRUNC, (0, 1))
        collector.receive(link, inventory, pending, self.window.quality, self.now)
        self.assertEqual(self.window.quality["lost"], 1)
        self.assertEqual(pending, {})

    def test_connected_socket_cgroup_and_interrupted_dump(self):
        body = bytearray(72)
        body[0] = socket.AF_INET
        struct.pack_into("!HH", body, 4, self.key[2], self.key[4])
        body[8:12] = ipaddress.ip_address(self.key[1]).packed
        body[24:28] = ipaddress.ip_address(self.key[3]).packed
        body += attr(21, struct.pack("=Q", 123456))
        data = struct.pack("=IHHII", 16+len(body), 20, 2, 1, 0)+body
        self.assertEqual(list(diagnostics.parse(data, socket.AF_INET, "tcp")), [(self.key, 123456)])
        bad = bytearray(data)
        bad[6] |= 0x10
        with self.assertRaises(ValueError):
            list(diagnostics.parse(bad, socket.AF_INET, "tcp"))

    def test_owner_requires_stable_identity_and_live_socket(self):
        a = owners.identity("/system.slice/api.service", {}, 23, [1, 5], 1)
        b = owners.identity("/system.slice/worker.service", {}, 25, [1, 5], 1)
        self.assertNotEqual(a[0], b[0])
        alias = {"a"*64: "shop.api", "b"*64: "shop.api"}
        first, second = [owners.identity("/system.slice/docker-"+cid+".scope", alias, 2, [1, 8], 7) for cid in alias]
        self.assertEqual(first[0], second[0])
        self.assertNotEqual(first[1], second[1])
        self.assertEqual(owners.identity("/docker/"+"9"*64, alias, 2, [1, 8], 7), owners.UNKNOWN)
        pid = self.root / "125"
        (pid / "fd").mkdir(parents=True)
        (pid / "exe").touch()
        (pid / "fd/4").symlink_to("socket:[783]")
        who = owners.Owners.__new__(owners.Owners)
        who.aliases = {}
        who.proc = self.root
        (pid / "ns").mkdir()
        (pid / "ns/net").touch()
        ns = (pid / "ns/net").stat().st_ino
        who.namespaces = {ns: (pid, {self.local})}
        before = ("23", "/system.slice/api.service", ns)
        with patch.object(owners, "socket_rows", return_value={self.key: {"783"}}):
            with patch.object(owners, "process", return_value=before):
                self.assertEqual(who.proc_owners({self.key})[0][self.key][0], "api.service")
                (pid / "exe").unlink()
                (self.root / "codex").touch()
                (pid / "exe").symlink_to(self.root / "codex")
                names = {}
                who.proc_owners({self.key}, names=names)
                self.assertEqual(names, {self.key: "codex"})
            with patch.object(owners, "process", side_effect=[before, ("24", before[1], ns)]):
                self.assertEqual(who.proc_owners({self.key})[0][self.key], owners.UNKNOWN)
            (pid / "fd/4").unlink()
            self.assertEqual(who.proc_owners({self.key})[0], {})

    def test_process_only_for_complete_live_matches(self):
        live = ("web.service", "a"*16, "unit")
        for partial, late, expected in ((True, False, False), (False, True, False), (False, False, True)):
            window = collector.Window(self.now, [])
            def named(keys, *, names, partial=partial, **kwargs):
                names[self.key] = "nginx"
                return {self.key: live}, partial
            who = Mock()
            who.resolve.return_value = ({} if late else {self.key: live}, False)
            who.proc_owners.side_effect = named
            short = Mock()
            short.supplement.side_effect = lambda pending, owners, matches: matches.update({self.key: live})
            collector.flush({self.key: [self.now, self.now, 1, None]}, who, window, short, True)
            row = window.batches(self.now+60)[0]["rows"][0]
            self.assertEqual(row[0], "web.service")
            self.assertEqual(row[10:], ["nginx"] if expected else [])
            if late:
                who.proc_owners.assert_not_called()

    def test_reservoir_tail_survives_and_disk_is_bounded(self):
        with patch("mojatinysec_egress.collector.secrets.randbelow", return_value=0):
            for port in range(1, collector.LIMIT+2):
                self.window.observe((*self.key[:-1], port), owners.UNKNOWN, self.now, self.now, 1)
        batches = self.window.batches(self.now+60)
        self.assertEqual(len(batches), wire.MAX_PARTS)
        self.assertEqual(batches[0]["quality"]["excluded"], 1)
        self.assertIn(collector.LIMIT+1, {r[5] for b in batches for r in b["rows"]})
        wire.publish(self.root, batches, self.now+60, 8)
        first = wire.read(self.now+60, self.root)
        self.assertEqual(first[1], batches[0])
        self.assertEqual(first, wire.read(self.now+60, self.root))
        new = collector.Window(self.now+60, []).batches(self.now+120)
        self.assertEqual(wire.publish(self.root, new, self.now+120, 8), 1)
        self.assertEqual(len(wire.pending(self.root)), 8)
        self.assertEqual(new[0]["quality"]["evicted"], 1)
        self.assertLessEqual(sum(p.stat().st_size for p in wire.pending(self.root)), 8*wire.MAX_BYTES)

    def test_corrupt_head_cannot_starve_later_windows(self):
        for i in range(10):
            (self.root / f"{self.now:012d}-{i:024x}-0.json").write_text("bad")
        (self.root / f"{self.now:012d}-{10:024x}-0.json").symlink_to("/dev/null")
        batch = self.window.batches(self.now+60)
        wire.publish(self.root, batch, self.now+60)
        self.assertEqual(wire.read(self.now+60, self.root)[1], batch[0])

    def test_network_class_and_bad_wire(self):
        _, nets = owners.config({"corporate": ["192.0.2.0/24"]})
        for ip, group in zip(["127.0.0.1", "192.0.2.1", "fe80::2", "10.0.1.1", "ff00::", "100.64.0.1"],
                             ["loopback", "corporate", "link_local", "internal", "special", "special"], strict=True):
            self.assertEqual(collector.zone(ip, nets), group)
        self.window.observe(self.key, owners.UNKNOWN, self.now, self.now, 1)
        batch = self.window.batches(self.now+60)[0]
        for k, v in (("v", True), ("window", None), ("part", 1), ("rows", []), ("quality", {})):
            with self.assertRaises(ValueError):
                wire.validate({**batch, k: v}, self.now+60)
        for k, v in ((0, "shell command"), (1, "1234"), (4, "fe80::1%lo"), (5, True), (7, self.now-4), (9, -1)):
            with self.assertRaises(ValueError):
                row = list(batch["rows"][0])
                row[k] = v
                wire.validate({**batch, "rows": [row]}, self.now+60)


class FlowContextTests(unittest.TestCase):
    def test_resolved_executable_and_legacy_transport(self):
        window = collector.Window(100, [])
        owner = ("test.service", "a"*16, "unit")
        key = ("tcp", "10.0.0.1", 4100, "8.8.8.8", 443)
        for name in ("codex", "other", ""):
            window.observe(key, owner, 103, 105, 1, name)
        batch = window.batches(160)[0]
        self.assertEqual(len(wire.validate(batch, 160)["rows"]), 3)
        self.assertEqual(wire.validate(wire.legacy(batch), 160)["v"], 1)
        batch["rows"][0][-1] = "/tmp/codex"
        with self.assertRaises(ValueError):
            wire.validate(batch, 160)

    def test_public_ingress_counts_only(self):
        country = Mock()
        country.get.return_value = {"country_code": "US"}
        sample = collector.Incoming(country, [])
        link = Mock()
        link.recvmsg.return_value = (message("8.8.8.8", "10.0.0.1")+message("10.0.0.2", "10.0.0.1"),
                                     None, 0, (0, 0))
        pending = {}
        window = collector.Window(100, [])
        collector.receive(link, Mock(addresses={"10.0.0.1"}), pending, window.quality, 101, incoming=sample)
        self.assertFalse(pending)
        batch = window.batches(160)[0]
        sample.attach(batch)
        self.assertEqual(wire.validate(batch, 160)["incoming"], {"US": 1})
        self.assertNotIn(b"8.8.8.8", wire.encode(batch))
        batch["incoming"]["IT"] = -1
        with self.assertRaises(ValueError):
            wire.validate(batch, 160)

    def test_incoming_endpoints_require_opt_in_and_bound_public_sources(self):
        country = Mock()
        country.get.return_value = {"country_code": "US"}
        sample = collector.Incoming(country, [], endpoints=True)
        for i in range(1, 120):
            sample.observe(f"8.8.8.{i}", "tcp", 443)
        sample.observe("10.0.0.1", "udp", 53)
        batch = collector.Window(100, []).batches(160)[0]
        sample.attach(batch)
        self.assertEqual(wire.validate(batch, 160)["incoming"], {"US": 119})
        self.assertEqual(len(batch["sources"]), wire.MAX_ROWS)
        self.assertNotIn("sources", wire.legacy(batch))
        self.assertNotIn(b"10.0.0.1", wire.encode(batch))
        for bad in [["8.8.8.8", "tcp", 443, "US", 120], ["10.0.0.1", "tcp", 443, "US", 1],
                    ["8.8.8.8", "tcp", 0, "US", 1], ["8.8.8.8", "tcp", 443, "FI", 1]]:
            with self.assertRaises(ValueError):
                wire.validate({**batch, "sources": [bad]}, 160)
        with self.assertRaises(ValueError):
            collector.config({"incoming_endpoints": True})

    def test_directional_rules_and_local_exemptions(self):
        from mojatinysec_egress import blocks

        config = {"interface": "eth0", "protect": ["1.1.1.1"], "dbip": "/tmp/test"}
        reader = Mock(return_value=[("US", ipaddress.ip_address("8.8.8.0"), ipaddress.ip_address("8.8.8.255"))])
        rules = [["a"*24, "out", "US", 0], ["b"*24, "in", "2606:4700::/32", 1000]]
        text = blocks.ruleset(config, rules, 900, reader)
        self.assertEqual(text.count("fe80::/10 return"), 2)
        self.assertEqual(text.count("icmpv6 type"), 2)
        self.assertIn("timeout 100s", text)
        self.assertIn("peer_out ip daddr @ra", text)
        self.assertIn("peer_in ip6 saddr @rb", text)
        self.assertLess(text.index("1.1.1.1/32 return"), text.index("counter drop"))
        self.assertNotIn("2606:4700", blocks.ruleset(config, rules, 1000, reader))
        for value in ("ZZ", "XX", "0.0.0.0/0", "172.0.0.0/8", "100.0.0.0/8", "10.0.0.1", "::1", "8.8.8.8; drop", "8.8.8.8/24"):
            with self.assertRaises(ValueError):
                blocks.target(value)

    def test_only_matching_enrollment_recovers_after_outage(self):
        import mojatinysec_fleet as fleet
        from mojatinysec_egress import blocks

        config = {"interface": "uplink", "protect": ["1.1.1.1"], "probe": "demo", "credentials": "/unused"}
        url = "https://fleet.example.test"
        cache = {"identity": wire.digest(["peer-cache", "demo", url, "initial"]),
                 "rules": [["a"*24, "out", "8.8.8.8", 0], ["b"*24, "in", "8.8.4.4", 100]]}
        with tempfile.TemporaryDirectory() as work:
            state = Path(work)
            (state / "applied").touch()
            for credential, status, recover in (("initial", 503, True), ("initial", 403, False),
                                                 ("replacement", 503, False)):
                core = Mock()
                with (patch.object(fleet, "credentials", return_value=(url, credential)),
                      patch.object(fleet, "request", side_effect=fleet.RequestRejected(status)),
                      patch.object(wire, "read_file", return_value=wire.encode(cache)),
                      patch.object(blocks, "fingerprint", return_value=None),
                      self.assertRaises(fleet.RequestRejected)):
                    blocks.update(core, state, config)
                self.assertEqual(core.nft.called, recover)
                if recover:
                    script = core.nft.call_args.kwargs["script"]
                    self.assertIn("8.8.8.8", script)
                    self.assertNotIn("8.8.4.4", script)

    def test_duplicate_local_fib_and_country_exclusions(self):
        import mojatinysec as core
        from mojatinysec_egress.blocks import country_members

        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "fib_trie").write_text("   |-- 10.1.1.1\n" + "      /32 host LOCAL\n" * 2)
            self.assertEqual(owners.local(Path(root)), {"10.1.1.1"})
            data = Path(root) / "country.csv"
            data.write_text("9.255.255.255,11.0.0.0,US\nfe80::,ffff::,US\n::ffff:8.8.8.8,::ffff:8.8.8.8,US\n")
            members = country_members({"dbip": str(data)}, {"US"}, core.dbip_ranges)
            self.assertEqual(members["US"], {4: ["8.8.8.8", "9.255.255.255", "11.0.0.0"], 6: []})

    def test_country_intervals_preserve_gaps_and_families(self):
        import mojatinysec as core
        from mojatinysec_egress.blocks import country_members

        with tempfile.TemporaryDirectory() as root:
            data = Path(root) / "country.csv"
            data.write_text("8.8.8.128,8.8.8.255,US\n8.8.8.0,8.8.8.127,US\n8.8.9.0,8.8.9.0,CA\n"
                            "8.8.9.1,8.8.9.1,US\n2606:4700::,2606:4700::,US\n")
            reader = Mock(wraps=core.dbip_ranges)
            members = country_members({"dbip": str(data)}, {"US", "CA"}, reader)
            reader.assert_called_once()
            self.assertEqual(members["US"][4], ["8.8.8.0-8.8.8.255", "8.8.9.1"])
            self.assertEqual(members["US"][6], ["2606:4700::"])
            self.assertEqual(members["CA"][4], ["8.8.9.0"])
            with self.assertRaises(ValueError):
                country_members({"dbip": str(data)}, {"US", "IT"}, reader)

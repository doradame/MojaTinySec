import json
import os
import socket
import struct
import tempfile
import unittest
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from mojatinysec_egress import collector, owners, short, wire


class ShortAttribution(unittest.TestCase):
    def setUp(self):
        self.stamp = 8_050_000_000
        self.key = ("tcp", "10.1.1.3", 34500, "192.0.2.3", 443)
        self.label = ("shop.service", "a"*16, "unit")
        self.inventory = SimpleNamespace(aliases={}, host=1, namespaces={1: (None, {self.key[1]})})
        self.stats = Counter()
        self.pending = {self.key: [100, 100, 1, self.stamp]}

    def test_exact_lookup_ipv4_and_ipv6_previous_second(self):
        for proto, src, dst, ver, number in (("tcp", "10.1.1.3", "192.0.2.3", 4, 6), ("udp", "::1", "2001:db8::1", 6, 17)):
            family = socket.AF_INET if ver == 4 else socket.AF_INET6
            suffix = struct.pack("!BBHH16s16sxx", ver, number, 34500, 443,
                                 socket.inet_pton(family, src), socket.inet_pton(family, dst))
            record = {struct.pack("=I", 7)+suffix: (7_999_999_999, 300, 123)}
            key = (proto, src, 34500, dst, 443)
            self.assertEqual(short.lookup_id(record.get, key, self.stamp), 123)
            self.assertIsNone(short.lookup_id(record.get, (*key[:4], 444), self.stamp))
            record[struct.pack("=I", 8)+suffix] = (self.stamp, 301, 123)
            self.assertEqual(short.lookup_id(record.get, key, self.stamp), 0)

    def test_stale_future_ambiguous_and_unknown_are_rejected(self):
        stale = (self.stamp-short.MAX_AGE-1, 1, 1)
        self.assertIsNone(short.lookup_id(Mock(return_value=stale), self.key, self.stamp))
        for item in ((self.stamp+1, 1, 1), (self.stamp, 0, 1), (self.stamp, 1, 0)):
            self.assertEqual(short.lookup_id(Mock(return_value=item), self.key, self.stamp), 0)

    def match(self, label, active=None, group=44):
        live = {} if active is None else {self.key: active}
        with patch.object(short.diagnostics, "groups", return_value=[(44, label)]):
            read = Mock(return_value=(self.stamp, 123, group) if group is not None else None)
            short.reconcile(read, self.pending, self.inventory, live, self.stats)
        return live.get(self.key)

    def test_only_unique_non_conflicting_owner_survives(self):
        self.assertEqual(self.match(self.label), self.label)
        self.assertEqual(self.match(self.label, self.label), self.label)
        self.assertEqual(self.match(self.label, ("other.service", "b"*16, "unit")), owners.UNKNOWN)
        self.assertEqual(self.match(self.label, group=999), owners.UNKNOWN)
        self.assertEqual(self.match(self.label, self.label, None), self.label)
        self.pending[self.key][2] = 2
        self.assertEqual(self.match(self.label, self.label), owners.UNKNOWN)
        self.assertEqual(self.stats, {"recovered": 1, "confirmed": 1, "rejected": 4, "miss": 1})

    def test_bridge_needs_matching_container_even_for_shared_alias(self):
        cid = "b"*64
        self.inventory.namespaces = {1: (None, {"127.0.0.1"}), cid: (None, {self.key[1]})}
        self.inventory.aliases = {cid: "shop", "c"*64: "shop"}
        label = ("shop", wire.digest(["container", "docker-"+cid+".scope", 44])[:16], "container")
        self.assertEqual(self.match(label), ("shop", wire.digest([cid])[:16], "container"))
        self.assertEqual(self.match(("shop", "b"*16, "container")), owners.UNKNOWN)
        self.inventory.namespaces["c"*64] = (None, {self.key[1]})
        self.assertEqual(self.match(label), owners.UNKNOWN)

    def test_no_attach_by_default_and_cleanup_on_failure(self):
        with patch.dict(os.environ, {"MTS_EGRESS_SHORT": "0"}), ExitStack() as stack:
            with patch.object(short, "attach") as attach:
                self.assertFalse(collector.ShortFlows(stack).enabled)
                attach.assert_not_called()
        for stage in ("attach", "lookup"):
            close = Mock()

            def fail(handles, phase=stage, callback=close):
                handles.callback(callback)
                if phase == "attach":
                    raise OSError
                return Mock(side_effect=OSError)

            with patch.dict(os.environ, {"MTS_EGRESS_SHORT": "1"}), ExitStack() as stack:
                with patch.object(short, "attach", side_effect=fail), patch.object(short.diagnostics, "groups", return_value=[]):
                    with patch("builtins.print") as log:
                        watcher = collector.ShortFlows(stack)
                        watcher.supplement(self.pending, self.inventory, {})
                        window = collector.Window(100, [])
                        watcher.report(window)
                        self.assertEqual(window.quality["partial"], 1)
                        self.assertIn("egress_short_unavailable", log.call_args.args[0])
                        close.assert_called_once()
            close.assert_called_once()

    def test_rejected_object_never_loads_and_preserves_standard_observation(self):
        self.inventory.resolve = Mock(return_value=({self.key: self.label}, False))
        with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
            obj = Path(work) / "short.bpf.o"
            obj.touch(mode=0o600)
            stack.enter_context(patch.dict(os.environ, MTS_EGRESS_SHORT="1"))
            stack.enter_context(patch.object(short, "OBJECT", obj))
            load = stack.enter_context(patch.object(short.c, "CDLL"))
            log = stack.enter_context(patch("builtins.print"))
            for uid, mode, size in ((1, 0o600, 32), (0, 0o660, 32), (0, 0o600, 1024**2+1)):
                with self.subTest(uid=uid, mode=mode, size=size):
                    info = SimpleNamespace(st_uid=uid, st_mode=0o100000 | mode, st_size=size)
                    with patch.object(os, "fstat", return_value=info):
                        watcher = collector.ShortFlows(stack)
                    load.assert_not_called()
                    self.assertIsNone(watcher.read)
                    window = collector.Window(100, [])
                    collector.flush(dict(self.pending), self.inventory, window, watcher)
                    watcher.report(window)
                    batch = wire.validate(window.batches(160)[0], 160)
                    self.assertEqual(batch["rows"][0][:3], list(self.label))
                    self.assertEqual(batch["quality"]["partial"], 1)
                    self.assertEqual(json.loads(log.call_args.args[0]),
                                     {"event": "egress_short_unavailable", "stage": "object"})

    def test_v1_window_contains_no_local_key_or_cookie(self):
        with patch.dict(os.environ, {"MTS_EGRESS_SHORT": "1"}), ExitStack() as stack:
            with patch.object(short, "attach", return_value=Mock(return_value=(self.stamp, 49824, 44))):
                watcher = collector.ShortFlows(stack)
            self.inventory.resolve = Mock(return_value=({}, False))
            window = collector.Window(100, [])
            with patch.object(short.diagnostics, "groups", return_value=[(44, self.label)]), patch("builtins.print"):
                collector.flush(self.pending, self.inventory, window, watcher)
                watcher.report(window)
            batch = wire.validate(window.batches(160)[0], 160)
            self.assertEqual(batch["rows"], [[*self.label, "tcp", "192.0.2.3", 443, "special", 100, 100, 1]])
            self.assertEqual(batch["quality"]["unattributed"], 0)
            self.assertEqual(watcher.stats, {})

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class OptionalInstallation(unittest.TestCase):
    def stage(self, dest, profile, *extra):
        return subprocess.run(["sh", "examples/install-egress.sh", profile, *extra],
                              env={"PATH": os.defpath, "DESTDIR": str(dest)}, capture_output=True, timeout=10, check=False)

    def test_probe_has_no_coordinator_code_and_does_not_enable_collection(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            settings = root / "etc/mojatinysec/egress.json"
            settings.parent.mkdir(parents=True)
            settings.write_text('{"corporate":["192.0.2.0/24"]}')
            modules = root / "usr/local/sbin/mojatinysec_egress"
            for _ in range(2):
                result = self.stage(root, "probe")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual({f.name for f in modules.iterdir()}, {"__init__.py", "wire.py", "collector.py", "blocks.py", "owners.py", "diagnostics.py", "names.py", "sessions.py", "sensor.py", "correlate.py"})
                self.assertEqual(settings.read_text(), '{"corporate":["192.0.2.0/24"]}')
                self.assertEqual((root / "var/lib/mojatinysec-egress").stat().st_mode & 0o777, 0o700)
                unit = root / "etc/systemd/system/mojatinysec-egress.service"
                self.assertIn(str(modules.relative_to(root).parent), unit.read_text())
                firewall = unit.with_name("mojatinysec-peer-blocks.service")
                self.assertIn("ConditionPathExists=/etc/mojatinysec/peer-blocks.json", firewall.read_text())
                self.assertTrue(firewall.with_suffix(".timer").is_file())
                self.assertFalse(settings.with_name("peer-blocks.json").exists())
                self.assertFalse(any(f.is_symlink() for f in root.rglob("*")))

    def test_isolated_queue_requires_explicit_profile(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            self.assertEqual(self.stage(root, "probe-isolated").returncode, 0)
            folder = root / "etc/systemd/system"
            drops = list(folder.glob("*.service.d/egress-reporting.conf"))
            self.assertEqual(len(drops), 3)
            worker = folder / "mojatinysec-engine.service.d/egress-reporting.conf"
            self.assertIn("RuntimeDirectoryPreserve=restart", worker.read_text().splitlines())
            for path in drops:
                self.assertNotIn("CAP_", path.read_text())
                self.assertNotIn("User=", path.read_text())
            self.assertFalse((root / "usr/local/sbin/mojatinysec_egress/store.py").exists())

    def test_queue_access_follows_profile_and_preserves_local_overrides(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            units = root / "etc/systemd/system"
            queue = root / "var/lib/mojatinysec-egress"
            main = units / "mojatinysec.service.d/egress-queue.conf"
            self.assertEqual(self.stage(root, "probe").returncode, 0)
            self.assertTrue(main.is_file())
            self.assertEqual(self.stage(root, "probe-isolated").returncode, 0)
            self.assertFalse(main.exists())
            self.assertEqual(queue.stat().st_mode & 0o777, 0o750)
            worker = units / "mojatinysec-engine.service.d/egress-reporting.conf"
            self.assertIn("ReadOnlyPaths=", worker.read_text())
            custom = units / "mojatinysec-services.service.d/egress-reporting.conf"
            custom.write_text("# local override")
            self.assertEqual(self.stage(root, "probe").returncode, 0)
            self.assertFalse(worker.exists())
            self.assertEqual(queue.stat().st_mode & 0o777, 0o700)
            self.assertEqual(custom.read_text(), "# local override")
            self.assertTrue(main.exists())

    def test_profile_switch_recognizes_previous_receipt_override_only_when_stock(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            worker = root / "etc/systemd/system/mojatinysec-engine.service.d/egress-reporting.conf"
            self.assertEqual(self.stage(root, "probe-isolated").returncode, 0)
            previous = worker.read_text().replace("RuntimeDirectoryPreserve=restart\n", "")
            self.assertIn("MTS_EGRESS_ACK=1", previous)
            worker.write_text(previous)
            self.assertEqual(self.stage(root, "probe").returncode, 0)
            self.assertFalse(worker.exists())
            worker.write_text(previous + "# custom\n")
            self.assertIn(b"Review custom override", self.stage(root, "probe").stderr)
            self.assertEqual(worker.read_text(), previous + "# custom\n")

    def test_coordinator_needs_no_privileged_unit_and_unknown_profiles_fail(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            self.assertNotEqual(self.stage(root, "unknown").returncode, 0)
            self.assertEqual(list(root.iterdir()), [])
            result = self.stage(root, "coordinator")
            self.assertEqual(result.returncode, 0, result.stderr)
            for asset in ("store.py", "blocks.py", "traffic.js", "traffic.css", "world.json"):
                source = Path("mojatinysec_egress") / asset
                self.assertEqual((root / "usr/local/sbin" / source).read_bytes(), source.read_bytes())
            self.assertFalse((root / "etc").exists())
            self.assertFalse((root / "var").exists())

    def test_short_profile_requires_explicit_probe_object_and_preserves_isolation(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            obj = root / "short.bpf.o"
            self.assertNotEqual(self.stage(root, "probe", "--short").returncode, 0)
            self.assertNotEqual(self.stage(root, "probe", "--short", str(obj)).returncode, 0)
            obj.write_bytes(b"fixture")
            self.assertNotEqual(self.stage(root, "coordinator", "--short", str(obj)).returncode, 0)
            modules = root / "usr/local/sbin/mojatinysec_egress"
            folder = root / "etc/systemd/system/mojatinysec-egress.service.d"
            for _ in range(2):
                result = self.stage(root, "probe-isolated", "--short", str(obj))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((modules / "short.py").is_file())
                self.assertEqual((modules / obj.name).read_bytes(), b"fixture")
                self.assertIn("CAP_BPF", (folder / "short.conf").read_text())
                self.assertTrue((folder / "egress-reporting.conf").is_file())
                self.assertFalse(any(f.is_symlink() for f in root.rglob("*")))
            self.assertIn(b"short.conf preserved", self.stage(root, "probe-isolated").stdout)

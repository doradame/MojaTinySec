"""Run each native profile in isolation with only the files on its install plan."""

import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPER = runpy.run_path(ROOT / "examples/prepare-release")


class HostProfiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.command = self.root / "mojatinysec"
        self.plan = HELPER["host_plan"]
        self.config = self.root / "config.json"
        self.policy = json.loads((ROOT / "examples/config.json").read_text())
        self.policy["scope"]["interfaces"] = ["lo"]
        self.policy["sources"][0]["path"] = str(self.root / "access")
        (self.root / "access").touch()
        self.config.write_text(json.dumps(self.policy))

    def stage(self, role=None):
        profile, selected, excluded = self.plan(ROOT, role, inspect_host=False)
        for dest, (_, relative) in selected.items():
            shutil.copyfile(ROOT / relative, self.root / Path(dest).name)
        self.assertEqual(self.cli("--profile").strip(), profile)
        self.assertTrue(all(not (self.root / Path(dest).name).exists() for dest in excluded))

    def cli(self, *args, failure=False):
        result = subprocess.run([sys.executable, "-E", "-s", "-B", str(self.command), "-c", str(self.config), *args],
                                cwd=self.root, text=True, capture_output=True, timeout=15, check=False)
        output = result.stdout + result.stderr
        self.assertNotIn("Traceback", output)
        self.assertEqual(result.returncode, int(failure), output)
        return output

    def test_single_host_functions_without_fleet_or_a_server(self):
        self.stage()
        self.assertFalse((self.root / "mojatinysec_fleet.py").exists())
        self.assertFalse((self.root / "mojatinysec-services.timer").exists())
        self.assertIn("config_ok", self.cli("check"))
        self.assertIn("mojatinysec", self.cli("ruleset"))
        self.assertIn("--profile probe", self.cli("fleet", "join", failure=True))
        self.config.write_text(json.dumps(dict(self.policy, fleet={"credentials": "/secret"})))
        self.assertIn("--profile probe", self.cli("check", failure=True))
        self.assertFalse((self.root / "fleet-node.json").exists())

    def test_enrollment_and_coordinator_are_separate(self):
        self.stage("probe")
        self.assertTrue((self.root / "mojatinysec-services.timer").exists())
        self.assertFalse((self.root / "mojatinysec-fleet.service").exists())
        self.assertNotIn("watchdog-mcp", self.cli("--help"))
        self.assertIn("--profile coordinator", self.cli("fleet", "serve", failure=True))
        node = self.root / "node.json"
        node.write_text(json.dumps({"url": "https://fleet.example.test", "token": "a" * 43}))
        node.chmod(0o600)
        self.config.write_text(json.dumps(dict(self.policy, fleet={"credentials": str(node)})))
        self.assertIn("config_ok", self.cli("check"))
        previous = self.cli("--version")
        self.stage("coordinator")
        self.assertNotEqual(previous, self.cli("--version"))
        self.assertTrue((self.root / "mojatinysec-fleet.service").exists())
        self.assertIn("watchdog-mcp", self.cli("--help"))
        self.assertIn("--dashboard-auth", self.cli("fleet", "serve", "--help"))
        self.assertIn("config_ok", self.cli("check"))

    def test_catalog_is_separate_from_private_release_receipt(self):
        import mojatinysec_rules as rules

        _, selected, _ = self.plan(ROOT, "coordinator", inspect_host=False)
        catalog = HELPER["INSTALLED_COMMAND"].parent
        self.assertNotEqual(catalog, HELPER["RELEASE_RECORD"].parent)
        self.assertIn(f"install -d -m 0755 {catalog}", (ROOT / "install.sh").read_text())
        for filename in ("mojatinysec-starter-rules.json", "mojatinysec-fleet-probe-rules.json"):
            mode, src = selected[str(catalog / filename)]
            self.assertEqual(mode, "0644")
            shutil.copyfile(ROOT / src, self.root / filename)
        rules.catalogue.cache_clear()
        self.addCleanup(rules.catalogue.cache_clear)
        with patch.object(rules, "__file__", str(self.root / "installed.py")):
            self.assertIn("git-config-probe", rules.catalogue())

    def test_upgrade_preserves_legacy_and_cannot_drop_components(self):
        with patch.object(os.path, "lexists", return_value=False):
            self.assertEqual(self.plan(ROOT)[0], "standalone")
        for files, role in (({"fleet"}, "coordinator"), ({"common", "fleet"}, "probe"),
                            ({"common", "console"}, "coordinator")):
            present = {f"mojatinysec_{name}.py" for name in files}
            with patch.object(os.path, "lexists", side_effect=lambda path, present=present: Path(path).name in present):
                self.assertEqual(self.plan(ROOT)[0], role)
                with self.assertRaisesRegex(ValueError, "No files were removed"):
                    self.plan(ROOT, "standalone")

    def test_signed_build_checks_only_selected_modules_and_flags_extras(self):
        with patch.object(os.path, "lexists", return_value=False):
            for role in HELPER["PROFILES"]:
                self.stage(role)
                source = self.root / role / "source"
                source.mkdir(parents=True)
                manifest = Path("examples/host-install.files")
                rows = (ROOT / manifest).read_text().splitlines()
                for name in [manifest, *(row.split()[2] for row in rows)]:
                    dest = source / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(ROOT / name, dest)
                receipt = {}
                files, build = HELPER["release_plan"](source, role, receipt, {})
                self.assertEqual(self.cli("--version").strip(), build)
                self.assertEqual(receipt["profile"], role)
                self.assertTrue(set(files).isdisjoint(receipt["excluded"]))
        path = "/usr/local/sbin/mojatinysec_coordinator.py"
        with patch.object(os.path, "lexists", return_value=True):
            issues = HELPER["excluded_issues"]({"profile": "probe", "excluded": [path]})
            self.assertIn(path, issues)

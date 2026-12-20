import argparse
import json
import os
import runpy
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PREPARE = Path(__file__).resolve().parents[1] / "examples/prepare-release"


class PrepareReleaseTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.repo = self.root / "mirror"
        self.repo.mkdir()
        self.deployments = self.root / "deployments"
        self.deployments.mkdir()
        self.env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "--template=")
        self.git("config", "maintenance.auto", "false")
        self.git("config", "user.name", "Release Fixture")
        self.git("config", "user.email", "release@example.test")
        self.key = self.root / "fixture-signing"
        self.keygen(self.key)
        self.signers = self.root / "signers"
        self.signers.write_text("release@example.test " + self.key.with_suffix(".pub").read_text())

        installer = self.repo / "install.sh"
        installer.write_text("#!/bin/sh\nexit 0\n")
        installer.chmod(0o755)
        config = self.repo / "Caddyfile"
        config.write_text("fixture from signed release\n")
        self.git("add", "install.sh", "Caddyfile")
        self.git("commit", "-m", "signed fixture")
        self.commit = self.git("rev-parse", "HEAD")
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}",
                 "tag", "-s", "v1.2.3", "-m", "local verification fixture")
        config.write_text("fixture from another commit\n")
        self.git("commit", "-am", "another fixture revision")
        self.other_commit = self.git("rev-parse", "HEAD")

    def keygen(self, path):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
                       env=self.env, check=True, capture_output=True)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], env=self.env,
                              check=True, capture_output=True, text=True).stdout.strip()

    def prepare(self, tag, *, signers=None, commit=None, extra_env=None):
        args = [sys.executable, str(PREPARE), "--source", "mirror", "--tag", tag,
                "--signers", str(signers or self.signers), "--directory", str(self.deployments)]
        if commit:
            args.extend(["--commit", commit])
        return subprocess.run(args, cwd=self.root, env={**self.env, **(extra_env or {})},
                              text=True, capture_output=True, umask=0o077, check=False)

    def test_prepares_only_the_verified_source_with_installable_modes(self):
        (self.repo / "private.txt").write_text("untracked fixture")
        result = self.prepare("v1.2.3", commit=self.commit, extra_env={
            "GIT_DIR": str(self.root / "missing"),
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "protocol.file.allow", "GIT_CONFIG_VALUE_0": "never",
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        deployment = Path(result.stdout.strip())
        self.assertEqual(deployment.parent, self.deployments)
        self.assertEqual(stat.S_IMODE(deployment.stat().st_mode), 0o700)
        self.assertEqual(json.loads((deployment / "release.json").read_text()),
                         {"tag": "v1.2.3", "commit": self.commit})
        source = deployment / "source"
        self.assertEqual((source / "Caddyfile").read_text(), "fixture from signed release\n")
        self.assertEqual(stat.S_IMODE((source / "Caddyfile").stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE((source / "install.sh").stat().st_mode), 0o755)
        self.assertFalse((source / "private.txt").exists())

    def test_prepares_signed_files_with_their_original_contents(self):
        (self.repo / ".gitattributes").write_text("units export-ignore\n")
        units = self.repo / "units"
        units.mkdir()
        (units / ".gitattributes").write_text("*.service export-subst\n")
        original = b"[Unit]\nDescription=Release $Format:%H$\n"
        (units / "fixture.service").write_bytes(original)
        self.git("add", ".gitattributes", "units")
        self.git("commit", "-m", "test release archive attributes")
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}",
                 "tag", "-s", "v1.2.4", "-m", "local archive fixture")

        result = self.prepare("v1.2.4", commit=self.git("rev-parse", "HEAD"))
        self.assertEqual(result.returncode, 0, result.stderr)
        source = Path(result.stdout.strip()) / "source"
        self.assertTrue((source / "units/fixture.service").is_file())
        self.assertEqual((source / "units/fixture.service").read_bytes(), original)

    def test_installs_only_a_verified_release_and_records_its_build(self):
        command = self.root / "installed"
        record = self.root / "share" / "last-verified-release.json"
        version = "MojaTinySec fixture v1.2.4"
        (self.repo / "mojatinysec.py").write_text(f"#!/usr/bin/python3\nprint({version!r})\n")
        (self.repo / "install.sh").write_text(
            f"#!/bin/sh\nset -eu\ninstall -m 0755 mojatinysec.py {shlex.quote(str(command))}\n")
        self.git("add", "install.sh", "mojatinysec.py")
        self.git("commit", "-m", "test verified native install")
        commit = self.git("rev-parse", "HEAD")
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}",
                 "tag", "-s", "v1.2.4", "-m", "local installation fixture")

        install = runpy.run_path(PREPARE)["install_release"]
        args = argparse.Namespace(tag="v1.2.4", signers=self.signers, source=str(self.repo),
                                  commit=self.other_commit, directory=None)
        with patch.dict(install.__globals__, {
            "INSTALLED_COMMAND": command, "RELEASE_RECORD": record, "require_root": lambda _: None,
        }):
            with self.assertRaisesRegex(ValueError, "expected commit"):
                install(args)
            self.assertFalse(command.exists())
            self.assertFalse(record.exists())
            args.commit = commit
            self.assertEqual(install(args), record)
            self.assertEqual(install.__globals__["verify_installed"]()["state"], "unverified")

        self.assertEqual(json.loads(record.read_text()), {"tag": "v1.2.4", "commit": commit, "build": version})
        self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)
        self.assertFalse(args.directory.exists())

    def test_verifies_stock_files_and_restores_the_previous_install_after_a_mismatch(self):
        executable = self.root / "installed"
        timer = self.root / "example.timer"
        record = self.root / "share" / "last-verified-release.json"
        examples = self.repo / "examples"
        examples.mkdir()
        (examples / "host-install.files").write_text(
            f"0755 mojatinysec.py {executable}\n0644 example.timer {timer}\n")
        (self.repo / "mojatinysec.py").write_text("#!/usr/bin/python3\nprint('MojaTinySec fixture')\n")
        (self.repo / "example.timer").write_text("[Timer]\nOnCalendar=daily\n")
        installer = self.repo / "install.sh"
        installer.write_text(f"#!/bin/sh\nset -eu\ninstall -m 0755 mojatinysec.py {shlex.quote(str(executable))}\n"
                             f"install -m 0644 example.timer {shlex.quote(str(timer))}\n")
        self.git("add", "examples/host-install.files", "install.sh", "mojatinysec.py", "example.timer")
        self.git("commit", "-m", "signed fixture with a host file list")
        signing = ("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}", "tag", "-s")
        self.git(*signing, "v1.2.4", "-m", "host file verification fixture")
        with installer.open("a") as script:
            script.write(f"echo 'changed timer' > {shlex.quote(str(timer))}\n")
        self.git("commit", "-am", "fixture installer produces a different timer")
        self.git(*signing, "v1.2.5", "-m", "timer mismatch fixture")

        install = runpy.run_path(PREPARE)["install_release"]
        verify_installed = install.__globals__["verify_installed"]
        settings = {"INSTALLED_COMMAND": executable, "RELEASE_RECORD": record,
                    "INSTALL_DIRS": {self.root}, "SYSTEMD_RUNTIME": self.root / "no-systemd",
                    "require_root": lambda _: None}
        args = argparse.Namespace(tag="v1.2.4", signers=self.signers, source=str(self.repo), commit=None, directory=None)
        with patch.dict(install.__globals__, settings):
            install(args)
            first = record.read_bytes()
            report = verify_installed()
            self.assertEqual((report["state"], report["files_checked"]), ("verified", 2))
            self.assertEqual(report["issues"], {})

            (executable.parent / "mojatinysec_egress").mkdir()
            self.assertIn("egress", verify_installed()["optional_unverified"])
            timer.chmod(0o755)
            self.assertEqual(verify_installed()["issues"], {str(timer): ["mode differs"]})
            timer.chmod(0o644)
            marker = self.root / "unexpected-execution"
            executable.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(marker))}\n")
            self.assertEqual(verify_installed()["issues"], {str(executable): ["sha256 differs"]})
            self.assertFalse(marker.exists())
            previous_executable = executable.read_bytes()
            previous_timer = timer.read_bytes()

            args.tag = "v1.2.5"
            with self.assertRaisesRegex(ValueError, "installed files do not match the verified source"):
                install(args)
            self.assertEqual(record.read_bytes(), first)
            self.assertEqual(timer.read_bytes(), previous_timer)
            self.assertEqual(executable.read_bytes(), previous_executable)
            self.assertEqual(verify_installed()["issues"], {str(executable): ["sha256 differs"]})

            timer.unlink()
            with self.assertRaisesRegex(ValueError, "installed files do not match the verified source"):
                install(args)
            self.assertFalse(timer.exists())
            self.assertEqual(record.read_bytes(), first)
            self.assertEqual(list(record.parent.glob(".install-backup-*")), [])

    def test_signed_profile_promotion_checks_exclusions_and_rolls_back_a_failed_upgrade(self):
        executable = self.root / "installed"
        transport = self.root / "transport.py"
        record = self.root / "share" / "last-verified-release.json"
        examples = self.repo / "examples"
        examples.mkdir()
        (examples / "host-install.files").write_text(
            f"standalone 0755 mojatinysec.py {executable}\nprobe 0644 transport.py {transport}\n")
        (self.repo / "mojatinysec.py").write_text("#!/usr/bin/python3\nprint('MojaTinySec fixture')\n")
        (self.repo / "transport.py").write_text("# trusted transport\n")
        installer = self.repo / "install.sh"
        installer.write_text(f"""set -eu
test "$1" = --profile
install -m 0755 mojatinysec.py {shlex.quote(str(executable))}
if [ "$2" = probe ]; then install -m 0644 transport.py {shlex.quote(str(transport))}; fi
""")
        self.git("add", "examples/host-install.files", "install.sh", "mojatinysec.py", "transport.py")
        self.git("commit", "-m", "signed profiles")
        signing = ("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}", "tag", "-s")
        self.git(*signing, "v1.2.4", "-m", "host profiles")
        with installer.open("a") as script:
            script.write("exit 1\n")
        self.git("commit", "-am", "interrupted promotion")
        self.git(*signing, "v1.2.5", "-m", "installer error")
        install = runpy.run_path(PREPARE)["install_release"]
        verify = install.__globals__["verify_installed"]
        settings = {"INSTALLED_COMMAND": executable, "RELEASE_RECORD": record,
                    "INSTALL_DIRS": {self.root}, "SYSTEMD_RUNTIME": self.root / "no-systemd",
                    "require_root": lambda _: None}
        args = argparse.Namespace(tag="v1.2.4", signers=self.signers, source=str(self.repo), commit=None,
                                  directory=None, profile=None)
        with patch.dict(install.__globals__, settings):
            install(args)
            previous = record.read_bytes()
            self.assertEqual(verify()["release"]["profile"], "standalone")
            self.assertFalse(transport.exists())
            transport.symlink_to(self.root / "missing")
            self.assertIn(str(transport), verify()["issues"])
            transport.unlink()
            args.profile, args.tag = "probe", "v1.2.5"
            with self.assertRaises(subprocess.CalledProcessError):
                install(args)
            self.assertEqual(record.read_bytes(), previous)
            self.assertFalse(transport.exists())
            self.assertEqual(verify()["state"], "verified")
            args.tag = "v1.2.4"
            install(args)
            self.assertEqual(verify()["release"]["profile"], "probe")
            self.assertEqual(verify()["files_checked"], 2)

    def test_incomplete_stock_file_restore_keeps_the_private_backup(self):
        executable = self.root / "installed"
        executable.write_text("before installation\n")
        record = self.root / "last-verified-release.json"
        record.write_text("previous receipt\n")
        install = runpy.run_path(PREPARE)["install_release"]
        restore = install.__globals__["restore_failed_install"]
        with patch.dict(install.__globals__, {
            "INSTALL_DIRS": {self.root}, "RELEASE_RECORD": record,
            "restore_host_files": lambda *_: {str(executable): "fixture could not write the file"},
        }):
            with self.assertRaisesRegex(ValueError, "Stock file restoration incomplete. Backup:"):
                with restore({str(executable): {}}):
                    executable.write_text("incomplete installation\n")
                    raise OSError("the fixture installer stopped")
        backup, = self.root.glob(".install-backup-*")
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o700)
        self.assertEqual((backup / executable.relative_to("/")).read_text(), "before installation\n")
        self.assertEqual((backup / record.relative_to("/")).read_text(), "previous receipt\n")

    def test_keys_must_be_protected_regular_files(self):
        alias = self.root / "linked-signers"
        alias.symlink_to(self.signers)
        self.assertNotEqual(self.prepare("v1.2.3", signers=alias).returncode, 0)
        self.signers.chmod(0o666)
        self.assertNotEqual(self.prepare("v1.2.3").returncode, 0)

    def test_rejects_unsigned_untrusted_and_mismatched_tags(self):
        self.git("tag", "v2-lightweight")
        self.git("tag", "-a", "v2-unsigned", "-m", "unsigned fixture")
        self.git("update-ref", "refs/tags/v2-relabeled", self.git("rev-parse", "refs/tags/v1.2.3"))
        other_key = self.root / "untrusted-fixture-signing"
        self.keygen(other_key)
        other_signers = self.root / "other-signers"
        other_signers.write_text("other@example.test " + other_key.with_suffix(".pub").read_text())
        for tag, options, diagnostic in (
            ("v2-lightweight", {}, "annotated Git tag"),
            ("v2-unsigned", {}, "SSH signature verification"),
            ("v2-relabeled", {}, "name the requested release"),
            ("v1.2.3", {"signers": other_signers}, "SSH signature verification"),
            ("v1.2.3", {"commit": self.other_commit}, "expected commit"),
        ):
            with self.subTest(tag=tag, diagnostic=diagnostic):
                result = self.prepare(tag, **options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(list(self.deployments.iterdir()), [])

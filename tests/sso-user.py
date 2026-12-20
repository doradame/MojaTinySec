# SPDX-License-Identifier: MIT
"""Offline provisioning checks. Needs the two optional host helper dependencies."""

import os
import runpy
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import yaml
from argon2 import PasswordHasher

add_user = runpy.run_path("examples/fleet-sso/add-user.py")["add_user"]


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "users.yml"
        self.original = b"# keep me\nusers:\n  main:\n    email: main@example.test\n    groups: [fleet-admins]\n"
        self.path.write_bytes(self.original)
        self.path.chmod(0o600)
        self.secret = secrets.token_urlsafe(24)

    def test_append_and_verify_private_login(self):
        add_user(self.path, "lea", "lea@example.test", self.secret)
        self.assertTrue(self.path.read_bytes().startswith(self.original))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.secret, self.path.read_text())
        record = yaml.safe_load(self.path.read_text())["users"]["lea"]
        self.assertEqual(record["groups"], ["fleet-admins"])
        self.assertTrue(PasswordHasher().verify(record["password"], self.secret))
        add_user(self.path, "second", "second@example.test", self.secret)

    def test_unprivileged_writer_does_not_require_group_membership(self):
        # The container owns a private file even when its old group is root.
        original = self.path.stat()

        def mapped(fd):
            info = real(fd)
            if info.st_ino in (original.st_ino, folder):
                return Mock(st_uid=10003, st_gid=0, st_mode=info.st_mode, st_nlink=info.st_nlink,
                            st_size=info.st_size, st_ctime_ns=info.st_ctime_ns, st_ino=info.st_ino, st_dev=info.st_dev)
            return info

        real, folder = os.fstat, self.path.parent.stat().st_ino
        with (patch("os.geteuid", return_value=10003), patch("os.fstat", side_effect=mapped),
              patch("os.fchown", side_effect=PermissionError()) as chown):
            add_user(self.path, "lea", "lea@example.test", self.secret)
        chown.assert_not_called()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_refuse_collisions_and_invalid_files(self):
        for login, email in (("Main", "new@example.test"), ("new", "MAIN@example.test"),
                             ("bad user", "new@example.test"), ("new", "no-email")):
            with self.assertRaises(ValueError):
                add_user(self.path, login, email, self.secret)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            add_user(self.path, "new", "new@example.test", self.secret)
        self.path.chmod(0o600)
        self.path.write_bytes(self.original * 2)
        with self.assertRaises(ValueError):
            add_user(self.path, "new", "new@example.test", self.secret)
        self.assertEqual(self.path.read_bytes(), self.original * 2)


if __name__ == "__main__":
    unittest.main()

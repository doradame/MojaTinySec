# SPDX-License-Identifier: MIT
"""Add a login to the bundled Authelia file on the SSO host. Fleet never receives the file."""

import argparse
import fcntl
import json
import os
import re
import stat
import sys
import tempfile
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path

import yaml
from argon2 import PasswordHasher


class Users(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        if len(result) != len(node.value) or any(not isinstance(key, str) for key in result):
            raise ValueError("Check duplicate or ambiguous YAML keys")
        return result


def add_user(path, username, email, password, *, validate_only=False):
    if (username.lower() in ("system", "basic-reader") or not re.fullmatch(r"[A-Za-z0-9_.@+:-]{1,128}", username)
            or len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
            or not email.isprintable() or not validate_only and not 15 <= len(password) <= 1024):
        raise ValueError("Check the username, mailbox and password length (15 to 1024 characters)")
    folder = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        parent = os.fstat(folder)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024**2
                    or info.st_mode & 0o077 or info.st_uid not in (os.geteuid(), 10003)
                    or parent.st_uid not in (os.geteuid(), 10003) or parent.st_mode & 0o022):
                raise ValueError("Use the existing private users.yml file and a protected parent directory")
            raw = stream.read(1024**2+1).decode()
        # Append to the stock block mapping. Never reserialize other users or discard comments.
        existing = yaml.load(raw, Loader=Users)
        if not isinstance(existing, dict) or set(existing) != {"users"} or not isinstance(existing["users"], dict):
            raise ValueError("Unsupported user database")
        users = existing["users"]
        for name, record in users.items():
            if (not isinstance(record, dict) or name.casefold() in (username.casefold(), email.casefold())
                    or str(record.get("email", "")).casefold() in (email.casefold(), username.casefold())):
                raise ValueError("Check for a duplicate account or mailbox")
        mapping = yaml.compose(raw, Loader=yaml.SafeLoader).value[0][1]
        if not users or mapping.flow_style:
            raise ValueError("Use the documented block-style database with an existing administrator")
        if validate_only:
            return
        entry = {"displayname": username, "email": email, "groups": ["fleet-admins"],
                 "password": PasswordHasher().hash(password)}
        updated = raw.rstrip("\n") + "\n" + " " * mapping.start_mark.column + json.dumps(username) + ": " + json.dumps(entry) + "\n"
        if len(updated.encode()) > 1024**2 or yaml.load(updated, Loader=Users) != {"users": {**users, username: entry}}:
            raise ValueError("Cannot preserve the existing user database")
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            try:
                tmp.write(updated.encode())
                tmp.flush()
                # A non-root owner may not belong to the old group. The replacement is private (0600).
                if os.geteuid() == 0:
                    os.fchown(tmp.fileno(), info.st_uid, info.st_gid)
                os.fsync(tmp.fileno())
                current = path.lstat()
                if not os.path.samestat(current, info) or current.st_ctime_ns != info.st_ctime_ns:
                    raise ValueError("User database changed during setup")
                os.replace(tmp.name, path)
                os.fsync(folder)
            finally:
                Path(tmp.name).unlink(missing_ok=True)
    finally:
        os.close(folder)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("username")
    args = parser.parse_args()
    if not sys.stdin.isatty() or not args.database.is_absolute() or args.database.name != "users.yml":
        parser.error("Use a private terminal and the absolute path to users.yml")
    print("This grants fleet-admins sign-in. Save the Fleet profile and network restrictions first.")
    email = input("Verification mailbox > ").strip()
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            password = getpass("Password (15+ characters) > ")
            if password != getpass("Confirm password > "):
                parser.error("Passwords do not match")
        except (GetPassWarning, EOFError):
            parser.error("A private terminal with password echo disabled is required")
    try:
        add_user(args.database, args.username, email, password)
    except (OSError, ValueError, yaml.YAMLError, TypeError, RecursionError):
        parser.error("Unable to add login. Check permissions, duplicates, password length and the documented users.yml format.")
    print("Login added. Restart Authelia and verify two-factor sign-in and allowed networks.")


if __name__ == "__main__":
    main()

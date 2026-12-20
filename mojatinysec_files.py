# SPDX-License-Identifier: MIT
"""Local feed access and publication shared by the bundled updaters."""

import errno
import os
import signal
import stat
from contextlib import contextmanager
from pathlib import Path

ACCESS_ACL = "system.posix_acl_access"


@contextmanager
def download_deadline(seconds=75):
    """Bound elapsed transfer time as well as each urllib socket operation."""
    def expired(*_):
        raise TimeoutError("feed download exceeded its overall deadline")

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextmanager
def feed_file(path, limit):
    path = Path(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_PATH)
    try:
        try:
            descriptor = os.open(path.name, flags, dir_fd=directory)
        except OSError as error:
            if error.errno != errno.ELOOP:
                raise
            # Pin the configured link through validation and readlink.
            link = os.open(path.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
            try:
                owners = (0, os.geteuid(), os.fstat(directory).st_uid)
                if os.fstat(link).st_uid not in owners:
                    raise ValueError(f"untrusted feed symlink owner for {path}") from error
                target = os.readlink("", dir_fd=link)
            finally:
                os.close(link)
            descriptor = os.open(target, flags, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(descriptor, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path} must be a regular feed file")
        if limit is not None and info.st_size > limit:
            raise ValueError(f"{path} exceeds the feed file size limit")
        yield file


def feed_permission_findings(path):
    """Report inputs whose write permissions need operator review."""
    with feed_file(path, None) as file:
        opened = Path(os.readlink(f"/proc/self/fd/{file.fileno()}"))
        info = os.fstat(file.fileno())
    owners = {0, os.geteuid()}
    if info.st_uid not in owners or info.st_mode & 0o022:
        yield opened, info, "file"
    # Inspect the configured link's location as well as the actual archive's parents.
    configured = Path(path)
    for parent in dict.fromkeys((*configured.parents, *opened.parents)):
        info = parent.stat()
        if info.st_uid not in owners or info.st_mode & 0o022:
            yield parent, info, "directory"


def set_owner(descriptor, uid, gid):
    info = os.fstat(descriptor)
    if uid not in (-1, info.st_uid) or gid not in (-1, info.st_gid):
        os.fchown(descriptor, uid, gid)


def inherit_feed_access(descriptor, previous, mode=0o640):
    try:
        with feed_file(previous, None) as old:
            info = os.fstat(old.fileno())
            try:
                acl = os.getxattr(old.fileno(), ACCESS_ACL)
            except OSError as error:
                if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                    raise
                acl = None
    except FileNotFoundError:
        os.fchmod(descriptor, mode)
        return
    set_owner(descriptor, -1, info.st_gid)
    if acl is not None:
        os.setxattr(descriptor, ACCESS_ACL, acl)
    # Keep prior group access within the updater's maximum mode.
    os.fchmod(descriptor, mode & (0o700 | stat.S_IMODE(info.st_mode)))


def replace_feed(candidate, previous):
    with feed_file(candidate, None) as file:
        inherit_feed_access(file.fileno(), previous)
    os.replace(candidate, previous)

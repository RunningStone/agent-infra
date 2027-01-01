"""Open the ten approved NODEB entries by fd and build the bounded local wire."""
from contextlib import ExitStack
import errno
import os
from pathlib import Path
import stat
import struct

SOURCE = Path("@@NODEB_HOME@@/@@REMOTE_PUBLICATION_SOURCE_REL@@")
OWNER, GROUP = int("@@REMOTE_OPERATOR_UID@@"), int("@@REMOTE_OPERATOR_GID@@")
MAX = 1 << 20
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC


def frame(status, body=b""):
    return struct.pack("!BI", status, len(body)) + body


def classify(error, missing):
    if error.errno == errno.ENOENT:
        return missing
    if error.errno in (errno.ELOOP, errno.ENOTDIR):
        return 3
    return 8


def snapshot(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def item(root, name):
    try:
        directory = os.open(name, DIR, dir_fd=root)
    except OSError as error:
        return frame(classify(error, 1))
    with ExitStack() as stack:
        stack.callback(os.close, directory)
        state = os.fstat(directory)
        if (state.st_uid, state.st_gid, stat.S_IMODE(state.st_mode)) != (OWNER, GROUP, 0o700):
            return frame(5)
        try:
            fd = os.open("publication.json", FILE, dir_fd=directory)
        except OSError as error:
            return frame(classify(error, 2))
        with os.fdopen(fd, "rb", buffering=0) as source:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return frame(4)
            if ((before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) != (OWNER, GROUP, 0o600)
                    or before.st_nlink != 1):
                return frame(5)
            if before.st_size > MAX:
                return frame(6)
            try:
                raw = source.read(before.st_size)
                after = os.fstat(fd)
                at_path = os.stat("publication.json", dir_fd=directory, follow_symlinks=False)
            except OSError as error:
                return frame(classify(error, 2))
            if len(raw) != before.st_size or snapshot(before) != snapshot(after) or snapshot(after) != snapshot(at_path):
                return frame(7)
            return frame(0, raw)


def payload(root=SOURCE, guard=lambda: None):
    with ExitStack() as stack:
        fd = os.open("/", DIR)
        stack.callback(os.close, fd)
        try:
            for component in root.parts[1:]:
                guard()
                fd = os.open(component, DIR, dir_fd=fd)
                stack.callback(os.close, fd)
        except OSError as error:
            return frame(classify(error, 1)) * 10
        root_info = os.fstat(fd)
        if root_info.st_uid != OWNER or root_info.st_gid != GROUP or root_info.st_mode & 0o022:
            return frame(5) * 10
        items = []
        for number in range(1, 11):
            guard()
            items.append(item(fd, f"publication-cfd-{number:02d}"))
        return b"".join(items)

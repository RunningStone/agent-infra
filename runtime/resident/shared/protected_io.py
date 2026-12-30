"""Bounded reads and atomic, durable per-Run records."""
import hashlib
import os
from pathlib import Path
import stat

from order_model import decode, encode, reject, relative


def read(path, limit, owner=None, mode=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        reject(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o022
               and (owner is None or info.st_uid == owner) and (mode is None or stat.S_IMODE(info.st_mode) == mode)
               and 0 < info.st_size <= limit, "protected file: " + Path(path).name)
        raw = stream.read(limit + 1)
        reject(len(raw) == info.st_size, "protected file changed length")
        return raw


def directory(path, owner=None):
    info = path.lstat()
    reject(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022
           and (owner is None or info.st_uid == owner), "protected directory: " + path.name)
    return path


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, value, mode=0o400, replace=False):
    write(path, encode(value), mode, replace)


def write(path, data, mode=0o400, replace=False):
    temp = path.with_name("." + path.name + "." + str(os.getpid()))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(fd, mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        if replace:
            os.replace(temp, path)
        else:
            os.link(temp, path, follow_symlinks=False)
    finally:
        temp.unlink(missing_ok=True)
        sync(path.parent)


def object_file(path, limit=32768, owner=None, mode=None):
    return decode(read(path, limit, owner, mode))


def file_at(root, name):
    """Open only plain, single-link files, with every directory traversed by fd."""
    parts = relative(name).parts
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, flags)
    try:
        for folder in parts[:-1]:
            new = os.open(folder, flags, dir_fd=fd)
            os.close(fd)
            fd = new
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    finally:
        os.close(fd)
    stream = os.fdopen(leaf, "rb")
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        stream.close()
        raise ValueError("only plain, single-link regular files")
    return stream, info


def artifact(root, name, limit):
    stream, info = file_at(root, name)
    with stream:
        reject(0 <= info.st_size <= limit, "artifact byte budget")
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
        after = os.fstat(stream.fileno())
        reject((after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)
               == (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink), "artifact changed while hashing")
    return dict(path=name, bytes=info.st_size, sha256=h.hexdigest())

"""One advisory lock and one atomic image. File names are fixed by installation."""
import fcntl
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from lf_protocol import decode, encode, need, same, isint, Wait


def protected(path, mode):
    meta = path.lstat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.geteuid()
         and stat.S_IMODE(meta.st_mode) == mode, "unprotected state")
    return meta


def safe_root(path):
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir()
         and path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o077, "state directory")


def read_image(path):
    st = protected(path, 0o600)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        need(os.path.samestat(st, os.fstat(f.fileno())), "image changed")
        raw = f.read(16*1024**2+1)
    need(len(raw) <= 16*1024**2, "ledger too big")
    return decode(raw)


def publish(path, value):
    raw = encode(value)
    need(len(raw) <= 16*1024**2, "oversize image")
    fd, name = tempfile.mkstemp(prefix=".lf-tx-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.lexists(name):
            os.unlink(name)


class Store:
    def __init__(self, root, lock, filename="state.json"):
        self.root = Path(root)
        self.lock = Path(lock)
        self.path = self.root / filename
        need(self.path.parent == self.root and self.path != self.lock, "state name")
        safe_root(self.root)
        need(self.lock.resolve(strict=True) == self.lock and self.lock.is_absolute(), "shared lock")
        self.lock_stat = protected(self.lock, 0o600)

    @contextmanager
    def transaction(self, initialize=None, *, held=None):
        safe_root(self.root)
        # Only the trusted upstream adapter supplies held. It must prove ownership on this thread.
        fd = os.open(self.lock, os.O_RDWR | os.O_NOFOLLOW) if held is None else None
        try:
            if held is None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise Wait("shared lock busy") from exc
            else:
                need(held() is True and initialize is None,"missing outer lock")
            def verify_lock():
                need((held() is True if held is not None else os.path.samestat(self.lock_stat, os.fstat(fd)))
                     and os.path.samestat(self.lock_stat, protected(self.lock, 0o600)), "other lock")
            verify_lock()
            fresh = initialize is not None
            if fresh:
                need(not os.path.lexists(self.path), "state already initialized")
                data = decode(encode(initialize))
                old = None
            else:
                data = read_image(self.path)
                old = encode(data)
            yield data
            verify_lock()
            if encode(data) != old:
                if fresh:
                    need(not os.path.lexists(self.path), "raced install")
                else:
                    need(encode(read_image(self.path)) == old, "foreign change")
                publish(self.path, data)
        finally:
            if held is None:
                os.close(fd)

    def read(self):
        with self.transaction() as data:
            return data

    def snapshot(self):
        """Read only a complete published image, including while the writer stages a new one.

        For observation only. No write, transition or resource decision may use this as a lock.
        A concurrent rename forces another read. Publishers never edit an image in place.
        """
        safe_root(self.root)
        for _ in range(4):
            need(os.path.samestat(self.lock_stat,protected(self.lock,0o600)),"other lock")
            st=protected(self.path,0o600)
            try:
                data=read_image(self.path)
            except ValueError:
                if os.path.samestat(st,protected(self.path,0o600)):
                    raise
                continue
            if os.path.samestat(st,protected(self.path,0o600)):
                need(os.path.samestat(self.lock_stat,protected(self.lock,0o600)),"lock replaced")
                return data
        raise Wait("moving state image")


class Booking:
    """@@SEAT_ADAPTER@@ and both site modules must receive this same instance/lock and active snapshot."""
    def __init__(self, state):
        self.state = state

    @contextmanager
    def atomic(self, expected_revision=None, *, held=None):
        with self.state.transaction(held=held) as data:
            ledger = data["snapshot_v1"]
            before = decode(encode(ledger))
            rev = before["revision"]
            need(isint(rev) and (expected_revision is None or same(expected_revision, rev)), "STALE")
            yield ledger, data
            need(ledger is data["snapshot_v1"] and same(ledger["revision"], rev) and
                 ledger["site"] == before["site"], "revision is controller-owned")
            if not same(ledger, before):
                ledger["revision"] = rev+1

    @contextmanager
    def transaction(self, expected_revision=None):
        with self.atomic(expected_revision) as (ledger, _):
            yield ledger

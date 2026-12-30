"""Files under eval-long/site.lock: the patient store, one-rename replacement, and reading @@DEFAULT_TEAM@@'s site.json.
site.json belongs to @@DEFAULT_TEAM@@. The site reads it and never writes it, so @@DEFAULT_TEAM@@ replaces it exactly as before."""
import os
import re
import stat
import sys
import tempfile
import time
from contextlib import contextmanager

from lf_protocol import Wait, decode, exact, isint, need, valid
from lf_store import Store

CLEAR = re.compile(r"(?:msg_[a-f0-9]{12}|e[0-9]+)")


class PatientStore(Store):
    """Same lock and image. Waits a few seconds for another lane instead of failing at once."""
    def __init__(self, *args, patience=4):
        super().__init__(*args)
        self.patience = patience

    @contextmanager
    def transaction(self, initialize=None, *, held=None):
        end = time.monotonic() + self.patience
        while True:
            inner = super().transaction(initialize, held=held)
            try:
                data = inner.__enter__()
                break
            except Wait as exc:
                if held is not None or str(exc) != "shared lock busy" or time.monotonic() >= end:
                    raise
                time.sleep(.05)
        try:
            yield data
        except BaseException:
            if not inner.__exit__(*sys.exc_info()):
                raise
        else:
            inner.__exit__(None, None, None)


def raw_file(path):
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid() and
         stat.S_IMODE(st.st_mode) == 0o400 and 0 < st.st_size <= 16384, "site.json 的属主、权限或大小不对")
    return path.read_bytes()


def swap(path, data, mode=0o400):
    fd, name = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.lexists(name):
            os.unlink(name)
    d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def booking(path, now):
    """@@DEFAULT_TEAM@@'s current statement of commitments that are not visible in the measurements. While @@DEFAULT_TEAM@@ has nothing to start,
    nobody refreshes the file; then its last figures still count in full, dated now. @@DEFAULT_TEAM@@'s own checks are not affected."""
    x = decode(raw_file(path))
    exact(x, "schema observed_at until unrealized_memory unrealized_root unrealized_data unrealized_cores "
             "io_ceiling_pct peer_clearance")
    need(x["schema"] == "@@NAMESPACE@@.eval-bookings/1" and all(isint(x["unrealized_"+k], 0, 2**50) for k in ("memory", "root", "data", "cores"))
         and isint(x["io_ceiling_pct"], 1, 100) and valid(x["peer_clearance"], CLEAR), "site.json form")
    if not (isint(x["observed_at"], now-600, now) and isint(x["until"], now+60, now+1800)):
        x.update(observed_at=now, until=now+1800)
    return x

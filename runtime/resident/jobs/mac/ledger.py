"""Who holds a share of the Mac: general jobs and development seats, in one file with one lock. It records, it stops nobody.

    put(state, name, row)      write or replace the row of this name; another owner's row of the same name is refused
    drop(state, name, owner)   take it out; doing it twice is fine
    rows(state)                all rows, {} if there is no file yet
    seats(state, now)          the development seats that count now

A row: kind "job" or "dev-slot", owner, cpus (number), memory_mib, disk_mib, until (UTC seconds, or null for open-ended), note.
How much of a seat's share still has to be kept free is told by the seat's own program (mac_seat.withheld): it depends on what its task uses now."""
import contextlib
import fcntl
import json
import os
import re
import time

SCHEMA = "agent-infra.mac-ledger/1"
FIELDS = {"kind", "owner", "cpus", "memory_mib", "disk_mib", "until", "note"}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,99}")


def _checked(name, row):
    number = lambda v, kinds: type(v) in kinds and v >= 0
    if not (type(name) is str and NAME.fullmatch(name) and type(row) is dict and set(row) == FIELDS and row["kind"] in ("job", "dev-slot") and type(row["owner"]) is str and row["owner"]
            and number(row["cpus"], (int, float)) and number(row["memory_mib"], (int,)) and number(row["disk_mib"], (int,)) and (row["until"] is None or number(row["until"], (int,)))
            and type(row["note"]) is str and len(row["note"]) <= 300):
        raise ValueError("not a ledger row: " + str(name)[:100])
    return row


@contextlib.contextmanager
def _held(state, seconds=20):
    fd = os.open(os.path.join(state, "ledger.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        until = time.monotonic() + seconds
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= until:
                    raise TimeoutError("the ledger is locked") from None
                time.sleep(.1)
        yield
    finally:
        os.close(fd)


def rows(state):
    try:
        with open(os.path.join(state, "ledger.json"), "rb") as f:
            told = json.loads(f.read())
    except FileNotFoundError:
        return {}
    if type(told) is not dict or told.get("schema") != SCHEMA or type(told.get("rows")) is not dict:
        raise ValueError("the ledger cannot be read")
    return {name: _checked(name, row) for name, row in told["rows"].items()}


def _write(state, value):
    path = os.path.join(state, "ledger.json")
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"schema": SCHEMA, "rows": value}, f, sort_keys=True, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.rename(path + ".new", path)


def put(state, name, row):
    _checked(name, row)
    with _held(state):
        now = rows(state)
        if name in now and now[name]["owner"] != row["owner"]:
            raise ValueError("this name belongs to another owner: " + name)
        _write(state, {**now, name: row})


def drop(state, name, owner):
    with _held(state):
        now = rows(state)
        if name in now:
            if now[name]["owner"] != owner:
                raise ValueError("this name belongs to another owner: " + name)
            del now[name]
            _write(state, now)


def seats(state, now):
    """The development seats that count now, in full."""
    return {name: row for name, row in rows(state).items() if row["kind"] == "dev-slot" and (row["until"] is None or row["until"] > now)}

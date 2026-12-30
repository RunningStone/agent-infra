"""The switch of this Mac (phase.json) in the moment of a first release. integration/phase.py writes the switch and uses this file as well.

Whoever lets a generic job or a seat go for the first time does the last two things inside still(): it looks at the switch once more, and it writes its
release intent to the disk. The switch is only ever written inside still() too, so the way back begins either before that look, and nothing is let go, or
after the intent is there, and then the job counts as let go and the way back treats it like one that runs.

The lock is held for a look and a small file, never for a question to NODEB, to Docker or to the queue. Order, from the outside in: jobs/worker.lock,
drive.lock, the queue lock or the lock of the Mac runner or admission.lock of the seat's driver, then this one, and inside it only the store of the seat.
The command that moves the switch keeps itself alone by a lock on the folder; it holds that one for minutes, and nobody who lets a job go asks for it."""
import contextlib
import fcntl
import json
import os
import time


@contextlib.contextmanager
def still(switch, seconds=10):
    """The switch does not turn inside the block. Waits its turn; a TimeoutError means that nothing was done."""
    fd, end = os.open(os.path.join(os.path.dirname(switch), "phase.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), time.monotonic() + seconds
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise TimeoutError("phase.lock was not free for %d seconds" % seconds) from None
                time.sleep(.05)
        yield
    finally:
        os.close(fd)


def read(switch):
    """(on trial?, allowed keys). A missing, unreadable or odd file and the way back mean trial with an empty list: the rule of integration/phase.py."""
    try:
        with open(switch, "rb") as stream:
            row = json.loads(stream.read())
        trial = row["phase"] == "trial"
        if (set(row) == {"schema", "phase", "allow", "changed_at", "go"} and row["schema"] == "agent-infra.phase/1" and row["phase"] in ("trial", "handed-over")
                and type(row["allow"]) is list and all(type(key) is str and key for key in row["allow"]) and type(row["changed_at"]) is int
                and (row["go"] is None if trial else type(row["go"]) is str and row["go"])):
            return trial, row["allow"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return True, []


def admits(switch, key):
    trial, allowed = read(switch)
    return not trial or key in allowed

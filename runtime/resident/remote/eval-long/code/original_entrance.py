"""What the original NODEB entrance has given out or signed away, from its own registration files. Read only.

It keeps one JSON file for each piece of work beside its program nodeb_admission.py, whose rules these are. The development seat asks for the cores,
bookings.py for memory and disk as well. A registration that is not understood is an error, never an empty answer."""
import fcntl
import json
import os
import re
import stat
from contextlib import contextmanager
from datetime import datetime, timedelta
from decimal import Decimal, ROUND_CEILING
from pathlib import Path

CORES = 12                                          # physical ones; the sibling of n is n + 12
CGROUPS = Path("/sys/fs/cgroup")


class Unclear(ValueError):
    """Not known just now: that entrance is choosing, or a registration cannot be read completely or does not agree with the machine."""


def need(ok, why):
    if not ok:
        raise ValueError(why)


def original(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o022 and 0 < info.st_size <= 1 << 20, "not protected")
        row = json.loads(stream.read())
    need(type(row) is dict, "not an object")
    return row


def size(row, *keys):
    """Bytes by the first of these that is given, as that entrance reads it: an old memory_max next to reserved_gib 0 is no claim. A bare number is GiB."""
    for key in keys:
        value = row.get(key)
        if value is None:
            continue
        if key.endswith("_bytes"):
            need(type(value) is int and value >= 0, key)
            return value
        number, unit = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([KMGT]?)(?:iB|B)?", str(value).strip()).groups()
        return int((Decimal(number) * 1024 ** "KMGT".index(unit or "G") * 1024).to_integral_value(ROUND_CEILING))
    return 0


def second(text):
    at = datetime.fromisoformat(text.replace("Z", "+00:00"))
    need(at.utcoffset() == timedelta(0), "time is not UTC")
    return at.timestamp()


def numbers(value):
    found = set()
    for part in value if type(value) is list else re.split(r"[\s,]+", (value or "").strip()):
        part = str(part) if type(part) is int else part
        if part:
            first, last = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", part).groups()
            need(int(first) <= int(last or first) < 2 * CORES, "CPU number")
            found.update(range(int(first), int(last or first) + 1))
    return found


class OriginalEntrance:
    """That entrance chooses under .admission.lock and goes round every pinned process. A development seat is pinned before it is booked, so with the
    lock free here either its choice is already registered, or its next choice sees the seat."""
    QUIET = {"idle", "done", "retired", "completed", "exited", "released"}
    COMING = {"signed", "ticket", "scheduled"}
    NO_CORES = {"prep", "deploy", "management"}     # that entrance lets these stand without cores
    NOT_YET = NO_CORES | {"queued", "pending", "claimed", "waiting"}    # registered, but nothing of it runs that could be measured
    NAMED = ("cpus", "assigned_cpus", "excluded_siblings", "business_affinity")
    RESERVED = ("reserved_bytes", "reserved_gib", "memory_max")
    PEAK = ("signed_peak_bytes", "signed_peak_gib", "peak_bytes", "peak_gib")

    def __init__(self, folder):
        self.folder = Path(folder)

    @contextmanager
    def still(self):
        fd = os.open(self.folder / ".admission.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def each(self, look):
        """look(name, registration) for every one of them, in one hold of its lock."""
        name = "the folder"
        try:
            with self.still():
                found = []
                for path in sorted(self.folder / one for one in os.listdir(self.folder) if one.endswith(".json")):     # glob would say nothing when it may not look
                    name = path.name
                    found.append(look(path.stem, original(path)))
            return found
        except BlockingIOError as why:
            raise Unclear("the original entrance is choosing cores right now") from why
        except (OSError, ValueError, KeyError, TypeError, AttributeError, ArithmeticError) as why:
            raise Unclear("the original entrance's registration cannot be read completely: " + name + ": " + (str(why) or type(why).__name__)[:200]) from why

    def __call__(self, now, until):
        """Both threads of every core that is held now or signed for before `until`."""
        return set().union(*self.each(lambda name, row: self.cores(row, now, until)))

    def claims(self, now):
        """What each of them may still take: every one that runs, and every one that is signed for now or for later."""
        return [row for row in self.each(lambda name, row: self.claim(name, row, now)) if row]

    def heavy(self, now, least):
        """The names of those that hold something now and have registered this much memory, no memory at all, or a peak that is no number."""
        def look(name, row):
            found = self.standing(row, now, now)
            if found is None or not found[1]:
                return None
            if row.get("control_group") and row.get("phase") not in self.NOT_YET:
                self._same(*self._unit_info(row))
            try:
                most = max(size(one, key) for one in [row, *found[0]] for key in self.PEAK + self.RESERVED)
            except (ValueError, AttributeError):
                return name
            return name if most >= least or most == 0 else None
        return [name for name in self.each(look) if name]

    def standing(self, row, now, until):
        """None when it holds nothing, else (its lanes that are at work, does it hold something now?, is it signed for a time before `until`?)."""
        lanes, phase = row.get("lanes_detail") or {}, row.get("phase")
        lanes = list(lanes.values()) if type(lanes) is dict else lanes
        at_work = [lane for lane in lanes if size(lane, *self.RESERVED) or lane.get("phase") not in self.QUIET | {"prep", None}]
        kept = size(row, *self.RESERVED)
        quiet = (phase in self.QUIET or row.get("lanes") == 0) and not kept and not at_work     # that entrance's own words
        if quiet and phase in self.QUIET and not row.get("lanes") and (
                row.get("released") is True or row.get("admission_state") == "released"
                or any(type(row.get(k)) is str and row[k].strip() for k in ("released_at", "retired_at", "end", "ended_at"))):
            return None                             # released: its old signed window counts no more
        if row.get("signed_start") or row.get("signed_end"):
            start, end = second(row["signed_start"]), second(row["signed_end"])
            need(start < end, "signed window")
            coming = start < until and now < end
        else:
            coming = phase in self.COMING           # signed without a window: at any time
        holds = not (quiet or phase in self.COMING or phase in {"prep", None} and not kept and not row.get("lanes") and not at_work)
        return (at_work, holds, coming) if holds or coming else None

    def cores(self, row, now, until):
        found = self.standing(row, now, until)
        if found is None:
            return set()
        at_work, holds, coming = found
        if holds and row.get("control_group") and row.get("phase") not in self.NOT_YET:
            self._same(*self._unit_info(row))
        named = set().union(*(numbers(one.get(k)) for one in [row, *at_work] for k in self.NAMED))
        need(named or not coming and not row.get("lanes") and row.get("phase") in self.NO_CORES and all(one.get("phase") in self.NO_CORES for one in at_work),
             "holds something but names no cores")
        return {n % CORES + more for n in named for more in (0, CORES)}

    def claim(self, name, row, now):
        found = self.standing(row, now, float("inf"))
        if found is None:
            return None
        at_work, holds, coming = found
        memory = max(size(row, *self.RESERVED), sum(size(lane, *self.RESERVED) for lane in at_work), size(row, *self.PEAK, *self.RESERVED) if coming else 0)
        need(memory > 0, "holds something but names no memory")
        need(row.get("disk_mib") is None or type(row["disk_mib"]) is int and row["disk_mib"] >= 0, "disk_mib")
        used, closing = self.usage(row) if holds and row.get("control_group") and row.get("phase") not in self.NOT_YET else (0, False)
        out = dict(name=name, threads=self.cores(row, now, float("inf")), memory=memory, used=used, disk_mib=row.get("disk_mib"))
        if closing:
            out["closing"] = True
        return out

    @staticmethod
    def _unit_info(row):
        unit, dev, inode = row["control_group"], row["cgroup_dev"], row["cgroup_inode"]
        need(type(unit) is str and unit.startswith("/") and ".." not in Path(unit).parts, "control_group")
        need(type(dev) is int and type(inode) is int, "cgroup_dev")
        return CGROUPS / unit[1:], (dev, inode)

    @staticmethod
    def _same(group, expected):
        """True when the unit directory matches (dev, inode); None when absent. An error when another unit or file sits there."""
        try:
            info = group.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        need(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == expected, "it says it runs, but its unit is gone or is another one")
        return True

    @classmethod
    def usage(cls, row):
        """(used_bytes_or_none, closing). Closing means the unit directory is gone or its cgroup.events has populated 0."""
        group, expected = cls._unit_info(row)
        if cls._same(group, expected) is None:
            return 0, True
        try:
            events = dict(line.split() for line in (group / "cgroup.events").read_text().splitlines())
            empty = events["populated"] == "0"
        except (OSError, ValueError, KeyError):
            empty = False
        if cls._same(group, expected) is None or empty:
            return 0, True
        try:
            stats = dict(line.split() for line in (group / "memory.stat").read_text().splitlines())
            found = int(stats["anon"]) + int(stats["shmem"]) + int(stats["kernel"]) - int(stats["slab_reclaimable"])
        except (OSError, ValueError, KeyError):
            found = None
        if cls._same(group, expected) is None:
            return 0, True
        return found, False

    @staticmethod
    def used(row):
        """The memory of its unit that the kernel cannot take back: anonymous pages, shared memory and the kernel's own. The page cache is not in it,
        because MemAvailable counts that as free. None when it cannot be read or 0 while closing. An error when the unit is another one."""
        return OriginalEntrance.usage(row)[0]

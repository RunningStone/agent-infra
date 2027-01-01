"""@@DEFAULT_TEAM@@ side of the third slot. Used inside the long, short and scoring processes, under the original site.lock.
It only subtracts what the development seat may take. It never vetoes, never writes a ledger and asks for no extra evidence.
The seat takes any four cores of the pool, so the cores come from the occupancy file. While that file says nothing usable and the
seat may still be alive, @@DEFAULT_TEAM@@ keeps off the whole pool: our user manager is not given the cpuset controller, so no control group
says which cores a seat has, and the affinity of single processes proves nothing.

    import lf_eval_light; lf_eval_light.install(dev_hooks, pool, site_pool)     # before the first admission
"""
import json
import os
import stat
import time
from pathlib import Path

from lf_fixed_cores import CORES, MOST, POOL, TIERS, UNIT, allowed, threads

MIB = 1 << 20
SCHEMA = "@@NAMESPACE@@.lf-dev-occupancy/1"
GENERATION = "@@GENERATION@@"
FOLLOWS_POOL = True                                             # the site gives out cores beyond CORES only when it reads this here
UNKNOWN = "lf-dev-occupancy-unread"
FRESH = 20
GROUP = "/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/app.slice/" % (os.getuid(), os.getuid())+UNIT


def peaks(size):
    """(memory, root, data): peak plus standing overhead; staging on root; always the root disk."""
    return (size[1]+128)*MIB, (TIERS[size]["disk_mib"]+256+32)*MIB, 0


MEMORY, ROOT, _ = peaks(MOST)
REST = threads(n for n in POOL if n not in CORES)                # with CORES, the whole pool


def read(path, uid):
    """The occupancy file, or None when it is missing, foreign, torn or not understood."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not (stat.S_ISREG(st.st_mode) and st.st_uid == uid and st.st_nlink == 1
                    and not st.st_mode & 0o022 and 0 < st.st_size <= 65536):
                return None
            x = json.loads(f.read(65537))
        if x["schema"] != SCHEMA or x["generation"] != GENERATION or type(x["at"]) is not int or type(x["revision"]) is not int or x["revision"] < 0:
            return None
        jobs = x["jobs"]
        if type(jobs) is not list or len(jobs) > 1:
            return None
        for j in jobs:
            if type(j["run"]) is not str or type(j["threads"]) is not list or not all(type(n) is int for n in j["threads"]):
                return None
        return x
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def alive(group):
    """Is any process left in the seat's control group? Unknown counts as yes. A seat that is booked but not started
    needs no share here: it checks @@DEFAULT_TEAM@@'s tickets again, under the same lock, before it starts."""
    try:
        if not group.parent.is_dir():
            return True                                         # not the layout we know
        try:
            rows = dict(x.split() for x in (group/"cgroup.events").read_text().splitlines())
        except (FileNotFoundError, NotADirectoryError):
            return False                                        # no unit, no process
        return rows["populated"] != "0"
    except (OSError, ValueError, KeyError):
        return True


class EvalLight:
    eval_light = True

    def __init__(self, pool, fixed_cores, path, booking_digest, clock=lambda: int(time.time()), uid=None, holding=lambda: None, group=None):
        self.pool, self.fixed_cores, self.path = pool, tuple(fixed_cores), Path(path)
        self.holding, self.memo, self.group = holding, (None, None), Path(group or GROUP)
        self.booking_digest, self.clock, self.uid = booking_digest, clock, os.getuid() if uid is None else uid

    def occupied(self):
        """(revision, Booking or None, further threads to keep off). A ticket in a fresh list costs its own four cores. In every other
        case, an empty list included, the control group decides: nothing alive costs nothing, anything else costs the size of one
        seat and every core it could be on. A unit that is alive without a ticket is being prepared or was not proven gone.
        A measured use is never subtracted: MemAvailable is read in another round."""
        x = read(self.path, self.uid)
        fresh = x is not None and 0 <= self.clock()-x["at"] <= FRESH
        revision = x["revision"] if x else 0
        listed = fresh and bool(x["jobs"])
        if not listed and not alive(self.group):
            return revision, None, []
        if listed:
            job = x["jobs"][0]
            cores = tuple(sorted({n % 12 for n in job["threads"]}))
            if allowed(cores) and sorted(job["threads"]) == threads(cores) and job["run"] != UNKNOWN:
                try:
                    return revision, self.pool.Booking("development", job["run"], cores, *peaks(MOST), (0, 0, 0)), []
                except ValueError:                              # an unusable run name must not stop @@DEFAULT_TEAM@@
                    pass
        return revision, self.pool.Booking("development", UNKNOWN, CORES, *peaks(MOST), (0, 0, 0)), list(REST)

    def verdict(self):
        """One answer per hold of site.lock. The site writes only under that lock, so only the clock could change it."""
        owner = self.holding()
        if owner is None:
            return self.occupied()
        if self.memo[0] is not owner:
            self.memo = (owner, self.occupied())
        return self.memo[1]

    def view_locked(self, phase, subject):
        revision, booking, rest = self.verdict()
        return dict(revision=revision, booking_sha256=self.booking_digest(), peer=None, booking=booking, protected_threads=list(rest))

    def apply_locked(self, phase, subject, revision, booking_sha256, allocation, peers, evidence):
        return True

    def idle_for_exclusive(self):
        """A readable empty list may age: under site.lock, the writer publishes a
        reservation before committing it, and clears the list only after return.
        The cgroup must also be empty, including while a box is being prepared."""
        row = read(self.path, self.uid)
        return (row is not None and row["at"] <= self.clock()
                and row["jobs"] == [] and not alive(self.group))


def install(dev_hooks, pool, site_pool):
    provider = EvalLight(pool, CORES, site_pool.GEN_ROOT/"lf-site/ledger/dev-occupancy.json", site_pool.pinned_digest,
                         holding=lambda: getattr(site_pool._lock, "owner", None))
    dev_hooks.install_site(provider)
    return provider

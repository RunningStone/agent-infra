"""What @@DEFAULT_TEAM@@ has taken on @@REMOTE_NODE@@, read from @@DEFAULT_TEAM@@'s own originals under site.lock. Read only.
Used by the site service before the development seat may take anything. If one ticket cannot be read completely,
no new seat opens; @@DEFAULT_TEAM@@ itself never waits for this module."""
import errno
import json
import os
import re
import stat
from pathlib import Path

from given_back import cut_short                               # both from eval-long/code: shared with the booking table
from original_entrance import Unclear
from peer_usage import measure

from lf_fixed_cores import ALLOCATABLE, threads
from lf_protocol import LONG, MIB, RUN, SHORT, Wait, decode, digest, isint, need, valid

GONE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)               # not there, or a link, which @@DEFAULT_TEAM@@'s own readers refuse for good
SKIP = re.compile(r".*\.(unused-[0-9]+|cutoff\.json)")


def original(path, limit=1 << 20, read=decode):
    """Written by put_json (0600) or save (0400): the owner and 'nobody else can write' matter, not the exact mode."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1 and not st.st_mode & 0o022
             and 0 < st.st_size <= limit, "unprotected @@DEFAULT_TEAM@@ original: "+Path(path).name)
        return read(f.read(limit+1))


def ended(raw):
    """@@DEFAULT_TEAM@@'s result has fractions (usage.wall_seconds), which our own protocol refuses. Only that it is there counts."""
    need(type(json.loads(raw)) is dict, "@@DEFAULT_TEAM@@ result is not an object")


class EvalFacts:
    """permit(run) and accepted(run) are @@DEFAULT_TEAM@@'s own readers; siblings(cpu) reads sysfs; leftover(run) looks for live
    processes, containers and units of a ticket that is long past its return time."""
    def __init__(self, short_root, long_root, long_work, permit, accepted, reservation, siblings, leftover, root_device, device_of):
        self.short, self.long, self.work = Path(short_root), Path(long_root), Path(long_work)
        self.permit, self.accepted, self.reservation = permit, accepted, reservation
        self.siblings, self.leftover, self.root, self.device_of = siblings, leftover, root_device, device_of
        self.promised = set()                                   # threads that signed tickets still to come have named

    def rows(self, now):
        """(ledger rows of tickets that hold something, extra peaks of signed tickets still to come)."""
        rows, coming, promised = [], dict(memory=0, root=0, data=0, cores=0), set()
        for lane, one, signed in (("eval_short", self.short_row, self.short/"authority/approvals"),
                                  ("eval_long", self.long_row, self.long/"authority/approvals")):
            base = (self.short if lane == "eval_short" else self.long)/"runs"
            left = self.guard("replacements", lambda: cut_short(base.parent))
            if left:                                            # which of its papers count is known once receive.py has cleared it away
                raise Wait("the replacement of a signed @@DEFAULT_TEAM@@ ticket was cut short: "+", ".join(left))
            held = {}
            for name in sorted(os.listdir(base)):
                folder = base/name
                if SKIP.fullmatch(name) or not folder.is_dir():
                    continue
                need(valid(name, RUN), "unknown entry among @@DEFAULT_TEAM@@ runs: "+name)
                if (folder/"terminal.json").exists():
                    original(folder/"terminal.json", read=ended)
                    held[name] = None
                    continue
                if lane == "eval_long" and not self.guard(name, lambda: os.listdir(folder)):
                    continue                                    # made when it was signed, looked at by check: still a signed ticket to come
                held[name] = self.guard(name, lambda: one(folder, now))
            live = [r for r in held.values() if r]
            if len(live) > 1:
                raise Wait("two open tickets in one @@DEFAULT_TEAM@@ lane")
            rows += live
            if not live:
                # one slot per lane: the next ticket can only be one of them
                peaks = [self.may_come(lane, n, now) for n in sorted(os.listdir(signed)) if valid(n, RUN) and n not in held]
                promised.update(*(p["threads"] for p in peaks if p))
                for k in coming:
                    coming[k] += max([p[k] for p in peaks if p], default=0)
        self.promised = promised
        return sorted(rows, key=lambda r: (r["kind"], r["run"], r["contract_sha256"])), coming

    def may_come(self, lane, run, now):
        """An approval @@DEFAULT_TEAM@@'s own check refuses (old policy, half copied) cannot start, so it holds no share. If it becomes
        valid later it counts from the next round on, and @@DEFAULT_TEAM@@ then sees the seat in its own admission.
        One that could not be read this time says nothing about @@DEFAULT_TEAM@@'s next try: the seat waits."""
        try:
            return self.next_ticket(lane, run, now)
        except OSError as exc:
            if exc.errno in GONE:
                return None
            raise Wait("signed @@DEFAULT_TEAM@@ ticket "+run+" cannot be read: "+type(exc).__name__) from exc
        except (ValueError, KeyError, TypeError, AttributeError):
            return None

    @staticmethod
    def guard(name, read):
        try:
            return read()
        except Wait:
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise Wait("@@DEFAULT_TEAM@@ ticket "+name+" cannot be read completely: "+type(exc).__name__) from exc

    def row(self, kind, slot, run, contract, active, cores, extra, limits, until, device, staging):
        protected = set(extra)
        for c in cores:
            family = set(self.siblings(c))
            need(c in family, "CPU topology")
            protected |= family-{c}
        need(all(isint(limits[k], 1) for k in ("memory_mib", "disk_mib")) and len(cores) == limits["cpus"], "ticket size")
        devices = {device: limits["disk_mib"]*MIB}
        devices[self.root] = devices.get(self.root, 0)+staging*MIB
        return dict(kind=kind, run=run, contract_sha256=contract, slot=slot, phase="ACTIVE" if active else "RESERVED", cores=list(cores),
                    protected_threads=sorted(protected-set(cores)), memory_peak_bytes=limits["memory_mib"]*MIB, memory_seen_bytes=0, until=until,
                    devices=[dict(device=d, peak_bytes=n, seen_bytes=0) for d, n in sorted(devices.items())])

    def past(self, run, until, now):
        """A ticket without terminal.json long after its return time holds nothing only if nothing of it is alive."""
        if now <= until+600:
            return False
        if self.leftover(run):
            raise Wait("@@DEFAULT_TEAM@@ ticket "+run+" is overdue and still alive")
        return True

    def short_row(self, folder, now):
        ticket = original(folder/"armed.json")
        scope, until = ticket["scope"], ticket["return_by"]
        need(scope["run"] == folder.name and isint(until, 1), "short ticket identity")
        if self.past(folder.name, until, now):
            return None
        return self.row("eval_short", SHORT, folder.name, scope["contract"], (folder/"native-running.json").exists(), ticket["cpus"],
                        [t for t in ticket.get("affinity", []) if t not in ticket["cpus"]], scope["limits"], until, self.device_of(self.short/"runs"), 0)

    def long_row(self, folder, now):
        verified = self.accepted(folder.name)
        order, _, grant, contract = verified
        if self.past(folder.name, grant["return_by"], now):
            return None
        reserve = self.cores_only(verified)
        active = all((folder/name).exists() for name in ("consumed.json", "owner.json"))
        active = active and not any((folder/name).exists() for name in ("process.json", "exit-evidence.json"))      # its command is over: retiring
        return self.row("eval_long", LONG, folder.name, contract, active, reserve["cores"],
                        reserve["protected_threads"], order["limits"], grant["return_by"], self.device_of(self.work/folder.name), reserve.get("root_mib", 0))

    def cores_only(self, verified):
        """The reservation of a long ticket. One that does not say it is for its cores only has the whole node, from its signature on."""
        reserve = self.reservation(verified)
        if reserve.get("exclusive_scope") != "cores":
            raise Wait("an @@DEFAULT_TEAM@@ ticket has the whole node")
        return reserve

    def next_ticket(self, lane, run, now):
        if lane == "eval_short":
            order, approval, _, _ = self.permit(run)
            if approval["not_after"] <= now:
                return None
            limits, device, staging, named = order["limits"], self.device_of(self.short/"runs"), 0, ()      # it chooses when it starts
        else:
            verified = self.accepted(run)
            if verified[2]["cutoff"] <= now:
                return None
            limits, device = verified[0]["limits"], self.device_of(self.work)
            reserve = self.cores_only(verified)
            staging, named = reserve.get("root_mib", 0), [*reserve["cores"], *reserve["protected_threads"]]
        disk = limits["disk_mib"]*MIB
        on_root = device == self.root
        return dict(memory=limits["memory_mib"]*MIB+128*MIB, root=(disk if on_root else 0)+(staging+32)*MIB, data=0 if on_root else disk,
                    cores=0 if named else limits["cpus"],       # named cores already leave idle_cores: not asked for a second time
                    threads=threads({n % 12 for n in named}))


class OneBooking:
    """long_resources as the station sampler wants it, with the booking of this one round."""
    def __init__(self, resources, value):
        self.facts, self.sibling_set, self.value = resources.facts, resources.sibling_set, value

    def booked(self, _):
        return dict(self.value)


class SiteSampler:
    """One round for a seat decision: @@DEFAULT_TEAM@@'s tickets first, then the host counters, all inside site.lock."""
    LONGEST = 19000                                             # a seat with its start and its return

    def __init__(self, station, resources, booking, eval_facts, clock, original):
        self.station, self.resources, self.booking, self.eval, self.clock = station, resources, booking, eval_facts, clock
        self.original, self.why = original, None

    def others(self):
        """Threads promised to @@DEFAULT_TEAM@@ by either entrance, as far as a program can read it: the original entrance's registrations and @@DEFAULT_TEAM@@'s signed
        tickets. A promise that was only made in a conversation is not in here. None: not known, so no core may be taken. A box is pinned before its seat is booked, so
        with the original entrance's lock free either its choice is already registered, or its next choice sees the box."""
        try:
            self.why = None
            return self.original(self.clock(), self.clock()+self.LONGEST) | self.eval.promised
        except (Unclear, Wait) as exc:
            self.why = str(exc)
            return None

    def __call__(self, ledger):
        rows, coming = self.eval.rows(self.clock())
        for row in rows:
            if type(row) is not dict or row.get("kind") not in ("eval_short", "eval_long") or not valid(row.get("run"), RUN):
                raise Wait("unreadable @@DEFAULT_TEAM@@ occupancy")
            if row.get("phase") != "ACTIVE":
                raise Wait("@@DEFAULT_TEAM@@ is starting or retiring: "+row["run"])
            peak = row.get("memory_peak_bytes")
            if not isint(peak, 1):
                raise Wait("@@DEFAULT_TEAM@@ ticket "+row["run"]+" has no readable memory reservation")
            if row["kind"] == "eval_short" and peak > 24576 * MIB:
                raise Wait("exclusive short job holds NODEB: "+row["run"])
        value = self.booking(self.clock())
        ledger.update(booking_sha256=digest(value),
                      entries=sorted([e for e in ledger["entries"] if e["kind"] not in ("eval_short", "eval_long")]+rows,
                                     key=lambda r: (r["kind"], r["run"], r["contract_sha256"])))
        station = self.station(OneBooking(self.resources, value))
        peers = [(e["kind"][5:], e["run"], e["memory_peak_bytes"]) for e in rows]
        (booking, facts), seen = measure(peers, lambda: station(ledger))
        for row in rows:
            row["memory_seen_bytes"] = seen.get(row["run"], 0)  # what MemAvailable already lacks; unknown is nothing
        held = self.others()                                    # after the sample: the seat's box is pinned long before it is booked
        facts["held_threads"] = None if held is None else sorted(held)       # a registered seat is still refused on these
        facts["idle_cores"] = [] if held is None else [n for n in facts["idle_cores"] if n in ALLOCATABLE and not held & set(facts["siblings"][str(n)])]
        facts["manager_cores"] += coming["cores"]
        facts["memory_available"] -= coming["memory"]
        for name, other in (("root", "data"), ("data", "root")):
            facts[name+"_available"] -= coming[name]+(coming[other] if facts["root_device"] == facts["data_device"] else 0)
        facts["root_used"] += coming["root"]+(coming["data"] if facts["root_device"] == facts["data_device"] else 0)
        for k in ("memory_available", "root_available", "data_available"):
            facts[k] = max(0, facts[k])                         # nothing left: assess then answers "wait"
        return booking, facts

"""The real @@REMOTE_NODE@@ underneath the site service: the seat's user unit, its control group, the EP container.
Only fixed unit names and the pinned container are touched. No sudo, no signal outside the seat's own group."""
import json
import os
import signal
import subprocess
import time
from pathlib import Path

import lf_ipc as ipc
from lf_fixed_cores import UNIT, threads
from lf_limits import cgroup_view
from lf_memory import read_sample
from lf_policy import GATE
from lf_protocol import MIB, SLOTS, Refused, Wait, decode, digest, fields, isint, need, valid

RUNNER = "@@REMOTE_RUNNER_SERVICE@@"
OUTSIDE = (RUNNER, "devslot", "lf-dev")                          # programs of these units may not use the managed entry
CG = Path("/sys/fs/cgroup")
UNITS = Path.home()/".config/systemd/user"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(Path.home()), "XDG_RUNTIME_DIR": "/run/user/%d" % os.getuid(),
       "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/%d/bus" % os.getuid()}


def run(*argv, timeout=8):
    return subprocess.run(argv, check=True, timeout=timeout, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def systemctl(*words, timeout=8):
    return run("/usr/bin/systemctl", "--user", *words, timeout=timeout).decode()


def show(unit):
    keys = ("LoadState", "ActiveState", "SubState", "MainPID", "ControlGroup", "NeedDaemonReload", "FragmentPath", "ActiveEnterTimestampMonotonic", "InvocationID")
    return dict(x.split("=", 1) for x in systemctl("show", unit, "--property="+",".join(keys)).splitlines())


def runner_memory_limit(limits):
    """The full configured peak to reserve for a new seat, in bytes."""
    if "note" in limits:
        raise Wait(limits["note"])
    maximum = limits.get("memory.max", "")
    if maximum == "max":
        raise Wait("Runner memory.max is unlimited (max)")
    if not (maximum.isascii() and maximum.isdecimal() and len(maximum) <= 19):
        raise Wait("Runner memory.max is not a valid byte count")
    peak = int(maximum)
    if peak == 0:
        raise Wait("Runner memory.max is 0")
    if not isint(peak, 1):
        raise Wait("Runner memory.max is out of range")
    if limits.get("memory.swap.max") != "0":
        raise Wait("Runner memory.swap.max must be 0")
    return peak


class Host:
    def __init__(self, lane, workspaces, unit_sha256, box=UNIT):
        self.lane, self.workspaces, self.unit_sha256, self.box = Path(lane), Path(workspaces), unit_sha256, box
        self.kills = {}

    def fenced(self):
        return (self.lane/"STOP").exists()

    def boot(self):
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

    @staticmethod
    def group_of(pid):
        line, = Path("/proc/%d/cgroup" % pid).read_text().splitlines()
        need(line.startswith("0::/"), "control group form")
        return line[3:]

    @staticmethod
    def inside(path, unit):
        """The seat owns its sub-tree (Delegate=yes), so its main process may sit one group further down."""
        return path == unit or path.startswith(unit+"/")

    def main(self, unit, row=None):
        if row is None:
            row = show(unit)
        pid = int(row["MainPID"])
        me = ipc.process(pid) if pid > 1 else None
        if row["ActiveState"] not in ("active", "activating") or not me:
            need(row["ActiveState"] in ("inactive", "failed", "active", "activating", "deactivating"), "unit state")
            return None, row
        need(self.inside(self.group_of(pid), row["ControlGroup"]), "main process left its unit")
        return dict(pid=pid, ticks=me["ticks"]), row

    def is_operator(self, pid):
        group = self.group_of(pid)
        return not any(name in group for name in OUTSIDE)

    # ---- execution unit -----------------------------------------------------------------------------------------
    def box_main(self):
        me, row = self.main(self.box)
        need(me or row["ActiveState"] in ("inactive", "failed"), "execution unit is still stopping")
        return me

    def box_start(self):
        row = show(self.box)
        need(row["LoadState"] == "loaded" and row["ActiveState"] in ("inactive", "failed"), "execution unit not ready")
        if row["NeedDaemonReload"] == "yes":
            raise Wait(self.box + " is waiting for the @@REMOTE_NODE@@ user systemd reload")
        need(row["NeedDaemonReload"] == "no", "execution unit not ready")
        self.sweep_tmp()
        if row["ActiveState"] == "failed":
            systemctl("reset-failed", self.box)
        systemctl("start", self.box, timeout=15)
        me, _ = self.main(self.box)
        need(me, "execution unit did not start")
        return me

    def sweep_tmp(self):
        """Only the seat's private /tmp, only while no seat exists."""
        root = self.lane/"box-tmp"
        need(root.resolve(strict=True) == root and root.stat().st_uid == os.getuid(), "step tmp")
        for folder, dirs, files in os.walk(root, topdown=False, followlinks=False):
            for n in files:
                os.unlink(os.path.join(folder, n))
            for n in dirs:
                p = os.path.join(folder, n)
                os.unlink(p) if os.path.islink(p) else os.rmdir(p)

    def box_stop(self, identity):
        me, row = self.main(self.box)
        if me:
            need(me == identity, "another execution unit run")
            systemctl("stop", self.box, timeout=25)
        end = time.monotonic()+20
        while show(self.box)["ActiveState"] not in ("inactive", "failed"):
            need(time.monotonic() < end, "execution unit still stopping")
            time.sleep(.2)

    def box_empty(self, identity, child):
        row = show(self.box)
        if row["ActiveState"] not in ("inactive", "failed"):
            return False
        group = CG/(row["ControlGroup"] or "/user.slice/user-%d.slice/user@%d.service/app.slice/%s" % (os.getuid(), os.getuid(), self.box))[1:]
        return not group.exists() or not self.pids(group)

    @staticmethod
    def pids(group):
        found, stack = set(), [group]
        while stack:
            folder = stack.pop()
            try:
                found.update(map(int, (folder/"cgroup.procs").read_text().split()))
                stack.extend(p for p in folder.iterdir() if p.is_dir() and not p.is_symlink())
            except (FileNotFoundError, OSError):
                continue
        return found

    def unit_path(self, identity):
        """The unit's own group, whatever sub-group its main process moved to."""
        need(ipc.alive(identity), "execution unit gone")
        parts = self.group_of(identity["pid"]).split("/")
        need(parts.count(self.box) == 1, "not the execution unit")
        return "/".join(parts[:parts.index(self.box)+1])

    def group(self, identity):
        return CG/self.unit_path(identity)[1:]

    def members(self, identity):
        return sorted(self.pids(self.group(identity))-{identity["pid"]})

    def signal_tree(self, identity, name):
        group = self.group(identity)
        sig = getattr(signal, "SIG"+name)
        for pid in sorted(self.pids(group)-{identity["pid"]}):
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                if self.inside(self.group_of(pid), str(group)[len(str(CG)):]):
                    signal.pidfd_send_signal(fd, sig)
            except (FileNotFoundError, ProcessLookupError):
                pass
            finally:
                os.close(fd)
        if name == "KILL":
            n = self.kills[identity["ticks"]] = self.kills.get(identity["ticks"], 0)+1
            if n > 5:                                           # a tree that keeps forking: the kernel removes all of it
                (group/"cgroup.kill").write_text("1")

    def confine(self, identity, cores):
        """There is no cpuset controller here, so a program could widen its own affinity. Put it back every second."""
        allowed = set(threads(cores))
        for pid in self.pids(self.group(identity)):
            try:
                for task in os.listdir("/proc/%d/task" % pid):
                    if not os.sched_getaffinity(int(task)) <= allowed:
                        os.sched_setaffinity(int(task), allowed)
            except (FileNotFoundError, ProcessLookupError):
                continue

    def dropin(self, unit):
        path = UNITS/(unit+".d")/"90-@@NAMESPACE@@-lf-limits.conf"
        return digest(path.read_bytes()) if path.is_file() and not path.is_symlink() else "absent"

    def box_view(self, identity, cores):
        _, row = self.main(self.box)
        path = Path(row["FragmentPath"])
        since = int(row["ActiveEnterTimestampMonotonic"])/1e6+time.time()-time.monotonic()
        newest = max(p.stat().st_mtime for p in (path, UNITS/(self.box+".d")/"90-@@NAMESPACE@@-lf-limits.conf"))
        free = os.statvfs(self.workspaces)
        deployment = dict(persistent_sha256=self.dropin(self.box), source_matches=digest(path.read_bytes()) == self.unit_sha256,
                          recreated=row["NeedDaemonReload"] == "no" and since >= newest, all_descendants=True,
                          disk_ok=free.f_bavail*free.f_frsize > 31000*MIB)
        return cgroup_view(self.box, identity["pid"], identity["ticks"], self.unit_path(identity), cores, deployment)

    def memory(self, identity, who, clock):
        group = self.group(identity)
        return read_sample(group, who, lambda path, _: ipc.alive(identity) and self.group(identity) == path, clock)

    def usage(self, identity, step):
        group = self.group(identity)
        cpu = dict(x.split() for x in (group/"cpu.stat").read_text().splitlines())
        return dict(cpu_ms=int(cpu["usage_usec"])//1000, memory_peak_bytes=int((group/"memory.peak").read_text()), gpu_ms=0, vram_peak_bytes=0)

    def occupancy(self, paths):
        seen, total, end = set(), 0, time.monotonic()+10
        for root in [*paths, self.lane/"box-tmp"]:
            for folder, dirs, files in os.walk(root, followlinks=False):
                for n in files:
                    try:
                        s = os.lstat(os.path.join(folder, n))
                    except OSError:
                        continue
                    if (s.st_dev, s.st_ino) not in seen:
                        seen.add((s.st_dev, s.st_ino))
                        total += s.st_blocks*512
                if time.monotonic() > end:
                    return total                                # a lower bound; the next round starts again
        return total

    def runner_limits(self):
        """Looked at only. The resident Runner and its limits belong to @@DEVSLOT_OWNER@@."""
        try:
            row = show(RUNNER)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            if isinstance(exc, subprocess.CalledProcessError) and b"LoadState=not-found" in (exc.stdout or b"").splitlines():
                return dict(note="Runner unit not found")
            return dict(note="Runner unit cannot be read ("+type(exc).__name__+")")
        if row.get("LoadState") != "loaded":
            return dict(note="Runner unit not found" if row.get("LoadState") == "not-found" else "Runner unit is not loaded")
        if row.get("MainPID") == "0":
            return dict(note="Runner main process not running")
        group = row.get("ControlGroup", "")
        if not group.startswith("/") or group == "/" or ".." in group.split("/"):
            return dict(note="Runner control group is missing or invalid")
        try:
            me, _ = self.main(RUNNER, row)
        except (OSError, ValueError, KeyError) as exc:
            return dict(note="Runner main process cannot be verified ("+type(exc).__name__+")")
        if not me:
            return dict(note="Runner main process not running")
        g, limits = CG/group[1:], dict(pid=me["pid"])
        for name in ("memory.max", "memory.swap.max", "cpu.max"):
            try:
                limits[name] = (g/name).read_text(encoding="ascii").strip()
            except (OSError, UnicodeError) as exc:
                key = "cpu_note" if name == "cpu.max" else "note"
                limits.setdefault(key, "Runner "+name+" cannot be read ("+type(exc).__name__+")")
        try:
            if not ipc.alive(me):
                limits["note"] = "Runner main process disappeared while reading limits"
        except (OSError, ValueError) as exc:
            limits["note"] = "Runner main process cannot be verified ("+type(exc).__name__+")"
        return limits


class EP:
    """The three-slot container: identity on every use, ep-native.py for facts and the one reload verb."""
    def __init__(self, docker, socket, binding, names):
        self.docker, self.socket, self.binding, self.names = str(docker), str(socket), Path(binding), names
        self.seen = (0, None)

    def call(self, *words, timeout=8):
        return run(self.docker, "--host", "unix://"+self.socket, *words, timeout=timeout)

    def container(self):
        x = decode(self.binding.read_bytes())
        need(x["generation"] == self.names["generation"] and valid(x["nodeb_ep"], __import__("re").compile("[0-9a-f]{64}")), "EP binding")
        return x["nodeb_ep"]

    def verify(self, station, gate, results):
        at, answer = self.seen
        if time.monotonic()-at < 2:
            return answer
        cid = self.container()
        row, = json.loads(self.call("inspect", "--type", "container", cid))
        mounts = {m["Destination"]: (m["Source"], m["RW"]) for m in row["Mounts"]}
        answer = (row["Id"] == cid == self.names["container"] and row["State"]["Running"] is True and row["Config"]["User"] == "64:64"
                  and row["HostConfig"]["ReadonlyRootfs"] is True and row["HostConfig"]["Privileged"] is False
                  and row["HostConfig"]["Memory"] == row["HostConfig"]["MemorySwap"]
                  and mounts.get("/run/@@NAMESPACE@@/lf-dev-admission") == (str(gate.parent), False)
                  and mounts.get("/run/@@NAMESPACE@@/a2-results") == (str(results), False))
        self.seen = (time.monotonic(), answer)
        return answer

    def settled(self, data):
        """The container itself reads the new 98 gate: twice in a row, the same bytes and the same time stamp."""
        look = ("import os,hashlib;f=open(%r,'rb');s=os.fstat(f.fileno());print(hashlib.sha256(f.read(4097)).hexdigest(),s.st_mtime_ns,s.st_size)" % GATE)
        last, end = None, time.monotonic()+4
        while time.monotonic() < end:
            seen = self.call("exec", "--user", "64:64", self.container(), "/usr/bin/python3", "-IBS", "-c", look).decode().split()
            if seen[0] == digest(data) and seen == last:
                return True
            last = seen
            time.sleep(.1)
        return False

    def __call__(self, verb):
        return json.loads(self.call("exec", "--user", "64:64", self.container(), "/usr/bin/python3", "-IBS", "/opt/@@NAMESPACE@@/ep-native.py", verb))


def leftover(run, ep):
    """Anything alive of an overdue @@DEFAULT_TEAM@@ ticket: a container with its label, or a process in a unit named after it."""
    if ep.call("ps", "--no-trunc", "--quiet", "--filter", "label=@@NAMESPACE@@.eval="+run).strip():
        return True
    for p in Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                if p.stat().st_uid == os.getuid() and run in (p/"cgroup").read_text():
                    return True
            except (FileNotFoundError, ProcessLookupError):
                continue
    return False

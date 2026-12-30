"""First and last process of one job's unit on NODEB. Taken from the guard of the installed @@EXTERNAL_SCORER_STEM@@ workflow.

fd 0  the shared lock that this environment asks for, already held by the runner (same open file description), else /dev/null; the job never receives it
fd 1  the runner's record, one JSON object per line; the job never receives this descriptor
fd 2  the job's combined output

Exit: the job's own code, 97 refused before it started, 66 it left processes behind, 128+N stopped by signal N.
The guard never exits while another process of this unit is alive."""
import ctypes
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import time

KERNEL = {"tmpfs", "proc", "sysfs", "devtmpfs", "devpts", "mqueue", "cgroup", "cgroup2", "ramfs", "hugetlbfs", "autofs",
          "securityfs", "debugfs", "tracefs", "configfs", "fusectl", "pstore", "bpf", "efivarfs", "binfmt_misc", "nsfs"}
LEAVE_GRACE = 5
EVERY = 1
SHOWN = 3
stopped, before = [], set()


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def note(event, **data):
    os.write(1, (json.dumps({"event": event, "ms": time.time_ns() // 10**6, **data}, sort_keys=True) + "\n").encode())


def group():
    row = Path("/proc/self/cgroup").read_text().strip()
    need(row.startswith("0::/") and "\n" not in row, "one cgroup v2 path")
    return row[3:], Path("/sys/fs/cgroup" + row[3:])


def others(folder):
    """Every process of this unit except the guard and those that were here before it (none, in a fresh unit)."""
    return {int(p) for p in (folder / "cgroup.procs").read_text().split()} - {os.getpid()} - before


def counters(folder):
    def one(name):
        try:
            return (folder / name).read_text().strip()
        except OSError:
            return None
    peak, swap = one("memory.peak"), one("memory.swap.peak")
    return {"memory_peak": int(peak) if peak else None, "swap_peak": int(swap) if swap else None,
            "memory_events": dict(row.split() for row in (one("memory.events") or "").splitlines()),
            "cpu_usec": int(dict(row.split() for row in (one("cpu.stat") or "usage_usec 0").splitlines())["usage_usec"])}


def writable_mounts(table):
    """Mount points of real file systems that this process could write to.

    An empty tmpfs over /data leaves the disk's own mount in the table, still marked rw but out of reach. The mount id of the
    opened path tells the two apart."""
    found = []
    for row in table.splitlines():
        left, right = row.split(" - ")
        fields, kind, options = left.split(), right.split()[0], right.split()[2].split(",")
        if kind in KERNEL or "rw" not in fields[5].split(",") or "ro" in options:
            continue
        path = fields[4].encode().decode("unicode_escape")
        try:
            fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            continue
        try:
            here = [x.split()[1] for x in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines() if x.startswith("mnt_id:")]
        finally:
            os.close(fd)
        need(len(here) == 1, "mount id of " + path)
        if here[0] == fields[0]:
            found.append(path)
    return found


def boundary(spec, folder):
    status = dict(row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines())
    need(os.getuid() == os.geteuid() == spec["uid"] > 0, "job account")
    need(status["NoNewPrivs"].strip() == "1" and int(status["CapEff"], 16) == 0, "no new privileges, no capability")
    seen = {"memory_max": (folder / "memory.max").read_text().strip(), "swap_max": (folder / "memory.swap.max").read_text().strip(),
            "cpu_max": (folder / "cpu.max").read_text().split(), "pids_max": (folder / "pids.max").read_text().strip()}
    need(seen["memory_max"] == str(spec["memory_bytes"]), "memory.max differs from the declared limit")
    need(seen["swap_max"] == "0", "swap is not disabled")
    need(seen["cpu_max"][0] != "max" and int(seen["cpu_max"][0]) == int(seen["cpu_max"][1]) * spec["cpus"], "cpu.max differs")
    need(seen["pids_max"] != "max", "no process limit")
    affinity = sorted(os.sched_getaffinity(0))
    need(spec["cpu"] is None or affinity == sorted(spec["cpu"]), "CPU affinity differs")
    need({name for _, name in socket.if_nameindex()} == {"lo"}, "network is not loopback only")
    for name in spec["hidden"]:
        need(not os.path.lexists(name), "control path is visible: " + name)
    writable = writable_mounts(Path("/proc/self/mountinfo").read_text())
    need(set(writable) == set(spec["writable"]), "writable mounts: " + ",".join(sorted(writable))[:300])
    for name in spec["readonly"]:
        need(os.statvfs(name).f_flag & os.ST_RDONLY, "input is writable: " + name)
    return {**seen, "affinity": affinity, "writable": sorted(set(writable))}


def lock(spec):
    info = os.fstat(0)
    if spec["lock"] is None:
        need(stat.S_ISCHR(info.st_mode) and info.st_rdev == os.stat("/dev/null").st_rdev, "a job without a lock was given a descriptor")
        return
    need(stat.S_ISREG(info.st_mode) and [info.st_dev, info.st_ino] == spec["lock"], "standard input is not the shared lock")
    fcntl.flock(0, fcntl.LOCK_EX | fcntl.LOCK_NB)   # the runner's own open file description: this succeeds only if this very lock is ours


def sample(folder, peak):
    """The processes' own memory: anonymous pages of the whole unit, without the file cache that memory.peak also counts."""
    try:
        rows = dict(row.split() for row in (folder / "memory.stat").read_text().splitlines())
        peak[0], peak[1] = max(peak[0] or 0, int(rows["anon"])), peak[1] + 1
    except (OSError, ValueError, KeyError):
        pass


def finish_others(folder, grace):
    """Wait, then TERM, then KILL, until this unit holds no process but the guard. Returns how many had to be stopped."""
    def reap():
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass
        return others(folder)
    end, left = time.monotonic() + grace, reap()
    while left and time.monotonic() < end:
        time.sleep(.05)
        left = reap()
    count = len(left)
    if left:
        note("leftovers", pids=sorted(left)[:50])
    for number, pause in ((signal.SIGTERM, 2), (signal.SIGKILL, 1)):
        end = time.monotonic() + pause
        while left:
            for pid in left:
                try:
                    os.kill(pid, number)
                except ProcessLookupError:
                    pass
            time.sleep(.1)
            left = reap()
            if number == signal.SIGTERM and time.monotonic() > end:
                break
    return count


def main(path):
    global before
    libc = ctypes.CDLL(None, use_errno=True)
    spec = json.loads(Path(path).read_text())
    name, folder = group()
    before = others(folder)
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, lambda n, _: stopped.append(n))
    try:
        need(libc.prctl(36, 1, 0, 0, 0) == 0 and libc.prctl(4, 0, 0, 0, 0) == 0, "subreaper or record protection")
        if not spec["huge_pages"]:                  # every process of the job inherits it, across fork and exec
            need(libc.prctl(41, 1, 0, 0, 0) == 0 and libc.prctl(42, 0, 0, 0, 0) == 1, "huge pages are still enabled")
        lock(spec)
        note("locked", cgroup=name, pid=os.getpid(), already_here=len(before))
        observed = boundary(spec, folder)
        need(spec["argv"][0] == "/usr/bin/bwrap" and "--unshare-all" in spec["argv"] and "--clearenv" in spec["argv"] and "--share-net" not in spec["argv"],
             "the job must run in its own sandbox")
        need(not stopped, "stopped before start")
        note("checked", **observed)
        time.sleep(SHOWN)                           # the runner reads this unit's limits from outside once it sees "checked"; a command that ends at once would take the unit away first
        need(not stopped, "stopped before start")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        note("refused", reason=str(problem)[:500])
        return 97
    child = subprocess.Popen(spec["argv"], cwd=spec["stage"], env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, stdin=subprocess.DEVNULL, stdout=2, stderr=2)
    note("started", pid=child.pid)
    code, peak, turn = None, [None, 0], 0
    while code is None and not stopped:
        try:
            code = child.wait(.2)
        except subprocess.TimeoutExpired:
            now = time.monotonic()
            if now >= turn:
                sample(folder, peak)
                turn = now + EVERY
    note("command", code=code, signal=stopped[:1])
    left = finish_others(folder, 0 if stopped else LEAVE_GRACE)
    note("finished", code=code, left=left, signal=stopped[:1], anon_peak=peak[0], samples=peak[1], **counters(folder))
    if stopped:
        return 128 + stopped[0]
    return 66 if left else code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

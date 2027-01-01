"""Measure the A2 write domain and run its soft stop. The hard limit is the filesystem capacity itself."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from coexist import GIB, need
from owner_boundary import CONTROL, ENTRY
import write_domain

MIB = 1024**2
SOFT = 15 * GIB
HARD = 16 * GIB                 # every extra block on the NODEB root disk that this Run causes
# The 312 MiB outside the image is a budget the owner accepted, not a hard limit. Receipts are measured. Host logs are
# watched as the growth of ALL of /var/log: rotation between two samples can hide some, and other users add to it.
# Growth beyond the margin raises an alert and counts towards the 15 GiB soft stop. EP files are bounded by rotation.
RECEIPT_LIMIT = 32 * MIB
RECEIPT_SOFT = 24 * MIB
LOG_CHARGE = 256 * MIB          # margin for host log growth over the whole Run, including the 8 MiB below
UNREAD_LOGS = 8 * MIB           # ESTIMATE: tailscaled's own root-only buffer, and lines before the baseline
LOG_ROOT = Path("/var/log")
_LOGS = None
NATIVE_CHARGE = 24 * MIB        # native_bound(): rotated daemon logs, container log, job records. Scratch is memory.
CONTAINER_LOG = 4 * MIB         # existing docker limit of the EP: max-size 2m, max-file 2
RECORDS = MIB                   # one startd history row and the transfer rows of one job
EP_LOGS = {"MasterLog", "SharedPortLog", "StartLog", "ProcLog", "StarterLog", "StarterLog.slot1", "StarterLog.slot2",
           "StarterLog.testing"}
EP_ROWS = {"startd_history", "transfer_history"}
GRACE = 15
MEMORY_WARN, MEMORY_LOW = 45 * GIB, 40 * GIB   # whole-host MemAvailable while A2 runs; A2 itself is never stopped for it
SYSTEMCTL = "/usr/bin/systemctl"
ENV = {"PATH": "/usr/bin:/bin", "HOME": "@@NODEB_HOME@@", "LANG": "C",
       "XDG_RUNTIME_DIR": "/run/user/@@REMOTE_OPERATOR_UID@@", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/@@REMOTE_OPERATOR_UID@@/bus"}


def allocated(path, seen):
    """Allocated root-disk bytes of one path tree, each inode once."""
    total, pending = 0, [Path(path)]
    while pending:
        here = pending.pop()
        try:
            info = here.lstat()
            children = list(here.iterdir()) if stat.S_ISDIR(info.st_mode) else []
        except FileNotFoundError:
            continue
        if (info.st_dev, info.st_ino) not in seen:
            seen.add((info.st_dev, info.st_ino))
            total += info.st_blocks * 512
        pending += children
    return total


def receipts(run):
    """This assembly's own files outside the image, including saved prior bytes and uploaded packs."""
    seen, record = set(), write_domain.names(run)[2]
    paths = [*Path(CONTROL).glob("a2-*"), *Path(CONTROL).glob("inbox/"+run+"-*"), Path(ENTRY), record,
             *(record.with_name(run+"."+kind+".json") for kind in ("inventory", "clearance"))]
    folder = write_domain.STORE.stat()      # readable by name only, never listed
    return sum(allocated(path, seen) for path in paths) + folder.st_blocks * 512


def occupancy(run):
    """Root-disk occupancy of the Run. All st_blocks figures include filesystem metadata of that inode."""
    stage, image, _ = write_domain.names(run)
    need(os.stat(stage).st_dev != os.stat("/").st_dev, "A2 stage must be its own fixed-capacity filesystem")
    fs, held = os.statvfs(stage), image.lstat().st_blocks * 512
    outside, logs, native = receipts(run), host_logs(run), native_before(run)
    return {"image_allocated": held, "image_free": fs.f_bfree * fs.f_frsize, "inodes": fs.f_files - fs.f_ffree,
            "receipts_measured": outside, "native_bound": native, **logs,
            # What the Run would hold without preallocation: drives the 15 GiB soft stop.
            "occupied": held - fs.f_bfree * fs.f_frsize + outside + native + logs["log_share"],
            # What this Run may take from the root disk: must never pass 16 GiB. Log growth beyond the margin
            # cannot be told apart from other users' lines, so it only drives the soft stop above.
            "root_total": held + outside + native + min(logs["log_share"], LOG_CHARGE)}


def log_blocks():
    """Allocated bytes of every host log file this account can see. A reused inode has another birth time."""
    paths, closed, rows = [], [], {}
    for folder, _, names in os.walk(LOG_ROOT, onerror=lambda problem: closed.append(str(problem.filename))):
        paths += [os.path.join(folder, name) for name in names]
    need(paths and not any(Path(path).is_relative_to(LOG_ROOT/"journal") for path in closed), "host log sizes unreadable")
    for start in range(0, len(paths), 500):
        done = subprocess.run(["/usr/bin/stat", "--printf=%i %W %b %B\\n", "--", *paths[start:start+500]],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, env=ENV)
        need(done.returncode in (0, 1), "host log sizes unreadable")       # 1: a file rotated away meanwhile
        for line in done.stdout.decode("ascii").splitlines():
            inode, born, blocks, unit = map(int, line.split())
            need(born > 0, "host log birth time")
            rows["%d:%d" % (inode, born)] = blocks * unit
    return {"files": rows, "closed": sorted(closed)}


def log_growth(before, now):
    """Growth of all host logs together. Every user's lines count, so this Run's share can only be smaller."""
    return sum(max(0, size - before["files"].get(key, 0)) for key, size in now["files"].items())


def host_logs(run):
    """Host-wide log growth, read at most every 20 seconds. An observation, not a hard limit on this Run."""
    global _LOGS
    if _LOGS is None or _LOGS[0] != run or time.monotonic() - _LOGS[1] >= 20:
        try:
            before = json.loads((Path(CONTROL)/"a2-runtime"/run/"host-logs-before.json").read_bytes())
            growth = log_growth(before, log_blocks())
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            growth = None
        _LOGS = (run, time.monotonic(), growth)
    growth = _LOGS[2]
    # Unread growth is charged with the whole margin. Growth beyond the margin is charged as it is.
    share = LOG_CHARGE if growth is None else growth + UNREAD_LOGS
    return {"host_log_growth": growth, "log_share": share, "host_logs_over_margin": share > LOG_CHARGE}


def native_before(run):
    """The EP file bound recorded before submission, or the whole margin when it could not be read."""
    try:
        return json.loads((Path(CONTROL)/"a2-runtime"/run/"native-before.json").read_bytes())["bound_bytes"]
    except (OSError, ValueError, KeyError):
        return NATIVE_CHARGE


def native_bound(view):
    """Most the EP's own files can still grow: every rotated daemon log filled to its limit."""
    need(view["scratch"] == "tmpfs", "slot2 scratch must stay off the root disk")
    # A daemon rotates only after the line that crosses the limit, so each file gets a little room above it.
    limit = (view["log_bytes"] + 64*1024) * (view["rotations"] + 1)
    sizes = dict.fromkeys(EP_LOGS, 0)
    for name, held in view["files"].items():
        folder, _, last = name.partition("/")
        if folder == "log" and re.sub(r"\.old$", "", last) not in EP_ROWS:
            family = re.sub(r"\.old$|\.[0-9]{8}T[0-9]{6}$", "", last)
            need(family in EP_LOGS, "EP log without a known limit: " + last)
            sizes[family] += held
    return sum(max(0, limit-held) for held in sizes.values()) + CONTAINER_LOG + RECORDS


def unit_view(unit):
    keys = "Id,LoadState,ActiveState,SubState,MainPID,ExecMainPID,InvocationID,ControlGroup"
    raw = subprocess.run([SYSTEMCTL, "--user", "show", "-p", keys, "--", unit], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True, env=ENV).stdout
    return dict(line.split("=", 1) for line in raw.decode("ascii").splitlines())


def group_of(unit, view):
    path = view.get("ControlGroup", "")
    if not path:
        return None
    need(re.fullmatch(r"/user\.slice/user-@@REMOTE_OPERATOR_UID@@\.slice/user@@@REMOTE_OPERATOR_UID@@\.service/[A-Za-z0-9_./@\\-]+", path)
         and path.endswith("/" + unit) and ".." not in Path(path).parts, "A2 unit control group")
    return Path("/sys/fs/cgroup" + path)


def populated(group):
    if group is None:
        return False
    try:
        return "populated 1" in (group / "cgroup.events").read_text().splitlines()
    except (FileNotFoundError, OSError):
        return False


def signal_unit(unit, invocation, name):
    """Signals the recorded invocation only, keeping the unit loaded for its exit evidence."""
    need(name in ("TERM", "KILL"), "fixed stop ladder")
    view = unit_view(unit)
    need(view["Id"] == unit and view["InvocationID"] == invocation, "never signal another invocation")
    if not populated(group_of(unit, view)):
        return False
    subprocess.run([SYSTEMCTL, "--user", "kill", "--kill-whom=all", "--signal=" + name, "--", unit],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=5, check=True, env=ENV)
    return True


def decide(row, main_exited, alive, first_term, now, hard_stop):
    """Pure stop decision: returns None, TERM or KILL with a reason."""
    if not alive:
        return None
    if row["root_total"] > HARD:
        return "KILL", "root-total-over-16GiB"
    if now >= hard_stop:
        return "KILL", "original-kill-boundary"
    if first_term is not None:
        return ("KILL", "stop-grace-elapsed") if now >= first_term + GRACE else None
    if row["occupied"] >= SOFT:
        return "TERM", "root-occupied-15GiB" + ("-with-host-logs-over-margin" if row["host_logs_over_margin"] else "")
    if row["receipts_measured"] >= RECEIPT_SOFT:
        return "TERM", "receipts-outside-image-24MiB"
    if main_exited:
        return "TERM", "orphan-after-main-exit"
    return None


def memory_level(host):
    free = (host or {}).get("mem_available")
    if type(free) is not int:
        return "unread"
    return "low" if free < MEMORY_LOW else "warn" if free < MEMORY_WARN else "ok"


def group_usage(group):
    row = {}
    if group is None:
        return row
    for key, name in (("memory_current", "memory.current"), ("memory_peak", "memory.peak"),
                      ("pids_current", "pids.current"), ("swap_peak", "memory.swap.peak")):
        try:
            row[key] = int((group / name).read_text())
        except (OSError, ValueError):
            pass
    try:
        for line in (group / "cpu.stat").read_text().splitlines():
            key, value = line.split()
            if key in ("usage_usec", "throttled_usec"):
                row["cpu_" + key] = int(value)
        for line in (group / "memory.events").read_text().splitlines():
            key, value = line.split()
            if key in ("oom_kill", "max"):
                row["memory_event_" + key] = int(value)
    except (OSError, ValueError):
        pass
    return row


def host_view(path="/"):
    memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    fs = os.statvfs(path)
    used = (fs.f_blocks - fs.f_bfree) * fs.f_frsize
    room = fs.f_bavail * fs.f_frsize
    return {"mem_available": int(memory["MemAvailable"].split()[0]) * 1024,
            "swap_free": int(memory["SwapFree"].split()[0]) * 1024,
            "root_used": used, "root_available": room, "at": int(time.time())}

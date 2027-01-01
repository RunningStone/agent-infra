"""Read-only Linux payload. The controller sends this file on stdin."""
import importlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

UNITS = ("@@REMOTE_DOCKER_SERVICE@@", "@@REMOTE_RUNNER_SERVICE@@", "@@REMOTE_GIT_SERVICE@@")
SYSTEMCTL = "/usr/bin/systemctl"
PS = "/usr/bin/ps"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
DAILY_LOOKAHEAD = 360


def read(path):
    return Path(path).read_text(encoding="ascii")


def read_command(argv, timeout, env=None, allowed_codes=(0,)):
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=timeout, env=env)
        if result.returncode in allowed_codes and len(result.stdout) <= 65536:
            return result.stdout
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def ticks():
    return [int(x) for x in read("/proc/stat").splitlines()[0].split()[1:9]]


def busy(first, last):
    deltas = [b - a for a, b in zip(first, last)]
    if len(deltas) != 8 or min(deltas) < 0 or not sum(deltas):
        raise ValueError("invalid CPU delta")
    return round(100 * (1 - (deltas[3] + deltas[4]) / sum(deltas)), 2)


def mem(text):
    fields = {}
    for line in text.splitlines():
        match = re.fullmatch(r"(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+(\d+) kB", line)
        if match:
            fields[match[1]] = 1024 * int(match[2])
    return [fields[name] for name in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")]


def mountpoints(text):
    return {
        re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4])
        for line in text.splitlines()
    }


def disk(path, mounts):
    try:
        if path not in mounts:
            return {"mounted": 0}
        if path != "/" and os.stat(path).st_dev == os.stat("/").st_dev:
            return {"mounted": 0}
        volume = os.statvfs(path)
        return {"mounted": 1, "total": volume.f_blocks * volume.f_frsize,
                "used": (volume.f_blocks - volume.f_bfree) * volume.f_frsize,
                "available": volume.f_bavail * volume.f_frsize}
    except OSError:
        return {"mounted": None}


def amd(drm="/sys/class/drm"):
    """AMD cards from the kernel, in the units of the other reader: percent and bytes. Numbered 0, 1, ... in the kernel's order."""
    result = {}
    cards = [p for p in Path(drm).glob("card*") if re.fullmatch("card[0-9]+", p.name)]
    for card in sorted(cards, key=lambda p: int(p.name[4:])):
        if not (card / "device/mem_info_vram_total").exists():
            continue                    # a card of another maker, or a plain display output
        try:
            usage, used, total = (int(read(card / "device" / name)) for name in
                                  ("gpu_busy_percent", "mem_info_vram_used", "mem_info_vram_total"))
        except (OSError, ValueError):
            return {}
        if len(result) >= 64 or not 0 <= usage <= 100 or not 0 <= used <= total or not total:
            return {}
        result[len(result)] = [usage, used, total]
    return result


def gpu():
    rows = read_command(["/usr/bin/nvidia-smi",
                         "--query-gpu=index,utilization.gpu,memory.used,memory.total",
                         "--format=csv,noheader,nounits"], 4, env={"LC_ALL": "C"})
    if rows is None:
        return amd()                    # no NVIDIA tool on this machine
    result = {}
    for line in rows.splitlines():
        parts = [item.strip() for item in line.split(",")]
        if len(parts) != 4 or not all(re.fullmatch("[0-9]{1,10}", s) for s in parts):
            return {}
        index, usage, used, total = map(int, parts)
        if index in result or index >= 64 or usage > 100 or not 0 <= used <= total or not total:
            return {}
        result[index] = [usage, used * 1048576, total * 1048576]
    return result


def probe():
    first = ticks()
    time.sleep(1)
    cpu = busy(first, ticks())
    before = mountpoints(read("/proc/self/mountinfo"))
    disks = {k: disk(p, before) for k, p in (("root", "/"), ("data", "/data"))}
    if mountpoints(read("/proc/self/mountinfo")) != before:
        raise ValueError("mounts changed")
    vmstat = dict(line.split() for line in read("/proc/vmstat").splitlines())
    return dict(cpu=cpu, memory=mem(read("/proc/meminfo")), disks=disks, gpu=gpu(),
                uptime=float(read("/proc/uptime").split()[0]),
                load=list(map(float, read("/proc/loadavg").split()[:3])),
                paging=[int(vmstat[name]) for name in ("pswpin", "pswpout")], at=int(time.time()))


def docker(config, *args, seconds):
    uid = os.getuid()
    cli = Path(config["home"]) / "@@REMOTE_ROOTLESS_DOCKER_REL@@"
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": config["home"],
           "XDG_RUNTIME_DIR": f"/run/user/{uid}"}
    return read_command([str(cli), "--config", "/nonexistent/@@CERT_PREFIX@@-config", "--host",
                         f"unix:///run/user/{uid}/docker.sock", *args], seconds, env)


def user_units():
    runtime = f"/run/user/{os.getuid()}"
    env = dict(os.environ, LC_ALL="C", XDG_RUNTIME_DIR=runtime,
               DBUS_SESSION_BUS_ADDRESS="unix:path=" + runtime + "/bus")
    out = read_command([SYSTEMCTL, "--user", "show", "--no-pager",
                        "--property=Id,LoadState,ActiveState,SubState", "--", *UNITS],
                       3, env, (0, 1, 4))
    states = dict.fromkeys(UNITS)
    for block in (out or "").strip().split("\n\n"):
        fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if fields.get("Id") in states and set(fields) >= {"LoadState", "ActiveState", "SubState"}:
            states[fields["Id"]] = int((fields["LoadState"], fields["ActiveState"],
                                        fields["SubState"]) == ("loaded", "active", "running"))
    return states


def processes():
    out = read_command([PS, "-u", str(os.getuid()), "-o", "rss=,stat="], 2,
                       dict(os.environ, LC_ALL="C"))
    if out is None:
        return None
    rows = [line.split() for line in out.splitlines()]
    if any(len(row) != 2 or not re.fullmatch(r"[0-9]+", row[0]) for row in rows):
        return None
    return [len(rows), sum(int(row[0]) for row in rows) * 1024,
            sum(row[1].startswith("Z") for row in rows)]


def seat_audit(home, now=None):
    if type(home) is not str or not Path(home).is_absolute():
        return None
    path = Path(home) / "@@RESIDENT_DOTDIR@@/@@GENERATION@@/lf-site/seat/last-test-audit.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or info.st_uid != os.getuid() or not 0 < info.st_size <= 4096):
                return None
            row = json.loads(f.read(4097))
    except (OSError, ValueError, RecursionError):
        return None
    required = {"schema", "last_bypass_at", "last_close_at", "last_close_verdict",
                "routed", "missed", "takt_submitted"}
    if (type(row) is not dict or not required <= set(row)
            or row.get("schema") != "@@NAMESPACE@@.lf-seat-test-audit/2"
            or row.get("last_close_verdict") not in ("bypassed", "clean", "legacy", "invalid")
            or any(type(row.get(k)) is not int or not 0 <= row[k] < 2**63
                   for k in ("last_bypass_at", "last_close_at", "routed", "missed", "takt_submitted"))):
        return None
    current = int(time.time()) if now is None else now
    if row["last_bypass_at"] > current + 60:
        return None
    return row["last_bypass_at"]


def paths(config):
    return {key: str(Path(config["home"]) / path[2:]) if path.startswith("~/") else path
            for key, path in config["directories"].items()}


# Isolate potentially blocked filesystem metadata in a bounded child.
STAT = """
import json, os, stat, sys
rows = {}
for key, path in json.loads(sys.argv[1]).items():
    try:
        info = os.stat(path, follow_symlinks=False)
        present = stat.S_ISDIR(info.st_mode)
        rows[key] = [int(present), int(info.st_uid == os.getuid()) if present else None]
    except FileNotFoundError:
        rows[key] = [0, None]
    except OSError:
        rows[key] = None
print(json.dumps(rows))
"""


def detail(config):
    listed = docker(config, "ps", "--all", "--format", "{{.Names}}\t{{.State}}", seconds=3)
    rows = [line.split("\t") for line in (listed or "").splitlines()]
    healthy = listed is not None and all(
        len(row) == 2 and NAME.fullmatch(row[0]) and row[1] in
        {"created", "running", "restarting", "removing", "paused", "exited", "dead"} for row in rows)
    running = {name for name, state in rows if state == "running"} if healthy else set()
    return {"units": user_units(), "docker": int(healthy),
            "containers": {role: int(name in running) if healthy else None
                           for role, name in config["containers"].items()},
            "dirs": json.loads(read_command([sys.executable, "-IBS", "-c", STAT,
                                             json.dumps(paths(config))], 2) or "{}"),
            "processes": processes()}


def directory_size(path, timeout):
    try:
        result = subprocess.run(["/usr/bin/ionice", "-c", "3", "/usr/bin/nice", "-n", "19",
                                 "/usr/bin/du", "-x", "-s", "-B1", "--", path],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                env=dict(os.environ, LC_ALL="C"), timeout=timeout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    errors = result.stderr.splitlines()
    partial = (result.returncode == 1 and bool(errors)
               and all(line.endswith(": Permission denied") for line in errors))
    size = result.stdout.partition("\t")[0]
    if (result.returncode == 0 or partial) and re.fullmatch(r"[0-9]{1,19}", size):
        return {"bytes": int(size), "partial": partial}
    return None


def daily_clear(config):
    """Check the installed @@DEFAULT_TEAM@@ registers, releasing their shared read lock before any scan."""
    try:
        code = Path(config["eval_code"])
        registrations = Path(config["original_registrations"])
        if not code.is_absolute() or not registrations.is_absolute():
            return False
        modules = [code / (name + ".py") for name in ("original_entrance", "trial_budget")]
        if not all(path.is_file() for path in modules):
            return False
        dont_write_bytecode = sys.dont_write_bytecode
        sys.path.insert(0, str(code))
        try:
            sys.dont_write_bytecode = True
            original, trial = (importlib.import_module(path.stem) for path in modules)
            if any(Path(module.__file__).resolve() != path.resolve()
                   for module, path in zip((original, trial), modules)):
                return False
            now = int(time.time())
            entrance = original.OriginalEntrance(registrations)
            if entrance(now, now + DAILY_LOOKAHEAD):
                return False
            state = trial.state(clock=lambda: now)
            return type(state["used"]) is list and not state["used"] and state["unread"] is None
        finally:
            sys.path.pop(0)
            sys.dont_write_bytecode = dont_write_bytecode
    except Exception:
        return False


def daily(config, data_mounted, deadline, emit):
    def left(limit):
        return min(limit, max(0, deadline - time.monotonic()))

    def clear():
        if daily_clear(config):
            return True
        emit({"busy": True})
        return False

    if not clear():
        return
    for key, args in (("stats", ("stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}")),
                      ("storage", ("system", "df", "--format", "{{.Type}}\t{{.Size}}"))):
        if config.get(key, True):
            if not clear():
                return
            budget = left(60)
            if budget <= 0:
                return
            emit({key: docker(config, *args, seconds=budget)})
    for key, path in paths(config).items():
        if path.startswith("/data/") and not data_mounted:
            continue
        if not clear():
            return
        budget = left(120)
        if budget <= 0:
            break
        found = directory_size(path, budget)
        if found is not None:
            emit({"sizes": {key: found}})


def report(request):
    def emit(row):
        print(json.dumps(row, allow_nan=False, separators=(",", ":")), flush=True)

    deadline = time.monotonic() + min(300, request.get("daily_seconds", 0))
    fast = probe()
    audit = seat_audit(request.get("home")) if type(request) is dict else None
    if audit is not None:
        fast["devslot_bypass"] = audit
    emit(fast)
    if os.getuid() == 0:
        return
    if request.get("detail"):
        emit({"detail": detail(request)})
    if request.get("daily_seconds", 0) > 0:
        daily(request, fast["disks"]["data"]["mounted"] == 1, deadline, lambda row: emit({"daily": row}))


if __name__ == "__main__":
    report(globals().get("NODEB_WATCH_REQUEST", {}))

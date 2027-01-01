"""One command from one job specification (agent-infra.job/1), as a short job on NODEB. No job needs a program of its own.

validate/admit/run/readback/finish are called by the site runner. The specification travels as an input file and is checked again here. The command
runs in bubblewrap inside a limited user unit: no network, no swap, read-only inputs, only its own folder writable. The unit, watch and stop code
is that of the installed @@EXTERNAL_SCORER_STEM@@ workflow. An environment of the catalogue may name a shared lock: then every job in it holds that lock for
its whole life, whoever submits it."""
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

HERE = Path(__file__).resolve().parent / "declared-command"
SITE = Path(__file__).resolve().parents[2]
PINNED = {"guard.py": "@@PIN_JOB_GUARD@@", "spec.py": "@@PIN_JOB_SPEC@@"}
NAME, ENVIRONMENT, OUTPUT, MARK, UNIT = "declared-command", "declared-command-1", "job", "/run/@@NAMESPACE@@-job", "@@NAMESPACE@@-job-"
MIB, GIB = 2**20, 2**30
FLOOR, SWAP_FREE = 40 * GIB, GIB                    # below the first a running job is stopped, below the second too, and none is started
SWAP_EVERY, SWAP_PAGES, SWAP_MEMORY = 30, 65536, 48 * GIB  # 256 MiB out in 30 s and less than 48 GiB available, twice in a row
STOP_SECONDS, EXIT_WAIT, CLOSE_OUT = 10, 30, 15
LOCK_WAIT = 15
HEAVY = 16384                                       # MiB; from here on the external @@EXTERNAL_WORKLOAD@@ line must have agreed in writing
LEFT, BUSY, REFUSED = 66, 75, 97
PLAIN = re.compile(r"/[A-Za-z0-9_./+-]{1,400}")


class Stop(ValueError):
    """The runner stopped a running job. The text is the reason."""


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def protected(path, limit=2 * MIB):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid in (0, os.getuid())
             and not info.st_mode & 0o022 and 0 < info.st_size <= limit, "protected file: " + Path(path).name)
        return stream.read()


def record_new(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as stream:
        stream.write(canonical(value))
        stream.flush()
        os.fsync(stream.fileno())


def pinned(name):
    raw = protected(HERE / name)
    need(sha(raw) == PINNED[name], "installed file differs: " + name)
    return raw


def specification():
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("@@NAMESPACE@@_job_spec", loader=None))
    exec(compile(pinned("spec.py"), str(HERE / "spec.py"), "exec"), module.__dict__)
    return module


S = specification()


# ---------------------------------------------------------------- order

def validate(order):
    """The specification of this Run, once the signed order says exactly what it says."""
    raw = protected(SITE / "inputs" / order["run"] / "files/spec.json")
    s, r = S.parse(raw), None
    r = s["resources"]
    need(order["workflow"] == NAME and order["environment"] == ENVIRONMENT and order["output_dir"] == OUTPUT, "generic workflow")
    need(order["parameters"] == {"spec_sha256": sha(raw), "catalogue_sha256": sha(protected(HERE / "catalog.json"))}, "another specification or catalogue")
    need((order["key"], order["run"], order["retention"]) == (s["key"], s["run"], s["retention"]), "order and specification differ")
    need(order["limits"] == {"cpus": r["cpus"], "memory_mib": r["memory_mib"], "disk_mib": r["disk_mib"], "seconds": r["seconds"]}, "limits differ")
    return s


def tools(s):
    row = json.loads(protected(HERE / "catalog.json"))["environments"][s["environment"]]["NODEB"]
    for name, _ in row["readonly"]:
        need(PLAIN.fullmatch(name) is not None and os.path.realpath(name) == name and os.path.isdir(name), "tool folder is absent or not direct: " + name)
    return row


def has_score_lock(s, book):
    return s["environment"] == "@@SCORE_ENV@@" and book and book["main"] == "physical-score.lock"


def clearance(now, seconds):
    """The external @@EXTERNAL_WORKLOAD@@ line's written word that it starts nothing on this node during the whole run. The file is the one @@EXTERNAL_SCORER_STEM@@ uses."""
    path = SITE / "score/clearance.json"
    if not os.path.lexists(path):
        return False
    row = json.loads(protected(path, 4096))
    return (row["schema"] == "@@NAMESPACE@@.@@EXTERNAL_CLEARANCE_SCHEMA@@" and re.fullmatch(r"msg_[0-9a-f]{12}", row["source"]) is not None and row["external_memory_mib"] == 0
            and row["not_before"] <= now and now + seconds <= row["not_after"])


def heavy(limits):
    """The gaps that only a job of 16 GiB or more has."""
    memory = limits["memory_mib"]
    if memory < HEAVY:
        return []
    return (["@@EXTERNAL_CLEARANCE_NAME@@-missing"] if not clearance(int(time.time()), limits["seconds"] + 160) else []) \
        + (["memory-free-before-start"] if memory <= 24576 and meminfo()["MemFree"] < memory * MIB * 3 // 4 else [])


def open_lock(book, name):
    fd = os.open(Path(book["folder"]) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    info, (major, minor, inode) = os.fstat(fd), book["files"][name]
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_dev == os.makedev(major, minor) and info.st_ino == inode):
        os.close(fd)
        raise ValueError("lock file is not the one in the catalogue: " + name)
    return fd


def take_lock(book, wait):
    """Hold the main lock and find all others idle, which is @@DEFAULT_TEAM@@'s rule for scoring. BlockingIOError means somebody else is at work."""
    names = [book["main"], *sorted(n for n in book["files"] if n != book["main"])]
    main, end = open_lock(book, names[0]), time.monotonic() + wait
    try:
        while True:
            try:
                fcntl.flock(main, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise
                time.sleep(.5)
        for name in names[1:]:
            fd = open_lock(book, name)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
        now = os.stat(Path(book["folder"]) / names[0], follow_symlinks=False)
        need((now.st_dev, now.st_ino) == (os.fstat(main).st_dev, os.fstat(main).st_ino), "the lock was replaced")
        return main
    except BaseException:
        os.close(main)
        raise


def marker(order):
    return SITE / "jobs/attempts" / sha(order["key"].encode())[:32]


def admit(order, facts, booked):
    """Extra gates on top of the shared-node rules. Returns the names of the gates that are still closed."""
    s = validate(order)
    row, gaps = tools(s), heavy(order["limits"])
    if order["limits"]["memory_mib"] > 24576 and not has_score_lock(s, row["lock"]):
        gaps.append("exclusive-short-requires-score-lock")
    if os.path.lexists(marker(order)):
        gaps.append("job-already-started")
    if meminfo()["SwapFree"] < SWAP_FREE:
        gaps.append("swap-free-1GiB")
    if units():
        gaps.append("previous-job-unit-still-present")
    if row["lock"]:
        try:
            os.close(take_lock(row["lock"], 0))
        except BlockingIOError:
            gaps.append("shared-lock-busy")
    return gaps


# ---------------------------------------------------------------- unit

def user_env():
    room = f"/run/user/{os.getuid()}"
    return {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "XDG_RUNTIME_DIR": room, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={room}/bus"}


def manager(*args, seconds=20):
    return subprocess.run(["/usr/bin/systemctl", "--user", "--no-pager", *args], env=user_env(), stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=seconds)


def units():
    """Job units that still exist. Failed ones without a process are only forgotten names and are cleared."""
    listing = manager("list-units", UNIT + "*", "--all", "--plain", "--no-legend")
    need(listing.returncode == 0, "user service manager is unavailable")
    alive = []
    for line in listing.stdout.replace("\u25cf", " ").splitlines():
        name, _, active = line.split()[:3]
        if active in ("failed", "inactive"):
            manager("reset-failed", name)
        else:
            alive.append(name)
    return alive


def show(unit):
    fields = "LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,ControlGroup,InvocationID"
    return dict(row.split("=", 1) for row in manager("show", unit, "-p", fields).stdout.splitlines() if "=" in row)


def sandbox(s, row, given, out, tmp, cpus, stop_at):
    """What the job sees: /usr, its tools and /job. Everything else of the node is absent. The arrangement is that of the BatchSolver jobs on this node."""
    env = {"PATH": row["path"], "HOME": S.TMP, "TMPDIR": S.TMP, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", **row["variables"], **s["variables"],
           "JOB_IN": S.IN, "JOB_OUT": S.OUT, "JOB_CPUS": ",".join(map(str, cpus)), "JOB_STOP_AT": str(stop_at), "JOB_HOST_PIDNS": os.readlink("/proc/self/ns/pid")}
    argv = ["/usr/bin/bwrap", "--unshare-all", "--new-session", "--die-with-parent", "--clearenv", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--size", str(512 * MIB), "--tmpfs", "/dev/shm", "--size", str(256 * MIB), "--tmpfs", "/tmp",
            "--ro-bind", "/sys/devices/system", "/sys/devices/system"]
    for name in ("/etc/ld.so.cache", "/etc/alternatives", "/etc/passwd", "/etc/group", "/etc/hosts", "/etc/nsswitch.conf", "/etc/openmpi", "/etc/pmix"):
        argv += ["--ro-bind-try", name, name]
    for name, seen in row["readonly"]:
        argv += ["--ro-bind", name, seen]
    argv += ["--ro-bind", str(given), S.IN, "--bind", str(out), S.OUT, "--bind", str(tmp), S.TMP, "--chdir", S.OUT]
    for name, value in sorted(env.items()):
        argv += ["--setenv", name, value]
    return [*argv, "--", *s["command"]]


def lock_id(book):
    if book is None:
        return None
    major, minor, inode = book["files"][book["main"]]
    return [os.makedev(major, minor), inode]


def layout(order, s, ctx, stop_at):
    stage, run_dir, given, row = Path(ctx.stage), Path(ctx.run_dir), SITE / "inputs" / order["run"] / "files/in", tools(s)
    out, tmp, cpus = stage / "out" / OUTPUT, stage / "scratch/tmp", [int(c) for c in ctx.cpus]
    return {"uid": os.getuid(), "memory_bytes": s["resources"]["memory_mib"] * MIB, "cpus": s["resources"]["cpus"], "cpu": cpus, "stage": str(stage), "writable": [str(stage)],
            "readonly": [*(name for name, _ in row["readonly"]), str(given)], "lock": lock_id(row["lock"]), "huge_pages": row["huge_pages"],
            "hidden": [str(run_dir / "job.json"), str(run_dir / "armed.json"), str(Path(__file__).resolve()), f"/run/user/{os.getuid()}", "/run/docker.sock", str(Path.home() / ".ssh"), *([row["lock"]["folder"] + "/" + row["lock"]["main"]] if row["lock"] else [])],
            "argv": sandbox(s, row, given, out, tmp, cpus, stop_at)}


def unit_command(unit, spec, spec_path, seconds):
    limits = {
        "MemoryMax": str(spec["memory_bytes"]), "MemorySwapMax": "0", "CPUQuota": f"{spec['cpus'] * 100}%", "TasksMax": "256",
        "RuntimeMaxSec": str(seconds), "TimeoutStopSec": str(STOP_SECONDS), "KillMode": "control-group", "OOMPolicy": "stop",
        "Restart": "no", "Nice": "19", "IOSchedulingClass": "idle", "UMask": "0022", "LimitCORE": "0",
        "NoNewPrivileges": "yes", "PrivateUsers": "yes", "PrivateNetwork": "yes", "PrivateIPC": "yes", "PrivateDevices": "yes",
        "ProtectSystem": "strict", "ProtectControlGroups": "yes", "RestrictSUIDSGID": "yes", "WorkingDirectory": spec["stage"],
        "TemporaryFileSystem": "/home:ro /root:ro /run:ro /data:ro /mnt:ro /media:ro /srv:ro /tmp:size=64M /var/tmp:size=16M",
        "CPUAffinity": " ".join(map(str, spec["cpu"]))}
    readonly = [(x, x) for x in spec["readonly"]] + [(str(HERE / "guard.py"), MARK + "/guard.py"), (str(spec_path), MARK + "/spec.json")]
    for path in [spec["stage"], *(x for pair in readonly for x in pair)]:
        need(PLAIN.fullmatch(path) is not None, "path is not plain: " + path[:80])
    return (["/usr/bin/systemd-run", "--user", "--quiet", "--wait", "--pipe", "--unit", unit, "--service-type=exec"]
            + [f"--property={k}={v}" for k, v in limits.items()]
            + [f"--property=BindReadOnlyPaths={a}:{b}" for a, b in readonly] + [f"--property=BindPaths={spec['stage']}"]
            + ["/usr/bin/python3", "-IBS", MARK + "/guard.py", MARK + "/spec.json"])


# ---------------------------------------------------------------- watch

def meminfo():
    rows = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    return {name: int(rows[name].split()[0]) * 1024 for name in ("MemAvailable", "SwapFree", "MemFree")}


def swapped_out():
    return int(dict(line.split() for line in Path("/proc/vmstat").read_text().splitlines())["pswpout"])


def tree_bytes(root):
    total = 0
    for folder, _, names in os.walk(root, onerror=lambda e: None):
        for name in names:
            try:
                total += os.lstat(os.path.join(folder, name)).st_blocks * 512
            except OSError:
                pass
    return total


def events(run_dir):
    """The guard's own record. The job has no descriptor or path to this file."""
    path, rows = Path(run_dir) / "guard.jsonl", {}
    if path.exists():
        for line in path.read_text().split("\n")[:-1]:
            row = json.loads(line)
            rows[row["event"]] = row
    return rows


def group_folder(run_dir):
    row = events(run_dir).get("locked")
    return Path("/sys/fs/cgroup" + row["cgroup"]) if row else None


def host_limits(run_dir):
    """The live unit's kernel limits, read from the host side."""
    folder = group_folder(run_dir)
    try:
        return {n: (folder / n).read_text().strip() for n in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    except FileNotFoundError:
        return None                                 # the unit has just ended; without this reading the result is not accepted


def readback(order, ctx):
    """Isolation proof for the site runner: what the kernel showed inside the unit and from the host. Empty if either is missing."""
    path, inside = Path(ctx.run_dir) / "job-result.json", events(ctx.run_dir).get("checked")
    host = json.loads(path.read_bytes())["host_limits"] if path.exists() else None
    if inside is None or host is None:
        return {}
    return {"host": host, "inside": {k: v for k, v in inside.items() if k not in ("event", "ms")}}


def populated(folder):
    try:
        return "populated 1" in (folder / "cgroup.events").read_text()
    except OSError:
        return False


class Watch:
    def __init__(self, ctx, limits):
        self.ctx, self.limits, self.read, self.out, self.pressed, self.disk_peak = ctx, limits, time.monotonic(), swapped_out(), 0, 0
        self.next = dict(memory=0, disk=0, swap=self.read + SWAP_EVERY)

    def swapping(self, available):
        """Swapping out alone stops nothing. It ends the job when it is heavy and memory is short, twice in a row."""
        out, now = swapped_out(), time.monotonic()
        heavy = (out - self.out) * SWAP_EVERY >= SWAP_PAGES * (now - self.read) and available < SWAP_MEMORY
        self.pressed, self.out, self.read = self.pressed + 1 if heavy else 0, out, now
        return self.pressed >= 2

    def due(self, name, seconds):
        now = time.monotonic()
        if now < self.next[name]:
            return False
        self.next[name] = now + seconds
        return True

    def check(self):
        try:
            self.ctx.alive()
        except ValueError as problem:
            raise Stop("entry-no-longer-valid: " + str(problem)) from problem
        if time.time() >= self.ctx.not_after:
            raise Stop("authorised-window-ends")
        if self.due("memory", 5):
            seen = meminfo()
            if seen["SwapFree"] < SWAP_FREE:
                raise Stop("swap-free-below-1GiB")
            if seen["MemAvailable"] < FLOOR:
                raise Stop("memory-floor-40GiB")
        if self.due("disk", 5):
            self.disk_peak = max(self.disk_peak, tree_bytes(self.ctx.stage))
            if self.disk_peak > self.limits["disk_mib"] * MIB:
                raise Stop("declared-disk-exceeded")
        if self.due("swap", SWAP_EVERY) and self.swapping(meminfo()["MemAvailable"]):
            raise Stop("host-swapping-out")


def end_unit(unit, process, run_dir):
    """Return only when this generation has no process left."""
    end = time.monotonic() + STOP_SECONDS + EXIT_WAIT
    while process.poll() is None and time.monotonic() < end:
        time.sleep(.2)
    folder = group_folder(run_dir)
    if process.poll() is None or (folder and populated(folder)):
        manager("kill", "--signal=SIGKILL", unit)
        end = time.monotonic() + EXIT_WAIT
        while (process.poll() is None or (folder and populated(folder))) and time.monotonic() < end:
            time.sleep(.2)
    state = show(unit)
    gone = process.poll() is not None and not (folder and populated(folder)) and state.get("ActiveState") in ("inactive", "failed")
    if gone and state.get("ActiveState") == "failed":
        manager("reset-failed", unit)
    return gone, state


# ---------------------------------------------------------------- run

def run(order, ctx):
    """Start the command once. Returns (exit code, reason, usage). A normal return means that no process of this job is left: it ended, or it was
    never started. It raises only when that cannot be shown; the site runner then publishes no terminal and keeps the same native number."""
    asked = []
    try:
        return attempt(order, ctx, asked)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as problem:
        if asked:
            raise
        return REFUSED, "not started: " + (str(problem) or type(problem).__name__)[:160], {"disk_peak_bytes": 0, "memory_peak_bytes": None}


def once(order):
    """A business key starts once, whatever happened to that start. There is no retry under the same key."""
    path = marker(order)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        record_new(path, {"key": order["key"], "run": order["run"], "utc": int(time.time())})
    except FileExistsError:
        raise ValueError("this business key has already been started once") from None


def attempt(order, ctx, asked):
    s = validate(order)
    book = tools(s)["lock"]
    need(order["limits"]["memory_mib"] <= 24576 or has_score_lock(s, book), "exclusive-short-requires-score-lock")
    try:
        held = take_lock(book, LOCK_WAIT) if book else os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    except BlockingIOError:
        return BUSY, "shared-lock-busy: nothing was started", {"disk_peak_bytes": 0, "memory_peak_bytes": None}
    try:                                            # if an exit cannot be confirmed, the surviving processes and the service manager still hold the lock themselves
        return started(order, s, ctx, held, asked)
    finally:
        os.close(held)


def started(order, s, ctx, held, asked):
    limits, run_dir, stage = order["limits"], Path(ctx.run_dir), Path(ctx.stage)
    need(stage.resolve(strict=True) == stage and stage.is_dir() and stage.stat().st_uid == os.getuid() and not any(any((stage / n).iterdir()) for n in ("out", "scratch")), "fresh stage directory")
    need(not run_dir.resolve(strict=True).is_relative_to(stage), "records must stay outside the stage")
    need(len(set(ctx.cpus)) == limits["cpus"], "one chosen core for each requested core")
    pinned("guard.py")
    ctx.alive()
    need(not units(), "previous job unit is still present")
    seen = meminfo()
    need(seen["SwapFree"] >= SWAP_FREE and seen["MemAvailable"] - limits["memory_mib"] * MIB >= FLOOR, "memory-floor-40GiB or swap-free-1GiB")
    if limits["memory_mib"] > 24576:
        need(seen["MemAvailable"] >= 80 * GIB and seen["SwapFree"] >= 3 * GIB, "memory-before-80GiB or swap-free-3GiB")
    need(not heavy(limits), "; ".join(heavy(limits)))
    ready = time.time()
    seconds = min(limits["seconds"], int(ctx.not_after - ready))
    need(seconds > 2 * CLOSE_OUT, "authorised window is too short")
    watch = Watch(ctx, limits)
    for name in ("out/" + OUTPUT, "scratch/tmp"):
        (stage / name).mkdir(mode=0o700)
    spec = layout(order, s, ctx, int(ready) + seconds - CLOSE_OUT)
    spec_path, unit = run_dir / "job.json", f"{UNIT}{ctx.cluster}.service"
    record_new(spec_path, spec)
    command = unit_command(unit, spec, spec_path, seconds)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
    record, log = os.open(run_dir / "guard.jsonl", flags, 0o600), os.open(run_dir / "command.log", flags, 0o600)
    once(order)
    asked.append(unit)                              # from here on the unit may exist
    state, reason, host = {}, None, None
    process = subprocess.Popen(command, stdin=held, stdout=record, stderr=log, env=user_env())
    os.close(record)
    os.close(log)
    try:
        while process.poll() is None:
            watch.check()
            if host is None and "checked" in events(run_dir):
                host = host_limits(run_dir)
                need(host is None or (host["memory.max"], host["memory.swap.max"]) == (str(limits["memory_mib"] * MIB), "0"), "host readback differs from the declared limit")
            if (run_dir / "command.log").stat().st_size > 64 * MIB:
                raise Stop("combined-output-over-64MiB")
            time.sleep(.5 if host else .05)
    except (OSError, ValueError, subprocess.SubprocessError) as problem:
        if process.poll() is None or isinstance(problem, Stop):
            reason = str(problem) or type(problem).__name__
            manager("stop", "--no-block", unit)
    gone, state = end_unit(unit, process, run_dir)
    watch.disk_peak = max(watch.disk_peak, tree_bytes(stage))
    seen, code = events(run_dir), process.returncode
    last = seen.get("finished", {})
    if not gone:
        reason = "a process of this job may still be alive"
    elif reason is None and ("refused" in seen or "started" not in seen):
        reason = "not started: " + seen.get("refused", {}).get("reason", "the unit did not start")
    elif reason is None and (code or not last or seen["locked"]["already_here"]):
        reason = {LEFT: "command left processes behind", 0: "foreign process in the unit"}.get(code, f"command exit {code}, unit {state.get('Result')}")
    usage = {"disk_peak_bytes": watch.disk_peak, "released_bytes": None, "memory_peak_bytes": last.get("memory_peak"), "gpu": "not-applicable",
             "wall_seconds": round((last["ms"] - seen["started"]["ms"]) / 1000, 3) if last and "started" in seen else None, "cpu_seconds": round(last["cpu_usec"] / 10**6, 3) if last else None,
             "process_memory_peak_bytes": last.get("anon_peak"), "oom_kills": int(last["memory_events"].get("oom_kill", 0)) if last else None,
             "started_ms": seen.get("started", {}).get("ms"), "ended_ms": last.get("ms"), "exit_code": code}
    record_new(run_dir / "job-result.json", {"key": order["key"], "run": order["run"], "unit": unit, "exit": code, "reason": reason, "unit_result": state.get("Result"),
                                             "exit_verified": gone, "host_limits": host, "usage": usage})
    need(gone, str(reason))
    return code, reason, usage


# ---------------------------------------------------------------- results

def finish(order, output):
    """The terminal receipt has room for one row: the list of the outputs with their digests. The files are fetched by that list."""
    s, output = validate(order), Path(output)
    folder = output / "record"
    folder.mkdir(mode=0o700)
    record_new(folder / "outputs.json", {"schema": "agent-infra.outputs/1", "run": order["run"], "spec_sha256": order["parameters"]["spec_sha256"], "files": S.collect(s, output / OUTPUT)})
    raw = (folder / "outputs.json").read_bytes()
    need(len(raw) <= MIB, "too many outputs for one list")
    return [{"path": "record/outputs.json", "bytes": len(raw), "sha256": sha(raw)}]

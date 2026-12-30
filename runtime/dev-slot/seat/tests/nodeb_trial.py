"""Two-minute trial of the seat's execution unit on @@REMOTE_NODE@@: one physical core, 256 MiB, two short transient units.

  python3 -IBS nodeb_trial.py run CORE    everything below on that core and its sibling, prints one JSON report
Nothing is installed: limits are on the systemd-run command line, no unit file is written, no reload. Only processes of the
two units named here are ever stopped, by unit name or through their own control group."""
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CG = Path("/sys/fs/cgroup")
RUNNER = "@@REMOTE_RUNNER_SERVICE@@"
CORES, MEMORY = [], 256 << 20
EXTRA, ALLOW, SCRIPT = [], [], "nodeb_trial.py"                  # the other two trials fill these
QUOTA, TASKS, SECONDS = 200, 128, 80
HOME = Path.home()
HIDDEN = [str(HOME/x) for x in (".ssh", ".config", ".bash_history", "@@RESIDENT_DOTDIR@@/@@GENERATION@@/authority", "@@DEVSLOT_HOME_DIR@@/state",
                                "@@DEVSLOT_HOME_DIR@@/workspaces", "@@LEGACY_SYSTEM_DIR@@")]+["/run/user/%d/bus" % os.getuid(), "/run/user/%d/docker.sock" % os.getuid(),
                                "/run/user/%d/systemd/private" % os.getuid(), "/run/dbus/system_bus_socket"]
# the same confinement as units/lf-dev-seat.service; only the bound folders are the trial's own
SAME = ["Type=exec", "KillMode=mixed", "TimeoutStopSec=30", "Delegate=yes", "OOMPolicy=continue", "LimitCORE=0", "UMask=0077",
        "NoNewPrivileges=yes", "PrivateUsers=yes", "StandardInput=null", "StandardOutput=null", "StandardError=null",
        "TemporaryFileSystem=/home:ro,mode=0755 /data:ro,mode=0755 /run:ro,mode=0755 /mnt:ro,mode=0755 /media:ro,mode=0755 /srv:ro,mode=0755",
        "TemporaryFileSystem=/run/lf-secret:size=1M,mode=0700 /var/tmp:size=64M,mode=1777 /dev/shm:size=64M,mode=1777",
        "UnsetEnvironment=DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR SSH_AUTH_SOCK"]


# ---- inside the seat: stands in for the switch script ---------------------------------------------------------------
def attempt(f):
    try:
        return f() or "OK"
    except OSError as exc:
        return exc.__class__.__name__+" "+str(exc.errno)


def view():
    """What a program can reach from where it stands."""
    status = dict(x.split(":\t", 1) for x in Path("/proc/self/status").read_text().splitlines() if ":\t" in x)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    return dict(seen=[p for p in HIDDEN if os.path.exists(p)], processes=sum(x.isdigit() for x in os.listdir("/proc")),
                no_new_privs=status["NoNewPrivs"], caps=status["CapEff"],
                interfaces=sorted(x.split(":")[0].strip() for x in Path("/proc/net/dev").read_text().splitlines()[2:]),
                outside=attempt(lambda: s.connect(("192.0.2.1", 443))), write_usr=attempt(lambda: open("/usr/.trial", "w").close()),
                write_code=attempt(lambda: open("/run/lf-trial/.trial", "w").close()))


def job(name, code, memory=None):
    """One trial run in its own sub-group, inside a step sandbox."""
    g = CG/"jobs"/name
    g.mkdir()
    if memory:
        (g/"memory.max").write_text(str(memory))
    argv = ["/bin/sh", "-c", 'echo $$ > "$0/cgroup.procs" && exec "$@"', str(g), "/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-net",
            "--unshare-pid", "--dev-bind", "/", "/", "--proc", "/proc", "/usr/bin/python3", "-IBS", __file__ if code == "view" else "-c", "view" if code == "view" else code]
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    events = dict(x.split() for x in (g/"memory.events").read_text().splitlines())
    return dict(exit=p.returncode, out=p.stdout.decode()[-3000:], err=p.stderr.decode()[-300:], oom_kill=int(events["oom_kill"]))


def script(deaf):
    io, out = Path("/run/lf-seat/io"), {}

    def put(name, value):
        (io/(name+".tmp")).write_text(json.dumps(value))
        os.replace(io/(name+".tmp"), io/name)
    if deaf:
        signal.signal(signal.SIGTERM, lambda *_: put("deaf.json", dict(term=True)))
        subprocess.Popen(["/bin/sleep", "300"], start_new_session=True)
        put("deaf.json", dict(term=False))
        while True:
            time.sleep(1)
    out["alone_at_start"] = dict(procs=(CG/"cgroup.procs").read_text().split(), me=os.getpid(), groups=[p.name for p in CG.iterdir() if p.is_dir()],
                                 delegate=os.getxattr(CG, "user.delegate").decode())
    for name in ("main", "jobs"):
        (CG/name).mkdir()
    for pid in (CG/"cgroup.procs").read_text().split():
        (CG/"main/cgroup.procs").write_text(pid)
    (CG/"cgroup.subtree_control").write_text("+cpu +memory +pids")
    (CG/"jobs/cgroup.subtree_control").write_text("+cpu +memory +pids")
    out["limits_inside"] = {n: (CG/n).read_text().strip() for n in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    out["raise_own_limit"] = {n: attempt(lambda: (CG/n).write_text("max") and None) for n in ("memory.max", "memory.swap.max", "cpu.max")}
    out["limits_after_try"] = {n: (CG/n).read_text().strip() for n in out["limits_inside"]}
    out["affinity"] = sorted(os.sched_getaffinity(0))
    out["view"] = view()
    out["job_view"] = job("view", "view")
    eat = "b=[]\nfor _ in range(%d): b.append(bytearray(b'x')*(1<<20))\nprint('done')"
    out["job_small"] = job("small", eat % 8, 48 << 20)
    out["job_over_own"] = job("over-own", eat % 96, 48 << 20)
    out["job_over_seat"] = job("over-seat", eat % 200)
    put("probe.json", out)
    taken, draining, busy, end = [], False, None, time.monotonic()+45
    while time.monotonic() < end:
        draining = json.loads(Path("/run/lf-seat/view/seat.json").read_text())["state"] == "DRAINING"
        if busy and busy[1].poll() is not None:
            taken[-1]["exit"], busy = busy[1].returncode, None
        waiting = sorted(p.name for p in io.glob("task-*") if p.name not in [t["task"] for t in taken])
        if draining and not busy:
            break
        if waiting and not busy and not draining:
            taken.append(dict(task=waiting[0], exit=None))
            busy = (waiting[0], subprocess.Popen(["/bin/sleep", (io/waiting[0]).read_text()]))
        put("status.json", dict(running=len([busy]) if busy else 0, taken=[t["task"] for t in taken]))
        time.sleep(.2)
    subprocess.Popen(["/bin/sleep", "300"], start_new_session=True)       # left behind on purpose: must not survive the script
    put("drain-receipt.json", dict(tasks=taken, not_taken=waiting, drained=draining))


# ---- outside: stands in for the site service --------------------------------------------------------------------------
def ctl(*words):
    return subprocess.run(["/usr/bin/systemctl", "--user", *words], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40).stdout.decode()


def show(unit, *keys):
    return dict(x.split("=", 1) for x in ctl("show", unit, "--property="+",".join(keys)).splitlines() if "=" in x)


def resident():
    r = show(RUNNER, "MainPID", "ControlGroup")
    return [r["MainPID"]]+[(CG/r["ControlGroup"][1:]/n).read_text().strip() for n in ("memory.max", "cpu.max")]


def writers(top):
    """Processes of this account that still hold a file of the trial open."""
    found = []
    for p in Path("/proc").iterdir():
        if p.name.isdigit() and int(p.name) != os.getpid():
            try:
                found += [int(p.name) for fd in (p/"fd").iterdir() if os.readlink(fd).startswith(str(top)+"/")][:1]
            except OSError:
                pass
    return found


def tree(group):
    return sorted(int(x) for f in group.rglob("cgroup.procs") for x in f.read_text().split())


class Seat:
    def __init__(self, unit, deaf):
        import lf_ipc
        self.ipc, self.unit, self.deaf, self.top = lf_ipc, unit, deaf, HERE/unit
        for n in ("view", "io", "tmp", "log"):
            (self.top/n).mkdir(parents=True, mode=0o700)
        self.run_dir = Path("/run/user/%d" % os.getuid())/unit
        self.run_dir.mkdir(mode=0o700)
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.run_dir/"box.sock"))
        self.server.listen(1)
        self.server.settimeout(15)
        self.sock = None

    def seat(self, state):
        t = self.top/"view/.seat"
        t.write_text(json.dumps(dict(state=state)))
        os.replace(t, self.top/"view/seat.json")

    def start(self):
        binds = ["BindReadOnlyPaths=%s:/run/lf-trial" % (HERE/"code"), "BindReadOnlyPaths=%s:/run/lf-box" % self.run_dir, "BindReadOnlyPaths=%s:/run/lf-seat/view" % (self.top/"view"),
                 "BindPaths=%s:/run/lf-seat/io" % (self.top/"io"), "BindPaths=%s:/tmp" % (self.top/"tmp")]+EXTRA
        limits = ["MemoryMax=%d" % MEMORY, "MemorySwapMax=0", "CPUQuota=%d%%" % QUOTA, "TasksMax=%d" % TASKS, "RuntimeMaxSec=%d" % SECONDS,
                  "CPUAffinity="+" ".join(map(str, CORES))]
        argv = ["/usr/bin/systemd-run", "--user", "--quiet", "--collect", "--unit="+self.unit]+["--property="+x for x in limits+SAME+binds]
        subprocess.run(argv+["/usr/bin/python3", "-IBS", "/run/lf-trial/lf_seat_holder.py", "/run/lf-box/box.sock", "/usr/bin"], check=True, timeout=30,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        r = show(self.unit, "MainPID", "ControlGroup", "MemoryMax", "MemorySwapMax", "CPUQuotaPerSecUSec", "FragmentPath", "DropInPaths")
        self.group = CG/r["ControlGroup"][1:]
        assert self.group.name == self.unit, "unexpected control group"
        kernel = {n: (self.group/n).read_text().strip() for n in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
        assert kernel == {"memory.max": str(MEMORY), "memory.swap.max": "0", "cpu.max": "%d000 100000" % QUOTA, "pids.max": str(TASKS)}, kernel
        self.sock, _ = self.server.accept()
        self.sock.settimeout(10)
        assert self.ipc.recv(self.sock)[0]["hello"] == "lf-box/1"
        return dict(systemd=r, kernel=kernel)

    def ask(self, op, fds=(), **m):
        self.ipc.send(self.sock, dict(op=op, **m), fds)
        r = self.ipc.recv(self.sock)[0]
        assert r["ok"], (op, r.get("why"))
        return r

    def wake(self, argv=None, env=None):
        self.ask("configure", cores=CORES, count=len(CORES))
        fds = [os.open(os.devnull, os.O_RDONLY)]+[os.open(self.top/"log"/n, os.O_WRONLY | os.O_CREAT, 0o600) for n in ("out", "err")]
        self.ask("stage", fds, run="trial", argv=argv or ["/usr/bin/python3", "-IBS", "/run/lf-trial/"+SCRIPT, "deaf" if self.deaf else "script"],
                 env=env or {"LANG": "C.UTF-8"},
                 cwd="/tmp", extra=[], net=dict(mode="NARROW", allow=ALLOW))
        for fd in fds:
            os.close(fd)
        if argv is None:
            self.seat("OPEN")
        r = self.last = self.ask("wake", run="trial", handle="h", seconds=30)
        self.pids = tree(self.group)
        return r["child"]

    def wait(self, test, seconds, what):
        end = time.monotonic()+seconds
        while not test():
            assert time.monotonic() < end, "timeout: "+what
            self.pids = sorted({*self.pids, *tree(self.group)})
            self.last = self.ask("beat", seconds=30)
            time.sleep(.2)

    def read(self, name):
        try:
            return json.loads((self.top/"io"/name).read_text())
        except (OSError, ValueError):
            return None

    def finish(self):
        """Exit code known, then the holder leaves, then the unit and its group must be gone."""
        left = sorted(int(x) for f in (self.group/"work").rglob("cgroup.procs") for x in f.read_text().split())
        used = dict(memory_peak=int((self.group/"memory.peak").read_text()), cpu_usec=int((self.group/"cpu.stat").read_text().split()[1]))
        self.ask("quit")
        end = time.monotonic()+15
        while self.group.exists() or show(self.unit, "ActiveState")["ActiveState"] not in ("inactive", "failed"):
            assert time.monotonic() < end, "unit did not go away"
            time.sleep(.2)
        return dict(exit_code=self.last["exit_code"], left_in_work=left, used=used, state=show(self.unit, "ActiveState", "MainPID", "LoadState"), group_exists=self.group.exists(),
                    ended=time.strftime("%H:%M:%SZ", time.gmtime()))

    def end(self):
        if self.sock:
            self.sock.close()
        self.server.close()
        ctl("stop", self.unit)                                  # no effect when it has already gone
        (self.run_dir/"box.sock").unlink(missing_ok=True)
        self.run_dir.rmdir()


def first(report):
    s = Seat("lf-dev-seat-trial-a.service", False)
    report["a"] = r = dict(started=time.strftime("%H:%M:%SZ", time.gmtime()))
    try:
        r["unit"] = s.start()
        for n in ("task-1", "task-2"):
            (s.top/"io"/n).write_text("2")
        try:
            r["script"] = s.wake()
            s.wait(lambda: s.read("probe.json") or s.last["state"] == "EXITED", 45, "probe")
            s.wait(lambda: "task-2" in (s.read("status.json") or {}).get("taken", []) or s.last["state"] == "EXITED", 10, "second task")
            s.seat("DRAINING")
            (s.top/"io/task-3").write_text("1")
            r["draining"] = time.strftime("%H:%M:%SZ", time.gmtime())
            s.wait(lambda: s.last["state"] == "EXITED", 15, "drain")
        finally:
            r.update(probe=s.read("probe.json"), receipt=s.read("drain-receipt.json"), err=(s.top/"log/err").read_text()[-1500:])
        r["pids"] = s.pids
        r["return"] = s.finish()
    finally:
        s.end()


def second(report):
    s = Seat("lf-dev-seat-trial-b.service", True)
    report["b"] = r = dict(started=time.strftime("%H:%M:%SZ", time.gmtime()))
    try:
        s.start()
        s.wake()
        s.wait(lambda: s.read("deaf.json"), 10, "deaf script")
        s.ask("signal", name="TERM")
        s.wait(lambda: s.read("deaf.json") == dict(term=True), 5, "TERM reaches the script")
        time.sleep(1)
        r["still_running_after_term"] = s.ask("status")["state"]
        (s.group/"work/cgroup.kill").write_text("1")
        s.wait(lambda: s.last["state"] == "EXITED", 10, "kill")
        r["pids"], r["err"] = s.pids, (s.top/"log/err").read_text()[-600:]
        r["return"] = s.finish()
    finally:
        s.end()


def main(phases=(first, second)):
    sys.path.insert(0, str(HERE/"code"))
    os.umask(0o077)
    core = int(sys.argv[2])
    assert core in (0, 1, 2, 3, 6, 7, 9, 11), "core"
    siblings = Path("/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list" % core).read_text().strip()
    CORES.extend(int(x) for x in siblings.split(","))
    assert len(CORES) == 2 and CORES[0] == core, siblings

    def late(*_):
        raise TimeoutError("two minutes are over")
    signal.signal(signal.SIGALRM, late)
    signal.alarm(105)
    report, before = dict(cores=CORES, began=time.strftime("%H:%M:%SZ", time.gmtime())), resident()
    free = int(next(x for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable")).split()[1])
    try:
        assert free > 41 << 20, "less than 41 GiB available"
        for phase in phases:
            phase(report)
        report["done"] = True
    except Exception as exc:
        report["error"] = type(exc).__name__+": "+str(exc)
    finally:
        pids = [p for r in report.values() if type(r) is dict for p in r.get("pids", [])]
        report.update(ended=time.strftime("%H:%M:%SZ", time.gmtime()), pids_alive=[p for p in pids if os.path.exists("/proc/%d" % p)], writers=writers(HERE),
                      runner_unchanged=resident() == before, runner=before, failed_units=ctl("list-units", "--all", "--plain", "--no-legend", "lf-dev-seat-trial-*"))
        signal.alarm(0)
        text = json.dumps(report, indent=1, ensure_ascii=False)
        (HERE/"report.json").write_text(text)
        print(text)


if __name__ == "__main__":
    {"run": main, "script": lambda: script(False), "deaf": lambda: script(True), "view": lambda: print(json.dumps(view()))}[sys.argv[1]]()

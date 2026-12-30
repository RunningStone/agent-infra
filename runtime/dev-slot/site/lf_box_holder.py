"""Base of the development seat's main process (lf_seat_holder.py). It holds one program, starts it once when the site says so, and is the
dead-man's switch: when the site stops extending the watch, it exits and systemd removes the whole control group.
It writes no log line that contains the command, the environment or a path of the step."""
import os
import signal
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lf_ipc as ipc

IDLE_S = 900                    # an unused box never outlives this
DROP = ("DOCKER_", "TESTCONTAINERS_", "COMPOSE_", "BUILDKIT_", "CONTAINER_", "PODMAN_", "LD_PRELOAD", "DBUS_",
        "SYSTEMD_", "NOTIFY_SOCKET", "XDG_RUNTIME_DIR", "INVOCATION_ID", "JOURNAL_STREAM", "LISTEN_")


LINUX = sys.platform == "linux"


def own_pids(own):
    """In the forked child. The step gets its own process space and its own /proc: without it a program of the same user
    could walk out of the file view through /proc/<pid>/root, or read the Runner's environment. Returns only in the step.
    Two small helpers stay behind and pass the exit code on; TERM reaches the step itself, not them."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, signal.SIG_IGN)
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS | os.CLONE_NEWPID)
    for name, text in (("setgroups", "deny"), ("uid_map", "%d %d 1" % (uid, uid)), ("gid_map", "%d %d 1" % (gid, gid))):
        with open("/proc/self/"+name, "w") as f:
            f.write(text)

    def guard(pid):
        for fd in own:                                          # or the Runner would never see the end of a pipe
            os.close(fd)
        while True:
            try:
                got, status = os.wait()
            except ChildProcessError:
                os._exit(255)
            if got == pid:
                code = os.waitstatus_to_exitcode(status)
                os._exit(code if code >= 0 else 128-code)
    pid = os.fork()
    if pid:
        guard(pid)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) or libc.mount(None, b"/", None, (1 << 19) | (1 << 14), None) \
            or libc.mount(b"proc", b"/proc", b"proc", 2 | 4 | 8, None):       # slave tree; nosuid, nodev, noexec
        raise OSError(ctypes.get_errno(), "private /proc")
    if os.getpid() != 1:
        raise OSError("private process space")
    pid = os.fork()
    if pid:
        guard(pid)


class Holder:
    def __init__(self, path, shim):
        self.path, self.shim = path, shim
        self.dead = time.monotonic() + IDLE_S
        self.state, self.run, self.handle, self.cores = "IDLE", None, None, None
        self.job, self.child, self.code = None, None, None

    def view(self):
        return dict(state=self.state, run=self.run, handle=self.handle, cores=self.cores, exit_code=self.code,
                    child=self.child)

    def configure(self, m, fds):
        if self.state != "IDLE" or type(m["cores"]) is not list or not 1 <= len(set(m["cores"])) == len(m["cores"]) == m["count"] <= 8:
            raise ValueError("already configured")
        if hasattr(os, "sched_setaffinity"):
            os.sched_setaffinity(0, m["cores"])
            if os.sched_getaffinity(0) != set(m["cores"]):
                raise ValueError("cores not granted")
        self.cores, self.state = sorted(m["cores"]), "READY"

    def stage(self, m, fds):
        if self.state != "READY" or len(fds) < 3:
            raise ValueError("cannot stage now")
        extra = m["extra"]
        if len(extra) != len(fds) - 3 or any(type(n) is not int or not 3 <= n < 64 for n in extra) or len(set(extra)) != len(extra):
            raise ValueError("descriptor numbers")
        argv, env, cwd = m["argv"], m["env"], m["cwd"]
        if not argv or not all(type(a) is str and "\0" not in a for a in argv) or not os.path.isabs(cwd):
            raise ValueError("command form")
        env = {k: v for k, v in env.items() if not k.startswith(DROP)}
        env["PATH"] = self.shim + ":" + (env.get("PATH") or "/usr/local/bin:/usr/bin:/bin")
        env.setdefault("TMPDIR", "/tmp")
        self.job, self.run, self.state = (argv, env, cwd, list(fds), extra), m["run"], "STAGED"
        fds.clear()                                             # owned by the job from here on

    def unstage(self, m, fds):
        if self.state != "STAGED":
            raise ValueError("nothing waiting")
        self.drop()
        self.state = "SPENT"                                    # a box never holds a second step

    def drop(self):
        if self.job:
            for fd in self.job[3]:
                os.close(fd)
        self.job = None

    def wake(self, m, fds):
        if self.state != "STAGED" or m["run"] != self.run:
            raise ValueError("not a waiting step")
        self.handle, self.state = m["handle"], "RUNNING"        # spent before the fork: never a second start
        self.beat(m, fds)
        argv, env, cwd, own, extra = self.job
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
                if LINUX:
                    own_pids(own)
                keep = []
                for fd in own:                                  # first above the target range, then into place
                    high = 100
                    keep.append(self.lift(fd, high))
                for target, fd in zip([0, 1, 2, *extra], keep):
                    os.dup2(fd, target, inheritable=True)
                for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGPIPE):
                    signal.signal(s, signal.SIG_DFL)
                os.chdir(cwd)
                os.execvpe(argv[0], argv, env)
            except FileNotFoundError:
                os.write(2, b"lf-exec: command or working directory not found inside the step view\n")
                os._exit(127)
            except BaseException:
                os.write(2, b"lf-exec: the step could not be started inside the step view\n")
                os._exit(126)
        self.drop()
        me = ipc.process(pid)
        self.child = dict(pid=pid, ticks=me["ticks"] if me else None)

    @staticmethod
    def lift(fd, floor):
        import fcntl
        return fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, floor)

    def beat(self, m, fds):
        if type(m["seconds"]) is not int or not 0 < m["seconds"] <= IDLE_S:
            raise ValueError("watch length")
        self.dead = time.monotonic() + m["seconds"]

    def status(self, m, fds):
        pass

    def quit(self, m, fds):
        if self.state == "RUNNING":
            raise ValueError("step still running")
        self.dead = 0

    def signal(self, m, fds):
        if m["name"] != "TERM" or not self.child or self.state != "RUNNING":
            raise ValueError("no running step")
        now = ipc.process(self.child["pid"])
        if now and now["ticks"] == self.child["ticks"]:
            os.killpg(self.child["pid"], signal.SIGTERM)

    def reap(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                return
            if self.child and pid == self.child["pid"] and self.state == "RUNNING":
                self.code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status >> 8
                if self.code < 0:
                    self.code = 128 - self.code
                self.state = "EXITED"

    def loop(self):
        sock = None
        while time.monotonic() < self.dead:
            self.reap()
            try:
                if sock is None:
                    sock = ipc.connect(self.path, 2)
                    ipc.send(sock, dict(hello="lf-box/1", **self.view()))
                    sock.settimeout(.25)
                try:
                    first = sock.recv(1, 2)                      # MSG_PEEK: a quarter second between reaps
                except (TimeoutError, OSError) as exc:
                    if isinstance(exc, TimeoutError) or "timed out" in str(exc):
                        continue
                    raise
                if not first:
                    raise ipc.Closed("site restarted")
                sock.settimeout(5)
                message, fds = ipc.recv(sock, maxfds=16)
                self.reap()
                try:
                    if message["op"] not in ("configure", "stage", "unstage", "wake", "beat", "status", "quit", "signal"):
                        raise ValueError("operation")
                    getattr(self, message["op"])(message, fds)
                    reply = dict(ok=True, **self.view())
                except (ValueError, KeyError, TypeError, OSError) as exc:
                    reply = dict(ok=False, why=type(exc).__name__ + ": " + (str(exc) if type(exc) is ValueError else ""), **self.view())
                finally:
                    for fd in fds:
                        os.close(fd)
                ipc.send(sock, reply)
                sock.settimeout(.25)
            except (OSError, ValueError, KeyError):
                if sock is not None:
                    sock.close()
                sock = None
                time.sleep(.25)
        if self.state == "RUNNING":
            try:
                os.killpg(self.child["pid"], signal.SIGKILL)    # systemd then removes everything else in the box
            except OSError:
                pass


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    Holder(sys.argv[1], sys.argv[2]).loop()

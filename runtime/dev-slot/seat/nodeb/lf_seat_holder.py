"""Main process of lf-dev-seat.service. lf_box_holder does the one-time start and the dead-man's switch; this file adds
what a seat needs: its own control sub-group for the tasks, and a network with only the approved destinations.

  unit cgroup /owner   this process and the relay
              /work    the switch script and everything below it, with its own limits
The script sees /work as the root of its cgroup tree, so it can limit each trial run but not raise the seat's own limit."""
import ctypes
import fcntl
import os
import signal
import socket
import struct
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lf_box_holder as box
import lf_ipc as ipc

CG = Path("/sys/fs/cgroup")
KEEP = 128 << 20                                                # memory the tasks cannot take from holder and relay
NEWNS, NEWCGROUP, NEWUSER, NEWPID, NEWNET = 0x20000, 0x2000000, 0x10000000, 0x20000000, 0x40000000
LIMITS = ("cpu.max", "memory.max", "memory.swap.max", "pids.max")


def threads_of(cores):
    out = set()
    for n in cores:
        text = Path("/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list" % n).read_text().strip()
        for part in text.split(","):
            a, _, b = part.partition("-")
            out.update(range(int(a), int(b or a)+1))
    return sorted(out)


def split_group():
    """Move this process to /owner, give /work the unit's limits. A group with members cannot limit its children."""
    line, = Path("/proc/self/cgroup").read_text().splitlines()
    unit = CG/line[3:].lstrip("/")
    if unit.name == "owner":
        return unit.parent
    # @@REMOTE_NODE@@'s user manager puts no user.delegate mark on its units, so the name and the only member have to prove it is ours
    if not unit.name.startswith("lf-dev-seat") or (unit/"cgroup.procs").read_text().split() != [str(os.getpid())]:
        raise ValueError("not alone in the seat's own unit")
    for name in ("owner", "work"):
        (unit/name).mkdir()
    os.setxattr(unit/"work", "user.delegate", b"1")             # the script looks for this mark at its own root
    (unit/"owner/cgroup.procs").write_text("0")
    (unit/"cgroup.subtree_control").write_text("+cpu +memory +pids")
    for name in LIMITS:
        text = (unit/name).read_text().strip()
        if name == "memory.max":
            text = str(int(text)-KEEP)                          # "max" must fail here: a seat always has a limit
        (unit/"work"/name).write_text(text)
    return unit


def hosts(allow):
    """Each approved name gets its own loopback address inside; the relay maps that address to that one name."""
    out = []
    for i, (name, port) in enumerate(allow):
        out.append((("127.0.0.1" if name == "127.0.0.1" else "127.0.1.%d" % (i+1)), port, name))
    return out


def loopback_up():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sh14x", b"lo", 0x1 | 0x40))


def checked(libc, result, what):
    if result:
        raise OSError(ctypes.get_errno(), what)


def forward(pid):
    """Stay behind as a small helper: pass TERM down and the exit code up."""
    signal.signal(signal.SIGTERM, lambda *_: os.kill(pid, signal.SIGTERM))
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    while True:
        try:
            got, status = os.wait()
        except InterruptedError:
            continue
        except ChildProcessError:
            os._exit(255)
        if got == pid:
            code = os.waitstatus_to_exitcode(status)
            os._exit(code if code >= 0 else 128-code)


class Seat(box.Holder):
    def __init__(self, path, shim):
        super().__init__(path, shim)
        self.net, self.unit, self.listeners, self.relay, self.leaving = None, None, [], None, False

    def configure(self, m, fds):
        if not box.LINUX:
            return super().configure(m, fds)
        if self.state != "IDLE" or len(set(m["cores"])) != len(m["cores"]) or len(m["cores"]) != m["count"]:
            raise ValueError("already configured")
        wide = threads_of(m["cores"])
        if wide != sorted(m["cores"]):
            raise ValueError("ticket does not match the CPU thread topology")
        os.sched_setaffinity(0, wide)
        if os.sched_getaffinity(0) != set(wide):
            raise ValueError("threads not granted")
        try:
            self.unit = split_group()
        except OSError as exc:
            raise ValueError("control group: "+str(exc)) from exc
        self.cores, self.state = wide, "READY"

    def stage(self, m, fds):
        net = m["net"]
        if net["mode"] not in ("NARROW", "HOST") or any(type(n) is not str or type(p) is not int for n, p in net["allow"]):
            raise ValueError("network form")
        super().stage(m, fds)
        self.job[1]["PATH"] = m["env"].get("PATH") or "/usr/local/bin:/usr/bin:/bin"      # no stand-in commands in a seat
        self.net = net

    def wake(self, m, fds):
        ours, theirs = socket.socketpair()

        def enter(own):
            try:
                self.enter_view(own, theirs, ours)
            except OSError as exc:                              # into the script's own error log
                os.write(own[2], ("seat view: "+str(exc)+"\n").encode())
                raise
        with ours, theirs:
            box.own_pids = enter
            super().wake(m, fds)
            theirs.close()                                    # the child is now the only sender
            if box.LINUX and self.net["mode"] == "NARROW":
                ours.settimeout(10)
                self.listeners = ipc.recv(ours, 4096, 16)[1]
                self.start_relay()

    def enter_view(self, own, theirs, ours):
        """In the forked child, before the script. Returns only in the process that becomes the script."""
        ours.close()
        libc = ctypes.CDLL(None, use_errno=True)
        uid, gid = os.getuid(), os.getgid()
        back = os.open(self.unit/"owner/cgroup.procs", os.O_WRONLY | os.O_CLOEXEC)     # opened while the way out still exists
        (self.unit/"work/cgroup.procs").write_text("0")         # first: the new cgroup view starts where we stand
        narrow = self.net["mode"] == "NARROW"
        os.unshare(NEWUSER | NEWNS | NEWPID | NEWCGROUP | (NEWNET if narrow else 0))
        for name, text in (("setgroups", "deny"), ("uid_map", "%d %d 1" % (uid, uid)), ("gid_map", "%d %d 1" % (gid, gid))):
            Path("/proc/self", name).write_text(text)
        checked(libc, libc.mount(None, b"/", None, (1 << 19) | (1 << 14), None), "private mounts")
        checked(libc, libc.mount(b"tmpfs", b"/sys/fs/cgroup", b"tmpfs", 2 | 4 | 8, b"size=4k"), "room for it")   # the kernel refuses cgroup2 right on top of cgroup2
        checked(libc, libc.mount(b"cgroup2", b"/sys/fs/cgroup", b"cgroup2", 2 | 4 | 8, None), "own cgroup view")
        if narrow:
            loopback_up()
            rows, socks = hosts(self.net["allow"]), []
            for address, port, _ in rows:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((address, port))
                s.listen(64)
                socks.append(s)
            ipc.send(theirs, dict(count=len(socks)), [s.fileno() for s in socks])
            for s in socks:
                s.close()
            names = Path("/tmp/.lf-hosts")
            names.write_text("127.0.0.1 localhost\n"+"".join("%s %s\n" % (a, n) for a, _, n in rows if n != a))
            checked(libc, libc.mount(bytes(names), b"/etc/hosts", None, 4096, None), "own names")
        theirs.close()
        pid = os.fork()                                         # the first process of the new process space
        if pid:
            os.write(back, b"0")                                # this helper is invisible inside: left in /work it would keep the
            for fd in (back, *own):                             # script from giving its sub-groups any limit
                os.close(fd)
            forward(pid)
        checked(libc, libc.prctl(1, signal.SIGKILL, 0, 0, 0), "parent death")
        checked(libc, libc.mount(b"proc", b"/proc", b"proc", 2 | 4 | 8, None), "own /proc")
        if os.getpid() != 1:
            raise OSError("private process space")
        pid = os.fork()
        if pid:
            os.write(back, b"0")                                # the script starts alone in its group
            for fd in (back, *own):
                os.close(fd)
            forward(pid)
        os.close(back)

    def start_relay(self):
        rows = hosts(self.net["allow"])
        pid = os.fork()
        if pid == 0:
            try:
                ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)
                if self.job is not None or len(rows) != len(self.listeners):
                    os._exit(1)
                relay([(socket.socket(fileno=fd), (name, port)) for fd, (_, port, name) in zip(self.listeners, rows)])
            finally:
                os._exit(1)
        self.relay = pid

    def reap(self):
        super().reap()
        if self.leaving and self.state != "RUNNING":
            self.dead = min(self.dead, time.monotonic()+2)      # two seconds for the site to read the exit code
        if self.relay and self.state == "RUNNING" and ipc.process(self.relay) is None:
            self.start_relay()                                  # open connections are lost, the listening side is not

    def signal(self, m, fds):
        if m["name"] != "TERM" or not self.child or self.state != "RUNNING":
            raise ValueError("no running script")
        now = ipc.process(self.child["pid"])
        if now and now["ticks"] == self.child["ticks"]:
            os.kill(self.child["pid"], signal.SIGTERM)          # the script stops its own tasks, in its own order


def relay(pairs, wait=threading.Event().wait):
    """Runs in the host network. Bytes only: TLS stays between the client and the named service."""
    def copy(a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        for s, how in ((b, socket.SHUT_WR), (a, socket.SHUT_RD)):
            try:
                s.shutdown(how)
            except OSError:
                pass

    def carry(client, target):
        with client:
            try:
                server = socket.create_connection(target, 15)
            except OSError:
                return
            with server:
                server.settimeout(None)
                back = threading.Thread(target=copy, args=(server, client), daemon=True)
                back.start()
                copy(client, server)
                back.join()

    def accept(listener, target):
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                wait(.2)
                continue
            client.settimeout(None)
            threading.Thread(target=carry, args=(client, target), daemon=True).start()
    for listener, target in pairs:
        threading.Thread(target=accept, args=(listener, target), daemon=True).start()
    wait()


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    seat = Seat(sys.argv[1], "")

    def stop(*_):                                               # the unit is being stopped: the script first, then this process
        seat.leaving = True
        if seat.child and seat.state == "RUNNING":
            os.kill(seat.child["pid"], signal.SIGTERM)
    signal.signal(signal.SIGTERM, stop)
    seat.loop()

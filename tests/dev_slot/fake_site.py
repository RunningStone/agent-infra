"""测试用的现场：真的服务、真的套接字、真的账本和看守进程，假的 systemd、cgroup 和执行容器。
fake_site.py 根目录 控制侧源码目录"""
import ctypes
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SLOT = Path(sys.argv[2]).parent
SITE_EXAMPLE = HERE.parent.parent/"config/dual-host-example/dev-slot"
sys.path[:0] = [str(SLOT/"site"), str(SLOT/"site-eval"), sys.argv[2]]
sys.path += [str(SLOT.parent/"resident"/d) for d in ("remote/eval-long/code", "shared")]      # original_entrance, given_back and what it needs
import lf_ipc as ipc
from lf_booking_put import PatientStore, booking
from lf_eval_facts import SiteSampler
from lf_fixed_cores import threads
from lf_limits import DROPIN
from lf_managed_io import ManagedIO
from lf_policy import SHORT_KEYS, ep_gate
from lf_protocol import GEN, GIB, LONG, SHORT, SLOTS, decode, digest, encode, key
from lf_site_book import SiteBook
from lf_site_service import EMPTY, Private, Service

ROOT = Path(sys.argv[1])
sys.path[-1] = str(ROOT/"gen/eval-long/code")                   # 代替 shared，那里也有一份。真的 trial_budget.py 放在这里，它按自己的位置认账
LIBC = ctypes.CDLL(None)


def note(name, default=None):
    p = ROOT/"fake"/name
    return json.loads(p.read_text()) if p.exists() else default


def clock():
    return int(time.time())+note("clock", 0)                    # 长等待用拨钟，不真等


class Host:
    """假的单元：看守进程是真的，限额只是写着。"""
    def __init__(self):
        self.children = []

    def fenced(self):
        return (ROOT/"fake/STOP").exists()

    def boot(self):
        return "boot-1"

    def is_operator(self, pid):
        return True

    def box_main(self):
        for c in self.children:
            c.poll()
        box = note("box.json")
        return box if box and ipc.alive(box) else None

    def box_start(self):
        c = subprocess.Popen([sys.executable, "-IBS", str(HERE/"fake_box.py"), str(SLOT/"site"), str(ROOT/"s/box.sock")], start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.children.append(c)
        me = {k: v for k, v in ipc.process(c.pid).items() if k in ("pid", "ticks")}
        (ROOT/"fake/box.json").write_text(json.dumps(me))
        return me

    def box_stop(self, identity):
        end = time.monotonic()+5
        while ipc.alive(identity) and time.monotonic() < end:
            time.sleep(.05)
            self.box_main()
        if ipc.alive(identity):
            os.kill(identity["pid"], signal.SIGKILL)
            time.sleep(.2)
            self.box_main()

    def box_empty(self, identity, child):
        if child and ipc.alive(child):
            os.killpg(child["pid"], signal.SIGKILL)
        return True

    def box_view(self, identity, cores):
        return dict(persistent_sha256=digest(DROPIN), recreated=True, source_matches=True, effective=16*GIB, swap=0, quota=800000, period=100000, ancestors_ok=True,
                    affinity=threads(cores), all_descendants=True, disk_ok=True)

    def members(self, identity):
        found, stack = [], [identity["pid"]]
        while stack:
            pid = stack.pop()
            if sys.platform == "linux":
                try:
                    kids = [int(p) for p in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
                except (FileNotFoundError, ProcessLookupError):
                    continue
            else:
                buf = (ctypes.c_int*256)()                      # 沙箱里不能用 ps，直接问内核
                kids = list(buf[:max(0, LIBC.proc_listchildpids(pid, buf, ctypes.sizeof(buf)))])
            found += kids
            stack += kids
        return found

    def signal_tree(self, identity, name):
        for pid in self.members(identity):
            try:
                os.kill(pid, getattr(signal, "SIG"+name))
            except ProcessLookupError:
                pass

    def confine(self, identity, cores):
        pass

    def memory(self, identity, who, clock):
        return dict(identity=who, at=clock(), current=64 << 20, peak=96 << 20, anon=40 << 20, file=20 << 20, shmem=1 << 20)

    def usage(self, identity, step):
        return dict(cpu_ms=1, memory_peak_bytes=96 << 20, gpu_ms=0, vram_peak_bytes=0)

    def occupancy(self, paths):
        assert paths == [(ROOT/"workspaces").resolve()], paths
        return note("occupancy", 0)

    def runner_limits(self):
        return dict(pid=77, **{"memory.max": str(12*GIB), "memory.swap.max": "0", "cpu.max": "400000 100000"})


class EP:
    def settled(self, data):
        return (ROOT/"gate/98-gate.conf").read_bytes() == data

    def __call__(self, verb):
        def ad(name, **more):
            return dict(dict(Name=name, Machine=SHORT.split("@")[-1], MyAddress="<fake>", DaemonStartTime=1, Gpus=0, State="Unclaimed", Activity="Idle"), **more)
        site_key = next(iter(SLOTS))
        dev = ad(SLOTS[site_key], Cpus=8, Memory=16384, Disk=31457280)
        if (ROOT/"fake/slot3-busy").exists():
            dev.update(State="Claimed", Activity="Busy")
        gate = dict(x.split(" = ", 1) for x in (ROOT/"gate/98-gate.conf").read_text().splitlines())
        return dict(site=site_key, source="local-fs-direct-startd", slot=ad(SHORT), a2_slot=ad(LONG), dev_slot=dev, short_gate={k: "FALSE" for k in SHORT_KEYS}, dev_gate=gate, a2_gate=dict(a="1"))


class Seat(Service):
    """子类该做的最少几件：放程序、起跑、收结果。"""
    def c_seat(self, _, b):
        if b["do"] == "stage":
            fds = [os.open("/dev/null", os.O_RDWR) for _ in range(3)]
            try:
                self.put_in_box(b["run"], b["argv"], {"PATH": "/usr/bin:/bin"}, b["cwd"], fds)
            finally:
                for fd in fds:
                    os.close(fd)
            return dict(staged=True)
        out = self.enter(b["run"])
        return dict(code=out["code"], body=out["body"])

    def collect(self, c, row, step):
        if note("no-result"):
            return super().collect(c, row, step)
        o, lease = c["offer"], row["lease"]
        manifest = dict(schema="agentinfra.lf-result-manifest/1", key=key(c), exit_code=step["exit_code"], body_bytes=3, body_sha256=digest(b"ok\n"), artifacts=[],
                        **{k: lease[k] for k in ("lease_id", "fence", "instance_id")},
                        **{k: o[k] for k in ("task_id", "run_id", "node_id", "action", "task_attempt", "node_attempt", "execution_generation")})
        self.store_result(c["allocation_id"], encode(manifest), b"ok\n", {}, dict(complete=True, exit_code=step["exit_code"]))
        return self.staged_result(c["allocation_id"])


def layout():
    for name in ("s", "ledger", "service", "stage", "gate", "results", "workspaces", "home", "authority"):
        (ROOT/name).mkdir(mode=0o700)
    for name in ("eval-long/code", "lf-site", "jobs/runs", "nodeb-eval/runs"):
        (ROOT/"gen"/name).mkdir(parents=True)
    (ROOT/"gen/lf-site/ledger").symlink_to(ROOT/"ledger")
    (ROOT/"gen/eval-long/code/trial_budget.py").write_bytes((SLOT.parent/"resident/shared/trial_budget.py").read_bytes())
    for name in ("site.lock", "service.lock"):
        (ROOT/name).touch(mode=0o600)
    now = clock()
    site_key = next(iter(SLOTS))
    site = dict(schema="agentinfra.eval-bookings/1", observed_at=now-99999, until=now-98000, unrealized_memory=0, unrealized_root=0, unrealized_data=0, unrealized_cores=0,
                io_ceiling_pct=80, peer_clearance="e1")         # 早已过期，照样能用
    (ROOT/"authority/site.json").write_bytes(encode(site))
    (ROOT/"authority/site.json").chmod(0o400)
    (ROOT/"gate/98-gate.conf").write_bytes(ep_gate())
    (ROOT/"gate/98-gate.conf").chmod(0o444)
    base = dict(kind="runner_base", run="devslot-runner-remote", contract_sha256=digest("x"), slot="runner", phase="ACTIVE", cores=[], protected_threads=[],
                memory_peak_bytes=6*GIB, memory_seen_bytes=None, devices=[], until=4102444800)
    ledger = dict(site=site_key, revision=1, observed_at=now, booking_sha256=digest(booking(ROOT/"authority/site.json", now)), route_epoch=1, runner_mode="METERED", entries=[base])
    with PatientStore(ROOT/"ledger", ROOT/"site.lock").transaction(initialize=dict(snapshot_v1=ledger, runs={}, admission="MANAGED")):
        pass
    with PatientStore(ROOT/"service", ROOT/"service.lock").transaction(initialize=EMPTY):
        pass


class LaneSampler:
    promised = set()

    def rows(self, now):
        return note("eval.json", []), dict(memory=0, root=0, data=0, cores=0)


def station(resources):
    def look(ledger):
        facts = dict(observed_at=clock(), memory_available=100*GIB, swap_free=4*GIB, root_used=1000*GIB, root_available=1600*GIB, data_available=1600*GIB, root_device="1:1",
                     data_device="1:1", root_io_pct=1, data_io_pct=1, idle_cores=list(range(12)), held_threads=[], siblings={str(n): [n % 12, n % 12+12] for n in range(24)}, manager_cores=0,
                     peer_clear=True, attribution_verified=True, sources_disjoint=True, coexist_approved=True, all_swap_disabled=True)
        facts.update(note("facts.json", {}))
        return resources.booked(False), facts
    return look


def build():
    book = SiteBook(PatientStore(ROOT/"ledger", ROOT/"site.lock"), ROOT/"ledger/dev-occupancy.json", clock)
    alerts, held, host = open(ROOT/"fake/alerts.log", "a", buffering=1), {}, Host()

    class Resources:
        facts = sibling_set = None
    sample = SiteSampler(station, Resources, lambda now: booking(ROOT/"authority/site.json", now), LaneSampler(), clock, lambda now, until: set())
    place = dict(generation=GEN, site=next(iter(SLOTS)), daemon_start=1, address="<fake>", clock=clock, contract=lambda k: held["s"].authority(k["allocation_id"])[0])
    io = ManagedIO(book, ROOT/"gate", ROOT/"results", place, lambda *_: True, lambda report: True, EP(), lambda c, r: True, lambda run, why: alerts.write("%s %s\n" % (run, why)))
    held["s"] = Seat(book=book, private=Private(PatientStore(ROOT/"service", ROOT/"service.lock")), profiles=decode(encode(json.loads((SITE_EXAMPLE/"site-authority/site-profiles.json").read_text()))),
                     sample=sample, io=io, host=host, stage=ROOT/"stage", workspaces=ROOT/"workspaces", admin_socket=ROOT/"s/admin.sock", box_socket=ROOT/"s/box.sock", clock=clock)
    return held["s"]


class Quick(threading.Event):
    """量盘 15 秒一次，测试里改成 1 秒。"""
    def wait(self, seconds=None):
        return super().wait(1 if seconds == 15 else seconds)


if __name__ == "__main__":
    os.umask(0o077)
    if not (ROOT/"s").exists():
        layout()
    import lf_eval_light
    lf_eval_light.GROUP = str(ROOT/"fake/lf-dev-seat.service")      # 这里没有真的单元；不改的话，非 Linux 上一律当作看不清
    service = build()
    service.stopping = Quick()
    signal.signal(signal.SIGTERM, lambda *_: service.stopping.set())
    service.run(ready=lambda: print("ready", flush=True))

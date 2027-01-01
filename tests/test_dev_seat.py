"""The development seat from the opening order to the returned machine: the real driver, desk, site service and ledgers,
with a pretended HTCondor, unit and switch script. One process, a pretended clock, no signals, no subprocess."""
from tests.runtime_fixture import CONSTANTS, RUNTIME
import json
import os
import runpy
import shutil
import sys
import tempfile
import threading
import unittest
from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tests.switch_turns import turning

HERE = RUNTIME / "dev-slot"
SITE_SLOT = Path(__file__).resolve().parents[1]/"config/dual-host-example/dev-slot"
CONTROL = Path(os.environ.get("DEV_SLOT_CONTROL", HERE/"control"))
SITE = Path(os.environ.get("DEV_SLOT_SITE", HERE))
READY = CONTROL.is_dir() and (SITE/"site").is_dir()
if READY:
    sys.path[:0] = [str(HERE/"seat"/d) for d in ("shared", "mac", "nodeb")]+[str(SITE/"site"), str(SITE/"site-eval"), str(CONTROL)]
    sys.path += [str(SITE.parent/"resident"/d) for d in ("shared", "remote/eval-long/code")]       # nodeb_login, original_entrance
    import lf_booking_v1
    import lf_ipc as ipc
    import lf_seat_ctl as ctl
    import lf_seat_desk as desk_module
    import lf_seat_order as law
    import lf_seat_site as site_module
    import lf_site_v1
    from lf_booking_put import PatientStore
    from lf_channel import Station
    from lf_control_v1 import Control, initial
    from lf_eval_facts import SiteSampler
    from original_entrance import OriginalEntrance
    import lf_channel, lf_eval_light, lf_eval_pin, lf_site_service
    from lf_fixed_cores import CORES, POOL, allowed, threads
    from lf_limits import DROPIN
    from lf_plan import Allocator
    from lf_policy import ep_gate
    from lf_protocol import GEN, GIB, MIB, SLOTS, Refused, Wait, decode, digest, encode, key, native_ad, need, nodeb_limits, projection, valid
    from lf_site_book import SiteBook
    from lf_site_client import SiteClient
    from lf_site_service import EMPTY, Private
    sys.modules.setdefault("trial_budget", SimpleNamespace(refusal=lambda cpus, memory_mib, *, seat_run=None, own_box=False: None))      # it has its own tests; here there is room

T0 = 1798550000


def order(home):
    return dict(schema="agentinfra.lf-seat-order/1", go="msg_"+"a"*12, rollback_go="msg_"+"b"*12, order_from=T0-1000, order_until=T0+20*86400,
                script=str(home/"devslot.py"), script_sha256=digest(b"script"), manifest=str(home/"MANIFEST"), manifest_sha256=digest(b"manifest"),
                home=str(home), env={"LANG": "C.UTF-8"}, network="NARROW", allow=[["127.0.0.1", 18090], ["api.example.org", 443]])


class Line:
    def close(self): pass


class Unit:
    """Unit, holder and switch script in one: what the site sees of them."""
    def __init__(self, world):
        self.w, self.identity, self.pid = world, None, 100
        self.runner_max = 12*GIB
        self.reset()

    @property
    def identity(self): return self.who

    @identity.setter
    def identity(self, who):
        """The kernel's word goes with it: the control group is there and populated exactly as long as the unit lives."""
        self.who, group = who, self.w.root/"app.slice"/lf_eval_light.UNIT
        if who:
            group.mkdir(parents=True, exist_ok=True)
            (group/"cgroup.events").write_text("populated 1\nfrozen 0\n")
        elif group.exists():
            (group/"cgroup.events").unlink()
            group.rmdir()

    def reset(self):
        self.state, self.run, self.handle, self.code, self.child, self.terms, self.left = "IDLE", None, None, None, None, 0, []
        self.cores = None

    def alive(self, identity):
        return identity is not None and identity == self.identity

    # host
    def fenced(self): return self.w.stop
    def boot(self): return "boot-"+str(self.w.boots)
    def box_main(self): return self.identity
    def runner_limits(self):
        return dict(pid=77, **{"memory.max": str(self.runner_max), "memory.swap.max": "0", "cpu.max": "400000 100000"})
    def is_operator(self, pid): return True
    def watcher(self): return dict(pid=77, ticks=1)
    def confine(self, identity, cores): need(allowed(cores), "cores")
    def members(self, identity): return self.left
    def occupancy(self, paths):
        need([Path(p) for p in paths] == [self.w.root/"workspaces"], "measures another folder")
        return self.w.disk
    def memory(self, *a): raise OSError("not measured here")
    def usage(self, identity, step): return dict(cpu_ms=1, memory_peak_bytes=2, gpu_ms=0, vram_peak_bytes=0)

    def box_start(self):
        need(self.identity is None, "second unit")
        self.reset()
        self.pid += 1
        self.identity = dict(pid=self.pid, ticks=5)
        self.w.units += 1
        self.w.service.box_sock = Line()
        return self.identity

    def box_stop(self, identity): self.identity = None
    def box_empty(self, identity, child): return self.identity is None

    def signal_tree(self, identity, name):
        self.w.log.append("KILL")
        self.left, self.state, self.code = [], "EXITED", 137 if self.code is None else self.code

    def box_view(self, identity, cores):
        need(self.alive(identity), "gone")
        return dict(effective=16*GIB, persistent_sha256=digest(DROPIN), swap=0, quota=800000, period=100000, affinity=threads(cores),
                    ancestors_ok=True, recreated=True, source_matches=True, all_descendants=True, disk_ok=True)

    # holder
    def ask(self, op, fds, m):
        if op == "configure":
            need(allowed(m["cores"][:4]) and m["cores"] == threads(m["cores"][:4]), "threads")
            self.state, self.cores = "READY", m["cores"]
        elif op == "stage":
            need(self.state == "READY" and m["argv"][3:] == ["run", "--seat", m["run"]] and m["net"]["mode"] == "NARROW", "stage")
            self.state, self.run = "STAGED", m["run"]
        elif op == "wake":
            need(self.state == "STAGED", "wake twice")
            self.state, self.handle, self.child = "RUNNING", m["handle"], dict(pid=9, ticks=9)
            self.w.starts.append(m["run"])
            seat = json.loads((self.w.root/"seat/view/seat.json").read_text())
            need(seat["state"] == "OPEN" and seat["seat"] == m["run"] and seat["stop_at"] > self.w.now, "script finds no open seat")
        elif op == "signal":
            self.terms += 1
            self.w.log.append("TERM")
            if self.w.obeys:
                self.finish(3)
        elif op == "quit":
            self.identity = None
        return dict(state=self.state, run=self.run, handle=self.handle, cores=self.cores, exit_code=self.code, child=self.child)

    def finish(self, code, receipt=True):
        io = self.w.root/"seat/io"
        if receipt:
            (io/"drain-receipt.json").write_text(json.dumps(dict(schema="devslot.drain/1", seat=self.run, cut=[])))
        (io/"summary.json").write_text(json.dumps(dict(schema="devslot.summary/1", seat=self.run, takt=dict(runs=2))))
        self.state, self.code = "EXITED", code

    def status(self, busy=0):
        path = self.w.root/"seat/io/status.json"
        path.write_text(json.dumps(dict(schema="devslot.status/1", running_commands=busy, queued_commands=0, running_steps=0)))


if READY:
    class Service(site_module.SeatService):
        def read_order(self): return self.w.order
        def box(self, op, fds=(), **m):
            if op == "stage":
                m["net"] = dict(mode=self.order["network"], allow=self.order["allow"])
            need(self.box_sock is not None, "not connected")
            return self.w.unit.ask(op, fds, m)
        def activity(self):
            got = site_module.small(self.seat/"io/status.json")
            return (True, False) if got is None or not self.w.fresh else (bool(got[0]["running_commands"]), True)
        def available_mib(self): return self.w.free_mib
        def listen(self, name, handler): pass


class IO:
    def __init__(self, world):
        self.w, self.image, self.exports = world, ep_gate(), {}
    def verify_binding(self): return True
    def check_peers(self, proof): return True
    def waiting(self, c, running):
        return self.w.ms-1000*running["JobCurrentStartDate"] >= self.w.native.owner_delay_ms
    def alert(self, where, why): self.w.alerts.append(str(where)+" "+str(why))
    def export(self, run, tag, value): need(self.exports.setdefault((run, tag), encode(value)) == encode(value), "changed export")
    def compare_and_reload(self, before, after): self.image = after
    def gates(self):
        busy = self.w.native.busy or self.w.now < (self.w.native.idle_at or 0)
        return dict(site="nodeb", generation=GEN, slot=SLOTS["nodeb"], image=digest(self.image), effective=digest(self.image), peer_gates_intact=True,
                    report=dict(dev_slot=dict(State="Claimed" if busy else "Unclaimed", Activity="Busy" if busy else "Idle")))


class Native:
    """HTCondor and the Mac's transport. Everything the driver sends is counted."""
    def __init__(self, world):
        self.w, self.row, self.sent, self.released, self.busy, self.history = world, None, 0, 0, False, None
        self.start_delay, self.transfer_delay = 1, 1
        self.pending_delay = self.host_delay = self.history_gap = self.overlap = 0
        self.owner_delay_ms = self.lookup_ms = self.close_ms = self.owner_ms = 0
        self.match_at = self.cold_at = self.idle_at = None
        self.returned_row = self.result_bytes = None
        self.transfer_at = None
        self.denied, self.denials = {}, []

    def _bind(self, c):
        g, r = self.w.allocator.authority(c)
        self.w.site.ask("authority", contract=c, grant=g, reservation=r)
        return g

    def _approve(self, g):
        if self.w.desk.current(g) is not True:
            raise Wait("seat authority missing")
        self.w.site.ask("approval", observed_at=self.w.now, current=[digest(g)])

    def _prepare(self, c): self._approve(self._bind(c))

    def __call__(self, packet):
        c = self.w.store.snapshot()["allocations"][packet["key"]["allocation_id"]]["contract"]
        if self.w.cut:
            raise TimeoutError("line down")
        if packet["op"] == "check":
            self._prepare(c)
        if packet["op"] == "permit":
            self._approve(self.w.allocator.authority(c)[0])
        if packet["op"] == "free":
            h = self.w.store.snapshot()["allocations"][c["allocation_id"]]["history"]
            self.w.site.retirement(c, h["history_sha256"], h["manifest_sha256"], h["job"])
        op = packet["op"]
        if op in self.denied and self.denied[op]():
            answer = dict(packet, code="DENIED", body=dict(state=None, retry_at=None))
        else:
            answer = decode(self.w.wire(op, encode(packet)))
        if answer["code"] == "DENIED":
            self.denials.append((op, self.w.now))
        return answer

    def fence(self, c):
        if self.w.others:
            raise Wait("existing queue has priority")

    def revision(self, c):
        self._prepare(c)
        return self.w.site.revision(c)

    def arm_status(self, c):
        self._bind(c)
        out = self.w.site.arm_status(c)
        if out.get("never_armed"):
            self.w.site.ask("discard", run=c["allocation_id"])
        return out

    def issue(self, c):
        self.sent += 1
        ad = native_ad(c)
        self.row = dict(ad, GlobalJobId="submit@submit#%d.0#%d" % (40+self.sent, T0), ClusterId=40+self.sent, ProcId=0, JobStatus=5,
                        HoldReasonCode=15, NumJobStarts=0, JobLeaseDuration=2400,
                        Iwd=f"/home/{ad['Owner']}/{CONSTANTS['NAMESPACE']}-lf-dev/{c['allocation_id']}")
        self.match_at = self.transfer_at = self.returned_row = self.result_bytes = None
        self.w.fault("issue")
        return dict(job="%d.0" % (40+self.sent))

    def lookup(self, c):
        if self.w.cut:
            raise TimeoutError("line down")
        if self.w.deaf:
            raise Wait("scheduler did not answer: timeout")
        self.w.ms += self.lookup_ms
        if hasattr(self, "adapter"):
            return self.adapter.lookup(c)
        self.advance(c)
        if self.history and self.history["CIRunId"]==c["allocation_id"]:
            return dict(source="history", row=self.history)
        return self.row and dict(source="queue", row=self.row)

    def advance(self, c):
        if self.row and self.match_at is not None and self.row["JobStatus"] in (1, 5):
            if self.w.now >= self.match_at:
                self.row.update(JobStatus=2, NumShadowStarts=1, JobCurrentStartDate=self.match_at)
                self.row.pop("HoldReasonCode", None)
                self.match_at, self.busy = None, True
            elif self.w.now < self.match_at-self.pending_delay:
                self.row["JobStatus"] = 1
            else:
                self.row["JobStatus"] = 5
        if self.row and self.row["JobStatus"] == 2:
            elapsed = self.w.now - self.row["JobCurrentStartDate"]
            if elapsed >= self.host_delay:
                self.row.setdefault("RemoteHost", c["slot"])
            if elapsed >= self.start_delay and self.row.get("NumJobStarts", 0) == 0:
                self.row["NumJobStarts"] = 1
            if self.cold_at is not None and self.w.now >= self.cold_at:
                self.row.update(JobStatus=5, LastRemoteHost=self.row.pop("RemoteHost"))
                self.busy = False
            elif self.w.leaves and elapsed >= 31 and self.row.get("NumJobStarts")==1:  # nobody claimed it
                self.begin_transfer(c, self.row["JobCurrentStartDate"]+31)
        if self.returned_row is not None and self.w.now >= self.transfer_at+self.transfer_delay:
            done = self.transfer_at+self.transfer_delay
            if self.w.now >= done+self.overlap:
                self.row = None
            if self.w.now >= done+self.history_gap:
                self.history = self.returned_row
            self.busy = self.row is not None
            if self.row is None and self.history is not None:
                self.returned_row = None

    def release(self, c, held, F):
        self.released += 1
        self.w.site.change_matcher(c, held, F, ep_gate(), ep_gate(c, held, F))
        if self.w.matches:
            self.match_at = self.w.now+2*self.pending_delay
            self.advance(c)

    def close(self, c, running=None):
        self.w.ms += self.close_ms
        self._bind(c)                                           # a ticket closed before its first check is not known there yet
        self.w.site.seal_matcher(c, running, ep_gate())
    def check_owner(self, c, running):
        from lf_bridge import GateBridge
        self.w.ms += self.owner_ms
        bridge = SimpleNamespace(site=self.w.site, matcher_image=lambda c:ep_gate())
        return GateBridge.owner_verified(bridge, c, running)
    def remove_exception(self, c, r): self.w.log.append("hold-restored")
    def isolate(self, c, r): self.w.alerts.append("isolate "+str(r.get("alarm")))
    def alert(self, run, why): self.w.alerts.append(why)

    def begin_transfer(self, c, at):
        self.row["JobStatus"], self.transfer_at = 6, at
        code = 65
        if hasattr(self, "adapter"):
            from lf_wait_v1 import wait
            run = c["allocation_id"]
            def read(tag):
                raw = self.w.io.exports.get((run, tag))
                if raw is None:
                    raise FileNotFoundError(tag)
                return decode(raw)
            clock = SimpleNamespace(now=self.w.clock, mono=self.w.clock, sleep=mock.Mock(side_effect=AssertionError("waiter still live")))
            code, result=wait(read("grant"), projection(self.row),
                              {"name": c["slot"], CONSTANTS["NAMESPACE"]+"generation": GEN},clock,read)
            self.result_bytes=encode(result)
        self.returned_row = dict(self.row, JobStatus=4, LastRemoteHost=c["slot"], CompletionDate=at+self.transfer_delay,
                                 ExitCode=code, ExitBySignal=False)
        self.returned_row.pop("RemoteHost", None)

    def retire(self, c, r):
        if self.row and self.row["JobStatus"] == 2 and self.row.get("NumJobStarts") == 1:
            self.begin_transfer(c, self.w.now)
        if hasattr(self, "adapter"):
            return self.adapter.retire(c, r)
        obs = self.lookup(c)
        if obs and obs["source"] == "queue" and obs["row"]["JobStatus"] == 6:
            return None
        self.row, self.busy = None, False
        return dict(job=r["held"]["GlobalJobId"] if r.get("held") else None, key=key(c), native_ok=r["reason"] == "OK", accepted=r["reason"] == "OK",
                    starts=1 if r.get("start") else 0, idle=True, transfer_done=True, ended_at=self.w.now, history_sha256=digest("history"),
                    manifest_sha256=r["exit"]["manifest_sha256"], retention_id="kept")

    def checked_readbacks(self):
        """Run Home's real lookup, guarded removal and retirement against pretend ClassAds and waiter exports."""
        from lf_custody import Custody
        from lf_home import Live
        from lf_resident import Native as MacNative
        resident = HERE.parent/"resident"
        sup = SimpleNamespace(root=self.w.root, rows=self.query, submit_exec=())
        guard = SimpleNamespace(sup=sup, now=self.w.clock,
                                i=SimpleNamespace(order={"allow_cancel_cold":True},pin={"order_sha256":"0"*64}),
                                store=self.w.store, gates=self.w.management, read_authority=None, lock=lambda _:nullcontext())
        permit = Custody(guard, self.w.site, self)
        def cancel(c,r,obs):
            def remove(argv,**kwargs):
                need(argv[:2]==["/usr/bin/condor_rm","-constraint"],"fake only cancels this job")
                need(self.row["JobStatus"] in (1,5) and self.row.get("NumJobStarts",0)==0,"not cold")
                self.history = dict(self.row, JobStatus=3, CompletionDate=self.w.now)
                self.row = None
            with mock.patch("peers.require_releasable"), mock.patch("lf_custody.subprocess.run", side_effect=remove):
                permit.remove_cold_once(c,r,obs)
        self.adapter = MacNative.__new__(MacNative)
        self.adapter.now = self.w.clock
        self.adapter.b = SimpleNamespace(journal=self.w.management, cold_cancel_approved=permit.cold_cancel_approved,
                                         remove_cold_once=cancel, never_started_history=permit.never_started_history,
                                         verify_history=permit.verify_history)
        self.adapter.client = SimpleNamespace(binding=True, inspect=lambda:True, command=self.submit_command,
                                              p=dict(submit_id="fake",schedd_address_sha256="0"*64))
        shared = resident/"shared"
        def program(c,peers=()):
            self.contract = c
            if getattr(self, "image_run", None)!=c["allocation_id"]:
                with mock.patch.object(sys,"path",[str(resident/"supervisor"),str(shared),*sys.path]):
                    import long_native
                    base = SimpleNamespace(shared=shared,native=long_native,
                                           pins={"reference/shared/native.py":digest((shared/"native.py").read_bytes())})
                    self.source = Live.program(base,c,peers)
                self.image_run = c["allocation_id"]
            return self.source
        self.adapter.base = SimpleNamespace(program=program)

    def query(self, name, args, attrs):
        self.advance(self.contract)
        row = self.row if name=="condor_q" else self.history
        want = set(attrs.lower().split(","))
        return [{k:v for k,v in row.items() if k.lower() in want}] if row and row["CIRunId"]==self.contract["allocation_id"] else []

    def submit_command(self, argv, data):
        code = argv[-1]
        env = {"__name__":"fake_submit"}
        exec(code,env)
        def native(name,*args):
            return encode(self.query(name,args,args[args.index("-attributes")+1]))
        env.update(where=lambda req:"bound",native=native,checked_file=lambda *args:self.result_bytes)
        try:
            out = dict(ok=True,value=env["perform_long"](decode(data)))
        except (ValueError, KeyError, TypeError) as problem:
            error = str(problem) if isinstance(problem,env["Refused"]) else type(problem).__name__
            out = dict(ok=False,error=error,native_readback=getattr(problem,"native_readback",None))
        return encode(out)


class World:
    def __init__(self, site_lock=None):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        os.chmod(self.root, 0o700)
        for d in ("ledger", "service", "stage", "seat", "seat/view", "seat/io", "seat/log", "home", "workspaces", "control", "management", "run/box"):
            (self.root/d).mkdir(mode=0o700, parents=True)
        for d in ("site.lock", "service.lock", "control/site.lock", "management/site.lock"):
            (self.root/d).touch(mode=0o600)
        (self.root/"home/devslot.py").write_bytes(b"script")
        (self.root/"home/MANIFEST").write_bytes(b"manifest")
        self.order = order(self.root/"home")
        desk_module.ORDER = self.order
        self.now, self.units, self.boots, self.disk, self.free_mib = T0, 0, 0, 1, 100000
        self.stop = self.cut = self.others = self.deaf = self.leaves = False
        self.obeys = self.matches = self.fresh = True
        self.eval = None                                        # (team-alpha's tickets, the original entrance, their clock) from real folders
        self.log, self.starts, self.alerts, self.trouble, self.faults = [], [], [], [], set()
        self.busy_cores, self.promised = set(), set()           # by programs we do not run; to other jobs of ours
        profiles_path = SITE/"site-authority/site-profiles.json" if (SITE/"site-authority/site-profiles.json").exists() else SITE_SLOT/"site-authority/site-profiles.json"
        self.profiles = decode(profiles_path.read_bytes())
        base = dict(kind="runner_base", run="runner-nodeb", contract_sha256="0"*64, slot=None, phase="ACTIVE", cores=[], protected_threads=[],
                    memory_peak_bytes=6*GIB, memory_seen_bytes=0, devices=[dict(device="8:1", peak_bytes=0, seen_bytes=0)], until=T0+30*86400)
        ledger = dict(site="nodeb", revision=1, observed_at=T0, booking_sha256="0"*64, route_epoch=1, runner_mode="METERED", entries=[base])
        self.ledger = PatientStore(self.root/"ledger", site_lock or self.root/"site.lock")     # the very lock of team-alpha, when a test brings it
        with self.ledger.transaction(initialize=dict(snapshot_v1=ledger, runs={}, admission="MANAGED")):
            pass
        with PatientStore(self.root/"service", self.root/"service.lock").transaction(initialize=EMPTY):
            pass
        self.store = PatientStore(self.root/"control", self.root/"control/site.lock")
        with self.store.transaction(initialize=initial()):
            pass
        self.management = PatientStore(self.root/"management", self.root/"management/site.lock")
        with self.management.transaction(initialize={}):
            pass
        self.unit, self.native = Unit(self), None
        desk_module.SWITCH = self.root/"phase.json"
        self.switch("trial")
        self.saved = ipc.alive, lf_eval_pin.FILES, lf_site_service.ROOT, lf_channel.ADMIN
        ipc.alive = self.unit.alive
        self.gen = self.root/"gen"                              # team-alpha's programs as one release put them on both machines
        for names in lf_eval_pin.FILES.values():
            for name in names:
                (self.gen/name).parent.mkdir(parents=True, exist_ok=True)
                self.eval_file(name, "this")
        lf_eval_pin.FILES = {at: {name: digest((self.gen/name).read_bytes()) for name in names} for at, names in lf_eval_pin.FILES.items()}
        lf_site_service.ROOT, lf_channel.ADMIN = self.gen, self.gen/"supervisor-retry-02"
        self.native = Native(self)
        self.io = IO(self)
        self.site_restart()
        self.site = SiteClient(self.wire)
        self.control_restart()

    def close(self):
        ipc.alive, lf_eval_pin.FILES, lf_site_service.ROOT, lf_channel.ADMIN = self.saved
        self.temp.cleanup()

    def eval_file(self, name, release):
        (self.gen/name).write_bytes((release+" release of "+name).encode())

    def fault(self, name):
        if name in self.faults:
            self.faults.remove(name)
            raise TimeoutError(name)

    @property
    def now(self): return self.ms//1000

    @now.setter
    def now(self, value): self.ms = 1000*value

    def clock(self): return self.now

    def wire(self, op, raw):
        if self.cut:
            raise TimeoutError("line down")
        return encode(self.service.manage(decode(raw)))

    def sample(self, ledger):
        booking = dict(schema="agentinfra.eval-bookings/1", observed_at=self.now, until=self.now+1200, unrealized_memory=0, unrealized_root=0,
                       unrealized_data=0, unrealized_cores=0, io_ceiling_pct=50, peer_clearance="e00000000")
        ledger.update(booking_sha256=digest(booking), observed_at=self.now)
        facts = dict(observed_at=self.now, sample_sha256="1"*64, ledger_sha256=digest(ledger), memory_available=self.free_mib*MIB, swap_free=GIB,
                     root_used=100*GIB, root_available=400*GIB, data_available=400*GIB, root_device="8:1", data_device="8:2", root_io_pct=1, data_io_pct=1,
                     idle_cores=[n for n in range(12) if n not in self.busy_cores and not set(threads([n])) & (self.promised or set())],
                     held_threads=None if self.promised is None else sorted(self.promised))
        said = dict.fromkeys("peer_clear attribution_verified sources_disjoint coexist_approved all_swap_disabled".split(), True)
        # The real sampler does the rest, so a core that is busy this second is told to the program just as NODEB tells it.
        with mock.patch.object(lf_booking_v1, "sample_parallel", lambda *_: (booking, facts)):
            return lf_booking_v1.StationSampler(SimpleNamespace(sibling_set=lambda n: {n % 12, n % 12+12}), None, lambda book, _, seen: dict(
                said, at=self.now, sample_sha256=digest(seen), ledger_sha256=digest(book), measured={}), 0)(ledger)

    def look(self, ledger):
        """What the site service really asks: team-alpha's tickets and the original entrance first, then the host."""
        if self.eval is None:
            return self.sample(ledger)
        tickets, original, clock = self.eval
        return SiteSampler(lambda _: self.sample, SimpleNamespace(facts=0, sibling_set=0), lambda now: {}, tickets, clock, original)(ledger)

    def site_restart(self):
        Service.w = self
        self.service = Service(book=SiteBook(self.ledger, self.root/"ledger/dev-occupancy.json", self.clock),
                               private=Private(PatientStore(self.root/"service", self.root/"service.lock")), profiles=self.profiles, sample=self.look,
                               io=self.io, host=self.unit, stage=self.root/"stage", workspaces=self.root/"workspaces", admin_socket=self.root/"run/admin/a",
                               box_socket=self.root/"run/box/b", clock=self.clock, mono=self.clock)
        self.service.copy = self.root/"phase-copy.json"
        self.service.reconcile()
        if self.unit.identity:
            self.service.box_sock = Line()

    def control_restart(self):
        self.desk = desk_module.SeatDesk(dict(store=self.store, now=self.clock, profiles=self.profiles), self.site.ask)
        self.station = Station.__new__(Station)                 # the real offer and its keeping, without a login
        self.station.__dict__.update(store=self.store, log=self.management, now=self.clock, ask=lambda *a, **k: self.site.ask(*a, **k), i=SimpleNamespace(
            order=dict(fixed_cores=list(POOL), runner_id=law.RUNNER, route_epoch=1, priority=0)))
        window = lambda o, g, c: dict(generation=GEN, approved=True, opens=self.now+3, renew_at=self.now+2000, priority=0, active_at=self.now-1000,
                                      locator_until=T0+20*86400)
        self.allocator = Allocator(self.store, self.profiles, self.clock, window, self.reserve)
        self.control = Control(self.store, self.clock, self.desk, self.native, self.native, self.profiles,
                               self.allocator.authority, self.desk.current, desk_module.still,
                               mono=lambda:self.ms*1_000_000)

    def reserve(self, c):
        if self.others:
            return None
        return self.station.reserve_fixed(c)

    # ---- what a person or the driver does
    def ctl(self, *words):
        with self.store.transaction() as db:
            ctl.change(db, list(words), "msg_"+"c"*12, self.now)

    def switch(self, phase="handed-over", version=7, copy=True):
        """The switch on the Mac, and what NODEB was told of it."""
        (self.root/"phase.json").write_text(json.dumps(dict(schema="agent-infra.phase/1", phase=phase, allow=[], changed_at=version, go="msg_"+"d"*12 if phase == "handed-over" else None)))
        if copy:
            (self.root/"phase-copy.json").write_text(json.dumps(dict(schema="agent-infra.phase-copy/1", phase=phase, version=version, written_at=self.now)))

    def want(self, task="LF-1", seconds=120, version=7):
        """As the watcher on NODEB asks."""
        saved = ipc.recv, ipc.send
        ipc.recv, ipc.send = lambda sock, size: (dict(op="want", task=task, ttl_s=seconds, version=version), []), lambda sock, value: None
        try:
            self.service.from_watch(SimpleNamespace(settimeout=lambda s: None), dict(ppid=77))
        finally:
            ipc.recv, ipc.send = saved

    def left(self): return ctl.left(self.store.snapshot(), self.now, self.management.snapshot().get("offer_intent"))
    def rows(self): return self.store.snapshot()["allocations"]
    def run(self): return next(iter(self.rows()))
    def last(self): return max(self.rows().values(), key=lambda r: r["queued_at"])
    def book(self): return self.ledger.read()

    def second(self, n=1, driver=True, script=True):
        for _ in range(n):
            self.now += 1
            if script and self.unit.state == "RUNNING":
                self.script()
            try:
                self.service.tick()
            except TimeoutError:
                pass
            if driver:
                self.drive()

    drains = True

    def script(self):
        """The switch script: idle, and it leaves by itself when told to drain and nothing is running."""
        seat = json.loads((self.root/"seat/view/seat.json").read_text())
        self.unit.status(self.working)
        if seat["state"] == "DRAINING" and not self.working and self.drains:
            self.unit.finish(0)

    working = 0

    def drive(self):
        try:
            self.station.maintain(self.desk)                    # the order of lf_runtime.drive_once
            self.desk.poll()
            live = [k for k, r in self.rows().items() if r["state"] not in ("RELEASED", "REJECTED")]
            for run in live:
                self.control.tick(run)
            if not live and not self.others:
                candidate = dict(site="nodeb", runner_id=law.RUNNER, route_epoch=1)
                got = self.control.peek(candidate, T0+30*86400, T0+30*86400, lambda g: desk_module.allowed(g, self.now))
                c = got and self.allocator.freeze(*got, candidate)
                if c:
                    self.control.submit(c)
        except (Wait, TimeoutError, OSError) as exc:
            self.trouble.append((self.now-T0, repr(exc)))

    def until(self, state, most=80, **k):
        for _ in range(most):
            if self.rows() and self.last()["state"] == state:
                return self.last()
            self.second(**k)
        raise AssertionError("still %s after %d s; %s" % (self.rows() and {x: self.last().get(x) for x in ("state", "reason", "alarm", "resume", "why")}, most, self.alerts[-5:]+self.trouble[-5:]))

    def jump(self, seconds, step=9):
        end = self.now+seconds
        while self.now < end:
            self.now += min(step, end-self.now)-1
            self.second()


@unittest.skipUnless(READY, "control and site parts are not in this tree yet")
class Seat(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)

    def opened(self):
        self.w.ctl("open", "30")
        return self.w.until("EXECUTING")

    def returned(self, starts=1):
        w = self.w
        self.assertEqual([w.starts.count(s) for s in set(w.starts)], [1]*starts)
        self.assertIsNone(w.unit.identity)
        self.assertEqual([e["kind"] for e in w.book()["snapshot_v1"]["entries"] if e["phase"] != "RETAINED"], ["runner_base"])
        self.assertEqual(w.io.image, ep_gate())
        self.assertEqual({r["state"] for r in w.book()["runs"].values()}, {"FREED"})
        self.assertEqual(w.store.snapshot()["seat"]["leases"], {})

    def result(self):
        return json.loads((self.w.root/"stage"/self.w.last()["key"]["allocation_id"]/"body").read_bytes())

    def test_nothing_happens_without_an_order(self):
        self.w.want()
        self.w.second(60)
        self.assertEqual((self.w.rows(), self.w.units, self.w.native.sent), ({}, 0, 0))

    def test_native_start_and_transfer_readbacks(self):
        for delay in (0, 1, 3):
            with self.subTest(delay=delay):
                w = World()
                try:
                    w.native.checked_readbacks()
                    w.native.start_delay = w.native.transfer_delay = delay
                    w.ctl("open", "30")
                    for _ in range(30):
                        if w.native.released:
                            break
                        w.second()
                    self.assertEqual(w.native.released, 1)
                    F = w.last()["release_at"]
                    for _ in range(delay):
                        r = w.last()
                        self.assertEqual((r["state"], r.get("start"), r.get("lease"), r.get("why")),
                                         ("MATCHING", None, None, None))
                        self.assertEqual(w.starts, [])
                        w.second()
                    r = w.until("EXECUTING")
                    self.assertEqual((r["start"], w.native.released, len(w.starts)), (F, 1, 1))
                    w.ctl("close")
                    for _ in range(80):
                        if w.native.transfer_at is not None:
                            break
                        w.second()
                    for _ in range(delay):
                        self.assertEqual((w.native.row["JobStatus"], w.last()["state"], w.last().get("history")),
                                         (6, "DRAINING", None))
                        w.second()
                    r = w.until("RELEASED")
                    self.assertEqual((r["release"]["outcome"], w.native.history["JobStatus"], w.unit.identity),
                                     ("OK", 4, None))
                finally:
                    w.close()

    def test_native_publication_order_including_history_gap_or_overlap(self):
        for delay in (0,1,3):
            for transition in ("history_gap","overlap"):
                with self.subTest(delay=delay,transition=transition):
                    w = World()
                    try:
                        n = w.native
                        n.checked_readbacks()
                        n.pending_delay = n.start_delay = n.transfer_delay = delay
                        n.host_delay = 2*delay
                        setattr(n,transition,delay)
                        w.ctl("open","30")
                        for _ in range(30):
                            if n.released:
                                break
                            w.second()
                        self.assertEqual(n.released,1)
                        F = w.last()["release_at"]
                        if delay:
                            for status in (1,5,2,2):
                                for _ in range(delay):
                                    self.assertEqual((n.row["JobStatus"],w.last()["state"],w.last().get("start"),
                                                      w.last().get("lease"),w.starts),(status,"MATCHING",None,None,[]))
                                    if status==2:
                                        self.assertNotIn("RemoteHost",n.row)
                                    w.second()
                        r = w.until("EXECUTING")
                        self.assertEqual((r["start"],len(w.starts)),(F+2*delay,1))
                        w.ctl("close")
                        for _ in range(80):
                            if n.transfer_at is not None:
                                break
                            w.second()
                        self.assertIsNotNone(n.transfer_at)
                        for _ in range(delay):
                            self.assertEqual((n.row["JobStatus"],w.last()["state"],n.history),(6,"DRAINING",None))
                            w.second()
                        for _ in range(delay):
                            self.assertEqual((n.row is not None,n.history is not None,w.last()["state"],
                                              w.last().get("history"),w.log),
                                             (transition=="overlap",transition=="overlap","DRAINING",None,[]))
                            w.second()
                        r = w.until("RELEASED")
                        self.assertEqual((r["release"]["outcome"],r["history"]["starts"],w.log,n.history["JobStatus"]),
                                         ("OK",1,["hold-restored"],4))
                    finally:
                        w.close()

    def test_zero_starts_at_cutoff_is_returned_without_a_claim(self):
        w,n=self.w,self.w.native
        n.checked_readbacks()
        n.start_delay=1000
        def before_release(*args):
            n.cold_at=w.now+48
        self.released(w,before_release)
        n.row.pop("NumJobStarts")
        w.second(43)
        self.assertEqual((w.last()["state"],w.last().get("start"),w.starts),("MATCHING",None,[]))
        w.second(3)
        self.assertEqual((w.last()["state"],n.row["JobStatus"],n.history,w.log),("DRAINING",2,None,[]))
        r=w.until("RELEASED")
        self.assertEqual((r["release"]["outcome"],r["history"]["starts"],n.history["JobStatus"],
                          r.get("lease"),w.starts,w.log),("EXPIRED",0,3,None,[],["hold-restored"]))
        self.assertEqual(next(e["at"] for e in r["events"] if e["state"]=="DRAINING"),r["release_at"]+45)

    def test_repeat_start_or_foreign_row_is_refused_with_only_native_state(self):
        for changed in (dict(NumJobStarts=2),dict(RemoteHost=SLOTS["nodeb"].replace("slot3","slot2")),
                        {CONSTANTS["NAMESPACE_UPPER"]+"ContractSHA256": "0"*64}):
            with self.subTest(changed=changed):
                w=World()
                try:
                    n=w.native
                    n.checked_readbacks()
                    n.start_delay=1000
                    def fail():
                        n.row.update(changed, UnusedText="diagnostic must omit this", MyAddress="<127.0.0.1:1234>")
                    r=self.released(w,fail,state="RECONCILE")
                    self.assertEqual((r.get("start"),r.get("lease"),w.starts),(None,None,[]))
                    self.assertEqual(r["native_readback"],dict(JobStatus=2,NumJobStarts=n.row["NumJobStarts"],
                                     NumShadowStarts=1,RemoteHost=n.row["RemoteHost"],LastRemoteHost=None,
                                     JobCurrentStartDate=n.row["JobCurrentStartDate"]))
                finally:
                    w.close()

    def test_opening_rereads_after_closing_with_measured_latencies(self):
        for factor in (1,1.5,4):
            with self.subTest(factor=factor):
                w=World()
                try:
                    n=w.native
                    n.checked_readbacks()
                    n.close_ms,n.owner_ms,n.lookup_ms=(int(factor*ms) for ms in (4000,1900,50))
                    w.ctl("open","30")
                    if factor<4:
                        r=w.until("EXECUTING")
                        timing=r["native_timing"]
                        self.assertEqual(timing["check_owner"]["first_ok"]["ms"],n.owner_ms)
                        self.assertLess(r["lease"]["claimed_at"],r["start"]+15)
                        self.assertGreaterEqual(timing["check_owner"]["first_ok"]["at"],
                                                timing["close"]["first_ok"]["at"]+n.close_ms//1000)
                        w.ctl("close")
                        r=w.until("RELEASED")
                        self.assertEqual(r["release"]["outcome"],"OK")
                    else:
                        r=w.until("RELEASED")
                        timing=r["native_timing"]
                        self.assertEqual((r["release"]["outcome"],w.starts),("EMPTY",[]))
                        self.assertNotIn("authorize",timing)
                    self.assertEqual(timing["close"]["first_ok"]["ms"],n.close_ms)
                    self.assertEqual(timing["lookup"]["first_ok"]["ms"],n.lookup_ms)
                finally:
                    w.close()

    def test_owner_awareness_can_lag_or_expire_without_a_claim(self):
        for owner_delay in (2,4,45):
            with self.subTest(owner_delay=owner_delay):
                w=World()
                try:
                    w.native.checked_readbacks()
                    w.native.owner_delay_ms=1000*owner_delay
                    w.ctl("open","30")
                    if owner_delay<15:
                        r=w.until("EXECUTING")
                        self.assertEqual(r["lease"]["claimed_at"],r["start"]+owner_delay)
                        w.ctl("close")
                        out="OK"
                    else:
                        out="EMPTY"
                    r=w.until("RELEASED")
                    self.assertEqual(r["release"]["outcome"],out)
                    self.assertIn("wait",r["native_timing"]["check_owner"])
                    if out=="EMPTY":
                        self.assertEqual((r.get("lease"),w.starts), (None,[]))
                finally:
                    w.close()

    def test_permit_and_refresh_refusals_are_retried_with_fresh_proofs(self):
        for op in ("permit","refresh"):
            for seconds in (1,3,None):
                with self.subTest(op=op,seconds=seconds):
                    w=World()
                    try:
                        n=w.native
                        n.checked_readbacks()
                        if op=="refresh":
                            w.ctl("open","30")
                            w.until("EXECUTING")
                            w.working=1
                        first=[]
                        def refuse():
                            if not first:
                                first.append(w.now)
                            return seconds is None or w.now-first[0]<seconds
                        n.denied[op]=refuse
                        if op=="permit":
                            w.ctl("open","30")
                        if seconds is not None:
                            w.until("EXECUTING")
                            w.second(10)
                            proof=w.last()["native_timing"][op]
                            self.assertIn("wait",proof)
                            self.assertGreater(proof["ok"]["at"],proof["first_wait"]["at"])
                            w.working=0
                            w.ctl("close")
                        r=w.until("RELEASED",most=110)
                        outcome="OK" if seconds is not None else ("CLAIMED_NO_START" if op=="permit" else "DISCONNECTED")
                        self.assertEqual((r["release"]["outcome"],w.log[-1],w.unit.identity),(outcome,"hold-restored",None))
                        self.assertGreaterEqual(len(n.denials),seconds or 1)
                    finally:
                        w.close()

    def test_stale_permit_retries_until_the_claimed_start_deadline(self):
        for stays_stale in (False,True):
            with self.subTest(stays_stale=stays_stale):
                w=World()
                try:
                    w.native.checked_readbacks()
                    wire=w.wire
                    permits=[]
                    def reply(op,raw):
                        if op!="permit":
                            return wire(op,raw)
                        if stays_stale or not permits:
                            raw_reply=encode(dict(decode(raw),code="STALE",body=dict(state=None,retry_at=None)))
                        else:
                            raw_reply=wire(op,raw)
                        permits.append((w.now,decode(raw_reply)["code"]))
                        return raw_reply
                    with mock.patch.object(w,"wire",reply):
                        w.ctl("open","30")
                        w.until("CLAIMED")
                        first=w.now
                        self.assertEqual(permits,[(first,"STALE")])
                        if stays_stale:
                            r=w.until("RELEASED")
                            drain=next(event for event in r["events"] if event["state"]=="DRAINING")
                            self.assertEqual((r["release"]["outcome"],drain["at"],w.starts),
                                             ("CLAIMED_NO_START",r["start"]+30,[]))
                            self.assertEqual(permits[-1],(r["start"]+29,"STALE"))
                        else:
                            w.until("EXECUTING")
                            self.assertEqual(permits,[(first,"STALE"),(first+1,"OK")])
                            w.ctl("close")
                            r=w.until("RELEASED")
                            self.assertEqual((r["release"]["outcome"],len(w.starts)),("OK",1))
                        self.assertEqual((w.native.released,w.log,w.unit.identity),(1,["hold-restored"],None))
                finally:
                    w.close()

    def test_site_free_waits_for_slot_idle_before_removing_hold(self):
        for seconds in (1,3):
            with self.subTest(seconds=seconds):
                w=World()
                try:
                    n=w.native
                    n.checked_readbacks()
                    w.ctl("open","30")
                    w.until("EXECUTING")
                    w.ctl("close")
                    # The actual NodeB endpoint sees a busy slot after queue transfer and history.
                    n.idle_at=w.now+100
                    for _ in range(40):
                        if n.denials:
                            break
                        w.second()
                    self.assertEqual(n.denials,[("free",w.now)])
                    n.idle_at=w.now+seconds
                    for _ in range(seconds):
                        self.assertEqual((w.last()["state"],w.last().get("site_release"),w.log),("DRAINING",None,[]))
                        w.second()
                    self.assertEqual((w.last()["state"],w.log),("RELEASED",["hold-restored"]))
                finally:
                    w.close()

    def test_site_free_at_return_deadline_keeps_the_original_hold_if_slot_is_busy(self):
        w,n=self.w,self.w.native
        n.checked_readbacks()
        r=self.opened()
        deadline=r["contract"]["return_by"]
        n.idle_at=deadline+1
        w.ctl("close")
        for _ in range(40):
            if n.denials:
                break
            w.second()
        self.assertEqual(w.last()["state"],"DRAINING")
        w.now=deadline-1
        w.second()
        r=w.last()
        self.assertEqual((r["state"],r["alarm"],r.get("site_release"),w.log),("RECONCILE","late return",None,[]))

    def test_close_order_written_while_mac_still_claimed_is_delivered(self):
        w=self.w
        w.native.checked_readbacks()
        w.ctl("open","30")
        w.until("CLAIMED")
        w.second(driver=False)                                  # site consumed, the Mac has not read it
        self.assertEqual((w.last()["state"],w.unit.state),("CLAIMED","RUNNING"))
        w.ctl("close")
        r=w.until("RELEASED")
        self.assertEqual((r["release"]["outcome"],self.result()["close"]["reason"]),("OK","OWNER"))
        self.returned()

    def test_executing_seat_recovers_from_partial_scheduler_rows(self):
        w,n=self.w,self.w.native
        n.checked_readbacks()
        r=self.opened()
        w.working=1
        for change in (dict(NumJobStarts=0),dict(RemoteHost=None),dict(JobStatus=1,RemoteHost=None),
                       dict(JobStatus=5,RemoteHost=None),dict(JobStatus=6)):
            with self.subTest(change=change):
                before=w.last()["last_owner"]
                lookup=n.lookup
                def partial(c):
                    obs=lookup(c)
                    return dict(obs,row={**projection(obs["row"]),**projection(change)})
                with mock.patch.object(n,"lookup",partial):
                    w.second(3)
                    self.assertEqual((w.last()["state"],w.last()["last_owner"],w.starts,w.log),
                                     ("EXECUTING",before,[r["key"]["allocation_id"]],[]))
                w.second()
                self.assertGreater(w.last()["last_owner"],before)
        w.working=0
        w.ctl("close")
        self.assertEqual(w.until("RELEASED")["release"]["outcome"],"OK")
        self.returned()

    def test_open_by_hand_idle_return_and_no_second_seat(self):
        w = self.w
        self.opened()
        w.second(5)
        w.working = 1
        w.jump(3000)
        self.assertEqual(w.last()["state"], "EXECUTING")
        w.working = 0
        w.jump(1750)
        self.assertEqual(w.last()["state"], "EXECUTING")
        w.jump(120)
        r = w.until("RELEASED")
        self.assertEqual((r["release"]["outcome"], r["release"]["receipt"]["reason"], w.log), ("OK", "OK", ["hold-restored"]))
        self.assertEqual((self.result()["close"]["reason"], self.result()["receipt_missing"]), ("IDLE", False))
        self.returned()
        w.second(100)
        self.assertEqual((len(w.rows()), w.native.sent, w.native.released, w.units), (1, 1, 1, 1))

    def install_new_seat_order(self):
        w = self.w
        previous = dict(site="nodeb", generation=GEN, order=digest(w.order), change=w.order["go"])
        with w.management.transaction() as db:
            db["admin_budget"] = dict(identity=previous, count=5, at=w.now)
        # A gate hotfix changes the sealed manifest while retaining the private approval.
        manifest = b"new switch manifest"
        Path(w.order["manifest"]).write_bytes(manifest)
        w.order = dict(w.order, manifest_sha256=digest(manifest))
        desk_module.ORDER = w.order
        w.site_restart()
        w.control_restart()
        station = w.station
        station.i.order.update(seat_order_sha256=digest(w.order), change_id=w.order["go"])
        station.present = mock.Mock(return_value=False)
        station.exchange = lambda session, identity, argv, raw, seconds, debit: w.wire(argv[-1], raw)
        del station.ask
        SiteClient.__init__(station, station._rpc)

    def test_new_seat_order_can_open(self):
        self.install_new_seat_order()
        self.assertEqual(self.opened()["state"], "EXECUTING")
        budget = self.w.management.snapshot()["admin_budget"]
        self.assertEqual(budget["identity"]["order"], digest(self.w.order))
        self.assertGreater(budget["count"], 5)

    def test_new_seat_order_resumes_outstanding_offer(self):
        w = self.w
        ask = w.station.ask

        def lost_offer(op, **body):
            response = ask(op, **body)
            if op == "offer":
                raise TimeoutError("lost offer reply")
            return response

        w.ctl("open", "30")
        with mock.patch.object(w.station, "ask", lost_offer):
            w.second()
        self.assertEqual((w.units, w.rows()), (1, {}))
        offer = w.management.snapshot()["offer_intent"]
        self.install_new_seat_order()
        self.assertEqual(w.management.snapshot()["offer_intent"], offer)
        self.assertEqual(w.until("EXECUTING")["key"]["allocation_id"], offer)
        self.assertEqual(w.units, 1)

    def test_installation_change_preserves_the_original_cold_removal_intent(self):
        from lf_custody import Custody
        from lf_parallel import NATIVE_LEASE

        w, gid = self.w, "submit@submit#18.0#1234"
        w.ctl("open", "30")
        w.second()
        c = w.last()["contract"]
        row = dict(projection(native_ad(c)), clusterid=18, globaljobid=gid, procid=0,
                   jobstatus=1, jobleaseduration=NATIVE_LEASE)
        obs = dict(row=row)
        r = dict(state="DRAINING", reason="CANCELLED", key=key(c), send_intent=w.now,
                 exit=dict(writer_gone=True, started_at=None))
        installed = SimpleNamespace(order={"allow_cancel_cold": True}, pin={"order_sha256": "a"*64})
        sup = SimpleNamespace(root=w.root, submit_exec=())
        guard = SimpleNamespace(i=installed, sup=sup, gates=w.management, store=w.store,
                                now=w.clock, read_authority=None, lock=lambda _: nullcontext())
        custody = Custody(guard, w.site, w.native)
        with mock.patch("lf_custody.queue", return_value=[row]), \
                mock.patch("peers.require_releasable"), mock.patch("lf_custody.subprocess.run") as remove:
            custody.remove_cold_once(c, r, obs)
            before = w.management.snapshot()["cold_remove"][gid]
            installed.pin["order_sha256"] = "b"*64
            custody.remove_cold_once(c, r, obs)
            self.assertEqual(w.management.snapshot()["cold_remove"][gid], before)
            with w.management.transaction() as db:
                db["cold_remove"][gid]["where"] = "c"*64
            with self.assertRaisesRegex(Refused, "different removal attempt"):
                custody.remove_cold_once(c, r, obs)
            remove.assert_called_once()

    def test_open_seat_renews_and_returns_after_runner_limit_increases(self):
        w = self.w
        w.free_mib = (40+16+12)*1024+128                         # opening fits with 12 GiB, but would wait with 16 GiB
        self.opened()
        watch_until = w.book()["runs"][w.run()]["watch_until"]
        w.unit.runner_max = 16*GIB
        with mock.patch.object(w.unit, "runner_limits", wraps=w.unit.runner_limits) as runner:
            w.working = 1
            w.second(45)
            self.assertEqual(w.last()["state"], "EXECUTING")
            self.assertGreater(w.book()["runs"][w.run()]["watch_until"], watch_until)
            runner.assert_not_called()
            w.working = 0
            w.ctl("close")
            w.until("RELEASED")
            runner.assert_called_once()
        self.returned()
        estimate = w.book()["last_free_check"]
        self.assertTrue(estimate["eligible"])
        self.assertEqual(estimate["view"]["memory_after"], w.free_mib*MIB-16*GIB)

    def test_return_records_unreadable_runner_without_blocking_free(self):
        w = self.w
        self.opened()
        why = "Runner memory.max cannot be read (PermissionError)"
        with mock.patch.object(w.unit, "runner_limits", return_value={"note": why}) as runner:
            w.ctl("close")
            w.until("RELEASED")
            runner.assert_called_once()
        self.returned()
        estimate = w.book()["last_free_check"]
        self.assertFalse(estimate["eligible"])
        self.assertEqual(estimate["reason"], why)

    def test_automatic_lane_opens_on_work_only(self):
        w = self.w
        w.switch()
        w.ctl("lane", "SEAT")
        w.second(40)
        self.assertEqual(w.rows(), {})
        w.want()
        w.until("EXECUTING")
        w.jump(2020)
        w.until("RELEASED")
        w.want("LF-2")
        w.second(12)
        self.assertEqual(len(w.rows()), 2)
        w.until("EXECUTING")
        self.assertEqual(len(set(w.starts)), 2)

    def test_same_ticket_is_sent_again_with_its_first_times(self):
        """A reply is lost, the clock goes on, one side restarts: the driver repeats the stored contract, never a recalculated one."""
        for lost in ("offer", "authority", "approval", "revision", "arm", "bind"):
            for restart in ("none", "site", "control", "both"):
                with self.subTest(lost=lost, restart=restart):
                    w = World()
                    self.addCleanup(w.close)
                    real, orders, codes, gone = w.wire, [], [], []

                    def wire(op, raw):
                        out = real(op, raw)
                        codes.append(decode(out)["code"])
                        if op == "authority":
                            orders.append((w.now, encode(decode(raw)["body"])))
                        if op == lost and not gone:
                            gone.append(w.now)
                            raise TimeoutError("reply lost")
                        return out
                    w.wire = w.site.call = wire
                    w.ctl("open", "30")
                    for _ in range(60):
                        if gone:
                            break
                        w.second()
                    self.assertTrue(gone)
                    if restart in ("site", "both"):
                        w.site_restart()
                    if restart in ("control", "both"):
                        w.control_restart()
                    w.until("EXECUTING")
                    if lost != "offer":                         # before the offer is answered there is no contract yet
                        self.assertGreater(len({at for at, _ in orders}), 1)    # sent in more than one second
                    self.assertEqual((len({raw for _, raw in orders}), "CONFLICT" in codes, len(w.rows()), len(w.starts)), (1, False, 1, 1))

    # ---- a prepared unit without a ticket
    def prepared(self):
        w = self.w
        return ctl.report(w.store.snapshot(), w.now, w.management.snapshot().get("offer_intent"))["prepared"]

    def before_the_ticket(self, order=("open", "30")):
        """The unit has started, the ticket is not booked yet: the driver was interrupted right after the offer."""
        w, submit = self.w, self.w.control.submit

        def interrupted(c):
            w.control.submit = submit
            raise TimeoutError("interrupted")
        w.control.submit = interrupted
        w.ctl(*order)
        for _ in range(20):
            if w.units:
                break
            w.second()
        self.assertEqual((w.units, w.rows(), w.unit.identity is not None), (1, {}, True))
        self.assertFalse(self.prepared()["returning"])

    def nothing_left(self):
        w = self.w
        self.assertEqual((w.unit.identity, w.rows(), w.native.sent, w.management.snapshot(), self.prepared()), (None, {}, 0, {}, None))
        self.assertIsNone(w.service.private.read()["box"])

    def test_lane_off_gives_back_a_unit_without_a_ticket(self):
        w = self.w
        self.before_the_ticket()
        w.ctl("lane", "OFF")
        self.assertTrue(self.prepared()["returning"])
        w.cut = True                                            # NODEB not reachable: still shown, asked again
        w.second(5)
        self.assertTrue(self.prepared()["returning"])
        w.cut = False
        w.second(3)
        self.nothing_left()
        w.ctl("open", "30")                                     # and the next order starts afresh
        w.until("EXECUTING")
        self.assertEqual((len(w.rows()), len(w.starts), w.units), (1, 1, 2))

    def test_an_order_that_ran_out_gives_back_the_unit(self):
        w = self.w
        self.before_the_ticket()
        w.others = True                                         # no room to go on until the order is over
        w.second(20)
        self.assertEqual((w.units, w.unit.identity is not None, self.prepared()["returning"]), (1, True, False))
        w.jump(1900)
        self.nothing_left()

    def test_work_that_went_away_gives_back_the_unit_but_silence_does_not(self):
        w, submit = self.w, self.w.control.submit
        w.switch()
        w.ctl("lane", "SEAT")
        w.service.wants["LF-1"] = w.now+10**6, 7

        def interrupted(c):
            raise TimeoutError("interrupted")
        w.control.submit = interrupted
        for _ in range(30):
            if w.units:
                break
            w.second()
        w.second(5)
        self.assertEqual((w.units, w.unit.identity is not None), (1, True))
        w.cut = True
        w.second(15)
        self.assertFalse(self.prepared()["returning"])
        w.cut = False
        w.service.wants.clear()
        w.second(25)
        self.nothing_left()
        w.control.submit = submit

    def test_the_way_back_waits_for_a_unit_without_a_ticket(self):
        """Prepared for lane SEAT, and the driver broke off before the ticket. NODEB is away, so the way back is not over; then it is."""
        w = self.w
        w.switch()
        w.want()
        self.before_the_ticket(("lane", "SEAT"))
        self.assertEqual(w.left(), "")                          # an order stands behind it
        w.cut = True
        w.switch("returning", 8)
        w.ctl("back")
        w.second(5)
        self.assertRegex(w.left(), "准备的单元还没收回")
        w.cut = False
        w.second(3)
        self.nothing_left()
        self.assertEqual(w.left(), "")

    def test_a_unit_from_the_last_hand_over_is_given_back_before_the_next_one_goes_on(self):
        """Back and handed over again between two rounds of the driver: the unit was prepared under 7, now 10 counts."""
        w = self.w
        w.switch()
        w.want()
        self.before_the_ticket(("lane", "SEAT"))
        first, = w.store.snapshot()["plans"].values()
        w.switch(version=10)
        w.want(version=10)
        w.until("EXECUTING")
        self.assertEqual((w.run() != first["allocation_id"], len(w.rows()), len(w.starts), w.units), (True, 1, 1, 2))

    def test_a_ticket_on_its_way_is_kept(self):
        """The order stands: neither lost replies nor an interrupted round may cost the unit that was just started."""
        w = self.w
        self.before_the_ticket()
        w.until("EXECUTING")
        self.assertEqual((w.units, len(w.starts), len(w.rows()), w.management.snapshot()), (1, 1, 1, {}))

    def test_a_dropped_plan_cannot_be_booked_and_a_late_offer_starts_nothing(self):
        w = self.w
        self.before_the_ticket()
        plan, = w.store.snapshot()["plans"].values()
        w.ctl("lane", "OFF")
        w.second(2)
        self.nothing_left()
        w.ctl("open", "30")
        w.control.current = lambda g: True
        with self.assertRaisesRegex(Refused, "plan superseded"):
            w.control.submit(plan["contract"])
        with self.assertRaisesRegex(Refused, "spent"):
            w.site.ask("offer", run=plan["allocation_id"], limits=plan["contract"]["limits"])
        self.assertEqual((w.units, w.unit.identity), (1, None))

    def test_a_discard_waits_for_the_offer_it_overtakes(self):
        w = self.w
        w.service.offering.acquire()
        done = []
        t = threading.Thread(target=lambda: done.append(w.site.ask("discard", run="lf-nodeb-overtaken")), daemon=True)
        t.start()
        t.join(.2)
        self.assertEqual(done, [])
        w.service.offering.release()
        t.join(5)
        self.assertEqual(done, [dict(discarded=True)])

    def test_a_recalculated_contract_is_refused(self):
        """Clock held still: the same paper is accepted at any time, other times under the same number never."""
        w = self.w
        self.opened()
        c = w.last()["contract"]
        g, r = w.allocator.authority(c)
        for later in (0, 1, 30):
            w.now += later
            self.assertTrue(w.site.ask("authority", contract=c, grant=g, reservation=r)["accepted"])
        moved = deepcopy(c)
        for k in ("opens", "cutoff", "hard_until", "return_by"):
            moved[k] += 1
        r = dict(r, until=moved["return_by"])
        moved["reservation_sha256"] = digest(r)
        with self.assertRaisesRegex(Refused, "CONFLICT"):
            w.site.ask("authority", contract=moved, grant=g, reservation=r)

    # ---- the switch of the hand-over
    def by_the_switch(self):
        self.w.switch()
        self.w.ctl("lane", "SEAT")
        self.w.want()
        return self.w.until("EXECUTING")

    def back(self):
        """The way back begins while an automatically opened seat is at work. What the script then reads."""
        self.by_the_switch()
        self.w.working = 1
        self.w.second(5)
        self.w.switch("returning", 8)
        self.w.ctl("back")
        self.w.second(12)
        return self.seen()

    def seen(self): return json.loads((self.w.root/"seat/view/seat.json").read_text())

    def test_the_way_back_takes_no_new_task_and_returns_the_seat_when_the_running_one_has_ended(self):
        w = self.w
        first = self.back()
        self.assertEqual((first["state"], first["reason"], first["accept_until"], first["stop_at"]), ("DRAINING", "BACK", 0, first["opened_at"]+law.LAST_S if first["opened_at"] else 0))
        w.jump(3000)                                            # longer than the ten minutes of a close
        w.ctl("back")
        w.jump(3000)
        self.assertEqual((w.last()["state"], w.log, self.seen()["stop_at"]), ("EXECUTING", [], first["stop_at"]))
        self.assertRegex(w.left(), "NodeB 的席位 .* 还没归还（不领新任务，在跑的跑完就还），最晚 .* UTC 停，约还要 [12][0-9][0-9] 分钟")
        w.working = 0
        r = w.until("RELEASED", most=60)
        self.assertEqual((r["release"]["outcome"], w.log, w.left()), ("OK", ["hold-restored"], ""))
        self.assertIsNone(w.store.snapshot()["seat"]["close"])
        w.want(version=8)
        w.second(60)
        self.assertEqual(len(w.rows()), 1)
        self.returned()

    def test_an_idle_seat_is_returned_at_once_on_the_way_back(self):
        w = self.w
        self.by_the_switch()
        w.second(5)
        w.switch("returning", 8)
        w.ctl("back")
        self.assertEqual(w.until("RELEASED", most=60)["release"]["outcome"], "OK")

    def test_the_way_back_ends_at_the_last_moment_the_seat_had_anyway(self):
        w = self.w
        self.back()
        w.obeys = True
        w.jump(law.LAST_S-60)
        self.assertEqual((w.last()["state"], w.log), ("EXECUTING", []))
        r = w.until("RELEASED", most=200)
        self.assertEqual((r["release"]["outcome"], w.log[0]), ("TIMED_OUT", "TERM"))

    def test_the_way_back_neither_shortens_nor_prolongs_a_close_that_is_under_way(self):
        w = self.w
        self.by_the_switch()
        w.working = 1
        w.jump(law.ACCEPT_S+30)
        before = self.seen()
        self.assertEqual((before["state"], before["reason"]), ("DRAINING", "TERM"))
        w.switch("returning", 8)
        w.ctl("back")
        w.jump(60)
        self.assertEqual({**self.seen(), "at": 0}, {**before, "at": 0})

    def test_close_and_lane_off_by_hand_and_short_memory_still_hurry_the_way_back(self):
        for hurry, reason in ((lambda w: w.ctl("close"), "OWNER"), (lambda w: w.ctl("lane", "OFF"), "OWNER"), (lambda w: setattr(w, "free_mib", 39000), "MEMORY")):
            with self.subTest(reason=reason):
                self.w = World()
                try:
                    self.back()
                    hurry(self.w)
                    self.w.ctl("back")                          # before the driver has passed the order by hand on
                    self.w.jump(120)
                    seat = self.seen()
                    self.assertEqual((seat["state"], seat["reason"]), ("DRAINING", reason))
                    self.assertLessEqual(seat["stop_at"]-self.w.now, law.CLOSE_S)
                    self.w.ctl("back")                          # and once more back: the order by hand stays
                    self.w.jump(20)
                    self.assertEqual(self.seen()["stop_at"], seat["stop_at"])
                    self.assertEqual(self.w.until("RELEASED", most=700)["release"]["outcome"], "CANCELLED")
                finally:
                    self.w.close()

    def test_an_offer_that_was_never_taken_ends_with_the_hand_over_it_was_made_in(self):
        """Made under 7, never submitted; back; handed over again as 10. The number is a new one and the old approval is worth nothing."""
        w, who = self.w, dict(site="nodeb", runner_id=law.RUNNER, route_epoch=1)

        def ask(version=None):
            if version:
                w.want(version=version)
            w.now += 11
            code, body = w.desk.peek(who)
            return body.get("offer")

        def good(offer):
            return w.desk.current(next(g for g in w.store.snapshot()["grants"].values() if g["run_id"] == offer["run_id"]))
        w.switch(version=7)
        w.ctl("lane", "SEAT")
        first = ask(7)
        self.assertEqual((ask(7), good(first)), (first, True))              # asked twice: the same one
        w.switch("returning", 8)
        w.ctl("back")
        self.assertEqual((ask(), good(first)), (None, False))
        w.switch("trial", 9)
        w.switch(version=10)
        w.ctl("lane", "SEAT")
        self.assertFalse(good(first))
        second = ask(10)
        self.assertEqual((second["run_id"] != first["run_id"], good(second), good(first)), (True, True, False))
        w.ctl("open", "30")                                                 # from the switch to an order by hand, and back again
        third = ask()
        self.assertEqual((third["run_id"] not in (first["run_id"], second["run_id"]), good(third), good(second)), (True, True, False))
        self.assertEqual(ask(), third)
        with w.store.transaction() as db:
            db["seat"]["hand"] = None
        fourth = ask(10)
        self.assertEqual((fourth["run_id"] != third["run_id"], good(fourth), good(third)), (True, True, False))
        self.assertEqual(w.rows(), {})

    def test_a_close_for_a_ticket_that_was_never_sent_does_not_keep_the_next_seat_shut(self):
        for words in (("back",), ("close",)):
            with self.subTest(words=words):
                w = World()
                try:
                    w.switch()
                    w.ctl("lane", "SEAT")
                    w.want()
                    while not w.rows():
                        w.second(1)
                    w.switch("returning", 8)
                    w.ctl(*words)
                    self.assertIsNotNone(w.store.snapshot()["seat"]["close"])
                    with w.store.transaction() as db:           # the one way out without a settlement
                        db["allocations"][w.run()]["state"] = "REJECTED"
                    w.second(12)
                    self.assertIsNone(w.store.snapshot()["seat"]["close"])
                finally:
                    w.close()

    def test_the_way_back_does_not_touch_what_was_opened_by_hand(self):
        """Once more back to the trial, while somebody has opened a seat by hand there."""
        w = self.w
        w.ctl("open", "30")
        w.ctl("back")
        w.second(3)
        w.ctl("back")                                           # on its way, not entered yet
        w.until("EXECUTING")
        w.working = 1
        w.ctl("back")
        self.assertEqual(w.left(), "")
        w.jump(1200)
        self.assertEqual((w.last()["state"], w.log), ("EXECUTING", []))

    def test_lane_off_and_close_by_hand_still_stop_after_ten_minutes(self):
        for words in (("close",), ("lane", "OFF")):
            with self.subTest(words=words):
                w = World()
                try:
                    w.switch()
                    w.ctl("lane", "SEAT")
                    w.want()
                    w.until("EXECUTING")
                    w.working = 1
                    w.second(5)
                    w.ctl(*words)
                    w.jump(590)
                    self.assertEqual(w.log, [])
                    self.assertEqual(w.until("RELEASED")["release"]["outcome"], "CANCELLED")
                finally:
                    w.close()

    def test_an_old_request_opens_nothing_in_the_middle_of_the_next_hand_over(self):
        """The lane says SEAT already, the switch does not say handed over yet; then it does, but the request is from the last time."""
        w = self.w
        w.switch(version=5)
        w.want(version=5)
        w.switch("trial", 6)
        w.ctl("lane", "SEAT")
        w.want(version=5)
        w.second(60)
        self.assertEqual(w.rows(), {})
        w.want(version=5)
        w.switch(version=7)
        w.second(60)
        self.assertEqual((w.rows(), w.service.wants), ({}, {}))
        w.want(version=7)
        w.until("EXECUTING")

    def test_the_mac_decides_even_when_nodeb_still_believes_in_the_hand_over(self):
        """NODEB has not heard of the way back, so it goes on asking under the right version. The switch on the Mac says no."""
        w = self.w
        w.switch(version=7)
        w.ctl("lane", "SEAT")
        for phase, version in (("returning", 7), ("trial", 7), ("returning", 8)):
            w.switch(phase, version, copy=False)
            w.want()
            w.second(30)
            self.assertEqual(w.rows(), {})
        w.switch(version=7, copy=False)
        w.want()
        w.until("EXECUTING")

    def test_nodeb_forgets_the_requests_when_it_hears_of_the_way_back(self):
        w = self.w
        w.switch()
        w.want()
        w.second(1)
        self.assertEqual(len(w.service.wants), 1)
        w.switch("returning", 8)
        w.second(1)
        self.assertEqual(w.service.wants, {})

    def test_a_ticket_enters_only_under_the_switch_it_was_offered_for(self):
        for phase, version in (("returning", 8), ("trial", 9), ("handed-over", 10), (None, 0)):
            with self.subTest(phase=phase):
                w = World()
                try:
                    w.switch()
                    w.ctl("lane", "SEAT")
                    w.want()
                    while not w.rows():
                        w.second(1)
                    self.assertEqual(w.starts, [])
                    w.switch(phase, version, copy=False) if phase else (w.root/"phase.json").write_text("{")
                    self.assertFalse(w.desk.current(next(iter(w.store.snapshot()["grants"].values()))))
                    if phase == "returning":
                        w.ctl("back")
                        self.assertIn("还没起来，不会再放行", w.left())
                    w.second(300)
                    self.assertEqual((w.starts, w.left(), w.store.snapshot()["seat"]["close"]), ([], "", None))
                finally:
                    w.close()

    def matching(self):
        """The intent of a seat: from here on it counts as let go."""
        return any("release_at" in row for row in self.w.rows().values())

    def offered(self):
        self.w.switch()
        self.w.ctl("lane", "SEAT")
        self.w.want()

    def test_the_switch_turns_right_before_a_seat_is_let_go(self):
        """After the last of the other looks, before the intent: it is not let go, and leaves without a start."""
        self.offered()
        with turning(desk_module.phase_switch, self.w.root/"phase.json", self.matching, inside=False) as seen:
            for _ in range(120):
                if not seen:
                    self.w.second(1)
        self.assertEqual((seen, self.matching()), ([False], False))
        self.w.second(300)
        self.assertEqual((self.w.starts, self.w.left()), ([], ""))

    def test_the_way_back_waits_while_a_seat_is_being_let_go(self):
        """The intent comes first, so the seat counts as let go: the way back is told of it and waits until it is returned."""
        self.offered()
        with turning(desk_module.phase_switch, self.w.root/"phase.json", self.matching, inside=True) as seen:
            for _ in range(120):
                if not seen:
                    self.w.second(1)
        self.assertEqual((seen, json.loads((self.w.root/"phase.json").read_text())["phase"]), ([True], "returning"))
        self.w.ctl("back")
        self.assertNotEqual(self.w.left(), "")
        self.w.second(300)
        self.assertEqual(self.w.left(), "")

    def test_a_running_seat_never_asks_the_switch(self):
        w = self.w
        self.by_the_switch()
        w.working = 1
        (w.root/"phase.json").write_text("{")
        w.jump(1200)
        self.assertEqual((w.last()["state"], w.log), ("EXECUTING", []))

    def test_close_waits_for_running_work(self):
        w = self.w
        self.opened()
        w.working = 1
        w.second(5)
        w.ctl("close")
        w.jump(300)
        seat = json.loads((w.root/"seat/view/seat.json").read_text())
        self.assertEqual((seat["state"], seat["reason"], seat["accept_until"], w.log), ("DRAINING", "OWNER", 0, []))
        w.working = 0
        r = w.until("RELEASED")
        self.assertEqual((r["release"]["outcome"], w.log), ("OK", ["hold-restored"]))
        self.returned()

    def test_close_stops_after_ten_minutes(self):
        w = self.w
        self.opened()
        w.working = 1
        w.second(5)
        at = w.now
        w.ctl("close")
        w.jump(590)
        self.assertEqual(w.log, [])
        r = w.until("RELEASED")
        self.assertEqual((w.log, r["release"]["outcome"], r["release"]["receipt"]["exit_code"]), (["TERM", "hold-restored"], "CANCELLED", 3))
        self.assertTrue(600 <= r["release"]["receipt"]["ended_at"]-at <= 625)
        self.returned()

    def test_deaf_script_is_killed(self):
        w = self.w
        w.obeys = False
        self.opened()
        w.working = 1
        w.ctl("close")
        w.jump(605)
        r = w.until("RELEASED")
        self.assertEqual(w.log[:2], ["TERM", "KILL"])
        self.assertTrue(self.result()["receipt_missing"])
        self.assertTrue([a for a in w.alerts if "回执缺失" in a])
        self.returned()

    def test_gives_way_when_nodeb_runs_short(self):
        w = self.w
        self.opened()
        w.working = 1
        w.free_mib = 39000
        w.second(50)
        w.free_mib = 50000
        w.second(2)
        w.free_mib = 39000
        w.second(50)
        self.assertIsNone(w.service.private.read()["seat"]["close"])
        w.second(15)
        self.assertEqual(w.service.private.read()["seat"]["close"]["reason"], "MEMORY")
        w.jump(560)
        self.assertEqual(w.log, [])
        r = w.until("RELEASED")
        self.assertEqual((w.log[0], r["release"]["outcome"]), ("TERM", "CANCELLED"))
        self.returned()

    def test_stops_within_a_minute_when_nodeb_is_nearly_out(self):
        w = self.w
        close = lambda: w.service.private.read()["seat"]["close"]
        self.opened()
        w.working = 1
        w.free_mib = 39000
        w.second(65)
        slow = close()
        self.assertEqual((slow["reason"], slow["stop_at"]-slow["at"]), ("MEMORY", 600))
        w.free_mib = 24000
        w.second(50)
        w.free_mib = 24576                                      # not below the lower floor: its minute starts again
        w.second(2)
        w.free_mib = 24000
        w.second(50)
        self.assertEqual((close(), w.log), (slow, []))
        w.second(15)
        self.assertTrue(110 < close()["stop_at"]-slow["at"] < 180)
        self.assertEqual(w.log[0], "TERM")                      # the script first, so the tasks can still save
        r = w.until("RELEASED")
        self.assertNotIn("KILL", w.log)
        self.assertEqual((r["release"]["outcome"], self.result()["receipt_missing"]), ("CANCELLED", False))
        self.returned()

    def test_five_hours_end(self):
        w = self.w
        self.opened()
        w.working = 1
        w.jump(14390)
        self.assertIsNone(w.service.private.read()["seat"]["close"])
        w.jump(20)
        self.assertEqual(w.service.private.read()["seat"]["close"]["reason"], "TERM")
        w.jump(3250)
        self.assertEqual(w.log, [])
        r = w.until("RELEASED")
        self.assertEqual((w.log[0], r["release"]["outcome"]), ("TERM", "TIMED_OUT"))
        self.returned()

    def due_while_short(self, free):
        """The stop time has come and memory is short in the same second: the stop must still go out."""
        w = self.w
        self.opened()
        w.working = 1
        w.jump(14410)
        close = w.service.private.read()["seat"]["close"]
        self.assertEqual(close["reason"], "TERM")
        w.service.low = {40960: close["at"], 24576: close["at"]} if free < 24576 else {40960: close["at"]}
        w.jump(close["stop_at"]-w.now-2)
        self.assertEqual(w.log, [])
        w.free_mib = free
        w.second(4)
        self.assertEqual(w.log[0], "TERM")
        w.until("RELEASED")
        self.returned()

    def test_due_stop_goes_out_below_the_first_floor(self): self.due_while_short(39000)
    def test_due_stop_goes_out_below_the_second_floor(self): self.due_while_short(24000)

    def test_not_opened_without_room(self):
        for change in (dict(free_mib=57000), dict(busy_cores={5, 6, 7, 8, 9}), dict(others=True)):
            with self.subTest(change):
                w = World()
                try:
                    vars(w).update(change)
                    w.ctl("open", "5")
                    w.second(400)
                    self.assertEqual((w.starts, w.native.sent), ([], 0))
                    vars(w).update(free_mib=100000, busy_cores=set(), others=False)
                    w.second(100)
                    self.assertEqual(w.starts, [])              # the order ran out meanwhile
                    w.ctl("open", "5")
                    w.until("EXECUTING", most=200)
                finally:
                    w.close()

    # ---- which four cores
    def follows(self, yes=True):
        """team-alpha's program on this machine follows a seat to any cores of the pool."""
        p = mock.patch.object(lf_eval_light, "FOLLOWS_POOL", yes, create=True)
        p.start()
        self.addCleanup(p.stop)

    def places(self):
        """The same four cores everywhere: contract, ledger, the file team-alpha reads, the view for the script."""
        w, run = self.w, self.w.run()
        r = w.allocator.authority(w.last()["contract"])[1]
        row, = [e for e in w.book()["snapshot_v1"]["entries"] if e["kind"] == "lf_dev"]
        job, = json.loads((w.root/"ledger/dev-occupancy.json").read_text())["jobs"]
        seat = json.loads((w.root/"seat/view/seat.json").read_text())
        self.assertEqual((job["run"], seat["seat"]), (run, run))
        self.assertEqual([r["cores"]]*2, [row["cores"], seat["cores"]])
        self.assertEqual([threads(r["cores"])]*3, [sorted(r["cores"]+r["protected_threads"]), job["threads"], seat["threads"]])
        return r["cores"]

    def test_first_choice_when_all_are_free(self):
        self.follows()
        self.opened()
        self.assertEqual(self.places(), list(CORES))

    def test_reload_pending_waits_before_the_ticket_and_the_same_offer_opens_afterwards(self):
        import lf_site_host
        w = self.w
        host = lf_site_host.Host(w.root, w.root/"workspaces", digest(b"seat"))
        row = dict(LoadState="loaded", ActiveState="inactive", NeedDaemonReload="yes")
        fake_start = w.unit.box_start
        w.ctl("open", "10")
        with mock.patch.object(w.unit, "box_start", host.box_start), \
                mock.patch.object(host, "main", side_effect=lambda _: (w.unit.identity, row)), \
                mock.patch.object(host, "sweep_tmp") as sweep, mock.patch.object(lf_site_host, "show", return_value=row), \
                mock.patch.object(lf_site_host, "systemctl", side_effect=lambda *_a, **_kw: fake_start()) as systemctl:
            w.second(8)
            self.assertEqual(len(w.trouble), 8)
            self.assertTrue(all("Wait(" in text and "user systemd reload" in text for _, text in w.trouble), w.trouble)
            offer = w.management.snapshot()["offer_intent"]
            self.assertEqual((w.rows(), w.book()["runs"], w.native.sent, w.units), ({}, {}, 0, 0))
            systemctl.assert_not_called()
            sweep.assert_not_called()

            row["NeedDaemonReload"] = "no"
            w.until("EXECUTING")
            self.assertEqual((w.run(), w.starts, w.units), (offer, [offer], 1))
            systemctl.assert_called_once_with("start", host.box, timeout=15)

    def test_unconfirmed_affinity_closes_the_empty_holder_before_accepting_a_ticket(self):
        w, ask = self.w, self.w.unit.ask
        run, limits = "lf-seat-not-yet", self.w.profiles["nodeb"]["limits"]

        def unconfirmed(op, fds, message):
            view = ask(op, fds, message)
            return dict(view, cores=view["cores"][:-1]) if op == "configure" else view

        with mock.patch.object(w.unit, "ask", unconfirmed):
            with self.assertRaisesRegex(Refused, "did not bind"):
                w.site.ask("offer", run=run, limits=limits)
        private = w.service.private.read()
        self.assertEqual((w.unit.identity, private["box"], private["offers"], w.book()["runs"], w.starts), (None, None, {}, {}, []))
        self.assertEqual(w.site.ask("offer", run=run, limits=limits)["cores"], list(CORES))

    def test_other_cores_of_the_pool_when_some_are_busy(self):
        self.follows()
        self.w.busy_cores = {2, 5}
        self.opened()
        self.assertEqual(self.places(), [0, 4, 6, 7])
        self.w.busy_cores = {0, 4, 6, 7}                        # its own work: the choice stays for the whole ticket
        self.w.site_restart()
        self.w.second(30)
        self.assertEqual((self.places(), self.w.last()["state"]), ([0, 4, 6, 7], "EXECUTING"))
        self.w.ctl("close")
        self.w.until("RELEASED")
        self.returned()

    def booked(self):
        """A seat whose cores are written down and which has not started yet."""
        self.follows()
        self.w.ctl("open", "5")
        for _ in range(60):
            self.w.second()
            if any(e["kind"] == "lf_dev" for e in self.w.book()["snapshot_v1"]["entries"]):
                break
        self.assertEqual([(e["phase"], e["cores"]) for e in self.w.book()["snapshot_v1"]["entries"] if e["kind"] == "lf_dev"], [("RESERVED", list(CORES))])
        self.assertEqual(self.w.starts, [])

    def test_a_booked_seat_starts_although_other_programs_touch_its_cores(self):
        self.booked()
        self.w.busy_cores = set(CORES)
        self.w.until("EXECUTING", most=60)
        self.assertEqual(self.places(), list(CORES))

    def test_a_booked_seat_does_not_start_on_cores_of_another_job_of_ours(self):
        for promised in ({2}, {17}, None):                      # a core, the sibling of one, and not known
            with self.subTest(promised):
                self.setUp()
                self.booked()
                first, self.w.promised = self.w.run(), promised
                self.w.second(120)
                self.assertNotIn(first, self.w.starts)          # a later ticket may take other cores
                for run in self.w.starts:
                    self.assertNotIn(2 if promised == {2} else 5, self.w.store.snapshot()["authority"][run]["reservation"]["cores"])
                if promised is None:
                    self.assertEqual(self.w.starts, [])

    def test_registrations_that_cannot_be_listed_open_no_seat(self):
        """The folder can be entered and its lock be read, only listing is refused: that is not an empty folder."""
        self.follows()
        folder, row = self.w.root/"commitments", self.w.root/"commitments/a.json"
        folder.mkdir()
        (folder/".admission.lock").touch(mode=0o600)
        row.write_text(json.dumps(dict(phase="running", lanes=1, reserved_gib=16, reserved_bytes=16*GIB, cpus="5,17", assigned_cpus=[5], excluded_siblings=[17])))
        row.chmod(0o600)
        self.w.eval = SimpleNamespace(rows=lambda now: ([], dict(memory=0, root=0, data=0, cores=0)), promised=set()), OriginalEntrance(folder), self.w.clock
        self.addCleanup(lambda: folder.exists() and folder.chmod(0o700))
        folder.chmod(0o300)
        self.w.ctl("open", "5")
        self.w.second(30)
        self.assertEqual((self.w.rows(), self.w.units), ({}, 0))
        folder.chmod(0o700)
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), [0, 2, 4, 6])           # read again: everything but the registered core

    def test_closing_registration_keeps_its_cores_from_dev_seat(self):
        import original_entrance
        self.follows()
        folder = self.w.root / "commitments"
        cgroup = self.w.root / "cgroup"
        unit = cgroup / "user/a.service"
        unit.mkdir(parents=True)
        (unit / "cgroup.events").write_text("populated 0\nfrozen 0\n")
        info = unit.stat()
        folder.mkdir()
        (folder / ".admission.lock").touch(mode=0o600)
        row = folder / "a.json"
        row.write_text(json.dumps(dict(
            phase="running", lanes=1, reserved_gib=16, reserved_bytes=16 * GIB,
            cpus="5,17", assigned_cpus=[5], excluded_siblings=[17],
            control_group="/user/a.service", cgroup_dev=info.st_dev, cgroup_inode=info.st_ino,
        )))
        row.chmod(0o600)
        self.w.eval = SimpleNamespace(rows=lambda now: ([], dict(memory=0, root=0, data=0, cores=0)), promised=set()), OriginalEntrance(folder), self.w.clock
        with mock.patch.object(original_entrance, "CGROUPS", cgroup):
            self.w.ctl("open", "5")
            self.w.until("EXECUTING", most=200)
            self.assertEqual(self.places(), [0, 2, 4, 6])
            shutil.rmtree(unit)
            self.setUp()
            self.follows()
            (self.w.root / "commitments").mkdir()
            (self.w.root / "commitments/.admission.lock").touch(mode=0o600)
            r2 = self.w.root / "commitments/a.json"
            r2.write_text(row.read_text())
            r2.chmod(0o600)
            self.w.eval = SimpleNamespace(rows=lambda now: ([], dict(memory=0, root=0, data=0, cores=0)), promised=set()), OriginalEntrance(self.w.root / "commitments"), self.w.clock
            self.w.busy_cores = {0, 2, 4, 6}                    # leaves only {5,7,8,9}, but 5 is still closing
            self.w.ctl("open", "5")
            self.w.second(30)
            self.assertEqual((self.w.rows(), self.w.units), ({}, 0))

    def test_registrations_that_cannot_be_listed_stop_permit_and_enter(self):
        """The seat is booked already. Each of the two last looks at the registrations is spoiled once."""
        for step, reached in enumerate(("BOUND", "PERMITTED"), 1):
            with self.subTest(reached):
                self.setUp()
                folder, seen, real = self.w.root/"commitments", [], lf_site_v1.reserve
                folder.mkdir()
                self.addCleanup(lambda folder=folder: folder.exists() and folder.chmod(0o700))
                (folder/".admission.lock").touch(mode=0o600)
                self.w.eval = SimpleNamespace(rows=lambda now: ([], dict(memory=0, root=0, data=0, cores=0)), promised=set()), OriginalEntrance(folder), self.w.clock

                def reserve(ledger, c, res, sample, clock, existing=False, **more):
                    if existing:
                        seen.append(c["allocation_id"])
                        if len(seen) == step:
                            folder.chmod(0o300)
                    return real(ledger, c, res, sample, clock, existing, **more)
                with mock.patch.object(lf_site_v1, "reserve", reserve):
                    self.booked()
                    states = set()
                    for _ in range(120):
                        self.w.second()
                        states.update(r["state"] for r in self.w.book()["runs"].values())
                    self.assertGreaterEqual(len(seen), step)
                    self.assertEqual((self.w.starts, "PERMITTED" in states, "CONSUMED" in states), ([], reached == "PERMITTED", False))
                    folder.chmod(0o700)
                    self.w.until("EXECUTING", most=400)

    def test_an_empty_folder_of_registrations_is_empty(self):
        folder = self.w.root/"commitments"
        folder.mkdir()
        (folder/".admission.lock").touch(mode=0o600)
        self.w.eval = SimpleNamespace(rows=lambda now: ([], dict(memory=0, root=0, data=0, cores=0)), promised=set()), OriginalEntrance(folder), self.w.clock
        self.w.ctl("open", "5")
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), list(CORES))

    def test_waits_with_fewer_than_four_and_never_takes_one_three_ten_or_eleven(self):
        self.follows()
        self.w.busy_cores = {5, 6, 7, 8, 9}
        self.w.ctl("open", "5")
        self.w.second(30)
        self.assertEqual((self.w.rows(), self.w.units), ({}, 0))
        self.w.busy_cores = {5, 6, 7, 8}
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), [0, 2, 4, 9])

    def test_an_older_eval_program_opens_no_seat(self):
        """An team-alpha program that does not follow the pool keeps off other cores than these: no seat at all, not even on idle ones."""
        for told in (None, False):
            with self.subTest(told):
                self.follows(told)
                self.assertEqual(lf_site_service.seat_pool(), ())
                self.w.ctl("open", "5")
                self.w.second(30)
                self.assertEqual((self.w.rows(), self.w.units), ({}, 0))
        self.follows()
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), list(CORES))

    def test_half_installed_or_half_way_back_opens_no_seat(self):
        """Forward the files arrive one after the other, back they leave one after the other. As long as one of them is of the other
        release, or not there, there is no seat; then nobody can sit on cores team-alpha does not keep off."""
        self.follows()
        names = list(lf_eval_pin.FILES["nodeb"])
        self.assertEqual(names[:3], ["eval-long/code/lf_eval_light.py", "eval-long/code/lf_fixed_cores.py", "eval-long/code/site_pool.py"])
        for name in names:
            self.w.eval_file(name, "last")
        for name in names:                                      # lf_eval_light first, as in the case team-alpha described
            self.assertEqual(lf_site_service.seat_pool(), (), name)
            self.w.eval_file(name, "this")
        self.assertEqual(lf_site_service.seat_pool(), POOL)
        for name in names:
            with self.subTest(back=name):
                self.w.eval_file(name, "last")
                self.assertEqual(lf_site_service.seat_pool(), ())
                (self.w.gen/name).unlink()
                self.assertEqual(lf_site_service.seat_pool(), ())
                self.w.eval_file(name, "this")
        self.w.eval_file(names[2], "last")                      # lf_eval_light new, site_pool old
        self.w.ctl("open", "5")
        self.w.second(30)
        self.assertEqual((self.w.rows(), self.w.units), ({}, 0))
        self.w.eval_file(names[2], "this")
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), list(CORES))

    def test_going_back_between_the_choice_and_the_ticket_stops_that_seat(self):
        self.follows()
        w, real = self.w, self.w.service.c_offer

        def offered(*a):
            out = real(*a)
            w.eval_file("eval-long/code/site_pool.py", "last")
            return out
        w.service.c_offer, w.busy_cores = offered, {7}
        w.ctl("open", "5")
        w.second(60)
        self.assertEqual(w.starts, [])
        self.assertFalse(any(e["kind"] == "lf_dev" and e["phase"] == "ACTIVE" for e in w.book()["snapshot_v1"]["entries"]))

    def test_no_seat_while_the_mac_has_other_eval_programs(self):
        self.follows()
        for name in lf_eval_pin.FILES["mac"]:
            with self.subTest(name):
                self.w.eval_file(name, "last")
                self.w.ctl("open", "5")
                self.w.second(20)
                self.assertEqual((self.w.rows(), self.w.units), ({}, 0))
                self.assertIn(name, str(self.w.trouble[-1]))
                self.w.eval_file(name, "this")
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), list(CORES))

    def test_chosen_cores_that_get_busy_before_the_start_are_chosen_again(self):
        self.follows()
        w, real = self.w, self.w.service.c_offer

        def offered(*a):
            out = real(*a)
            w.busy_cores, w.service.c_offer = {5}, real
            return out
        w.service.c_offer = offered
        w.ctl("open", "30")
        w.until("EXECUTING", most=400)
        self.assertEqual((self.w.last()["contract"]["allocation_id"] in w.starts, len(w.starts)), (True, 1))
        r = w.allocator.authority(w.last()["contract"])[1]
        self.assertEqual(r["cores"], [0, 2, 4, 6])

    def test_a_chosen_core_that_is_busy_for_a_moment_at_the_booking_is_waited_for(self):
        """30 December 2026: core 2 was busy in the second of the booking, the site answered with an error and the ticket was stuck for good."""
        self.follows()
        w, real, tries = self.w, self.w.service.c_offer, []

        def offered(*a):
            out = real(*a)
            w.busy_cores, w.service.c_offer = {out["cores"][1]}, real
            return out
        w.service.c_offer = offered
        w.ctl("open", "10")
        for _ in range(60):
            w.second()
            if w.rows():
                tries.append((w.last()["state"], w.last().get("alarm")))
                if len(tries) == 5:
                    w.busy_cores = set()
                if w.last()["state"] == "EXECUTING":
                    break
        self.assertEqual(tries[:5], [("PENDING", None)]*5)
        self.assertEqual((tries[-1], len(w.rows()), len(w.starts), self.places()), (("EXECUTING", None), 1, 1, list(CORES)))

    def test_a_ticket_stuck_at_the_booking_is_put_back_by_hand_and_ends_unbooked(self):
        retry = runpy.run_path(str(HERE.parent/"recovery/seat_ticket_retry.py"))
        self.follows()
        w, real = self.w, self.w.service.manage
        w.service.manage = lambda q: dict(q, code="DENIED", body=dict(why="KeyError")) if q.get("op") == "arm" else real(q)
        w.ctl("open", "3")
        w.until("RECONCILE")
        w.service.manage = real
        w.second(60)
        self.assertEqual(w.last()["state"], "RECONCILE")        # nobody but a person
        self.assertIn("开位令还有效", retry["refusal"](w.store.snapshot(), w.now))
        w.second(130)
        self.assertIsNone(retry["refusal"](w.store.snapshot(), w.now))
        for change in (dict(armed_revision=3), dict(send_intent=1), dict(lease={"a": 1}), dict(resume="HELD")):
            db = w.store.snapshot()
            next(iter(db["allocations"].values())).update(change)
            self.assertIn("不归这里管", retry["refusal"](db, w.now))
        with w.store.transaction() as db:
            retry["put_back"](db, w.now, "msg_"+"c"*12)
        w.until("REJECTED", most=20)
        self.assertEqual((w.starts, w.unit.identity, [e for e in w.book()["snapshot_v1"]["entries"] if e["kind"] == "lf_dev"]), ([], None, []))
        w.ctl("open", "5")
        for _ in range(100):
            w.second()
            if w.last()["state"] == "EXECUTING":
                break
        r = w.allocator.authority(w.last()["contract"])[1]
        self.assertEqual((w.last()["state"], len(w.rows()), w.starts, r["cores"]), ("EXECUTING", 2, [w.last()["key"]["allocation_id"]], list(CORES)))

    def released(self, w, after, minutes="3", state="MATCHING"):
        """Up to the release. From then on the scheduler does as told."""
        real = w.native.release
        def release(*a):
            real(*a)
            after()
        w.leaves, w.native.release = True, release
        w.ctl("open", minutes)
        r = w.until(state, most=30)
        w.native.release = real
        return r

    def test_the_scheduler_is_silent_for_a_while_during_the_opening(self):
        for quiet in (5, 12):                                   # it still starts in time
            with self.subTest(quiet=quiet):
                w = World()
                self.addCleanup(w.close)
                self.released(w, lambda: setattr(w, "deaf", True))
                w.second(quiet)
                self.assertEqual(w.last()["state"], "MATCHING")
                w.deaf = False
                w.until("EXECUTING", most=20)
                self.assertEqual((len(w.rows()), w.native.sent, w.native.released), (1, 1, 1))

    def test_a_start_nobody_saw_is_returned_and_the_seat_opens_again(self):
        for quiet in (32, 40, 70, 200):
            with self.subTest(quiet=quiet):
                w = World()
                self.addCleanup(w.close)
                self.released(w, lambda: setattr(w, "deaf", True), "20")
                w.second(quiet)
                first = w.last()["key"]["allocation_id"]
                self.assertIn(w.last()["state"], ("MATCHING", "DRAINING"))
                self.assertEqual(bool([a for a in w.alerts if "no answer for two minutes" in a]), quiet == 200)
                w.deaf = False
                for _ in range(20):
                    if w.rows()[first]["state"] == "RELEASED":
                        break
                    w.second()
                r = w.rows()[first]
                self.assertEqual((r["state"], r["release"]["outcome"] in ("EMPTY", "EXPIRED"), r["start"]-r["release_at"] < 45, w.starts), ("RELEASED", True, True, []))
                w.native.history = None
                for _ in range(200):
                    w.second()
                    if w.last()["state"] == "EXECUTING":
                        break
                self.assertEqual((w.last()["state"], len(w.rows()), len(w.starts)), ("EXECUTING", 2, 1))

    def test_a_running_seat_outlives_a_silent_scheduler_for_a_while_only(self):
        w = self.w
        self.opened()
        w.working = 1
        for quiet in (20, 45):
            w.deaf = True
            w.second(quiet)
            w.deaf = False
            w.second(5)
            self.assertEqual((w.last()["state"], w.log, w.units), ("EXECUTING", [], 1))
        self.assertTrue([a for a in w.alerts if "lost observer" in a])
        w.deaf = True                                           # for good: NODEB ends it by its own watch, and it is returned once the scheduler speaks
        w.second(50)
        self.assertEqual(w.log, [])
        w.second(100)
        self.assertEqual(w.log[0], "TERM")
        self.assertNotEqual(w.last()["state"], "RECONCILE")
        w.deaf = False
        r = w.until("RELEASED")
        self.assertEqual(r["release"]["outcome"], "DISCONNECTED")
        self.returned()

    def test_only_silence_is_asked_again(self):
        import lf_control_v1, lf_resident
        said = {}
        native = lf_resident.Native.__new__(lf_resident.Native)
        native.client = SimpleNamespace(binding=1, inspect=lambda: 1, p=dict(submit_id="x", schedd_address_sha256="0"*64), command=lambda argv, data: encode(said))
        native.base = SimpleNamespace(program=lambda c, peers: b"")
        with mock.patch.object(lf_resident, "scope", lambda c: {}):
            for error in ("timeout", "TimeoutExpired", "native-exit-1", "ambiguous-long-row"):
                said.update(ok=False, error=error)
                for op in ("lookup", "fetch"):
                    with self.assertRaisesRegex(Wait, "scheduler did not answer"):
                        native._op({}, op)
            for error in ("duplicate-long-row", "long-scope-drift", "KeyError"):
                said.update(ok=False, error=error)
                with self.assertRaisesRegex(Refused, error):
                    native._op({}, "lookup")
        quiet = type("NativeReadTimeout", (ValueError,), {})("native query timeout")
        self.assertEqual([lf_control_v1.unread(p) for p in (quiet, Refused("timeout"), TimeoutError(), Wait("x"), Refused("native signature"), KeyError("2"))],
                         [True, True, True, True, False, False])

    def test_retry_queries_the_selected_submit_container_and_refuses_a_queued_job(self):
        retry = runpy.run_path(str(HERE.parent/"recovery/seat_ticket_retry.py"))
        values = dict(DOCKER_BIN="/example/docker", DOCKER_CONTEXT="offline", SUBMIT_CONTAINER="example-submit")
        db = dict(allocations={"x": dict(state="RECONCILE", resume="MATCHING", key=dict(allocation_id="x"))})
        with mock.patch("subprocess.run", side_effect=[SimpleNamespace(stdout=b"[]"), SimpleNamespace(stdout=b"[{}]"),
                                                      SimpleNamespace(stdout=b"[{}]"), SimpleNamespace(stdout=b"[{}]")]) as run:
            self.assertEqual(retry["asked"](db, values), {})
            self.assertIsNone(retry["asked"](db, values))
        for call, command in zip(run.call_args_list, ["condor_q", "condor_history"] * 2):
            self.assertEqual(call.args[0][:6], ["/example/docker", "--context", "offline", "exec", "example-submit", command])

    def test_a_ticket_whose_start_was_never_seen_is_put_back_by_hand(self):
        retry = runpy.run_path(str(HERE.parent/"recovery/seat_ticket_retry.py"))
        w = self.w
        real = w.native.lookup
        self.released(w, lambda: setattr(w.native, "lookup", mock.Mock(side_effect=Refused("unconfirmed native observation"))), state="RECONCILE")
        w.second(2)
        r = w.last()
        self.assertEqual((w.last()["state"], w.last()["why"]), ("RECONCILE", "unconfirmed native observation"))
        w.native.lookup = real
        w.second(60)
        ended = dict(real(r["contract"])["row"])
        self.assertIn("一分半", retry["refusal"](w.store.snapshot(), w.now, ended))
        w.second(40)
        self.assertIn("开位令还有效", retry["refusal"](w.store.snapshot(), w.now, ended))
        w.second(120)
        self.assertIsNone(retry["refusal"](w.store.snapshot(), w.now, ended))
        for wrong in (None, dict(ended, NumJobStarts=2), dict(ended, ExitCode=0), dict(ended, JobStatus=3), dict(ended, GlobalJobId="submit@submit#9.0#1"),
                      dict(ended, LastRemoteHost="slot2@legacy-nodeb"), dict(ended, JobCurrentStartDate=r["release_at"]+45)):
            self.assertIn("证明不了", retry["refusal"](w.store.snapshot(), w.now, wrong))
        db = w.store.snapshot()
        next(iter(db["allocations"].values())).update(lease={"a": 1})
        self.assertIn("不归这里管", retry["refusal"](db, w.now, ended))
        with w.store.transaction() as db:
            retry["put_back"](db, w.now, "msg_"+"c"*12, ended)
        r = w.until("RELEASED", most=20)
        self.assertEqual((r["release"]["outcome"], r["start"], w.starts, w.unit.identity), ("EMPTY", ended["JobCurrentStartDate"], [], None))
        self.returned(0)

    def test_both_sides_restart_while_open(self):
        w = self.w
        self.opened()
        w.working = 1
        for _ in range(3):
            w.second(20, driver=False)
            w.site_restart()
            w.control_restart()
            w.second(5)
        self.assertEqual((w.last()["state"], w.units, w.log, len(w.starts)), ("EXECUTING", 1, [], 1))
        w.working = 0
        w.ctl("close")
        w.until("RELEASED")
        self.returned()

    def test_restart_at_every_second_of_the_opening(self):
        for at in range(1, 16):
            for lost in ("site", "control", "answer"):
                with self.subTest(at=at, lost=lost):
                    w = World()
                    try:
                        w.ctl("open", "30")
                        if lost == "answer":
                            w.faults.add("issue")
                        w.second(at)
                        if lost == "site":
                            w.site_restart()
                        elif lost == "control":
                            w.control_restart()
                        w.until("EXECUTING", most=400)
                        self.assertEqual(len(w.starts), len(set(w.starts)))
                        self.assertEqual(w.starts.count(w.last()["key"]["allocation_id"]), 1)
                        self.assertEqual(w.native.sent, sum(1 for r in w.rows().values() if "send_intent" in r))
                    finally:
                        w.close()

    def test_controller_gone_stops_the_seat(self):
        w = self.w
        self.opened()
        w.working = 1
        w.cut = True
        w.second(50)
        self.assertEqual(w.log, [])
        w.second(40)
        self.assertEqual(w.log[0], "TERM")
        w.cut = False
        r = w.until("RELEASED")
        self.assertEqual(r["release"]["outcome"], "DISCONNECTED")
        self.returned()
        self.assertIsNone(w.store.snapshot()["seat"]["hand"])

    def test_never_matched_ticket_starts_nothing(self):
        w = self.w
        w.matches = False
        w.ctl("open", "3")
        w.until("RELEASED", most=200)
        self.assertEqual((w.starts, w.unit.identity), ([], None))
        self.assertEqual(w.rows()[w.run()]["release"]["outcome"], "EXPIRED")

    def test_close_before_the_start(self):
        w = self.w
        w.ctl("open", "30")
        w.second(3)
        self.assertEqual(w.starts, [])
        w.ctl("close")
        w.second(200)
        self.assertEqual((w.starts, w.unit.identity), ([], None))
        self.assertIn(w.last()["state"], ("RELEASED", "REJECTED"))

    def test_stale_status_never_counts_as_idle(self):
        w = self.w
        self.opened()
        w.fresh = False
        w.jump(4000)
        self.assertEqual(w.last()["state"], "EXECUTING")
        self.assertTrue([a for a in w.alerts if "status.json" in a])

    def test_order_file(self):
        path = self.w.root/"home/order.json"
        path.write_bytes(encode(self.w.order))
        self.assertEqual(law.load(path, digest(self.w.order)), self.w.order)
        with self.assertRaises(ValueError):
            law.load(path, "0"*64)
        self.assertTrue(law.sealed(self.w.order))
        (self.w.root/"home/devslot.py").write_bytes(b"other")
        with self.assertRaises(ValueError):
            law.sealed(self.w.order)

    def test_collect_alerts_on_hook_bypass_preserves_event_across_clean_close_and_checks_schema(self):
        w = self.w
        self.opened()
        run = w.run()
        io = w.root / "seat/io"
        (io / "drain-receipt.json").write_text(json.dumps(dict(
            schema="devslot.drain/1", seat=run, cut=[],
            hook_routed=2, hook_missed=1, takt_submitted=0,
            test_route_verdict="warn", finished_at=1798570123,
        )))
        (io / "summary.json").write_text(json.dumps(dict(schema="devslot.summary/1", seat=run)))
        w.unit.state, w.unit.code = "EXITED", 0
        w.unit.finish = lambda code, receipt=True: None
        w.ctl("close")
        r = w.until("RELEASED")
        self.assertEqual(r["release"]["outcome"], "OK")
        self.assertTrue(any("seat-takt-bypass" in a for a in w.alerts))
        audit_path = w.root / "seat/last-test-audit.json"
        self.assertEqual(audit_path.stat().st_mode & 0o777, 0o600)
        raw_audit = audit_path.read_bytes()
        audit = json.loads(raw_audit)
        self.assertEqual((audit["schema"], audit["last_bypass_at"], audit["last_close_verdict"],
                          audit["routed"], audit["missed"], audit["takt_submitted"]),
                         ("agentinfra.lf-seat-test-audit/2", audit["last_close_at"], "bypassed", 2, 1, 0))
        self.assertGreater(audit["last_bypass_at"], 0)
        self.assertNotIn("missed_reasons", audit)

        # Retry of the same collect writes identical bytes.
        w.service.record_test_audit(run, json.loads((io / "drain-receipt.json").read_text()), None, event_at=audit["last_close_at"])
        self.assertEqual(audit_path.read_bytes(), raw_audit)

        # Subsequent clean/legacy close updates last_close_* but preserves last_bypass_at!
        w.alerts.clear()
        saved_bypass = audit["last_bypass_at"]
        w.service.record_test_audit("seat-clean", {"seat": "seat-clean", "schema": "devslot.drain/1",
                                                   "hook_routed": 1, "hook_missed": 0, "takt_submitted": 1}, None, event_at=saved_bypass + 50)
        self.assertFalse(w.alerts)
        after_clean = json.loads(audit_path.read_text())
        self.assertEqual((after_clean["last_bypass_at"], after_clean["last_close_verdict"], after_clean["last_close_at"]),
                         (saved_bypass, "clean", saved_bypass + 50))

        # Wrong seat or wrong schema does not trigger alert or change last_bypass_at.
        for bad in ({"schema": "wrong", "seat": "s2", "hook_routed": 1, "hook_missed": 0, "takt_submitted": 0},
                    {"schema": "devslot.drain/1", "seat": "other-seat", "hook_routed": 1, "hook_missed": 0, "takt_submitted": 0}):
            w.service.record_test_audit("s2", bad, None, event_at=saved_bypass + 90)
        self.assertFalse(w.alerts)
        after_bad = json.loads(audit_path.read_text())
        self.assertEqual((after_bad["last_bypass_at"], after_bad["last_close_verdict"]), (saved_bypass, "invalid"))

        # Near-4MiB legacy drain-receipt plus fixed audit fields is still accepted by collect().
        run_big = "run-4mib"
        pad = "x" * (4 * site_module.MIB - 80)
        (io / "drain-receipt.json").write_text(json.dumps(dict(
            schema="devslot.drain/1", seat=run_big, cut=[], steps=[{"task_id": "t1", "padding": pad}],
            hook_routed=0, hook_missed=0, takt_submitted=0, test_route_verdict="none",
        )))
        w.service.collect({"allocation_id": run_big, "offer": {k: 1 for k in (
            "task_id", "run_id", "node_id", "action", "task_attempt", "node_attempt", "execution_generation")}},
            {"lease": {k: 1 for k in ("lease_id", "fence", "instance_id")}}, {"exit_code": 0})
        self.assertFalse(any("seat-receipt" in a for a in w.alerts))

        # A previous future last_bypass_at (> now + 60) must be reset to 0 and not propagated.
        now_t = int(w.service.clock())
        w.service.record_test_audit("future-s", {"schema": "devslot.drain/1", "seat": "future-s",
                                                 "hook_routed": 1, "hook_missed": 0, "takt_submitted": 0},
                                    None, event_at=now_t + 7200)
        self.assertGreater(json.loads(audit_path.read_text())["last_bypass_at"], now_t + 60)
        w.service.record_test_audit("clean-next", {"schema": "devslot.drain/1", "seat": "clean-next",
                                                   "hook_routed": 0, "hook_missed": 0, "takt_submitted": 0},
                                    None, event_at=now_t + 10)
        self.assertEqual(json.loads(audit_path.read_text())["last_bypass_at"], 0)


class Relay(unittest.TestCase):
    """The only way out of a seat: loopback on both sides here."""
    def test_bytes_both_ways_and_half_close(self):
        import socket
        import threading
        sys.path[:0] = [str(HERE/"seat/nodeb"), str(HERE/"site")]
        import lf_seat_holder
        try:
            server, front = socket.create_server(("127.0.0.1", 0)), socket.create_server(("127.0.0.1", 0))
        except PermissionError:
            self.skipTest("no sockets in this sandbox")

        def serve():
            c, _ = server.accept()
            with c:
                data = b""
                while True:
                    part = c.recv(65536)
                    if not part:
                        break
                    data += part
                c.sendall(b"got "+data)
        threading.Thread(target=serve, daemon=True).start()
        lf_seat_holder.relay([(front, server.getsockname())], wait=lambda *_: None)
        with socket.create_connection(front.getsockname(), 5) as s:
            s.settimeout(5)
            s.sendall(b"x"*300000)
            s.shutdown(socket.SHUT_WR)                          # the end of the request passes through, the answer still comes
            back = b""
            while True:
                part = s.recv(65536)
                if not part:
                    break
                back += part
        server.close()
        self.assertEqual(back, b"got "+b"x"*300000)
        self.assertEqual(lf_seat_holder.hosts([["127.0.0.1", 18090], ["api.example.org", 443]]),
                         [("127.0.0.1", 18090, "127.0.0.1"), ("127.0.1.2", 443, "api.example.org")])


if __name__ == "__main__":
    unittest.main()

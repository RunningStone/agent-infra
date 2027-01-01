"""Offline queue, cut and reservation checks. Does not execute a submitted program."""
from tests.runtime_fixture import CONSTANTS, RUNTIME
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext, redirect_stderr
from functools import partial
from io import StringIO
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

BASE = RUNTIME
RES = BASE / "resident"


IMPORTS = ExitStack()


def tearDownModule():
    # Python 3.9 does not invoke module cleanup unless a teardown exists.
    IMPORTS.close()


def setUpModule():
    # The cold recovery tests infer installed capabilities from sys.modules.
    # Import the resident trees only while this group is running.
    global dev_hooks, long_carry, carry_hooks, order_model, Native, long_native, peers, site_pool
    global SLOTS, Wait, native_ad, nodeb_limits, projection, priority, Parallel
    paths = (BASE/"dev-slot/control", RES/"supervisor", RES/"shared",
             RES/"renewal", RES/"renewal-base", RES/"remote/eval-long/code",
             RES/"remote/nodeb-eval/code", BASE/"dev-slot/site-eval", BASE/"dev-slot/site")
    for scope in (patch.dict(sys.modules), patch.object(sys, "path", list(map(str, paths))+sys.path)):
        IMPORTS.enter_context(scope)
    sys.modules.pop("trial_budget", None)  # exercise the real module even after the isolated driver tests
    import authority, dev_hooks, long_carry, carry_hooks, order_model, long_native, peers, site_pool
    sys.modules["peer_permit"] = authority  # same alias as the installed shared file
    from lf_resident import Native
    from lf_protocol import SLOTS, Wait, native_ad, nodeb_limits, projection
    from lf_guard import priority
    from lf_policy import Parallel


class ParallelSeat(unittest.TestCase):
    def setUp(self):
        self.c = dict(offer={"offer_id": "seat-1"}, limits=nodeb_limits(), site="nodeb",
                      slot=SLOTS["nodeb"], allocation_id="lf-nodeb-demo", opens=100, cutoff=190,
                      hard_until=18250, priority=0)
        self.row = projection(dict(native_ad(self.c), ClusterId=5, ProcId=0, JobStatus=2,
                                   GlobalJobId="submit@submit#5.0#99", NumJobStarts=1,
                                   RemoteHost=self.c["slot"], JobCurrentStartDate=101))

    def test_carry_without_driver(self):
        c = long_carry
        slot = dict(name=c.LONG, machine=c.SITE, agentinfrageneration=c.GEN, authenticatedidentity=c.EP,
                    agentinfralongadmission=False, state="Unclaimed", activity="Idle", lastheardfrom=int(time.time()))
        sup = SimpleNamespace(rows=lambda *args: [slot], queue=lambda: [self.row])
        with patch.object(c, "retired", return_value=True), patch.object(c, "claim", return_value=None):
            def inspect(**kw):
                return c.inspect(sup, int(time.time())+600, root=BASE, **kw)
            anchor = inspect()
            prior = inspect(previous=anchor, phase="before")
            for _ in range(3):
                self.assertEqual(inspect(previous=prior), anchor)
            self.assertEqual(prior["peers"]["nodeb/development"]["starts"], 1)
            for change in (dict(numjobstarts=2), dict(jobcurrentstartdate=102),
                           dict(agentinfracontractsha256="a"*64), dict(globaljobid="submit@submit#5.0#100")):
                with patch.dict(self.row, change), self.assertRaises(ValueError):
                    inspect(previous=prior)
            with patch.dict(self.row, jobstatus=6), self.assertRaises(dev_hooks.Settling):
                inspect(previous=prior)
            sup.queue = lambda: []
            self.assertEqual(inspect(previous=prior)["ids"], [])

    def test_carry_adapter_waits_for_the_same_running_seat(self):
        from lf_parallel import peer_record
        from lf_protocol import GEN, Refused, key, verify_native
        from lf_resident import Carry
        c=dict(self.c,locator_until=20000,return_by=19000,generation=GEN)
        row={**self.row, "jobleaseduration": 2400, CONSTANTS["NAMESPACE"]+"contractsha256": key(c)["contract_sha256"]}
        held=verify_native(c,dict(row,jobstatus=5,holdreasoncode=15,numjobstarts=0,
                                  remotehost=None,jobcurrentstartdate=None),held=True)
        lease=dict(lease_id="lease-1",fence=1,instance_id="seat-1",claimed_at=102,lease_until=200)
        record=dict(state="EXECUTING",contract=c,key=key(c),held=held,start=101,release_at=100,
                    send_intent=100,handle="holder-1",lease=lease)
        p=dict(peer_record(c,held,row,100),handle=record["handle"],lease=lease,approved=True,
               gate_closed=True,identity_proven=True,transfer=False,stable=True,phase="EXECUTING",
               observed_at=110,hard_until=c["hard_until"],watch_until=160,consumed=True,carry_authorized=True)
        control=SimpleNamespace(store=SimpleNamespace(snapshot=lambda:dict(allocations={c["allocation_id"]:record})),
                                verify=key)
        def eval_check(sup,rows,locator,previous,**options):
            return dict(ids=[r["globaljobid"] for r in rows],peers={"nodeb/development":{}})
        carry=Carry(control,eval_check,lambda r:p,lambda:110)
        sup=SimpleNamespace(queue=lambda:[row])
        first=carry.inspect(sup,20000)
        for change in (dict(numjobstarts=0),dict(remotehost=None),dict(jobstatus=6),dict(jobstatus=1),
                       dict(jobstatus=5)):
            with self.subTest(change=change), patch.dict(row,change), self.assertRaises(dev_hooks.Settling):
                carry.inspect(sup,20000,previous=first)
            self.assertEqual(carry.inspect(sup,20000,previous=first),first)
        for change in (dict(numjobstarts=2),dict(remotehost=dev_hooks.SLOTS["mac"]),dict(jobcurrentstartdate=102)):
            with self.subTest(change=change), patch.dict(row,change), self.assertRaises(Refused):
                carry.inspect(sup,20000,previous=first)
        with patch.object(sup,"queue",return_value=[]), self.assertRaises(dev_hooks.Settling):
            carry.inspect(sup,20000,previous=first)
        self.assertEqual(carry.inspect(sup,20000,previous=first),first)

    def unstarted(self, short):
        if short:
            scope = dict(run="eval-run-01", contract="b"*64, key="team-alpha#1", priority=0,
                         limits=dict(cpus=2, memory_mib=512, disk_mib=512, seconds=120))
            row = projection(order_model.native_ad(scope))
        else:
            row = projection(native_ad(self.c))
        return dict(row, clusterid=9, procid=0, globaljobid="submit@submit#9.0#98",
                    jobstatus=5, holdreasoncode=15, numjobstarts=0, numshadowstarts=0)

    def test_proven_short_keeps_eligibility_and_pending_release_still_waits(self):
        row = self.unstarted(True)
        key = order_model.PROFILE
        original = peers.waiting_ref(row)
        resolve, check = Mock(return_value=original), Mock(return_value=True)
        with tempfile.TemporaryDirectory(dir=BASE.parent) as folder:
            root = Path(folder)
            def audit():
                return peers.audit(None, [row], cut=True, root=root, providers={key:(resolve, check)})
            proof = audit()
            self.assertNotIn("unstarted", proof["short"])
            check.assert_called_once_with(None, original, row, root)
            with patch.object(peers, "ADMIN", root):
                peers.pin_waiting(proof)
                peers.require_releasable(row["globaljobid"])
                self.assertEqual(list(root.iterdir()), [])
            for error in (ValueError("stale short slot"), OSError("gate read failed")):
                check.side_effect = error
                with self.assertRaisesRegex(type(error), str(error)):
                    audit()
            check.side_effect = None
            resolve.side_effect = OSError("temporary receipt read failure")
            with self.assertRaisesRegex(OSError, "temporary receipt read failure"):
                audit()
            resolve.side_effect = FileNotFoundError("missing receipt")
            intent = root/"runs"/original.run/"release-intent.json"
            intent.parent.mkdir(parents=True)
            intent.write_bytes(b"{}")
            with self.assertRaisesRegex(FileNotFoundError, "missing receipt"):
                audit()

    def test_short_waits_across_cut_then_starts_once(self):
        # Use the exact shipped drive loop, real journals, roster and carry checks.
        # Only the signed order lookup, execution site, and native queue are fixtures.
        import peer_permit
        c = long_carry
        with patch.object(sys, "path", sys.path+[str(RES/"shared"), str(RES/"renewal")]):
            drive = runpy.run_path(str(RES/"renewal/eval_entry.py"))["Coordinator"].drive
        now = int(time.time())
        run = "short-001"
        order = dict(run=run, key="team-alpha#1", limits=dict(cpus=2, memory_mib=512, disk_mib=256, seconds=180))
        approval = dict(priority=0, not_before=now-60, not_after=now+3600)
        scope = order_model.pins(order,"b"*64,approval)
        job = "submit@submit#9.0#98"
        ref = peers.short_ref(scope,job)
        row = dict(ref.signature, jobstatus=5, holdreasoncode=15, numjobstarts=0, numshadowstarts=0,
                   agentinfrashortgrant=peers.token(ref))
        short = dict(slot=order_model.SLOT, state="Unclaimed", activity="Idle", admission_open=False)
        long_ad = dict(name=c.LONG,machine=c.SITE,agentinfrageneration=c.GEN,authenticatedidentity=c.EP,
                       agentinfralongadmission=False,state="Unclaimed",activity="Idle",lastheardfrom=now)
        short_ad = dict(name=ref.slot,agentinfraevaladmission=False,agentinfrageneration=c.GEN,
                        authenticatedidentity=c.EP,lastheardfrom=now)
        sup = SimpleNamespace(queue=lambda:[dict(row)], station=lambda site:short, pending=lambda:None,
                              admission_open=lambda:False,
                              rows=lambda _,args,fields:[long_ad if c.LONG in args[-1] else short_ad])
        slot = dict(State="Unclaimed",Activity="Idle",AGENTINFRAAdmission=False,AGENTINFRAEvalAdmission=False,
                    MyAddress="test",LastHeardFrom=now)
        events=[]
        def site(action, data):
            self.assertEqual((run,job), (data["run"],data["job"]))
            events.append(action)
            if action=="arm":
                peers.require_releasable(job)
                if events.count(action)==1:
                    return dict(armed=False,gaps=["occupied"])
                return dict(armed=True,ticket=dict(job=job,scope=scope,run=run,return_by=now+340,
                                                   starts_by=now+45,deadline=now+600))
            self.assertEqual(action,"start")
            return dict(started=True,job=job)
        def mac(action,global_job_id):
            self.assertEqual((action,global_job_id), ("release",job))
            peers.require_releasable(job)
            events.append(action)
            row.update(jobstatus=2,remotehost=ref.slot,numjobstarts=1,numshadowstarts=1)
            return dict(released=True,job=job)
        with tempfile.TemporaryDirectory(dir=BASE.parent) as folder, ExitStack() as ctx:
            root=Path(folder)
            dest=root/"runs"/run
            dest.parent.mkdir(mode=0o700)
            dest.mkdir(mode=0o700)
            receipts={
                "submit-intent":dict(scope=scope,gate_sha256="d"*64,at=now-40,until=now-20),
                "send-intent":dict(deadline=now-20,gate_sha256="d"*64),
                "native-held":dict(run=run,scope=scope,native=row),
                "short-policy":dict(run=run,job=job,contract=ref.contract,key=scope["key"],
                                    allowed=order_model.wall(order),window="after-a2",policy="e"*64),
                "arm-intent":dict(job=job,answer=False)}
            for name,value in receipts.items():
                carry_hooks.save(dest/(name+".json"),value)
            driver=SimpleNamespace(run=run,path=dest,scope=scope,o=order,a=approval,room=None,resident=None,
                    lock=lambda:os.open(root, os.O_RDONLY), mac=mac,
                    status=lambda:dict(state="held" if row["jobstatus"]==5 else "running",native=dict(row),source="queue"),
                    timebox=lambda t:(now+600,False,dict(sites={"nodeb":{"address":"test"}})))
            ctx.enter_context(patch.dict(drive.__globals__,site=site,slot_rows=lambda _:{ref.slot:slot},
                                         next_legacy=lambda *args:None))
            ctx.enter_context(patch.object(peers,"ADMIN",root))
            ctx.enter_context(patch.object(c,"retired",return_value=True))
            ctx.enter_context(patch.object(c,"claim",return_value=None))
            ctx.enter_context(patch.dict(c.inspect.__kwdefaults__,root=root))
            ctx.enter_context(patch.dict(peers.audit.__kwdefaults__,root=root))
            ctx.enter_context(patch.object(peer_permit,"permit",return_value=(order,approval,ref.contract,None)))
            self.assertEqual(drive(driver)["state"],"waiting")
            peers.held(sup,peers.short_claim(row,root),row,root)
            initial=carry_hooks.anchor(sup,now+600)
            self.assertNotIn("unstarted",initial["peers"]["short"])
            carry_hooks.attach(sup,now+150,root)
            carry_hooks.save(root/"a2-hot-rollback-inputs.json",dict(job_ids=[job],peers=initial["peers"]),mode=0o600)
            locators={s:dict(generation=c.GEN,lanes=["C","S","E"],port=19641,unchanged_roles=True,
                             observed_at=now,locator_until=now+600) for s in ("mac","nodeb")}
            carry_hooks.before(sup,locators,"batch",root,initial)
            carry_hooks.after(sup,root,"batch")
            self.assertFalse(peers.hold_path(job).exists())
            for _ in range(3):
                self.assertEqual(drive(driver)["state"],"running")
            self.assertEqual(events,["arm","arm","release","start"])
            self.assertEqual(row["numjobstarts"],1)
            self.assertEqual(peers.read(dest/"payload-started.json")["job"],job)

    def test_unstarted_held_cut_without_local_record(self):
        c = long_carry
        now = int(time.time())
        slot = dict(name=c.LONG, machine=c.SITE, agentinfrageneration=c.GEN, authenticatedidentity=c.EP,
                    agentinfralongadmission=False, state="Unclaimed", activity="Idle", lastheardfrom=now)
        locators = {site:dict(generation=c.GEN, lanes=["C","S","E"], port=19641,
                              unchanged_roles=True, observed_at=now, locator_until=now+500)
                    for site in ("mac","nodeb")}
        for short in (False, True):
            row = self.unstarted(short)
            gid = row["globaljobid"]
            frozen = dict(row)
            sup = SimpleNamespace(rows=lambda *args: [slot], queue=lambda: [row],
                                  pending=lambda: None, admission_open=lambda: False)
            with tempfile.TemporaryDirectory(dir=BASE.parent) as tmp, self.subTest(short=short):
                path = Path(tmp)
                with patch.object(peers, "ADMIN", path), patch.object(c, "retired", return_value=True), \
                        patch.object(c, "claim", return_value=None), patch.dict(c.inspect.__kwdefaults__, root=path), \
                        patch.dict(peers.audit.__kwdefaults__, root=path):
                    initial = carry_hooks.anchor(sup, now+500)
                    self.assertEqual(initial["ids"], [gid])
                    self.assertEqual(row, frozen)
                    peers.require_releasable(gid)
                    carry_hooks.attach(sup, now+150, path)
                    seed = dict(job_ids=[gid], peers=initial["peers"])
                    carry_hooks.save(path/"a2-hot-rollback-inputs.json", seed, mode=0o600)
                    with redirect_stderr(StringIO()) as events:
                        carry_hooks.before(sup, locators, "batch", path, initial)
                        peers.pin_waiting(initial)
                    self.assertEqual(events.getvalue().count("renewal-held-unstarted"), 1)
                    self.assertEqual(row, frozen)
                    with self.assertRaises(dev_hooks.Deferred):
                        peers.require_releasable(gid)
                    if not short:
                        instance = SimpleNamespace(b=SimpleNamespace(queue_lock=nullcontext))
                        with self.assertRaises(dev_hooks.Deferred):
                            Native.release(instance, self.c, {"GlobalJobId":gid}, now)
                    with patch.dict(row, jobstatus=3):
                        carry_hooks.after(sup, path, "batch")
                    peers.require_releasable("submit@submit#10.0#101")
                    for change in (dict(numjobstarts=1), dict(remotehost="active"), dict(jobstatus=1),
                                   dict(agentinfracontractsha256="c"*64), dict(numshadowstarts=1)):
                        with patch.dict(row, change), self.assertRaises(ValueError):
                            c.inspect(sup, now+500, previous=initial)
                    sup.queue = lambda: []
                    self.assertEqual(c.inspect(sup, now+500, previous=initial)["ids"], [])

    def test_waiting_requires_native_identity_and_zero_starts(self):
        for short in (True, False):
            row = self.unstarted(short)
            for change in (dict(numjobstarts=False), dict(lastremotehost="claimed"), dict(procid=2),
                           dict(owner="foreign"), dict(jobcurrentstartdate=100)):
                with self.assertRaises(ValueError):
                    peers.waiting_ref(dict(row, **change))
            self.assertIsNone(peers.waiting_ref(dict(row, numjobstarts=1)))

    def test_stable_seat_is_a_peer_pending_work_waits(self):
        for phase in ("long", "short"):
            self.assertEqual(peers.development(None, [], phase), ((), [], {}))
            refs, projected, manifest = peers.development(None, [self.row], phase)
            self.assertEqual((refs[0].job, projected[0]["globaljobid"], manifest["nodeb/development"]["job"]),
                             (self.row["globaljobid"],)*3)
            with self.assertRaises(dev_hooks.Deferred):
                peers.development(None, [self.unstarted(False)], phase)
            with self.assertRaises(Wait):
                priority([{"CIWorkload": "eval-"+phase, "CIRunId": "other-run"}], self.c)
        self.assertEqual(len(peers.development(None, [self.row], "observe")[0]), 1)

    def check_seat_transition(self, status):
        import long_supervisor as supervisor
        from long_ticket import Ticket
        now = int(time.time())
        t = Ticket("long-0001", "team-alpha#2", "a"*64, "submit@submit#1.0#100", 0,
                   now-10, now+200, now+600, now+700, 2, 1024, 256)
        held = dict(t.signature, **long_carry.HELD)
        seat = dict(self.row, jobstatus=status)
        for phase in ("short", "long"):
            with self.subTest(phase=phase):
                with self.assertRaises(dev_hooks.Deferred) as caught:
                    peers.development(None, [seat], phase)
                self.assertIs(type(caught.exception), dev_hooks.Deferred)

        # Run the real release loop, with the seat changing either before
        # preflight or after arm. Only the latter used to write attention.json.
        for during_arm in (False, True):
            with self.subTest(during_arm=during_arm), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                rows = [held, self.row if during_arm else seat]
                sup = Mock(root=root, queue=Mock(return_value=rows), admission_open=Mock(return_value=True))
                sup.native.return_value = b"ok"
                monitor = supervisor.Monitor(sup, nullcontext)
                issue = Mock(pin={"shadow": {}}, client=SimpleNamespace(p={"submit_id":"test"}))
                monitor.issue = Mock(return_value=issue)
                monitor.close = Mock()
                def arm(verb, proof, timeout):
                    self.assertEqual(verb, "arm")
                    if during_arm:
                        rows[1] = seat
                    return dict(armed=True, slot=long_carry.LONG, at=now)
                with patch.multiple(supervisor, ROOT=root, ADMIN=root,
                                    accepted=Mock(return_value=({"workflow":"eval"},))), \
                        patch.object(long_carry, "claim", return_value=(t,root)), \
                        patch.object(supervisor.long_rpc, "request", side_effect=arm) as rpc, \
                        patch("shadow_ready.check"), patch.object(dev_hooks, "alert") as alert:
                    monitor.run()
                    self.assertFalse((root/"attention.json").exists())
                    self.assertEqual(monitor.failures, 0)
                    alert.assert_called_once()
                    self.assertIs(type(alert.call_args.args[1]), dev_hooks.Deferred)
                    self.assertEqual(rpc.call_count, int(during_arm))
                    sup.native.assert_not_called()
                    if during_arm:
                        monitor.close.assert_called_once_with(t,root)
                    else:
                        # No intent was sent. The same Held job can release once the seat leaves.
                        rows.pop()
                        monitor.next_poll = 0
                        monitor.run()
                        self.assertEqual(monitor.failures, 0)
                        sup.native.assert_called_once()
                        self.assertEqual(sup.native.call_args.args[0], "condor_release")

    def test_requeued_seat_defers_eval(self):
        self.check_seat_transition(1)

    def test_removing_seat_defers_eval(self):
        self.check_seat_transition(3)

    def test_held_after_start_seat_defers_eval(self):
        self.check_seat_transition(5)

    def test_seat_start_evidence_only_defers_new_eval(self):
        for change in (dict(numjobstarts=2), dict(jobcurrentstartdate=0),
                       dict(jobcurrentstartdate=None), dict(remotehost="wrong-slot")):
            row = dict(self.row, **change)
            if row["jobcurrentstartdate"] is None:
                del row["jobcurrentstartdate"]
            for phase in ("short", "long"):
                with self.subTest(change=change, phase=phase), self.assertRaises(dev_hooks.Deferred):
                    peers.development(None, [row], phase)
            for phase in ("observe", "own", "anchor", "before", "after"):
                with self.subTest(change=change, phase=phase), self.assertRaises(ValueError) as caught:
                    peers.development(None, [row], phase)
                self.assertIs(type(caught.exception), ValueError)
        for status in (4, 6):
            for phase in ("short", "long"):
                with self.assertRaises(dev_hooks.Settling):
                    peers.development(None, [dict(self.row,jobstatus=status)], phase)

    def test_site_budget_and_unreadable_seat(self):
        order = dict(run="eval-run-0001", limits=dict(cpus=2, memory_mib=1024))
        budget = Mock()
        budget.refusal.return_value = None
        with patch.dict(sys.modules, trial_budget=budget), patch.object(site_pool, "assert_locked") as lock:
            # A seat is no reason in itself. Only the trial ceiling is asked; the seat's cores, memory and disk are charged by fit.
            self.assertIsNone(site_pool.admission_gap(order))
            budget.refusal.assert_called_with(2, 1024, run=order["run"])
            budget.refusal.return_value = "busy"
            self.assertEqual(site_pool.admission_gap(order), "busy")
            self.assertEqual((lock.call_count, budget.refusal.call_count), (2, 2))

    def test_sixteen_gib_needs_the_word_of_the_external_line_and_not_the_number_in_the_booking(self):
        """预约表里的编号是有效的，两条通道都一样：没有当次的书面空档，核对和起跑都过不去。"""
        now, order = int(time.time()), dict(run="eval-run-0001", limits=dict(cpus=1, memory_mib=16384, disk_mib=100, seconds=600))
        booking = dict(peer_clearance="msg_"+"0"*12, until=now+600, observed_at=now, io_ceiling_pct=80, **{"unrealized_"+k: 0 for k in ("memory", "root", "data", "cores")})
        reserve = dict(cores=[1], protected_threads=[], exclusive_scope="cores", root_mib=1)
        word = dict(schema="agentinfra.peer-clearance/1", source="msg_"+"1"*12, not_before=now-60, not_after=now+3600, external_memory_mib=0)
        with tempfile.TemporaryDirectory() as top:
            top = Path(top).resolve()
            for name in ("score", "runs", "code/workflows", "long/runs", "commitments"):
                (top/name).mkdir(mode=0o700, parents=True)
            (top/"commitments/.admission.lock").touch()
            (top/"code/workflows/peer-scorer.py").write_text("""import json, re
from pathlib import Path
STATE = Path(__file__).resolve().parents[2] / "score"
def protected(path, limit):
    return path.read_bytes()
def clearance(now, seconds):
    row = json.loads(protected(STATE / "clearance.json", 4096))
    if (row["schema"] == "agentinfra.peer-clearance/1" and re.fullmatch("msg_[0-9a-f]{12}", row["source"])
            and row["not_before"] <= now and row["not_after"] >= now + seconds and row["external_memory_mib"] == 0):
        return None
    return "unavailable"
""", encoding="utf-8")

            def told(row):
                path = top/"score/clearance.json"
                path.unlink(missing_ok=True)
                if row is not None:
                    path.write_text(json.dumps(row))
                    path.chmod(0o400)

            def short(phase):
                armed = dict(return_by=now+760, cpus=[1], job="j") if phase == "start" else None
                return site_pool.preview(order, {"contract": "c"}, [], armed=armed, phase=phase)["gaps"]

            def long(phase):
                o = dict(order, limits=dict(order["limits"], disk_mib=1))
                return site_pool.long_fit((o, None, dict(return_by=now+760), "c"), reserve, dict(booking), {}, top, phase, "j", [], dict(gaps=[]), sample=(site_pool.ledger_view(phase, None), []))["gaps"]

            import bookings, external_cfd
            with patch.multiple(external_cfd, UID=os.getuid(), BASE=top/"long", SCORER_WORKFLOW="peer-scorer.py"), patch.multiple(bookings, UID=os.getuid(), COMMITMENTS=top/"commitments"), \
                    patch.multiple(site_pool, SHORT_ROOT=top, assert_locked=Mock(), ledger_view=Mock(return_value=dict(booking=None, peer=None, protected_threads=[])),
                                long_gate=Mock(), booked=Mock(side_effect=lambda _: dict(booking)), facts=Mock(return_value=dict(idle_cores=[1])), sibling_set=lambda n: {n, n+12},
                                fit=Mock(side_effect=lambda *a, **k: dict(gaps=[], memory_after=1)), reserved_start=Mock(), admission_gap=Mock(return_value=None),
                                Path=lambda name: top if name == "/data" else Path(name)), \
                    patch.object(site_pool._lock, "owner", 1, create=True), \
                    patch.object(time, "time", return_value=now+.5):            # 两边写出来的时刻要比到秒，钟停住就不会跨秒
                for lane, phases in ((short, ("check", "start")), (long, ("check", "arm", "start"))):
                    for phase in phases:
                        with self.subTest(lane=lane.__name__, phase=phase):
                            for row in (None, dict(word, not_after=now+700), dict(word, not_before=now+60), dict(word, external_memory_mib=1), dict(word, source="e20001"), 7):
                                told(row)
                                gap, = lane(phase)
                                self.assertTrue(gap.startswith("external-peer-clearance: "), gap)
                                self.assertIn(time.strftime("%H:%M:%S UTC", time.gmtime(now+760)), gap)
                            told(word)
                            self.assertEqual(lane(phase), [])
                            told(None)
                            order["limits"]["memory_mib"] = 16383
                            self.assertEqual(lane(phase), [])
                            order["limits"]["memory_mib"] = 16384

    def test_preset_solver_full_run_and_return_window(self):
        import site_runner
        workflow = SimpleNamespace(
            PRESET={"mesh-small": (1, 2, 3, 4, 5, 1024)},
            validate=lambda o: {"preset": o["parameters"]["preset"]},
            admit=lambda *_: [],
            os=os,
        )
        order = dict(workflow="batch-solver-short", run="solver-run-01", output_dir="solver-run-01")
        view = dict(gaps=[], facts={}, booked={})
        with patch.object(site_runner, "live_ep", return_value="ep"), \
                patch.object(site_pool, "preview", return_value=view), \
                patch.object(workflow.os, "access", return_value=True), \
                patch.object(Path, "is_dir", return_value=True), patch.object(Path, "exists", return_value=True):
            for key, preset in workflow.PRESET.items():
                order.update(key=key, parameters=dict(preset=key), limits=dict(cpus=4, memory_mib=6144,
                             seconds=1200, disk_mib=preset[5]))
                workflow.validate(order)
                order_model.limits(order["limits"])
                self.assertEqual(order_model.wall(order), 1360)
                admission = site_runner.admitted(order, {"backend":"bwrap"}, False, workflow, (), {}, [])
                self.assertEqual(admission["gaps"], [])
                with self.assertRaises(ValueError):
                    site_runner.admitted(order, {"backend":"bwrap"}, True, workflow, (), {}, [])

    def test_long_check_reports_floor_and_retries_before_arming(self):
        import long_entry as entry
        run = "long-0001"
        verified = (dict(run=run), {}, dict(hard_until=100, opens=10, cutoff=50, reservation_sha256="c"*64), "a"*64)
        issue = entry.Issue(None, None, None, {"shadow":{}}, None, None, Mock())
        issue.call = Mock(return_value=dict(observation=None))
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(entry, ROOT=Path(tmp).resolve(), guard=Mock(),
                prior_settled=Mock(), accepted=Mock(return_value=verified)), \
                patch.object(entry.peers, "long_room", return_value=([],[],{})), \
                patch.object(entry.long_rpc, "request",return_value=dict(confirmed=False,gaps=["memory-floor-40GiB"])):
            (Path(tmp)/"runs").mkdir(mode=0o700)
            for verb in ("check","submit"):
                answer = issue.dispatch(verb,run)
                self.assertFalse(answer["ready"] or answer["submitted"])
                self.assertEqual((answer["phase"],answer["gaps"],answer["cutoff"]),("waiting",["memory-floor-40GiB"],50))
            with self.assertRaises(dev_hooks.Deferred):
                issue.preflight(verified,expected=object())
            issue.limits.verify.assert_not_called()
            self.assertFalse((Path(tmp)/"runs"/run).exists())

    def test_driver_rechecks_running_eval_before_submit(self):
        import json, peer_lane
        from lf_guard import Admission
        from lf_protocol import LONG, SHORT, need, unique
        from long_ticket import Ticket
        now = int(time.time())
        t = Ticket("long-0001", "team-alpha#2", "a"*64, "submit@submit#1.0#100", 0,
                   now-100, now-20, now+600, now+700, 2, 1024, 256)
        short = self.unstarted(True)
        ref = peers.short_ref(dict(run=short["cirunid"], key="team-alpha#1", priority=0, contract="b"*64,
                                   limits=dict(cpus=2, memory_mib=512, disk_mib=512, seconds=120)), short["globaljobid"])
        def running(sig, slot):
            return dict(sig, transferexecutable=False, shouldtransferfiles="YES", remotehost=slot,
                        jobcurrentstartdate=now-50, jobstatus=2, numjobstarts=1, numshadowstarts=1)
        rows = [running(t.signature,LONG), running(dict(ref.signature,agentinfrashortgrant=peers.token(ref)),SHORT)]
        def query(tool, args, attrs):
            if tool=="condor_q":
                return [{k:v for k,v in row.items() if k in attrs.lower().split(",")} for row in rows]
            return [dict(name=SHORT,state="Claimed",activity="Busy",lastheardfrom=now,agentinfraevaladmission=False,
                         authenticatedidentity=long_carry.EP,agentinfrageneration=long_carry.GEN)]
        guard = Admission.__new__(Admission)
        guard.sup = SimpleNamespace(rows=query, station=lambda _:dict(admission_open=False,state="Claimed",activity="Busy"))
        guard.now = lambda:now
        guard.module = SimpleNamespace(QUEUE_MUTATION_HELD=SimpleNamespace(get=lambda:True))
        resident = SimpleNamespace(sup=guard.sup, now=guard.now,
                    b=SimpleNamespace(approved_peers=lambda c:guard.eval_peers(c)[1]))
        def receipt(p):
            return {"release-intent.json":dict(ticket=dict(starts_by=now-10,return_by=now+100)),
                    "payload-started.json":dict(run=ref.run,observing=True)}[p.name]
        with patch.object(long_carry, "claim", return_value=(t,BASE)), patch.object(long_carry, "station"), \
                patch.object(peer_lane, "stable") as stable, patch.object(peers,"short_claim",return_value=ref), \
                patch.object(peers, "read", side_effect=receipt):
            projection_rows = Native.peers(resident,self.c)
            stable.assert_called_once()
            self.assertEqual([p["remotehost"] for p in projection_rows],[LONG,SHORT])
            shared = RES/"shared"
            pin = hashlib.sha256((shared/"native.py").read_bytes()).hexdigest()
            source = Parallel.program(SimpleNamespace(shared=shared, native=long_native,
                                      pins={"reference/shared/native.py":pin}),self.c,projection_rows).decode()
            # Run just the generated read-only final condor_q comparison with a fake transport.
            env=dict(need=need, unique=lambda pairs:unique(list(pairs)), decode=json.loads,
                     native=lambda *args:json.dumps(rows))
            snippet = source[source.index("def lf_room():"):source.index("_TRACKED_SLOT = ")]
            self.assertIn(peer_lane.CHECK, source)
            exec(peer_lane.CHECK + snippet, env)
            env["lf_room"]()
            for change in (dict(numjobstarts=2),dict(jobstatus=5),dict(jobcurrentstartdate=now)):
                with patch.dict(rows[1],change), self.assertRaises(ValueError):
                    env["lf_room"]()
            with self.assertRaises(Wait):
                priority(rows+[short],self.c)
            with patch.dict(rows[1], jobstatus=1), self.assertRaises(Wait):
                Native.peers(resident,self.c)

    def queue_of_held(self, folder, now):
        """A long and a short ticket of 4 GiB, both Held and never started, with the receipts that the Mac keeps of them."""
        import peer_permit
        from long_ticket import Ticket
        lt = Ticket("long-0001", "team-alpha#2", "a"*64, "submit@submit#1.0#100", 0, now-100, now+200, now+600, now+700, 2, 1024, 256)
        order = dict(run="short-001", key="team-alpha#1", limits=dict(cpus=2, memory_mib=4096, disk_mib=256, seconds=180))
        approval = dict(priority=0, not_before=now-60, not_after=now+3600)
        scope = order_model.pins(order, "b"*64, approval)
        ref = peers.short_ref(scope, "submit@submit#9.0#98")
        cold = dict(transferexecutable=False, shouldtransferfiles="YES", jobstatus=5, holdreasoncode=15, numjobstarts=0)
        rows = dict(long=dict(lt.signature, **cold), short=dict(ref.signature, agentinfrashortgrant="", **cold))
        short = folder/"runs/short-001"
        short.parent.mkdir(mode=0o700)
        short.mkdir(mode=0o700)
        for name, value in {"submit-intent":dict(scope=scope,gate_sha256="d"*64,at=now-40,until=now-20),
                            "send-intent":dict(deadline=now-20,gate_sha256="d"*64),
                            "native-held":dict(run=ref.run,scope=scope,native=rows["short"]),
                            "arm-intent":dict(job=ref.job,answer=False)}.items():
            carry_hooks.save(short/(name+".json"), value)
        long = folder/"long"
        long.mkdir(mode=0o700)
        carry_hooks.save(long/"native-held.json", dict(job=lt.job))
        return lt, long, short, rows, patch.object(peer_permit, "permit", return_value=(order,approval,ref.contract,None))

    def test_eval_tickets_that_only_wait_let_the_seat_through(self):
        """Such as a short one of 4 GiB that has no window from the external peer line yet. NODEB has charged its share; the Mac must
        prove that nobody is opening it, and still see it waiting at the last look before the send."""
        import peer_lane
        from lf_guard import Admission
        from lf_protocol import LONG, SHORT, need, unique
        now = int(time.time())
        with tempfile.TemporaryDirectory(dir=BASE.parent) as tmp, ExitStack() as ctx:
            root = Path(tmp).resolve()
            lt, long, short, held, permit = self.queue_of_held(root, now)
            ctx.enter_context(permit)
            ctx.enter_context(patch.object(peers, "SHORT", root))
            claim = ctx.enter_context(patch.object(long_carry, "claim", return_value=(lt, long)))
            station = ctx.enter_context(patch.object(long_carry, "station"))
            ctx.enter_context(patch("long_entry.prior_settled"))
            rows = []
            sup = SimpleNamespace(rows=lambda tool,args,attrs:[dict(r) for r in rows],
                                  station=lambda _:dict(admission_open=False,state="Unclaimed",activity="Idle"))
            guard = Admission.__new__(Admission)
            guard.sup, guard.now = sup, lambda:now
            guard.module = SimpleNamespace(QUEUE_MUTATION_HELD=SimpleNamespace(get=lambda:True))
            resident = SimpleNamespace(sup=sup, now=guard.now, b=SimpleNamespace(approved_peers=lambda c:guard.eval_peers(c)[1]))
            for lanes in (["short"], ["long"], ["long","short"]):
                with self.subTest(lanes):
                    claim.return_value = (lt, long) if "long" in lanes else None
                    rows[:] = [held[x] for x in lanes]
                    refs, proofs = guard.eval_peers(self.c)
                    self.assertEqual((refs, [p["phase"] for p in proofs]), ([], ["HELD"]*len(lanes)))
                    station.assert_called_with(sup, {("Unclaimed","Idle")})
                    seen = Native.peers(resident, self.c)
                    self.assertEqual([(p["globaljobid"],p["jobstatus"],p["numjobstarts"]) for p in seen], [(r["globaljobid"],5,0) for r in rows])
                    shared = RES/"shared"
                    pin = hashlib.sha256((shared/"native.py").read_bytes()).hexdigest()
                    source = Parallel.program(SimpleNamespace(shared=shared, native=long_native, pins={"reference/shared/native.py":pin}),
                                              self.c, seen).decode()
                    env = dict(need=need, unique=lambda pairs:unique(list(pairs)), decode=json.loads, native=lambda *_:json.dumps(rows))
                    exec(peer_lane.CHECK + source[source.index("def lf_room():"):source.index("_TRACKED_SLOT = ")], env)
                    env["lf_room"]()
                    for change in (dict(jobstatus=1), dict(jobstatus=2,numjobstarts=1), dict(holdreasoncode=16)):       # released, begun, held for another reason
                        with self.subTest(change), patch.dict(rows[0], change):
                            with self.assertRaises(ValueError):
                                env["lf_room"]()
                            with self.assertRaises(Wait):
                                guard.eval_first(self.c)
            # A receipt of a ticket that is opened, begun, taken back or going: the seat waits, as it did for every Held one.
            for lane, base, names in (("long", long, ("arm-intent","release-intent","start-intent","remove-intent","withdrawn","abandoned","retired","hold-retire-intent")),
                                      ("short", short, ("release-intent","cancel-intent","payload-started"))):
                claim.return_value = (lt, long) if lane == "long" else None
                rows[:] = [held[lane]]
                guard.eval_first(self.c)
                for name in names:
                    with self.subTest(name, lane=lane):
                        (base/(name+".json")).write_text("{}")
                        with self.assertRaises(Wait):
                            guard.eval_first(self.c)
                        (base/(name+".json")).unlink()
            note = short/"arm-intent.json"
            for answer in (dict(answer=None), dict(answer=True), dict(job="submit@submit#9.0#99")):      # asked and not answered: NODEB may have opened
                with self.subTest(answer):
                    carry_hooks.save(note, dict(dict(job=held["short"]["globaljobid"],answer=False), **answer), replace=True)
                    with self.assertRaises(Wait):
                        guard.eval_first(self.c)
            note.unlink()
            guard.eval_first(self.c)                            # never asked at all
            (short/"native-held.json").unlink()
            with self.assertRaises(Wait):
                guard.eval_first(self.c)
            claim.return_value = (lt, long)
            rows[:] = [held["long"]]
            guard.now = lambda:lt.cutoff
            with self.assertRaises(Wait):                       # past its start window: it is about to leave
                guard.eval_first(self.c)
            guard.now = lambda:now
            claim.return_value = None
            with self.assertRaises(Wait):                       # in the queue without a claim
                guard.eval_first(self.c)

    def test_receipts_that_change_while_they_are_read_are_waited_for(self):
        from lf_guard import Admission
        now = int(time.time())
        with tempfile.TemporaryDirectory(dir=BASE.parent) as tmp, ExitStack() as ctx:
            root = Path(tmp).resolve()
            lt, long, short, held, permit = self.queue_of_held(root, now)
            ctx.enter_context(permit)
            ctx.enter_context(patch.object(peers, "SHORT", root))
            claim = ctx.enter_context(patch.object(long_carry, "claim", return_value=(lt, long)))
            guard = Admission.__new__(Admission)
            guard.now = lambda:now
            self.assertTrue(guard.waits(held["long"]) and guard.waits(held["short"]))
            real, calls = peers.short_claim, []
            def slow(row, where):
                ref = real(row, where)
                calls.append(carry_hooks.save(short/"arm-intent.json", dict(job=ref.job,answer=None), replace=True))
                return ref
            def slower(row, where):                             # the same words in a new file: somebody has been at it
                ref = real(row, where)
                calls.append(carry_hooks.save(short/"arm-intent.json", dict(job=ref.job,answer=False), replace=True))
                return ref
            def appears(row, where):
                ref = real(row, where)
                calls.append((short/"release-intent.json").write_text("{}"))
                return ref
            for change in (slow, slower, appears):
                with self.subTest(change.__name__):
                    carry_hooks.save(short/"arm-intent.json", dict(job=held["short"]["globaljobid"],answer=False), replace=True)
                    # 粗粒度时间戳和复用的 inode 也要能区分两次写入。
                    os.utime(short/"arm-intent.json", (now-60, now-60))
                    with patch.object(peers, "short_claim", change):
                        self.assertFalse(guard.waits(held["short"]))
            self.assertEqual(len(calls), 3)
            claim.side_effect = [(lt, long), None]              # it was given up between the two looks
            self.assertFalse(guard.waits(held["long"]))
            looks = []
            def opened():
                looks.append(1)
                if len(looks) == 2:                             # after the names were read, before the last look
                    (long/"arm-intent.json").write_text("{}")
                return lt, long
            claim.side_effect = opened
            self.assertFalse(guard.waits(held["long"]))

    def test_same_native_template(self):
        shared = RES/"shared"
        pin = hashlib.sha256((shared/"native.py").read_bytes()).hexdigest()
        source = Parallel.program(SimpleNamespace(shared=shared, native=long_native,
                                  pins={"reference/shared/native.py":pin}), self.c)
        compile(source, "development-submit", "exec")
        self.assertIn(b"agentinfra-lf-dev", source)
        self.assertIn(b"X86_64", source)
        self.assertIn(b"LINUX", source)
        self.assertIn(self.c["slot"].encode(), source)


class SharedCapacity(unittest.TestCase):
    """Real locks, original receipts and durable occupancy. No service or payload is started."""
    G = 1 << 30
    def setUp(self):
        import pool, trial_budget, lf_eval_light
        from lf_booking_put import PatientStore
        from lf_eval_facts import EvalFacts, SiteSampler
        from lf_site_book import SiteBook
        from lf_protocol import digest
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        for d in ("lf-site/ledger", "eval-long", "eval-long/runs", "eval-long/authority/approvals",
                  "nodeb-eval/runs", "nodeb-eval/authority/approvals"):
            (root/d).mkdir(mode=0o700, parents=True)
        lock = root/"eval-long/site.lock"
        lock.touch(mode=0o600)
        self.now = int(time.time())
        self.mem, self.runner_peak = 63*self.G, 6*self.G
        self.limits = dict(cpus=2, memory_mib=8192, disk_mib=512, seconds=120)
        self.order = dict(run="eval-run-011", limits=self.limits)
        self.scope = dict(run=self.order["run"], limits=self.limits, contract="b"*64)
        self.c = dict(route_epoch=1, slot=SLOTS["nodeb"], allocation_id="seat-000001", limits=nodeb_limits())
        self.res = dict(cores=list(site_pool.FIXED), protected_threads=[n+12 for n in site_pool.FIXED],
                        runner_scope="SEPARATE", until=self.now+900, peer_clearance="e920", root_mib=256,
                        coexist=[self.order["run"]])
        self.booking = dict(schema="agentinfra.eval-bookings/1", until=self.now+900, observed_at=self.now,
                            unrealized_memory=0, unrealized_cores=0, unrealized_root=0, unrealized_data=0,
                            io_ceiling_pct=90, peer_clearance="e920")
        base = dict(kind="runner_base", run="devslot-runner-nodeb", memory_seen_bytes=None, memory_peak_bytes=6*self.G,
                    cores=[], protected_threads=[], devices=[], slot="runner", phase="ACTIVE", until=4102444800,
                    contract_sha256=digest(b"resident Runner, 6 GiB"))
        ledger = dict(site="nodeb", route_epoch=1, runner_mode="METERED", revision=0, observed_at=self.now,
                      booking_sha256=digest(self.booking), entries=[base])
        store = PatientStore(root/"lf-site/ledger", lock)
        with store.transaction(initialize=dict(snapshot_v1=ledger, runs={}, admission="MANAGED")):
            pass
        self.clock = lambda: self.now
        path = store.root/"dev-occupancy.json"
        self.book = SiteBook(store, path, self.clock)
        with self.book.atomic():
            pass
        self.siblings = lambda n:{n%12,n%12+12}
        source = SimpleNamespace(facts=self.facts, sibling_set=self.siblings)
        self.held, self.busy, self.signed, self.longs, self.reserve = set(), set(), {}, {}, None
        evidence = EvalFacts(root/"nodeb-eval", root/"eval-long", root, lambda run:self.signed[run], lambda run:self.longs[run],
                             lambda verified:self.reserve, self.siblings,
                             lambda run:True, "1:1", lambda path:"1:1")
        self.sample = SiteSampler(lambda s:lambda ledger:(s.booked(False), s.facts(root)), source,
                                  lambda now:dict(self.booking), evidence, self.clock, lambda now,until:set(self.held))
        self.host = SimpleNamespace(runner_limits=lambda: {"memory.max": str(self.runner_peak), "memory.swap.max": "0"})
        self.alert = Mock()
        (root/"app.slice").mkdir()                              # the user manager is there and has no seat unit: nothing of a seat is alive
        stack.enter_context(patch.object(lf_eval_light, "GROUP", str(root/"app.slice"/lf_eval_light.UNIT)))
        light = lf_eval_light.EvalLight(pool, site_pool.FIXED, path, lambda:"c"*64, clock=self.clock)
        stack.enter_context(patch.multiple(site_pool, BASE=lock.parent, UID=os.getuid(), SHORT_ROOT=root/"nodeb-eval",
            light_provider=lambda:light, pinned_digest=lambda:"c"*64, Path=lambda p:root if p=="/data" else Path(p),
            facts=self.facts, booked=lambda active:dict(self.booking), sibling_set=self.siblings, long_gate=Mock()))
        stack.enter_context(patch.object(trial_budget, "refusal", partial(trial_budget.refusal, root=root, clock=self.clock)))

    def facts(self, path):
        return dict(root_device="1:1", data_device="1:1", root_available=400*self.G, data_available=400*self.G,
                    root_used=200*self.G, root_io_pct=1, data_io_pct=2, memory_available=self.mem, swap_free=self.G,
                    observed_at=self.now, manager_cores=0, peer_clear=True, attribution_verified=True,
                    all_swap_disabled=True, coexist_approved=True, sources_disjoint=True, idle_cores=[n for n in range(12) if n not in self.busy],
                    siblings={str(n):sorted(self.siblings(n)) for n in range(24)})

    def seat(self, existing=False):
        from lf_booking_v1 import reserve
        with self.book.atomic() as (ledger, db):
            return reserve(ledger, self.c, self.res, self.opening_sample, self.clock, existing)

    def opening_sample(self, ledger):
        from lf_site_service import Service
        return Service.opening_sample(self, ledger)

    def live_runner(self):
        """Real cgroup file reads. The user manager and /proc belong to the stand-in."""
        import lf_site_host
        group = "/app.slice/"+lf_site_host.RUNNER
        cg = self.root/"cg"
        self.runner_group = cg/group[1:]
        self.runner_group.mkdir(parents=True)
        self.runner_unit = Mock(return_value=dict(LoadState="loaded", ActiveState="active", MainPID="142", ControlGroup=group))
        self.runner_process = Mock(return_value=dict(pid=142, ticks=10))
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.multiple(lf_site_host, CG=cg, show=self.runner_unit))
        stack.enter_context(patch.object(lf_site_host.ipc, "process", self.runner_process))
        stack.enter_context(patch.object(lf_site_host.Host, "group_of", return_value=group))
        self.host = lf_site_host.Host(self.root, self.root, "")
        (self.runner_group/"memory.max").write_text(str(12*self.G)+"\n")
        (self.runner_group/"memory.swap.max").write_text("0\n")
        (self.runner_group/"cpu.max").write_text("400000 100000\n")

    def test_live_runner_limit_at_last_byte_on_offer_and_arm(self):
        self.live_runner()
        cap = self.runner_group/"memory.max"
        base_before = self.book.state.read()["snapshot_v1"]["entries"][0]
        for gib in (12, 6, 16):
            with self.subTest(gib=gib):
                cap.write_text(str(gib*self.G)+"\n")
                self.mem = (40+16+gib)*self.G + self.HOUSE - 1
                self.refused_offer("memory after reservations")
                with self.assertRaisesRegex(Wait, "memory after reservations"):
                    self.seat()
                self.mem += 1
                self.assertEqual(self.offer()["cores"], list(site_pool.FIXED))
                # Change the limit after the offer. An arm must recheck.
                cap.write_text(str((gib+1)*self.G)+"\n")
                before = self.book.state.read()
                with self.assertRaisesRegex(Wait, "memory after reservations"):
                    self.seat()
                self.assertEqual(self.book.state.read(), before)
                cap.write_text(str(gib*self.G)+"\n")
                self.assertEqual(self.seat()["memory_after"], 40*self.G)
                cap.write_text(str((gib+1)*self.G)+"\n")
                with self.assertRaisesRegex(Wait, "memory after reservations"):
                    self.seat(existing=True)
                self.assertEqual(self.book.state.read()["snapshot_v1"]["entries"][-1], base_before)
                with self.book.atomic() as (ledger, _):
                    ledger["entries"].remove(next(r for r in ledger["entries"] if r["kind"] == "lf_dev"))

    def test_runner_limit_failures_refuse_offer_and_arm_with_reason(self):
        self.live_runner()
        self.mem = 100*self.G
        maximum, swap = (self.runner_group/name for name in ("memory.max", "memory.swap.max"))
        def refuses(why):
            self.refused_offer(why)
            before = self.book.state.read()
            with self.assertRaisesRegex(Wait, why):
                self.seat()
            self.assertEqual(self.book.state.read(), before)
            where, exc = self.alert.call_args.args
            self.assertEqual(where, "runner-admission")
            self.assertRegex(str(exc), why)

        read_text = Path.read_text

        def denied(path, *args, **kwargs):
            if path == maximum:
                raise PermissionError("cgroup")
            return read_text(path, *args, **kwargs)

        with patch.object(Path, "read_text", denied):
            refuses(r"Runner memory\.max cannot be read \(PermissionError\)")
        for path, invalid, why in (
            (maximum, None, r"Runner memory\.max cannot be read"),
            (maximum, "max", r"Runner memory\.max is unlimited"),
            (maximum, "0", r"Runner memory\.max is 0"),
            (maximum, "", r"Runner memory\.max is not a valid byte count"),
            (maximum, "no number", r"Runner memory\.max is not a valid byte count"),
            (swap, None, r"Runner memory\.swap\.max cannot be read"),
            (swap, "max", r"Runner memory\.swap\.max must be 0"),
            (swap, "1", r"Runner memory\.swap\.max must be 0"),
        ):
            with self.subTest(file=path.name, value=invalid):
                original = path.read_text()
                if invalid is None:
                    path.unlink()
                else:
                    path.write_text(invalid)
                refuses(why)
                path.write_text(original)

        self.runner_unit.side_effect = PermissionError("systemctl")
        refuses("Runner unit cannot be read")
        self.runner_unit.side_effect = subprocess.CalledProcessError(1, "systemctl", output=b"LoadState=not-found\n")
        refuses("Runner unit not found")
        self.runner_unit.side_effect = None
        with patch.dict(self.runner_unit.return_value, LoadState="not-found"):
            refuses("Runner unit not found")
        with patch.dict(self.runner_unit.return_value, MainPID="0", ActiveState="inactive"):
            refuses("Runner main process not running")
        with patch.dict(self.runner_unit.return_value, ControlGroup="/"):
            # The main process is present, but this is the host root cgroup.
            refuses("Runner control group is missing or invalid")
        self.runner_process.side_effect = lambda pid: None
        refuses("Runner main process not running")
        for operation in (self.offer, self.seat):
            self.runner_process.side_effect = [self.runner_process.return_value, None]
            with self.assertRaisesRegex(Wait, "Runner main process disappeared"):
                operation()

    def test_runner_cpu_limit_is_reported_but_never_gates_opening(self):
        self.live_runner()
        self.mem = 100*self.G
        cpu = self.runner_group/"cpu.max"
        for limit in ("400000 100000", "max 100000"):
            cpu.write_text(limit+"\n")
            self.assertEqual(self.host.runner_limits()["cpu.max"], limit)
            self.assertEqual(self.offer()["cores"], list(site_pool.FIXED))
        cpu.unlink()
        self.assertIn("cpu_note", self.host.runner_limits())
        self.assertEqual(self.offer()["cores"], list(site_pool.FIXED))
        self.seat()

    def test_older_booking_reader_can_reserve_with_the_same_runner_row(self):
        from lf_booking_v1 import phase
        self.live_runner()
        self.mem = (40+16+12)*self.G + self.HOUSE
        old_snapshot = self.book.state.read()["snapshot_v1"]
        self.assertEqual(self.seat()["memory_after"], 40*self.G)
        with self.book.atomic() as (ledger, _):
            for state in ("ACTIVE", "EXITING", "RETAINED"):
                phase(ledger, self.c, state)
        old_module = {}
        # The pre-upgrade booking code is frozen so source archives also test rollback.
        prior = Path(__file__).with_name("dev_slot") / "legacy_booking.py"
        text = prior.read_text()
        for key, value in CONSTANTS.items():
            text = text.replace(f"@@{key}@@", value)
        exec(compile(text, str(prior), "exec"), old_module)
        self.mem = (40+16+6)*self.G + self.HOUSE

        def sample_v225(ledger):
            booking, facts = self.sample(ledger)
            return booking, dict(facts, manager_cores=1)

        with self.book.atomic() as (ledger, _):
            runner, = [row for row in ledger["entries"] if row["kind"] == "runner_base"]
            self.assertEqual(runner, old_snapshot["entries"][0])
            c = dict(self.c, allocation_id="seat-after-rollback")
            view = old_module["reserve"](ledger, c, self.res, sample_v225, self.clock)
            self.assertEqual(view["memory_after"], 40*self.G)

    def short(self, write=False, peers=(), **kw):
        from protected_io import save
        job = "submit@submit#21.0#99"
        with site_pool.transaction():
            result = site_pool.preview(self.order, self.scope, list(peers), phase="arm", job=job, **kw)
            if write and not result["gaps"]:
                dest = self.root/"nodeb-eval/runs"/self.order["run"]
                dest.mkdir(mode=0o700)
                save(dest/"armed.json", dict(job=job, scope=self.scope, return_by=self.now+400, cpus=result["chosen"]))
                save(dest/"native-running.json", dict(job=job, claim=dict(numjobstarts=1)))
            return result

    def test_two_contenders_for_the_last_memory_only_one_commits(self):
        # Either request alone fits. Both together would leave less than 40 GiB.
        both = threading.Barrier(2, timeout=3)
        def attempt(seat):
            both.wait()
            if not seat:
                return self.short(write=True)["gaps"]
            try:
                self.seat()
            except Wait as e:
                return [str(e)]
            return []
        with ThreadPoolExecutor(2) as workers:
            outcomes = list(workers.map(attempt, [False, True]))
        self.assertEqual(outcomes.count([]), 1, outcomes)
        self.assertIn("memory", str(outcomes))
        with site_pool.transaction():
            self.assertNotEqual(bool(site_pool.seat_now()),
                                (self.root/"nodeb-eval/runs"/self.order["run"]/"armed.json").exists())

    def test_eval_first_seat_rechecks_at_each_boundary(self):
        self.assertFalse(self.short(write=True)["gaps"])
        with self.assertRaisesRegex(Wait, "memory"):
            self.seat()
        self.mem = 96*self.G
        self.seat()
        self.seat(existing=True)
        self.mem = 63*self.G
        with self.assertRaisesRegex(Wait, "memory"):
            self.seat(existing=True)

    def test_reserved_seat_excludes_all_eight_threads_before_payload(self):
        self.seat()
        self.assertIn("memory-floor-40GiB", self.short()["gaps"])
        self.mem = 96*self.G
        taken = set(site_pool.FIXED) | set(self.res["protected_threads"])
        with patch.object(site_pool, "facts", lambda path:dict(self.facts(path),idle_cores=sorted(taken)+[6,9,11])):
            check = self.short()
            self.assertEqual(check["gaps"], [])
            self.assertEqual(len(check["chosen"]), 2)
            self.assertFalse(taken.intersection(check["chosen"]))
        for n in taken:
            self.assertEqual(self.short(probed=(n,0))["gaps"], [site_pool.SEAT_CORES])

    def long_check(self):
        verified = self.order, {}, dict(return_by=self.now+400), self.scope["contract"]
        reserve = dict(cores=[1,3], protected_threads=[], exclusive_scope="cores", root_mib=256)
        target = site_pool.Path("/data")
        with site_pool.transaction():
            facts, state, others = site_pool.long_sample(verified, reserve, target, "check", None)
            return site_pool.long_fit(verified, reserve, self.booking, facts, target, "check",
                                      None, [], {"gaps":[]}, sample=(state, others))

    def mac_check(self, lane, view, action="check"):
        # Run both installed response handlers with transport replaced. Do
        # not import the sealed client or read any production directories.
        run = self.order["run"]
        if lane == "short":
            import ast, peer_lane
            path = RES/"short-lane/lane.py"
            fn, = (n for n in ast.parse(path.read_bytes()).body if isinstance(n,ast.FunctionDef) and n.name=="site")
            env = dict(peer_lane=peer_lane, LIVE={run:SimpleNamespace(peers=[])}, ask_site=lambda *_:view)
            exec(compile(ast.Module(body=[fn],type_ignores=[]), str(path), "exec"), env)
            return env["site"](action, dict(run=run))       # arm and start: test_dev_seat_waits, with the whole driver
        import long_rpc
        request = dict(run=run, contract=self.scope["contract"], generation=long_rpc.GEN)
        response = SimpleNamespace(stdout=order_model.encode(dict(request, **view)), returncode=0)
        with patch.multiple(long_rpc, ADMIN=Path("/test/admin"), directory=lambda p:p,
                            SSH=("-oControlPath=test",long_rpc.HOST)), \
                patch.object(long_rpc.subprocess, "run", return_value=response):
            return long_rpc.request(action, request)

    def test_seat_only_shortfall_notifies_once_per_eval_run_then_allows_same_run(self):
        self.seat()
        events = StringIO()
        with patch.object(peers, "ADMIN", self.root), redirect_stderr(events):
            for lane, check in (("short", self.short), ("long", self.long_check)):
                run = self.scope["run"] = self.order["run"] = "eval-"+lane+"-001"
                for _ in range(2):
                    view = check()
                    self.assertIn("memory-floor-40GiB", view["gaps"])
                    self.assertEqual(view["seat_wait"], self.c["allocation_id"])
                    self.assertEqual(self.mac_check(lane, view)["gaps"], view["gaps"])
                if lane == "long":
                    import long_rpc
                    for action, done in (("arm","armed"),("start","started")):
                        # One way of waiting: the refusal itself. The notice adds nothing to it and takes nothing away.
                        with self.assertRaises(dev_hooks.Deferred) as why:
                            long_rpc.room(self.mac_check(lane, dict(view, **{done:False}), action), done)
                        self.assertEqual(why.exception.gaps, view["gaps"])
            guidance = ("Ask team-alpha first. team-alpha decides how urgent it is. Order a stop only after team-alpha confirms "
                        "it is urgent. An interrupted development step must be rerun in full.")
            lines = events.getvalue().splitlines()
            self.assertEqual(len(lines), 2)
            for run, line in zip(("eval-short-001", "eval-long-001"), lines):
                self.assertTrue(line.startswith("AGENTINFRA_ALERT "))
                self.assertIn(f'"run": "{run}"', line)
                self.assertIn(f'"seat": "{self.c["allocation_id"]}"', line)
                self.assertIn(f'"guidance": "{guidance}"', line)
                self.assertIn("lf_seat_ctl.py close --go", line)
                self.assertIn("lf_seat_ctl.py lane OFF --go", line)
                receipt = self.root/("eval-seat-wait-"+hashlib.sha256(run.encode("ascii")).hexdigest()+"-alert.json")
                self.assertIn(guidance, receipt.read_text(encoding="ascii"))
            # SiteBook publishes the empty occupancy only after the return commits.
            with self.book.atomic() as (ledger, db):
                ledger["entries"] = [r for r in ledger["entries"] if r["kind"] != "lf_dev"]
            with self.book.atomic():
                pass
            for lane, check in (("short", self.short), ("long", self.long_check)):
                self.scope["run"] = self.order["run"] = "eval-"+lane+"-001"
                self.assertEqual(check()["gaps"], [])

    def busy_core_check(self, lane, *, reserved=0):
        import long_resources
        self.seat()
        self.mem = 96*self.G
        self.booking["unrealized_cores"] = reserved
        # Only core 1 is idle. A running seat is using 5, 7, 8 and 10.
        sample = dict(self.facts(self.root), idle_cores=[1])
        events = StringIO()
        with patch.object(site_pool, "facts", return_value=sample), \
                patch.object(peers, "ADMIN", self.root), redirect_stderr(events):
            if lane == "long":
                # Exercise both the original reservation checks and the shared fit.
                (self.root/self.order["run"]).mkdir(mode=0o700)
                reserve = dict(cores=[1,5], protected_threads=[], exclusive_scope="cores",
                               root_mib=256, peer_clearance=self.booking["peer_clearance"])
                verified = self.order, {}, {"reservation_sha256":"a"*64,"return_by":self.now+400}, self.scope["contract"]
                with patch.multiple(long_resources, WORK=self.root, proof=lambda _:reserve,
                                    sibling_set=self.siblings, booked=site_pool.booked), site_pool.transaction():
                    view = long_resources.assess(verified)
            else:
                view = self.short(write=True)
                self.assertFalse((self.root/"nodeb-eval/runs"/self.order["run"]/"armed.json").exists())
            self.assertEqual(sample["idle_cores"], [1])
            self.assertIn("idle-physical-cores", view["gaps"])
            for _ in range(2):
                self.mac_check(lane, view)
        alerts = [json.loads(line.removeprefix("AGENTINFRA_ALERT ")) for line in events.getvalue().splitlines()]
        return view, alerts

    def test_busy_seat_overlaps_reserved_long_core_and_alerts_once(self):
        view, alerts = self.busy_core_check("long")
        self.assertEqual(set(view["gaps"]), {"reserved-cores-busy","idle-physical-cores",site_pool.SEAT_CORES})
        self.assertEqual([(e["run"], e["seat"]) for e in alerts], [(self.order["run"], self.c["allocation_id"])])

    def test_busy_seat_leaves_too_few_short_cores_and_alerts_once(self):
        view, alerts = self.busy_core_check("short")
        self.assertEqual(view["chosen"], [])
        self.assertEqual([(e["run"], e["seat"]) for e in alerts], [(self.order["run"], self.c["allocation_id"])])

    def test_busy_seat_release_still_leaves_too_few_cores(self):
        # Even with four returned cores, two requested plus four reserved exceed five.
        view, alerts = self.busy_core_check("short", reserved=4)
        self.assertNotIn("seat_wait", view)
        self.assertEqual(alerts, [])

    def test_only_known_seat_and_no_other_gate_can_trigger_a_notice(self):
        import site_runner
        self.seat()
        wf = SimpleNamespace(admit=lambda *_:["runtime missing"])
        with patch.object(site_runner,"live_ep",return_value="test"):
            view = site_runner.admitted(self.order,{"backend":"bwrap"},False,wf,[],self.scope,[])
        self.assertEqual(view["gaps"], ["memory-floor-40GiB","runtime missing"])
        self.assertNotIn("seat_wait",view)
        with patch.object(site_pool, "light_provider", return_value=site_pool._Fallback()):
            for view in (self.short(), self.long_check()):
                self.assertIn("memory-floor-40GiB",view["gaps"])
                self.assertNotIn("seat_wait",view)

    def test_fixed_core_or_disk_can_be_the_only_seat_shortfall(self):
        self.seat()
        self.mem = 96*self.G
        self.assertIn("seat_wait", self.short(probed=(5,1)))
        with patch.object(site_pool, "facts",
                          lambda p:dict(self.facts(p),root_available=45*self.G,root_used=0)):
            for view in (self.short(), self.long_check()):
                self.assertIn("root-free-20GiB",view["gaps"])
                self.assertEqual(view["seat_wait"],self.c["allocation_id"])

    def test_do_not_blame_seat_if_other_obligations_still_prevent_admission(self):
        self.seat()
        data = SimpleNamespace(stat=lambda:SimpleNamespace(st_dev=self.root.stat().st_dev+1))
        for counters in (dict(memory_available=47*self.G), dict(data_available=2*self.G),
                         dict(swap_free=0), dict(root_io_pct=99)):
            with self.subTest(counters=counters), patch.multiple(site_pool,
                    Path=lambda p:data if p=="/data" else self.root, facts=lambda p:dict(self.facts(p), **counters)):
                for view in (self.short(), self.long_check()):
                    self.assertTrue(view["gaps"])
                    self.assertNotIn("seat_wait", view)

    def long_survey(self, cpus):
        import long_resources
        with patch.object(sys, "path", [str(RES/"shared"), str(RES/"jobs"), *sys.path]):
            receive = runpy.run_path(str(RES/"remote/jobs/code/receive.py"))
        with patch.multiple(long_resources, WORK=self.root, booked=lambda active:dict(self.booking), sibling_set=self.siblings), \
                patch.dict(receive["survey"].__globals__, site_pool=lambda:site_pool, directory=lambda path,uid:path):
            return receive["survey"]({"cpus":cpus})["cores"]

    def test_long_survey_and_fresh_arm_avoid_seat_and_report_shortage(self):
        self.seat()
        self.mem = 96*self.G
        picked = self.long_survey(4)
        self.assertEqual(len(picked), 4)
        self.assertTrue(set(picked).isdisjoint([*site_pool.FIXED, *self.res["protected_threads"]]))
        with site_pool.transaction():
            order = dict(self.order, limits=dict(self.limits, cpus=4))
            verified = order, {}, dict(return_by=self.now+400), self.scope["contract"]
            def arm(cores):
                reserve = dict(cores=cores, protected_threads=[], exclusive_scope="cores", root_mib=256)
                job = "submit@submit#12.0#101"
                facts, state, others = site_pool.long_sample(verified, reserve, self.root, "arm", job)
                return site_pool.long_fit(verified, reserve, self.booking, facts, self.root, "arm", job,
                                          [], {"gaps":[]}, sample=(state, others))["gaps"]
            self.assertEqual(arm(picked), [])
            for n in (5,17):
                self.assertEqual(arm([n,*picked[1:]]), [site_pool.SEAT_CORES])
            self.mem = 63*self.G
            self.assertIn("memory-floor-40GiB", arm(picked))

    def test_closing_registration_holds_peak_memory_and_cores_across_short_long_and_survey(self):
        import bookings, long_resources, original_entrance, site_runner
        commitments = self.root / "commitments"
        cgroup = self.root / "cgroup"
        commitments.mkdir()
        (commitments / ".admission.lock").touch(mode=0o600)
        unit = cgroup / "user/closing.service"
        unit.mkdir(parents=True)
        (unit / "memory.stat").write_text(f"anon {4 * self.G}\nshmem 0\nkernel 0\nslab_reclaimable 0\n")
        (unit / "cgroup.events").write_text("populated 0\nfrozen 0\n")
        info = unit.stat()
        reg = commitments / "a.json"
        reg.write_text(json.dumps(dict(
            phase="running", lanes=1, reserved_gib=10, reserved_bytes=10 * self.G, disk_mib=1024,
            cpus="5,17", assigned_cpus=[5], excluded_siblings=[17],
            control_group="/user/closing.service", cgroup_dev=info.st_dev, cgroup_inode=info.st_ino,
        )))
        reg.chmod(0o600)
        with patch.multiple(original_entrance, CGROUPS=cgroup), \
                patch.multiple(bookings, COMMITMENTS=commitments, WRITTEN=self.root / "jobs-bookings.json", UID=os.getuid()):
            total, _, remarks, closing = bookings.collect(self.now)
            self.assertEqual((total["memory"], total["disk"], sorted(closing)), (10 * self.G, 1024 << 20, ["a"]))
            self.assertIn("等销账：a", remarks[0])
            self.booking.update(unrealized_memory=total["memory"], unrealized_root=total["disk"],
                                unrealized_data=0, unrealized_cores=1)
            # 57 GiB available - 10 GiB closing peak - 8 GiB request leaves 39 GiB < 40 GiB floor
            # (deducting residual 4 GiB anon would falsely leave 43 GiB >= 40 GiB).
            self.mem = 57 * self.G
            short = self.short()
            self.assertIn("memory-floor-40GiB", short["gaps"])
            with site_pool.transaction():
                (self.root / self.order["run"]).mkdir(mode=0o700, exist_ok=True)
                reserve = dict(cores=[1, 3], protected_threads=[], exclusive_scope="cores",
                               root_mib=256, peer_clearance=self.booking["peer_clearance"])
                verified = self.order, {}, {"reservation_sha256": "a" * 64, "return_by": self.now + 400}, self.scope["contract"]
                with patch.multiple(long_resources, WORK=self.root, proof=lambda _: reserve,
                                    sibling_set=self.siblings, booked=site_pool.booked):
                    self.assertIn("memory-floor-40GiB", long_resources.assess(verified)["gaps"])
            wf = SimpleNamespace(admit=lambda *_: [])
            with patch.object(site_runner, "live_ep", return_value="test"):
                self.assertIn("memory-floor-40GiB", site_runner.admitted(self.order, {"backend": "bwrap"}, False, wf, [], self.scope, [])["gaps"])
            # When unit dir disappears and only 3 idle cores remain [1, 3, 5], unrealized_cores=1 blocks 3-cpu long survey.
            shutil.rmtree(unit)
            self.mem = 96 * self.G
            self.busy = set(range(12)) - {1, 3, 5}
            with self.assertRaises(ValueError):
                self.long_survey(3)
            # Releasing registration restores full capacity for short, long, and survey.
            reg.unlink()
            total, _, _, closing = bookings.collect(self.now)
            self.assertEqual((total["memory"], closing), (0, {}))
            self.booking.update(unrealized_memory=0, unrealized_root=0, unrealized_data=0, unrealized_cores=0)
            self.assertEqual(len(self.long_survey(3)), 3)
            self.busy = set()
            self.mem = 57 * self.G
            self.assertEqual(self.short()["gaps"], [])
            # Verify site_pool.long_fit directly when a seat coexists with a closing registration.
            unit.mkdir(parents=True)
            (unit / "cgroup.events").write_text("populated 0\nfrozen 0\n")
            info = unit.stat()
            reg.write_text(json.dumps(dict(
                phase="running", lanes=1, reserved_gib=10, reserved_bytes=10 * self.G, disk_mib=1024,
                cpus="5,17", assigned_cpus=[5], excluded_siblings=[17],
                control_group="/user/closing.service", cgroup_dev=info.st_dev, cgroup_inode=info.st_ino,
            )))
            reg.chmod(0o600)
            total, _, _, _ = bookings.collect(self.now)
            self.booking.update(unrealized_memory=total["memory"], unrealized_root=total["disk"], unrealized_cores=1)
            self.mem = 96 * self.G
            self.seat()
            # 70 GiB - 16 GiB seat - 10 GiB closing - 8 GiB long = 36 GiB < 40 GiB (deducting 4 GiB anon would leave 40 GiB).
            self.mem = 70 * self.G
            with site_pool.transaction():
                facts, state, others = site_pool.long_sample(verified, reserve, self.root, "arm", "submit@submit#12.0#101")
                long_view = site_pool.long_fit(verified, reserve, self.booking, facts, self.root, "arm",
                                               "submit@submit#12.0#101", [], {"gaps": []}, sample=(state, others))
                self.assertIn("memory-floor-40GiB", long_view["gaps"])

    def test_long_resources_fit_the_last_four_cores_beside_seat_and_short(self):
        """只验 NODEB 现场资源门。短票在跑时，Mac 照旧让新长票等待。"""
        import long_resources
        from lf_booking_v1 import phase
        self.mem = 200*self.G
        self.take(self.offer())
        with self.book.atomic() as (ledger, _):
            phase(ledger, self.c, "ACTIVE")
        short = self.short(write=True)
        self.assertEqual((short["gaps"], short["chosen"]), ([], [1,3]))
        self.busy.update(short["chosen"])
        cores = self.long_survey(4)
        self.assertEqual(cores, [6,7,8,9])
        self.long_ticket(cores=cores)
        order, _, grant, contract = self.longs[self.LONG]
        verified = order, {}, dict(grant, reservation_sha256="a"*64), contract
        reserve = dict(self.reserve, peer_clearance=self.booking["peer_clearance"])

        def assess(step):
            job = None if step == "check" else "submit@submit#12.0#101"
            with patch.multiple(long_resources, WORK=self.root, proof=lambda _:reserve,
                                sibling_set=self.siblings, booked=site_pool.booked), site_pool.transaction():
                return long_resources.assess(verified, phase=step, job=job)["gaps"]

        for step in ("check", "arm", "start"):
            self.assertEqual(assess(step), [])
        # A core already promised to a signed ticket still has to fit too.
        with patch.dict(self.booking, unrealized_cores=1):
            with self.assertRaisesRegex(ValueError, "idle-physical-cores"):
                self.long_survey(4)
            self.assertEqual(assess("start"), ["idle-physical-cores"])
        self.busy.add(9)
        with self.assertRaisesRegex(ValueError, "idle-physical-cores"):
            self.long_survey(4)
        self.assertEqual(set(assess("start")), {"idle-physical-cores", "reserved-cores-busy"})

    def test_seat_keeps_eval_priority_and_disk_floors(self):
        self.mem = 96*self.G
        for counters, reason in ((dict(root_used=1200*self.G), "root disk would reach"),
                (dict(root_device="1:2", root_available=45*self.G, root_used=0), "root disk below"),
                (dict(data_device="1:2", data_available=3*self.G), "target disk"),
                (dict(swap_free=0), "host swap")):
            with self.subTest(reason=reason), patch.object(self.sample.resources, "facts",
                    lambda target:dict(self.facts(target), **counters)):
                with self.assertRaisesRegex(Wait, reason):
                    self.seat()
        self.assertFalse(self.short(write=True, probed=(5,1))["gaps"])
        with self.assertRaisesRegex(Wait, "physical core conflict"):
            self.seat()
        (self.root/"nodeb-eval/runs"/self.order["run"]/"native-running.json").unlink()
        with self.assertRaisesRegex(Wait, "team-alpha is starting"):
            self.seat()

    def test_offer_uses_live_eval_and_never_opens_box_before_fit(self):
        import lf_site_service
        private = dict(offers={},box=None)
        service = SimpleNamespace(offering=threading.Lock(), book=self.book, clock=self.clock, sample=self.sample,
                opening_sample=self.opening_sample, open_box=Mock(),
                private=SimpleNamespace(read=lambda:private, change=lambda:nullcontext(private)))
        service.offer = partial(lf_site_service.Service.offer, service)
        body = dict(run=self.c["allocation_id"],limits=self.c["limits"])
        self.assertFalse(self.short(write=True)["gaps"])
        with patch.object(lf_site_service, "seat_pool", lambda: lf_site_service.POOL):
            with self.assertRaisesRegex(Wait,"memory"):
                lf_site_service.Service.c_offer(service,None,body)
            service.open_box.assert_not_called()
            self.mem = 96*self.G
            offer = lf_site_service.Service.c_offer(service,None,body)
        self.assertEqual(offer["coexist"], [self.order["run"]])
        service.open_box.assert_called_once_with(body["run"], list(site_pool.FIXED))
        with site_pool.transaction():
            self.assertEqual(site_pool.seat_now(), set())

    def test_seat_counts_only_the_unrealized_eval_peak(self):
        import peer_usage
        self.assertFalse(self.short(write=True)["gaps"])
        with patch.object(peer_usage,"reading",side_effect=[((1,2),8*self.G), ((1,2),8*self.G)]):
            self.assertEqual(self.seat()["memory_after"], 41*self.G-(256<<20))

    def test_eval_counts_only_the_unrealized_seat_peak(self):
        import peer_usage
        self.seat()
        with patch.object(peer_usage,"reading",side_effect=[((1,2),4*self.G),((1,2),3*self.G)]):
            result = self.short()
            self.assertEqual(result["gaps"], [])
            self.assertEqual(result["memory_after"], 42*self.G-(256<<20))

    # ---- side by side, by what is left ------------------------------------------------------------------------------
    LONG = "eval-long-021"
    HOUSE = 128 << 20

    def long_ticket(self, *files, cores=(1,3), scope="cores"):
        """A signed long ticket; with files, one that has got that far on NODEB."""
        limits = dict(cpus=len(cores), memory_mib=4096, disk_mib=256, seconds=120)
        self.longs[self.LONG] = dict(run=self.LONG, limits=limits), {}, dict(return_by=self.now+800, cutoff=self.now+300), "d"*64
        self.reserve = dict(cores=list(cores), protected_threads=[], exclusive_scope=scope, root_mib=64)
        (self.root/"eval-long/authority/approvals"/self.LONG).mkdir(exist_ok=True)
        (self.root/self.LONG).mkdir(mode=0o700, exist_ok=True)
        base = self.root/"eval-long/runs"/self.LONG
        base.mkdir(mode=0o700, exist_ok=True)
        for name in files:
            (base/name).write_text("{}")

    def long_gaps(self, phase="arm"):
        verified = self.longs[self.LONG]
        with site_pool.transaction():
            job = "submit@submit#12.0#101"
            facts, state, others = site_pool.long_sample(verified, self.reserve, self.root, phase, job)
            return site_pool.long_fit(verified, self.reserve, self.booking, facts, self.root, phase, job, [], {"gaps":[]}, sample=(state, others))

    def short_start(self, cpus, peers=()):
        job = "submit@submit#21.0#99"
        with site_pool.transaction():
            return site_pool.preview(self.order, self.scope, list(peers), phase="start",
                                     armed=dict(return_by=self.now+400, cpus=cpus, job=job))["gaps"]

    def offer(self, run=None):
        """The real offer of the site service. Only the box and the installed-as-pinned question are stood in for."""
        import lf_site_service
        self.private = dict(offers={}, box=None)
        self.opened = Mock()
        service = SimpleNamespace(book=self.book, clock=self.clock, sample=self.sample, opening_sample=self.opening_sample, open_box=self.opened,
                                  private=SimpleNamespace(read=lambda:self.private, change=lambda:nullcontext(self.private)))
        with patch.object(lf_site_service, "seat_pool", lambda:lf_site_service.POOL):
            return lf_site_service.Service.offer(service, dict(run=run or self.c["allocation_id"], limits=self.c["limits"]))

    def refused_offer(self, why):
        before = (self.book.state.read(), self.book.path.read_bytes())
        with self.assertRaisesRegex(Wait, why):
            self.offer()
        self.opened.assert_not_called()                         # nothing prepared, nothing booked: the same number is asked again
        self.assertEqual((self.private["offers"], self.book.state.read(), json.loads(self.book.path.read_bytes())["jobs"]), ({}, before[0], []))

    def take(self, offer):
        self.res = dict(self.res, **{k:offer[k] for k in ("cores","protected_threads","coexist")})
        self.seat()
        self.busy |= set(offer["cores"])

    def threads(self, cores):
        return {t for n in cores for t in self.siblings(n)}

    def test_beside_an_open_seat_eval_starts_alone_and_both_together(self):
        self.mem = 200*self.G
        self.take(self.offer())
        seat = self.threads(self.res["cores"])
        # The short one alone.
        view = self.short()
        self.assertEqual((view["gaps"], self.short_start(view["chosen"])), ([], []))
        self.assertFalse(self.threads(view["chosen"]) & seat)
        # The long one alone.
        long_cores = (6,7,8,9)
        self.long_ticket(cores=long_cores)
        self.assertEqual((self.long_gaps()["gaps"], self.long_gaps("start")["gaps"]), ([], []))
        # The long one runs, then the short one comes beside both.
        self.busy.update(long_cores)
        ref = dict(role="long", run=self.LONG, contract="d"*64, job="submit@submit#12.0#101")
        row = site_pool.Booking("long", self.LONG, long_cores, 4096*(1<<20)+self.HOUSE, 1<<30, 0)
        with patch.multiple(site_pool, long_booking=lambda *a:(row, []),
                            consent=lambda *a,**k:(dict(extra_root_mib=0,extra_data_mib=0,protected_threads=[]),"5"*64)):
            view = self.short(peers=[ref])
            self.assertEqual((view["gaps"], view["chosen"]), ([], [1,3]))
            self.assertEqual(self.short_start(view["chosen"], [ref]), [])
            with patch.dict(self.booking, unrealized_cores=1):
                self.assertEqual(self.short(peers=[ref])["gaps"], ["idle-physical-cores"])
            groups = [seat, self.threads(long_cores), self.threads(view["chosen"])]
            self.assertEqual(len(set().union(*groups)), sum(map(len, groups)))
        self.seat(existing=True)

    def test_the_seat_opens_beside_two_running_eval_tickets(self):
        self.mem = 200*self.G
        self.assertEqual(self.short(write=True, probed=(1,2))["gaps"], [])
        self.long_ticket("consumed.json", "owner.json", cores=(5,6))
        self.busy = {1,2,5,6}
        offer = self.offer()
        self.assertEqual((offer["cores"], offer["coexist"]), ([0,4,7,8], [self.LONG, self.order["run"]]))
        self.opened.assert_called_once_with(self.c["allocation_id"], [0,4,7,8])
        self.take(offer)
        self.seat(existing=True)
        self.busy = {1,2}                                       # cores enough for another one, and no trial ceiling: there is still only one seat
        (self.root/"trial-budget.json").write_text(json.dumps(dict(schema="agent-infra.trial-budget/1", limited=False, at=self.now)))
        with self.assertRaisesRegex(Wait, "already reserved"):
            self.offer("seat-000002")
        with site_pool.transaction():
            self.assertEqual(site_pool.seat_now(), self.threads((0,4,7,8)))
        self.assertFalse(self.threads((0,4,7,8)) & self.threads((1,2,5,6)))

    def test_eval_that_comes_later_waits_for_the_last_byte_and_the_seat_stays(self):
        self.mem = 200*self.G
        self.res["coexist"] = []
        self.take(self.offer())
        need = 40*self.G + (16384<<20)+self.HOUSE + (8192<<20)+self.HOUSE
        self.mem = need-1
        view = self.short(write=True)
        self.assertEqual((view["gaps"], view["seat_wait"]), (["memory-floor-40GiB"], self.c["allocation_id"]))
        self.assertEqual(list((self.root/"nodeb-eval/runs").iterdir()), [])
        self.seat(existing=True)
        self.mem = need
        self.assertEqual(self.short(write=True)["gaps"], [])
        # It was let in beside the whole peak of the seat. That it is not in the seat's offer takes nothing from the seat.
        self.mem = 200*self.G
        self.seat(existing=True)

    def test_eval_let_in_before_the_seat_has_begun_has_already_paid_for_it(self):
        """The seat is booked and nothing of it runs yet: its cores are idle and its memory is unused. team-alpha still finds both taken."""
        self.res["coexist"] = []
        self.mem = 200*self.G
        offer = self.offer()
        self.take(offer)
        self.busy = {1,6,7}                                     # idle in 0-9: the seat's own four, and 3, 8, 9
        seat, = [r for r in self.book.state.read()["snapshot_v1"]["entries"] if r["kind"] == "lf_dev"]
        self.assertEqual((seat["phase"], seat["memory_seen_bytes"], sorted(seat["cores"])), ("RESERVED", 0, [0,2,4,5]))
        need = 40*self.G + (16384<<20)+self.HOUSE + (8192<<20)+self.HOUSE
        self.mem = need-1
        self.assertEqual(self.short()["gaps"], ["memory-floor-40GiB"])
        self.mem = need
        view = self.short(write=True)
        self.assertEqual(view["gaps"], [])
        self.assertFalse(self.threads(view["chosen"]) & self.threads(offer["cores"]))
        self.mem = 200*self.G
        self.seat(existing=True)                                # and the seat, which never heard of this ticket, may still begin

    def test_a_short_ticket_that_waits_for_the_external_peer_line_is_charged_and_the_seat_opens(self):
        import external_cfd, site_runner
        run = "eval-next-001"
        order = dict(run=run, limits=dict(self.limits, memory_mib=4096))
        (self.root/"nodeb-eval/authority/approvals"/run).mkdir()
        self.signed[run] = order, dict(not_after=self.now+3600), {}, {}
        workflow = SimpleNamespace(admit=Mock(side_effect=ValueError("no letter")), validate=lambda _:dict(needs_cfd_clearance=True))
        with patch.object(external_cfd, "unread", return_value="external peer: no window yet"), patch.object(site_runner, "wall", lambda _:200):
            view = dict(self.short(), facts={}, booked={})
            site_runner.workflow_gates(workflow, order, view)
        self.assertIn("external peer: no window yet", view["gaps"])
        self.mem = 40*self.G + self.runner_peak + (16384<<20)+self.HOUSE + (4096<<20)+self.HOUSE - 1
        self.refused_offer("memory after reservations")
        self.mem += 1
        self.assertEqual(self.offer()["cores"], [0,2,4,5])

    def test_the_seat_that_comes_later_waits_for_the_last_byte_and_eval_stays(self):
        need = 40*self.G + self.runner_peak + (16384<<20)+self.HOUSE + (8192<<20)+self.HOUSE
        self.mem = 200*self.G
        view = self.short(write=True)
        self.busy = set(view["chosen"])
        self.mem = need-1
        self.refused_offer("memory after reservations")
        self.assertEqual(self.short_start(view["chosen"]), [])
        self.mem = need
        self.assertEqual(self.offer()["coexist"], [self.order["run"]])

    def test_a_signed_ticket_that_has_not_begun_is_charged_first(self):
        base = 40*self.G + self.runner_peak + (16384<<20)+self.HOUSE
        run = "eval-next-001"
        (self.root/"nodeb-eval/authority/approvals"/run).mkdir()
        self.signed[run] = dict(run=run, limits=self.limits), dict(not_after=self.now+300), {}, {}
        self.mem = base+(8192<<20)+self.HOUSE-1
        self.refused_offer("memory after reservations")
        self.mem += 1
        self.assertEqual(len(self.offer()["cores"]), 4)
        self.busy = {1,3,7,8,9}                                 # five are idle: four for the seat, one for a ticket that needs two (10, 11 do not count)
        self.refused_offer("other CPU reservations")
        self.busy.remove(7)                                     # six: four and two. The host has 10 and 11
        self.assertEqual(self.offer()["cores"], [0,2,4,5])
        self.now += 301                                         # it can no longer start: its share is free
        self.booking.update(observed_at=self.now, until=self.now+900)
        self.mem = base
        with self.book.atomic() as (ledger, db):
            pass
        self.assertEqual(self.offer()["cores"], [0,2,4,5])

    def test_a_signed_long_ticket_keeps_its_named_cores_and_they_are_charged_once(self):
        self.long_ticket(cores=(0,1,3,9))
        base = 40*self.G + self.runner_peak + (16384<<20)+self.HOUSE
        self.mem = base+(4096<<20)+self.HOUSE-1
        self.refused_offer("memory after reservations")
        self.mem += 1
        self.busy = {7,8}
        # Idle and not named in 0-9: 2, 4, 5, 6. Just the four for the seat, the host has 10 and 11. Its own four are not asked for a second time.
        offer = self.offer()
        self.assertEqual(offer["cores"], [2,4,5,6])
        self.busy.add(2)
        self.refused_offer("not enough free cores")
        self.busy.remove(2)
        self.take(offer)
        self.seat(existing=True)
        self.assertEqual(self.long_gaps()["gaps"], [])          # and beside the seat it still starts on the cores it was signed for

    def test_a_ticket_for_the_whole_node_and_the_seat_wait_for_each_other(self):
        self.mem = 200*self.G
        for files in ((), ("consumed.json","owner.json")):
            self.long_ticket(*files, scope="node")
            self.refused_offer("whole node")
        self.long_ticket()
        for name in ("consumed.json","owner.json"):
            (self.root/"eval-long/runs"/self.LONG/name).unlink()
        self.take(self.offer())
        self.reserve = dict(self.reserve, exclusive_scope="node")
        for phase in ("arm","start"):
            view = self.long_gaps(phase)
            self.assertEqual((view["gaps"], view["seat_wait"]), ([site_pool.SEAT_IN_USE], self.c["allocation_id"]))
        self.assertEqual(list((self.root/"eval-long/runs"/self.LONG).iterdir()), [])         # not used up
        with patch.object(site_pool, "light_provider", return_value=site_pool._Fallback()):       # is there a seat? not known
            view = self.long_gaps()
            self.assertEqual((view["gaps"], "seat_wait" in view), ([site_pool.SEAT_IN_USE], False))
        with self.book.atomic() as (ledger, db):
            ledger["entries"] = [r for r in ledger["entries"] if r["kind"] != "lf_dev"]
        with self.book.atomic():
            pass
        self.assertEqual(self.long_gaps()["gaps"], [])

    def test_the_seat_waits_while_eval_starts_or_retires(self):
        self.mem = 200*self.G
        for files in (("bound.json",), ("consumed.json",), ("consumed.json","owner.json","process.json"), ("exit-evidence.json",)):
            with self.subTest(files):
                self.long_ticket(*files)
                self.refused_offer("team-alpha is starting or retiring: "+self.LONG)
                (self.root/"eval-long/runs"/self.LONG/"bound.json").unlink(missing_ok=True)
        (self.root/"eval-long/runs"/self.LONG/"terminal.json").write_text("{}")
        self.assertEqual(self.short(write=True)["gaps"], [])
        native = self.root/"nodeb-eval/runs"/self.order["run"]/"native-running.json"
        native.unlink()
        self.refused_offer("team-alpha is starting or retiring: "+self.order["run"])
        with patch.object(self.sample.eval, "accepted", side_effect=OSError(5,"io")):
            (self.root/"eval-long/runs"/self.LONG/"terminal.json").unlink()
            self.refused_offer("cannot be read completely")

    def test_the_ceiling_for_a_time_covers_the_seat_and_the_tickets_of_the_entry(self):
        """8 cores and 28 GiB together: the seat, and beside it what is left of them. The named ticket of team-alpha is not in this sum."""
        import trial_budget
        self.mem = 200*self.G
        lift = dict(schema="agent-infra.trial-budget/1", limited=False, at=self.now, until=self.now+300, cpus=8, memory_mib=28672)
        def registered(run, cpus, memory_mib):
            base = self.root/"jobs/runs"/run
            base.mkdir(parents=True)
            (base/"lane").write_text("short\n")
            (base/"spec.json").write_text(json.dumps(dict(resources=dict(cpus=cpus, memory_mib=memory_mib))))
        self.take(self.offer())
        registered(self.order["run"], 2, 8192)
        full = "测试期总量不足，等待归还"
        self.assertEqual([gap[:len(full)] for gap in self.short()["gaps"]], [full])
        switch = self.root/"trial-budget.json"
        switch.write_text(json.dumps(lift))
        switch.chmod(0o400)
        self.assertEqual(self.short()["gaps"], [])
        self.limits["memory_mib"] = 12289
        self.assertEqual([gap[:len(full)] for gap in self.short()["gaps"]], [full])
        self.limits["memory_mib"] = 12288
        self.assertEqual(self.short()["gaps"], [])
        self.now += 300                                         # the very second it ends
        self.booking.update(observed_at=self.now, until=self.now+900)
        with self.book.atomic():
            pass
        self.assertEqual([gap[:len(full)] for gap in self.short()["gaps"]], [full])
        self.assertEqual(trial_budget.ceiling(self.root, self.now), (4, 16384))

    def test_reads_only_a_live_matching_cgroup_with_swap_disabled(self):
        import peer_usage
        from protected_io import save
        root = self.root/"cgroup"
        app = root/"app.slice"
        unit = app/"agentinfra-job-21.service"
        unit.mkdir(parents=True)
        run = self.order["run"]
        self.assertFalse(self.short(write=True)["gaps"])
        save(self.root/"nodeb-eval/runs"/run/"job.json", {"run":run})
        for name, content in (("memory.max",str(8*self.G)), ("memory.swap.max","0"),
                              ("cgroup.events","populated 1"), ("memory.stat","anon 100\nfile 200\nshmem 25\n")):
            (unit/name).write_text(content)
        with patch.multiple(peer_usage,ROOT=self.root,CG=root,APP=app):
            def usage():
                return peer_usage.reading("short",run,8*self.G)
            self.assertEqual(usage()[1],125)
            for name, text in (("memory.max","1"),("memory.swap.max","1"),("cgroup.events","populated 0"),
                               ("memory.stat","anon 15"),("memory.stat","anon -1\nshmem 1\n")):
                saved=(unit/name).read_text()
                (unit/name).write_text(text)
                self.assertIsNone(usage())
                (unit/name).write_text(saved)

    def test_same_live_cgroup_only_and_smaller_observation(self):
        import peer_usage
        path = self.root/"unit"
        path.mkdir()
        for name, content in (("memory.max",str(8*self.G)), ("memory.swap.max","0"), ("cgroup.events","populated 1")):
            (path/name).write_text(content)
        def write(n):
            (path/"memory.stat").write_text("anon %d\nshmem %d\nfile %d\n"%(n*self.G,self.G,2*self.G))
        subjects = [("short",self.order["run"],8*self.G)]
        with patch.multiple(peer_usage, CG=self.root, group_for=lambda *_:path):
            write(5)
            self.assertEqual(peer_usage.measure(subjects,lambda:write(2))[1], {self.order["run"]:3*self.G})
            self.assertEqual(peer_usage.measure(subjects,lambda:write(5))[1], {self.order["run"]:3*self.G})
            self.assertFalse(peer_usage.measure(subjects,lambda:(path/"memory.stat").unlink())[1])
            write(5)
            self.assertFalse(peer_usage.measure(subjects*2,lambda:None)[1])
        with patch.object(peer_usage, "reading", side_effect=[((1,2),3),((1,3),3)]):
            self.assertFalse(peer_usage.measure(subjects,lambda:None)[1])

    def test_the_last_four_of_ten_are_enough_for_a_seat(self):
        """30 December: two jobs of the original entrance had six cores of 0-9, and the other four were free."""
        self.mem = 200*self.G
        taken = {1,3,6,7,8,9}
        self.busy, self.held = taken|{0}, {n+more for n in taken for more in (0,12)}
        self.refused_offer("not enough free cores")             # three are not
        self.busy = taken
        offer = self.offer()
        self.assertEqual(offer["cores"], [0,2,4,5])
        self.take(offer)
        self.busy = set(range(12))                              # what floats about on its cores later is no reason to wait
        self.seat(existing=True)

    def test_ten_and_eleven_stay_unallocated_and_original_on_them_does_not_fail(self):
        import lf_site_service
        self.mem = 200*self.G
        # When 0-9 are all busy and only 10, 11 are idle, dev seat, short and long all wait.
        self.busy = set(range(10))
        self.refused_offer("not enough free cores")
        self.assertEqual(self.short(write=False)["gaps"], ["idle-physical-cores"])
        with self.assertRaisesRegex(ValueError, "idle-physical-cores"):
            self.long_survey(1)
        # Resident/original work holding 10/11 (22/23) neither errors nor blocks 0-9; losing primary core 5 takes fallback 6.
        self.busy = {5}
        self.held = {10, 11, 22, 23}
        offer = self.offer()
        self.assertEqual(offer["cores"], [0, 2, 4, 6])
        self.assertEqual(self.long_survey(2), [8, 9])
        # When team-alpha files differ or FOLLOW_POOL is false, lf_site_service opens no seat and states what it waits for.
        with patch.object(lf_site_service, "ROOT", self.root):
            with self.assertRaisesRegex(Wait, "waiting for team-alpha programs of this release before opening a seat:"):
                lf_site_service.Service.offer(
                    SimpleNamespace(book=self.book, clock=self.clock, sample=self.sample, opening_sample=self.opening_sample, open_box=Mock(),
                                    private=SimpleNamespace(read=lambda:dict(offers={}, box=None), change=Mock())),
                    dict(run=self.c["allocation_id"], limits=self.c["limits"]))


if __name__ == "__main__":
    unittest.main()

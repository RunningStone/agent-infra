"""Fake actions, fake clocks and private temporary directories only."""
from tests.runtime_fixture import RUNTIME
import contextlib
import io
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

from integration import cutover as c
from integration.cutover_checks import idle as real_idle, locks as real_locks
from integration.cutover_files import digest, encode, stamp, write
from integration.cutover_checks import drained as real_drained, settle_registration as real_settle


class Controller(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.calls = []
        self.steps = []
        for name,phase,order in (
                ("item07-monitor-base","stop",7),
                ("item02-window-pause","stop",10), ("item02-supervisor-pause","stop",20),
                ("item01-rebind-on-return","stop",30), ("item03-ep-pause","stop",40),
                ("item02-broker-nodeb-return","stop",41),("item02-broker-mac-return","stop",42),
                ("item02-tls-mac-return","stop",43),("item02-tls-nodeb-return","stop",44),
                ("item02-tls-nodeb-refresh","switch",20),("item02-tls-mac-refresh","switch",21),
                ("nodeb-ep","switch",30), ("item02-broker-nodeb-refresh","switch",31),
                ("item02-broker-mac-refresh","switch",32),
                ("item01-bind","switch",90), ("item02-supervisor-resume","start",30),
                ("item02-window-resume","start",40), ("item07-monitor-agents","start",95)):
            self.steps.append(dict(id=name,phase=phase,order=order,host="nodeb" if name=="nodeb-ep" else "mac"))
        def action(row,verb):
            self.calls.append((row["id"],verb))
        def files(host,op,*args,**kw):
            if op in {"place","return"}:
                self.assertGreater(p.deadline,time.time())
            self.calls.append((host,op,kw.get("compatible",False)))
            return dict(seal=digest(host.encode()))
        p = SimpleNamespace(args=SimpleNamespace(go="msg_"+"a"*12),seal=digest(b"tree"),admin=root,
                            steps=self.steps,action=action,remaining=lambda n:n,files=files,deadline=None,
                            commit="a"*40,homes={"mac":root},destination=root/"fresh"/"release")
        self.job = c.Cutover(p)
        self.start = 1798583021
        self.epoch = dict(name="test",at=self.start,renew=self.start+2340,end=self.start+3540,long=False)
        self.idle = dict(epoch=self.epoch,unsent=[],pids={},mac=dict(submit="submit"),nodeb=dict(ep="old"))
        self.new = dict(self.idle,nodeb=dict(ep="new"))
        self.choice = dict(batch="test",use="original",renew_at=self.epoch["renew"],expires_at=self.epoch["end"])
        self.real_available = c.checks.available
        for module,name,kw in (
                (c.checks,"locks",dict(side_effect=lambda *a,**k:contextlib.nullcontext())),
                (c.checks,"legacy",dict(return_value=b"stable")),
                (c.checks,"settle_registration",dict(create=True,side_effect=lambda p,n,*a:self.calls.append(("collector",n)))),
                (c.checks,"drained",dict(create=True,side_effect=lambda *a:self.calls.append(("check","drained")))),
                (c.checks,"available",{}), (c.checks,"quiet_extended",{}),
                (c.checks,"idle",dict(side_effect=lambda p,paused,n,**kw:self.idle if n==2 else self.new)),
                (c.checks,"health",dict(return_value=dict(green=True))),
                (c.checks,"fixed_gates",dict(return_value={"mac.99":b"closed","submit.hold":b"hold"})),
                (c.checks,"original_gates",{}), (c.checks,"batch",dict(return_value=self.epoch)),
                (c,"inspect_live",dict(return_value=(b"stable",dict(idle=self.idle)))),
                (c,"verify_tree",{}), (c,"version_for_return",dict(return_value=self.choice)),
                (time,"time",dict(return_value=self.start+90))):
            obj = patch.object(module,name,**kw)
            obj.start()
            self.addCleanup(obj.stop)
        self.output = io.StringIO()
        for redirect in (contextlib.redirect_stdout,contextlib.redirect_stderr):
            redirector=redirect(self.output)
            redirector.__enter__()
            self.addCleanup(redirector.__exit__,None,None,None)

    def lock_fixture(self):
        p = self.job.p
        root = self.job.root
        p.original = root/"retry/controller/release"
        p.admin = root/"admin"
        self.job = c.Cutover(p)
        paths = (root/"journal/intake.lock", root/"supervisor/queue-mutation.lock",
                 p.admin/"eval-declared/drive.lock")
        for path in paths:
            path.parent.mkdir(parents=True)
            path.touch(mode=0o600)
        c.checks.locks.side_effect = real_locks
        return paths

    @contextlib.contextmanager
    def fake_supervisor(self):
        queue = self.lock_fixture()[1]
        # Separate process, real flock. Each request starts one idle reconcile round.
        program = """
import fcntl, sys, time
with open(sys.argv[1], "r+b") as f:
    for request in sys.stdin:
        until = time.monotonic()+4
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= until:
                    print("backoff")
                    time.sleep(10)
                    until = time.monotonic()+4
                else:
                    time.sleep(.075)
        print("held")
        time.sleep(.5)
        fcntl.flock(f, fcntl.LOCK_UN)
"""
        with subprocess.Popen([sys.executable, "-IBSu", "-c", program, str(queue)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            def expect(message, start=True):
                if start:
                    print("poll", file=child.stdin, flush=True)
                self.assertTrue(select.select([child.stdout], [], [], 16)[0], "supervisor stalled")
                self.assertEqual(child.stdout.readline().strip(), message)
            yield expect

    def test_lock_deadline_and_changed_pause(self):
        intake, queue, drive = self.lock_fixture()
        p = self.job.p
        for path, budget in ((intake,60), (queue,60), (drive,60), (queue,.12)):
            with self.subTest(path=path,budget=budget):
                elapsed = [0.]
                def advance(dt):
                    self.assertTrue(0 < dt <= .05)
                    elapsed[0] += dt
                    self.assertLessEqual(elapsed[0],30)
                def contend(fd, flags):
                    if c.checks.os.path.samestat(c.checks.os.fstat(fd),path.stat()):
                        raise BlockingIOError
                p.remaining = lambda n:min(n,budget-elapsed[0])
                with patch.object(time,"monotonic",side_effect=lambda:elapsed[0]), \
                     patch.object(time,"sleep",side_effect=advance), \
                     patch.object(c.checks.fcntl,"flock",side_effect=contend), \
                     self.assertRaisesRegex(ValueError,f"{path.name} after {min(budget,30):.3f}s"):
                    with real_locks(p):
                        self.fail()
        p.remaining = lambda n:n
        with patch.object(c.checks.fcntl,"flock",side_effect=[BlockingIOError(),None]), \
             patch.object(time,"sleep",side_effect=lambda _:write(self.job.pause,b"foreign")), \
             self.assertRaisesRegex(ValueError,"pause changed"):
            with real_locks(p,queue=True):
                self.fail()

    def test_supervisor_contention_apply_and_restore(self):
        with self.fake_supervisor() as expect:
            def contested(plan, *, queue):
                if queue:
                    expect("held")
                return real_locks(plan, queue=queue)
            c.checks.locks.side_effect = contested
            self.job.apply()
            self.assertTrue(self.job.has("installed"))
            self.job.load()
            with self.job.exclusive(), real_locks(self.job.p, queue=False):
                self.job.restore_locked(manual=True)
            self.assertTrue(self.job.has("returned"))
            self.assertFalse(self.job.pause.exists())
            self.assertEqual(self.calls.count(("nodeb-ep","apply")), 1)
            self.assertEqual(self.calls.count(("nodeb-ep","undo")), 1)

    def test_supervisor_retries_after_long_backup(self):
        with self.fake_supervisor() as expect:
            def inspect(plan):
                start = time.monotonic()
                expect("backoff")
                self.assertGreaterEqual(time.monotonic()-start, 4)
                return b"stable", dict(idle=self.idle)
            c.inspect_live.side_effect = inspect
            self.job.apply()
            expect("held", start=False)
            self.assertTrue(self.job.has("installed"))
            self.assertFalse(self.job.pause.exists())

    def test_smoke_original_and_exact_cases(self):
        names=c.checks.smoke_cases()
        cases=[dict(number=i,name=name,detail="ok",execution="local",result="passed")
               for i,name in enumerate(names,1)]
        stdout="".join("| {number} | {name} | local | 通过 | 1.00 | ok |\n".format(**row) for row in cases)
        stdout=(stdout+"整轮墙钟耗时 9.00 秒（含清场），通过\n").encode()
        out=self.job.root/"stdout.txt"
        write(out,stdout)
        report=dict(schema="agent-infra.smoke/v1",mode="vm",cleanup="passed",passed=len(names),failed=0,
                    exit_code=0,tag="test",commit="approved",results=cases,
                    stdout=dict(name=out.name,sha256=digest(stdout)))
        def verify():
            path=self.job.root/"result.json"
            write(path,encode(report),previous=c.state(path))
            return c.checks.smoke_result(dict(path=str(path),sha256=stamp(path)),"test","approved")
        self.assertEqual(verify(),len(names))
        for k,v in (("mode","offline"),("exit_code",1),("cleanup","not-run"),("results",cases[:-1]),("tag","old"),
                    ("passed",len(names)-1),("results",list(reversed(cases)))):
            with self.subTest(k=k),patch.dict(report,{k:v}),self.assertRaises(ValueError):
                verify()
        write(out,b"changed",previous=c.state(out))
        with self.assertRaisesRegex(ValueError,"stdout"):
            verify()

    def test_independent_local_backup_gate(self):
        self.job.apply()
        self.calls.clear()
        self.job.load(("mac",))
        self.assertEqual(self.calls,[("mac","verify-backup",False)])
        (self.job.root/"submit.hold").chmod(0o600)
        with self.assertRaises(ValueError):
            self.job.load()

    def test_minimal_environment(self):
        script = """
import argparse,runpy,subprocess
def observe(*args):
    for name in ("HOME","PATH"):
        print(subprocess.check_output(["/usr/bin/printenv",name],text=True),end="")
    raise SystemExit(0)
argparse.ArgumentParser.parse_args = observe
runpy.run_module("integration.cutover",run_name="__main__")
"""
        env = {"HOME":str(self.job.root),"PATH":"/usr/bin:/bin"}
        values = subprocess.check_output([sys.executable,"-B","-c",script],env=env,text=True).splitlines()
        self.assertEqual(values,[env["HOME"],"/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"])

    def test_boundaries(self):
        for start in (self.start,self.start+2381,self.start+4709):
            epoch = dict(self.epoch,at=start,renew=start+2390,end=start+3590)
            for now,limits in ((start,(1320,1920,2220)), (start+470,(1370,1970,2270))):
                t = c.timetable(epoch,now)
                self.assertEqual((t["enter"],t["bound"],t["finish"]),tuple(start+n for n in limits))
            for now in (start-1,start+471,start+3590):
                with self.assertRaises(ValueError):
                    c.timetable(epoch,now)
        with self.assertRaisesRegex(ValueError,"differ from the batch"):
            c.timetable(dict(self.epoch,renew=self.start+2099),self.start+30)

    def one_day(self, at=None):
        """The first batch of that kind on the live machines: 2026-12-29 19:41:32 to 12-30 19:40:53 UTC."""
        at = at or self.start
        return dict(name="long",at=at,renew=at+86361-1200,end=at+86361,long=True)

    def test_limits_follow_the_real_end(self):
        epoch = self.one_day(1798573292)
        first = epoch["end"]-4*3600                                 # 15:40:53, none of the quiet times
        self.assertEqual(c.checks.next_attempt(epoch,epoch["at"]),first)
        for now in (epoch["at"]+1,epoch["at"]+15*3600,first-5820):  # hours after it began, not only in its first minutes
            t = c.timetable(epoch,now)
            self.assertEqual((t["due"],t["enter"]-now,t["bound"]-now,t["finish"]-now),(first,1320,1920,2220))
        for now in (first-5819,first+100,first+600,epoch["renew"]-600,epoch["end"]):
            with self.assertRaises(ValueError):
                c.timetable(epoch,now)
        self.assertEqual(c.checks.next_attempt(epoch,first+299),first)
        self.assertEqual(c.checks.next_attempt(epoch,first+300),first+900)
        self.assertEqual(c.checks.next_attempt(epoch,epoch["end"]-100),epoch["renew"])

    def test_no_start_over_a_successor(self):
        available = self.real_available
        epoch = self.one_day()
        times = c.checks.renewal_clock().attempts(epoch["at"],epoch["end"])
        plan = SimpleNamespace(batches=self.job.root/"batches",admin=self.job.root)
        def attempt(at,*names):
            folder = plan.batches/c.checks.batch_name(at)
            folder.mkdir(parents=True,exist_ok=True)
            for name in names:
                (folder/name).touch()
        time.time.return_value = times[0]-1001
        available(plan,epoch,1000)
        for now in (times[0]-1000,times[0],times[0]+299,times[1]-479):
            time.time.return_value = now
            with self.subTest(now=now),self.assertRaisesRegex(ValueError,"in progress or due"):
                available(plan,epoch,480 if now>times[0] else 1000)
        time.time.return_value = times[0]+300
        available(plan,epoch,480)
        attempt(times[0],"stage-attempt.json")
        with self.assertRaisesRegex(ValueError,"successor"):
            available(plan,epoch,480)
        attempt(times[0],"stage-failed.json")
        available(plan,epoch,480)
        attempt(times[1])
        with self.assertRaisesRegex(ValueError,"in progress or due"):
            available(plan,epoch,480)

    def test_install_and_return_in_the_middle_of_a_day(self):
        self.epoch.update(self.one_day(self.start-10*3600))
        self.choice.update(batch="long",use="with-24h",renew_at=self.epoch["renew"],expires_at=self.epoch["end"])
        self.job.apply()
        self.assertTrue(self.job.has("installed"))
        self.job.restore_locked(manual=True)
        self.assertTrue(self.job.has("returned"))
        # It was a one-day batch before, so the programs of that time know it: their own bytes, not the second image.
        self.assertEqual(self.job.get("return-choice")["use"],"original")
        self.assertIn(("mac","return",False),self.calls)
        self.assertNotIn(("mac","return",True),self.calls)

    def test_batch_became_one_day_after_the_install(self):
        self.job.apply()
        self.job.p.steps = self.steps
        late = self.one_day()
        self.choice.update(batch="long",use="with-24h",renew_at=late["renew"],expires_at=late["end"])
        c.checks.batch.return_value = late
        self.job.restore_locked(manual=True)
        self.assertEqual(self.job.get("return-choice")["use"],"with-24h")
        self.assertIn(("mac","return",True),self.calls)

    def test_renewal_program_starts_between_two_attempts(self):
        self.job.apply()
        epoch = self.one_day()
        first = c.checks.renewal_clock().attempts(epoch["at"],epoch["end"])[0]
        c.checks.batch.return_value = epoch
        self.choice.update(batch="long",use="with-24h",renew_at=epoch["renew"],expires_at=epoch["end"])
        time.time.return_value = first-200
        def wait(seconds):
            time.time.return_value += seconds
        started = []
        action = self.job.p.action
        def watch(row,verb):
            if (row["id"],verb) == ("item02-window-pause","undo"):
                started.append(time.time())
            action(row,verb)
        self.job.p.action = watch
        with patch.object(time,"sleep",side_effect=wait):
            self.job.restore_locked(manual=True)
        self.assertEqual(started,[first+300])
        self.assertTrue(self.job.has("returned"))

    def test_expired_while_waiting(self):
        def delay(p,epoch,margin):
            time.time.return_value=self.start+421
        c.checks.available.side_effect=delay
        with self.assertRaisesRegex(ValueError,"to the next renewal"):
            self.job.apply()
        self.assertFalse(self.job.has("pausing"))

    def test_owner_folder(self):
        admin = self.job.p.admin
        owners = admin/"runtime-owners"
        with patch.object(c.checks,"long_runs",side_effect=AssertionError("next check")):
            with self.assertRaises(FileNotFoundError):
                real_idle(self.job.p,False,2)
            self.assertFalse(owners.exists())
            owners.symlink_to(admin)
            with self.assertRaises(ValueError):
                real_idle(self.job.p,False,2)
            owners.unlink()
            owners.mkdir(mode=0o700)
            owners.chmod(0o755)
            with self.assertRaises(ValueError):
                real_idle(self.job.p,False,2)
            owners.chmod(0o700)
            with self.assertRaisesRegex(AssertionError,"next check"):
                real_idle(self.job.p,False,2)

    def test_clean_stop_before_writes_and_clean_return(self):
        self.job.apply()
        self.job.restore_locked(manual=True)
        def seq(verb,*names):
            return [(name,verb) for name in names]
        events = (seq("apply","item02-window-pause","item02-supervisor-pause",
                      "item03-ep-pause","item02-broker-nodeb-return","item02-broker-mac-return",
                      "item02-tls-mac-return","item02-tls-nodeb-return") +
                  [("check","drained"),("mac","place",False)] +
                  seq("apply","item02-tls-nodeb-refresh","item02-tls-mac-refresh","nodeb-ep",
                      "item02-broker-nodeb-refresh","item02-broker-mac-refresh") +
                  [("collector",3),("item01-bind","apply")] +
                  seq("undo","item02-window-resume","item02-supervisor-resume","nodeb-ep",
                      "item02-broker-nodeb-refresh","item02-broker-mac-refresh",
                      "item02-tls-mac-refresh","item02-tls-nodeb-refresh") +
                  [("check","drained"),("nodeb","return",False)] +
                  seq("undo","item02-tls-nodeb-return","item02-tls-mac-return","item03-ep-pause",
                      "item02-broker-nodeb-return","item02-broker-mac-return") +
                  [("collector",2),("item01-rebind-on-return","undo")])
        at=0
        for event in events:
            at = self.calls.index(event,at)+1
        self.assertTrue(self.job.has("returned"))
        self.assertFalse(self.job.pause.exists())

    def test_stale_collector_no_install(self):
        c.checks.drained.side_effect=ValueError("still advertised")
        with self.assertRaisesRegex(ValueError,"still advertised"):
            self.job.apply()
        self.assertFalse(any(call[1] in ("place","return") for call in self.calls))
        self.assertIn(("item03-ep-pause","undo"),self.calls)
        self.assertIn(("item02-window-pause","undo"),self.calls)
        self.assertTrue(self.job.has("returned"))
        self.assertFalse(self.job.pause.exists())

    def test_recover_after_ep_tls_or_bind_failure(self):
        for failure in ("item02-tls-nodeb-refresh","nodeb-ep","item01-bind"):
            with self.subTest(failure=failure):
                plan = self.job.p
                plan.homes["mac"]=self.job.root/failure
                plan.homes["mac"].mkdir()
                job=c.Cutover(plan)
                def fail(row,verb):
                    if row["id"]==failure and verb=="verify":
                        raise ValueError("injected")
                plan.action=fail
                with self.assertRaisesRegex(ValueError,"injected"):
                    job.apply()
                self.assertTrue(job.has("returned"))
                self.assertFalse(job.pause.exists())

    def fake_collector(self, *, remove=True, starting=False):
        p=self.job.p
        p.values={}
        p.roots={"mac":p.admin,"nodeb":p.admin}
        p.homes["nodeb"]=p.admin
        (p.admin/"index.json").touch()
        self.idle["nodeb"]["ep"]="a"*64
        self.job.apply()
        (p.admin/"nodeb").mkdir()
        self.profile=p.admin/"nodeb/profile.json"
        self.profile.write_bytes(encode({"ep_id":"a"*64}))
        self.sent=[]
        now=int(time.time())
        self.live=now-8
        self.stale=now-200
        self.ads=[dict(machine="node-b-host",name=f"slot{i}@node-b-host",
                       state="Unclaimed",activity="Idle",agentinfrageneration=c.checks.GEN,
                       authenticatedidentity="ep-node-b@compute.internal",
                       daemonstarttime=self.stale if i==3 else self.live,
                       lastheardfrom=now-120 if i==3 else now) for i in (1,2,3)]
        self.reads=0
        def docker(argv,**kw):
            self.assertIn("64:64",argv)
            self.assertIn("a"*64,argv)
            if argv[-1]=="inspect-all":
                self.reads+=1
                if starting and self.reads<=2:
                    raise subprocess.CalledProcessError(1,argv)
                def slot(i):
                    return dict(Name=f"slot{i}@node-b-host",DaemonStartTime=self.live,
                                State="Unclaimed",Activity="Idle")
                result=dict(slot=slot(1),a2_slot=slot(2),gate=dict(AGENTINFRAAdmission="FALSE"),
                            a2_gate=dict(AGENTINFRALongAdmission="FALSE"))
                if starting and self.reads==3:
                    del result["gate"]
                if starting and self.reads==4:
                    result["slot"]["State"]="Owner"
                return subprocess.CompletedProcess(argv,0,encode(result),b"")
            self.assertIn("CONDOR_CONFIG=/etc/agentinfra/ep.conf",argv)
            self.assertEqual(argv[-3:],["/usr/sbin/condor_advertise","INVALIDATE_STARTD_ADS","-"])
            ad=kw["input"].decode()
            self.assertIn('MyType = "Query"',ad)
            self.assertIn('TargetType = "Machine"',ad)
            self.assertIn(f'Requirements = (Name == "slot3@node-b-host") && (DaemonStartTime == {self.stale})',ad)
            self.assertNotIn("-pool",argv)
            self.sent.append(ad)
            if remove:
                self.ads.pop()
            return subprocess.CompletedProcess(argv,0,b"Sent 1 of 1 ad",b"")
        def remote(values,source,args,*rest):
            ns={}
            exec(source,ns)
            with patch.object(subprocess,"run",side_effect=docker):
                return ns["main"](**args)
        c.checks.settle_registration.side_effect=real_settle
        for obj,name,fn in ((c.checks,"remote",remote),(c.checks,"invoke",lambda *a,**k:encode(self.ads)),
                            (time,"sleep",lambda n:None)):
            m=patch.object(obj,name,side_effect=fn)
            m.start()
            self.addCleanup(m.stop)

    def test_old_station_rejects_known_busy_open_and_wrong_slot(self):
        self.fake_collector()
        p=self.job.p
        data=dict(slot=dict(Name=self.ads[0]["name"],State="Unclaimed",Activity="Idle",DaemonStartTime=self.live),
                  a2_slot=dict(Name=self.ads[1]["name"],State="Unclaimed",Activity="Idle",DaemonStartTime=self.live),
                  gate=dict(AGENTINFRAAdmission="FALSE"),a2_gate=dict(AGENTINFRALongAdmission="FALSE"))
        def read():
            with patch.object(subprocess,"run",return_value=SimpleNamespace(stdout=encode(data))):
                return c.checks.old_station(p.admin,p.admin/"index.json","a"*64,None,time.time()+30)
        for key,change in (("slot",dict(State="Claimed")),("a2_slot",dict(State="Matched")),
                           ("gate",dict(AGENTINFRAAdmission="TRUE")),("slot",dict(Name="wrong"))):
            with patch.dict(data[key],change):
                self.assertIn("refused",read())
        for key,change in (("slot",dict(State="Owner")),("a2_slot",dict(Activity="Benchmarking")),
                           ("gate",dict(AGENTINFRAAdmission=None)),("slot",dict(DaemonStartTime=self.live-2))):
            with patch.dict(data[key],change):
                self.assertIsNone(read())
        self.assertEqual(read(),self.live)

    def test_cold_ep_waits_before_invalidation(self):
        self.fake_collector(starting=True)
        self.job.restore_locked(manual=True)
        self.assertTrue(self.job.has("returned"))
        self.assertEqual(self.reads,6)
        self.assertEqual(len(self.sent),1)

    def test_precise_invalidation_before_rebind(self):
        self.fake_collector()
        self.job.restore_locked(manual=True)
        self.assertEqual(len(self.sent),1)
        self.assertEqual(self.job.get("slot3-1-before.json")["rows"][-1],dict(
            self.ads[0],name="slot3@node-b-host",daemonstarttime=self.stale,lastheardfrom=int(time.time())-120))
        self.assertEqual(self.job.get("slot3-1-command.json")["reply"]["rc"],0)
        self.assertEqual(self.job.get("slot3-1-after.json")["rows"],self.ads)
        self.assertTrue(self.job.has("returned"))

    def test_invalidation_requires_readback_resumes_after_expiry(self):
        self.fake_collector(remove=False)
        for _ in range(2):
            with self.assertRaisesRegex(ValueError,"slot3"):
                self.job.restore_locked(manual=True)
            self.assertTrue(self.job.pause.exists())
            self.assertNotIn(("item01-rebind-on-return","undo"),self.calls)
            self.assertNotIn(("item02-supervisor-pause","undo"),self.calls)
            self.assertEqual(len(self.sent),3)
        self.ads.pop()
        self.job.restore_locked(manual=True)
        self.assertTrue(self.job.has("returned"))
        self.assertEqual(self.calls.count(("item03-ep-pause","undo")),1)

    def test_no_invalidation_unproved_target(self):
        self.fake_collector()
        for change in (dict(state="Claimed"),dict(daemonstarttime=self.live),
                       dict(machine="node-a-host"),dict(authenticatedidentity="foreign"),
                       dict(name="slot4@node-b-host")):
            with self.subTest(change=change),patch.dict(self.ads[2],change), \
                 patch.object(time,"sleep",side_effect=ValueError("no matching pair")),self.assertRaises(ValueError):
                self.job.restore_locked(manual=True)
        self.profile.write_bytes(encode({"ep_id":"b"*64}))
        with self.assertRaises(ValueError):
            self.job.restore_locked(manual=True)
        self.assertEqual(self.sent,[])

    def test_resume_after_failed_return_drain(self):
        self.job.apply()
        c.checks.drained.side_effect=ValueError("still shutting down")
        with self.assertRaisesRegex(ValueError,"still shutting down"):
            self.job.restore_locked(manual=True)
        self.assertTrue(self.job.pause.exists())
        self.assertFalse(self.job.has("return-choice"))
        self.assertFalse(any(call[1]=="return" for call in self.calls))
        c.checks.drained.side_effect=None
        retry=c.Cutover(self.job.p)
        retry.load()
        retry.restore_locked(manual=True)
        self.assertTrue(retry.has("returned"))
        self.assertFalse(retry.pause.exists())
        self.assertEqual(self.calls.count(("nodeb-ep","undo")),1)

    def test_partial_publish_both_hosts(self):
        import base64
        import plistlib
        import runpy
        from integration import cutover_files as files, cutover_services as services
        p=self.job.p
        script=RUNTIME / "identity/restart_broker.py"
        load=runpy.run_path
        broker=load(str(script))
        def probe(argv,**kw):
            if "ssh" in argv[0]:
                self.assertIn("test-station",argv)
            return subprocess.CompletedProcess(argv,0,b'{"pid":0,"active":false}',b"")
        def drain(*args):
            if not job.returning:
                return
            with patch.object(services.runpy,"run_path",side_effect=lambda path:broker if path==str(script) else load(path)):
                for site in ("mac","nodeb"):
                    services.transport("stopped","broker","test",site,root,"test-station",root/"index.json")
        c.checks.drained.side_effect=drain
        for fault in ("mac","nodeb"):
            for position in (0,1,3):
                with self.subTest(host=fault,position=position):
                    root=self.job.root/(fault+str(position))
                    root.mkdir(mode=0o700)
                    broker["ENV"]["HOME"]=str(root)
                    p.homes["mac"]=p.admin=root
                    job=c.Cutover(p)
                    release=root/"new/release"
                    agent=root/"Library/LaunchAgents/example.agentinfra.production-identity-window.plist"
                    agent.parent.mkdir(parents=True)
                    plist=plistlib.dumps(dict(ProgramArguments=["python","-B",str(release/"continuity/entry.py")]))
                    paths={"mac":[agent,release/"continuity/window-rotation.py",release/"short-brokers/mac/broker.py",root/"last"],
                           "nodeb":[root/"remote"/str(i) for i in range(4)]}
                    def transaction(host,op,seal=None,**kw):
                        data=[plist,b"rotation",b"program",b"last"]
                        rows=[dict(target=str(path),baseline=None,sha256=digest(raw),mode="0400")
                              for path,raw in zip(paths[host],data)]
                        payload={str(i):base64.b64encode(raw) for i,raw in enumerate(data)}
                        def interrupt(path,*a,**k):
                            if op=="place" and host==fault and path==paths[host][position]:
                                raise OSError("interrupted publication")
                            write(path,*a,**k)
                        with patch.object(files,"write",side_effect=interrupt):
                            return files.transaction(op,str(root/("backup-"+host)),rows,seal,payload,time.time()+60)
                    p.files=transaction
                    with patch.object(subprocess,"run",side_effect=probe), \
                         self.assertRaisesRegex(OSError,"interrupted publication"):
                        job.apply()
                    self.assertTrue(job.has("returned"))
                    self.assertFalse(job.pause.exists())
                    self.assertFalse(job.has("nodeb-ep.attempt"))
                    self.assertFalse(any(path.exists() for group in paths.values() for path in group))
                    retry=c.Cutover(p)
                    retry.load()
                    retry.restore_locked(manual=True)

    def test_return_final_retries_registration(self):
        self.job.apply()
        first = c.checks.idle.side_effect
        def late(p,paused,n,**kw):
            if n == 2 and paused:
                c.checks.idle.side_effect = first
                raise c.checks.NotRegistered("late read")
            return first(p,paused,n,**kw)
        c.checks.idle.side_effect = late
        with patch.object(time,"sleep"):
            self.job.restore_locked(manual=True)
        self.assertTrue(self.job.has("returned"))

    def test_return_monitoring_only_after_reopen(self):
        self.job.apply()
        old=self.job.p.action
        def observe(row,verb):
            if row["id"]=="item07-monitor-base" and verb=="undo":
                self.assertFalse(self.job.pause.exists())
                self.assertIn(("item02-window-pause","restored"),self.calls)
                self.assertTrue(self.job.has("return-ready"))
            old(row,verb)
        self.job.p.action=observe
        self.job.restore_locked(manual=True)
        self.assertIn(("item07-monitor-base","undo"),self.calls)

    def test_no_retry_on_busy_or_stop(self):
        self.job.apply()
        for message in ("busy","foreign STOP"):
            with patch.object(c.checks,"idle",side_effect=ValueError(message)) as idle, \
                 self.assertRaisesRegex(ValueError,message):
                self.job.read_idle(False,3)
            self.assertEqual(idle.call_count,1)

    def test_both_directions(self):
        self.job.apply()
        self.job.load()
        self.job.p.deadline=time.time()-1
        self.choice["use"]="with-24h"
        self.job.restore_locked(manual=True)
        calls=self.calls
        self.assertLess(calls.index(("item02-window-resume","undo")),calls.index(("nodeb-ep","undo")))
        self.assertLess(calls.index(("nodeb-ep","restored")),calls.index(("mac","return",True)))
        self.assertLess(calls.index(("mac","verify-return",True)),calls.index(("item01-rebind-on-return","undo")))
        self.assertTrue(self.job.get("returned")["compatible"])
        self.assertFalse(self.job.pause.exists())
        n=len(calls)
        self.job.restore_locked(manual=True)
        self.assertEqual(len(calls),n)

    def test_completed_long_job_and_stopped_services_allow_return(self):
        import base64
        from integration.cutover_files import transaction
        work=self.job.root
        p=self.job.p
        long=work/"long"
        runs=long/"runs"
        runs.mkdir(parents=True,mode=0o700)
        issue=long/"issuing.json"
        write(issue,b"old probe")
        write(long/"active.json",encode(dict(schema="agentinfra.long-idle/1",generation=c.checks.GEN)))
        policy=work/"policy.json"
        write(policy,b"old policy")
        program=work/"program"
        write(program,b"old")
        records=[dict(path=str(path),sha=None,pin=None,retain=True,reference=False) for path in (issue,policy)]
        files=[dict(target=str(program),baseline=digest(b"old"),sha256=digest(b"new"),mode="0400")]
        previous=p.files
        p.homes["mac"]=work/"backup"

        def physical(host,op,seal=None,**kw):
            if host!="mac":
                return previous(host,op,seal,**kw)
            return transaction(op,str(p.homes[host]),files,seal,{"0":base64.b64encode(b"new")},
                               until=p.deadline,records=records,**kw)

        p.files=physical
        self.job=c.Cutover(p)
        self.idle["unsent"]=self.new["unsent"]=["old-probe"]
        self.job.apply()
        self.assertEqual(program.read_bytes(),b"new")
        run="test-long-completed"
        folder=runs/run
        folder.mkdir(mode=0o700)
        intent=encode(dict(run=run))
        write(issue,intent,previous=c.state(issue))
        write(folder/"submit-intent.json",intent)
        write(policy,b"other approved entry",previous=c.state(policy))
        terminal=dict(run=run,generation=c.checks.GEN,contract="contract",job="submit#job")
        ad=dict(cirunid=run,globaljobid="submit#job",agentinfracontractsha256="contract",jobstatus=4)
        receipt=dict(terminal,native=ad,result=terminal,terminal_sha256=digest(encode(terminal))[7:],
                     phase="gone",transfer_pending=False,writer_gone=True,restart_blocked=True,loaded_closed=True)
        write(folder/"retired.json",encode(receipt))
        self.assertEqual(c.checks.long_runs(long),{run:receipt["terminal_sha256"]})
        self.idle["unsent"]=self.new["unsent"]=[]
        def idle(p,paused,n,*,require_processes=True):
            self.assertEqual(require_processes,n==2)
            return self.idle if n==2 else dict(self.new,pids={"identity-window":None,"supervisor-retry-02":0})
        c.checks.idle.side_effect=idle
        self.job.load()
        self.job.restore_locked(manual=True)
        self.assertFalse(self.job.pause.exists())
        self.assertEqual(program.read_bytes(),b"old")
        self.assertEqual(policy.read_bytes(),b"other approved entry")
        self.assertEqual(issue.read_bytes(),intent)
        self.assertEqual(len(self.job.get("returned")["warnings"]),3)
        self.assertIn("issuing.json",self.output.getvalue())
        self.assertIn("retired probe",self.output.getvalue())

    def test_busy_no_pause(self):
        self.job.apply()
        c.checks.quiet_extended.side_effect=ValueError("busy")
        with self.assertRaisesRegex(ValueError,"busy"):
            self.job.restore_locked(manual=True)
        self.assertFalse(self.job.pause.exists())
        self.assertFalse(self.job.has("returning"))

    def test_monitor_undo_failure_and_legacy_change_do_not_trap_return(self):
        self.job.apply()
        c.checks.legacy.side_effect=[b"new baseline",c.checks.ProtectedChange("operator update")]
        def fail(row,verb):
            if row["id"].startswith("item07-") and verb=="undo":
                raise ValueError("not running")
        self.job.p.action=fail
        self.job.restore_locked(manual=True)
        self.assertFalse(self.job.pause.exists())
        self.assertEqual((self.job.root/"legacy.before-return").read_bytes(),b"new baseline")
        self.assertEqual(len(self.job.get("returned")["warnings"]),3)

    def test_unresolved_ssh_stops_then_resumes(self):
        self.job.apply()
        previous=self.job.p.action
        def interrupted(row,verb):
            previous(row,verb)
            if (row["id"],verb)==("nodeb-ep","undo"):
                raise subprocess.TimeoutExpired("ep",3)
        self.job.p.action=interrupted
        with self.assertRaises(c.Uncertain):
            self.job.restore_locked(manual=True)
        self.assertTrue(self.job.pause.exists())
        self.assertFalse(any(x[1]=="return" for x in self.calls))
        self.job.p.action=previous
        self.job.restore_locked(manual=True)
        self.assertEqual(self.calls.count(("nodeb-ep","undo")),1)
        self.assertTrue(self.job.has("returned"))

    def test_clean_rebind_timeout_goes_cold(self):
        self.job.apply()
        action=self.job.p.action
        def late(row,verb):
            if row["id"]=="item01-rebind-on-return" and verb=="undo":
                with patch.object(subprocess,"run",return_value=subprocess.CompletedProcess([],4,b"",b"")):
                    c.invoke(["again"],10,what=row["id"]+"."+verb)
            action(row,verb)
        self.job.p.action=late
        with self.assertRaises(c.ColdPending):
            self.job.restore_locked(manual=True)
        self.assertTrue(self.job.pause.exists())
        self.assertFalse(self.job.has("item01-rebind-on-return.restored"))

    def test_return_before_placement_observes_renewal(self):
        self.choice["renew_at"]=time.time()+350
        c.checks.drained.side_effect=ValueError("still advertised")
        with self.assertRaises(c.ColdPending):
            self.job.apply()
        self.assertTrue(self.job.has("files-returned.json"))
        self.assertTrue(self.job.pause.exists())
        self.assertNotIn(("item01-rebind-on-return","undo"),self.calls)
        self.assertFalse(any(call[1] in ("place","return") for call in self.calls))

    def test_registration_cut_to_time_left(self):
        self.job.apply()
        now=time.time()
        self.choice["renew_at"]=now+c.RETURN_MARGIN+12
        def leaving(plan,count,guard,seconds,*a):
            self.assertEqual(seconds,12)
            time.time.return_value+=12
            raise c.checks.NotRegistered("late")
        c.checks.settle_registration.side_effect=leaving
        with self.assertRaises(c.ColdPending):
            self.job.restore_locked(manual=True)
        self.assertTrue(self.job.pause.exists())
        self.assertNotIn(("item01-rebind-on-return","undo"),self.calls)

    def test_cold_handover(self):
        self.job.apply()
        self.choice["renew_at"]=time.time()+360
        with self.assertRaises(c.ColdPending):
            self.job.restore_locked(manual=True)
        receipt=self.job.get("files-returned.json")
        self.assertEqual(set(receipt),{"go","seal","use","at","pause_sha256"})
        self.assertEqual(receipt["pause_sha256"],stamp(self.job.pause))
        self.assertEqual(self.output.getvalue().count("--pause-sha256 "),3)
        self.assertIn("cold-again",self.output.getvalue())
        self.assertNotIn(("item01-rebind-on-return","undo"),self.calls)
        self.assertNotIn(("item02-window-pause","undo"),self.calls)
        self.assertIn(("item02-tls-mac-return","undo"),self.calls)
        c.checks.original_gates.assert_called_once()

    def test_actual_consumers_accept_only_this_pause(self):
        import runpy
        root = self.job.root
        p = self.job.p
        p.admin = root/"supervisor"
        p.admin.mkdir(mode=0o700)
        p.homes["mac"] = root/(".cutover-"+p.args.go)
        p.homes["mac"].mkdir(mode=0o700)
        self.job=c.Cutover(p)
        self.job.apply()
        self.choice.update(renew_at=time.time()+360,expires_at=time.time()+1560)
        with self.assertRaises(c.ColdPending):
            self.job.restore_locked(manual=True)
        code=RUNTIME
        accepts=runpy.run_path(str(code/"identity/bind_release.py"))["returned"]
        accepts_cold=runpy.run_path(str(code/"recovery/cold_renewal.py"))["handed"]
        raw=self.job.pause.read_bytes()
        sha=digest(raw)
        accepts(p,p.args.go,sha)
        with patch.dict(accepts_cold.__globals__,dict(TAKE=sha,SUP=p.admin,RETRY=root)):
            self.assertEqual(accepts_cold(raw),set())
            with self.assertRaises(ValueError):
                accepts_cold(raw+b" ")
        with self.assertRaises(ValueError):
            accepts(p,p.args.go,digest(b"other"))
        self.assertEqual(self.job.pause.read_bytes(),raw)

    def test_unverified_gate_no_cold(self):
        self.job.apply()
        self.choice["renew_at"]=time.time()+320
        c.checks.original_gates.side_effect=ValueError("gate")
        with self.assertRaisesRegex(ValueError,"gate"):
            self.job.restore_locked(manual=True)
        self.assertFalse(self.job.has("files-returned.json"))
        self.assertTrue(self.job.pause.exists())

    def test_short_expiry_no_cold(self):
        write(self.job.pause,self.job.token)
        for gap in (-1,0,299,300,779):
            with self.subTest(gap=gap), self.assertRaisesRegex(ValueError,"13 分钟"):
                self.job.cold(dict(expires_at=time.time()+gap))
        self.assertNotIn("cold-again",self.output.getvalue())
        self.assertTrue(self.job.pause.exists())
        self.assertFalse(self.job.has("files-returned.json"))

    def test_last_cold_handover_second(self):
        self.job.apply()
        self.choice.update(renew_at=time.time()-420,expires_at=time.time()+780)
        with self.assertRaises(c.ColdPending):
            self.job.restore_locked(manual=True)
        self.assertTrue(self.job.has("files-returned.json"))

    def test_foreign_pause(self):
        self.job.apply()
        write(self.job.pause,encode(dict(phase="other")))
        with self.assertRaisesRegex(ValueError,"pause changed"):
            self.job.restore_locked(manual=True)
        self.assertEqual(json.loads(self.job.pause.read_bytes()),dict(phase="other"))

    def test_no_ep_undo_with_unknown_identity(self):
        self.job.apply()
        c.version_for_return.side_effect=ValueError("split")
        with self.assertRaisesRegex(ValueError,"split"):
            self.job.restore_locked(manual=True)
        self.assertNotIn(("nodeb-ep","undo"),self.calls)


class TransferEvidence(unittest.TestCase):
    end = 1798557060  # 2026-12-29 15:11 UTC

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.common = dict(run="transfer-example-01", state="not_started")
        base = dict(self.common, allocation_ref="allocation-A", window_utc=[self.end-360, self.end])
        self.writer = dict(base, checked_at=self.end, commit_not_run=True, attempt_unused=True,
                           ssh_never_opened=True, allocation_revoked=True, will_not_reuse=True)
        self.node = dict(base, checked_at=self.end+1, target_absent=True, unit_absent=True,
                         process_absent=True, cgroup_absent=True, writer_gone=True, ssh_gone=True)

    def original(self, kind, record, fields):
        path = self.root/(kind+".json")
        write(path, encode(record), previous=c.state(path))
        return dict(fields, path=str(path), sha256=stamp(path))

    def proof(self):
        return dict(allocation_ref="allocation-A",
                    transfer=self.original("transfer", self.writer, self.common),
                    node=self.original("node", self.node, self.common))

    def check(self, doc, elapsed=60):
        with patch.object(time, "time", return_value=self.end+elapsed):
            c.checks.transfer_evidence(doc)

    def test_unused_allocation_expires_even_after_precheck(self):
        doc = self.proof()
        self.check(doc, 3600)
        with self.assertRaisesRegex(ValueError, "stale"):
            self.check(doc, 3601)
        self.writer["checked_at"] = self.node["checked_at"] = self.end+3601
        self.check(self.proof(), 3601)

    def test_both_observations_must_be_timely_and_ordered(self):
        for first, second in ((-1, 1), (-2, -1), (2, 1), (0, 61), (61, 62)):
            with self.subTest(first=first, second=second), self.assertRaises(ValueError):
                self.writer["checked_at"], self.node["checked_at"] = self.end+first, self.end+second
                self.check(self.proof())

    def test_started_consumed_uncertain_or_not_revoked(self):
        for record in (self.writer, self.node):
            for key in [k for k, v in record.items() if v is True]:
                for bad in (False, None, 1):
                    with self.subTest(key=key, bad=bad), patch.dict(record, {key:bad}), self.assertRaises(ValueError):
                        self.check(self.proof())
                with self.subTest(missing=key), patch.dict(record), self.assertRaises(ValueError):
                    del record[key]
                    self.check(self.proof())

    def test_one_sided_or_different_allocation(self):
        for record in (self.writer, self.node):
            for change in (dict(state="started"), dict(allocation_ref="other"), dict(run="other"),
                           dict(window_utc=[self.end-360, self.end+1]), dict(finished_epoch=self.end)):
                with self.subTest(change=change), patch.dict(record, change), self.assertRaises(ValueError):
                    self.check(self.proof())
        doc = self.proof()
        for ref in ("", " ", "other", None):
            with self.subTest(ref=ref), patch.dict(doc, allocation_ref=ref), self.assertRaises(ValueError):
                self.check(doc)
        with patch.dict(doc, node=doc["transfer"]), self.assertRaises(ValueError):
            self.check(doc)
        with patch.dict(doc["node"], state="published"), self.assertRaises(ValueError):
            self.check(doc)

    def test_missing_or_changed_original(self):
        for kind in ("transfer", "node"):
            doc = self.proof()
            with patch.dict(doc), self.assertRaises(ValueError):
                del doc[kind]
                self.check(doc)
            with patch.dict(doc[kind], sha256=digest(b"other")), self.assertRaises(ValueError):
                self.check(doc)
            with patch.dict(doc[kind], path=str(self.root/"absent")), self.assertRaises(ValueError):
                self.check(doc)

    def test_contradictory_original_with_valid_digest(self):
        doc = self.proof()
        path = Path(doc["transfer"]["path"])
        raw = b'{"attempt_unused":false,' + path.read_bytes()[1:]
        write(path, raw, previous=c.state(path))
        doc["transfer"]["sha256"] = stamp(path)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check(doc)

    def test_published_still_requires_full_return(self):
        writer = dict(run=self.common["run"], state="published", finished_epoch=self.end)
        result = dict(run=writer["run"], after=self.end, count=9, bytes=203438685,
                      writer_gone=True, ssh_gone=True, retention=True, modes_verified=True)
        doc = dict(transfer=self.original("transfer", writer, writer),
                   node=self.original("node", result, result))
        node = doc["node"]
        self.check(doc)
        for change in (dict(writer_gone=False), dict(ssh_gone=False), dict(retention=False),
                       dict(modes_verified=False), dict(count=8), dict(bytes=0), dict(after=self.end-1),
                       dict(state="not_started")):
            with self.subTest(change=change), patch.dict(node, change), self.assertRaises(ValueError):
                self.check(doc)

class Collector(unittest.TestCase):
    def test_empty_native_only_on_success(self):
        sup=Mock()
        sup.queue.return_value=[]
        sup.pending.return_value=None
        sup.native.return_value=b""
        with patch.dict(sys.modules,supervisor=SimpleNamespace(Supervisor=lambda path:sup)),patch.object(sys,"path",list(sys.path)):
            self.assertEqual(c.checks.collector("/test"),[])
            sup.native.side_effect=subprocess.CalledProcessError(1,["condor_status"],output=b"")
            with self.assertRaises(subprocess.CalledProcessError):
                c.checks.collector("/test")

    def test_proc_restarts_whole_snapshot(self):
        import os
        sup=Mock()
        sup.queue.return_value=[]
        sup.pending.return_value=None
        sup.admission_open.return_value=False
        sup.p={"submit_container_id":"submit"}
        sup.submit_exec=["submit"]
        sup.native.return_value=b""
        def probe(argv,**kw):
            with patch.object(os,"listdir",side_effect=[["1","42"],["1","42"],["1",str(os.getpid())]]) as scan, \
                 patch("builtins.open",side_effect=[io.BytesIO(b"init"),FileNotFoundError(),io.BytesIO(b"init"),ProcessLookupError(),
                                                     io.BytesIO(b"init"),io.BytesIO(b"python")]):
                exec(argv[-1],{})
                self.assertEqual(scan.call_count,3)
            with patch.object(os,"listdir",return_value=["1",str(os.getpid())]), \
                 patch("builtins.open",side_effect=FileNotFoundError),self.assertRaises((SystemExit,FileNotFoundError)):
                exec(argv[-1],{})
            with patch.object(os,"listdir",return_value=["1",str(os.getpid())]), \
                 patch("builtins.open",side_effect=[io.BytesIO(b"init"),io.BytesIO(b"condor_shadow")]), \
                 self.assertRaises(SystemExit):
                exec(argv[-1],{})
        modules=dict(supervisor=SimpleNamespace(Supervisor=lambda p:sup,NativeFailure=RuntimeError,NativeReadTimeout=TimeoutError),long_carry=SimpleNamespace(station=Mock()))
        with patch.dict(sys.modules,modules),patch.object(sys,"path",list(sys.path)), \
             patch.object(subprocess,"check_output",return_value=b"text"),patch.object(subprocess,"run",side_effect=probe):
            self.assertEqual(c.checks.native("/test",True,slots=3),{"waiting":True})

    def test_station_queries_retry_only_transient_errors(self):
        class Failure(ValueError): pass
        class Timeout(ValueError): pass
        sup=Mock()
        sup.queue.return_value=[]
        sup.pending.return_value=None
        sup.admission_open.return_value=False
        sup.p={"submit_container_id":"submit","sites":{"nodeb":dict(daemon_start=10,address="addr")}}
        sup.submit_exec=["submit"]
        sup.native.return_value=encode([dict(Name=f"slot{i}@node-b-host",State="Unclaimed",Activity="Idle",
                                             DaemonStartTime=10,MyAddress="addr",LastHeardFrom=int(time.time()))
                                        for i in (1,2,3)])
        sup.station.return_value=dict(state="Unclaimed",activity="Idle",admission_open=False)
        def check_long(sup,states):
            if ("Unclaimed","Benchmarking") not in states:
                raise ValueError("long busy")
        long=Mock()
        modules=dict(supervisor=SimpleNamespace(Supervisor=lambda p:sup,NativeFailure=Failure,NativeReadTimeout=Timeout),
                     long_carry=SimpleNamespace(station=long))
        def observe():
            return c.checks.native("/test",True,slots=3)
        with patch.dict(sys.modules,modules),patch.object(sys,"path",list(sys.path)),              patch.object(subprocess,"check_output",return_value=b"text"),patch.object(subprocess,"run"):
            for probe in (sup.schedd,sup.station,sup.native,sup.queue,long):
                for error in (Failure(),Timeout(),json.JSONDecodeError("empty","",0)):
                    probe.side_effect=error
                    self.assertEqual(observe(),{"waiting":True})
                probe.side_effect=ValueError("binding")
                with self.assertRaisesRegex(ValueError,"binding"):
                    observe()
                probe.side_effect=None
            long.side_effect=check_long
            self.assertEqual(observe(),{"waiting":True})
            long.side_effect=None
            with patch.dict(sup.station.return_value,state="Owner"):
                self.assertEqual(observe(),{"waiting":True})
            with patch.dict(sup.station.return_value,state="Matched"), self.assertRaisesRegex(ValueError,"Matched.*Idle"):
                observe()
            with patch.dict(sup.p["sites"]["nodeb"],daemon_start=11):
                self.assertEqual(observe(),{"waiting":True})
            self.assertIn("sites",observe())

    def test_health_one_budget(self):
        p=SimpleNamespace(remaining=lambda n:n,source=SimpleNamespace(target={"health":"/test"}))
        values=dict.fromkeys("controller intake scheduler akmatori alertmanager mac nodeb".split(),True)
        good=encode(dict(at=100,checks=values))
        attempts=[ValueError("exit 1"),b"",subprocess.TimeoutExpired("check",50),good]
        def sample(argv,timeout,what):
            self.assertLessEqual(timeout,min(50,130-now.return_value))
            now.return_value+=min(timeout,25)
            answer=attempts.pop(0)
            if isinstance(answer,Exception):
                raise answer
            return answer
        def advance(seconds):
            now.return_value+=seconds
        with patch.object(time,"monotonic",return_value=0) as now,patch.object(time,"sleep",side_effect=advance), \
             patch.object(c.checks,"invoke",side_effect=sample):
            self.assertEqual(c.checks.health(p,90)["checks"],values)
            now.return_value=0
            attempts[:]=[b""]*10
            with self.assertRaisesRegex(ValueError,"seven live checks"):
                c.checks.health(p,90)
            self.assertEqual(now(),130)

    def test_nodeb_incomplete_new_station(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/"eval-long/runs").mkdir(parents=True)
            for name,key in (("nodeb/profile.json","ep_id"),("a2-owner-code/site-binding.json","nodeb_ep"),
                             ("eval-long/authority/site-binding.json","nodeb_ep")):
                path=root/name
                path.parent.mkdir(parents=True)
                path.write_bytes(encode({key:"c"*64}))
            for raw in (b"",b"{}",b'{"slot":null}'):
                with self.subTest(raw=raw),patch.object(subprocess,"check_output",return_value=raw):
                    self.assertEqual(c.checks.remote_station(root,{},3),{"waiting":True})

    def test_collector_busy_no_retry(self):
        plan=SimpleNamespace(admin=Path("/test"),roots={"mac":Path("/test")},deadline=None,remaining=lambda n:n)
        with patch.object(c.checks,"invoke",return_value=b'{"busy":true}'),patch.object(time,"sleep") as sleep:
            with self.assertRaisesRegex(ValueError,"work present"):
                real_settle(plan,0,lambda:None)
            sleep.assert_not_called()

    def test_collector_retry_then_confirm_zero(self):
        plan=SimpleNamespace(admin=Path("/test"),roots={"mac":Path("/test")},deadline=None,remaining=lambda n:n)
        with patch.object(c.checks,"invoke",side_effect=[ValueError("exit 1"),subprocess.TimeoutExpired("q",2),b"[]"]) as read, \
             patch.object(time,"sleep") as sleep:
            real_settle(plan,0,lambda:None)
            self.assertEqual(read.call_count,3)
            self.assertEqual(sleep.call_count,2)

    def test_only_frozen_original_pair_can_survive_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            (root/"nodeb").mkdir()
            (root/"index.json").touch()
            ep="b"*64
            (root/"nodeb/profile.json").write_bytes(encode(dict(ep_id=ep)))
            pin=dict(address="addr",daemon_start=10)
            write(root/"before.json",encode(dict(idle=dict(nodeb=dict(ep=ep),mac=dict(sites=dict(nodeb=pin))))))
            plan=SimpleNamespace(admin=root,roots=dict(mac=root,nodeb=root),homes=dict(mac=root,nodeb=root),
                                 deadline=None,values={},remaining=lambda n:n)
            pair=[dict(machine="node-b-host",name=f"slot{i}@node-b-host",myaddress="addr",
                       authenticatedidentity="ep-node-b@compute.internal",agentinfrageneration=c.checks.GEN,
                       daemonstarttime=10,lastheardfrom=30,state="Unclaimed",activity="Idle") for i in (1,2)]
            def stopped(values,source,args,*a):
                ns={}
                exec(source,ns)
                return ns["main"](**args)
            state=dict(Running=False,Status="exited",Pid=0,FinishedAt="finished")
            def run(first,second,finished="finished",later=()):
                def inspect(argv,**kw):
                    self.assertEqual(argv[-1],ep)
                    return encode([dict(Id=ep,State=state)])
                def five(seconds):
                    self.assertIn(seconds,(1,5))
                    state["FinishedAt"]=finished
                state["FinishedAt"]="finished"
                with patch.object(c.checks,"invoke",side_effect=[encode(first),encode(second),*map(encode,later)]),                      patch.object(c.checks,"remote",side_effect=stopped),patch.object(time,"sleep",side_effect=five),                      patch.object(subprocess,"check_output",side_effect=inspect):
                    real_settle(plan,0,lambda:None)
            for change in (dict(state="Claimed"),dict(myaddress="new"),
                           dict(daemonstarttime=11),dict(name="slot3@node-b-host"),
                           dict(authenticatedidentity="other"),dict(agentinfrageneration="other")):
                with self.subTest(change=change),self.assertRaises(ValueError):
                    run(pair,[pair[0],dict(pair[1],**change)])
            with self.assertRaises(ValueError):
                run(pair,pair,"changed")
            with self.assertRaises(ValueError):
                run(pair,{"busy":True})
            with self.assertRaises(ValueError):
                run([*pair,dict(pair[0],name="slot3@node-b-host")],pair)
            updated=[dict(pair[0],lastheardfrom=31)]
            run(pair,pair[:1],later=(pair[:1],updated,[dict(pair[0],state="Owner")],updated,updated))
            proof=json.loads((root/"stopped-ads.json").read_bytes())
            self.assertEqual(proof["before"],updated)
            self.assertEqual(proof["after"],updated)
            (root/"stopped-ads.json").unlink()
            run(pair,pair[::-1])
            proof=json.loads((root/"stopped-ads.json").read_bytes())
            self.assertEqual((proof["before"],proof["after"],proof["ep"]),(pair,pair[::-1],ep))

    def test_ssh_failure_during_idle_is_not_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            (root/"runtime-owners").mkdir(mode=0o700)
            plan=SimpleNamespace(admin=root,roots=dict(nodeb=root),values={},remaining=lambda n:n)
            good=encode(dict(hold=c.checks.HOLD,gate=c.checks.GATE))
            with patch.object(c.checks,"long_runs",return_value={}),patch.object(c.checks,"invoke",return_value=good),                  patch.object(c.checks,"remote") as query:
                for error in (c.checks.SSHUnavailable("exit 255"),subprocess.TimeoutExpired("ssh",3)):
                    query.side_effect=error
                    with self.assertRaises(c.checks.NotRegistered):
                        real_idle(plan,True,2)
                query.side_effect=ValueError("binding changed")
                with self.assertRaisesRegex(ValueError,"binding changed"):
                    real_idle(plan,True,2)

    def test_registration_must_replace_previous_epoch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            pin=dict(address="addr",daemon_start=10)
            before=dict(idle=dict(mac=dict(sites=dict(nodeb=pin))))
            write(root/"before.json",encode(before))
            plan=SimpleNamespace(admin=root,roots=dict(mac=root),homes=dict(mac=root),
                                 deadline=None,remaining=lambda n:n)
            now=int(time.time())
            rows=[dict(machine="node-b-host",name=f"slot{i}@node-b-host",myaddress="addr",
                       authenticatedidentity="ep-node-b@compute.internal",agentinfrageneration=c.checks.GEN,
                       daemonstarttime=10,lastheardfrom=now,state="Unclaimed",activity="Idle") for i in (1,2,3)]
            fresh=[dict(r,daemonstarttime=11) for r in rows]
            with patch.object(c.checks,"invoke",side_effect=map(encode,[rows,[rows[0],*fresh[1:]],fresh])),                  patch.object(time,"sleep") as sleep:
                real_settle(plan,3,lambda:None)
                self.assertEqual(sleep.call_count,2)
                self.assertEqual(c.checks.read(root/"new-ep.json")["daemon_start"],11)

    def test_only_forward_drain_waits_for_zero_ads(self):
        verify=["python","-IBS","control","stopped"]
        p=SimpleNamespace(steps=[dict(phase="stop",id="item02-tls-nodeb-return",verify=verify)],
                          remaining=lambda sec:sec,action=Mock(),values={},roots={"nodeb":"/test"})
        with patch.object(c.checks,"remote",return_value=True),patch.object(c.checks,"invoke"), \
             patch.object(c.checks,"settle_registration") as registration:
            real_drained(p,lambda:None)
            self.assertEqual(registration.call_args.args[1],0)
            registration.reset_mock()
            real_drained(p,lambda:None,True)
            registration.assert_not_called()
            self.assertEqual(p.action.call_count,2)

    def test_stale_extra_slot_must_disappear(self):
        now=int(time.time())
        host="node-b-host"
        def row(n):
            return dict(name="slot%d@"%n+host,machine=host,authenticatedidentity="ep-node-b@compute.internal",
                        agentinfrageneration=c.checks.GEN,state="Unclaimed",activity="Idle",lastheardfrom=now,
                        daemonstarttime=now-5,myaddress="station")
        ads=[row(i) for i in (1,2,3)]
        for count,rows in ((0,ads),(2,ads),(3,ads[:2]),(2,[ads[0]]*2)):
            with self.assertRaises(c.checks.NotRegistered):
                c.checks.registered(rows,count,now)
        c.checks.registered([],0,now)
        c.checks.registered(ads[:2],2,now)
        c.checks.registered(ads,3,now)
        for n in (2,3):
            with self.assertRaises(c.checks.NotRegistered):
                c.checks.registered(ads[:n],n,now,after=now-5)
            c.checks.registered(ads[:n],n,now,after=now-6)
        for state,activity in (("Owner","Idle"),("Unclaimed","Benchmarking")):
            with patch.dict(ads[0],state=state,activity=activity):
                with self.assertRaises(c.checks.NotRegistered):
                    c.checks.registered(ads,3,now)
                for busy in ("Claimed","Matched","Preempting","Drained","Backfill"):
                    with patch.dict(ads[1],state=busy,activity="Busy"), self.assertRaisesRegex(ValueError,busy+".*Busy"):
                        c.checks.registered(ads,3,now)
        with patch.dict(ads[2],state="Claimed"), self.assertRaisesRegex(ValueError,"busy"):
            c.checks.registered(ads,2,now)

"""Single-tag, two-host maintenance window. See docs/whole-cutover.md before opening a window."""
import argparse
from contextlib import contextmanager
import copy
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from . import cutover_checks as checks, resident, sites
from .render import Refuse
from .cutover_files import digest, encode, private, require, stamp, state, sync, write
from .cutover_plan import Plan, RebindClosed, invoke, ssh, wait_pending

RETURN_MARGIN = 480
COLD_MARGIN = 13*60  # Supervisor expires 10 minutes before the identity, needs 3 minutes to start.


# Seconds since the start, and seconds before the next renewal, whichever comes first. The start of binding, its end, the end of all.
STAGES = dict(enter=(22*60,17*60), bound=(32*60,7*60), finish=(37*60,2*60))
LEAST = 32*60  # 15 minutes until the binding begins and the 17 before the renewal.
RETURN_HOUR = 3600  # A batch that lives long enough also leaves the time for a return before its first renewal.
ANCHOR = 300  # The renewal program does not start this close before an attempt (carry_hooks.anchor_time).


def timetable(epoch, now):
    """All limits follow from when this very batch is renewed next, however long it lives."""
    require(epoch["at"] <= now < epoch["end"],"batch not in force")
    due = checks.next_attempt(epoch,now)
    least = STAGES["finish"][0]+RETURN_HOUR if epoch["long"] else LEAST
    require(due-now >= least,"%d s to the next renewal, need %d" % (due-now,least))
    return dict(start=int(now),due=due,**{name:int(min(now+work,due-before)) for name,(work,before) in STAGES.items()})

# Rollback reverses the stages, but the EP must always leave while both TLS paths are up.
def transport_steps(stop):
    local, peer = sites.current.hosts
    if stop:
        return (f"item02-tls-{peer}-return", f"item02-tls-{local}-return", "item03-ep-pause",
                f"item02-broker-{peer}-return", f"item02-broker-{local}-return")
    return (f"{peer}-ep", f"item02-broker-{peer}-refresh", f"item02-broker-{local}-refresh",
            f"item02-tls-{local}-refresh", f"item02-tls-{peer}-refresh")


GO = re.compile("msg_[a-f0-9]{12}")


class ColdPending(RuntimeError):
    """Files were returned, the original pause still belongs to this transaction."""


class Uncertain(RuntimeError):
    """A remote write or an interrupted action has not yet been reconciled."""


def version_for_return(plan):
    decision = json.loads(plan.way("which"))
    epoch = checks.batch(plan)
    life = decision["expires_at"]-decision["issued_at"]
    wanted = "with-24h" if life > 3600 else "original"
    require(decision["batch"] == epoch["name"] and decision["life"] == life and
            wanted == decision["use"] and (life>3600) == epoch["long"], "identity evidence differs")
    return decision


def verify_tree(plan, returning=False, compatible=False, monitor=False):
    against = "baseline" if returning else "release"
    if not compatible and not monitor:
        plan.resident(against)
        return
    # Use the same checker, with only the independently sealed exceptions as expectations.
    expected = copy.deepcopy(plan.source)
    if returning:
        expected.moves = {}
    changed = {}
    for host in sites.current.hosts:
        for item in plan.rows[host]:
            key = item["place"]+"/"+item["path"]
            if compatible and "alternate" in item:
                changed[key] = item["alternate"]["sha256"]
            elif monitor and item.get("monitor"):
                changed[key] = item["baseline"]
    if compatible:
        changed["guest/broker-code/broker.py"] = changed["renewal/short-brokers/mac/broker.py"]
    for row in expected.rows+expected.removed+expected.looked:
        key = row["place"]+"/"+row["path"]
        if key in changed:
            row["baseline" if returning else "sha256"] = changed.pop(key)
    require(not changed,"unrecognised exception "+str(sorted(changed)))
    found, total = resident.check(expected, against, [sites.current.local,"colima",sites.current.remote])
    require(total and not any(found[k] for k in ("读不到","不同","缺少","多出")), "adjusted readback failed")


def inspect_live(plan, preview=False):
    require(not os.path.lexists(plan.destination.parent), "new controller destination exists")
    require(not os.path.lexists(plan.admin/"ROTATION-PAUSE"), "already paused")
    clock=checks.clock_check(plan)
    evidence = checks.evidence(plan,preview)
    plan.resident("baseline")
    legacy = checks.legacy(plan)
    idle = checks.idle(plan,False,2)
    ep = next(r for r in plan.steps if r["id"]=="item03-ep-pause")
    invoke(ssh(plan.values,ep["before"]),plan.remaining(60),
           sites.current.place_source(plan.values).encode(),"remote original EP")
    epoch = idle["epoch"]
    require(evidence["ssh_until"] >= time.time()+3600, "remote login too short")
    if not preview:
        checks.available(plan,epoch,1000)
        timetable(epoch,time.time())
        require(evidence["batch"]==epoch["name"],"not the named active batch")
    invoke(["/usr/bin/python3","-IBS",str(sites.current.program("dev-slot/place_runner.py")),"source"],
           plan.remaining(20),what="dedicated Runner candidate")
    from .cutover_records import inventory
    plan.records = {h:inventory(plan,h,epoch["name"],idle["unsent"]) for h in sites.current.hosts}
    health = checks.health(plan,epoch["at"])
    preview = {host:plan.files(host,"inspect") for host in sites.current.hosts}
    return legacy, dict(idle=idle, health=health, clock=clock, preview=preview, evidence=evidence["checked"],
                        proof=plan.args.proof_sha)


class Cutover:
    def __init__(self, plan):
        self.p = plan
        self.pause = plan.admin/"ROTATION-PAUSE"
        self.root = plan.homes[sites.current.local]
        self.token = encode(dict(phase="whole-install",go=plan.args.go,seal=plan.seal))
        self.seals = {}
        self.returning = False
        self.warnings = []
        self.limited = False

    def has(self, name):
        return os.path.lexists(self.root/name)

    def get(self, name):
        raw = (self.root/name).read_bytes()
        require(stamp(self.root/name)==digest(raw), "journal integrity "+name)
        return json.loads(raw)

    def mark(self, name, **fields):
        if not self.has(name):
            write(self.root/name, encode(dict(at=int(time.time()), **fields)))
        else:
            require(all(self.get(name)[k]==v for k,v in fields.items()), "different journal "+name)

    def guarded(self):
        require(stamp(self.pause)==digest(self.token),"pause changed")
        if self.returning and not self.limited and self.p.deadline is not None and time.time() >= self.p.deadline:
            self.warn("restore","one hour exceeded, continuing recovery")
            self.p.deadline = time.time()+3600
        require(self.p.remaining(1)>0,"cutover deadline")
        if not self.returning:
            require(not os.path.lexists(self.p.admin/"STOP"),"operator STOP")

    @contextmanager
    def limit(self,seconds):
        saved,limited=self.p.deadline,self.limited
        self.limited=True
        self.p.deadline=time.time()+self.p.remaining(seconds)
        try:
            yield
        finally:
            self.p.deadline,self.limited=saved,limited

    def release(self):
        self.guarded()
        self.pause.unlink()
        sync(self.pause.parent)

    def backup(self):
        legacy, before = inspect_live(self.p)
        self.seals = {h:self.p.files(h,"backup")["seal"] for h in sites.current.hosts}
        gates = checks.fixed_gates(self.p)
        for name,raw in gates.items():
            write(self.root/name,raw)
            require(stamp(self.root/name)==digest(raw),"gate backup differs")
        write(self.root/"legacy.before", legacy)
        write(self.root/"before.json",encode(before))
        for h in sites.current.hosts:
            self.p.files(h,"verify-backup",self.seals[h])
        self.mark("backed", seal=self.p.seal, commit=self.p.commit, go=self.p.args.go,
                  legacy=digest(legacy), snapshot=digest(encode(before)), indexes=self.seals,
                  gates={name:digest(raw) for name,raw in gates.items()})
        print("backup",json.dumps(self.seals),flush=True)

    def load(self, hosts=None):
        hosts = hosts or sites.current.hosts
        private(self.root)
        record = self.get("backed")
        require(record["seal"]==self.p.seal and record["commit"]==self.p.commit and
                record["go"]==self.p.args.go and record["legacy"]==stamp(self.root/"legacy.before")
                and record["snapshot"]==stamp(self.root/"before.json"), "backup belongs to a different window")
        require(record["gates"]=={n:stamp(self.root/n) for n in ("submit.hold","mac.99")},"gate backup changed")
        self.seals = record["indexes"]
        for host in hosts:
            self.p.files(host,"verify-backup",self.seals[host])

    @contextmanager
    def exclusive(self):
        with (self.root/"backed").open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def call(self, row, verb):
        if row["id"]=="item07-monitor-base" and verb in ("undo","restored") and not self.pause.exists():
            require(self.has("return-ready") or self.has("release-ready"),"unexpected unpaused repair")
        else:
            self.guarded()
        try:
            warning = self.p.action(row,verb)
            if warning and self.returning and row["id"]==f"item09-{sites.current.remote}-units":
                self.warn(row["id"],"check shared Docker identity with Home")
        except (subprocess.TimeoutExpired,KeyboardInterrupt) as e:
            if (row["phase"]=="stop" or verb in ("before","verify")) and not self.returning and isinstance(e,subprocess.TimeoutExpired):
                raise ValueError(row["id"]+" stop budget exhausted") from e
            raise Uncertain(row["id"]+" "+verb+" timed out, reconcile before continuing") from e

    def step(self, row):
        name = row["id"]
        if name == "item01-bind":
            checks.settle_registration(self.p,3,self.guarded)
            require(time.time()<self.timing["enter"],"missed binding deadline")
            self.p.deadline = self.timing["bound"]
        start = time.monotonic()
        self.call(row,"before")
        self.mark(name+".attempt")
        self.call(row,"apply")
        self.call(row,"verify")
        self.mark(name+".ok",elapsed=round(time.monotonic()-start,3))
        if name == "item01-bind":
            require(time.time()<self.timing["bound"],"binding over time")
            self.p.deadline = self.timing["finish"]

    def undo(self, row):
        name = row["id"]
        if not self.has(name+".attempt") or self.has(name+".restored"):
            return
        recovering = self.has(name+".undo") or not self.has(name+".ok")
        if recovering and name not in (*transport_steps(True),"item01-rebind-on-return"):
            # On retry observe first. Do not run a second EP swap while SSH is ambiguous.
            try:
                self.call(row,"restored")
            except ValueError:
                if row["host"]==sites.current.remote:
                    self.p.files(sites.current.remote,"verify-backup",self.seals[sites.current.remote])
            else:
                self.mark(name+".restored")
                return
        self.mark(name+".undo")
        self.call(row,"undo")
        self.call(row,"restored")
        self.mark(name+".restored")

    def version(self):
        """Which bytes a return puts back. The second image only teaches the old programs a one-day batch. Programs that already ran
        with one before this installation go back as they were."""
        decision = version_for_return(self.p)
        if self.get("before.json")["idle"]["epoch"]["long"]:
            decision = dict(decision,use="original")
        return decision

    def between_attempts(self):
        """The renewal program refuses to start next to an attempt, and that refusal would end it for good. Missed attempts cost nothing
        as long as another one comes, so wait for the gap. Before the last one there is nothing to wait for."""
        while True:
            epoch, now = checks.batch(self.p), time.time()
            due = checks.next_attempt(epoch,now)
            if due == epoch["renew"] or due-now > ANCHOR+30:
                return
            self.guarded()
            time.sleep(min(10,self.p.remaining(10)))

    def rewind(self,stop,only_monitor=False,selection=None):
        wait_pending(self.p)
        rows=[r for r in reversed(self.p.steps) if (r["phase"]=="stop")==stop]
        sequence=transport_steps(stop)
        by_id={r["id"]:r for r in rows}
        transport=iter(by_id[name] for name in sequence if name in by_id)
        for row in rows:
            if row["id"] in sequence:
                row=next(transport)
            name=row["id"]
            if only_monitor and not name.startswith("item07-"):
                continue
            if name=="item07-monitor-base" and not only_monitor:
                continue  # Restore the monitoring mounts after reopening business admission.
            if name=="item01-rebind-on-return" and self.has(name+".attempt") and not self.has(name+".restored"):
                cutoff=selection["renew_at"]-RETURN_MARGIN
                seconds=min(90,cutoff-time.time())
                if seconds<=0:
                    return True
                try:
                    checks.settle_registration(self.p,2,self.guarded,seconds,
                                               self.get("before.json")["idle"][sites.current.remote]["ep"])
                except (checks.NotRegistered,subprocess.TimeoutExpired):
                    if time.time()<cutoff:
                        raise
                    return True
                if time.time()>=cutoff:
                    return True
            if name=="item02-window-pause" and self.has(name+".attempt") and not self.has(name+".restored"):
                self.between_attempts()
            try:
                self.undo(row)
            except RebindClosed:
                return True
            except (ValueError,Uncertain,subprocess.SubprocessError,OSError) as error:
                if not name.startswith("item07-"):
                    raise
                self.warn(name,type(error).__name__)
        return False

    def stop_before_place(self):
        # Pin the original mounts while the old controllers still run.
        rows=[r for r in self.p.steps if r["phase"]=="stop"]
        for row in rows:
            if row["id"]=="item07-monitor-base":
                with self.limit(min(600,self.p.remaining(1200)-600)):
                    self.step(row)
        with self.limit(300):
            for row in rows:
                if row["id"]!="item07-monitor-base":
                    self.step(row)
            checks.drained(self.p,self.guarded)
            self.guarded()
            self.mark("old-down")

    def return_mounts(self):
        if self.has("item07-monitor-base.attempt") and not self.has("item07-monitor-base.restored"):
            with self.limit(600):
                self.rewind(True,True)

    def read_idle(self,paused,slots):
        return checks.wait_read(self.p,90,self.guarded if paused else lambda:None,
                                lambda: checks.idle(self.p,paused,slots))

    def warn(self, subject, reason):
        text = subject+" "+reason
        self.warnings.append(text)
        self.mark("warning-"+str(time.time_ns()),message=text)
        print("ALERT",text,"notify Home",file=sys.stderr,flush=True)

    def monitor_return(self, failed):
        print("ALERT item07",failed,"notify Home now",file=sys.stderr,flush=True)
        self.mark("monitor-failure",step=failed)
        self.warn(failed,"return monitoring files only")
        self.rewind(False, True)
        self.p.files(sites.current.local,"return",self.seals[sites.current.local],local_only=True)
        self.p.files(sites.current.local,"verify-return",self.seals[sites.current.local],local_only=True)
        self.mark("monitor-returned")

    def phase(self, phase):
        for row in self.p.steps:
            if row["phase"] != phase:
                continue
            monitoring = row["id"].startswith("item07-")
            if monitoring and self.has("monitor-returned"):
                continue
            try:
                if monitoring:
                    # Preserve two minutes for the final checks. Never spend the bind allowance here.
                    require(self.p.remaining(900)>125,"monitor time exhausted")
                    with self.limit(min(row.get("timeout",600),self.p.remaining(900)-120)):
                        self.step(row)
                else:
                    self.step(row)
            except (ValueError,Uncertain):
                if not monitoring or phase=="stop":
                    raise
                self.monitor_return(row["id"])

    def publish(self):
        p = self.p
        for h in sites.current.hosts:
            self.guarded()
            self.mark(h+".placing")
            p.files(h,"place",self.seals[h])
            p.files(h,"verify-release",self.seals[h])
            self.mark(h+".placed")
        self.mark("published")

    def compare(self, name):
        prior = self.root/("legacy.before-return" if self.returning else "legacy.before")
        expected = prior.read_bytes() if prior.exists() else None
        try:
            raw = checks.legacy(self.p,expected)
        except checks.ProtectedChange as error:
            if not self.returning:
                raise
            self.warn("legacy",str(error))
            return
        if not self.has(name):
            write(self.root/name,raw)

    def final(self, returning, compatible=False):
        p = self.p
        monitor = self.has("monitor-returned") and not returning
        verify_tree(p,returning,compatible,monitor)
        observation = self.read_idle(True,2 if returning else 3)
        first = self.get("before.json")["idle"]
        require(first[sites.current.local]["submit"] == observation[sites.current.local]["submit"], "Submit changed")
        require((first[sites.current.remote]["ep"] == observation[sites.current.remote]["ep"]) == returning,"wrong EP")
        if set(first["unsent"])-set(observation["unsent"]):
            require(returning,"missing prior intent")
            self.warn("retired probe","original intent no longer outstanding")
        self.compare("legacy.return" if returning else "legacy.after")
        self.mark("return-ready" if returning else "release-ready")
        with checks.locks(p,queue=True):
            self.release()
        at = int(time.time())
        healthy = checks.health(p,at)
        if returning or monitor:
            p.deadline=None
            self.return_mounts()
        self.mark("returned" if returning else "installed", checks=healthy, current=observation,
                  compatible=compatible, monitor_reverted=monitor,warnings=self.warnings)

    def apply(self):
        p = self.p
        with checks.locks(p,queue=False):
            with checks.locks(p,queue=True):
                self.backup()
            with self.exclusive():
                before = self.get("before.json")["idle"]
                self.timing = timetable(before["epoch"],time.time())
                p.deadline = self.timing["enter"]
                self.compare("legacy.locked")
                with checks.locks(p,queue=True):
                    checks.available(p,before["epoch"],1000)
                    require(not os.path.lexists(p.destination.parent),"controller tree appeared")
                    timetable(before["epoch"],time.time())
                    self.mark("pausing",timing=self.timing)
                    write(self.pause,self.token)
                try:
                    with checks.locks(p,queue=True):
                        current = checks.idle(p,True,2)
                        require(before==current,"cold state changed")
                        checks.available(p,current["epoch"],1000)
                        self.stop_before_place()
                        self.publish()
                    # Restarted services must acquire queue-mutation.lock for their own checks.
                    self.phase("switch")
                    verify_tree(p, monitor=self.has("monitor-returned"))
                    self.phase("start")
                    self.final(False)
                except (checks.ProtectedChange,Uncertain):
                    raise
                except (Exception, KeyboardInterrupt):
                    print("cutover incomplete, checking automatic return",file=sys.stderr)
                    self.restore_locked()
                    raise

    def cold(self, selected):
        self.guarded()
        require(selected["expires_at"]-time.time()>=COLD_MARGIN,"凭据不足 13 分钟，现场保持关着，找管家")
        first = self.get("before.json")["idle"]
        checks.original_gates(self.p,first[sites.current.local]["submit"])
        self.guarded()
        sha = stamp(self.pause)
        go = self.p.args.go
        require(selected["expires_at"]-time.time()>=COLD_MARGIN,"凭据不足 13 分钟，现场保持关着，找管家")
        self.mark("files-returned.json",go=go,seal=self.p.seal,use=selected["use"],pause_sha256=sha)
        print("文件已退回，等冷启动。保留暂停",sha,file=sys.stderr)
        base = f"/usr/bin/python3 -IBS {sites.current.runtime}/"
        bind = base+"identity/bind_release.py cold-again --go "+go
        cold = base+"recovery/cold_renewal.py "
        flag = " --pause-sha256 "+sha
        print(bind+flag,file=sys.stderr)
        print(cold+"check"+flag+" && "+cold+'run --go "${COLD_GO:?}"'+flag,file=sys.stderr)
        raise ColdPending("上条退出 0 才能用新行令 COLD_GO 执行下一条，非零停报")

    def restore_locked(self, manual=False):
        p = self.p
        self.returning = p.returning = True
        p.deadline = None
        if self.has("returned"):
            return self.verify(True)
        require(self.has("pausing"),"no cutover started")
        now = int(time.time())
        if self.has("files-returned.json"):
            self.guarded()
            self.cold(self.version())
        if not os.path.lexists(self.pause):
            require(self.has("release-ready") or self.has("return-ready"),"lost pause")
            if self.has("return-ready"):
                return self.complete_return()
            with checks.locks(p,queue=True):
                current = checks.idle(p,False,3,require_processes=False)
                checks.quiet_extended(p)
                checks.available(p,current["epoch"],RETURN_MARGIN)
                version_for_return(p)
                if not self.has("legacy.before-return"):
                    self.compare("legacy.before-return")
                write(self.pause,self.token)
                try:
                    checks.quiet_extended(p)
                    after_pause = checks.idle(p,True,3,require_processes=False)
                    self.mark("return-processes-"+str(time.time_ns()),before=current["pids"],after=after_pause["pids"])
                except Exception:
                    self.release()
                    raise
        self.guarded()
        if not self.has("returning"):
            self.mark("returning",manual=manual)
        if now-self.get("returning")["at"]>=3600:
            self.warn("restore","previous attempt exceeded one hour")
        if not self.has("legacy.before-return"):
            self.compare("legacy.before-return")
        p.deadline = now+3600
        self.mark("restore-start-"+str(time.time_ns()),until=p.deadline)
        placed = [h for h in reversed(sites.current.hosts) if self.has(h+".placing")]
        if placed:
            version_for_return(p)
        self.rewind(False)
        if placed and not self.has("return-choice"):
            with self.limit(300), checks.locks(p,queue=True):
                checks.drained(p,self.guarded,True)
        # Even an aborted stop needs a current deadline before re-registering the original EP.
        selected=self.version() if placed or self.has("item01-rebind-on-return.attempt") else None
        compatible=False
        if placed:
            require(selected["expires_at"]-time.time()>=COLD_MARGIN,"凭据不足 13 分钟，现场保持关着，找管家")
            compatible = selected["use"]=="with-24h"
            self.mark("return-choice",batch=selected["batch"],use=selected["use"])
            for host in placed:
                self.guarded()
                result = p.files(host,"return",self.seals[host],compatible=compatible)
                for folder in result.get("kept_dirs",[]):
                    self.warn(host,"preserved nonempty or replaced directory "+folder)
                verified = p.files(host,"verify-return",self.seals[host],compatible=compatible)
                for target in verified.get("record_changes",[]):
                    self.warn(host,"runtime record changed "+target)
        if self.rewind(True,selection=selected):
            verify_tree(p,True,compatible)
            self.compare("legacy.return")
            self.cold(selected)
        if time.time()-now>=3600:
            self.warn("restore","one hour exceeded")
        self.final(True,compatible)

    def complete_return(self):
        compatible = self.has("return-choice") and self.get("return-choice")["use"]=="with-24h"
        verify_tree(self.p,True,compatible)
        current = self.read_idle(False,2)
        first = self.get("before.json")["idle"]
        require(current[sites.current.local]["submit"]==first[sites.current.local]["submit"] and
                current[sites.current.remote]["ep"]==first[sites.current.remote]["ep"],"different restored containers")
        self.compare("legacy.return")
        health = checks.health(self.p,int(time.time()))
        self.return_mounts()
        self.mark("returned",checks=health,current=current,compatible=compatible,
                  monitor_reverted=False,warnings=self.warnings)

    def verify(self, returning):
        self.returning = returning
        require(returning or not self.has("return-choice"),"release already reversed")
        record = self.get("returned" if returning else "installed")
        require(not os.path.lexists(self.pause),"paused")
        verify_tree(self.p,returning,record["compatible"],record["monitor_reverted"])
        self.compare("legacy.return" if returning else "legacy.after")
        current = self.read_idle(False,2 if returning else 3)
        require(current[sites.current.local]["submit"]==record["current"][sites.current.local]["submit"] and
                current[sites.current.remote]["ep"]==record["current"][sites.current.remote]["ep"],"current containers differ")
        health = checks.health(self.p,max(record["at"],current["epoch"]["at"]))
        return dict(health=health,monitor_reverted=record["monitor_reverted"],pids=current["pids"],
                    epoch=current["epoch"],warnings=self.warnings)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("prepare","preview","precheck","apply","verify","restore","verify-return","verify-backup"))
    sites.arguments(parser)
    parser.add_argument("--host",default="all")
    for name in ("private","out","renewal"):
        parser.add_argument("--"+name,type=Path,required=True)
    for name in ("commit","tag"):
        parser.add_argument("--"+name,required=True)
    for name in ("go","seal","proof-sha"):
        parser.add_argument("--"+name,default="")
    parser.add_argument("--proof",type=Path)
    parser.add_argument("--forwarder-stopped",action="store_true")
    args=parser.parse_args(argv)
    try:
        site = sites.select(args.site_dir)
        checks.configure(site)
        os.environ["PATH"] = site.tool_path
    except Refuse as exc:
        parser.error(str(exc))
    require(args.host in (*site.hosts, "all"), "unknown host")
    require(args.host=="all" or args.command=="verify-backup","no partial cutover")
    if args.command in ("prepare","preview","precheck"):
        args.go="pending"
    else:
        require(GO.fullmatch(args.go),"named maintenance order required")
    p=Plan(args)
    if args.command=="prepare":
        p.resident("render")
        p.way("make")
    p.load()
    print(json.dumps(dict(tag=p.tag,commit=p.commit,seal=p.seal),ensure_ascii=False),flush=True)
    if args.command in ("prepare","preview"):
        print(json.dumps(dict(files=p.rows,steps=[{k:r[k] for k in ("id","host","phase","order","timeout")}
                                                 for r in p.steps]),ensure_ascii=False))
        return
    require(args.seal==p.seal,"release seal mismatch")
    if args.command in ("apply","precheck"):
        require(args.proof and args.proof_sha,"need evidence and approved digest")
    job=Cutover(p)
    if args.command=="precheck":
        print(json.dumps(inspect_live(p,True)[1], ensure_ascii=False))
    elif args.command=="apply":
        job.apply()
    else:
        hosts = sites.current.hosts if args.host=="all" else (args.host,)
        job.load(hosts)
        if args.command=="verify-backup":
            print(json.dumps({h:job.seals[h] for h in hosts}))
            return
        if args.command=="restore":
            require(args.forwarder_stopped,"Home must first stop the receipt and alert forwarding task")
            with job.exclusive():
                with checks.locks(p,queue=False):
                    job.restore_locked(manual=True)
        else:
            print(json.dumps(job.verify(args.command=="verify-return"),ensure_ascii=False))


if __name__=="__main__":
    os.environ["PATH"] = sites.TOOL_PATH
    os.umask(0o077)
    try:
        main()
    except ColdPending as error:
        print(str(error),file=sys.stderr)
        raise SystemExit(3)
    except Exception as error:
        print("STOP",type(error).__name__,str(error) if isinstance(error,(RuntimeError,ValueError)) else
              "inspect local journal; keep gates and evidence",file=sys.stderr)
        raise SystemExit(1)

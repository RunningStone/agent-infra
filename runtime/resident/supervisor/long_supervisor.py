"""One owner at a time. The controller may pause intake but observation continues."""
import contextlib
import os
import time
import subprocess
from pathlib import Path

import long_carry as c
import long_rpc
import long_remove
import peers
import phase_switch
import dev_hooks as dev
from long_notices import notice
from coexist import LONG, GEN, matches, need
from joint import ADMIN, pinned, encoded, decode, directory
from long_ticket import accepted, digest
from long_policy import pred
from protected_io import save, sync

ROOT=c.ROOT
SWITCH=ADMIN.parent/"phase.json"
ERRORS=(OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError)


def once(path,payload):
    if not os.path.lexists(path):
        save(path,payload)
    need(encoded(c.file(path))==encoded(payload),"conflicting "+path.name)


def mark(base, reason, job=None):
    path=base/"attention.json"
    if not os.path.lexists(path):
        save(path,dict(job=job,reason=reason,at=int(time.time()),retry=False))
    notice(path,"long-attention",reason=reason)


def let_go(order):
    """A generic job (workflow declared-command) is first let go only by the switch of this Mac; what cannot be read is a no. Every other ticket is not asked about."""
    return order["workflow"]!="declared-command" or phase_switch.admits(SWITCH,order["key"])


class Monitor:
    def __init__(self,supervisor,lock):
        self.sup,self.lock=supervisor,lock
        self.next_poll=0
        self.failures=0
        self.occupied=True
        self.share=None
        self.ticket=self.noted=None     # noted: the waiting.json that the last round left

    def heartbeat(self,now):
        # All legacy consumers still see closed. Only the private declared @@DEFAULT_TEAM@@
        # adapter may combine this heartbeat with its own fresh station reads.
        enabled=not self.failures and self.sup.admission_open()
        return dict(schema="@@NAMESPACE@@.production-active/1",generation=GEN,observed_at=now,
                    phase="closed",job=None,grant_sha256=None,schedd=None,sites={},
                    peer=self.share if enabled else None)

    def issue(self):
        from long_resident import Resident,PROGRAM
        from long_bind import issue_for
        return issue_for(Resident(),self.sup,PROGRAM)

    def run(self, allow_release=True):
        if time.monotonic()<self.next_poll:
            return
        self.next_poll=time.monotonic()+2
        self.occupied=True
        self.share=None
        self.target,self.ticket=ROOT,None
        self.phase="identity"
        try:
            self.tick(allow_release)
            self.failures=0
            self.waits()
        except dev.Deferred as problem:
            if isinstance(problem,long_rpc.Waiting):
                notice(self.target/"waiting.json","long-waiting",step=self.phase,reason=str(problem))
                self.waits(problem.gaps)
            else:
                self.waits()
                dev.alert(self.phase,problem)
            self.next_poll=time.monotonic()+10
        except ERRORS as problem:
            # NODEB was asked nothing. The same step follows once the owner has approved the login.
            # Not after an arm or start intent: those are spent, and a person has to look.
            if isinstance(problem,long_rpc.LoginWait) and self.phase not in ("arm","release","start"):
                self.waits(login=self.phase=="preflight")
                self.next_poll=time.monotonic()+long_rpc.PAUSE
                return
            self.waits()
            self.failures=min(4,self.failures+1)
            self.next_poll=time.monotonic()+(10,20,40,60)[self.failures-1]
            try:
                if self.phase in ("identity","arm","release","start","remove"):
                    mark(self.target,self.phase+"-"+type(problem).__name__)
                elif self.failures>=3:
                    notice(self.target/"delayed.json","long-delayed",step=self.phase)
            except ERRORS:
                pass

    def recover(self):
        path=ROOT/"issuing.json"
        if not os.path.lexists(path):
            return
        intent=c.file(path)
        run=intent["run"]
        need(c.shaped(run,c.RUN),"unrecognized pending Run")
        base=directory(directory(ROOT/"runs")/run)
        if os.path.lexists(base/"retired.json"):
            return
        self.phase="reconcile"
        with self.lock(self.sup.root):
            if not self.sup.admission_open() or c.claim() is not None:
                return
            report=self.issue().recover(accepted(ROOT,run),base)
            if report.get("phase")=="inspect" and os.path.lexists(base/"send-intent.json"):
                # Never flood a slow Schedd or let an inconclusive answer justify a second submission.
                self.next_poll=time.monotonic()+15
                if time.time()>=intent["until"]:
                    notice(base/"unresolved.json","long-send-unresolved",run=run)

    def tick(self,allow_release):
        active=c.claim()
        if active is None:
            try:
                c.retired()
            except ValueError:
                self.occupied=False
                return
            if self.sup.admission_open():
                self.recover()
            self.occupied=c.claim() is not None
            if not self.occupied:
                rows=self.sup.queue()
                if any(r.get("ciworkload") in ("@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1","@@DEV_WORKLOAD_PREFIX@@-mac-dev-v1") for r in rows):
                    self.occupied=True
                    self.phase="observe"
                    self.share=peers.private_marker(peers.audit(self.sup,rows,phase="observe"))
            return
        t,target=active
        self.target,self.ticket=target,t
        if os.path.lexists(target/"retired.json"):
            self.phase="retire"
            self.retire(t,target)
            return
        self.phase="read"
        rows=self.sup.queue()
        own=[row for row in rows if row.get("globaljobid")==t.job]
        self.phase="identity"
        need(len(own)<=1,"duplicate native id")
        if not own:
            self.phase="history"
            self.finish(t,target)
            return
        row=own[0]
        need(matches(row,t.signature),"native claim differs")
        released=os.path.lexists(target/"release-intent.json")
        if matches(row,{"numjobstarts":0}):
            need(row["jobstatus"] in (1,2,3,5) and (released or row["jobstatus"] in (3,5)),
                 "unrecognized native start")
            if row["jobstatus"]==3:
                return
            if time.time()>=t.cutoff:
                self.phase="close"
                if os.path.lexists(target/"remove-intent.json"):
                    return
                self.close(t,target)
                if row["jobstatus"]==2 or row.get("remotehost") or row.get("lastremotehost"):
                    return
                self.abandon(t,target,0)
                if self.sup.admission_open() and not os.path.lexists(target/"remove-intent.json"):
                    with self.lock(self.sup.root):
                        self.phase="remove"
                        long_remove.send(self.sup,t,target,row)
                return
            if released or os.path.lexists(target/"arm-intent.json"):
                # A crash after arm or a lost release reply fences any second send.
                # An acknowledged release still needs the open matcher until the slot starts.
                if not os.path.lexists(target/"release-rpc.json"):
                    self.phase="close"
                    self.close(t,target)
                return
            if (not allow_release or not self.sup.admission_open() or os.path.lexists(target/"attention.json")
                    or os.path.lexists(target/"withdrawn.json")):
                return
            need(matches(row,c.HELD),"changed initial Held")
            self.phase="preflight"
            order=accepted(ROOT,t.run)[0]
            if order["workflow"]=="infra-long-probe" and order["parameters"].get("mode")=="no-release":
                return
            if t.admissible(int(time.time())):
                self.release(t,target)
            return
        need(matches(row,{"numjobstarts":1}) and row["jobstatus"] in (2,3,4,5,6),"unexpected execution")
        if row["jobstatus"]==3:
            return
        self.phase="close"
        self.close(t,target)
        self.phase="identity"
        c.released(t,target)
        ran=target/"start-intent.json"
        if time.time()>=t.cutoff and (not os.path.lexists(target/"observed.json") or self.failures
                                     or os.path.lexists(target/"abandoned.json")
                                     or c.file(target/"observed.json").get("unit_gone") is True):
            self.phase="abandon"
            cached=target/"abandoned.json"
            if os.path.lexists(cached):
                answer=c.file(cached)
                c.abandoned(t,answer)
            else:
                answer=self.abandon(t,target,1)
            if answer.get("unit_gone") and not answer.get("abandoned"):
                c.record_observation(t,target,answer,int(time.time()))
                if row["jobstatus"]==5:
                    mark(target,"held-after-start",t.job)
                self.next_poll=time.monotonic()+8
                return
            if answer.get("abandoned"):
                if row["jobstatus"]==5:
                    mark(target,"held-after-start",t.job)
                return
        if not os.path.lexists(ran):
            if (row["jobstatus"]!=2 or not t.admissible(int(time.time()))
                    or os.path.lexists(target/"attention.json")):
                return
            need(row.get("remotehost")==LONG and type(row["jobcurrentstartdate"]) is int
                 and t.admissible(row["jobcurrentstartdate"]),"no verified native start")
            data={**c.identity(t),"started_at":row["jobcurrentstartdate"],"starts":1,"slot":LONG}
            self.phase="preflight"
            need(self.sup.inflight_open() and not os.path.lexists(ROOT/"STOP")
                 and not os.path.lexists(ADMIN/"eval-declared/STOP"),"start held for review")
            self.issue().fence()
            long_rpc.connect(t.run,t.binding_hash)      # a login that waits must not spend the one start
            save(ran,data)
            self.phase="start"
            answer=long_rpc.request("start",data,20)
            self.room(target,"start",answer,"requested")
            save(target/"start-response.json",answer)
        self.phase="observe"
        self.observe(t,target,row)
        start=c.file(ran)
        need(matches(start,c.identity(t)) and start["started_at"]==c.file(target/"observed.json")["owner"]["native_start"],
             "native start changed")
        if (allow_release and row["jobstatus"]==2 and row.get("remotehost")==LONG
                and c.file(target/"observed.json")["phase"]=="running"):
            self.share=c.identity(t)

    def waits(self,gaps=(),login=False):
        """What this round learned about the wait of a ticket, for whoever asks for its status: what NODEB says is short, or that NODEB could not be
        asked because the owner has to approve the login. What was short before that is kept as earlier, with its time. Any other round takes
        the record away. Decides nothing and never stops the round."""
        path=self.target/"waiting.json" if self.ticket else None
        try:
            now,row=int(time.time()),None
            if path and (gaps or login):
                old=c.file(path) if os.path.lexists(path) else {}
                row=dict(c.identity(self.ticket),step=self.phase,gaps=list(gaps),login=login,cutoff=self.ticket.cutoff)
                row.update(since=old["since"] if matches(old,row) else now,at=now)
                if login:
                    row["earlier"]={k:old[k] for k in ("step","gaps","at")} if old.get("gaps") else old.get("earlier")
            for left in {self.noted,path}-{None,row and path}:
                if os.path.lexists(left):
                    os.replace(left,left.with_name("waited.json"))
            self.noted=row and path
            if row:
                save(path,row,replace=True)
        except ERRORS as problem:
            dev.alert("waiting",problem)

    @staticmethod
    def room(base,step,answer,done):
        """NODEB says that there is no room and that it wrote nothing: without its mark the same step is asked for again in the next
        round, under the same number. Any other answer, and none at all, leaves the mark: that step is spent."""
        try:
            long_rpc.room(answer,done)
        except long_rpc.Waiting:
            os.replace(base/(step+"-intent.json"),base/(step+"-put-off.json"))
            sync(base)
            raise

    def abandon(self,t,base,starts):
        need(time.time()>=t.cutoff and os.path.lexists(base/"gate-closed.json"),"not eligible to abandon")
        # An observation during a prolonged outage must leave the terminal login reserve intact.
        verb="settle" if self.phase=="history" else "abandon"
        response=long_rpc.request(verb,{**c.identity(t),"starts":starts},18)
        if response.get("abandoned"):
            c.abandoned(t,response)
            need(matches(response["result"],{"starts":starts}),"different native count")
            save(base/"abandoned.json",response,replace=True)
        return response

    def release(self,t,base):
        issue=self.issue()
        verified=accepted(ROOT,t.run)
        now=lambda:int(time.time())
        roster=None
        def switched():
            if not let_go(verified[0]):
                # Never let go so far, and not later either: it leaves the queue after its start window. jobs/job.py reads this mark.
                if not os.path.lexists(base/"withdrawn.json"):
                    save(base/"withdrawn.json",{**c.identity(t),"at":now()})
                raise dev.Deferred("the switch of this Mac does not let a generic job go")
        def held():
            nonlocal roster
            switched()
            need(self.sup.admission_open() and t.admissible(now()) and
                 not os.path.lexists(ROOT/"STOP") and not os.path.lexists(ADMIN/"eval-declared/STOP")
                 and c.claim()==(t,base), "not admissible")
            refs,_,current=peers.long_room(self.sup,verified,t)
            if roster is not None:
                peers.consistent(current,roster)
            roster=current
            return refs
        with self.lock(self.sup.root):
            issue.fence()
            held()
            issue.preflight(verified,t)
            issue.limits.change(t,base,True,held)
            held()
            proof=c.identity(t)
            save(base/"arm-intent.json",proof)
            self.phase="arm"
            try:
                answer=long_rpc.request("arm",proof,16)
                self.room(base,"arm",answer,"armed")
                need(matches(answer,{"armed":True,"slot":LONG}) and -3<=time.time()-answer["at"]<20,"arm refused")
                peers.same_site(answer,held())
                if answer.get("peers") and answer["share_sha256"]!=issue.share:
                    raise dev.Deferred("site sharing receipt changed")
                save(base/"armed.json",answer)
                from shadow_ready import check
                check(issue.shadow,issue.read,issue.client.p["submit_id"],issue.pin["shadow"],self.sup,held())
                issue.limits.verify(t)
                held()
                issue.fence()
                # @@DEFAULT_TEAM@@'s own tickets never ask the switch, so they do not wait for its lock either.
                with phase_switch.still(SWITCH) if verified[0]["workflow"]=="declared-command" else contextlib.nullcontext():
                    switched()
                    save(base/"release-intent.json",{**proof,"at":now(),"once":True})
                only=pred({**t.signature,**c.HELD})+" && isUndefined(RemoteHost) && (time() < "+str(t.cutoff)+")"
                self.phase="release"
                raw=self.sup.native("condor_release","-constraint",only)
                save(base/"release-rpc.json",{**proof,"at":now(),"reply":digest(raw)})
            except long_rpc.Waiting:
                raise
            except ERRORS:
                self.close(t,base)
                raise

    def close(self,t,base,at_cutoff=False):
        if at_cutoff and time.time()<t.cutoff:
            return
        if os.path.lexists(base/"gate-closed.json"):
            need(matches(c.file(base/"gate-closed.json"),{**c.identity(t),"closed":True,"loaded_closed":True}),
                 "bad local closure")
            return
        answer=long_rpc.request("close",c.identity(t))
        need(matches(answer,{"closed":True,"loaded_closed":True}),"matcher closure pending")
        save(base/"gate-closed.json",answer)


    def observe(self,t,base,row):
        at=int(time.time())
        answer=long_rpc.request("observe",c.identity(t))
        c.record_observation(t,base,answer,at)
        if row["jobstatus"]==5:
            mark(base,"held-after-start",t.job)
        self.next_poll=time.monotonic()+(23 if answer["phase"]=="running" else 8)

    def finish(self,t,base):
        rows=self.sup.rows("condor_history",["-constraint",pred({"GlobalJobId":t.job}),"-limit","2"],
             "GlobalJobId CIRunId @@NAMESPACE_UPPER@@ContractSHA256 @@NAMESPACE_UPPER@@BusinessKey JobStatus NumJobStarts RemoteHost LastRemoteHost ExitCode ExitBySignal")
        if not rows:
            return
        need(len(rows)==1 and matches(rows[0],{"globaljobid": t.job, "cirunid": t.run, "@@NAMESPACE@@contractsha256": t.binding_hash, "@@NAMESPACE@@businesskey": t.key}) and
             rows[0]["jobstatus"] in (3,4),"native exit unproved")
        starts=rows[0]["numjobstarts"]
        need(type(starts) is int and ((starts==1 and rows[0].get("lastremotehost")==LONG) or
             (starts==0 and rows[0]["jobstatus"]==3 and not rows[0].get("lastremotehost"))),"invalid start history")
        self.close(t,base)
        if time.time()>=t.cutoff:
            record=self.abandon(t,base,starts)
        elif not starts:
            return
        else:
            record=long_rpc.request("terminal",c.identity(t))
        result=record["result"]
        need(matches(record,dict(loaded_closed=True,writer_gone=True,transfer_pending=False,restart_blocked=True))
             and matches(result,c.identity(t)) and record["terminal_sha256"]==digest(encoded(result)),
             "unknown site end")
        success=(matches(rows[0],dict(jobstatus=4,exitbysignal=False,exitcode=0)) and result["outcome"]=="ok"
                 and time.time()<t.return_by)
        # Evidence is published independently of the mutation lock. A transfer may finish inside a cut.
        need(c.claim()==(t,base),"different owner before retirement")
        peers.own(self.sup,t,missing=True)
        c.station(self.sup,{("Unclaimed","Idle")})
        once(base/"retired.json",{**record,"native":rows[0],"technical_ok":success})
        if not success:
            mark(base,"incomplete-preserved",t.job)
        self.retire(t,base)

    def hand_back(self,t,base,native):
        """NODEB writes the receipt that the tickets after this one wait for. Until it is there, this ticket stays the active one and is asked for again."""
        done=base/"given-back.json"
        if not os.path.lexists(done):
            seen={name:native.get(name) for name in ("globaljobid","cirunid","@@NAMESPACE@@contractsha256","jobstatus","numjobstarts","remotehost","lastremotehost")}
            seen.update(source="history",at=int((base/"retired.json").stat().st_mtime))         # written as soon as the history was read
            answer=long_rpc.request("returned",{**c.identity(t),"native":seen},18)
            need(answer.get("returned") is True,"NODEB wrote no receipt of return: "+str(answer.get("missing")))
            save(done,answer)
        need(matches(c.file(done),{**c.identity(t),"returned":True}),"another receipt of return")

    def retire(self,t,base):
        final=c.file(base/"retired.json")
        c.retirement(t,final)
        if time.time()>=t.return_by:
            mark(base,"retired-after-return-window",t.job)
        self.hand_back(t,base,final["native"])
        if not self.sup.admission_open():
            return
        before=None
        def ready():
            nonlocal before
            _,current=peers.own(self.sup,t,missing=True)
            if before is not None:
                # A short may naturally exit or start under an already issued release.
                peers.consistent(current,before,retiring=True)
            before=current
            need(self.sup.admission_open() and c.claim()==(t,base)
                 and c.file(base/"retired.json")==final,"retirement fence")
            c.station(self.sup,{("Unclaimed","Idle")})
        with self.lock(self.sup.root):
            ready()
            limits=self.issue().limits
            limits.restore(t,base,ready)
            ready()
            save(ROOT/"active.json",dict(schema="@@NAMESPACE@@.long-idle/1",generation=GEN),replace=True)

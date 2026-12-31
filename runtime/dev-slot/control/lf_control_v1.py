"""A single resident driver. Run each native mutation under the existing queue lock.
All fresh wire reads go through authenticated clients. This module never executes a payload.
"""
import re
import subprocess
import time
from lf_protocol import (check_contract, check_lease, digest, encode, key, need, fields, valid,
                         request, response, same, verify_native, isint, SHA, Wait)
from lf_parallel import native_checked, native_readback, observed_attempt

NEW = {"PENDING","ARMED","HELD"}
TERMINAL = {"RELEASED","REJECTED"}
UNCERTAIN = (TimeoutError, ConnectionError, OSError, subprocess.SubprocessError)
UNREAD = re.compile("timeout|native query timeout|native-exit-[0-9]+|native command failed")
SITE_RECHECK = {"permit","refresh","free"}


def initial():
    return dict(allocations={},grants={},routes={"nodeb":dict(mode="MANAGED",epoch=1)},changes={})


def unclaimed(record):
    """Only a proven pre-arm refusal or a settled, unclaimed ticket leaves this attempt unused."""
    if record.get("lease") is not None or record.get("handle") is not None:
        return False
    if record["state"]=="REJECTED":
        return ("send_intent" not in record and record.get("closed") is True and
                fields(record.get("rejection"),dict(key=record["key"],never_armed=True,fenced=True)))
    return (record["state"]=="RELEASED" and record.get("settled") is True and
            record.get("release",{}).get("outcome") in ("EMPTY","EXPIRED") and
            fields(record["release"].get("receipt"),dict(started_at=None,writer_gone=True,transfer_done=True)))


def distinct(left,right):
    a,b=left["offer"],right["offer"]
    return all(any(a[k]!=b[k] for k in group) for group in (
        ("task_id","task_attempt"),("run_id","node_id","action","node_attempt","execution_generation")))


def unread(problem):
    """No answer, or none in time. That says nothing about the job, so it is asked again, within the ticket's own limits."""
    if isinstance(problem,(*UNCERTAIN,Wait)):
        return True
    # Those who ask the scheduler and Docker for us have ValueErrors of their own.
    return isinstance(problem,ValueError) and UNREAD.fullmatch(str(problem)) is not None


def deaf(problem):
    """Of those: the other side said nothing at all. A plain Wait is an answer."""
    return not isinstance(problem,Wait) or str(problem).startswith("scheduler did not answer")


def call(target, op, k, body, event, allow=()):
    packet=request(op,k,body,event)
    code,result=response(packet,target(packet))
    if code in ("UNKNOWN","NOT_FOUND"):
        raise Wait("lookup required: "+op)
    if code in ("STALE","BUSY"):
        raise Wait(code+" "+op)
    if code=="DENIED" and op in SITE_RECHECK and result==dict(state=None,retry_at=None):
        raise Wait("@@REMOTE_NODE@@ did not accept "+op+" yet")
    need(code in ("OK",*allow), "refused "+op+" "+code)
    return result


class TierPending(Wait):
    """Do not grant, claim or submit the disabled tier. Try another eligible step."""


class Control:
    """State is durable. Calls can be resumed after process replacement using only the original Run."""
    def __init__(self, store, clock, application, site, native, cfg, authority, current, still, mono=time.monotonic_ns):
        self.store,self.now,self.a,self.s,self.n=store,clock,application,site,native
        self.cfg,self.authority,self.current,self.still=cfg,authority,current,still
        self.mono=mono
        self.quiet={}                                           # since when each ticket's questions go unanswered

    def peek(self, candidate, site_until, service_until, source):
        first=request("peek",None,candidate,["peek",candidate,self.now()])
        code,body=response(first,self.a(first))
        if code=="NO_WORK":
            return None
        need(code=="OK","no approved seat")
        g,=[v for v in self.store.read()["grants"].values() if digest(v)==body["offer"]["approval_sha256"]]
        need(source(g) is True,"not an authorized seat")
        o=body["offer"]
        need(self.current(g) is True and isint(g["business_until"],self.now()+1)
             and isint(g["not_after"],self.now()+1,min(site_until,service_until,g["business_until"])),
             "stale grant")
        need(fields(o,{k:g[k] for k in ("run_id","workflow_sha256","requested","not_after")})
             and digest(g)==o["approval_sha256"] and candidate in o["eligible"],"changed offer")
        return o,g

    def verify(self,c):
        grant,r=self.authority(c)
        return check_contract(c,grant,r,self.cfg)

    def require_current(self,c):
        grant,_=self.authority(c)
        if self.now()>=grant["not_after"] or self.current(grant) is not True:
            raise Wait("approval changed, block first entry")

    def submit(self,c):
        k=self.verify(c)
        run=k["allocation_id"]
        cached=self.store.read()["allocations"].get(run)
        if cached:
            need(same(cached["key"],k),"allocation reused")
            return cached
        self.require_current(c)
        with self.store.transaction() as db:
            need(run not in db.get("retired_plans",{}),"plan superseded")
            old=db["allocations"].get(run)
            if old:
                need(same(old["key"],k),"allocation reused")
                return old
            need(db["routes"].get(c["site"])==dict(mode="MANAGED",epoch=c["route_epoch"]),"route not active")
            for r in db["allocations"].values():
                if r["state"] not in TERMINAL:
                    raise Wait("a seat is already in flight")
                elif not distinct(r["contract"],c):
                    need(unclaimed(r),"attempt already consumed")
            record=dict(key=k,contract=c,state="PENDING",queued_at=self.now(),events=[],seq=0)
            db["allocations"][run]=record
            return record

    def status(self,run):
        return self.store.read()["allocations"][run]

    def patch(self,r,**changes):
        run=r["key"]["allocation_id"]
        with self.store.transaction() as db:
            stored=db["allocations"][run]
            need(same(stored,r),"changed state; reread")
            stored.update(changes)
            if "state" in changes or "reason" in changes:
                stored["events"].append(dict(at=self.now(),state=stored["state"],reason=stored.get("reason")))
            updated=stored
        r.update(updated)

    def intake(self,c):
        self.verify(c)
        self.require_current(c)
        if self.now()>=c["cutoff"] or self.store.read()["routes"][c["site"]]!=dict(mode="MANAGED",epoch=c["route_epoch"]):
            raise Wait("route closed")
        self.n.fence(c)

    def check(self,c):
        k=self.verify(c)
        self.intake(c)
        return call(self.s,"check",k,dict(contract=c),self.now())

    def cancel(self,run,approval):
        r=self.status(run)
        need(self.n.approved_cancel(r,approval),"cancel not approved")
        if r["state"] not in TERMINAL and not r.get("cancel"):
            self.patch(r,cancel=approval)
        return self.status(run)

    def business(self,verb,**p):
        if verb=="check":
            return self.check(p["contract"])
        if verb=="submit":
            return self.submit(p["contract"])
        if verb=="cancel":
            return self.cancel(p["run"],p["approval"])
        r=self.status(p["run"])
        if verb=="status":
            return r
        if verb=="extend":
            return dict(code="DENIED",reason="FROZEN_LIMIT")
        if verb=="retention":
            return self.n.retention(r,p.get("approval"))
        need(verb=="fetch" and r.get("settled") is True,"not released")
        return r["release"]

    def _proof(self,r,native,limit,observed,span=3):
        now=self.now()
        if not observed<=now<min(limit,observed+span):
            raise Wait("late proof")
        seq=r["seq"]+1
        self.patch(r,seq=seq)
        return dict(native=native,observed_at=observed,valid_until=min(observed+span,limit),seq=seq)

    def _observe(self,r):
        return call(self.s,"observe",r["key"],{},self.now())

    def _lookup(self,r):
        return call(self.a,"lookup",r["key"],{},self.now())

    def _start(self,r):
        c,k=r["contract"],r["key"]
        if r["state"]=="PENDING":
            if self.now()<c["opens"]:
                raise Wait("not open")
            if r.get("arm_revision") is None:
                self.intake(c)
                self.patch(r,arm_revision=self.n.revision(c))
            revision=r["arm_revision"]
            try:
                body=call(self.s,"arm",k,dict(contract=c,expected_revision=revision),["arm",revision])
            except Wait as exc:
                # Only an explicit rejection releases this preimage. Unknown replies replay exactly.
                if str(exc) in ("BUSY arm","STALE arm"):
                    self.patch(r,arm_revision=None)
                raise
            need(body["site_state"]=="ARMED" and body["revision"]==r["arm_revision"]+1,"arm receipt")
            self.patch(r,state="ARMED",armed_revision=body["revision"])
        if r["state"]=="ARMED":
            if "send_intent" not in r:
                self.intake(c)
                prior=self.n.lookup(c)
                if prior is not None:
                    with native_checked(prior["row"]):
                        need(False,"preexisting native ticket")
                def mark():
                    self.patch(r,send_intent=self.now())
                if hasattr(self.n,"issue_marked"):
                    reply=self.n.issue_marked(c,mark)
                else:
                    mark()
                    reply=self.n.issue(c)
                self.patch(r,send_reply=reply)
            # A missing acknowledgment is resolved by a read, never by another send.
            observation=self.n.lookup(c)
            if observation is None:
                raise Wait("unresolved submission")
            with native_checked(observation["row"]):
                need(observation["source"]=="queue","unexpected history before held")
                held=verify_native(c,observation["row"],held=True)
                if r.get("send_reply"):
                    need(r["send_reply"]["job"]==str(held["ClusterId"])+".0","wrong submit ack")
            self.patch(r,state="HELD",held=held)
        if r["state"]=="HELD":
            self.intake(c)
            bound=call(self.s,"bind",k,dict(native=r["held"],revision=r["armed_revision"]),"bind")
            need(bound["site_state"]=="BOUND","not bound")
            self.intake(c)
            # Nobody turns the switch between this look and the intent. The first entry asks it again, without the lock: by then the way back waits for this seat.
            with self.still():
                self.require_current(c)
                F=self.now()
                if not c["opens"]<=F<=c["cutoff"]-45:
                    raise Wait("no release window")
                # Persist the irreversible transition before sending even if the next RPC fails.
                self.patch(r,state="MATCHING",release_at=F)
            self.n.release(c,r["held"],F)

    def _timed(self,steps,name,fn,*args):
        start,at=self.mono(),self.now()
        outcome="ok"
        try:
            return fn(*args)
        except Exception as exc:
            outcome="wait" if unread(exc) else "refused"
            raise
        finally:
            steps.append(dict(step=name,at=at,ms=(self.mono()-start)//1_000_000,outcome=outcome))

    def _run(self,r):
        steps=[]
        sample={}
        try:
            self._run_once(r,steps,sample)
        except (ValueError,KeyError,TypeError) as exc:
            if "row" in sample and not hasattr(exc,"native_readback"):
                exc.native_readback=sample["row"]
            raise
        finally:
            if steps:
                timing={label:dict(outcomes) for label,outcomes in r.get("native_timing",{}).items()}
                T=r.get("start",sample.get("T"))
                for step in steps:
                    label=step.pop("step")
                    step["since_start_s"]=None if T is None else step["at"]-T
                    label_times=timing.setdefault(label,{})
                    label_times.setdefault("first_"+step["outcome"],step)
                    label_times[step["outcome"]]=step
                self.patch(r,native_timing=timing)

    def _running(self,r,sample):
        c,F=r["contract"],r["release_at"]
        obs=self.n.lookup(c)
        observed=self.now()
        if not obs:
            raise Wait("unobserved")
        sample["row"]=native_readback(obs["row"])
        with native_checked(obs["row"]):
            row,(status,starts,T,host)=observed_attempt(c,r,obs,observed)
            sample["T"]=T
            if obs["source"]=="history":
                need(status==4 and starts==1 and T is not None and row.get("lastremotehost")==c["slot"],
                     "different native history")
                if r["state"] in ("CLAIMED","EXECUTING"):
                    raise Wait("waiting for site exit")
                # The waiter can reach its own cutoff while the scheduler is unanswered.
                self.patch(r,state="DRAINING",reason="EMPTY")
                raise Wait("native job already finished")
            if status in (1,4,5,6) or (status==2 and (starts==0 or not host or T is None)):
                raise Wait("native job is changing")
            return verify_native(c,row,r["held"]["GlobalJobId"],release=F),observed

    def _claimed(self,r,result):
        if result["claim_state"]=="CLOSED":
            need(result.get("lease") is None,"lost claimed lease")
            self.patch(r,state="DRAINING",reason="EMPTY")
            return False
        if result["claim_state"]!="CLAIMED":
            raise Wait("pending claim")
        lease=result["lease"]
        check_lease(lease,r["start"],self.now(),r["contract"]["hard_until"])
        self.patch(r,state="CLAIMED",lease=lease)
        return True

    def _claim_closed(self,r,steps):
        if r["state"]!="RUNNING" or self.now()<r["start"]+15:
            return False
        result=self._timed(steps,"close_claim",call,self.a,"close",r["key"],dict(contract=r["contract"],reason="EMPTY"),
                           ["close","EMPTY"])
        self._claimed(r,result)
        return True

    def _run_once(self,r,steps,sample):
        c,k,F=r["contract"],r["key"],r["release_at"]
        if r["state"]=="MATCHING" and self.now()>=F+45:
            self._timed(steps,"close",self.n.close,c)
            self.patch(r,state="DRAINING",reason="EXPIRED",matcher_closed=True)
            return
        if r["state"] in ("CLAIMED","EXECUTING"):
            site=self._timed(steps,"observe",self._observe,r)
            if site["site_state"] in ("EXITED","SEALED"):
                if not site.get("receipt"):
                    raise Wait("waiting for site receipt")
                why=site["receipt"]["reason"]
                if r["state"]=="CLAIMED" and site["receipt"]["started_at"] is None:
                    why="CLAIMED_NO_START"
                self.patch(r,state="DRAINING",reason=why)
                return
            if site["site_state"]=="CONSUMED" and r["state"]=="CLAIMED":
                need(r["start"]<=site["started_at"]<r["start"]+30 and
                     site["term_at"]==site["started_at"]+c["limits"]["wall_s"],"start mismatch")
                self.patch(r,state="EXECUTING",term_at=site["term_at"],handle=site["handle"])
            elif r["state"]=="CLAIMED" and self.now()>=r["start"]+30:
                self.patch(r,state="DRAINING",reason="CLAIMED_NO_START")
                return
        if self._claim_closed(r,steps):
            return
        running,observed=self._timed(steps,"lookup",self._running,r,sample)
        T=running["JobCurrentStartDate"]
        if r["state"]=="MATCHING":
            if self.now()>=F+45:
                raise Wait("match window expired while reading")
            self._timed(steps,"close",self.n.close,c,running)
            self.patch(r,state="RUNNING",start=T,matcher_closed=True)
            running,observed=self._timed(steps,"lookup",self._running,r,sample)
        if self._claim_closed(r,steps):
            return
        self._timed(steps,"check_owner",self.n.check_owner,c,running)
        if self._claim_closed(r,steps):
            return
        if r["state"]=="RUNNING" and self.now()-observed>=3:
            # Owner was checked for these exact, immutable facts. Only the observation expired.
            running,observed=self._timed(steps,"lookup",self._running,r,sample)
        if self.now()-observed>=10:
            raise Wait("refresh native sample")
        if r["state"]=="RUNNING":
            self.intake_after_match(c)
            if self._claim_closed(r,steps):
                return
            proof=self._proof(r,running,T+15,observed)
            permit=self._timed(steps,"authorize",call,self.a,"authorize",k,dict(contract=c,proof=proof),
                               proof["seq"],("NO_WORK","CLOSED"))
            if permit.get("claim_state")=="AUTHORIZED":
                need(permit["claim_by"]==T+15 and permit["start_by"]==T+30,"claim window")
            if not self._claimed(r,self._lookup(r)):
                return
        if r["state"]=="CLAIMED":
            if r.get("permit_until",0)>self.now():
                raise Wait("waiting for same permitted runner")
            if self.now()-observed>=10:
                raise Wait("new sample for permit")
            self.intake_after_match(c)
            proof=self._proof(r,running,T+30,observed,10)
            reply=self._timed(steps,"permit",call,self.s,"permit",k,
                              dict(proof=proof,lease=r["lease"],start_by=T+30),proof["seq"])
            until=reply["permit_until"]
            need(reply["site_state"]=="PERMITTED" and isint(until,observed+1,
                 min(T+30,self.now()+10,r["lease"]["lease_until"]-15,c["hard_until"])),"late permit")
            self.patch(r,permit_until=until)
        elif r["state"]=="EXECUTING":
            if self.now()>=r["term_at"]:
                self.patch(r,state="DRAINING",reason="TIMED_OUT")
                return
            result=self._lookup(r)
            if result["claim_state"]=="RESULT_PENDING":
                raise Wait("awaiting site exit")
            lease=result["lease"]
            check_lease(lease,T,self.now(),c["hard_until"])
            need(result["claim_state"]=="CLAIMED" and fields(lease,{a:r["lease"][a] for a in
                 ("lease_id","claimed_at","instance_id","fence")}), "another lease")
            if self.now()-observed>=10:
                raise Wait("stale refresh")
            proof=self._proof(r,running,r["term_at"],observed,10)
            control=self._timed(steps,"refresh",call,self.s,"refresh",k,
                                dict(proof=proof,lease=lease,term_at=r["term_at"]),proof["seq"])
            self.patch(r,last_owner=self.now(),watch_until=control["watch_until"],lease=lease)

    def intake_after_match(self,c):
        self.verify(c)
        self.require_current(c)
        if self.store.read()["routes"][c["site"]]!=dict(mode="MANAGED",epoch=c["route_epoch"]):
            raise Wait("route no longer eligible")

    def _missed_start(self,r):
        """The job started, but every look at it since the release went unanswered. Its own row still says when."""
        c=r["contract"]
        obs=self.n.lookup(c)
        if obs is None:
            return
        with native_checked(obs["row"]):
            row,(status,starts,T,host)=observed_attempt(c,r,obs,self.now())
            if starts==0:
                return
            if obs["source"]=="queue" and (T is None or not (host or row.get("lastremotehost"))):
                raise Wait("waiting for native start evidence")
            need(status in (1,2,3,4,5,6) and T is not None
                 and c["slot"] in (host,row.get("lastremotehost")),"other execution")
            self.patch(r,start=T)

    def _drain(self,r):
        c,k=r["contract"],r["key"]
        if not r.get("matcher_closed") and not r.get("closed"):
            self.n.close(c)
            self.patch(r,matcher_closed=True)
        if not r.get("armed_revision"):
            # Lost arm acknowledgment: only inspect the journal, never create an allocation while cancelling.
            proof=self.n.arm_status(c)
            if (fields(proof,dict(never_armed=True,fenced=True,key=k)) and "send_intent" not in r
                    and not r.get("lease")):
                self.patch(r,state="REJECTED",rejection=proof,closed=True,lease=None)
                return
            need(proof.get("key")==k and proof.get("revision") is not None,"unresolved arm")
            self.patch(r,armed_revision=proof["revision"])
        if not r.get("exit"):
            if r["reason"]!="OK":
                call(self.s,"stop",k,dict(reason=r["reason"]),"stop")
            site=self._observe(r)
            if site["site_state"] not in ("EXITED","SEALED") or not site["receipt"]:
                raise Wait("writers or transfer remain")
            receipt=site["receipt"]
            need(receipt["writer_gone"] is True and receipt["transfer_done"] is True
                 and valid(receipt["manifest_sha256"],SHA),"no exit proof")
            if receipt["reason"]=="OK":
                need(site["site_state"]=="EXITED" and r["lease"] and same(receipt["exit_code"],0)
                     and isint(receipt["started_at"],r["start"],r["start"]+29)
                     and isint(receipt["ended_at"],receipt["started_at"],receipt["started_at"]+c["limits"]["wall_s"]),
                     "invalid success")
            self.patch(r,exit=receipt)
        receipt=r["exit"]
        if not r.get("history"):
            if r.get("release_at") and not r.get("start"):
                self._missed_start(r)
            history=self.n.retire(c,r)
            if history is None:
                raise Wait("native retirement not yet proven")
            need(history["key"]==k and history["idle"] is True and history["transfer_done"] is True
                 and history["manifest_sha256"]==receipt["manifest_sha256"]
                 and valid(history["history_sha256"],SHA),"wrong history")
            if r.get("held"):
                need(history["job"]==r["held"]["GlobalJobId"],"wrong native history")
            if r.get("start"):
                need(same(history["starts"],1) and isint(history["ended_at"],r["start"],self.now()),
                     "native restart")
            else:
                need(same(history["starts"],0), "unexpected start")
            self.patch(r,history=history)
        h=r["history"]
        if not r.get("site_release"):
            # First retire the writer and transfer. Application delivery may be offline.
            freed=call(self.s,"free",k,dict(history_sha256=h["history_sha256"],
                      manifest_sha256=receipt["manifest_sha256"]),"free")
            need(freed["site_state"]=="FREED" and valid(freed["release_sha256"],SHA),"release")
            self.patch(r,site_release=freed)
        if not r.get("hold_removed"):
            self.n.remove_exception(c,r)
            self.patch(r,hold_removed=True)
        if not r.get("closed"):
            claim=call(self.a,"close",k,dict(contract=c,reason=r["reason"]),["close",r["reason"]])
            lease=claim.get("lease")
            need(claim["claim_state"] in ("CLAIMED","CLOSED","RESULT_PENDING") and
                 (lease is None)==(claim["claim_state"]=="CLOSED"),"unresolved claim")
            if lease is not None and r.get("lease"):
                need(fields(lease,{a:r["lease"][a] for a in ("lease_id","fence","instance_id")}),"claim conflict")
            need(lease is not None or r.get("lease") is None,"lease disappeared")
            reason=r["reason"]
            if lease and reason=="EMPTY":
                reason="CLAIMED_NO_START"
            self.patch(r,closed=True,lease=lease,reason=reason)
        if not r.get("release"):
            if r["lease"] and receipt["started_at"] is not None:
                result=self._lookup(r)
                if result["claim_state"]!="RESULT_PENDING":
                    raise Wait("waiting for staged result")
                need(result["result_sha256"]==receipt["manifest_sha256"],"different result")
            outcome=r["reason"]
            if outcome=="OK":
                need(receipt["reason"]=="OK" and h["native_ok"] is True and h["accepted"] is True
                     and r["lease"] is not None and r.get("cancel") is None,"not successful")
            if outcome=="EMPTY":
                need(r["lease"] is None and receipt["started_at"] is None,"claimed empty")
            freed=r["site_release"]
            start=r.get("start")
            self.patch(r,release=dict(state="RELEASED",outcome=outcome,receipt=receipt,
                history_sha256=h["history_sha256"],release_sha256=freed["release_sha256"],
                queued_s=(start if start is not None else self.now())-r["queued_at"],
                allocated_s=h["ended_at"]-start if start is not None else 0,requested_s=c["limits"]["wall_s"],
                next_limits=h.get("next_limits"),retention_id=h["retention_id"]))
        settled=call(self.a,"settle",k,dict(release=r["release"]),"settle")
        need(settled["claim_state"]=="SETTLED","lost settlement")
        self.patch(r,settled=True,state="RELEASED")

    def tick(self,run):
        """One event turn. Caller serializes by allocation and continues servicing the other sites."""
        r=self.status(run)
        c=r["contract"]
        if r["state"] in TERMINAL or r["state"]=="RECONCILE":
            return r
        try:
            if r.get("cancel") and not r.get("release") and r["state"]!="DRAINING":
                self.patch(r,state="DRAINING",reason="CANCELLED")
            elif r["state"] in NEW and self.now()>c["cutoff"]-45:
                self.patch(r,state="DRAINING",reason="EXPIRED")
            if r["state"] in NEW:
                self._start(r)
            if r["state"] in ("MATCHING","RUNNING","CLAIMED","EXECUTING"):
                self._run(r)
            if r["state"]=="DRAINING":
                self._drain(r)
        except (Wait,KeyError,TypeError,ValueError,*UNCERTAIN) as problem:
            if not unread(problem):
                r=self.status(run)
                native=getattr(problem,"native_readback",None)
                self.patch(r,state="RECONCILE",resume=r["state"],alarm=type(problem).__name__,why=str(problem)[:200],
                           **({"native_readback":native} if native is not None else {}))
                self.n.isolate(c,r)
                return self.status(run)
            asked=self.quiet.setdefault(run,self.now()) if deaf(problem) else self.now()
            if r["state"]=="DRAINING" and self.now()-asked>=120:
                self.n.alert(run,"cannot finish, no answer for two minutes: "+str(problem)[:120])
            if self.now()>=c["return_by"]:
                if r.get("site_release"):
                    self.n.alert(run,"overdue application delivery")
                    self.patch(r,alarm="late application delivery")
                else:
                    self.patch(r,state="RECONCILE",resume=r["state"],alarm="late return")
                    self.n.isolate(c,r)
            elif r["state"]=="EXECUTING" and self.now()-r.get("last_owner",r["start"])>=20:
                self.n.alert(run,"lost observer")
            elif r.get("start") and not r.get("lease") and self.now()>=r["start"]+30:
                self.n.alert(run,"empty unresolved")
                if self.now()>=r["start"]+60:
                    self.n.alert(run,"escalate empty")
        else:
            self.quiet.pop(run,None)
        return self.status(run)

    def resume(self,run):
        r=self.status(run)
        need(r["state"]=="RECONCILE" and self.n.reconciled(r) is True,"new evidence required")
        # Re-reading the held or released state may never issue an uncertain mutation twice.
        destination=r["resume"]
        if r.get("release_at") and destination in NEW:
            destination="MATCHING"
        self.patch(r,state=destination,alarm=None)
        return self.status(run)

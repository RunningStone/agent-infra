"""Binding of schedule, actual native history, the waiter and the site's release evidence."""
import json
import subprocess

from lf_protocol import (GEN,SHA,GID,Wait,key,fields,projection,need,digest,same,native_ad,isint,
                         valid,check_lease,verify_native)
from lf_parallel import native_attempt,native_checked,native_state,peer_record,NATIVE_LEASE
from lf_resident import queue
from lf_wait_v1 import public_grant,stamp,check_terminal


def cold(c,r,row):
    stored=r.get("held")
    gid=row["globaljobid"]
    need(valid(gid,GID) and fields(row,dict(projection(native_ad(c)),procid=0,
         clusterid=int(GID.fullmatch(gid)[1]),jobleaseduration=NATIVE_LEASE))
         and same(row.get("numjobstarts",0),0) and not row.get("remotehost")
         and (not stored or gid==stored["GlobalJobId"]),"not this cold ticket")
    F=r.get("release_at")
    _,_,T,_=native_state(row,c["slot"])
    if F is None:
        need(not row.get("lastremotehost") and T is None and same(row.get("numshadowstarts",0),0),
             "cold ticket has a prior match")
    else:
        need(stored is not None and (T is None or isint(T,F,F+44)) and
             isint(row.get("numshadowstarts",0),0,1),"other match before execution")
    if r.get("send_reply"):
        need(r["send_reply"]["job"]==str(row["clusterid"])+".0","different cold submit reply")
    return gid


def native_history(c,r,row,result,now):
    h=r["held"]
    start=r["start"]
    expected=stamp(public_grant(c,h,r["release_at"]),start)
    code=check_terminal(result,expected)
    need(fields(row,dict(projection(native_ad(c)),globaljobid=h["GlobalJobId"],clusterid=h["ClusterId"],
               procid=0,jobstatus=4,numjobstarts=1,jobleaseduration=NATIVE_LEASE,jobcurrentstartdate=start,
               lastremotehost=c["slot"],exitbysignal=False,exitcode=code)) and
         isint(row["completiondate"],start,now+2) and r["exit"]["manifest_sha256"]==result["manifest_sha256"]
         and (result["outcome"]=="ok")== (r["exit"]["reason"]=="OK" and same(r["exit"]["exit_code"],0)),
         "different or incomplete native history")
    return digest(row)


class Custody:
    def __init__(self,guard,site,reporter):
        self.guard,self.site,self.report=guard,site,reporter
        self.i,self.store,self.gates=guard.i,guard.store,guard.gates
        self.sup,self.now=guard.sup,guard.now
        self.read_authority=guard.read_authority
        self.alert=reporter.alert

    def approved_peers(self,c):
        try:
            return self.guard.eval_peers(c)[1]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise Wait("@@DEFAULT_TEAM@@ evidence changed before development submission") from exc

    def eval_ticket(self,c):
        """The long ticket whose own exception is in the live policy. One that only waits Held has none yet,
        and one that is retired has none any more, although both are still the active claim."""
        import os
        import long_carry
        claim=long_carry.claim()
        if claim is None:
            return None
        ticket,base=claim
        bound,binding,gone,going=(os.path.lexists(base/name) for name in
            ("hold-bind-done.json","hold-bind-intent.json","hold-retire-done.json","hold-retire-intent.json"))
        if binding!=bound or going!=gone:
            raise Wait("@@DEFAULT_TEAM@@ limits are changing")
        return ticket if bound and not gone else None

    def verify_base(self,c,sha):
        from long_short.short_policy import current_short
        import long_policy
        t=self.eval_ticket(c)
        baseline=current_short()
        approved=baseline if t is None else long_policy.hold(baseline,baseline,t)
        return digest(approved)==sha

    def guard_policy(self,c,install):
        need(self.guard.module.QUEUE_MUTATION_HELD.get() and
             self.guard.client.inspect()==self.guard.client.binding,"uncontrolled policy change")
        if install:
            self.guard.eval_first(c)
            if not self.i.open_for(c["return_by"]) or not self.sup.admission_open():
                raise Wait("intake closed before policy change")
        else:
            r=self.store.snapshot()["allocations"][c["allocation_id"]]
            need(same(r["key"],key(c)) and r.get("site_release",{}).get("site_state")=="FREED"
                 and r["history"]["transfer_done"] is True,"still occupied")

    def isolate(self,c,r):
        self.alert(c["allocation_id"],"job retained for reconciliation: "+r.get("alarm","unknown"))

    def approved_cancel(self,r,approval):
        # This deployment only delegates unstarted cancellation. Do not signal a running step.
        return (r["state"] in ("PENDING","ARMED","HELD") and not r.get("start") and
                self.i.order["allow_cancel_cold"] is True and same(approval,dict(
                   go=self.i.order["rollback_go"],key=r["key"],action="cancel-cold")))

    def reconciled(self,r):
        # A contradictory identity must not be retried by the automatic driver.
        return False

    def retention(self,r,approval):
        need(approval is None and r.get("release"),"only recorded retention is readable")
        return dict(key=r["key"],retention_id=r["release"]["retention_id"],protect=True)

    def cold_cancel_approved(self,c,r):
        return (self.i.order["allow_cancel_cold"] is True and r["state"]=="DRAINING"
                and r["reason"] in ("CANCELLED","EXPIRED","REJECTED") and not r.get("start")
                and "send_intent" in r and same(r["key"],key(c)) and r["exit"]["writer_gone"] is True
                and r["exit"]["started_at"] is None)

    def remove_cold_once(self,c,r,obs):
        row=projection(obs["row"])
        gid=cold(c,r,row)
        if row["jobstatus"]==3:
            return
        need(row["jobstatus"] in (1,5) and self.cold_cancel_approved(c,r),"not cancellable")
        from peers import require_releasable
        with self.guard.lock(self.sup.root):
            require_releasable(gid)
            live=[x for x in queue(self.sup) if x.get("cirunid")==c["allocation_id"]]
            if not live:
                return
            current,=live
            with native_checked(current):
                if r.get("held"):
                    native_attempt(c,r["held"],current,r.get("release_at"),self.now())
                if current["jobstatus"] not in (1,5) or current.get("remotehost") or not same(current.get("numjobstarts",0),0):
                    raise Wait("cold removal precondition changed")
                need(cold(c,r,current)==gid,"changed cold ticket")
            from long_policy import pred
            condition=pred(dict(native_ad(c),ClusterId=row["clusterid"],GlobalJobId=gid,ProcId=0,
                                JobLeaseDuration=NATIVE_LEASE,JobStatus=current["jobstatus"]))
            condition+=" && (isUndefined(NumJobStarts) || NumJobStarts =?= 0)"
            for name in ("RemoteHost","LastRemoteHost","JobCurrentStartDate","NumShadowStarts"):
                # A failed initial match can leave attributes behind even with zero execution starts.
                field=name.lower()
                if current.get(field) is None:
                    condition+=" && isUndefined("+name+")"
                else:
                    condition+=" && ("+name+" =?= "+json.dumps(current[field])+")"
            intent=dict(key=key(c),job=gid,where=digest(condition),order=self.i.pin["order_sha256"])
            with self.gates.transaction() as db:
                removals=db.setdefault("cold_remove",{})
                if gid in removals:
                    previous=removals[gid]
                    # The original order is evidence of the one attempted removal.
                    need(type(previous) is dict and valid(previous.get("order"),SHA) and
                         same(previous,dict(intent,order=previous["order"])),"different removal attempt")
                    return
                removals[gid]=intent
            subprocess.run([*self.sup.submit_exec,"/usr/bin/condor_rm","-constraint",condition],
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           timeout=8,check=True)

    def _receipt(self,c,r,job,starts,ended,sha,ok):
        e=r["exit"]
        need(fields(e,dict(writer_gone=True,transfer_done=True)) and valid(e["manifest_sha256"],SHA),
             "unverified exit")
        # A complete native lookup plus the local site receipt is followed by S.free under site.lock.
        # Site returns a separate release digest only once its unit, transfer and cgroup are gone.
        pending=[x for x in queue(self.sup) if x.get("globaljobid")==job or x.get("cirunid")==c["allocation_id"]]
        need(len(pending)<=1,"multiple native rows remain")
        if pending:
            with native_checked(pending[0]):
                need(job is not None and pending[0]["globaljobid"]==job,"other native row remains")
                if r.get("held"):
                    native_attempt(c,r["held"],pending[0],r.get("release_at"),self.now(),r.get("start"))
                else:
                    cold(c,r,pending[0])
                raise Wait("same native row remains during retirement")
        return dict(key=key(c),job=job,starts=starts,ended_at=ended,manifest_sha256=e["manifest_sha256"],
                    history_sha256=sha,transfer_done=True,idle=True,native_ok=ok,accepted=ok,
                    retention_id="lf-"+digest([key(c),e["manifest_sha256"]]))

    def never_started_history(self,c,r,obs):
        need(not r.get("start") and r["exit"]["started_at"] is None,"possible running writer")
        if obs is None:
            if r.get("send_intent") or r.get("held") or r.get("send_reply"):
                # No record in history is not proof that a lost submit failed.
                return None
            proof=dict(key=key(c),never_sent=True,armed_revision=r["armed_revision"],exit=digest(r["exit"]))
            return self._receipt(c,r,None,0,self.now(),digest(proof),False)
        row=projection(obs["row"])
        job=cold(c,r,row)
        need(obs["source"]=="history" and same(row["jobstatus"],3)
             and isint(row.get("completiondate"),r["send_intent"],self.now()+2),"missing removed history")
        return self._receipt(c,r,job,0,row["completiondate"],digest(row),False)

    def verify_history(self,c,r,row,result):
        sha=native_history(c,r,row,result,self.now())
        return self._receipt(c,r,row["globaljobid"],1,row["completiondate"],sha,result["outcome"]=="ok")

    def reader(self,r):
        """Pass a stable, independently observed writer to the outer carry inspection."""
        from lf_resident import settling
        c=r["contract"]
        evidence=self.site.evidence(c)
        expected=dict(key=key(c),handle=r["handle"],native_start=r["start"],
                      lease={k:r["lease"][k] for k in ("lease_id","fence","claimed_at","instance_id")})
        lease=evidence["lease"]
        now=self.now()
        need(fields(evidence,dict(key=key(c),slot=c["slot"],job=r["held"]["GlobalJobId"],
             writer_sha256=digest(expected),native_start=r["start"],handle=r["handle"],latch="OPEN",
             gate_closed=True,site_state="CONSUMED",permit_verified=True,limits_verified=True,
             transfer_pending=False,booking_active=True,heartbeat_independent=True,term_at=r["term_at"]))
             and fields(lease,expected["lease"]) and isint(evidence["heartbeat_at"],now-19,now)
             and isint(evidence["observed_at"],now-19,now),"other writer during renewal")
        check_lease(lease,r["start"],now,c["hard_until"])
        if not same(lease,r["lease"]):
            need(lease["lease_until"]>=r["lease"]["lease_until"],"older lease")
            raise settling("same lease just advanced")
        matching=[x for x in queue(self.sup) if x["globaljobid"]==evidence["job"] or x.get("cirunid")==c["allocation_id"]]
        need(len(matching)<=1,"duplicate developer rows")
        if not matching:
            raise settling("waiting for developer queue or history")
        ref=peer_record(c,r["held"],matching[0],r["release_at"],r["start"])
        return dict(ref,lease=lease,handle=r["handle"],carry_authorized=True,approved=True,stable=True,
                    phase="EXECUTING",identity_proven=True,consumed=True,transfer=False,gate_closed=True,
                    observed_at=evidence["observed_at"],watch_until=evidence["watch_until"],hard_until=c["hard_until"])

"""Adapter for the existing Mac supervisor, submit transport and rotation callbacks.
Deployment dependencies are explicit. Never fall through to the older direct Runner.
"""
import base64
import json
import re
import time
from contextlib import contextmanager
from lf_protocol import (GEN, GID, LONG, SHORT, SLOTS, SHA, need, valid, fields, projection,
                         native_ad, digest, encode, decode, verify_native, check_lease, key, isint, same, Wait)
from lf_policy import scope
from lf_wait_v1 import public_grant, check_terminal, stamp
from lf_parallel import NATIVE_LEASE, peer_record

NATIVE_FIELDS = ("GlobalJobId ClusterId ProcId JobStatus NumJobStarts JobCurrentStartDate HoldReasonCode "
                 "RemoteHost LastRemoteHost Owner User CIWorkload CIRunId @@NAMESPACE_UPPER@@Generation @@NAMESPACE_UPPER@@ContractSHA256 "
                 "@@NAMESPACE_UPPER@@BusinessKey JobPrio JobUniverse Cmd TransferExecutable ShouldTransferFiles RequestCpus "
                 "RequestGpus RequestMemory RequestDisk AllowedExecuteDuration JobLeaseDuration")
# What the program beside the scheduler says when the question went unanswered, or the row was just moving from the queue to the history.
UNREAD = re.compile("timeout|TimeoutExpired|native-exit-[0-9]+|ambiguous-long-row")
EVAL_FIELDS = (" NumShadowStarts @@NAMESPACE_UPPER@@ShortGrant @@NAMESPACE_UPPER@@EvalCpus @@NAMESPACE_UPPER@@EvalMemoryMiB"
               " @@NAMESPACE_UPPER@@EvalDiskMiB @@NAMESPACE_UPPER@@EvalSeconds")


def queue(sup):
    return [projection(r) for r in sup.rows("condor_q",["-allusers","-nobatch"],(NATIVE_FIELDS+EVAL_FIELDS).replace(" ",","))]


def station(rows, site, cfg, binding, original, enabled=True):
    """Only remove a proven developer ad before the original two-slot (or Mac single-slot) check."""
    if not enabled:
        return original(rows)
    name=SLOTS[site]
    machine=name.split("@",1)[1]
    ads=[projection(r) for r in rows]
    legacy={SHORT,LONG} if site=="nodeb" else {"slot1@@@LOCAL_MACHINE@@"}
    need(len(ads)==len(legacy)+1 and {a["name"] for a in ads}==legacy|{name},"station inventory")
    auth="@@REMOTE_EP_IDENTITY@@" if site=="nodeb" else "@@LOCAL_EP_IDENTITY@@"
    need(all(fields(a,{"machine":machine,"authenticatedidentity":auth+"@compute.internal",
                       "@@NAMESPACE@@generation":GEN,"myaddress":binding["address"],
                       "daemonstarttime":binding["daemon_start"],"gpus":0}) for a in ads),"station identity")
    dev,=[a for a in ads if a["name"]==name]
    from lf_protocol import NODEB_SLOT,NODEB_DISK
    specs=([dict(cpus=NODEB_SLOT[0],memory_mib=NODEB_SLOT[1],disk_mib=NODEB_DISK)]
           if site=="nodeb" else [v["limits"] for v in cfg[site].values()])
    need(fields(dev,dict(cpus=max(s["cpus"] for s in specs),memory=max(s["memory_mib"] for s in specs)))
         and isint(dev["disk"],max(s["disk_mib"] for s in specs)*1024),"invalid slot resources")
    return original([a for a in ads if a["name"]!=name]),dev


def active_set(rows, expected, now, target=None, rotating=False):
    """Expected signatures come from independently accepted approvals and execution receipts."""
    actual=[projection(row) for row in rows]
    by_id={r["globaljobid"]:r for r in actual}
    need(len(by_id)==len(actual)==len(expected) and len(actual)<=3 and
         set(by_id)=={p["job"] for p in expected},"unexplained native rows")
    slots=set()
    for p in expected:
        gid=p["job"]
        row=by_id[gid]
        slot=p["slot"]
        need(valid(gid,GID) and slot in {SHORT,LONG,*SLOTS.values()} and slot not in slots,
             "duplicate slot or malformed identity")
        slots.add(slot)
        sig=projection(p["signature"])
        required=set(NATIVE_FIELDS.lower().split())-{"holdreasoncode","lastremotehost","remotehost",
                 "numjobstarts","jobstatus","jobcurrentstartdate","jobleaseduration"}
        need(required<=set(sig) and fields(row,sig) and sig["globaljobid"]==gid
             and fields(row,dict(jobstatus=2,numjobstarts=1,remotehost=slot,jobcurrentstartdate=p["T"])),
             "active signature mismatch")
        need(p["approved"] is True and p["gate_closed"] is True and p["identity_proven"] is True and
             p["transfer"] is False and p["stable"] is True and p["phase"]=="EXECUTING"
             and isint(p["observed_at"],now-(19 if slot in SLOTS.values() else 74),now), "unstable peer")
        if slot in SLOTS.values():
            check_lease(p["lease"],p["T"],now,p["hard_until"])
            need(fields(row,dict(jobleaseduration=NATIVE_LEASE)) and p["watch_until"]>now
                 and p["lease"]["lease_until"]>now+15 and p["consumed"] is True,
                 "developer owner fence")
        if rotating:
            need(slot!=SHORT and p["carry_authorized"] is True, "not a carryable job")
    if target:
        if target in slots or len(by_id)==3 or (target==LONG and SHORT in slots):
            raise Wait("no admission capacity")
    return by_id


def settling(reason):
    import dev_hooks
    exc=getattr(dev_hooks,"Settling",None)
    need(isinstance(exc,type) and issubclass(exc,dev_hooks.Deferred),"missing upstream settling interface")
    return exc(reason)


def retired(r):
    """Application delivery is independent. Both physical proofs and the same attempt are mandatory."""
    h=r.get("history")
    freed=r.get("site_release")
    receipt=r.get("exit")
    if not (h and freed and receipt):
        return False
    held=r.get("held")
    expected=held["GlobalJobId"] if held else None
    return (r["state"] in ("DRAINING","RELEASED","RECONCILE") and
            fields(h,dict(key=r["key"],idle=True,transfer_done=True,job=expected,
                 starts=1 if r.get("start") else 0,manifest_sha256=receipt["manifest_sha256"])) and
            valid(h["history_sha256"],SHA) and fields(receipt,dict(writer_gone=True,transfer_done=True)) and
            fields(freed,dict(site_state="FREED")) and valid(freed["release_sha256"],SHA))


class Carry:
    """The parallel validator must see exactly the same full inventory as the development validator."""
    def __init__(self, control, eval_check, reader, clock):
        self.control,self.eval_check,self.reader,self.clock=control,eval_check,reader,clock

    def inspect(self,sup,locator,previous=None,*,phase=None):
        # The outer before/after observer owns one 45 s clock, one read per two seconds.
        try:
            return self._inspect(sup,locator,previous,phase=phase)
        except Wait as exc:
            raise settling("private store in motion") from exc

    def _inspect(self,sup,locator,previous=None,*,phase=None):
        need(phase in (None,"before","anchor","after"),"unknown renewal phase")
        now=self.clock()
        rows=[projection(r) for r in sup.queue()]
        need(len(rows)<=3 and len({r["globaljobid"] for r in rows})==len(rows),"rotation inventory")
        dev=[]
        for record in self.control.store.snapshot()["allocations"].values():
            if record["state"] in ("RELEASED","REJECTED") or "send_intent" not in record or retired(record):
                continue
            c=record["contract"]
            self.control.verify(c)
            if record["state"]=="DRAINING" and "held" in record:
                held=verify_native(c,record["held"],held=True)
                own=[r for r in rows if r["globaljobid"]==held["GlobalJobId"]]
                if own:
                    need(fields(own[0],projection(native_ad(c))) and
                         own[0].get("numjobstarts",0) in (0,1),"identity drift during return")
                if previous and record.get("start"):
                    old=previous["dev"][held["GlobalJobId"]]
                    need(old[:4]==[c["slot"],record["start"],record["handle"],record["lease"]["fence"]],
                         "changed writer during retirement")
                raise settling("same ticket is returning")
            need(record["state"]=="EXECUTING" and not record.get("cancel") and
                 c["return_by"]<=min(locator,c["locator_until"]),"unsettled job during rotation")
            try:
                p=self.reader(record)
            except (ValueError,KeyError,Wait,TimeoutError,ConnectionError) as exc:
                current=self.control.store.snapshot()["allocations"][c["allocation_id"]]
                if (current["key"]==record["key"] and current["held"]==record["held"] and
                        (current["state"] in ("DRAINING","RELEASED") or
                         isinstance(exc,(Wait,TimeoutError,ConnectionError)))):
                    raise settling("refreshing developer proof") from exc
                raise
            need(p["job"]==record["held"]["GlobalJobId"] and p["slot"]==c["slot"]
                 and p["T"]==record["start"] and p["handle"]==record["handle"]
                 and fields(p["lease"],{k:record["lease"][k] for k in ("lease_id","fence","instance_id")})
                 and fields(projection(p["signature"]),projection(native_ad(c))), "owner changed")
            matching=[r for r in rows if r["globaljobid"]==p["job"]]
            if not matching or matching[0]["jobstatus"] in (4,6):
                current=self.control.store.snapshot()["allocations"][c["allocation_id"]]
                need(current["state"] in ("DRAINING","RELEASED") and record["held"]==current["held"]
                     and current["key"]==record["key"],"disappearance without same-run retirement")
                raise settling("waiting for matching native history")
            live,=matching
            ref=peer_record(c,record["held"],live,record["release_at"])
            need(same(ref["T"],p["T"]) and fields(ref["signature"],projection(p["signature"])),
                 "drifted native signature")
            dev.append(p)
        known={p["job"] for p in dev}
        active_set([r for r in rows if r["globaljobid"] in known],dev,now,rotating=True)
        need(len(known)==len(dev),"repeated controller ticket")
        eval_record=self.eval_check(sup,rows,locator,previous["eval"] if previous else None,
                                    **({"phase":phase} if phase else {}))
        need(same(eval_record["ids"],sorted(r["globaljobid"] for r in rows)) and
             all(p["slot"].split("@",1)[1] in ("@@REMOTE_MACHINE@@","@@LOCAL_MACHINE@@") and
                 (("nodeb" if p["slot"]==SLOTS["nodeb"] else "mac")+"/development")
                 in eval_record.get("peers",{}) for p in dev),
             "upstream did not verify complete queue")
        frozen={p["job"]:[p["slot"],p["T"],p["handle"],p["lease"]["fence"],digest(p["signature"])] for p in dev}
        if previous:
            need(set(frozen)<=set(previous["dev"]), "new launch during pause")
            for job,identity in previous["dev"].items():
                if job in frozen:
                    need(frozen[job]==identity,"job changed while paused")
                else:
                    need(any(retired(r) and r["history"].get("job")==job and
                             r["contract"]["slot"]==identity[0] and r["start"]==identity[1] and
                             r["handle"]==identity[2] and r["lease"]["fence"]==identity[3] for r in
                             self.control.store.snapshot()["allocations"].values()),"lost job at cut")
        return dict(eval_record,ids=sorted(r["globaljobid"] for r in rows),eval=eval_record,dev=frozen)

    def stage(self,sup,locator,probe,mutate):
        need(not sup.admission_open(),"missing admission pause")
        proof=probe()
        need(fields(proof,dict(site="nodeb",generation=GEN,reachable=True)) and
             isint(proof["observed_at"],self.clock()-2,self.clock()),"unavailable @@REMOTE_NODE@@ before stage")
        before=self.inspect(sup,locator)
        need(not sup.admission_open(),"pause lost")
        mutate(before)
        need(not sup.admission_open(),"pause lost")
        return self.inspect(sup,locator,previous=before)


class Native:
    """The injected Home bridge supplies existing mutation lock, signed policy inputs and site access."""
    def __init__(self,base,client,sup,bridge,clock):
        self.base,self.client,self.sup,self.b,self.now=base,client,sup,bridge,clock
        for name in ("arm_status","retention","approved_cancel","alert","reconciled","revision","host_sample"):
            setattr(self,name,getattr(bridge,name))

    def fence(self,c):
        v=self.b.read_authority(c)
        now=self.now()
        need(self.client.inspect()==self.client.binding and fields(v,dict(key=key(c),generation=GEN))
             and self.sup.p["submit_container_id"]==self.client.p["submit_id"],"changed submit identity")
        if not (self.sup.admission_open() and
             fields(v,dict(stop=False,pause=False,transport_busy=False,
                           shadow_ready=True,retired_a2=True,station_ready=True,approved=True,
                           baseline_verified=True,no_pending_send=True)) and
             isint(v["at"],now-2,now) and v["activated_at"]+90<now
             and c["cutoff"]+30<=v["renew_at"]-300 and c["return_by"]<=v["locator_until"]
             and v["lease_until"]>now+90):
            raise Wait("admission paused")
        # read_authority checked the queue within the original mutation lock.
        self.sup.schedd()

    def _op(self,c,op,peers=(),**body):
        need(op in ("stage","send","lookup","fetch") and self.client.inspect()==self.client.binding,
             "wrong Submit transport")
        source=self.base.program(c,peers)
        data=encode(dict(action="long-"+op,a2=scope(c),
                         schedd_address_sha256=self.client.p["schedd_address_sha256"],**body))
        raw=self.client.command(["container","exec","-i","--user","1000:1000",
                     self.client.p["submit_id"],"/usr/bin/python3","-IBS","-c",source.decode()],data)
        try:
            got=decode(raw)
        except (UnicodeError,json.JSONDecodeError) as exc:
            raise Wait("uncertain native response") from exc
        if got.get("ok") is not True:
            if op in ("stage","send"):
                raise Wait("native response uncertain")
            # Everything else contradicts the ticket.
            if UNREAD.fullmatch(str(got.get("error"))):
                raise Wait("scheduler did not answer: "+got["error"])
            need(False,"native observation: "+str(got.get("error"))[:80])
        return got["value"]

    def lookup(self,c):
        pending=self.b.journal.snapshot().get("intake")
        if pending and same(pending["key"],key(c)):
            self.b.restore_intake(c,self.base.gate,self.base.submit_gate)
        return self._op(c,"lookup")["observation"]

    def peers(self,c,held=None):
        rows=queue(self.sup)
        if held:
            own,=[r for r in rows if r["globaljobid"]==held["GlobalJobId"]]
            need(fields(own,dict(jobleaseduration=NATIVE_LEASE)) and
                 same(verify_native(c,own,held=True),held),"held drift")
            rows=[r for r in rows if r is not own]
        proofs=self.b.approved_peers(c)
        active=[p for p in proofs if p["phase"]!="HELD"]
        waiting=[dict(projection(p["signature"]),globaljobid=p["job"],jobstatus=5,holdreasoncode=15,numjobstarts=0)
                 for p in proofs if p["phase"]=="HELD" and p["approved"] is True and isint(p["observed_at"],self.now()-74,self.now())]
        rest=[r for r in rows if r["globaljobid"] not in {w["globaljobid"] for w in waiting}]
        # An @@DEFAULT_TEAM@@ ticket that only waits holds no slot. It must still be there, and still wait, at the very last look.
        if len(rows)>2 or len(rows)-len(rest)!=len(waiting) or not all(
                any(fields(r,w) and not r.get("remotehost") and not r.get("lastremotehost") for r in rows) for w in waiting):
            raise Wait("@@DEFAULT_TEAM@@ changed before development submission")
        active_set(rest,active,self.now(),target=c["slot"])
        return [dict(projection(p["signature"]),jobstatus=2,remotehost=p["slot"],numjobstarts=1,
                     jobcurrentstartdate=p["T"]) for p in active]+waiting

    def issue_marked(self,c,mark):
        with self.b.queue_lock():
            self.fence(c)
            peers=self.peers(c)
            self.b.limits.verify(self.b.permit.eval_ticket(c))
            at=self.now()
            gate,until=self.base.submit_gate(c,at)
            with self.b.temporary_gate(c,self.base.gate,gate,until,at):
                inputs=dict(address=self.sup.p["schedd_address"],deadline=until,gate_sha256=digest(gate))
                staged=self._op(c,"stage",peers,**inputs)
                need(set(staged)=={"dump_sha256"} and valid(staged["dump_sha256"],SHA),"invalid staged input")
                with self.b.journal.transaction() as db:
                    record=dict(key=key(c),dump_sha256=staged["dump_sha256"])
                    old=db.setdefault("stages",{}).setdefault(c["allocation_id"],record)
                    need(same(old,record),"other staged dump")
                self.fence(c)
                if self.now()>=until or not same(peers,self.peers(c)):
                    raise Wait("queue drift before send")
                self.b.permit.guard.eval_first(c)
                mark()
                return self._op(c,"send",peers,**inputs,**staged)

    def release(self,c,held,F):
        from peers import require_releasable
        with self.b.queue_lock():
            require_releasable(held["GlobalJobId"])
            self.fence(c)
            self.peers(c,held)
            self.b.hold_change(c,held,F,install=True)
            self.b.open_matcher(c,held,F,self.b.matcher_image(c,held,F))
            self.fence(c)
            self.peers(c,held)
            need(self.now()<F+45 and self.b.readback(c,held,F) is True,"matcher did not open")
            self.b.permit.guard.eval_first(c)
            clause=dict(native_ad(c),ClusterId=held["ClusterId"],GlobalJobId=held["GlobalJobId"],ProcId=0,
                        JobStatus=5,HoldReasonCode=15,JobLeaseDuration=NATIVE_LEASE)
            expression=" && ".join("("+k+" =?= "+json.dumps(v)+")" for k,v in clause.items())
            expression+=f" && isUndefined(RemoteHost) && ((NumJobStarts =?= 0) || isUndefined(NumJobStarts)) && time() < {F+45}"
            self.sup.native("condor_release","-constraint",expression)

    def close(self,c,running=None):
        self.b.close_matcher(c,running)

    def check_owner(self,c,running):
        need(self.b.owner_verified(c,running) is True,"owner identity")

    def retire(self,c,r):
        # A missing queue row alone cannot be used to free an allocation.
        obs=self.lookup(c)
        if obs and obs["source"]=="queue":
            if not r.get("start") and self.b.cold_cancel_approved(c,r):
                self.b.remove_cold_once(c,r,obs)
            return None
        if not r.get("start"):
            return self.b.never_started_history(c,r,obs)
        if not obs:
            return None
        row=projection(obs["row"])
        need(obs["source"]=="history" and fields(row,dict(projection(native_ad(c)),
             globaljobid=r["held"]["GlobalJobId"],lastremotehost=c["slot"],numjobstarts=1,
             jobstatus=4,exitbysignal=False)), "native retirement")
        data=self._op(c,"fetch",global_job_id=r["held"]["GlobalJobId"])
        raw=base64.b64decode(data["result"],validate=True)
        need(len(raw)==data["size"] and digest(raw)==data["sha256"],"return byte mismatch")
        result=decode(raw)
        grant=public_grant(c,r["held"],r["release_at"])
        need(check_terminal(result,stamp(grant,r["start"]))==row["exitcode"] and
             result["manifest_sha256"]==r["exit"]["manifest_sha256"],"wrong terminal")
        return self.b.verify_history(c,r,row,result)

    def remove_exception(self,c,r):
        with self.b.queue_lock():
            self.b.hold_change(c,r.get("held"),r.get("release_at"),install=False)

    def isolate(self,c,r):
        self.b.isolate(c,r)

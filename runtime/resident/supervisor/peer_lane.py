"""Private declared @@DEFAULT_TEAM@@ client only. No general-purpose intake readiness."""
import json
import os
import sys
import time
from joint import ADMIN,STATE,decode,pinned,encoded,directory
from coexist import LONG, GEN, need, matches
from order_model import DECLARED_FIELDS, SLOT, wall
import long_carry as c
import peers
import dev_hooks as dev
from pool import classify
from protected_io import save


def signal_wait(root,blocker,blocked,reason,until,now,seconds=23):
    # Recheck estimate is not a promise that the job will have finished.
    event=dict(event="deferred",blocker=blocker,blocked=blocked,reason=reason,at=now,
               estimated_recheck=now+seconds,wait_seconds=seconds,upper_bound=until,
               estimate="recheck only; awaiting signed observation or terminal proof")
    print("@@NAMESPACE_UPPER@@_ALERT "+json.dumps(event,sort_keys=True),file=sys.stderr,flush=True)
    try:
        save(root/"peer-wait.json",event,replace=True)
    except (OSError,ValueError):
        pass


def current(call,run=None):
    from finish import confirmed
    from long_bind import Limits
    need(c.retired() and confirmed(call),"missing A2 closure or changed history")
    active=c.claim()
    checker=Limits(call)
    signature=checker.verify(active[0] if active else None)
    if active:
        old=c.file(active[1]/"hold-bind-done.json")
        if "eval_after" in old or signature!=old["after"]:
            from long_ticket import digest
            need(old.get("eval_after",old["after"])==digest(checker.component(active[0])),
                 "different long HOLD component")
        else:
            need(old["after"]==signature,"long HOLD binding changed")
    need(active==c.claim(),"owner changed during policy check")
    # Only the short component survives a long retirement. Keep the actual combined
    # digest separately. Re-arming an unstarted Held after a resource wait must not
    # require replacing its receipt or changing its protected grant.
    from long_ticket import digest
    baseline=digest(checker.base)
    if run is not None:
        path=directory(run.path)/("short-hold-"+signature+".json")
        proof=dict(run=run.run,contract=run.contract,short=baseline,effective=signature,
                   peer=c.identity(active[0]) if active else None)
        if not os.path.lexists(path):
            save(path,proof)
        need(encoded(c.file(path))==encoded(proof),"different component receipt")
    return "after-a2",baseline


def heartbeat(t,now,row=None):
    if row is None:
        row=c.file(ADMIN/"active-readback.json")
    need(matches(row,dict(generation=GEN,schema="@@NAMESPACE@@.production-active/1",phase="closed",
                          job=None,grant_sha256=None,peer=c.identity(t)))
         and type(row["observed_at"]) is int and -3<=now-row["observed_at"]<15,
         "no current healthy long observation heartbeat")
    return row


def stable(t,base,row,now):
    need(not any(os.path.lexists(folder/name) for folder in (c.ROOT,base)
                for name in ("STOP","revoked.json","attention.json","retired.json","abandoned.json",
                             "remove-intent.json","hold-retire-intent.json")),"long fenced or finishing")
    owner=c.file(directory(c.OWNER_ROOT)/(t.run+".json"))
    watch=c.file(base/"observed.json")
    law=c.file(STATE/"hot-runtime.json")
    need(matches(law,dict(generation=GEN,fixed_routes=["C","S","E"])) and
         matches(c.file(base/"start-intent.json"),{**c.identity(t),"starts":1,"slot":LONG,
                 "started_at":owner["native_start"]}) and
         c.validate(t,row,owner,watch,c.released(t,base),now,law["locator_until"])=="running",
         "no verified running peer")
    heartbeat(t,now)
    return {**t.signature,"remotehost":LONG,"jobstatus":2,"numjobstarts":1,
            "jobcurrentstartdate":owner["native_start"]}


def roster(run,sup,active,expect):
    need(sup.admission_open() and sup.pending() is None and c.retired(),"paused, pending or A2 not retired")
    rows=sup.queue()
    claims=[]
    if active:
        claims.append(peers.long_ref(active[0]))
    else:
        from long_entry import prior_settled
        prior_settled()
    if expect:
        original=run.kept("native-held.json")
        need(original and original["run"]==run.run and encoded(original["scope"])==encoded(run.scope),
             "no protected short Held receipt")
        row=original["native"]
        short=peers.short_ref(run.scope,row["globaljobid"])
        need(matches(row,{**short.signature,**c.HELD}) and run.arming in (None,short.job),
             "different Held short")
        claims.append(short)
    extra,remote,dev_manifest=peers.development(sup,rows,"short",claims)
    if dev_manifest or hasattr(run,"_dev_manifest"):
        previous=getattr(run,"_dev_manifest",None)
        if previous is not None:
            peers.consistent(dev_manifest,previous)
        run._dev_manifest=dev_manifest
    if not expect:
        peers.prospective([*claims,*extra],run.run,run.contract,run.scope["key"])
    grouped=classify(rows,[*claims,*extra])
    if expect:
        mine=grouped[short.key]
        need(matches(mine,c.HELD) and not mine.get("remotehost") and not mine.get("lastremotehost")
             and mine.get("numshadowstarts",0)==0,"short no longer originally Held")
        if run.arming:
            need(mine["@@NAMESPACE@@shortgrant"]==peers.token(short),"short limit binding changed")
    members=[]
    projections=[]
    if active:
        t,base=active
        need(t.run!=run.run and t.key!=run.scope["key"] and t.binding_hash!=run.contract,
             "duplicate business identity")
        projections.append(stable(t,base,grouped["nodeb","long"],time.time()))
        members.append(dict(role="long",run=t.run,job=t.job,contract=t.binding_hash))
    projections.extend(remote)
    # Developer rows remain in the native inventory, not the @@DEFAULT_TEAM@@ co-signature.
    c.station(sup,{("Claimed","Busy")} if active else {("Unclaimed","Idle")})
    need(sup.admission_open() and c.claim()==active,"changed peer or rotation pause")
    return members,projections


def supervisor():
    from supervisor import JOB_FIELDS, SLOT_FIELDS, Supervisor

    original = JOB_FIELDS.split()
    fields = list(dict.fromkeys([*original, *DECLARED_FIELDS.values(), "@@NAMESPACE_UPPER@@ShortGrant", "JobLeaseDuration"]))
    if fields == original:
        return Supervisor(ADMIN)

    # Keep the selected Supervisor's native query deadline under the queue lock.
    class EvalSupervisor(Supervisor):
        def queue(self, exact=None):
            args = ["-allusers", "-nobatch"]
            if exact:
                args.append(exact)
            return self.rows("condor_q", args, " ".join(fields))

        def rows(self, tool, args, attributes):
            rows = super().rows(tool, args, attributes)
            if tool == "condor_status" and attributes == SLOT_FIELDS:
                slot = dev.SLOTS["nodeb"]
                if len(rows) == 3 and {row.get("name") for row in rows} == {SLOT, LONG, slot}:
                    return [row for row in rows if row["name"] != slot]
            return rows

    return EvalSupervisor(ADMIN)


def inspect(run,expect):
    active=c.claim()
    try:
        return roster(run,supervisor(),active,expect)
    except Exception as problem:
        if active:
            t,_=active
            signal_wait(peers.SHORT,t.run,run.run,str(problem)[:140] if isinstance(problem,ValueError)
                        else type(problem).__name__,t.return_by,int(time.time()))
        raise


def private_view(profile,raw):
    """Feed only this @@DEFAULT_TEAM@@ invocation into the full, unmodified station/lease checks."""
    active=c.claim()
    if not active:
        state=decode(raw)
        if state.get("phase")!="closed" or "development" not in (state.get("peer") or {}):
            return state
        sup=supervisor()
        seen=peers.audit(sup,sup.queue(),phase="short")
        peers.development_heartbeat(state,seen)
        need(profile["site"]=="nodeb" and profile["template"]=="@@REMOTE_TEMPLATE@@"
             and sup.admission_open() and not c.claim() and sup.pending() is None,"private route changed")
        c.station(sup,{("Unclaimed","Idle")})
        return dict(schema="@@NAMESPACE@@.production-active/1",generation=GEN,phase="short-only",
                    observed_at=state["observed_at"],schedd=sup.schedd(),sites={"nodeb":sup.station("nodeb")},
                    job=None,grant_sha256=None)
    t,_=active
    need(profile["site"]=="nodeb" and profile["template"]=="@@REMOTE_TEMPLATE@@"
         and heartbeat(t,time.time(),decode(raw)),"no declared short admission")
    sup=supervisor()
    begin=int(time.time())
    schedd=sup.schedd()
    station=sup.station("nodeb")
    c.station(sup,{("Claimed","Busy")})
    need(sup.admission_open() and active==c.claim() and heartbeat(t,time.time())["observed_at"]>=begin-15,
         "peer no longer ready")
    return dict(schema="@@NAMESPACE@@.production-active/1",generation=GEN,phase="short-only",observed_at=begin,
                schedd=schedd,sites={"nodeb":station},job=None,grant_sha256=None)


def private_entry(text):
    # Called only on the verified archived source, inside the r4 adapter process.
    a='        active = decode(raw)\n        now = time.time()'
    b='active["phase"]=="ready"'
    need(text.count(a)==text.count(b)==1,"unreviewed entry")
    return text.replace(a,'        active = private_view(s,raw)\n        now = time.time()').replace(
        b,'active["phase"] in ("ready","short-only")')


CHECK=r'''
def eval_peer_empty(req):
    peers=req["peer_rows"]
    need(req.get("a2_flight") is None and type(peers) is list,"wrong peer scope")
    if not peers:
        return empty()
    expected={row["globaljobid"]:row for row in peers}
    need(len(expected)==len(peers),"duplicate approved peer")
    names=sorted({k for row in peers for k in row})
    raw=native("condor_q","-allusers","-nobatch","-json","-attributes",",".join(names))
    rows=decode(raw)
    need(type(rows) is list and len(rows)==len(expected),"peer changed")
    for native_row in rows:
        row=unique((k.lower(),v) for k,v in native_row.items())
        fields=expected.pop(row["globaljobid"],None)
        need(fields and all(k in row and type(row[k]) is type(v) and row[k]==v
                            for k,v in fields.items()),"peer no longer running")
    return not expected

'''


def native(program):
    start=b"def perform_eval(req):"
    anchor=b'need(observed is None and short_empty(req), "eval-queue-not-clear")'
    need(program.count(start)==program.count(anchor)==1,"wrong native @@DEFAULT_TEAM@@ hook")
    return program.replace(start,CHECK.encode("ascii")+start).replace(
        anchor,anchor.replace(b"short_empty",b"eval_peer_empty"))

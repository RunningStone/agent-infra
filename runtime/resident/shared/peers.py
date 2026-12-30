"""Mac authority-backed roster. Unknown jobs never count as free slots."""
import os
from hashlib import sha256
import dev_hooks as dev
import time
from joint import ADMIN, pinned, decode, directory, encoded
from coexist import LONG, GEN, need, matches
from order_model import NATIVE_FIELDS, GLOBAL, RUN, SHA, REF, SLOT, PROFILE, native_ad, pins, shaped, wall
from pool import Ref, classify, index

SHORT=ADMIN/"eval-declared"
PARTS=("GlobalJobId","@@NAMESPACE_UPPER@@ContractSHA256","AllowedExecuteDuration","CIRunId","@@NAMESPACE_UPPER@@BusinessKey",
       "@@NAMESPACE_UPPER@@EvalSeconds","@@NAMESPACE_UPPER@@EvalCpus","@@NAMESPACE_UPPER@@EvalMemoryMiB","@@NAMESPACE_UPPER@@EvalDiskMiB","JobPrio")


def read(path):
    return decode(pinned(path,65536))


def long_ref(t):
    return Ref("long",t.run,t.binding_hash,t.job,LONG,t.signature)


def short_ref(scope,job):
    need(shaped(job,GLOBAL),"short job id")
    signature={k.lower():v for k,v in native_ad(scope).items()}
    signature.update(globaljobid=job,clusterid=int(GLOBAL.fullmatch(job)[1]),procid=0)
    return Ref("short",scope["run"],scope["contract"],job,SLOT,signature)


def token(ref):
    return "v1|"+"|".join(str(ref.signature[k.lower()]) for k in PARTS)


def short_claim(row,root):
    # The row only selects records. Its Run, spelling and slot never establish permission.
    from peer_permit import permit
    run=row["cirunid"]
    need(shaped(run,RUN),"bad native Run")
    order,approval,contract,_=permit(root/"authority",run)
    scope=pins(order,contract,approval)
    base=directory(directory(root/"runs")/run)
    intent=read(base/"submit-intent.json")
    sent=read(base/"send-intent.json")
    original=read(base/"native-held.json")
    held=original["native"]
    ref=short_ref(scope,held["globaljobid"])
    need(encoded(intent["scope"])==encoded(scope)==encoded(original["scope"])
         and original["run"]==run and matches(held,{**ref.signature,"jobstatus":5,
                 "numjobstarts":0,"holdreasoncode":15}) and not held.get("remotehost")
         and shaped(intent["gate_sha256"],SHA) and matches(sent,dict(deadline=intent["until"],
             gate_sha256=intent["gate_sha256"])) and approval["not_before"]<=intent["at"]<intent["until"]
         and intent["until"]<=approval["not_after"],"unconfirmed short submission")
    n=row["numjobstarts"]
    started=type(n) is int and n==1
    need(type(n) is int and n in (0,1) and type(row["jobstatus"]) is int
         and row["jobstatus"] in (1,2,3,4,5,6,7),"invalid short execution")
    grant=row.get("@@NAMESPACE@@shortgrant")
    release=base/"release-intent.json"
    if os.path.lexists(release) or started or grant:
        mark=read(base/"short-policy.json")
        need(matches(mark,dict(run=run,job=ref.job,contract=contract,key=scope["key"],
                    allowed=wall(order),window="after-a2")) and shaped(mark["policy"],SHA)
             and grant==token(ref),"missing or changed short grant")
    else:
        need(grant=="","missing grant reset")
    if os.path.lexists(release):
        armed=read(release)
        ticket=armed["ticket"]
        need(armed["armed"] is True and ticket["job"]==ref.job and ticket["run"]==run
             and encoded(ticket["scope"])==encoded(scope)
             and ticket["return_by"]<=ticket["deadline"]<=approval["not_after"],
             "unknown short release")
    else:
        need(n==0 and row["jobstatus"] in (3,5) and not row.get("remotehost"),"no approved release")
    return ref


def held(sup,ref,row,root):
    # Only a non-executable, inactive Held claim can stay across an identity cut.
    base=root/"runs"/ref.run
    need(row["jobstatus"]==5 and not row.get("remotehost"),"short work still active")
    n=row["numjobstarts"]
    need((n==0 and not row.get("lastremotehost")) or
         (n==1 and row.get("lastremotehost")==ref.slot),"unconfirmed prior slot")
    if n or os.path.lexists(base/"release-intent.json"):
        ticket=read(base/"release-intent.json")["ticket"]
        need(time.time()>=ticket["starts_by"],"start still possible")
    if n:
        a=read(base/"isolation.json")
        need(matches(a,dict(schema="@@NAMESPACE@@.short-isolation/1",run=ref.run,contract=ref.contract,
            job=ref.job,slot=ref.slot,starts=1,writer_gone=True,transfers_gone=True,
            gate_closed=True,no_restart=True)) and shaped(a["authority"],REF)
            and shaped(a["evidence_sha256"],SHA) and ticket["starts_by"]<=a["at"]<=time.time()+3,
            "unproved post-start Held isolation")
    elif os.path.lexists(base/"release-intent.json") or (os.path.lexists(base/"arm-intent.json")
            and not matches(read(base/"arm-intent.json"),dict(job=ref.job,answer=False))):
        proof=read(base/"gate97-closed.json")
        need(proof["job"]==ref.job and matches(proof["gate"],{"@@NAMESPACE_UPPER@@EvalAdmission": "FALSE", "@@NAMESPACE_UPPER@@EvalUntil": "0", "@@NAMESPACE_UPPER@@EvalGlobal": "UNDEFINED", "@@NAMESPACE_UPPER@@EvalRun": "UNDEFINED"})
             and (not os.path.lexists(base/"release-intent.json") or proof["starts_by"]==ticket["starts_by"]),
             "lost short gate reply")
    need(matches(sup.station("nodeb"),dict(slot=ref.slot,state="Unclaimed",activity="Idle",
                 admission_open=False)),"short slot not cold")
    fields="Name @@NAMESPACE_UPPER@@EvalAdmission @@NAMESPACE_UPPER@@Generation LastHeardFrom AuthenticatedIdentity"
    ad,=sup.rows("condor_status",["-constraint",'Name =?= "'+ref.slot+'"'],fields)
    need(matches(ad,{"name": ref.slot, "@@NAMESPACE@@evaladmission": False, "@@NAMESPACE@@generation": GEN, "authenticatedidentity": "@@REMOTE_EP_IDENTITY@@@compute.internal"})
         and -3<=time.time()-ad["lastheardfrom"]<60,"short gate not closed")


DEVELOPMENT=("mac/development","nodeb/development")


def waiting_ref(row):
    """Zero-start native evidence may protect a row, never grant permission to run."""
    workload=row.get("ciworkload")
    if workload not in (PROFILE,"@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1") or row.get("jobstatus") not in (3,5):
        return None
    if row.get("numjobstarts")!=0:
        return None
    need(type(row["jobstatus"]) is int and matches(row,dict(numjobstarts=0))
         and not row.get("remotehost") and not row.get("lastremotehost")
         and all(k not in row or matches(row,{k:0}) for k in ("jobcurrentstartdate","numshadowstarts")),
         "not an inactive unstarted job")
    sig={k:row[k] for k in dev.FIELDS}
    short=workload==PROFILE
    if short:
        need(matches(row,{k.lower():v for k,v in NATIVE_FIELDS.items()}),"foreign held short")
        for k in ("@@NAMESPACE@@evalcpus","@@NAMESPACE@@evalmemorymib","@@NAMESPACE@@evaldiskmib","@@NAMESPACE@@evalseconds","@@NAMESPACE@@shortgrant"):
            if k in row:
                sig[k]=row[k]
    ref=Ref("short" if short else "development",sig["cirunid"],sig["@@NAMESPACE@@contractsha256"],
            sig["globaljobid"],SLOT if short else dev.SLOTS["nodeb"],sig)
    if not short:
        dev.ref_check(ref)
    return ref


def hold_path(job):
    need(shaped(job,GLOBAL),"invalid native id")
    return ADMIN/("renewal-held-"+sha256(job.encode("ascii")).hexdigest()+".json")


def pin_waiting(snapshot):
    """Called by the hot cut with intake closed and the mutation lock held."""
    from protected_io import save
    from long_notices import notice
    for role,row in snapshot.get("peers",{}).items():
        if row.get("unstarted") is not True:
            continue
        path=hold_path(row["job"])
        identity=dict(generation=GEN,role=role,starts=0,job=row["job"],run=row["run"],contract=row["contract"])
        try:
            save(path,identity)
        except FileExistsError:
            need(read(path)==identity,"different held job")
        notice(path,"renewal-held-unstarted",**identity)


def require_releasable(job):
    # EACCES or a damaged marker must never be interpreted as an absent one.
    try:
        hold_path(job).lstat()
    except FileNotFoundError:
        return
    raise dev.Deferred("unstarted job retained across renewal, no automatic release or removal")


def cut_rows(rows,prior):
    # Reject changed native identities even if a provider would report a transient read.
    known={p["job"]:p for k,p in prior.items() if k in DEVELOPMENT or p.get("unstarted")}
    draining=False
    for row in rows:
        p=known.get(row["globaljobid"])
        if p is None:
            continue
        if p.get("unstarted"):
            need(waiting_ref(row) is not None and matches(row,p["signature"]),"held job changed during cut")
            continue
        need(matches(row,p["signature"]) and matches(row,{"numjobstarts":1})
             and all(not row.get(k) or row[k]==dev.SLOTS[p["site"]] for k in ("remotehost","lastremotehost"))
             and ("jobcurrentstartdate" not in row or matches(row,{"jobcurrentstartdate":p["native_start"]})),
             "changed development launch during cut")
        if row["jobstatus"] in (4,6):
            draining=True
    if draining:
        raise dev.Settling("waiting for development transfer and history")


def development(sup, rows, phase, prior=(), *, cut_prior=None):
    """Recognise an occupied seat from the schedd. This never authorises a development launch."""
    need(phase in ("observe","short","long","own","anchor","before","after"),"unknown phase")
    refs=[]
    projections=[]
    manifest={}
    for row in rows:
        workload=row.get("ciworkload")
        if workload not in ("@@DEV_WORKLOAD_PREFIX@@-mac-dev-v1","@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1"):
            continue
        site=workload.split("-")[1]
        started=(matches(row,{"numjobstarts":1}) and type(row.get("jobcurrentstartdate")) is int
                 and row["jobcurrentstartdate"]>0)
        running=matches(row,{"jobstatus":2,"remotehost":dev.SLOTS[site]})
        # A changing seat defers a new @@DEFAULT_TEAM@@ release. Do not mark the Held
        # @@DEFAULT_TEAM@@ ticket for intervention or relax the checks during a cut.
        if site=="nodeb" and phase in ("short","long"):
            if row.get("jobstatus") in (4,6):
                raise dev.Settling("development transfer")
            if not started or not running or row.get("lastremotehost") not in (None,"",dev.SLOTS[site]):
                raise dev.Deferred("waiting for stable NODEB development seat or retirement")
        if matches(row,{"numjobstarts":0}) or ("numjobstarts" not in row and row.get("jobstatus") in (1,3,5)):
            raise dev.Deferred("development seat awaiting first start")
        sig={name:row[name] for name in dev.FIELDS}
        ref=Ref("development",sig["cirunid"],sig["@@NAMESPACE@@contractsha256"],sig["globaljobid"],
                dev.SLOTS[site],sig,site)
        dev.ref_check(ref)
        need(started,"unconfirmed development start")
        if row["jobstatus"] in (4,6):
            raise dev.Settling("development transfer")
        need(running,"unstable development row")
        refs.append(ref)
        projections.append(dict(sig,jobstatus=2,numjobstarts=1,remotehost=ref.slot,
                                jobcurrentstartdate=row["jobcurrentstartdate"]))
        manifest["/".join(ref.key)]=dict(site=site,job=ref.job,run=ref.run,contract=ref.contract,
            signature=sig,native_start=row["jobcurrentstartdate"],starts=1)
    classify(rows,[*prior,*refs])
    return tuple(refs),projections,manifest


def local_development(refs):
    return [dict(role=r.role,run=r.run,job=r.job,contract=r.contract)
            for r in refs if r.site=="nodeb"]


def seat_notice(lane,run,reply):
    """One local advisory per @@DEFAULT_TEAM@@ Run, independent of retries and seat changes."""
    if not isinstance(reply,dict) or not reply.get("gaps"):
        return
    seat=reply.get("seat_wait")
    if lane not in ("short","long") or not shaped(run,RUN) or not shaped(seat,RUN):
        return
    from long_notices import notice
    path=ADMIN/("eval-seat-wait-"+sha256(run.encode("ascii")).hexdigest()+".json")
    notice(path,"eval-seat-wait",lane=lane,run=run,seat=seat,gaps=reply["gaps"],
           guidance=("Ask @@DEFAULT_TEAM@@ first. @@DEFAULT_TEAM@@ decides how urgent it is. Order a stop only after @@DEFAULT_TEAM@@ confirms "
                     "it is urgent. An interrupted development step must be rerun in full."),
           manual="python3 -IBS lf_seat_ctl.py close --go <record>",
           automatic="python3 -IBS lf_seat_ctl.py lane OFF --go <record>")


def same_site(reply,refs):
    # refs are verified by long_room. Third-slot occupancy stays local to NODEB.
    if encoded(reply.get("peers",[]))!=encoded([]) or reply.get("share_sha256") is not None:
        raise dev.Deferred("unexpected site peer in light @@DEFAULT_TEAM@@ path")


def prospective(refs,run,contract,key):
    if len(refs)>=3:
        dev.alert("global-capacity",ValueError())
    need(len(refs)<3 and all(run!=r.run and contract!=r.contract and key!=r.signature["@@NAMESPACE@@businesskey"]
         for r in refs),"new job duplicates a reservation or all seats taken")


def long_room(sup,verified,expected=None):
    rows=sup.queue()
    prior=[long_ref(expected)] if expected else []
    refs,projection,manifest=development(sup,rows,"long",prior)
    if expected:
        mine,=(r for r in rows if r["globaljobid"]==expected.job)
        from long_carry import HELD
        need(matches(mine,HELD) and not mine.get("remotehost") and not mine.get("lastremotehost"),
             "long not originally Held")
    else:
        prospective(refs,verified[0]["run"],verified[-1],verified[0]["key"])
    return refs,projection,manifest


def audit(sup,rows,*,cut=False,root=SHORT,providers=None,prior=(),phase=None,cut_prior=None):
    providers={PROFILE:(short_claim,held)} if providers is None else providers
    refs=[]
    ordinary=[]
    waiting=[]
    active=[]
    for row in rows:
        workload=row.get("ciworkload")
        if workload in ("@@DEV_WORKLOAD_PREFIX@@-mac-dev-v1","@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1"):
            cold=waiting_ref(row) if cut else None
            if cold is None:
                active.append(row)
            else:
                waiting.append(cold)
            continue
        resolve,check=providers.get(workload,(None,None))
        need(resolve is not None and check is not None,"unknown queue member")
        try:
            ref=resolve(row,root)
        except (ValueError,FileNotFoundError,KeyError,TypeError):
            # A complete Held short can resume after a renewal. With incomplete
            # custody, never carry a potentially in-flight release as inert.
            cold=waiting_ref(row) if cut else None
            if cold is None:
                raise
            try:
                (root/"runs"/cold.run/"release-intent.json").lstat()
            except FileNotFoundError:
                waiting.append(cold)
                continue
            raise
        # A stale slot or an unreadable gate delays the cut, not future release.
        need(ref.key==("nodeb","short") and matches(row,ref.signature),"unexpected short identity")
        if cut:
            check(sup,ref,row,root)
        refs.append(ref)
        ordinary.append(row)
        active.append(row)
    extra,_,result=development(sup,active,phase or ("before" if cut else "own"),refs,cut_prior=cut_prior)
    index([*prior,*refs,*extra,*waiting])
    for ref in waiting:
        role="short" if ref.role=="short" else "/".join(ref.key)
        result[role]=dict(job=ref.job,run=ref.run,contract=ref.contract,unstarted=True,
                          signature=ref.signature,site=ref.site,starts=0)
    grouped=classify(ordinary,refs)
    for ref in refs:
        row=grouped[ref.key]
        result[ref.role]=dict(run=ref.run,contract=ref.contract,job=ref.job,
                              grant=row.get("@@NAMESPACE@@shortgrant"),starts=row["numjobstarts"])
    return result


def own(sup,t,missing=False):
    rows=sup.queue()
    mine=[r for r in rows if r["globaljobid"]==t.job]
    need(len(mine)==int(not missing),"missing or duplicate owner")
    others=[r for r in rows if r["globaljobid"]!=t.job]
    refs=[long_ref(t)] if others else []
    stamp=audit(sup,others,prior=refs)
    return mine,stamp


def consistent(now,prior,retiring=False,*,cut=False):
    departed=[]
    for role in DEVELOPMENT:
        if (cut or retiring) and role in prior and role not in now:
            departed.append(prior[role])
        elif encoded(now.get(role))!=encoded(prior.get(role)):
            dev.alert("peer-continuity",ValueError())
            raise dev.Deferred("missing or altered development receipt during cut")
    for role,x in now.items():
        if role=="short" and retiring:
            need(role in prior and all(x[k]==prior[role][k] for k in ("job","run","contract","grant"))
                 and x["starts"]>=prior[role]["starts"],"different peer during long retirement")
        else:
            need(prior.get(role)==x,"new or altered peer during cut")
    # Disappearance can only remove a seat. Never release a site reservation here.
    return True

def private_marker(manifest):
    active={k:v for k,v in manifest.items() if k.endswith("/development")}
    need(active,"no stable development")
    return {"development":active}


def development_heartbeat(state,manifest):
    need(matches(state,dict(schema="@@NAMESPACE@@.production-active/1",phase="closed",generation=GEN,
                            job=None,grant_sha256=None))
         and encoded(state.get("peer"))==encoded(private_marker(manifest))
         and type(state["observed_at"]) is int and -3<=time.time()-state["observed_at"]<15,
         "missing development heartbeat")

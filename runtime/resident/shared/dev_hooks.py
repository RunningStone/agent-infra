"""Trusted integration points. No job-selected loaders, signers, slot setup or RPC."""
from dataclasses import dataclass
from copy import deepcopy
import json
import sys
import time

from coexist import GEN, OWNER, USER, matches, need
from order_model import SHA, GLOBAL, bounded, shaped
from pool import Ref, index

_control = _site = None
_control_required = _site_required = False
SLOTS = {"mac":"slot2@@@LOCAL_MACHINE@@", "nodeb":"slot3@@@REMOTE_MACHINE@@"}
FIELDS = ("clusterid procid globaljobid owner user ciworkload cirunid @@NAMESPACE@@generation "
          "@@NAMESPACE@@contractsha256 @@NAMESPACE@@businesskey jobprio jobuniverse cmd requestcpus "
          "requestmemory requestdisk requestgpus allowedexecuteduration").split()
PROOF = ("site run job contract writer_sha256 receipt_sha256 native_start observed_at lease_until "
         "watchdog_until executing consumed gate_closed transfer_pending heartbeat_independent").split()


class Deferred(ValueError):
    """A missing peer proof is not a reason to disturb another writer."""


class Settling(Deferred):
    """A transient observation, never a conflict or an unproven release."""


def released(prior):
    """Only the installed issuer can attest to a disappeared native row."""
    def read():
        keys=("site","run","job","contract","native_start")
        expected={k:prior[k] for k in keys}
        expected.update(starts=1,state="RELEASED",writer_gone=True,transfer_pending=False)
        proof=deepcopy(require_control().released(deepcopy(prior)))
        need(type(proof) is dict and set(proof)==set(expected)|{"history_sha256"}
             and matches(prior,{"starts":1}) and matches(proof,expected)
             and shaped(proof["history_sha256"],SHA),"unverified same-job development release")
        return proof
    return checked("release-at-cut",read)


def alert(phase, error):
    print("@@NAMESPACE_UPPER@@_ALERT "+json.dumps(dict(event="development-deferred",phase=phase,
          reason=type(error).__name__,blocked="new admission or unsafe cut",
          recovery="preserve original jobs and heartbeat; recheck same receipts, fence, owner and ledger; no replay",
          recheck_seconds=10),sort_keys=True),file=sys.stderr,flush=True)


def checked(phase, function, *args):
    try:
        return function(*args)
    except Deferred:
        raise
    except Exception as exc:
        alert(phase,exc)
        raise Deferred("development evidence unavailable at "+phase) from exc


def install_control(provider):
    global _control, _control_required
    _control_required=True
    need(_control is None and all(callable(getattr(provider,k,None)) for k in
         ("refs","bindings","verify","shadows")),"control provider missing or replaced")
    _control=provider


def install_site(provider):
    global _site, _site_required
    _site_required=True
    need(_site is None and all(callable(getattr(provider,k,None)) for k in
         ("view_locked","apply_locked")),"site provider missing or replaced")
    _site=provider


def require_control():
    global _control_required
    _control_required=True
    return control()


def require_site():
    global _site_required
    _site_required=True
    return site()


def control():
    if _control_required and _control is None:
        alert("control-registration",ValueError())
        raise Deferred("no control provider")
    return _control


def site():
    if _site_required and _site is None:
        alert("site-registration",ValueError())
        raise Deferred("no site provider")
    return _site


def ref_check(ref):
    need(type(ref) is Ref and ref.role=="development" and ref.slot==SLOTS[ref.site],
         "foreign development role or slot")
    s=ref.signature
    need(type(s) is dict and set(s)==set(FIELDS),"development fields")
    need(matches(s,{"globaljobid": ref.job, "clusterid": int(GLOBAL.fullmatch(ref.job)[1]), "procid": 0, "cirunid": ref.run, "@@NAMESPACE@@contractsha256": ref.contract, "@@NAMESPACE@@generation": GEN, "ciworkload": "@@DEV_WORKLOAD_PREFIX@@-"+ref.site+"-dev-v1", "owner": OWNER, "user": USER, "jobuniverse": 5, "cmd": "/usr/bin/false", "requestgpus": 0}) and shaped(s["@@NAMESPACE@@businesskey"],SHA)
         and type(s["jobprio"]) is int and all(bounded(s[k],1,2**40) for k in
         ("requestcpus","requestmemory","requestdisk","allowedexecuteduration")),
         "unrecognized development contract")
    if ref.site=="nodeb":
        need(matches(s,dict(requestcpus=4,requestmemory=16384,requestdisk=31457280)),
             "different NODEB development sizes")


@dataclass(frozen=True)
class Binding:
    ref: Ref
    opens: int
    cutoff: int
    hard_until: int
    wall_s: int


def ordered(bindings):
    need(type(bindings) is tuple,"trusted binding tuple required")
    for b in bindings:
        need(type(b) is Binding,"unknown HOLD component")
        ref_check(b.ref)
        need(all(bounded(n,1,2**40) for n in (b.opens,b.cutoff,b.hard_until))
             and b.opens<b.cutoff<b.hard_until and bounded(b.wall_s,1,18000)
             and b.wall_s<=b.hard_until-b.opens==b.ref.signature["allowedexecuteduration"],
             "development time binding")
    index([b.ref for b in bindings])
    return tuple(sorted(bindings,key=lambda b:b.ref.key))


def bindings():
    provider=control()
    return () if provider is None else checked("bindings",lambda:ordered(deepcopy(provider.bindings())))


def refs(sup,phase):
    provider=control()
    if provider is None:
        return ()
    def resolve():
        records=deepcopy(provider.refs(sup,phase))
        need(type(records) is tuple,"incomplete registry")
        for ref in records:
            ref_check(ref)
        index(records)
        return tuple(sorted(records,key=lambda r:r.key))
    return checked(phase,resolve)


def prove(sup,b,row,phase):
    ref=b.ref
    proof=deepcopy(require_control().verify(sup,deepcopy(ref),deepcopy(row),phase))
    now=time.time()
    need(type(proof) is dict and set(proof)==set(PROOF) and
         matches(proof,dict(site=ref.site,run=ref.run,job=ref.job,contract=ref.contract,
            executing=True,consumed=True,gate_closed=True,transfer_pending=False,heartbeat_independent=True))
         and all(shaped(proof[k],SHA) for k in ("receipt_sha256","writer_sha256"))
         and all(bounded(proof[k],1,2**40) for k in
            ("observed_at","native_start","lease_until","watchdog_until"))
         and 0<=now-proof["observed_at"]<20 and now<proof["lease_until"]
         and 0<proof["watchdog_until"]-now<=60 and now<b.hard_until
         and b.opens<=proof["native_start"]<b.cutoff and proof["native_start"]<=proof["observed_at"],
         "no fresh independent development evidence")
    projection={**ref.signature,"jobstatus":2,"numjobstarts":1,"remotehost":ref.slot,
                "jobcurrentstartdate":proof["native_start"]}
    need(matches(row,projection),"development not stably running")
    stable={k:proof[k] for k in ("site","run","job","contract","writer_sha256","receipt_sha256","native_start")}
    stable.update(starts=1,opens=b.opens,cutoff=b.cutoff,hard_until=b.hard_until,
                  wall_s=b.wall_s,signature=dict(ref.signature))
    return projection,stable


def carried(raw):
    """Decode only a canonical development suffix from the live, protected HOLD.
    The caller must recompose and compare the whole file before using it.
    """
    import re
    text=raw.decode("ascii")
    need(len(raw)<=32768,"HOLD too large")
    blocks=text.split(" && !(((clusterid =?= ")[1:]
    result=[]
    for block in blocks:
        segment="(clusterid =?= "+block
        values={}
        for name in FIELDS:
            marker="("+name+" =?= "
            need(marker in segment,"incomplete developer HOLD")
            values[name]=json.JSONDecoder().raw_decode(segment.split(marker,1)[1])[0]
        site={"@@DEV_WORKLOAD_PREFIX@@-mac-dev-v1":"mac","@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1":"nodeb"}[values["ciworkload"]]
        ref=Ref("development",values["cirunid"],values["@@NAMESPACE@@contractsha256"],values["globaljobid"],
                SLOTS[site],values,site)
        def bound(marker):
            return int(re.match("[0-9]+",segment.split(marker,1)[1])[0])
        result.append(Binding(ref,bound("(JobCurrentStartDate >= "),bound("(JobCurrentStartDate < "),
                              bound("(time() < "),min(18000,values["allowedexecuteduration"])))
    return ordered(tuple(result))


def compose(eval_bytes, bindings):
    from long_policy import pred
    entries=ordered(bindings)
    if not entries:
        return eval_bytes
    lines=eval_bytes.decode("ascii").splitlines(keepends=True)
    need(lines[0]=="MAX_JOBS_RUNNING = 3\n" and lines[1].startswith("SYSTEM_PERIODIC_HOLD = ")
         and "@@NAMESPACE_UPPER@@ShortGrant" in lines[1] and "time() - JobCurrentStartDate > 120" in lines[1]
         and 'ciworkload =?= "@@DEV_WORKLOAD_PREFIX@@-' not in lines[1].lower(),"not a reviewed @@DEFAULT_TEAM@@ component")
    key,expr=lines[1].rstrip("\n").split(" = ",1)
    for b in entries:
        same=pred({**{k:b.ref.signature[k] for k in FIELDS},"RemoteHost":b.ref.slot,
                   "JobStatus":2,"NumJobStarts":1,"ShouldTransferFiles":"YES","TransferExecutable":False})
        bounds=(f"isInteger(JobCurrentStartDate) && (JobCurrentStartDate >= {b.opens}) && "
                f"(JobCurrentStartDate < {b.cutoff}) && (time() >= JobCurrentStartDate) && "
                f"(time() < {b.hard_until})")
        expr=f"({expr}) && !(({same} && {bounds}) =?= TRUE)"
    lines[1]=key+" = "+expr+"\n"
    result="".join(lines).encode("ascii")
    need(len(result)<=32768 and sum(x.startswith("SYSTEM_PERIODIC_HOLD = ") for x in lines)==1,
         "invalid combined HOLD")
    return result

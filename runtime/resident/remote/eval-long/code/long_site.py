"""Fixed NODEB long-site actions. This module has no job-submission or signing operation."""
from dataclasses import asdict
import os
from pathlib import Path
import sys
import time

HERE=Path(__file__).resolve().parent
if __name__=="__main__":
    sys.path.insert(0,str(HERE))
from coexist import CLOSED_LONG, GEN, LONG, matches, need
import given_back
from joint import decode, directory, encoded, pinned
from long_owner import BOOT, collect, active, flow, identity, get, start, state, unit
from long_policy import EXTRA, ep_gate
from long_resources import BASE, UID, WORK, assess
from long_ticket import Ticket, accepted, digest
from order_model import RUN, SHA, shaped
from protected_io import save
from retire_site import READ_GATE
import site_adapter as site
import site_pool

COLD=CLOSED_LONG.encode("ascii")
ACTIONS={"check","arm","close","start","observe","terminal","abandon","returned"}


def endpoint():
    ep=get(BASE/"authority/site-binding.json")
    need(ep["generation"]==GEN and ep["native_site"]=="@@POOL_NODEB_EP@@:19620" and
         shaped(ep["nodeb_ep"],SHA),"wrong EP binding")
    site.inspect_ep(ep)
    site.export_directory(site.EXPORT)
    site.export_directory(site.EP_GATE.parent)
    return ep


def loaded(ep,expected):
    need(pinned(site.EP_GATE,4096,0o444)==expected,"wrong on-disk matcher")
    names=dict(line.split(" = ",1) for line in expected.decode("ascii").splitlines())
    if expected==COLD:
        names.update(EXTRA)
    def view(*args):
        return site.docker(ep,"container","exec","--user","64:64",ep["nodeb_ep"],
                           "/usr/bin/python3","-IBS",*args)
    values=view("-c",READ_GATE,*names).decode("ascii").splitlines()
    need(values==list(names.values()),"incomplete matcher readback")
    row=decode(view("/opt/@@NAMESPACE@@/ep-native.py","inspect-all"))
    need(row["a2_slot"]["Name"]==LONG and
         row["a2_gate"]==dict(line.split(" = ",1) for line in expected.decode("ascii").splitlines())
         and pinned(site.EP_GATE,4096,0o444)==expected,"wrong slot or concurrent change")
    return row["a2_slot"]


def export(t,kind,value):
    from protected_io import write
    target=site.EXPORT/("long-"+t.run+"-"+kind+".json")
    raw=encoded(value)
    if not os.path.lexists(target):
        write(target,raw,mode=0o444)
    need(pinned(target,16384,0o444)==raw,"changed public copy")


def gate(t,base,ep,opening,changes=()):
    # Record closure even if an old arm RPC has not arrived. Never reopen this Run.
    armed=base/"arm-intent.json"
    closed=base/"closure-intent.json"
    if opening:
        need(not os.path.lexists(closed) and not os.path.lexists(armed) and
             not os.path.lexists(base/"consumed.json"),"already used")
        cold=loaded(ep,COLD)
        need(matches(cold,dict(State="Unclaimed",Activity="Idle")),"slot occupied")
        site_pool.commit_locked(changes)
        save(armed,{**identity(t),"at":int(time.time())})
        export(t,"grant",asdict(t))
        expected=ep_gate(t,get(armed)["at"])
        site_pool.change(ep,expected)
        loaded(ep,expected)
        need(t.admissible(int(time.time())),"expired opening")
        save(base/"armed.json",{**identity(t),"at":int(time.time()),"gate":digest(expected)})
        return {**identity(t),"at":int(time.time()),"armed":True,"slot":LONG}
    if not os.path.lexists(closed):
        save(closed,identity(t))
    need(get(closed)==identity(t),"different closure")
    current=pinned(site.EP_GATE,4096,0o444)
    if current!=COLD:
        opening=get(armed)
        need(matches(opening,identity(t)) and current==ep_gate(t,opening["at"]),"foreign matcher")
        site_pool.change(ep,COLD)
    try:
        loaded(ep,COLD)
    except Exception:
        need(pinned(site.EP_GATE,4096,0o444)==COLD,"gate changed before close retry")
        site_pool.change(ep,COLD)
        loaded(ep,COLD)
    if not os.path.lexists(base/"closed.json"):
        save(base/"closed.json",identity(t))
    need(get(base/"closed.json")==identity(t),"foreign close record")
    return {**identity(t),"at":int(time.time()),"closed":True,"loaded_closed":True}


def finish(t,base,verified,owner,ok):
    # A minimal immutable execution receipt. Scientific acceptance is separate.
    final=base/"terminal.json"
    if not os.path.lexists(final):
        record=base/"process.json"
        if os.path.lexists(record):
            receipt=get(record)
            need(matches(receipt,{**identity(t),"invocation_id":owner["invocation_id"]}),"wrong process")
            ok=ok and matches(receipt,dict(reason="complete",rc=0)) and receipt["at"]<t.hard_until
        else:
            receipt={**identity(t),"invocation_id":owner["invocation_id"],"reason":"interrupted"}
            ok=False
        evidence=dict(process=receipt,owner=owner,request=verified[0]["input_sha256"],
                      acceptance=verified[0]["acceptance_sha256"])
        if not os.path.lexists(base/"custody.json"):
            save(base/"custody.json",evidence)
        need(get(base/"custody.json")==evidence,"custody changed")
        save(final,dict(**identity(t),schema="@@NAMESPACE@@.long-result/1",slot=LONG,starts=1,
             manifest_sha256=digest(encoded(evidence)),outcome="ok" if ok else "failed"))
    result=get(final)
    need(matches(result,{**identity(t),"starts":1,"slot":LONG,"schema":"@@NAMESPACE@@.long-result/1"})
         and result["manifest_sha256"]==digest(pinned(base/"custody.json",65536)) and
         result["outcome"] in ("ok","failed"),"terminal or custody differs")
    export(t,"terminal",result)
    return result


def used(t,base,owner):
    """The unit's own reading of what it used, or None. It is not evidence and never holds up the return."""
    try:
        row=get(base/"usage.json")
        need(matches(row,{**identity(t),"invocation_id":owner["invocation_id"]}),"another unit")
        return {name:row[name] for name in ("reason","ended_at","wall_seconds","cpu_seconds",
                                            "memory_peak_bytes","disk_peak_bytes")}
    except (OSError,ValueError,KeyError,TypeError):
        return None


def abandon(t,base,slot,starts):
    # Serialised by site.lock with arm and start. Both processes recheck cutoff.
    now=int(time.time())
    need(now>=t.cutoff and type(starts) is int and starts in (0,1)
         and get(base/"closed.json")==identity(t) and get(base/"closure-intent.json")==identity(t),
         "cutoff or sealed gate not proven")
    used=base/"consumed.json"
    if not os.path.lexists(used):
        save(used,{**identity(t),"void":True,"at":now,"unit":t.unit})
    use=get(used)
    need(matches(use,{**identity(t),"unit":t.unit}) and (starts or use.get("void") is True),
         "another consumption")
    prior=base/"owner.json"
    owner=get(prior) if os.path.lexists(prior) else None
    if owner is not None:
        need(starts==1 and matches(owner,{**identity(t),"unit":t.unit}) and
             owner["boot"]!=BOOT.read_text().strip(),"owner still on this boot")
    # No owner is also possible after systemd-run returned without an answer.
    collect(t,owner["invocation_id"] if owner else None)
    need((get(prior) if os.path.lexists(prior) else None)==owner,"owner appeared during inspection")
    if owner and os.path.lexists(base/"terminal.json") and not os.path.lexists(base/"abandon-evidence.json"):
        # Reboot after durable completion. Preserve the existing bytes and require pre-reboot exit evidence.
        result=get(base/"terminal.json")
        custody=get(base/"custody.json")
        exited=get(base/"exit-evidence.json")
        need(matches(result,{**identity(t),"slot":LONG,"starts":1,"schema":"@@NAMESPACE@@.long-result/1",
                             "manifest_sha256":digest(encoded(custody))}) and custody["owner"]==owner
             and matches(exited,{**identity(t),"invocation_id":owner["invocation_id"]})
             and (result["outcome"]=="failed" or result["outcome"]=="ok" and exited["ok"] is True),
             "unconfirmed pre-boot terminal")
        export(t,"terminal",result)
        idle=matches(slot,dict(State="Unclaimed",Activity="Idle"))
        return {**identity(t),"at":now,"owner":owner,"writer_gone":True,"unit_gone":True,
                "result":result,"terminal_sha256":digest(encoded(result)),"transfer_pending":not idle,
                "phase":"gone" if idle else "returning","loaded_closed":True,"restart_blocked":True}
    record={**identity(t),"owner":owner,"use":use,"starts":starts,"abandoned":True}
    evidence=base/"abandon-evidence.json"
    if not os.path.lexists(evidence):
        save(evidence,record)
    need(get(evidence)==record,"different abandonment")
    result=dict(**identity(t),schema="@@NAMESPACE@@.long-result/1",slot=LONG,starts=starts,
                manifest_sha256=digest(encoded(record)),outcome="failed")
    out=base/"terminal.json"
    if not os.path.lexists(out):
        save(out,result)
    need(get(out)==result,"prior result differs")
    export(t,"terminal",result)
    idle=matches(slot,dict(State="Unclaimed",Activity="Idle"))
    return {**identity(t),"at":now,"writer_gone":True,"unit_gone":True,"abandoned":True,
            "result":result,"terminal_sha256":digest(encoded(result)),"transfer_pending":not idle,
            "phase":"gone" if idle else "returning","loaded_closed":True,"restart_blocked":True}


def dispatch(action,request):
    run=request["run"]
    keys={"run","generation","contract"}
    if action!="check":
        keys.add("job")
    if action=="abandon":
        keys.add("starts")
    if action=="returned":
        keys.add("native")
    if action=="start":
        keys.update(("slot","starts","started_at"))
    need(action in ACTIONS and shaped(run,RUN) and keys==set(request),"site operation")
    verified=accepted(BASE,run)
    need(matches(request,dict(run=run,generation=GEN,contract=verified[-1])),"different signed documents")
    base=directory(directory(BASE/"runs")/run)
    ep=endpoint()
    changes=[]
    if action in ("check","arm","start"):
        need(not os.path.lexists(BASE/"STOP") and verified[2]["opens"]<=time.time()<verified[2]["cutoff"]
             and not os.path.lexists(base/"consumed.json"),"outside intake or already consumed")
        flow(verified,"launch")["check"](verified)
        flow(verified,"verify")["check"](verified)
        site_pool.other_gate(ep,cold=True)
        view=assess(verified,phase=action,job=request.get("job"),changes=changes)
        if action=="check":
            cold=loaded(ep,COLD)
            need(not any(base.iterdir()) and matches(cold,dict(State="Unclaimed",Activity="Idle")),
                 "not a new ticket")
            return {**request,**view,"confirmed":not view["gaps"],"gate_closed":True,"at":int(time.time())}
        if view["gaps"]:
            # Whatever is short: nothing was written for this step, so it is not used up. The Mac asks again until the cutoff.
            need(action=="start" or not any(base.iterdir()),"not a new ticket")
            return {**request,"armed" if action=="arm" else "requested":False,"gaps":view["gaps"],
                    **{k:view[k] for k in ("seat_wait",) if k in view},"at":int(time.time())}
    t=Ticket.from_order(verified,request["job"])
    bound=base/"bound.json"
    if action in ("arm","close") and not os.path.lexists(bound):
        save(bound,asdict(t))
    need(get(bound)==asdict(t),"site is already bound to another job")
    if action in ("arm","close"):
        reply=gate(t,base,ep,action=="arm",changes)
        if action=="arm" and "peers" in view:
            reply.update(peers=view["peers"],share_sha256=view["share_sha256"])
        return reply
    slot=loaded(ep,COLD)
    if action=="returned":
        # The last word on a ticket. The Mac asks for it once the native history shows the job as over; an end alone can come while the slot is still busy.
        owner=get(base/"owner.json") if os.path.lexists(base/"owner.json") else None
        collect(t,owner["invocation_id"] if owner else None)
        return {**identity(t),"at":int(time.time()),**given_back.hand_in(BASE,run,request["native"],slot)}
    if action=="abandon":
        if not os.path.lexists(base/"owner.json") or get(base/"owner.json")["boot"]!=BOOT.read_text().strip():
            stopped=abandon(t,base,slot,request["starts"])
            site_pool.exiting("long",stopped["result"])
            return stopped
        need(request["starts"]==1,"owner with no native start")
    need(get(base/"closed.json")==identity(t) and matches(get(base/"armed.json"),identity(t)),
         "missing this job's matcher receipts")
    if action=="start":
        need(matches(slot,dict(State="Claimed",Activity="Busy")) and
             not any(directory(directory(WORK)/run/"case").iterdir()),"slot not owned or writer present")
        site_pool.commit_locked(changes)
        return start(t,base,view,request,verified)
    need(matches(get(base/"consumed.json"),identity(t)),"unknown consumption")
    owner=get(base/"owner.json")
    running,ok=active(t,owner,verified)
    reply=dict(**identity(t),owner=owner,loaded_closed=True,writer_gone=not running,
               phase="running",at=int(time.time()))
    if running:
        need(action!="terminal","writer still live")
        return reply
    result=finish(t,base,verified,owner,ok)
    site_pool.exiting("long",result)
    idle=matches(slot,dict(State="Unclaimed",Activity="Idle"))
    need(action!="terminal" or idle,"terminal slot not released")
    return {**reply,"phase":"gone" if idle else "returning","result":result,
            "terminal_sha256":digest(encoded(result)),"restart_blocked":True,"transfer_pending":not idle,
            "usage":used(t,base,owner)}


def main():
    need(len(sys.argv)==2 and sys.argv[1] in ACTIONS and os.getuid()==os.geteuid()==UID
         and os.getegid()==int("@@REMOTE_OPERATOR_GID@@") and sys.flags.isolated and sys.flags.no_site and
         sys.flags.dont_write_bytecode and HERE==BASE/"code","site operator only")
    raw=sys.stdin.buffer.read(16385)
    need(0<len(raw)<=16384,"input size")
    try:
        import dev_hooks, lf_eval_light, pool
        lf_eval_light.install(dev_hooks, pool, site_pool)
    except Exception as exc:
        sys.stderr.write("@@NAMESPACE_UPPER@@_ALERT development share not registered: "+type(exc).__name__+"\n")
    with site_pool.transaction():
        sys.stdout.buffer.write(encoded(dispatch(sys.argv[1],decode(raw))))


if __name__=="__main__":
    main()

"""Read-only approval and execution checks for the controller. One NODEB long ticket.
Proof is a protected management record. Native fields can contradict it, never create it.
"""
from dataclasses import asdict
import os
import re
import peers
import time
from pathlib import Path

from coexist import GEN, LONG, SITE, matches, need
from joint import ADMIN, decode, directory, encoded, pinned
from long_ticket import PROFILE, Ticket, accepted, digest
from order_model import SHA, RUN, GLOBAL, shaped
from protected_io import save, sync
from retire_a2 import retired

ROOT = ADMIN/"eval-long"
OWNER_ROOT = ADMIN/"runtime-owners"
WORK = Path("@@NODEB_HOME@@/@@REMOTE_LONG_STAGES_REL@@")
STATION = "Name Machine State Activity AuthenticatedIdentity @@NAMESPACE_UPPER@@Generation @@NAMESPACE_UPPER@@LongAdmission LastHeardFrom"
EP = "@@REMOTE_EP_IDENTITY@@@compute.internal"
HELD = dict(jobstatus=5, holdreasoncode=15, numjobstarts=0)


def owners(admin=ADMIN):
    """Called by cold installer only, never create a missing directory on a renewal."""
    parent = directory(admin)
    target = parent/"runtime-owners"
    try:
        target.mkdir(mode=0o700)
        sync(parent)
    except FileExistsError:
        pass
    return directory(target)


def file(path):
    return decode(pinned(path, 65536))


def claim(root=ROOT):
    # active.json is created in the cold installation, including an explicit idle state.
    ptr = file(directory(root)/"active.json")
    if ptr == {"schema":"@@NAMESPACE@@.long-idle/1", "generation":GEN}:
        return None
    need(set(ptr) == {"schema","generation","run","contract"} and
         matches(ptr, {"schema":"@@NAMESPACE@@.long-active/1", "generation":GEN})
         and shaped(ptr["run"], RUN) and shaped(ptr["contract"], SHA), "bad active record")
    run = ptr["run"]
    verified = accepted(root, run)
    need(verified[-1] == ptr["contract"], "active approval replaced")
    base = directory(directory(root/"runs")/run)
    intent = file(base/"submit-intent.json")
    need(matches(intent, {"run":run, "contract":ptr["contract"], "generation":GEN}),
         "original issue not recorded")
    held = file(base/"native-held.json")
    t = Ticket.from_order(verified, held["job"])
    need(matches(held, {"run":run, "contract":ptr["contract"], "intent":digest(encoded(intent))})
         and matches(held["native"], {**t.signature, **HELD})
         and not held["native"].get("remotehost") and not held["native"].get("lastremotehost")
         and held["job"] == file(base/"send-reply.json")["job"], "no exact native Held receipt")
    sent=file(base/"send-intent.json")
    stage=file(base/"stage.json")
    restored=file(base/"gate-restored.json")
    from schedd_gate import BASES
    need(intent["original"]==BASES[True] and restored["sha256"]==intent["original"]
         and shaped(intent["gate_sha256"],SHA)
         and matches(sent,{"deadline":intent["until"],"gate_sha256":intent["gate_sha256"],
                           "dump_sha256":stage["dump_sha256"]}) and shaped(stage["dump_sha256"],SHA)
         and type(restored["at"]) is int and intent["at"]<=restored["at"]<=time.time(),
         "unconfirmed issue or intake gate restoration")
    recovered=base/"reconciled.json"
    if os.path.lexists(recovered):
        rpc=file(recovered)
        need(not os.path.lexists(base/"send-rpc.json") and rpc==dict(job=t.job,
             signature=digest(encoded(t.signature)),send=digest(encoded(sent))),"unproven reconciliation")
    else:
        rpc=file(base/"send-rpc.json")
        need(rpc["job"]==str(t.cluster)+".0" and shaped(rpc["receipt_sha256"],SHA),"RPC drift")
    need(file(base/"send-reply.json")["rpc"]==digest(encoded(rpc))
         and intent["go"]==verified[2]["go"] and t.admissible(intent["at"])
         and intent["at"]<intent["until"]<=t.cutoff,"missing submission custody")
    return t, base


def held_issue(t,base,row,verified):
    from schedd_gate import BASES
    intent=file(base/"submit-intent.json")
    send=file(base/"send-intent.json")
    need(matches(row,{**t.signature,**HELD}) and not row.get("remotehost") and not row.get("lastremotehost")
         and matches(intent,dict(generation=GEN,run=t.run,contract=t.binding_hash,go=verified[2]["go"]))
         and t.admissible(intent["at"]) and intent["at"]<intent["until"]<=min(t.cutoff,intent["at"]+45)
         and shaped(intent["gate_sha256"],SHA) and intent["original"]==BASES[True]
         and file(base/"gate-restored.json")["sha256"]==BASES[True]
         and matches(send,dict(deadline=intent["until"],gate_sha256=intent["gate_sha256"],
                               dump_sha256=file(base/"stage.json")["dump_sha256"]))
         and shaped(send["dump_sha256"],SHA)
         and not any(os.path.lexists(base/k) for k in
                     ("arm-intent.json","release-intent.json","start-intent.json","retired.json")),
         "unverified Held submission")


def identity(t):
    return dict(generation=GEN, run=t.run, job=t.job, contract=t.binding_hash)


def released(t, base):
    proof = file(base/"release-intent.json")
    need(matches(proof, identity(t)) and type(proof["at"]) is int and t.admissible(proof["at"])
         and file(base/"gate-restored.json")["at"]<=proof["at"] <= time.time() and proof["once"] is True, "unconfirmed single release")
    armed=file(base/"armed.json")
    need(matches(armed,{**identity(t),"slot":LONG,"armed":True}) and
         t.admissible(armed["at"]) and armed["at"]<=proof["at"]+3,"unconfirmed site opening")
    hold=file(base/"hold-bind-intent.json")
    need(matches(hold,identity(t)) and all(shaped(hold[k],SHA) for k in ("before","after")) and
         hold["before"]!=hold["after"] and hold==file(base/"hold-bind-done.json"),"unbound limits")
    closed = file(base/"gate-closed.json")
    need(matches(closed, {**identity(t), "closed":True, "loaded_closed":True})
         and proof["at"]-3 <= closed["at"] <= time.time()+3, "matcher closure missing")
    return proof["at"]


def owner_for(t, owner):
    need(matches(owner, {**identity(t), "slot":LONG, "starts":1, "independent_owner":True,
                         "writer":str(WORK/t.run/"case"), "hard_until":t.hard_until,
                         "return_by":t.return_by, "unit":t.unit,
                         "cpus":t.cpus, "memory_max":t.memory_mib*1048576, "swap_max":0,
                         "disk_mib":t.disk_mib})
         and all(type(owner[k]) is int and owner[k]>1 for k in ("main_pid","main_start_ticks"))
         and re.fullmatch("[0-9a-f]{32}",owner["invocation_id"]) and owner["invocation_id"] != "0"*32
         and type(owner["started_at"]) is int and t.admissible(owner["started_at"]),
         "not the protected NODEB owner")


def record_observation(t, base, response, observed, owner_root=OWNER_ROOT):
    """Only the supervisor after a successful bounded site call. Never fed from payload stdout."""
    need(matches(response, {**identity(t), "loaded_closed":True})
         and type(response["at"]) is int and observed-3 <= response["at"] <= time.time()+3
         and -3 <= time.time()-response["at"] <= 15, "stale owner reply")
    owner = response["owner"]
    owner_for(t, owner)
    first = directory(owner_root)/(t.run+".json")
    if not os.path.lexists(first):
        save(first, owner)
    need(encoded(file(first)) == encoded(owner), "execution owner changed")
    need(response["phase"] in ("running","returning","gone"), "no authoritative owner state")
    if response["phase"] != "running":
        need(matches(response, {"writer_gone":True}) and shaped(response["terminal_sha256"],SHA),
             "writer or retained result unknown")
    target = base/"observed.json"
    if os.path.lexists(target):
        last = file(target)
        need(last["at"] <= response["at"] and
             (last["phase"] == "running" or (response["phase"] != "running" and
              last["terminal_sha256"] == response["terminal_sha256"])) and
             (last["phase"] != "gone" or response["phase"] == "gone"), "owner state regressed")
    save(target, response, replace=True)


def validate(t, row, owner, watch, start, now, locator):
    need(matches(row,t.signature) and matches(row,{"numjobstarts":1})
         and matches(watch, {**identity(t), "loaded_closed":True})
         and encoded(watch["owner"]) == encoded(owner), "mismatched long identity")
    owner_for(t,owner)
    entered=owner["native_start"]
    need((row.get("jobcurrentstartdate")==entered or
          (row["jobstatus"] in (4,5,6) and "jobcurrentstartdate" not in row)),
         "different native launch")
    need(type(entered) is int and start <= entered <= owner["started_at"]+3 and owner["started_at"]<=watch["at"]
         and type(watch["at"]) is int and -3 <= now-watch["at"] < 75
         and t.return_by <= locator, "original start, freshness or route coverage")
    if watch["phase"] == "running":
        if row["jobstatus"]==5:
            need(not row.get("remotehost") and row.get("lastremotehost")==LONG and
                 now<t.hard_until and watch["writer_gone"] is False,"detachment not proven")
            return "detached"
        need(matches(row, {"jobstatus":2, "remotehost":LONG}) and now < t.hard_until
             and matches(watch, {"writer_gone":False}), "not the approved running job")
        return "running"
    need(matches(watch, {"writer_gone":True}) and shaped(watch["terminal_sha256"],SHA),
         "missing protected terminal")
    if row["jobstatus"] in (2,4,6):
        need(watch["phase"] in ("returning","gone") and now < t.return_by and
             (row.get("remotehost") or row.get("lastremotehost")) == LONG, "wrong transfer")
        return "returning"
    need(matches(row, {"jobstatus":5,"lastremotehost":LONG}) and not row.get("remotehost")
         and matches(watch, {"phase":"gone","transfer_pending":False,"restart_blocked":True}),
         "not a stopped, non-restartable match")
    return "quarantined"


class Settling(ValueError):
    """An already proved owner can finish between snapshots, while its observer is still publishing."""


def station(sup, busy):
    values = sup.rows("condor_status", ["-constraint",'Name =?= "'+LONG+'"'], STATION)
    need(len(values)==1 and matches(values[0],{"name": LONG, "machine": SITE, "@@NAMESPACE@@generation": GEN, "authenticatedidentity": EP, "@@NAMESPACE@@longadmission": False})
         and -3 <= time.time()-values[0]["lastheardfrom"] < 60, "long slot not verifiably closed")
    state = (values[0]["state"],values[0]["activity"])
    need(state in busy, "slot does not match protected execution")


def abandoned(t,final):
    need(matches(final,{**identity(t),"abandoned":True,"restart_blocked":True,
                         "loaded_closed":True,"writer_gone":True,"unit_gone":True})
         and type(final["at"]) is int and t.cutoff<=final["at"]<=time.time()+3
         and matches(final["result"],{**identity(t),"outcome":"failed","slot":LONG})
         and type(final["result"]["starts"]) is int and final["result"]["starts"] in (0,1)
         and final["terminal_sha256"]==digest(encoded(final["result"])),"not a failed closed claim")


def retirement(t,final):
    if final.get("abandoned") is True:
        abandoned(t,final)
        native=final["native"]
        need(matches(native,{"globaljobid": t.job, "cirunid": t.run, "@@NAMESPACE@@contractsha256": t.binding_hash, "@@NAMESPACE@@businesskey": t.key}) and native["jobstatus"] in (3,4)
             and type(native["numjobstarts"]) is int and native["numjobstarts"]==final["result"]["starts"] and
             ((native["numjobstarts"]==0 and native["jobstatus"]==3 and not native.get("lastremotehost"))
              or (native["numjobstarts"]==1 and native.get("lastremotehost")==LONG))
             and final["phase"]=="gone" and final["transfer_pending"] is False
             and final["technical_ok"] is False,"wrong abandoned claim")
        return
    need(matches(final, {**identity(t), "writer_gone":True, "transfer_pending":False,
                         "restart_blocked":True, "loaded_closed":True,"phase":"gone"})
         and matches(final["result"],identity(t))
         and final["terminal_sha256"]==digest(encoded(final["result"]))
         and matches(final["native"],{"globaljobid": t.job, "cirunid": t.run, "@@NAMESPACE@@contractsha256": t.binding_hash, "@@NAMESPACE@@businesskey": t.key, "numjobstarts": 1, "lastremotehost": LONG})
         and final["native"]["jobstatus"] in (3,4), "missing same-job retirement")
    owner_for(t,final["owner"])


def inspect(sup, locator, *, root=ROOT, owner_root=OWNER_ROOT, previous=None, phase=None):
    """All rows must be explained. Call under the controller's existing lock on both sides of a cut."""
    need(retired(), "old-A2 closure")
    active = claim(root)
    if not active and os.path.lexists(root/"issuing.json"):
        pending=file(root/"issuing.json")
        need(shaped(pending["run"],RUN),"invalid pending Run")
        origin=directory(directory(root/"runs")/pending["run"])
        from schedd_gate import BASES
        need(file(origin/"submit-intent.json")==pending and
             file(origin/"gate-restored.json")["sha256"]==BASES[True],
             "wait for original submit gate recovery before touching the transport")
    rows = sup.queue()
    ids = [row["globaljobid"] for row in rows]
    need(len(ids) == len(set(ids)) and all(shaped(job, GLOBAL) for job in ids), "duplicate native row")
    if previous is not None:
        need(set(ids) <= set(previous["ids"]), "new job during cut")
        peers.cut_rows(rows,previous.get("peers",{}))
    own = orphan = None
    rest=[]
    for row in rows:
        if active and row["globaljobid"] == active[0].job:
            own = row
            continue
        if row.get("ciworkload")==PROFILE:
            need(not active and orphan is None,"unexpected second long ticket")
            need(os.path.lexists(root/"issuing.json"),"no authority for long row")
            pending=file(root/"issuing.json")
            run=pending["run"]
            need(shaped(run,RUN),"invalid outstanding Run")
            v=accepted(root,run)
            base=directory(directory(root/"runs")/run)
            need(pending==file(base/"submit-intent.json"),"foreign pending submission")
            orphan=Ticket.from_order(v,row["globaljobid"])
            held_issue(orphan,base,row,v)
            continue
        rest.append(row)
    primary=active[0] if active else orphan
    manifest=peers.audit(sup,rest,cut=True,phase=phase or ("after" if previous is not None else "anchor"),
                         prior=([peers.long_ref(primary)] if primary and rest else []),
                         cut_prior=previous.get("peers",{}) if previous is not None else None)
    if previous is not None:
        peers.consistent(manifest,previous.get("peers",{}),cut=True)
    cold, busy = ("Unclaimed","Idle"), ("Claimed","Busy")
    result = dict(ids=sorted(ids), phase="idle", binding=None)
    if manifest:
        result["peers"]=manifest
    if orphan:
        result.update(phase="held",binding=identity(orphan))
    if active:
        t, base = active
        result["binding"] = identity(t)
        if own and matches(own,{"numjobstarts":0}) and time.time()>=t.cutoff:
            need(matches(own,t.signature) and own["jobstatus"] in (1,5)
                 and not own.get("remotehost") and not own.get("lastremotehost") and
                 not os.path.lexists(base/"start-intent.json")
                 and matches(file(base/"gate-closed.json"),{**identity(t),"closed":True,"loaded_closed":True}),
                 "no verified unstarted ticket")
            result["phase"]="unstarted"
        elif own and os.path.lexists(base/"abandoned.json"):
            abandoned_record=file(base/"abandoned.json")
            abandoned(t,abandoned_record)
            need(abandoned_record["result"]["starts"]==1 and matches(own,{**t.signature,"numjobstarts":1}) and own["jobstatus"] in (2,4,5,6)
                 and (own.get("remotehost") or own.get("lastremotehost"))==LONG,"abandoned native identity")
            result["phase"]="quarantined" if own["jobstatus"]==5 else "returning"
        elif own and matches(own, HELD):
            need(matches(own,t.signature) and not own.get("remotehost") and not own.get("lastremotehost")
                 and not os.path.lexists(base/"release-intent.json"), "a release may be in flight")
            result["phase"] = "held"
        elif own:
            owner = file(directory(owner_root)/(t.run+".json"))
            watch = file(base/"observed.json")
            need(matches(file(base/"start-intent.json"),{**identity(t),"starts":1,"slot":LONG,
                         "started_at":owner["native_start"]}),"changed launch receipt")
            if (previous is not None and previous["binding"] == identity(t)
                    and previous["phase"] in ("running","returning") and matches(own,t.signature)
                    and matches(own,{"numjobstarts":1}) and
                    ((own["jobstatus"] in (4,6) and watch["phase"]=="running") or
                     (own["jobstatus"]==5 and watch["phase"]=="returning"))):
                raise Settling("waiting for same-run writer evidence")
            result["phase"] = validate(t,own,owner,watch,released(t,base),time.time(),locator)
        else:
            if (previous is not None and previous["binding"] == identity(t)
                    and previous["phase"] in ("running","returning","quarantined","detached","unstarted")
                    and not os.path.lexists(base/"retired.json")):
                raise Settling("waiting for protected retirement after queue departure")
            final = file(base/"retired.json")
            retirement(t,final)
            result["phase"] = "retired"
    if previous is not None:
        need(result["binding"] == previous["binding"], "ticket changed while paused")
        allowed={"running":{"running","returning","detached","quarantined","retired"},
                 "detached":{"detached","quarantined","retired"},
                 "unstarted":{"unstarted","retired"},
                 "returning":{"returning","quarantined","retired"},"quarantined":{"quarantined","retired"}}
        need(result["phase"] in allowed.get(previous["phase"],{previous["phase"]}), "unexpected phase transition")
    station(sup, {"running":{busy}, "returning":{busy,cold}}.get(result["phase"],{cold}))
    return result

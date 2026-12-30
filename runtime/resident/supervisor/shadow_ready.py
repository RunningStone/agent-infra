"""Read the sealed switch ledger and the effective program before submit and again before release."""
from hashlib import sha256
import re

from coexist import SHA, need
from joint import ADMIN, decode, directory, pinned

EXPECTED = "@@SHADOW_CANDIDATE_SHA@@"
BINARY = "@@CUSTOM_CONDOR_SHADOW@@"


def evidence(raw, intent, pin):
    need(sha256(raw).hexdigest() == pin["proof"] and sha256(intent).hexdigest() == pin["intent"],
         "reconnect evidence changed")
    proof, binding = decode(raw), decode(intent)
    order = binding["binding"]
    need(proof["says"] == "proven" and len(proof["checks"]) == 15 and not proof["odd"]
         and all(x is True for x in proof["checks"].values()) and order["run"] == proof["run"]
         and order["job"] == proof["job"] == pin["job"] and proof["go"] == binding["go"]
         and re.fullmatch(r"msg_[a-f0-9]{12}", proof["go"])
         and binding["object"]["program_sha256"] == EXPECTED
         and proof["sent"]["object"] == binding["object"] and order["submit"] == pin["container"]
         and SHA.fullmatch(pin["container"]), "reconnect not proved for this exact Submit")
    return order["submit"]


def check(shadow, read_only, submit, pin, sup=None, refs=()):
    # pin comes from the reviewed release. Never take any of these items from the job.
    folder = directory(ADMIN/"long-proof")
    original = evidence(pinned(folder/"proof.json", 262144), pinned(folder/"intent.json", 262144), pin)
    need(original == submit and shadow.CANDIDATE == EXPECTED and shadow.NEW == BINARY
         and not shadow.unsettled(ADMIN), "different Submit or pending shadow change")
    if refs:
        import dev_hooks as dev
        def validate():
            current=mapped_view(shadow,read_only)
            need({s["globaljobid"] for s in current["shadows"]}=={r.job for r in refs},
                 "wrong development shadow set")
            return current
        view=dev.checked("long-shadow",validate)
    else:
        view = shadow.Switch(read_only, None).view()
    need(view["state"] == "candidate" and view["in_force"] == BINARY and
         view["installation"] == pin["installation"] and (refs or not view["shadows"]), "Shadow not ready")
    record, result = shadow.Ledger(ADMIN, view["installation"]).load()
    need(record["container"] == original and result["outcome"] == "installed" and
         result["sha256"] == pin["done"], "wrong installation")
    for path in ADMIN.glob("shadow-switch-*.done.json"):
        item, _ = shadow.Ledger(ADMIN, path.name[14:-10]).load()
        need(item["action"] != "withdraw" or item["installation"] != pin["installation"],
             "this installation was withdrawn")
    return view

def mapped_view(shadow_switch,read_only):
    """No PID/order inference. The guarded sample and original switch view must agree."""
    import shadow_sample
    import dev_hooks as dev
    def read():
        sample=decode(read_only(shadow_sample.command(),None,9))
        return attach(shadow_switch.Switch(read_only,None).view(),sample)
    return dev.checked("shadow-map",read)


def attach(view,sample):
    from order_model import GLOBAL, bounded, shaped
    from coexist import matches
    from joint import encoded
    need(sample["stable"] is True and encoded(sample["before"])==encoded(sample["after"])
         and 0<=sample["end_ns"]-sample["at_ns"]<=7*10**9,"unstable shadow process set")
    captured={}
    for item in sample["before"]:
        need(set(item)=={"pid","since","job_ids"} and type(item["job_ids"]) is list
             and len(item["job_ids"])<=1 and all(bounded(item[k],1,2**63-1) for k in ("pid","since"))
             and item["pid"] not in captured,"ambiguous shadow")
        captured[item["pid"]]=item
    def by_id(data):
        out={}
        for raw in data:
            row={k.lower():v for k,v in raw.items()}
            job=row["globaljobid"]
            need(len(row)==len(raw) and shaped(job,GLOBAL) and job not in out,"queue identity collision")
            out[job]=row
        return out
    rows=by_id(sample["queue"])
    current=by_id(view["queue"])
    need(set(rows)==set(current),"queue changed")
    jobs={}
    for job,row in rows.items():
        need(matches(row,dict(clusterid=int(GLOBAL.fullmatch(job)[1]),procid=0))
             and type(row["jobstatus"]) is int and all(matches(current[job],{k:row[k]}) for k in
                 ("jobstatus","numjobstarts","remotehost") if k in row)
             and all(k in row for k in ("numjobstarts","remotehost") if k in current[job]),
             "changed shadow queue row")
        if row["jobstatus"]==5:
            need(not row.get("shadowpid") and not row.get("remotehost") and
                 type(row.get("numjobstarts",0)) is int and row.get("numjobstarts",0)==0,"unexpected Held")
            continue
        need(matches(row,dict(jobstatus=2,numjobstarts=1)) and row.get("remotehost")
             and bounded(row["jobcurrentstartdate"],1,2**40),"not a single running job")
        local=str(row["clusterid"])+".0"
        need(local not in jobs,"repeated local job")
        jobs[local]=row
    mapped=[]
    used=set()
    for process in view["shadows"]:
        pid=process["pid"]
        sample_row=captured.pop(pid)
        need(matches(process,dict(pid=pid,since=sample_row["since"],program=BINARY)),
             "shadow changed across readbacks")
        keys=set(sample_row["job_ids"])
        keys.update(k for k,row in jobs.items() if matches(row,dict(shadowpid=pid)))
        need(len(keys)==1,"no unique process evidence")
        key=keys.pop()
        row=jobs[key]
        need(key not in used and ("shadowpid" not in row or matches(row,dict(shadowpid=pid))),
             "conflicting or reused shadow")
        mapped.append(dict(pid=pid,since=process["since"],program=BINARY,globaljobid=row["globaljobid"]))
        used.add(key)
    need(not captured and used==set(jobs),"unmapped shadow or job")
    return {**view,"shadows":mapped}

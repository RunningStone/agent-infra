#!/usr/bin/python3 -IBS
"""Bind one existing explicit resident Held record to a protected station grant."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from supervisor import CP_RUN, ROOT, UID, Supervisor, encode, grant_valid, matching_job, need, obj, protect, raw

INTAKE = Path("@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-20261228/journal")
RUNS = {"@@LOCAL_PRIOR_RUN@@":"mac","@@REMOTE_PRIOR_RUN@@":"nodeb",CP_RUN:"mac"}


def grant(run_id, not_after):
    record = obj(raw(INTAKE/run_id/"held.json",32768))
    observation = record["observation"]
    row = observation["row"]
    need(observation["source"] == "queue" and row["jobstatus"] == 5
         and row["holdreasoncode"] == 15 and row["numjobstarts"] == 0,"actual explicit Held with zero starts required")
    g = dict(record["identity"],not_after=not_after)
    need(g["run_id"] == run_id,"same held record")
    return grant_valid(g,RUNS[run_id])


def ready(g):
    site = RUNS[g["run_id"]]
    supervisor = Supervisor(ROOT)
    supervisor.guard()
    grant_valid(g,site)
    approved = grant(g["run_id"],g["not_after"])
    if g["run_id"] == CP_RUN:
        rows = supervisor.legacy_pending_queue()
        need(len(rows) == 1 and rows[0]["jobstatus"] == 5 and rows[0]["holdreasoncode"] == 15
             and rows[0]["numjobstarts"] == 0 and not rows[0].get("remotehost") and not rows[0].get("lastremotehost"),
             "independent live Held proof")
        matching_job(rows[0], site, g)
        import time
        authority = obj(raw(ROOT/"checkpoint-release-authority.json",4096))
        held = obj(raw(INTAKE/CP_RUN/"held.json",32768))
        stable = (json.dumps(held,sort_keys=True,indent=2)+"\n").encode()
        need(set(authority)=={"authority","global_job_id","run_id","not_after","held_sha256","business_key","contract_sha256"}
             and authority["global_job_id"]==g["global_job_id"] and authority["run_id"]==CP_RUN
             and authority["held_sha256"]==hashlib.sha256(stable).hexdigest()
             and authority["not_after"]==g["not_after"] and authority["not_after"]>=int(time.time())+70
             and authority["business_key"]==held["observation"]["row"]["@@NAMESPACE@@businesskey"]
             and authority["contract_sha256"]==held["observation"]["row"]["@@NAMESPACE@@contractsha256"],
             "independent original Held release order")
    need(g == approved and supervisor.p["sites"][site]["enabled"], "station and intake grant match")
    digest = hashlib.sha256(encode(g)).hexdigest()
    receipt = supervisor.site_control(site,"verify-grant",{"run_id":g["run_id"],"grant_sha256":digest})
    need(receipt == {"run_id":g["run_id"],"sha256":digest,"verified":True},"independent station grant readback")
    record = {"grant":g,"grant_sha256":digest}
    protect(ROOT/"ready"/(g["run_id"]+".json"),record)
    return record


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    verbs=cli.add_subparsers(dest="verb",required=True)
    make=verbs.add_parser("grant")
    make.add_argument("run_id",choices=tuple(RUNS))
    make.add_argument("not_after",type=int)
    arm=verbs.add_parser("ready")
    arm.add_argument("grant",type=Path)
    args=cli.parse_args()
    os.umask(0o077)
    try:
        need(os.getuid()==os.geteuid()==UID,"native resident operator")
        value=grant(args.run_id,args.not_after) if args.verb=="grant" else ready(obj(raw(args.grant,4096)))
        sys.stdout.buffer.write(encode(value))
    except (OSError,ValueError,KeyError,TypeError):
        cli.exit(1,"resident explicit Held or production station is unverified\n")

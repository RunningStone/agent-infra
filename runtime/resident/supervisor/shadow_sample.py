"""Read-only Submit evidence. Raw process arguments are local to the operator only."""
import json
import os
import re
import subprocess
import sys

GUEST = r'''
import json, os, subprocess, sys, time, re
from pathlib import Path
stop=time.monotonic()+7
def processes():
    items=[]
    for p in Path("/proc").glob("[0-9]*"):
        if time.monotonic()>=stop:
            raise TimeoutError("proc sample budget")
        try:
            name=(p/"comm").read_bytes().strip()
        except ProcessLookupError:
            continue
        except FileNotFoundError:
            continue
        if name!=b"condor_shadow":
            continue
        def ticks():
            raw=(p/"stat").read_bytes()
            if raw.split(b" (",1)[1].rsplit(b") ",1)[0]!=b"condor_shadow":
                raise ValueError("pid changed")
            return int(raw.rsplit(b") ",1)[1].split()[19])
        born=ticks()
        with (p/"cmdline").open("rb") as f:
            raw=f.read(16385)
        if len(raw)>16384 or born!=ticks():
            raise ValueError("unstable or oversized shadow")
        argv=[os.fsdecode(v) for v in raw.rstrip(b"\0").split(b"\0")]
        # Never return the rest of the arguments to an automated consumer.
        ids=set()
        for i,arg in enumerate(argv):
            if re.fullmatch(r"\[[1-9][0-9]*\.0\]",arg):
                ids.add(arg[1:-1])
            if i and argv[i-1] in ("-jobid","-job-id") and re.fullmatch(r"[1-9][0-9]*\.0",arg):
                ids.add(arg)
            tag=re.fullmatch(r"(?:\S*/)?condor_shadow\s+\[([1-9][0-9]*\.0)\](?:\s.*)?",arg)
            if i==0 and tag:
                ids.add(tag[1])
        row=dict(pid=int(p.name),since=born,job_ids=sorted(ids))
        if sys.argv[1]=="local":
            row["argv"]=argv
        items.append(row)
    return sorted(items,key=lambda x:x["pid"])

before=processes()
at=time.time_ns()
cmd=["/usr/bin/condor_q","-name","submit@submit","-allusers","-nobatch","-json","-attributes",
     "GlobalJobId,ClusterId,ProcId,JobStatus,NumJobStarts,NumShadowStarts,JobCurrentStartDate,RemoteHost,ShadowPid,ShadowBday"]
q=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
try:
    raw=q.communicate(timeout=min(5,max(0,stop-time.monotonic())))[0]
except subprocess.TimeoutExpired:
    sys.stderr.write("queue read deadline; no signal sent\n")
    sys.stderr.flush()
    os._exit(2)
if q.returncode or not raw.strip() or len(raw)>131072:
    raise ValueError("queue failed, empty response or oversized")
def unique(pairs):
    if len({k.lower() for k,v in pairs})!=len(pairs):
        raise ValueError("duplicate queue attribute")
    return dict(pairs)
rows=json.loads(raw,object_pairs_hook=unique)
if type(rows) is not list:
    raise ValueError("queue shape")
after=processes()
print(json.dumps(dict(before=before,queue=rows,after=after,at_ns=at,end_ns=time.time_ns(),
                      stable=before==after),ensure_ascii=True))
if before!=after:
    sys.exit(3)
'''


def command(mode="mapped"):
    return ["/usr/bin/python3","-IBS","-c",GUEST,mode]


if __name__=="__main__":
    if len(sys.argv)<3 or not re.fullmatch("[a-f0-9]{64}",sys.argv[1]):
        sys.exit("supply approved full Submit ID, then the existing docker command and context options")
    argv=sys.argv[2:]+["container","exec","--user","0:0","--env",
        "CONDOR_CONFIG=/etc/condor/condor_config",sys.argv[1],*command("local")]
    proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        out,_=proc.communicate(timeout=9)
    except subprocess.TimeoutExpired:
        sys.stderr.write("read deadline; no signal sent; do not repeat while outstanding\n")
        sys.stderr.flush()
        os._exit(2)
    if proc.returncode not in (0,3) or not out:
        sys.exit("Submit evidence unavailable")
    print(json.dumps(json.loads(out),ensure_ascii=True,indent=2))
    sys.exit(proc.returncode)

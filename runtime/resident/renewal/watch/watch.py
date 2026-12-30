#!/usr/bin/python3 -IBS
"""@@WATCH_DESCRIPTION@@. Reads only, except for its own receipts and scheduled expiry."""
import concurrent.futures as futures
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import time
from urllib.parse import quote

HERE=Path(__file__).resolve().parent
RENEWAL=runpy.run_path(str(HERE/"lease-renewal.py"))
IDENTITY=HERE.parent/"production-identity-20261228/prod-v1"
LIVE_POLICY=HERE.parent/"production-20261228/retry-02-@@CHECKPOINT_DIR@@/bundle/live-policy.json"
LEDGER=HERE.parent/"round-0008/watch"
LEGACY_SHA="@@WATCH_LEGACY_SHA@@"
AUTO="@@WATCH_AUTOMATION@@"
CHAT="@@WATCH_CHAT@@"
GEN="@@GENERATION@@"
SCHEDD="submit@submit"
CHECKPOINT_RUN = '@@CHECKPOINT_RUN_ID@@'
CHECKPOINT_PROFILE = '@@CHECKPOINT_PROFILE@@'
CHECKPOINT_KEY = '@@CHECKPOINT_KEY@@'
CHECKPOINT_CONTRACT = '@@CHECKPOINT_CONTRACT@@'
CHECKPOINT_PRIOR = '@@CHECKPOINT_PRIOR_JOB_ID@@'
CHECKPOINTS = {
    '@@CHECKPOINT_PRIOR_RUN_ID@@': {"@@NAMESPACE@@businesskey": CHECKPOINT_KEY, "@@NAMESPACE@@contractsha256": '@@CHECKPOINT_PRIOR_CONTRACT@@', "@@NAMESPACE@@priorglobaljobid": None},
    CHECKPOINT_RUN: {"@@NAMESPACE@@businesskey": CHECKPOINT_KEY, "@@NAMESPACE@@contractsha256": CHECKPOINT_CONTRACT, "@@NAMESPACE@@priorglobaljobid": CHECKPOINT_PRIOR},
}
CHECKPOINT_JOURNAL = HERE.parent/"production-20261228/journal"/CHECKPOINT_RUN
COEXIST=runpy.run_path(str(HERE/"coexist.py"))
LONG=COEXIST["LONG"]
A2=Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@")/GEN/"supervisor-retry-02/a2"
A2_PROOF_AGE=180
START, LAST, INTERVAL, GRACE=int("@@WATCH_START_EPOCH@@"),int("@@WATCH_END_EPOCH@@"),1800,180
SUPERVISOR=Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@")/GEN/"supervisor"
OLD_IDS={"@@OLD_CONTAINER_1@@",
         "@@OLD_CONTAINER_2@@",
         "@@OLD_CONTAINER_3@@"}
SITES={
 "mac":dict(machine="@@LOCAL_MACHINE@@", subject="stock-ep-mac@compute.internal",arch="AARCH64",
            template="@@LOCAL_TEMPLATE@@",ram=384,disk=131072,ip="@@POOL_MAC_EP@@"),
 "nodeb":dict(machine="@@REMOTE_MACHINE@@",subject="@@REMOTE_EP_IDENTITY@@@compute.internal",arch="X86_64",
             template="@@REMOTE_TEMPLATE@@",ram=256,disk=32768,ip="@@POOL_NODEB_EP@@"),
}
ENDPOINTS={"cm":"@@POOL_CM@@","submit":"@@POOL_SUBMIT@@"}
SYSROLE={"cm":"@@COMPOSE_PROJECT@@-cm-1","submit":"@@COMPOSE_PROJECT@@-submit-1"}
STATE_CODES=("idle","running","removing","completed","held","transferring","suspended")
HEX=re.compile(r"[a-f0-9]{64}")
GID=re.compile(r"submit@submit#([1-9][0-9]{0,9})\.0#[1-9][0-9]{0,12}")
RUN=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}")
CONFIG="/etc/condor/condor_config"
ERR=(ValueError,OSError,KeyError,TypeError,IndexError,subprocess.SubprocessError)
CM_FMT=('{{.Id}}|{{index .Config.Labels "local.@@ACCOUNT@@.production_generation"}}|'
        '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|'
        '{{.Config.Hostname}}|{{.State.Running}}|{{(index .NetworkSettings.Networks "@@POOL_DOCKER_NETWORK@@").IPAddress}}')
NATIVE_SLOT=("Name,Machine,MyAddress,AuthenticatedIdentity,DaemonStartTime,LastHeardFrom,UpdateSequenceNumber,"
             "State,Activity,Cpus,Memory,Disk,Gpus,TotalSlotCpus,TotalSlotMemory,TotalSlotDisk,TotalSlotGpus,"
             "Arch,OpSys,CIWorkload,@@NAMESPACE_UPPER@@Generation,@@NAMESPACE_UPPER@@Admission,"
             "@@NAMESPACE_UPPER@@AdmissionUntil,@@NAMESPACE_UPPER@@RunId,@@NAMESPACE_UPPER@@Cluster,@@NAMESPACE_UPPER@@CheckpointAdmission,@@NAMESPACE_UPPER@@CheckpointUntil,@@NAMESPACE_UPPER@@CheckpointEpoch,"
             "@@NAMESPACE_UPPER@@LongAdmission,@@NAMESPACE_UPPER@@LongUntil,@@NAMESPACE_UPPER@@LongRun,@@NAMESPACE_UPPER@@LongContract,@@NAMESPACE_UPPER@@LongGlobal,"
             "@@NAMESPACE_UPPER@@LongCluster,@@NAMESPACE_UPPER@@LongPriority")
NATIVE_JOB=("ClusterId,ProcId,GlobalJobId,Owner,User,CIWorkload,CIRunId,@@NAMESPACE_UPPER@@Generation,JobStatus,"
            "NumJobStarts,HoldReasonCode,EnteredCurrentStatus,RemoteHost,LastRemoteHost,"
            "ExitCode,ExitBySignal,RequestCpus,RequestMemory,RequestDisk,RequestGpus,@@NAMESPACE_UPPER@@BusinessKey,@@NAMESPACE_UPPER@@ContractSHA256,@@NAMESPACE_UPPER@@PriorGlobalJobId,NumShadowStarts,"
            "JobUniverse,JobPrio,Cmd,AllowedExecuteDuration,@@NAMESPACE_UPPER@@EvalCpus,@@NAMESPACE_UPPER@@EvalMemoryMiB,@@NAMESPACE_UPPER@@EvalDiskMiB,@@NAMESPACE_UPPER@@EvalSeconds")
LOCAL_ADDR='''import os, pathlib, re, stat, subprocess
p=pathlib.Path(subprocess.check_output(["/usr/bin/condor_config_val","SCHEDD_ADDRESS_FILE"],timeout=2).decode().strip())
assert os.geteuid()==os.getegid()==1000 and p.name==".schedd_address" and p.resolve(strict=True)==p
assert any(pathlib.Path(x) in p.parents for x in ("/var/lib/condor","/var/log/condor"))
with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
    info=os.fstat(f.fileno())
    assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<=4096
    line=f.readline(4097).decode("ascii").strip()
assert re.fullmatch(r"<@@POOL_SUBMIT_REGEX@@:19619(?:\?[^<>\s]{1,2048})?>",line)
print(line)
'''


def require(ok):
    if not ok:
        raise ValueError("observation boundary")


def now():
    return int(time.time())


def sha(value):
    return hashlib.sha256(value).hexdigest()


def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime(epoch))


def unique(pairs):
    pairs=list(pairs)
    data=dict(pairs)
    require(len(data)==len(pairs))
    return data


def decode(raw):
    return json.loads(raw,object_pairs_hook=unique)


def protected(path, maximum=65536):
    require(path.resolve(strict=True)==path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        m=os.fstat(f.fileno())
        require(stat.S_ISREG(m.st_mode) and m.st_uid==os.getuid() and not m.st_mode&0o077
                and m.st_nlink==1 and 0<m.st_size<=maximum)
        data=f.read(maximum+1)
        require(os.fstat(f.fileno()).st_mtime_ns==m.st_mtime_ns and len(data)==m.st_size)
        return data


def binding(data):
    require(type(data) is dict and set(data)-{"supervisor","renewal"}=={"schema","approval","generation","cm_id","submit_id","schedd_start",
            "schedd_sinful_sha256","schedd_subject","sites","approved_jobs","ad_ttl_s","idle_limit_s","scratch_limit","api"})
    require(data["schema"]=="@@NAMESPACE@@.watch-binding/1" and data["generation"]==GEN
            and re.fullmatch(r"(msg_[0-9a-f]{12}|e[0-9]{4,10}|task_[0-9a-f]{12})",data["approval"])
            and data.get("supervisor","supervisor") in ("supervisor","supervisor-retry-02")
            and HEX.fullmatch(data["cm_id"]) and HEX.fullmatch(data["submit_id"])
            and data["cm_id"]!=data["submit_id"] and not {data["cm_id"],data["submit_id"]}&OLD_IDS
            and HEX.fullmatch(data["schedd_sinful_sha256"]) and data["schedd_subject"]=="condor@password"
            and type(data["schedd_start"]) is int
            and data["schedd_start"]>0 and set(data["sites"])==set(SITES))
    if "renewal" in data:
        require(data.get("supervisor")=="supervisor-retry-02" and RENEWAL["binding_ok"](data["renewal"])
                and all(v["enabled"] and v["route_verified"] and v["lease_end"]==data["renewal"]["operator_until"]+540
                        for v in data["sites"].values()))
    ids={data["cm_id"],data["submit_id"]}
    for site,v in data["sites"].items():
        require(set(v)=={"ep_id","sinful_sha256","daemon_start","lease_end","enabled","route_verified"}
                and type(v["enabled"]) is bool and type(v["route_verified"]) is bool
                and (not v["enabled"] or v["route_verified"]) and HEX.fullmatch(v["ep_id"])
                and v["ep_id"] not in ids and HEX.fullmatch(v["sinful_sha256"])
                and all(type(v[k]) is int and v[k]>0 for k in ("daemon_start","lease_end")))
        ids.add(v["ep_id"])
    require(type(data["approved_jobs"]) is list and len(data["approved_jobs"])<=128)
    gids,runs=set(),set()
    for job in data["approved_jobs"]:
        require(set(job)-{"history_only"}=={"site","global_job_id","run_id","not_after"}
                and type(job.get("history_only",False)) is bool and job["site"] in SITES
                and GID.fullmatch(job["global_job_id"]) and RUN.fullmatch(job["run_id"])
                and job["global_job_id"] not in gids and job["run_id"] not in runs
                and (job["not_after"] is None or type(job["not_after"]) is int
                     and 0<job["not_after"]<=data["sites"][job["site"]]["lease_end"]))
        gids.add(job["global_job_id"])
        runs.add(job["run_id"])
    require(data["api"] in ("deferred","prometheus:api","http://127.0.0.1:18760/healthz","http://127.0.0.1:18760/api/healthz"))
    for key,lo,hi in (("ad_ttl_s",15,180),("idle_limit_s",15,7200),("scratch_limit",0,256)):
        require(type(data[key]) is int and lo<=data[key]<=hi)
    return data


def read_short_binding():
    p=HERE/"binding.json"
    if not os.path.lexists(p):
        return None
    base = binding(decode(protected(p)))
    for run_id, ticket in CHECKPOINTS.items():
        try:
            held = decode(protected(CHECKPOINT_JOURNAL.with_name(run_id)/"held.json", 32768))
        except FileNotFoundError:
            continue
        identity, observed = held["identity"], held["observation"]
        gid = identity["global_job_id"]
        job = observed["row"]
        exact = GID.fullmatch(gid)
        require(exact and identity == dict(generation=GEN, site="mac", template=CHECKPOINT_PROFILE,
                                          run_id=run_id, cluster=int(exact[1]), proc=0, global_job_id=gid)
                and observed["source"] == "queue" and job["jobstatus"] == 5 and job["holdreasoncode"] == 15
                and job["numjobstarts"] == 0 and not job.get("remotehost") and not job.get("lastremotehost")
                and all(job.get(k) == v for k, v in ticket.items())
                and (gid == CHECKPOINT_PRIOR) == (run_id != CHECKPOINT_RUN)
                and all(j["global_job_id"] != gid and j["run_id"] != run_id for j in base["approved_jobs"]))
        base = dict(base, approved_jobs=[*base["approved_jobs"],
                                         dict(site="mac", global_job_id=gid, run_id=run_id, not_after=None)])
    return base


def long_ticket(b):
    """Only the signed approval plus the Held receipt written by the entry can name the A2 job."""
    if not os.path.lexists(A2/"approved.json"):
        return None
    raw=protected(A2/"approved.json",16384)
    a=decode(raw)
    require(COEXIST["RUN"].fullmatch(a["run"]))
    if not os.path.lexists(A2/a["run"]/"native-held.json"):
        return None
    held=decode(protected(A2/a["run"]/"native-held.json"))
    ticket=COEXIST["Ticket"](**held["ticket"])
    seen,row=held["observation"],held["observation"]["row"]
    require(a["generation"]==GEN and a["business_key"]=="@@LONG_BUSINESS_KEY@@" and a["allocation_key"]=="@@LONG_ALLOCATION_KEY@@"
            and (ticket.run,ticket.binding_hash,ticket.priority,ticket.opens,ticket.locator_until,ticket.window_until)
                ==(a["run"],sha(raw),a["priority"],a["opens"],a["locator_until"],a["window_until"])
            and seen["source"]=="queue" and COEXIST["matches"](row,ticket.signature)
            and COEXIST["matches"](row,dict(jobstatus=5,holdreasoncode=15,numjobstarts=0)) and not row.get("remotehost")
            and all(j["global_job_id"]!=ticket.job and j["run_id"]!=ticket.run for j in b["approved_jobs"]))
    return ticket


def read_binding():
    b=read_short_binding()
    if b is None:
        return None
    try:
        return dict(b,a2=long_ticket(b),a2_fault=False)
    except (AttributeError,*ERR):
        # The rest of the sample continues; the unnamed job stays outside the approved list.
        return dict(b,a2=None,a2_fault=True)


def supervisor_root(b):
    return SUPERVISOR.with_name(b.get("supervisor","supervisor"))


def grant_deadline(b,job):
    if job["not_after"] is not None:
        return job["not_after"]
    supervisor=supervisor_root(b)
    paths=(supervisor/"ready"/(job["run_id"]+".json"),
           supervisor/"journal"/(job["run_id"]+".release-intent"))
    for path in paths:
        if not os.path.lexists(path):
            continue
        try:
            record=decode(protected(path,8192))
            grant=record["grant"]
            raw=(json.dumps(grant,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
            require(sha(raw)==record["grant_sha256"] and set(grant)=={
                "site","template","run_id","generation","global_job_id","cluster","proc","not_after"})
            gid=job["global_job_id"]
            site=job["site"]
            require(grant["site"]==site and grant["template"]==(CHECKPOINT_PROFILE if job["run_id"]==CHECKPOINT_RUN else SITES[site]["template"])
                    and grant["generation"]==GEN and grant["global_job_id"]==gid and grant["run_id"]==job["run_id"]
                    and type(grant["cluster"]) is int and grant["cluster"]==int(GID.fullmatch(gid)[1])
                    and type(grant["proc"]) is int and grant["proc"]==0
                    and type(grant["not_after"]) is int and 0<grant["not_after"]<=b["sites"][site]["lease_end"])
            return grant["not_after"]
        except ERR:
            continue
    return None


def maybe(call,*args):
    try:
        return call(*args)
    except ERR:
        return None


def host_read(argv,timeout=5,payload=None):
    env={**os.environ,"LANG":"C","LC_ALL":"C"}
    for key in ("DOCKER_HOST","DOCKER_CONFIG","DOCKER_CONTEXT","DOCKER_CERT_PATH","DOCKER_TLS_VERIFY"):
        env.pop(key,None)
    data=subprocess.run(argv,input=payload,capture_output=True,check=True,timeout=timeout,env=env).stdout
    require(len(data)<=524288)
    return data.decode("utf-8").strip()


def docker(*args):
    config=LEDGER/"docker-empty"
    require(config.resolve(strict=True)==config and config.stat().st_uid==os.getuid()
            and stat.S_IMODE(config.stat().st_mode)==0o700 and not any(config.iterdir()))
    return host_read(["@@DOCKER_BIN@@","--config",str(config),"--host",
                       "unix://@@MAC_HOME@@/.colima/default/docker.sock",*args],timeout=3.2)


def role_id(b,role):
    ident=b[role+"_id"]
    observed=docker("container","inspect","--format",CM_FMT,ident)
    fields=observed.split("|")
    require(fields==[ident,GEN,"@@COMPOSE_PROJECT@@",role+"-production",role,"true",ENDPOINTS[role]])
    return ident


def native(role,ident,verb,fields,*args):
    methods=("_CONDOR_SEC_CLIENT_AUTHENTICATION_METHODS=FS","_CONDOR_SEC_CLIENT_AUTHENTICATION=REQUIRED",
             "_CONDOR_SEC_CLIENT_ENCRYPTION=REQUIRED","_CONDOR_SEC_CLIENT_INTEGRITY=REQUIRED") if role=="cm" else ()
    name=("root","0:0","/root") if role=="cm" else ("submituser","1000:1000","/home/submituser")
    require((role,verb) in {("cm","condor_status"),("submit","condor_q"),("submit","condor_history")})
    raw=docker("container","exec","--user", name[1],ident,"/usr/bin/env","LANG=C","USER="+name[0],
               "LOGNAME="+name[0],"HOME="+name[2],"CONDOR_CONFIG="+CONFIG,*methods,"/usr/bin/"+verb,
               *args,"-json","-attributes",fields)
    rows=decode(raw or "[]")
    require(type(rows) is list and len(rows)<=129)
    return [unique((k.lower(),v) for k,v in row.items()) for row in rows]


def address(value,ip,port):
    return isinstance(value,str) and re.fullmatch(r"<"+re.escape(ip)+":"+str(port)+r"(?:\?[^<>\s]{1,2048})?>",value) is not None


def ad_view(b, rows, timestamp):
    sites,unknown,reserved={},0,[]
    for row in rows:
        by_machine=next((site for site,s in SITES.items() if row.get("machine")==s["machine"]),None)
        if by_machine is None:
            if row.get("@@NAMESPACE@@generation")==GEN or any(row.get("authenticatedidentity")==s["subject"] for s in SITES.values()):
                unknown+=1
            continue
        if by_machine=="nodeb" and row.get("name")==LONG:
            reserved.append(row)
            continue
        key=by_machine
        expected,target=SITES[key],b["sites"][key]
        if key in sites:
            sites[key]["duplicate"]=True
            continue
        ad_addr=row.get("myaddress")
        audit=dict(slot=row.get("name")=="slot1@"+expected["machine"],
                   subject=row.get("authenticatedidentity")==expected["subject"],
                   generation=row.get("@@NAMESPACE@@generation")==GEN and row.get("ciworkload")==expected["template"],
                   endpoint=address(ad_addr,expected["ip"],19620) and sha(ad_addr.encode())==target["sinful_sha256"],
                   daemon_start=row.get("daemonstarttime")==target["daemon_start"])
        identity_ok=all(audit.values())
        caps=(str(row.get("arch","")).upper()==expected["arch"] and str(row.get("opsys","")).upper()=="LINUX"
              and row.get("totalslotcpus")==1 and row.get("totalslotmemory")==expected["ram"]
              and type(row.get("totalslotdisk")) in (int,float) and math.isfinite(row["totalslotdisk"])
              and row["totalslotdisk"]>=expected["disk"] and row.get("totalslotgpus",0)==0)
        seen=row.get("lastheardfrom")
        age=timestamp-seen if type(seen) is int else None
        gate=row.get("@@NAMESPACE@@admission")
        checkpoint = key == "mac" and row.get("@@NAMESPACE@@checkpointadmission") is True
        run_id = CHECKPOINT_RUN if checkpoint else row.get("@@NAMESPACE@@runid")
        if checkpoint:
            gate = True if gate is False else None
        allowed=[j for j in b["approved_jobs"] if not j.get("history_only",False)
                 and j["site"]==key and j["run_id"]==run_id]
        run=allowed[0] if len(allowed)==1 else None
        until=row.get("@@NAMESPACE@@checkpointuntil" if checkpoint else "@@NAMESPACE@@admissionuntil")
        gate_ok=(gate is False and type(until) is int and until==0 or gate is True and run is not None
                 and type(until) is int and until==grant_deadline(b,run) and timestamp<until<=target["lease_end"]
                 and (key!="nodeb" or row.get("@@NAMESPACE@@cluster")==int(GID.fullmatch(run["global_job_id"])[1]))
                 and (not checkpoint or row.get("@@NAMESPACE@@checkpointepoch")==int(GID.fullmatch(run["global_job_id"])[1])))
        sites[key]=dict(identity_ok=identity_ok,identity_checks=audit,expected_subject=expected["subject"],
                        quota_ok=caps,duplicate=False,age_s=age,
                        fresh=age is not None and -5<=age<=b["ad_ttl_s"],started=numeric_or_none(row.get("daemonstarttime")),
                        sequence=numeric_or_none(row.get("updatesequencenumber")),
                        stage="open" if gate is True else "closed" if gate is False else "unknown",
                        admission_ok=gate_ok,run_id=run["run_id"] if run else None,
                        state=safe_enum(row.get("state"),("Owner","Unclaimed","Matched","Claimed","Preempting","Drained")),
                        activity=safe_enum(row.get("activity"),("Idle","Busy","Retiring","Vacating","Suspended","Killing","Benchmarking")))
    return dict(sites=sites,unknown_production_ads=unknown,long=long_view(b,reserved,timestamp))


def long_view(b,rows,timestamp):
    """The reserved NODEB slot: same daemon as slot1, separate quota and gate."""
    if not rows:
        return None
    row,expected,target,ticket=rows[0],SITES["nodeb"],b["sites"]["nodeb"],b.get("a2")
    addr,disk=row.get("myaddress"),row.get("totalslotdisk")
    audit=dict(subject=row.get("authenticatedidentity")==expected["subject"],
               generation=row.get("@@NAMESPACE@@generation")==GEN and row.get("ciworkload")==expected["template"],
               endpoint=address(addr,expected["ip"],19620) and sha(addr.encode())==target["sinful_sha256"],
               daemon_start=row.get("daemonstarttime")==target["daemon_start"])
    caps=(str(row.get("arch","")).upper()==expected["arch"] and str(row.get("opsys","")).upper()=="LINUX"
          and row.get("totalslotcpus")==4 and row.get("totalslotmemory")==16384
          and type(disk) in (int,float) and math.isfinite(disk) and disk>=COEXIST["DISK_KIB"]
          and row.get("totalslotgpus",0)==0)
    seen=row.get("lastheardfrom")
    age=timestamp-seen if type(seen) is int else None
    gate,until=row.get("@@NAMESPACE@@longadmission"),row.get("@@NAMESPACE@@longuntil")
    named=ticket is not None and COEXIST["matches"](row,{"@@NAMESPACE@@longuntil": ticket.cutoff, "@@NAMESPACE@@longrun": ticket.run, "@@NAMESPACE@@longcontract": ticket.binding_hash, "@@NAMESPACE@@longglobal": ticket.job, "@@NAMESPACE@@longcluster": ticket.cluster, "@@NAMESPACE@@longpriority": ticket.priority})
    return dict(identity_ok=all(audit.values()),identity_checks=audit,quota_ok=caps,duplicate=len(rows)>1,age_s=age,
                fresh=age is not None and -5<=age<=b["ad_ttl_s"],started=numeric_or_none(row.get("daemonstarttime")),
                sequence=numeric_or_none(row.get("updatesequencenumber")),
                stage="open" if gate is True else "closed" if gate is False else "unknown",
                admission_ok=(gate is False and type(until) is int and until==0
                              or gate is True and named and ticket.admissible(timestamp)),
                run_id=ticket.run if named else None,
                state=safe_enum(row.get("state"),("Owner","Unclaimed","Matched","Claimed","Preempting","Drained")),
                activity=safe_enum(row.get("activity"),("Idle","Busy","Retiring","Vacating","Suspended","Killing","Benchmarking")))


def safe_enum(value,choices):
    return value if value in choices else "other"


def numeric_or_none(value):
    return value if type(value) is int and 0<=value<2**63 else None


def long_row(fields,ticket,slot,r,b,timestamp,history):
    """Audit the exact A2 job under its own contract. It never counts as work on slot1."""
    state,starts,entered=r.get("jobstatus"),r.get("numjobstarts"),r.get("enteredcurrentstatus")
    if not COEXIST["matches"](r,ticket.signature) or type(state) is not int or state not in range(1,8):
        fields["wrong_contract"]+=1
        return
    remote,last=r.get("remotehost"),r.get("lastremotehost")
    if type(starts) is not int or starts not in (0,1):
        fields["multiple_starts"]+=1
    if state in (2,6):
        fields["long_busy"]+=1
    claimed=(slot.get("identity_ok") and slot.get("fresh")
             and (slot.get("state"),slot.get("activity"))==("Claimed","Busy"))
    starting=(starts==0 and r.get("numshadowstarts")==1 and remote==LONG and claimed
              and slot.get("admission_ok") and slot.get("run_id")==ticket.run)
    placed=starts==1 and (remote==LONG or not remote and last==LONG and claimed)
    if state==2 and not (placed or starting) or any(host and host!=LONG for host in (remote,last)):
        fields["wrong_host"]+=1
    if state==4:
        if starts!=1 or last!=LONG or r.get("exitbysignal") is not False or r.get("exitcode") not in (0,65):
            fields["failed"]+=1
        elif r["exitcode"]==65:
            fields["long_partial"]+=1
    if history and (state not in (3,4) or state==3 and starts!=0):
        fields["failed"]+=1
    if state==5 and (r.get("holdreasoncode")!=15 or starts!=0) or state==7:
        fields["unexpected_held"]+=1
    limit=(ticket.cutoff+b["idle_limit_s"] if state==5 else ticket.opens+COEXIST["RETURN_SECONDS"] if state in (2,6)
           else entered+b["idle_limit_s"] if type(entered) is int else 0)
    if state!=4 and not (history and state==3) and (type(entered) is not int or timestamp>limit):
        fields["delayed"]+=1
    fields["counts"][STATE_CODES[state-1]]+=1
    fields["approved_count"]+=1
    fields["long"]=dict(global_job_id=ticket.job,run_id=ticket.run,status=STATE_CODES[state-1],
                        starts=numeric_or_none(starts),since=numeric_or_none(entered))


def eval_observer():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import watch_eval
    return watch_eval


def queue_view(b, ads, rows, timestamp, history=False):
    whitelist={j["global_job_id"]:j for j in b["approved_jobs"] if history or not j.get("history_only",False)}
    fields=dict(total=len(rows),outside=0,wrong_contract=0,wrong_host=0,multiple_starts=0,
                duplicate=0,failed=0,delayed=0,unexpected_held=0,busy={s:0 for s in SITES},
                approved=[],approved_count=0,long_busy=0,long_partial=0,long=None,counts={state:0 for state in STATE_CODES})
    seen=set()
    for r in rows:
        raw_id=r.get("globaljobid")
        ext = eval_observer() if r.get("ciworkload") == "eval-nodeb-declared-v1" else None
        claim = ext.match(r, timestamp, history) if ext else None
        if claim is not None:
            if raw_id in seen:
                fields["duplicate"] += 1
            else:
                seen.add(raw_id)
                ext.record(fields, claim, r, STATE_CODES, history)
            continue
        ticket=b.get("a2")
        named=ticket is not None and raw_id==ticket.job
        if not named and (type(raw_id) is not str or raw_id not in whitelist):
            fields["outside"]+=1
            continue
        if raw_id in seen:
            fields["duplicate"]+=1
            continue
        seen.add(raw_id)
        if named:
            long_row(fields,ticket,ads.get("long") or {},r,b,timestamp,history)
            continue
        j=whitelist[raw_id]
        site=j["site"]
        spec=SITES[site]
        state=r.get("jobstatus")
        starts=r.get("numjobstarts")
        actual_site=ads.get(site,{})
        expected={"clusterid": int(GID.fullmatch(raw_id)[1]), "procid": 0, "owner": "submituser", "user": "submituser@compute.internal", "@@NAMESPACE@@generation": GEN, "ciworkload": spec["template"], "cirunid": j["run_id"], "requestcpus": 1, "requestmemory": spec["ram"], "requestdisk": spec["disk"], "requestgpus": 0}
        r = {**r, "@@NAMESPACE@@priorglobaljobid": r.get("@@NAMESPACE@@priorglobaljobid")}
        checkpoint = j["run_id"] in CHECKPOINTS
        if checkpoint:
            expected.update(ciworkload=CHECKPOINT_PROFILE, requestmemory=128, requestdisk=65536, **CHECKPOINTS[j["run_id"]])
        if not all(type(r.get(k)) is type(v) and r[k]==v for k,v in expected.items()) or type(state) is not int or state not in range(1,8):
            fields["wrong_contract"]+=1
            continue
        slot="slot1@"+spec["machine"]
        remote,last=r.get("remotehost"),r.get("lastremotehost")
        if starts is None or type(starts) is not int or starts not in (0,1):
            fields["multiple_starts"]+=1
        if state in (2,6):
            fields["busy"][site]+=1
        if state==2:
            fallback=(not remote and last==slot and actual_site.get("identity_ok") and actual_site.get("fresh")
                      and actual_site.get("admission_ok") and actual_site.get("stage")=="open"
                      and actual_site.get("run_id")==j["run_id"]
                      and (actual_site.get("state"),actual_site.get("activity"))==("Claimed","Busy"))
            starting_checkpoint = (checkpoint and starts == 0 and r.get("numshadowstarts") == 1
                                   and remote == slot and actual_site.get("identity_ok") and actual_site.get("fresh")
                                   and actual_site.get("admission_ok") and actual_site.get("run_id") == CHECKPOINT_RUN
                                   and (actual_site.get("state"),actual_site.get("activity")) == ("Claimed","Busy"))
            if (starts!=1 and not starting_checkpoint) or (remote!=slot and (checkpoint or not fallback)) or (last and last!=slot):
                fields["wrong_host"]+=1
        if state==4 and (starts!=1 or last!=slot or (remote and remote!=slot)
                        or r.get("exitbysignal") is not False or type(r.get("exitcode")) is not int or r["exitcode"]!=0):
            fields["failed"]+=1
        if history and (state not in (3,4) or j.get("history_only",False) and state!=4):
            fields["failed"]+=1
        if (state==5 and (r.get("holdreasoncode")!=15 or starts!=0)) or state==7:
            fields["unexpected_held"]+=1
        if state in (1,3,5,6) and (type(r.get("enteredcurrentstatus")) is not int
                                   or timestamp-r["enteredcurrentstatus"]>b["idle_limit_s"]):
            fields["delayed"]+=1
        fields["counts"][STATE_CODES[state-1]]+=1
        fields["approved_count"]+=1
        if len(fields["approved"])<16:
            fields["approved"].append(dict(global_job_id=raw_id,site=site,status=STATE_CODES[state-1],starts=numeric_or_none(starts)))
    return fields


def exact_addr(b,ident):
    raw=docker("container","exec","--user","1000:1000",ident,"/usr/bin/env","LANG=C",
               "USER=submituser","LOGNAME=submituser","HOME=/home/submituser","CONDOR_CONFIG="+CONFIG,
               "/usr/bin/python3","-IBS","-c",LOCAL_ADDR)
    require(address(raw,ENDPOINTS["submit"],19619) and sha(raw.encode())==b["schedd_sinful_sha256"])
    return raw


def native_suite(b):
    t=now()
    out=dict(cm=False,submit=False,ads=None,schedd=None,queue=None,history=None,submit_gate=None)
    cm=maybe(role_id,b,"cm")
    submit=maybe(role_id,b,"submit")
    out["cm"],out["submit"]=bool(cm),bool(submit)
    if not cm:
        return out
    pool=("-pool","127.0.0.1:9618")
    slots=maybe(native,"cm",cm,"condor_status",NATIVE_SLOT,*pool)
    if slots is not None:
        out["ads"]=ad_view(b,slots,t)
    rows=maybe(native,"cm",cm,"condor_status","Name,MyAddress,AuthenticatedIdentity,DaemonStartTime,LastHeardFrom","-schedd",*pool)
    if rows is not None:
        chosen=rows[0] if len(rows)==1 else {}
        addr=chosen.get("myaddress")
        seen=chosen.get("lastheardfrom")
        subject_ok=chosen.get("authenticatedidentity")==b["schedd_subject"]
        matched=(chosen.get("name")==SCHEDD and subject_ok and chosen.get("daemonstarttime")==b["schedd_start"]
                 and address(addr,ENDPOINTS["submit"],19619) and sha(addr.encode())==b["schedd_sinful_sha256"])
        out["schedd"]=dict(count=len(rows),bound=matched,subject_ok=subject_ok,age_s=t-seen if type(seen) is int else None)
    if not submit or not (out["schedd"] or {}).get("bound") or not (local:=maybe(exact_addr,b,submit)):
        return out
    gate=maybe(docker,"container","exec","--user","1000:1000",submit,"/usr/bin/env","LANG=C",
               "USER=submituser","LOGNAME=submituser","HOME=/home/submituser","CONDOR_CONFIG="+CONFIG,
               "/usr/bin/condor_config_val","@@NAMESPACE_UPPER@@_ProductionAdmission")
    out["submit_gate"]={"TRUE":True,"FALSE":False}.get((gate or "").upper())
    if "renewal" in b:
        from_daemon=maybe(docker,"container","exec","--user","0:0","--env","CONDOR_CONFIG="+CONFIG,submit,
                          "/usr/bin/condor_config_val","-schedd","-address",local,"@@NAMESPACE_UPPER@@_ProductionAdmission")
        out["submit_gate_config"]=out["submit_gate"]
        out["submit_gate"]={"TRUE":True,"FALSE":False}.get((from_daemon or "").upper())
    q=maybe(native,"submit",submit,"condor_q",NATIVE_JOB,"-allusers","-nobatch","-limit","129")
    observed=dict((out["ads"] or {}).get("sites",{}),long=(out["ads"] or {}).get("long"))
    if q is not None:
        out["queue"]=queue_view(b,observed,q,t)
    allowed=[*b["approved_jobs"],*([{"global_job_id":b["a2"].job}] if b.get("a2") else [])]
    if allowed:
        query=" || ".join("(GlobalJobId =?= "+json.dumps(j["global_job_id"])+")" for j in allowed)
        hist=maybe(native,"submit",submit,"condor_history",NATIVE_JOB,"-constraint",query,"-match","129")
        if hist is not None:
            out["history"]=queue_view(b,observed,hist,t,history=True)
    else:
        out["history"]={"not_applicable":True}
    if maybe(role_id,b,"cm")!=cm or maybe(role_id,b,"submit")!=submit or maybe(exact_addr,b,submit)!=local:
        # Avoid attributing any results to a replaced process.
        return dict(cm=False,submit=False,changed_during_sample=True)
    return out


def legacy():
    path=LEDGER/"watch.py"
    require(sha(path.read_bytes())==LEGACY_SHA)
    return runpy.run_path(str(path))


def remote_read(site,ep_id):
    require(site in SITES and HEX.fullmatch(ep_id))
    if site=="mac":
        argv=["@@COLIMA_BIN@@","--profile","default","ssh","--","/usr/bin/python3","-IBS","-","mac",ep_id]
    else:
        argv=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no",
              "-o","ForwardAgent=no","-o","ClearAllForwardings=yes","-o","ConnectTimeout=4","-o","ConnectionAttempts=1",
              "@@NODEB_SSH@@","/usr/bin/python3 -IBS - nodeb "+ep_id]
    raw=host_read(argv,timeout=17,payload=(HERE/"probe_host.py").read_bytes())
    obj=decode(raw)
    fields={"at","stop","stop_at","roles"} | ({"resources","transport_stop","transport_stop_at"} if site=="nodeb" else set())
    require(set(obj)==fields
            and type(obj["at"]) is int and -5<=now()-obj["at"]<=90 and obj["stop"] in (None,True,False))
    return obj


def control(b):
    supervisor=supervisor_root(b)
    if not supervisor.is_dir() or supervisor.resolve(strict=True)!=supervisor:
        return None
    st=supervisor.stat()
    require(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
    stop,stop_at=None,None
    try:
        meta=(supervisor/"STOP").lstat()
        if stat.S_ISREG(meta.st_mode) and meta.st_uid==os.getuid() and not meta.st_mode&0o022 and meta.st_nlink==1:
            stop,stop_at=True,int(meta.st_mtime)
    except FileNotFoundError:
        stop=False
    lease=None
    if os.path.lexists(supervisor/"OPEN.json"):
        try:
            data=decode(protected(supervisor/"OPEN.json",4096))
            if set(data)=={"generation","not_after"} and data["generation"]==GEN:
                lease=numeric_or_none(data["not_after"])
        except ERR:
            pass
    route_root=supervisor.parent/"transport"
    route_stop,route_stop_at=None,None
    if route_root.is_dir() and route_root.resolve(strict=True)==route_root:
        try:
            record=(route_root/"STOP").lstat()
            if stat.S_ISREG(record.st_mode) and record.st_uid==os.getuid() and not record.st_mode&0o022 and record.st_nlink==1:
                route_stop,route_stop_at=True,int(record.st_mtime)
        except FileNotFoundError:
            route_stop=False
    active=maybe(lambda: decode(protected(supervisor/"active-readback.json",8192)))
    observation=None
    if (type(active) is dict and active.get("schema")=="@@NAMESPACE@@.production-active/1" and active.get("generation")==GEN
            and active.get("phase") in ("closed","ready","idle","held","running","settling")
            and numeric_or_none(active.get("observed_at")) is not None):
        observation=dict(at=active["observed_at"],phase=active["phase"])
    return dict(long_control(supervisor),supervisor=supervisor.name,active_readback=observation,
                stop=stop,stop_at=stop_at,operator_until=lease,
                transport_stop=route_stop,transport_stop_at=route_stop_at)


def long_control(supervisor):
    """The A2-only stop and the resident supervisor's latest owner proof."""
    stop,stop_at=None,None
    try:
        meta=(supervisor/"a2/STOP").lstat()
        if stat.S_ISREG(meta.st_mode) and meta.st_uid==os.getuid() and not meta.st_mode&0o022 and meta.st_nlink==1:
            stop,stop_at=True,int(meta.st_mtime)
    except FileNotFoundError:
        stop=False
    proof=maybe(lambda: decode(protected(supervisor/"a2-bound.json")))
    try:
        run=proof["ticket"]["run"]
        proof=dict(global_job_id=proof["ticket"]["job"],at=numeric_or_none(proof["observed_at"]))
    except (KeyError,TypeError):
        proof=None
    logs=None
    if proof:
        logs=maybe(lambda: os.path.lexists(supervisor/"a2"/COEXIST["RUN"].fullmatch(run)[0]/"host-logs-alert.json"))
    return dict(a2_stop=stop,a2_stop_at=stop_at,a2_proof=proof,a2_logs=logs)


def prom(old):
    expr='{__name__=~"ci_.+|up|ALERTS"} or label_replace(label_replace(timestamp(up),"watch","clock","job",".*"),"__name__","last","job",".*")'
    path="http://127.0.0.1:9090/api/v1/query?query="+quote(expr,safe="")
    raw=docker("exec","@@COMPOSE_PROJECT@@-prometheus-1","/bin/wget","-qO-","-T","3",path)
    doc=decode(raw)
    rows=doc["data"]["result"]
    require(doc["status"]=="success" and type(rows) is list and len(rows)<=512)
    out=dict(targets={},metrics={},last_scrape={},site_metrics={},firing={})
    mapping={"up":"targets","last":"last_scrape","ALERTS":"firing"}
    site_keys={"ci_production_slot_fresh":"fresh","ci_production_slot_last_heard_seconds":"last_heard"}
    for row in rows:
        m=row["metric"]
        name,job,site=m.get("__name__"),m.get("job"),m.get("site")
        if job not in old["TARGETS"]:
            continue
        v=old["numeric"](float(row["value"][1]))
        if job=="pool" and name in site_keys and site in SITES:
            values=out["site_metrics"].setdefault(site,{})
            require(site_keys[name] not in values)
            values[site_keys[name]]=v
        if name in old["METRICS"] and job in ("pool","scratch"):
            require(name[3:] not in out["metrics"])
            out["metrics"][name[3:]]=v
        if name in mapping and (name!="ALERTS" or m.get("alertstate")=="firing"):
            out[mapping[name]][job]=v
    return out


def sample(b,mode,old):
    if mode!="production":
        return old["sample"](None,"warmup") | {"mode":mode}
    probes={"native":(native_suite,b),"host_mac":(remote_read,"mac",b["sites"]["mac"]["ep_id"]),
            "host_nodeb":(remote_read,"nodeb",b["sites"]["nodeb"]["ep_id"]),"mac":(old["mac"],),
            "formal":(old["formal"],),"services":(old["services"],),"prometheus":(prom,old),"control":(control,b)}
    if b["api"].startswith("http"):
        probes["api"]=(old["health_api"],b["api"])
    with futures.ThreadPoolExecutor(max_workers=6) as pool:
        pending={k:pool.submit(maybe,*args) for k,args in probes.items()}
        result={k:v.result() for k,v in pending.items()}
    t=now()
    result.update(mode=mode,at=t,generation=GEN,unobserved=sorted(k for k in probes if result[k] is None))
    result["site_leases"]={site:dict(enabled=v["enabled"],route_verified=v["route_verified"],
                                      lease_end=v["lease_end"],remaining_s=v["lease_end"]-t)
                           for site,v in b["sites"].items()}
    metrics=(result["prometheus"] or {}).get("metrics",{})
    result["scratch_observation"]={
        "direct":{site:((result["host_"+site] or {}).get("roles") or {}).get("scratch") is not None for site in SITES},
        "prometheus":metrics.get("executor_observed")==1 and 0<=t-metrics.get("executor_sample_seconds",0)<=90
                      and "scratch_count" in metrics}
    return result


def long_flags(s,b):
    """slot2 and the one named A2 job; no check on slot1 or on other work is relaxed here."""
    flags,t,cfg=set(),s["at"],b["sites"]["nodeb"]
    native,host,plane=s.get("native") or {},s.get("host_nodeb") or {},s.get("control") or {}
    q,h,slot,ticket=native.get("queue"),native.get("history") or {},(native.get("ads") or {}).get("long"),b.get("a2")
    enabled=cfg["enabled"] and cfg["route_verified"]
    if b.get("a2_fault"):
        flags.add("a2-trusted-identity-invalid")
    if enabled and not (slot or {}).get("fresh"):
        flags.add("nodeb-long-advertisement-stale")
    if slot:
        stops=[(plane.get(k),plane.get(k+"_at")) for k in ("stop","transport_stop","a2_stop")]
        stops+=[(host.get(k),host.get(k+"_at")) for k in ("stop","transport_stop")]
        late=any(value is None or value is True and (type(at) is not int or t-at>=b["ad_ttl_s"]) for value,at in stops)
        if not slot["identity_ok"] or not slot["quota_ok"] or slot["duplicate"]:
            flags.add("nodeb-long-advertised-identity-or-quota-drift")
        if slot["stage"]!="closed" and (not enabled or not slot["admission_ok"] or late):
            flags.add("nodeb-long-admission-outside-grant-or-stop")
        if slot["activity"]=="Busy" and q is not None and not q["long_busy"]:
            flags.add("nodeb-long-worker-outside-live-native-job")
    job=(q or {}).get("long") or {}
    if job.get("status")=="running" and (not slot or slot["state"]!="Claimed"):
        flags.add("a2-running-without-slot-claim")
    if job.get("status")=="running" and plane.get("a2_logs"):
        flags.add("a2-host-logs-over-margin")
    if job.get("status")=="running" and job["starts"]==1 and t-(job["since"] or 0)>A2_PROOF_AGE:
        proof=plane.get("a2_proof") or {}
        if proof.get("global_job_id")!=ticket.job or not -5<=t-(proof.get("at") or 0)<=A2_PROOF_AGE:
            flags.add("a2-owner-proof-stale")
    if ticket is not None and plane.get("a2_stop") is not False and not h.get("long"):
        flags.add("a2-control-stopped")
    for scope,records in (("queue",q or {}),("history",h)):
        if records.get("long_partial"):
            flags.add(scope+"-a2-preserved-partial")
    roles=host.get("roles") or {}
    scratch=roles.get("long_scratch")
    if not scratch:
        if enabled and (roles.get("ep") or {}).get("state")=="running":
            flags.add("nodeb-long-scratch-unobserved")
    elif scratch["directories"]>1 or scratch["unrecognized"]:
        flags.add("nodeb-long-scratch-data-risk")
    elif scratch["directories"] and q is not None and not q["long_busy"]:
        flags.add("nodeb-long-orphan-scratch")
    return flags


def severe(s,b,old):
    if s["mode"]=="warmup":
        return set()
    if s["mode"]=="binding-invalid":
        return {"production-binding-invalid"}
    t=s["at"]
    flags=set()
    n=s.get("native") or {}
    if not n.get("cm") or not n.get("submit"):
        flags.add("replacement-role-identity")
    proof=n.get("schedd") or {}
    age=proof.get("age_s")
    if not proof.get("bound") or type(age) is not int or not -5<=age<=180:
        flags.add("native-schedd-unconfirmed")
    if (s.get("formal") or {}).get("code")!=200:
        flags.add("formal-loopback-unhealthy")
    for name in old["SERVICES"]+old["FORMAL"]:
        if name in SYSROLE.values():
            continue
        observed=(s.get("services") or {}).get(name)
        if not observed or observed.get("oom") or not observed.get("healthy"):
            flags.add("service:"+name)
    pool=s.get("prometheus") or {}
    metrics=pool.get("metrics",{})
    targets=pool.get("targets",{})
    if not 0<=t-metrics.get("sample_seconds",0)<=90 or metrics.get("queue_ok")!=1 or metrics.get("storage_probe_ok")!=1:
        flags.add("prometheus-pool-observation")
    if not pool or any(targets.get(k)!=1 or not 0<=t-pool.get("last_scrape",{}).get(k,0)<=90
                       for k in ("prometheus","pool","alertmanager")):
        flags.add("prometheus-scrape-unconfirmed")
    if metrics.get("guest_free_bytes",10**30)<2*1024**3:
        flags.add("guest-disk-critical")
    if ((b["api"]=="prometheus:api" and targets.get("api")!=1)
        or (b["api"].startswith("http") and (s.get("api") or {}).get("code")!=200)):
        flags.add("production-api-health")
    control_plane=s.get("control") or {}
    open_lease=control_plane.get("operator_until")
    stop=control_plane.get("stop")
    gate=n.get("submit_gate")
    if "submit_gate_config" in n and gate is not None and n["submit_gate_config"] is not gate:
        flags.add("production-renewal-daemon-gate-mismatch")
    if stop is None or gate is None or control_plane.get("transport_stop") is None:
        flags.add("supervisor-or-submit-gate-unobserved")
    if gate is True and (stop is not False or control_plane.get("transport_stop") is not False
                         or type(open_lease) is not int or t>=open_lease):
        flags.add("submit-open-without-active-lease")
    q=n.get("queue")
    h=n.get("history")
    if q is None:
        flags.add("native-queue-unobserved")
    for scope,records in (("queue",q),("history",h)):
        if records is None:
            if scope=="history" and (b["approved_jobs"] or b.get("a2")):
                flags.add("approved-history-unobserved")
            continue
        if records.get("outside") or records.get("duplicate"):
            flags.add(scope+"-outside-approved-or-ambiguous")
        if any(records.get(k) for k in ("wrong_contract","wrong_host","multiple_starts")):
            flags.add(scope+"-identity-or-slot-drift")
        if records.get("failed") or records.get("unexpected_held"):
            flags.add(scope+"-real-job-failed-or-blocked")
        if records.get("delayed"):
            flags.add(scope+"-approved-job-delayed")
    if q is not None and sum(q["busy"].values())>1:
        flags.add("native-running-over-resident-cap")
    adverts=n.get("ads") or {}
    if adverts.get("unknown_production_ads"):
        flags.add("unexpected-production-advertisement")
    sites=adverts.get("sites",{})
    for site,cfg in b["sites"].items():
        host=s.get("host_"+site) or {}
        counts=host.get("roles")
        resources=s.get("mac") if site=="mac" else host.get("resources")
        if not resources or not -5<=t-resources["at"]<=90:
            flags.add(site+"-resources-unobserved")
        else:
            if resources["disk_free"]<min(2*1024**3,resources["disk_total"]*0.01):
                flags.add(site+"-disk-critical")
            if resources.get("memory_pressure_level")==4 or resources.get("memory_available",2**60)<512*1024**2:
                flags.add(site+"-memory-critical")
            if resources.get("cpu_busy_pct",0)>98:
                flags.add(site+"-cpu-saturated")
        slot=sites.get(site)
        enabled=cfg["enabled"] and cfg["route_verified"]
        if slot and (not slot["identity_ok"] or not slot["quota_ok"] or slot["duplicate"]):
            flags.add(site+"-advertised-identity-or-quota-drift")
        if enabled and not (slot or {}).get("fresh"):
            flags.add(site+"-advertisement-stale")
        if not enabled and (slot or {}).get("stage")=="open":
            flags.add(site+"-disabled-site-open")
        if enabled and t>=cfg["lease_end"]:
            flags.add(site+"-site-lease-expired")
        site_stop=host.get("stop")
        if enabled and site_stop is None:
            flags.add(site+"-stop-state-unobserved")
        stops=[(stop,control_plane.get("stop_at")),(site_stop,host.get("stop_at")),
               (control_plane.get("transport_stop"),control_plane.get("transport_stop_at"))]
        if site=="nodeb":
            stops.append((host.get("transport_stop"),host.get("transport_stop_at")))
        stopped_and_still_open=any(value is True and (type(at) is not int or t-at>=b["ad_ttl_s"])
                                   for value,at in stops)
        if slot and slot["stage"]=="open" and (not slot["admission_ok"] or stopped_and_still_open
                                               or any(value is None for value,_ in stops)):
            flags.add(site+"-admission-outside-grant-or-stop")
        if slot and slot["activity"]=="Busy" and (t>=cfg["lease_end"] or not enabled):
            flags.add(site+"-busy-after-site-ownership")
        if not counts:
            if enabled:
                flags.add(site+"-host-role-unobserved")
            continue
        ep=counts.get("ep") or {}
        workers=counts["workers"]
        if enabled and (not ep.get("bound") or not ep.get("quota_ok") or ep.get("state")!="running" or ep.get("oom")):
            flags.add(site+"-host-ep-or-quota-drift")
        if counts.get("extra_eps") or workers["quota_bad"] or workers["running"]>1 or workers["other"]:
            flags.add(site+"-workload-containment")
        if workers["oom"]:
            flags.add(site+"-worker-oom-observed")
        if workers["running"] and (t>=cfg["lease_end"] or not enabled or q is not None and workers["running"]>q["busy"][site]):
            flags.add(site+"-worker-outside-live-native-job")
        scratch=counts.get("scratch")
        if not scratch:
            if enabled and ep.get("state")=="running":
                flags.add(site+"-scratch-unobserved")
        elif scratch["directories"]>b["scratch_limit"] or scratch["unrecognized"]:
            flags.add(site+"-scratch-data-risk")
        elif scratch["directories"] and q is not None and not q["busy"][site] and not workers["running"]:
            flags.add(site+"-orphan-scratch")
    return flags | long_flags(s,b)


def critical(flag):
    return flag in {"replacement-role-identity","unexpected-production-advertisement",
                    "submit-open-without-active-lease","queue-outside-approved-or-ambiguous",
                    "queue-identity-or-slot-drift","production-binding-invalid","history-real-job-failed-or-blocked",
                    "native-running-over-resident-cap","a2-trusted-identity-invalid","a2-control-stopped",
                    "a2-running-without-slot-claim","a2-owner-proof-stale","a2-host-logs-over-margin"} or flag.startswith("production-renewal-") or flag.endswith(
                       ("-worker-outside-live-native-job","-admission-outside-grant-or-stop",
                        "-workload-containment","-advertised-identity-or-quota-drift",
                        "-a2-preserved-partial","-scratch-data-risk","-disk-critical","-busy-after-site-ownership"))


def collect(slot,old,previous):
    try:
        b=read_binding()
        mode="production" if b else "warmup"
        previous_mode=previous.get("mode")
        if b is None and previous_mode in ("production","binding-invalid"):
            mode="binding-invalid"
    except ERR:
        b,mode=None,"binding-invalid"
    record=dict(slot=iso(slot),epoch=slot,source="orca",started=iso(now()),pid=os.getpid(),
                mode=mode,generation=GEN if mode!="warmup" else None,
                approval=b["approval"] if b else None,samples=[])
    previous_checkpoint=None
    if b and "renewal" in b:
        config=b["renewal"]
        token=RENEWAL["anchor_token"](config)
        record["renewal_anchor"]=token
        old_token=previous.get("renewal_anchor")
        if old_token==token or old_token is None and "recovery" not in config:
            previous_checkpoint=previous.get("renewal_checkpoint")
    for index in range(2):
        if index:
            time.sleep(6)
        try:
            snap=sample(b,mode,old)
            renew=b and "renewal" in b
            if renew:
                audit=RENEWAL["observe"](IDENTITY,supervisor_root(b),LIVE_POLICY,b,snap,previous_checkpoint,LAST,protected,decode)
                snap["renewal"]=audit
                end=audit["effective"]["lease_end"]
                effective=dict(b,sites={site:dict(bound,lease_end=end) for site,bound in b["sites"].items()})
                for lease in snap["site_leases"].values():
                    lease.update(lease_end=end,remaining_s=end-snap["at"])
                seen=severe(snap,effective,old) | set(audit["flags"])
            else:
                seen=severe(snap,b,old)
        except ERR:
            snap=dict(mode=mode,at=now(),generation=GEN if b else None)
            seen={"sampler-failed"} if mode!="warmup" else set()
        snap["flags"]=sorted(seen)
        record["samples"].append(snap)
        if not seen and not (snap.get("renewal") or {}).get("verified"):
            break
    samples=record["samples"]
    if b and "renewal" in b:
        proposed=[(s.get("renewal") or {}).get("verified") for s in samples]
        if len(proposed)==2 and proposed[0] is not None and proposed[0]==proposed[1]:
            record["renewal_checkpoint"]=proposed[0]
        elif previous_checkpoint is not None:
            record["renewal_checkpoint"]=previous_checkpoint
    confirmed=set(samples[0]["flags"])&set(samples[1]["flags"]) if len(samples)==2 else set()
    previous_snapshots=previous.get("samples",[])
    before=previous_snapshots[-1] if previous_snapshots else {}
    if b and previous.get("generation")==GEN and previous.get("epoch")==slot-INTERVAL:
        old_slots=((before.get("native") or {}).get("ads") or {}).get("sites",{})
        new_slots=[((s.get("native") or {}).get("ads") or {}).get("sites",{}) for s in samples]
        for site in SITES:
            old_site=old_slots.get(site,{})
            both=[x.get(site,{}) for x in new_slots]
            if (len(both)==2 and old_site.get("identity_ok") and type(old_site.get("sequence")) is int
                and all(v.get("identity_ok") and v.get("started")==old_site.get("started")
                        and type(v.get("sequence")) is int and v["sequence"]<=old_site["sequence"] for v in both)):
                confirmed.add(site+"-sequence-stalled")
    previous_epoch=previous.get("epoch")
    record["gap_slots"]=max(0,(slot-previous_epoch)//INTERVAL-1) if type(previous_epoch) is int else 0
    record["confirmed"]=sorted(confirmed)
    record["finished"]=iso(now())
    record["recovered"]=sorted(set(previous.get("active_alerts",[]))-confirmed)
    old_confirmed=set(previous.get("confirmed",[]))
    adjacent=previous.get("epoch")==slot-INTERVAL and previous.get("generation")==record["generation"]
    warrants={f for f in confirmed if critical(f) or adjacent and f in old_confirmed}
    live_alerts=warrants | (set(previous.get("active_alerts",[])) & confirmed)
    record["active_alerts"]=sorted(live_alerts)
    record["new"]=sorted(live_alerts-set(previous.get("active_alerts",[])))
    record["wake"]=bool(record["new"]) and mode!="warmup"
    return record


def tick(epoch):
    if epoch<START:
        return None
    if epoch>=LAST+60:
        return "expired"
    slot=epoch-epoch%INTERVAL
    return slot if epoch-slot<GRACE else None


def precheck_command():
    return "/usr/bin/python3 -IBS '"+str(HERE/"watch.py")+"'"


def shutdown(old):
    r=old["own_record"]("show",AUTO)
    require(r["id"]==AUTO and r["precheck"]["command"]==precheck_command()
            and r["bot"]["chat"]["sessionId"]==CHAT and r["bot"]["resultsTo"]=="chat")
    if r["enabled"]:
        old["own_record"]("edit",AUTO,"--disabled")
    return old["own_record"]("show",AUTO)["enabled"] is False


def a2_memory(supervisor):
    """NODEB free memory as the supervisor last read it, only while the named A2 job runs."""
    run=decode(protected(supervisor/"a2-bound.json"))["ticket"]["run"]
    seen=decode(protected(supervisor/"a2"/COEXIST["RUN"].fullmatch(run)[0]/"host-memory.json"))
    require(seen["run_id"]==run and seen["level"] in ("ok","warn","low","unread") and -5<=now()-seen["at"]<=180
            and type(seen["since"]) is int)
    return dict(level=seen["level"],since=seen["since"],mem_available=numeric_or_none(seen["mem_available"]),at=seen["at"])


def memory_alert(old):
    """Runs with every two-minute precheck and reads one Mac file: no SSH, no queue call, no sample slot.
    It is separate from the sampling rules: it adds no flag and no field to a sample, and its failure leaves them running."""
    seen=maybe(a2_memory,SUPERVISOR.with_name("supervisor-retry-02"))
    if not seen or seen["level"] not in ("warn","low"):
        return False
    lasting=seen["level"]=="low" and now()-seen["since"]>=120
    last=maybe(old["read"],"memory-alert.json") or {}
    if (last.get("level"),last.get("lasting"))==(seen["level"],lasting) and now()-(numeric_or_none(last.get("at")) or 0)<INTERVAL:
        return False
    old["save"]("memory-alert.json",dict(seen,lasting=lasting,at=now(),meaning="nodeb-below-45GiB" if seen["level"]=="warn"
        else "nodeb-still-below-40GiB-after-short-work-stopped" if lasting else "nodeb-below-40GiB-stop-short-work-first"))
    return True


def schedule(old):
    wake=maybe(memory_alert,old) is True
    slot=tick(now())
    if slot is None:
        return 0 if wake else 1
    if slot!="expired":
        name="sample-"+str((slot-START)//INTERVAL).zfill(2)+".json"
        if not os.path.lexists(LEDGER/name):
            previous=maybe(lambda: decode(protected(LEDGER/"latest.json"))) or {}
            record=collect(slot,old,previous)
            old["save"](name,record)
            old["save"]("latest.json",record)
            wake=record["wake"]
            if wake:
                old["save"]("alert.json",dict(slot=iso(slot),file=name,new=record["new"]))
    if slot in (LAST,"expired"):
        previous=maybe(old["read"],"shutdown.json") or {}
        notified=previous.get("fault_reported") is True
        done=maybe(shutdown,old) is True
        present=(LEDGER/"sample-66.json").is_file()
        if not (done and present):
            time.sleep(6)
            if not done:
                done=maybe(shutdown,old) is True
            present=(LEDGER/"sample-66.json").is_file()
        alert=not (done and present) and not notified
        old["save"]("shutdown.json",dict(at=iso(now()),disabled=done,auto=AUTO,last_at=iso(LAST),
                                        last_recorded=present,fault_reported=alert or notified))
        wake |= alert
    return 0 if wake else 1


def cli():
    if len(sys.argv) in (2,3) and sys.argv[1]=="--validate-binding":
        if len(sys.argv)==3:
            binding(decode(protected(Path(sys.argv[2]))))
        else:
            b=read_binding()
            require(b is not None and not b["a2_fault"])
        print(json.dumps(dict(schema="@@NAMESPACE@@.watch-binding/1",generation=GEN,syntax_valid=True,production_probed=False)))
        return 0
    if sys.argv[1:]==["--precheck-command"]:
        print(precheck_command())
        return 0
    one_off=len(sys.argv)==4 and sys.argv[1] in ("--readback-once","--readback-after-stop")
    require(one_off or not sys.argv[1:])
    old=legacy()
    fd=os.open(LEDGER/".lock",os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"a") as lock:
        st=os.fstat(lock.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return 1
        if one_off:
            b=binding(decode(protected(Path(sys.argv[2]))))
            dest=Path(sys.argv[3])
            require(dest.is_absolute() and dest.parent.resolve(strict=True)==HERE and dest.name.endswith(".json"))
            start=now()
            admitted=control(b)
            expect_open=sys.argv[1]=="--readback-once"
            require(start<LAST and admitted)
            if expect_open:
                require(admitted["stop"] is False and admitted["transport_stop"] is False
                        and type(admitted["operator_until"]) is int and start<admitted["operator_until"])
            else:
                require(admitted["stop"] is True)
            observations=[]
            for i in range(2):
                if i:
                    time.sleep(6)
                x=sample(b,"production",old)
                x["flags"]=sorted(severe(x,b,old))
                observations.append(x)
            proof=all((x.get("native") or {}).get("submit_gate") is True for x in observations)
            result=dict(schema="@@NAMESPACE@@.watch-activation-readback/1",generation=GEN,approval=b["approval"],
                        started_at=start,finished_at=now(),supervisor_stop_at_start=admitted["stop"],
                        submit_open_cross_checked=proof,
                        samples=observations,confirmed=sorted(set(observations[0]["flags"])&set(observations[1]["flags"])))
            with dest.open("x",encoding="utf-8") as f:
                json.dump(result,f,sort_keys=True,separators=(",",":"),allow_nan=False)
                f.write("\n")
            return 0 if proof or not expect_open else 2
        return schedule(old)


if __name__=="__main__":
    os.umask(0o077)
    try:
        sys.exit(cli())
    except ERR:
        # An unbound or broken sampler cannot assert production trouble.
        print("resident watch check failed",file=sys.stderr)
        sys.exit(1)

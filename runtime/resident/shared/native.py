"""Fixed submit-side verbs for the resident schedd, run via python3 -IBS -c."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import time

GEN = "@@GENERATION@@"
CHANGE = "@@MSG_CHANGE@@"
OWNER = "submituser"
USER = OWNER + "@compute.internal"
SCHEDD = "submit@submit"
HOME = Path("/home/submituser")
CONFIG = "/etc/condor/condor_config"
OPEN = b'@@NAMESPACE_UPPER@@_ProductionAdmission = TRUE\nSUBMIT_REQUIREMENT_NAMES = ProductionRetry, Capacity\n@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@ = TRUE\nSUBMIT_REQUIREMENT_ProductionRetry = (($(@@NAMESPACE_UPPER@@_ProductionAdmission)) && (JobUniverse =?= 5) && (Owner =?= "submituser") && (User =?= "submituser@compute.internal") && (Cmd =?= "/usr/bin/false") && (TransferExecutable =?= False) && (ShouldTransferFiles =?= "YES") && (RequestCpus =?= 1) && (RequestGpus =?= 0) && (((CIWorkload =?= "@@LOCAL_TEMPLATE@@") && (CIRunId =?= "@@LOCAL_PRIOR_RUN@@") && (@@NAMESPACE_UPPER@@Generation =?= "@@GENERATION@@") && (@@NAMESPACE_UPPER@@BusinessKey =?= "@@JOB_MAC_KEY@@") && (@@NAMESPACE_UPPER@@PriorGlobalJobId =?= "@@LOCAL_PRIOR_JOB_ID@@") && (RequestMemory =?= 384) && (RequestDisk =?= 131072)) || ((CIWorkload =?= "@@REMOTE_TEMPLATE@@") && (CIRunId =?= "@@REMOTE_PRIOR_RUN@@") && (@@NAMESPACE_UPPER@@Generation =?= "@@GENERATION@@") && (@@NAMESPACE_UPPER@@BusinessKey =?= "@@JOB_NODEB_KEY@@") && (@@NAMESPACE_UPPER@@PriorGlobalJobId =?= "@@REMOTE_PRIOR_JOB_ID@@") && (RequestMemory =?= 256) && (RequestDisk =?= 32768)))) || (($(@@NAMESPACE_UPPER@@_ProductionAdmission)) && ($(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)) && (((CIWorkload =?= "@@CHECKPOINT_PROFILE@@") && (CIRunId =?= "@@CHECKPOINT_RUN_ID@@") && (@@NAMESPACE_UPPER@@Generation =?= "@@GENERATION@@") && (@@NAMESPACE_UPPER@@BusinessKey =?= "@@CHECKPOINT_KEY@@") && (@@NAMESPACE_UPPER@@ContractSHA256 =?= "@@CHECKPOINT_CONTRACT@@") && (RequestCpus =?= 1) && (RequestMemory =?= 128) && (RequestDisk =?= 65536) && (RequestGpus =?= 0) && (Cmd =?= "/usr/bin/false") && (Owner =?= "submituser") && (User =?= "submituser@compute.internal") && (@@NAMESPACE_UPPER@@PriorGlobalJobId =?= "@@CHECKPOINT_PRIOR_JOB_ID@@") && (JobUniverse =?= 5)) && (TransferExecutable =?= FALSE) && (ShouldTransferFiles =?= "YES")))\nSUBMIT_REQUIREMENT_ProductionRetry_REASON = "Protected resident retry closed or exact second-attempt ticket differs."\n'
RETRY_RULE = '(($(@@NAMESPACE_UPPER@@_ProductionAdmission)) && (JobUniverse =?= 5) && (Owner =?= "submituser") && (User =?= "submituser@compute.internal") && (Cmd =?= "/usr/bin/false") && (TransferExecutable =?= False) && (ShouldTransferFiles =?= "YES") && (RequestCpus =?= 1) && (RequestGpus =?= 0) && (((CIWorkload =?= "@@LOCAL_TEMPLATE@@") && (CIRunId =?= "@@LOCAL_PRIOR_RUN@@") && (@@NAMESPACE_UPPER@@Generation =?= "@@GENERATION@@") && (@@NAMESPACE_UPPER@@BusinessKey =?= "@@JOB_MAC_KEY@@") && (@@NAMESPACE_UPPER@@PriorGlobalJobId =?= "@@LOCAL_PRIOR_JOB_ID@@") && (RequestMemory =?= 384) && (RequestDisk =?= 131072)) || ((CIWorkload =?= "@@REMOTE_TEMPLATE@@") && (CIRunId =?= "@@REMOTE_PRIOR_RUN@@") && (@@NAMESPACE_UPPER@@Generation =?= "@@GENERATION@@") && (@@NAMESPACE_UPPER@@BusinessKey =?= "@@JOB_NODEB_KEY@@") && (@@NAMESPACE_UPPER@@PriorGlobalJobId =?= "@@REMOTE_PRIOR_JOB_ID@@") && (RequestMemory =?= 256) && (RequestDisk =?= 32768)))) || (($(@@NAMESPACE_UPPER@@_ProductionAdmission)) && ($(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)) && (((CIWorkload =?= "@@CHECKPOINT_PROFILE@@") && (CIRunId =?= "@@CHECKPOINT_RUN_ID@@") && (@@NAMESPACE_UPPER@@Generation =?= "@@GENERATION@@") && (@@NAMESPACE_UPPER@@BusinessKey =?= "@@CHECKPOINT_KEY@@") && (@@NAMESPACE_UPPER@@ContractSHA256 =?= "@@CHECKPOINT_CONTRACT@@") && (RequestCpus =?= 1) && (RequestMemory =?= 128) && (RequestDisk =?= 65536) && (RequestGpus =?= 0) && (Cmd =?= "/usr/bin/false") && (Owner =?= "submituser") && (User =?= "submituser@compute.internal") && (@@NAMESPACE_UPPER@@PriorGlobalJobId =?= "@@CHECKPOINT_PRIOR_JOB_ID@@") && (JobUniverse =?= 5)) && (TransferExecutable =?= FALSE) && (ShouldTransferFiles =?= "YES")))'
CHECKPOINT = '@@CHECKPOINT_PROFILE@@'
CHECKPOINT_CONTRACT = '@@CHECKPOINT_CONTRACT@@'
CHECKPOINT_ORIGINAL = {'old': '@@CHECKPOINT_PRIOR_RUN_ID@@', 'run': '@@CHECKPOINT_RUN_ID@@', 'prior_job': '7.0', 'prior_gid': '@@CHECKPOINT_PRIOR_JOB_ID@@', 'prior_slot': 'slot1@@@LOCAL_MACHINE@@', 'contract': '@@CHECKPOINT_PRIOR_CONTRACT@@', 'business_key': '@@CHECKPOINT_KEY@@', 'original': {'intent.json': '@@CHECKPOINT_INTENT_SHA@@', 'native.json': '@@CHECKPOINT_NATIVE_SHA@@', 'terminal.json': '@@CHECKPOINT_TERMINAL_SHA@@'}}
CHECKPOINT_KEY = '@@CHECKPOINT_KEY@@'
CHECKPOINT_RESULT = {'schema': 1, 'profile': '@@CHECKPOINT_PROFILE@@', 'ticket_run_id': '@@CHECKPOINT_RUN_ID@@', 'source_run_id': '@@CHECKPOINT_SOURCE_RUN_ID@@', 'node': 'implement', 'attempt': 2, 'generation': 8, 'archive_id': '@@CHECKPOINT_ARCHIVE_ID@@', 'expected_bytes': 30266127, 'expected_sha256': '@@CHECKPOINT_ARCHIVE_SHA@@', 'source_chunks': 8, 'status': 'verified', 'actual_bytes': 30266127, 'actual_sha256': '@@CHECKPOINT_ARCHIVE_SHA@@'}
PRIOR = {'mac': {'old': '@@LOCAL_PRIOR_OLD_RUN@@', 'run': '@@LOCAL_PRIOR_RUN@@', 'template': '@@LOCAL_TEMPLATE@@', 'prior_job': '1.0', 'prior_gid': '@@LOCAL_PRIOR_JOB_ID@@', 'prior_slot': 'slot1_1@@@LOCAL_MACHINE@@', 'disk': 131072, 'memory': 384, 'input_sha': '@@JOB_MAC_INPUT_SHA@@', 'submit_sha': '@@JOB_MAC_OLD_SUBMIT_SHA@@', 'original': {'intent.json': '@@JOB_MAC_INTENT_SHA@@', 'native.json': '@@JOB_MAC_NATIVE_SHA@@', 'terminal.json': '@@JOB_MAC_TERMINAL_SHA@@'}, 'business_key': '@@JOB_MAC_KEY@@'}, 'nodeb': {'old': '@@REMOTE_PRIOR_OLD_RUN@@', 'run': '@@REMOTE_PRIOR_RUN@@', 'template': '@@REMOTE_TEMPLATE@@', 'prior_job': '2.0', 'prior_gid': '@@REMOTE_PRIOR_JOB_ID@@', 'prior_slot': 'slot1@@@REMOTE_MACHINE@@', 'disk': 32768, 'memory': 256, 'input_sha': '@@JOB_NODEB_INPUT_SHA@@', 'submit_sha': '@@JOB_NODEB_OLD_SUBMIT_SHA@@', 'original': {'intent.json': '@@JOB_NODEB_INTENT_SHA@@', 'native.json': '@@JOB_NODEB_NATIVE_SHA@@', 'terminal.json': '@@JOB_NODEB_TERMINAL_SHA@@'}, 'business_key': '@@JOB_NODEB_KEY@@'}}
VERBS = ("submit", "status", "cancel", "fetch", "health")
FIELDS = ("ClusterId ProcId GlobalJobId Owner User CIWorkload CIRunId @@NAMESPACE_UPPER@@Generation JobStatus "
          "NumJobStarts HoldReasonCode JobUniverse Cmd RequestCpus RequestMemory RequestDisk "
          "RequestGpus Iwd RemoteHost LastRemoteHost ExitCode ExitBySignal QDate CompletionDate @@NAMESPACE_UPPER@@BusinessKey @@NAMESPACE_UPPER@@PriorGlobalJobId @@NAMESPACE_UPPER@@ContractSHA256").replace(" ", ",")
SPECS = {
    "@@LOCAL_TEMPLATE@@": dict(
        site="mac", run_id="@@LOCAL_PRIOR_RUN@@", directory="@@NAMESPACE@@-stock",
        slot="slot1@@@LOCAL_MACHINE@@", subject="stock-ep-mac@compute.internal", memory=384, disk=131072,
        submit="@@JOB_MAC_SUBMIT_SHA@@",
        marker="@@JOB_MAC_INPUT_SHA@@", limit=65536),
    "@@REMOTE_TEMPLATE@@": dict(
        site="nodeb", run_id="@@REMOTE_PRIOR_RUN@@", directory="@@NAMESPACE@@-publication",
        slot="slot1@@@REMOTE_MACHINE@@", subject="@@REMOTE_EP_IDENTITY@@@compute.internal", memory=256, disk=32768,
        submit="@@JOB_NODEB_SUBMIT_SHA@@",
        marker="@@JOB_NODEB_INPUT_SHA@@", limit=16384),
    '@@CHECKPOINT_PROFILE@@': {'site': 'mac', 'run_id': '@@CHECKPOINT_RUN_ID@@', 'directory': '@@NAMESPACE@@-@@DEV_WORKLOAD_PREFIX@@', 'slot': 'slot1@@@LOCAL_MACHINE@@', 'subject': 'stock-ep-mac@compute.internal', 'memory': 128, 'disk': 65536, 'submit': '@@JOB_PROBE_SUBMIT_SHA@@', 'marker': '@@JOB_PROBE_INPUT_SHA@@', 'limit': 4096},
}

class Refused(ValueError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    pairs = list(pairs)
    obj = dict(pairs)
    need(len(pairs) == len(obj), "duplicate-field")
    return obj

def bad(_):
    raise Refused("bad-number")

def decode(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=bad)

def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

def profile(name):
    need(type(name) is str and name in SPECS, "profile")
    s = dict(SPECS[name], template=name)
    if name == CHECKPOINT:
        s["business_key"] = CHECKPOINT_KEY
        s["original"] = CHECKPOINT_ORIGINAL
        s["result_name"] = "checkpoint-verification.json"
    else:
        s["original"] = PRIOR[s["site"]]
        s["business_key"] = s["original"]["business_key"]
    s["iwd"] = str(HOME / s["directory"] / s["run_id"])
    return s

def key(s):
    return dict(generation=GEN, site=s["site"], template=s["template"], run_id=s["run_id"])

def verify_job(s, row):
    cid = row["clusterid"]
    need(type(cid) is int and 0 < cid <= 2147483647
         and re.fullmatch(r"submit@submit#" + str(cid) + r"\.0#[1-9][0-9]{0,12}", row["globaljobid"]),
         "native-id")
    expected = {"procid": 0, "owner": OWNER, "user": USER, "ciworkload": s["template"], "cirunid": s["run_id"], "@@NAMESPACE@@generation": GEN, "cmd": "/usr/bin/false", "jobuniverse": 5, "iwd": s["iwd"], "requestcpus": 1, "requestmemory": s["memory"], "requestdisk": s["disk"], "requestgpus": 0}
    if s["template"] == CHECKPOINT:
        prior = s["original"]
        if s["run_id"] == prior["old"]:
            expected.update({"@@NAMESPACE@@businesskey": CHECKPOINT_KEY, "@@NAMESPACE@@contractsha256": prior["contract"]})
            need(not row.get("@@NAMESPACE@@priorglobaljobid"), "job-contract")
        else:
            expected.update({"@@NAMESPACE@@businesskey": CHECKPOINT_KEY, "@@NAMESPACE@@contractsha256": CHECKPOINT_CONTRACT, "@@NAMESPACE@@priorglobaljobid": prior["prior_gid"]})
    elif "business_key" in s:
        expected.update({"@@NAMESPACE@@businesskey": s["business_key"], "@@NAMESPACE@@priorglobaljobid": s["original"]["prior_gid"]})
    need(all(type(row.get(k)) is type(v) and row[k] == v for k,v in expected.items()), "job-contract")
    need(type(row["jobstatus"]) is int and row["jobstatus"] in range(1,8)
         and type(row["numjobstarts"]) is int and row["numjobstarts"] >= 0, "job-state")
    return dict(key(s), cluster=cid, proc=0, global_job_id=row["globaljobid"])

def pending(row):
    return (row["numjobstarts"] == 0 and not row.get("remotehost") and not row.get("lastremotehost")
            and (row["jobstatus"] == 1 or row["jobstatus"] == 5 and row.get("holdreasoncode") == 15))

def terminal(s, row, identity):
    need(verify_job(s, row)==identity, "completed-identity-changed")
    need(row["jobstatus"] == 4 and row["numjobstarts"] == 1 and row.get("exitbysignal") is False
         and type(row.get("exitcode")) is int and (row["exitcode"] == 0 or s["site"]=="nodeb" and row["exitcode"]==65)
         and row.get("lastremotehost") == s["slot"] and row.get("remotehost",s["slot"]) == s["slot"],
         "not-a-retrievable-terminal")

def constraint(s, cancel=None):
    # Values come only from fixed profiles and a revalidated native identity.
    fields = {"CIRunId": s["run_id"], "@@NAMESPACE_UPPER@@Generation": GEN}
    if cancel is not None:
        need(pending(cancel), "not-pending")
        g = verify_job(s, cancel)
        fields.update(Owner=OWNER, User=USER, CIWorkload=s["template"], ClusterId=g["cluster"],
                      ProcId=0, GlobalJobId=g["global_job_id"], NumJobStarts=0, JobStatus=cancel["jobstatus"])
        if s["template"] == CHECKPOINT:
            fields.update({"@@NAMESPACE_UPPER@@BusinessKey": CHECKPOINT_KEY, "@@NAMESPACE_UPPER@@ContractSHA256": CHECKPOINT_CONTRACT, "@@NAMESPACE_UPPER@@PriorGlobalJobId": s["original"]["prior_gid"]})
        if cancel["jobstatus"] == 5:
            fields["HoldReasonCode"] = 15
    if cancel is None and "business_key" in s:
        run = json.dumps(s["run_id"])
        key_value = json.dumps(s["business_key"])
        found = f'((CIRunId =?= {run}) || (@@NAMESPACE_UPPER@@BusinessKey =?= {key_value})) && (@@NAMESPACE_UPPER@@Generation =?= {json.dumps(GEN)})'
        if s["template"] == CHECKPOINT:
            found += f' && (GlobalJobId =!= {json.dumps(s["original"]["prior_gid"])})'
        return found
    parts = ["(%s =?= %s)" % (k,json.dumps(v)) for k,v in fields.items()]
    if cancel is not None:
        for name in ("RemoteHost","LastRemoteHost"):
            parts.append(f'(({name} =?= UNDEFINED) || ({name} =?= ""))')
    return " && ".join(parts)

def checked_file(p, limit, uid=None, mode=None):
    need(p.is_absolute() and p.resolve(strict=True) == p, "path")
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= limit
             and (uid is None or st.st_uid == uid) and (mode is None or stat.S_IMODE(st.st_mode) == mode)
             and not st.st_mode & 0o7022, "file-boundary")
        data = stream.read(limit+1)
        after = os.fstat(stream.fileno())
        need(len(data) == st.st_size == after.st_size and st.st_mtime_ns == after.st_mtime_ns
             and os.path.samestat(st,p.lstat()), "file-changed")
        return data

def directory(p, uid):
    st = p.lstat()
    need(p.resolve(strict=True) == p and stat.S_ISDIR(st.st_mode) and st.st_uid == uid
         and stat.S_IMODE(st.st_mode) == 0o700, "directory")

def syncdir(p):
    fd = os.open(p, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def keep(p, data):
    with os.fdopen(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o400),"wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    syncdir(p.parent)
    need(checked_file(p, len(data), os.geteuid(), 0o400) == data, "journal-readback")

def bounded(argv, env, timeout, cap, payload=None, cwd=None):
    start = time.monotonic()
    child = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE if payload else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
    out = bytearray()
    try:
        if payload:
            need(len(payload) <= 4096, "input-limit")
            child.stdin.write(payload)
            child.stdin.close()
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while True:
                left = start + timeout - time.monotonic()
                need(left > 0 and selector.select(left), "timeout")
                block = os.read(child.stdout.fileno(), 8192)
                if not block:
                    break
                out.extend(block)
                need(len(out) <= cap, "output-limit")
        rc = child.wait(timeout=max(0.01, start + timeout - time.monotonic()))
        need(rc == 0, "native-exit-%d" % rc)
        return bytes(out)
    finally:
        child.stdout.close()
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=.3)
            except subprocess.TimeoutExpired:
                pass

def native(tool, *args, cwd=None):
    need(tool in ("condor_q","condor_history","condor_submit","condor_rm","condor_config_val"), "verb")
    env = dict(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C", USER=OWNER, LOGNAME=OWNER,
               HOME=str(HOME), CONDOR_CONFIG=CONFIG)
    return bounded(["/usr/bin/"+tool,*args],env,8,131072,cwd=cwd)

def lookup(s):
    expr = constraint(s)
    def rows(tool, *args):
        b = native(tool, *args, "-constraint", expr, "-limit", "2", "-json", "-attributes", FIELDS)
        result = [] if b == b"" else decode(b)
        need(type(result) is list and len(result) <= 1, "ambiguous-job")
        return [unique([(k.lower(),v) for k,v in row.items()]) for row in result]
    q = rows("condor_q","-allusers","-nobatch")
    h = rows("condor_history")
    need(len(h)+len(q) <= 1, "ambiguous-native-transition")
    if not q and not h:
        return None
    row = (q or h)[0]
    verify_job(s,row)
    return dict(source="queue" if q else "history", row=row)

def prior_terminal(s):
    prior = s["original"]
    old = dict(s, run_id=prior["old"], iwd=str(HOME / s["directory"] / prior["old"]))
    old.pop("business_key")
    observed = lookup(old)
    need(observed is not None and observed["source"]=="history", "first-attempt-not-terminal")
    row = observed["row"]
    identity = verify_job(old,row)
    need(identity["global_job_id"]==prior["prior_gid"]
         and str(identity["cluster"])+".0"==prior["prior_job"]
         and row["jobstatus"]==4 and row["numjobstarts"]==1
         and row.get("exitbysignal") is False and row.get("exitcode")==1
         and row.get("lastremotehost")==prior["prior_slot"],"first-attempt-history-drift")
    return identity


def empty():
    return native("condor_q","-allusers","-nobatch","-limit","1","-autoformat:t","ClusterId","ProcId") == b""

def check_dir(s):
    p = Path(s["iwd"])
    for d in (p.parent,p):
        directory(d,1000)
    for name,h in (("job.sub",s["submit"]),("request.txt",s["marker"])):
        need(sha(checked_file(p/name,4096,1000,0o400)) == h, "changed-input")
    return p

def stage(s, request):
    p = Path(s["iwd"])
    p.parent.mkdir(mode=0o700, exist_ok=True)
    directory(p.parent,1000)
    p.mkdir(mode=0o700)
    syncdir(p.parent)
    for i, (name,h) in enumerate((("job.sub",s["submit"]),("request.txt",s["marker"]))):
        data = request["files"][i].encode("ascii")
        need(sha(data) == h, "template")
        keep(p/name,data)
    check_dir(s)
    native("condor_submit","-dump","review.ads","job.sub",cwd=p)
    dump = checked_file(p/"review.ads",131072,1000)
    need(re.search(rb"(?mi)^\s*JobStatus\s*=\s*5\s*$",dump) and
         re.search(rb"(?mi)^\s*HoldReasonCode\s*=\s*15\s*$",dump),"explicit-hold")
    return sha(dump)

def where(request, new=False):
    need(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and os.getuid()==os.geteuid()==os.getgid()==os.getegid()==1000 and os.uname().nodename=="submit",
         "wrong-submit-context")
    import pwd
    need(pwd.getpwuid(1000).pw_name == OWNER and pwd.getpwuid(1000).pw_dir == str(HOME), "submit-identity")
    need(HOME.resolve(strict=True)==HOME and HOME.stat().st_uid==1000, "jobs-home")
    def cfg(name):
        return native("condor_config_val",name).decode("ascii").strip()
    need(cfg("UID_DOMAIN")=="compute.internal" and cfg("SCHEDD_NAME")=="submit", "local-identity")
    path = Path(cfg("SCHEDD_ADDRESS_FILE"))
    need(path.name==".schedd_address" and any(p in path.parents for p in (Path("/var/lib/condor"), Path("/var/log/condor"))),
         "address-path")
    data = checked_file(path,4096)
    need(sha(data) == request["schedd_address_sha256"], "schedd-changed")
    addr = data.splitlines()[0].decode("ascii").strip()
    need(re.fullmatch(r"<@@POOL_SUBMIT_REGEX@@:19619(?:\?[^<>\s]{1,2048})?>",addr), "schedd-address")
    if new:
        gate = Path("/run/@@NAMESPACE@@-admission/gate.conf")
        need(checked_file(gate,4096)==OPEN and os.statvfs(gate).f_flag & os.ST_RDONLY,"admission-closed")
        live = native("condor_config_val","-schedd","-address",addr,"@@NAMESPACE_UPPER@@_ProductionAdmission",
                      "SUBMIT_REQUIREMENT_NAMES","SUBMIT_REQUIREMENT_ProductionRetry","@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@").decode("ascii").splitlines()
        tight = lambda string: re.sub(r"\s+","",string)
        expected_rule = RETRY_RULE.replace("$(@@NAMESPACE_UPPER@@_ProductionAdmission)", "TRUE").replace("$(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)", "TRUE")
        need(len(live)==4 and live[0].upper()=="TRUE" and tight(live[1])=="ProductionRetry,Capacity"
             and tight(live[2])==tight(expected_rule) and live[3].upper()=="TRUE",
             "native-retry-admission-not-effective")
        need(time.time() < request["deadline"] and addr==request["address"], "fresh-binding")
    return addr

def perform(req):
    if req["action"].startswith("eval-"):
        return perform_eval(req)
    if req["action"].startswith("a2-"):
        return perform_a2(req)
    s = profile(req["profile"])
    need(req["scope"]==key(s), "different-order")
    action = req["action"]
    addr = where(req,action in ("stage","send","health"))
    if action=="lookup":
        return dict(observation=lookup(s))
    if action=="health":
        prior = prior_terminal(s)
        return dict(schedd=SCHEDD,address=addr,queue_empty=short_empty(req),uid=1000,prior=prior)
    if action=="stage":
        need(short_empty(req) and lookup(s) is None, "occupied")
        return dict(dump_sha256=stage(s,req))
    if action=="send":
        p = check_dir(s)
        need(sha(checked_file(p/"review.ads",131072,1000))==req["dump_sha256"],"dump-changed")
        need(short_empty(req) and lookup(s) is None, "occupied")
        prior_terminal(s)
        where(req, True)
        response = native("condor_submit","-single-cluster","-maxjobs","1","-terse","job.sub",cwd=p)
        terse = response.decode("ascii").strip()
        match = re.fullmatch(r"([1-9][0-9]{0,9}\.0)(?:\s*-\s*\1)?",terse)
        need(match, "unknown-submit-response")
        return dict(job=match[1], receipt_sha256=sha(response))
    if action=="cancel":
        current = lookup(s)
        need(current and current["source"]=="queue" and verify_job(s,current["row"])==req["identity"]
             and pending(current["row"]), "cancel-precondition")
        response = native("condor_rm","-constraint",constraint(s,current["row"]))
        return dict(receipt_sha256=sha(response))
    if action=="fetch":
        done = lookup(s)
        need(done and done["source"]=="history" and verify_job(s,done["row"])==req["identity"], "result-binding")
        terminal(s,done["row"],req["identity"])
        data = checked_file(check_dir(s)/s.get("result_name", "result.json"),s["limit"],1000)
        return dict(result=base64.b64encode(data).decode("ascii"),size=len(data),sha256=sha(data))
    raise Refused("verb")

"""Inlined by assemble.py into the pinned resident native.py RPC program."""
_A2 = "@@LONG_WORKLOAD@@"
_A2_RUN = re.compile(_A2 + r"-[0-9]{8}T[0-9]{6}Z")
_A2_SLOT = "slot2@@@REMOTE_MACHINE@@"
_A2_FIELDS = FIELDS + ",JobPrio,AllowedExecuteDuration"   # FIELDS already has @@NAMESPACE_UPPER@@ContractSHA256
_A2_MARKER = (_A2 + "\n").encode("ascii")
_A2_MATCH = '"slot2@@@REMOTE_MACHINE@@"'
# The schedd's own resident value: only a gate with an A2 branch writes this key, and a gate without it leaves this in force.
_CAPACITY = "(RequestCpus == 1) && (RequestMemory > 0) && (RequestMemory <= 384) && (RequestDisk > 0) && (RequestDisk <= 131072)"


def a2_pins(req):
    a = req["a2"]
    need(set(a) == {"run", "contract_sha256", "priority"} and _A2_RUN.fullmatch(a["run"])
         and re.fullmatch("[0-9a-f]{64}", a["contract_sha256"]) and type(a["priority"]) is int,
         "long-order")
    return a


def a2_signature(pins):
    return {"ciworkload": _A2, "cirunid": pins["run"], "@@NAMESPACE@@generation": GEN, "@@NAMESPACE@@contractsha256": pins["contract_sha256"], "jobprio": pins["priority"], "procid": 0, "owner": OWNER, "user": USER, "jobuniverse": 5, "cmd": "/usr/bin/false", "requestcpus": 4, "requestmemory": 16384, "requestdisk": 16777216, "requestgpus": 0, "allowedexecuteduration": 22680}


def a2_exact(row, pins):
    need(isinstance(row, dict), "long-row")
    for field, value in a2_signature(pins).items():
        need(type(row.get(field)) is type(value) and row[field] == value, "long-scope-drift")
    a2_dir = HOME / "@@NAMESPACE@@-a2" / pins["run"]
    need(row.get("iwd") == str(a2_dir) and type(row.get("clusterid")) is int
         and re.fullmatch(r"submit@submit#" + str(row["clusterid"]) + r"\.0#[1-9][0-9]*", row["globaljobid"]),
         "long-native-id")
    return a2_dir


def a2_lookup(pins):
    expr = "(CIRunId =?= " + json.dumps(pins["run"]) + ")"
    res = []
    for name, args, source in (("condor_q", ("-allusers", "-nobatch"), "queue"),
                               ("condor_history", (), "history")):
        raw = native(name, *args, "-constraint", expr, "-limit", "2", "-json", "-attributes", _A2_FIELDS)
        rows = decode(raw) if raw.strip() else []
        need(type(rows) is list and len(rows) <= 1, "duplicate-long-row")
        for row in rows:
            row = unique((key.lower(), value) for key, value in row.items())
            a2_exact(row, pins)
            res.append({"source": source, "row": row})
    need(len(res) <= 1, "ambiguous-long-row")
    return res[0] if res else None


def a2_template(pins):
    # result.json is the returned STDOUT, as in the live short forms. The worker's scratch holds no file of that name to list.
    return ("universe = vanilla\nexecutable = /usr/bin/false\ntransfer_executable = False\n"
            "input = request.txt\noutput = result.json\nerror = native.err\nlog = native.log\n"
            "should_transfer_files = YES\nwhen_to_transfer_output = ON_EXIT\n"
            "request_cpus = 4\nrequest_memory = 16384\nrequest_disk = 16777216\nrequest_gpus = 0\n"
            f"priority = {pins['priority']}\nallowed_execute_duration = 22680\nhold = True\n"
            f"requirements = (TARGET.Name =?= {_A2_MATCH}) && ((MY.NumJobStarts =?= UNDEFINED) || (MY.NumJobStarts =?= 0))\n"
            "periodic_release = False\nperiodic_hold = (JobStatus =?= 1) && (NumJobStarts > 0)\n"
            f"+CIWorkload = {json.dumps(_A2)}\n+@@NAMESPACE_UPPER@@Generation = {json.dumps(GEN)}\n"
            f"+CIRunId = {json.dumps(pins['run'])}\n+@@NAMESPACE_UPPER@@ContractSha256 = {json.dumps(pins['contract_sha256'])}\n"
            "queue 1\n").encode("ascii")


def effective_gate(req, addr, expect_short_open=False):
    gate = Path("/run/@@NAMESPACE@@-admission/gate.conf")
    raw = checked_file(gate, 4096)
    need(os.statvfs(gate).f_flag & os.ST_RDONLY
         and sha(raw) == req["gate_sha256"], "joint-gate-changed")
    candidate = {}
    for line in raw.decode("ascii").splitlines():
        name, sep, value = line.partition(" = ")
        need(sep and name not in candidate, "joint-gate-format")
        candidate[name] = value
    candidate.setdefault("SUBMIT_REQUIREMENT_Capacity", _CAPACITY)
    keys = ("@@NAMESPACE_UPPER@@_ProductionAdmission", "SUBMIT_REQUIREMENT_NAMES",
            "SUBMIT_REQUIREMENT_ProductionRetry", "SUBMIT_REQUIREMENT_Capacity", "@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@")
    live = native("condor_config_val","-schedd","-address",addr,*keys).decode("ascii").splitlines()
    need(len(live) == len(keys), "joint-effective-config")
    if expect_short_open:
        need(candidate[keys[0]] == "TRUE", "short-gate-closed")
    def tight(value):
        return re.sub(r"\s+", "", value)
    rules = [candidate[name].replace("$(@@NAMESPACE_UPPER@@_ProductionAdmission)", candidate[keys[0]])
             .replace("$(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)", candidate[keys[4]]) for name in keys]
    need(all(tight(x) == tight(y) for x, y in zip(live, rules)), "joint-gate-not-effective")
    need(time.time() < req["deadline"] and req["address"] == addr, "joint-gate-expired")


def a2_room():
    # First A2 release waits for no existing native pending or running short job.
    # Subsequent short admission may project only the independent, proved A2 row.
    need(empty(), "long-release-queue-not-clear")


def short_empty(req):
    active = req.get("a2_flight")
    if active is None:
        return empty()
    pins = a2_pins(active)
    look = a2_lookup(pins)
    if look is None or look["source"] != "queue":
        return empty()
    row = look["row"]
    if not (row["globaljobid"] == active.get("global_job_id") and row["jobstatus"] in (2, 6)
            and row["numjobstarts"] == 1 and row.get("remotehost", row.get("lastremotehost")) == _A2_SLOT):
        return False
    expr = "GlobalJobId =!= " + json.dumps(row["globaljobid"])
    return native("condor_q", "-allusers", "-nobatch", "-constraint", expr, "-limit", "1",
                  "-autoformat:t", "ClusterId", "ProcId") == b""


def perform_a2(req):
    addr = where(req)
    pins = a2_pins(req)
    action = req["action"]
    if action == "a2-lookup":
        return {"observation": a2_lookup(pins)}
    if action in ("a2-stage", "a2-send"):
        effective_gate(req, addr)
        a2_room()
        need(a2_lookup(pins) is None, "duplicate-long-order")
        p = HOME / "@@NAMESPACE@@-a2" / pins["run"]
        p.parent.mkdir(mode=0o700, exist_ok=True)
        directory(p.parent, 1000)
        form = a2_template(pins)
        if action == "a2-stage":
            p.mkdir(mode=0o700)
            syncdir(p.parent)
            keep(p / "job.sub", form)
            keep(p / "request.txt", _A2_MARKER)
            native("condor_submit", "-dump", "review.ads", "job.sub", cwd=p)
            dump = checked_file(p / "review.ads", 131072, 1000)
            for expr in (rb"(?mi)^\s*JobStatus\s*=\s*5\s*$",
                         rb"(?mi)^\s*HoldReasonCode\s*=\s*15\s*$",
                         rb"(?mi)^\s*AllowedExecuteDuration\s*=\s*22680\s*$"):
                need(re.search(expr, dump), "long-submit-projection")
            return {"dump_sha256": sha(dump)}
        directory(p, 1000)
        need(checked_file(p / "job.sub", 4096, 1000, 0o400) == form
             and checked_file(p / "request.txt", 4096, 1000, 0o400) == _A2_MARKER
             and sha(checked_file(p / "review.ads", 131072, 1000)) == req["dump_sha256"], "long-dump-drift")
        raw = native("condor_submit", "-single-cluster", "-maxjobs", "1", "-terse", "job.sub", cwd=p)
        terse = re.fullmatch(r"([1-9][0-9]*\.0)(?:\s*-\s*\1)?", raw.decode("ascii").strip())
        need(terse, "long-submit-uncertain")
        return {"job": terse[1], "receipt_sha256": sha(raw)}
    look = a2_lookup(pins)
    need(look is not None, "long-job-missing")
    row = look["row"]
    need(row["globaljobid"] == req["global_job_id"], "long-result-or-cancel-id")
    if action == "a2-cancel":
        need(look["source"] == "queue" and row["numjobstarts"] == 0 and row["jobstatus"] in (1,5)
             and not row.get("remotehost"), "long-cancel-pending-only")
        match = "(GlobalJobId =?= " + json.dumps(row["globaljobid"]) + ") && (NumJobStarts =?= 0)"
        return {"receipt_sha256": sha(native("condor_rm", "-constraint", match))}
    if action == "a2-fetch":
        need(look["source"] == "history" and row["jobstatus"] == 4 and row["numjobstarts"] == 1
             and row["exitbysignal"] is False and row["exitcode"] in (0, 65)
             and row["lastremotehost"] == _A2_SLOT, "long-terminal-native-proof")
        raw = checked_file(a2_exact(row, pins) / "result.json", 16384, 1000)
        proof = decode(raw)
        need(proof["global_job_id"] == row["globaljobid"] and proof["run_id"] == pins["run"]
             and proof["contract_sha256"] == pins["contract_sha256"] and proof["starts"] == 1
             and proof["slot"] == _A2_SLOT and (proof["status"] == "complete") == (row["exitcode"] == 0),
             "long-terminal-result-proof")
        return {"result": base64.b64encode(raw).decode("ascii"), "sha256": sha(raw), "size": len(raw)}
    raise Refused("a2-action")



# The submit container has no host package mount. Load the sealed model in memory.
import types
if "order_model" not in sys.modules:
    eval_model = types.ModuleType("order_model")
    sys.modules["order_model"] = eval_model
    exec(compile('"""Shared Mac, schedd, NODEB and EP definitions for the declared @@DEFAULT_TEAM@@ lane."""\nimport hashlib\nimport json\nfrom pathlib import PurePosixPath\nimport re\n\nGEN = "@@GENERATION@@"\nPROFILE = "eval-nodeb-declared-v1"\nSLOT = "slot1@@@REMOTE_MACHINE@@"\nMARKER = (PROFILE + "\\n").encode("ascii")\nMIB = 2**20\nGIB = 2**30\nMIN_MEMORY = 40 * GIB\nMAX_RUNTIME = 1260\nSTART_GRACE = 45\nSTOP_GRACE = 10\nRETURN_GRACE = 105\nHOUSEKEEP_DISK = 32 * MIB\nHOUSEKEEP_MEMORY = 128 * MIB\nRUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}")\nKEY = re.compile(r"[#A-Za-z0-9][A-Za-z0-9_.:/#-]{0,127}")\nSHA = re.compile(r"[0-9a-f]{64}")\nREF = re.compile(r"(?:msg_[0-9a-f]{12}|e[0-9]{3,12})")\nGLOBAL = re.compile(r"submit@submit#([1-9][0-9]*)\\.0#[1-9][0-9]*")\nPERSON = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{1,79}")\nPATH_PART = re.compile(r"[A-Za-z0-9_.+-]{1,100}")\nRESOURCES = ("cpus", "memory_mib", "disk_mib", "seconds")\nSUBMIT_RULE = "SUBMIT_REQUIREMENT_ProductionRetry"\nNATIVE_FIELDS = {\n    "CIWorkload": PROFILE, "@@NAMESPACE_UPPER@@Generation": GEN, "JobUniverse": 5,\n    "Owner": "submituser", "User": "submituser@compute.internal",\n    "Cmd": "/usr/bin/false", "RequestCpus": 1, "RequestMemory": 256,\n    "RequestDisk": 32768, "RequestGpus": 0,\n}\nDECLARED_FIELDS = dict(zip(RESOURCES, ("@@NAMESPACE_UPPER@@EvalCpus", "@@NAMESPACE_UPPER@@EvalMemoryMiB",\n                                     "@@NAMESPACE_UPPER@@EvalDiskMiB", "@@NAMESPACE_UPPER@@EvalSeconds")))\nCFD_LEGACY = "@@LEGACY_WORKFLOW@@"\nCFD_SIMPLIFY = "@@SIMPLIFY_WORKFLOW@@"\nSHORT_SOLVER = "batchsolver-short"\nWORKFLOWS = {CFD_LEGACY: "@@SOLVER_PACK_NAME@@", CFD_SIMPLIFY: "@@SOLVER_PACK_NAME@@",\n             SHORT_SOLVER: "@@SOLVER_SHORT_ENV@@"}\n\n\ndef reject(condition, message):\n    if not condition:\n        raise ValueError(message)\n\n\ndef bounded(value, minimum, maximum):\n    return type(value) is int and minimum <= value <= maximum\n\n\ndef exact(obj, keys, label):\n    reject(type(obj) is dict and set(obj) == set(keys), label)\n\n\ndef shaped(value, pattern):\n    return type(value) is str and pattern.fullmatch(value) is not None\n\n\ndef _pairs(pairs):\n    result = {}\n    for key, value in pairs:\n        reject(key not in result, "duplicate JSON member")\n        result[key] = value\n    return result\n\n\ndef decode(raw):\n    return json.loads(raw, object_pairs_hook=_pairs,\n                      parse_constant=lambda _: reject(False, "nonfinite JSON"))\n\n\ndef encode(obj):\n    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)\n            + "\\n").encode("ascii")\n\n\ndef digest(raw):\n    return hashlib.sha256(raw).hexdigest()\n\n\ndef relative(value):\n    reject(type(value) is str and len(value) <= 300, "relative path")\n    path = PurePosixPath(value)\n    reject(path.as_posix() == value and not path.is_absolute() and 1 <= len(path.parts) <= 12\n           and all(part not in (".", "..") and shaped(part, PATH_PART) for part in path.parts), "relative path")\n    return path\n\n\ndef limits(value):\n    exact(value, RESOURCES, "resource fields")\n    for field, low, high in (("cpus", 1, 4), ("memory_mib", 256, 40960),\n                             ("disk_mib", 96, 4096), ("seconds", 1, MAX_RUNTIME)):\n        reject(bounded(value[field], low, high), field + " outside short-profile range")\n    return value\n\n\ndef retention(value):\n    reject(type(value) is dict and value.get("policy") in ("protect", "on_pressure", "after_days", "disposable"),\n           "retention policy")\n    if value["policy"] == "after_days":\n        exact(value, ("policy", "days", "starts_at"), "retention term")\n        reject(bounded(value["days"], 1, 3650)\n               and value["starts_at"] in ("terminal-and-last-write", "business-accepted"), "retention term")\n    else:\n        exact(value, ("policy",), "retention policy")\n\n\ndef request(value):\n    exact(value, ("schema", "team", "requester", "key", "run", "workflow", "environment",\n                  "limits", "input_sha256", "output_dir", "retention", "parameters"), "request fields")\n    reject(value["schema"] == "@@NAMESPACE@@.eval-order/1" and value["team"] == "@@DEFAULT_TEAM@@", "@@DEFAULT_TEAM@@ order only")\n    reject(shaped(value["requester"], PERSON) and shaped(value["key"], KEY)\n           and shaped(value["run"], RUN) and shaped(value["input_sha256"], SHA), "order identity")\n    relative(value["output_dir"])\n    retention(value["retention"])\n    demand = limits(value["limits"])\n    workflow = value["workflow"]\n    reject(shaped(workflow, re.compile(r"[a-z][a-z0-9-]{2,40}"))\n           and shaped(value["environment"], re.compile(r"[a-z][a-z0-9-]{2,64}"))\n           and (workflow not in WORKFLOWS or value["environment"] == WORKFLOWS[workflow]),\n           "workflow environment")\n    p = value["parameters"]\n    if workflow in (CFD_LEGACY, CFD_SIMPLIFY):\n        exact(p, ("case", "input_table"), "@@EXTERNAL_WORKLOAD@@ workflow parameters")\n        reject(shaped(p["case"], re.compile(r"0[1-9]|10")) and demand["cpus"] == 1, "@@EXTERNAL_WORKLOAD@@ case or CPU")\n        kind = "legacy" if workflow == CFD_LEGACY else "simplify"\n        reject(shaped(value["key"], re.compile(r"@@LEGACY_BATCH_PREFIX@@[2-6]-" + kind + "-" + p["case"])), "original @@EXTERNAL_WORKLOAD@@ key")\n        table = relative(p["input_table"])\n        reject(len(table.parts) == 2 and table.parts[0] == "inputs" and table.suffix == ".json", "@@EXTERNAL_WORKLOAD@@ input table")\n    elif workflow == SHORT_SOLVER:\n        exact(p, ("preset",), "BatchSolver workflow parameters")\n        reject(value["key"] in ("new-dual-fin-short", "@@CALIBRATION_SHORT_KEY@@")\n               and p["preset"] == value["key"], "BatchSolver short preset")\n    else:\n        reject(type(p) is dict and len(encode(p)) <= 4096, "extension workflow parameters")\n    return value\n\n\ndef approval(value, order, order_hash, identities):\n    names = ("schema", "team", "requester", "authenticated_as", "request_ref", "business_ref", "key", "run",\n             "order_sha256", "not_before", "not_after", "priority")\n    exact(value, names, "approval fields")\n    reject(value["schema"] == "@@NAMESPACE@@.eval-approval/1" and value["team"] == order["team"]\n           and value["requester"] == value["authenticated_as"] == order["requester"]\n           and value["requester"] in identities and value["key"] == order["key"] and value["run"] == order["run"]\n           and value["order_sha256"] == order_hash and shaped(value["request_ref"], REF)\n           and shaped(value["business_ref"], REF), "approved named @@DEFAULT_TEAM@@ request required")\n    reject(bounded(value["not_before"], 1, 2**40) and bounded(value["not_after"], 1, 2**40)\n           and 0 < value["not_after"] - value["not_before"] <= 86400\n           and bounded(value["priority"], -100, 100), "approval window or priority")\n    return value\n\n\ndef manifest(value, maximum_bytes):\n    exact(value, ("schema", "files"), "staged input manifest")\n    files = value["files"]\n    reject(value["schema"] == "@@NAMESPACE@@.eval-input/1" and type(files) is list\n           and 1 <= len(files) <= 4096, "staged inputs")\n    names = set()\n    total = 0\n    for item in files:\n        exact(item, ("path", "bytes", "sha256"), "input entry")\n        name = relative(item["path"]).as_posix()\n        reject(name not in names and bounded(item["bytes"], 0, maximum_bytes)\n               and shaped(item["sha256"], SHA), "input path, size or checksum")\n        names.add(name)\n        total += item["bytes"]\n    reject(total <= maximum_bytes, "too many input bytes")\n    return names\n\n\ndef pins(order, scope_hash, a):\n    return dict(run=order["run"], key=order["key"], contract=scope_hash,\n                priority=a["priority"], limits=order["limits"])\n\n\ndef validated_pins(value):\n    exact(value, ("run", "key", "contract", "priority", "limits"), "native scope fields")\n    reject(shaped(value["run"], RUN) and shaped(value["key"], KEY) and shaped(value["contract"], SHA)\n           and bounded(value["priority"], -100, 100), "native scope")\n    limits(value["limits"])\n    return value\n\n\ndef native_ad(scope):\n    return {**NATIVE_FIELDS, "CIRunId": scope["run"], "@@NAMESPACE_UPPER@@BusinessKey": scope["key"],\n            "@@NAMESPACE_UPPER@@ContractSHA256": scope["contract"], "JobPrio": scope["priority"],\n            "AllowedExecuteDuration": scope["limits"]["seconds"] + START_GRACE + STOP_GRACE + RETURN_GRACE,\n            **{attr: scope["limits"][name] for name, attr in DECLARED_FIELDS.items()}}\n\n\ndef matches(data, expected):\n    return all(type(data.get(name)) is type(value) and data[name] == value for name, value in expected.items())\n\n\ndef row_matches(row, scope):\n    return matches(row, {k.lower(): v for k, v in native_ad(scope).items()} | {"procid": 0})\n\n\ndef wall(order):\n    return order["limits"]["seconds"] + START_GRACE + STOP_GRACE + RETURN_GRACE\n\n\ndef clearance(order, approval_record, now, renewal, a2_freeze):\n    deadline = min(approval_record["not_after"], renewal, a2_freeze)\n    reject(approval_record["not_before"] <= now and now + wall(order) < deadline,\n           "waiting for an approved full interval before A2 or rotation")\n    return deadline\n\n\ndef shortfalls(demand, facts, booked):\n    new_memory = demand["memory_mib"] * MIB + HOUSEKEEP_MEMORY\n    memory_after = facts["memory_available"] - new_memory - booked["unrealized_memory"]\n    projected_root = facts["root_used"] + booked["unrealized_root"] + demand["disk_mib"] * MIB + HOUSEKEEP_DISK\n    projected_data = facts["data_available"] - booked["unrealized_data"]\n    gaps = []\n    if memory_after < MIN_MEMORY:\n        gaps.append("memory-floor-40GiB")\n    if facts["swap_free"] <= 0:\n        gaps.append("host-swap-exhausted")\n    if 4 * projected_root >= 3 * (facts["root_used"] + facts["root_available"]):\n        gaps.append("root-disk-75-percent")\n    if facts["root_available"] - booked["unrealized_root"] - demand["disk_mib"] * MIB - HOUSEKEEP_DISK < 20 * GIB:\n        gaps.append("root-free-20GiB")\n    if projected_data < 4 * GIB:\n        gaps.append("data-free-4GiB")\n    if len(facts["idle_cores"]) < demand["cpus"] + booked["unrealized_cores"]:\n        gaps.append("idle-physical-cores")\n    if max(facts["root_io_pct"], facts["data_io_pct"]) >= booked["io_ceiling_pct"]:\n        gaps.append("shared-io")\n    return gaps, memory_after\n', "order_model.py", "exec"), eval_model.__dict__)
"""Native exact-job arm in the existing A2 loader. A renderer inlines this after A2."""
from order_model import (GLOBAL, MARKER, SLOT, SUBMIT_RULE, bounded as integer_between, matches, native_ad, reject,
                         row_matches, validated_pins)
import json

EVAL_PHASE_FIELDS = ("NumShadowStarts", "JobCurrentStartDate", "EnteredCurrentStatus")


def eval_lookup(scope):
    fields = sorted({*FIELDS.split(","), *native_ad(scope), *EVAL_PHASE_FIELDS})
    expr = "CIRunId =?= " + json.dumps(scope["run"])
    observed = []
    for tool, args, source in (("condor_q", ("-allusers", "-nobatch"), "queue"),
                               ("condor_history", (), "history")):
        raw = native(tool, *args, "-constraint", expr, "-limit", "2",
                     "-json", "-attributes", ",".join(fields))
        rows = decode(raw) if raw else []
        need(type(rows) is list and len(rows) <= 1, "eval-ambiguous-native-id")
        for source_row in rows:
            row = unique((key.lower(), value) for key, value in source_row.items())
            actual = GLOBAL.fullmatch(row["globaljobid"])
            need(actual is not None and int(actual[1]) == row["clusterid"]
                 and row_matches(row, scope) and row["iwd"] == str(eval_folder(scope)), "eval-native-drift")
            observed.append(dict(source=source, row=row))
    need(len(observed) <= 1, "eval-native-transition-uncertain")
    return observed[0] if observed else None


def eval_folder(scope):
    return HOME / "@@NAMESPACE@@-eval-declared" / scope["run"]


def eval_no_replay(scope):
    expr = "@@NAMESPACE_UPPER@@BusinessKey =?= " + json.dumps(scope["key"])
    for tool, args in (("condor_q", ("-allusers", "-nobatch")), ("condor_history", ())):
        need(native(tool, *args, "-constraint", expr, "-limit", "1",
                    "-autoformat:t", "ClusterId") == b"", "eval-business-key-already-present")


def eval_submit_file(scope):
    values = native_ad(scope)
    custom = [f"+{name} = {json.dumps(value)}" for name, value in values.items() if name.startswith("CI")]
    req = ('requirements = (TARGET.Name =?= "' + SLOT + '") && (TARGET.@@NAMESPACE_UPPER@@EvalAdmission =?= TRUE)'
           ' && (TARGET.@@NAMESPACE_UPPER@@EvalRun =?= MY.CIRunId)'
           ' && ((MY.NumJobStarts =?= UNDEFINED) || (MY.NumJobStarts =?= 0))')
    return ("\n".join([
        "universe = vanilla", "executable = /usr/bin/false", "transfer_executable = False", "getenv = False",
        "input = request.txt", "output = result.json", "error = native.err", "log = native.log",
        "should_transfer_files = YES", "when_to_transfer_output = ON_EXIT",
        "max_transfer_input_mb = 1", "max_transfer_output_mb = 1",
        "request_cpus = 1", "request_memory = 256", "request_disk = 32768", "request_gpus = 0",
        f"priority = {scope['priority']}", f"allowed_execute_duration = {values['AllowedExecuteDuration']}",
        "hold = True", "periodic_release = False",
        "periodic_hold = (JobStatus =?= 1) && (NumJobStarts > 0)",
        "max_retries = 0", "notification = Never", req, *custom, "queue 1",
    ]) + "\n").encode("ascii")


def eval_config_gate(raw, scope, now):
    rules = raw.decode("ascii").splitlines()
    indexes = [i for i, line in enumerate(rules) if line.startswith(SUBMIT_RULE + " = ")]
    reject(len(indexes) == 1 and integer_between(now, 1, 2**40), "exact original submit gate")
    index = indexes[0]
    prior = rules[index].split(" = ", 1)[1]
    wanted = native_ad(scope) | {
        "TransferExecutable": False, "ShouldTransferFiles": "YES", "JobStatus": 5, "HoldReasonCode": 15,
    }
    exact = " && ".join(f"({name} =?= {json.dumps(value)})" for name, value in wanted.items())
    rules[index] = (f"{SUBMIT_RULE} = ({prior}) || ((time() < {now}) && {exact}"
                    " && ((NumJobStarts =?= 0) || (NumJobStarts =?= UNDEFINED)))")
    return ("\n".join(rules) + "\n").encode("ascii")


def perform_eval(req):
    addr = where(req)
    scope = validated_pins(req["eval"])
    act = req["action"]
    observed = eval_lookup(scope)
    if act == "eval-lookup":
        return dict(observation=observed)
    if act in ("eval-stage", "eval-send"):
        effective_gate(req, addr)
        need(observed is None and short_empty(req), "eval-queue-not-clear")
        eval_no_replay(scope)
        folder = eval_folder(scope)
        if act == "eval-stage":
            folder.parent.mkdir(mode=0o700, exist_ok=True)
            directory(folder.parent, 1000)
            folder.mkdir(mode=0o700)
            syncdir(folder.parent)
            keep(folder / "job.sub", eval_submit_file(scope))
            keep(folder / "request.txt", MARKER)
            native("condor_submit", "-dump", "review.ads", "job.sub", cwd=folder)
            dump = checked_file(folder / "review.ads", 131072, 1000)
            audited = {k: v for k, v in native_ad(scope).items() if k.startswith(("CI", "Request", "Allowed"))}
            for name, value in (("JobStatus", 5), ("HoldReasonCode", 15), *audited.items()):
                literal = json.dumps(value).encode("ascii")
                expr = rb"(?mi)^\s*" + name.encode("ascii") + rb"\s*=\s*" + re.escape(literal) + rb"\s*$"
                need(re.search(expr, dump), "eval-dump-projection")
            return {"dump_sha256": sha(dump)}
        directory(folder, 1000)
        need(checked_file(folder / "job.sub", 8192, 1000, 0o400) == eval_submit_file(scope)
             and checked_file(folder / "request.txt", 4096, 1000, 0o400) == MARKER
             and sha(checked_file(folder / "review.ads", 131072, 1000)) == req["dump_sha256"], "eval-dump-drift")
        out = native("condor_submit", "-single-cluster", "-maxjobs", "1", "-terse", "job.sub", cwd=folder)
        match = re.fullmatch(r"([1-9][0-9]*\.0)(?:\s*-\s*\1)?", out.decode("ascii").strip())
        need(match is not None, "eval-send-uncertain")
        return {"job": match[1], "receipt_sha256": sha(out)}
    need(observed is not None and observed["row"]["globaljobid"] == req["global_job_id"], "eval-native-order-id")
    row = observed["row"]
    if act in ("eval-release", "eval-cancel"):
        need(observed["source"] == "queue" and row["numjobstarts"] == 0 and not row.get("remotehost"),
             "eval-native-only-pending")
        filters = ["GlobalJobId =?= " + json.dumps(row["globaljobid"]), "NumJobStarts =?= 0"]
        if act == "eval-release":
            need(row["jobstatus"] == 5 and row["holdreasoncode"] == 15, "eval-exact-held")
            filters.extend(("JobStatus =?= 5", "HoldReasonCode =?= 15"))
        else:
            need(row["jobstatus"] in (1, 5), "eval-cancel-only-pending")
            filters.append("(JobStatus =?= 1 || JobStatus =?= 5)")
        tool = "condor_release" if act == "eval-release" else "condor_rm"
        env = dict(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C", USER=OWNER, LOGNAME=OWNER,
                   HOME=str(HOME), CONDOR_CONFIG=CONFIG)
        raw = bounded(["/usr/bin/" + tool, "-constraint", " && ".join(f"({item})" for item in filters)], env, 8, 8192)
        return {"receipt_sha256": sha(raw)}
    need(act == "eval-fetch" and observed["source"] == "history"
         and matches(row, {"jobstatus": 4, "numjobstarts": 1, "lastremotehost": SLOT, "exitbysignal": False})
         and row["exitcode"] in (0, 65), "eval-terminal-native-proof")
    raw = checked_file(eval_folder(scope) / "result.json", 16384, 1000)
    return {"result": base64.b64encode(raw).decode("ascii"), "sha256": sha(raw),
            "size": len(raw), "exit": row["exitcode"]}


if __name__=="__main__":
    os.umask(0o077)
    try:
        data = sys.stdin.buffer.read(4097)
        need(0 < len(data) <= 4096, "input-limit")
        print(encode(dict(ok=True,value=perform(decode(data)))).decode("ascii"),end="")
    except Exception as problem:
        print(encode(dict(ok=False, error=str(problem) if isinstance(problem,Refused) else type(problem).__name__)).decode("ascii"),end="")

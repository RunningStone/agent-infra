"""Pure switch logic, shared by Mac adapter and disconnected exercise. Never edits a job."""
from hashlib import sha256
import json
import time
from .short_policy import GRANT, RESET, ROLE, TRANSFORM, require

LOCAL = "/etc/condor/condor_config.local"
GATE = "/run/@@NAMESPACE@@-admission/gate.conf"
GATE_SHA = "@@PIN_GATE_OPEN@@"
CAPACITY = "(RequestCpus == 1) && (RequestMemory > 0) && (RequestMemory <= 384) && (RequestDisk > 0) && (RequestDisk <= 131072)"
GATE_KEYS = ("@@NAMESPACE_UPPER@@_ProductionAdmission","@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@","SUBMIT_REQUIREMENT_NAMES",
             "SUBMIT_REQUIREMENT_ProductionRetry","SUBMIT_REQUIREMENT_Capacity")
POLICY_KEYS = ("MAX_JOBS_RUNNING","SYSTEM_PERIODIC_HOLD","SHADOW_LAZY_QUEUE_UPDATE",
               "QUEUE_SUPER_USERS","JOB_TRANSFORM_NAMES")
IDENTITY = ("GlobalJobId","JobCurrentStartDate","JobStartDate","JobCurrentStartExecutingDate",
            "JobStatus","NumJobStarts","NumShadowStarts","RemoteHost")
SWAP = r"""
import sys,os,tempfile,stat
from pathlib import Path
from hashlib import sha256
p=Path("/etc/condor/condor_config.local")
def verify(expected):
    st=p.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=0
        or stat.S_IMODE(st.st_mode)!=0o644 or not 0<st.st_size<=32768
        or sha256(p.read_bytes()).hexdigest()!=expected):
        sys.exit("local configuration preimage or mode differs")
old,new=sys.argv[1:]
data=sys.stdin.buffer.read(32769)
if not 0<len(data)<=32768 or sha256(data).hexdigest()!=new:
    sys.exit("bad candidate length or digest")
verify(old)
fd,path=tempfile.mkstemp(dir=p.parent,prefix=".@@NAMESPACE@@-short-")
try:
    with os.fdopen(fd,'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(),0o644)
        os.fsync(stream.fileno())
    verify(old)
    os.replace(path,p)
    parent=os.open(p.parent,os.O_DIRECTORY)
    try: os.fsync(parent)
    finally: os.close(parent)
    verify(new)
finally:
    if os.path.lexists(path): os.unlink(path)
"""
def digest(raw):
    return sha256(raw).hexdigest()

def compact(value):
    """Match A2/r10 expression readbacks. Byte pins for both on-disk files stay exact."""
    return "".join(value.split())

def verify_only_long(raw,expected,opens):
    items=json.loads(raw or '[]')
    require(type(items) is list and len(items)==1,"queue must contain A2 only")
    row={k.lower():v for k,v in items[0].items()}
    required={**expected,"jobstatus":2,"numjobstarts":1,"numshadowstarts":1,"remotehost":"slot2@@@REMOTE_MACHINE@@"}
    require(all(type(row.get(k)) is type(v) and row[k]==v for k,v in required.items()),
            "A2 identity, resources, slot or start count changed")
    start=row["jobcurrentstartdate"]
    require(type(start) is int and opens<=start<opens+900 and int(time.time())<opens+22680,
            "A2 is outside its window")
    require(type(row.get("jobstartdate")) is int,"no A2 start witness")
    return {key:row.get(key.lower()) for key in IDENTITY}

def verify_settings(read,expected,installed):
    values=read(*POLICY_KEYS)
    require(len(values)==len(POLICY_KEYS),"missing effective Schedd settings")
    count,hold,lazy,admins,transforms=values
    expected_hold=expected.decode("ascii").splitlines()[1].split(" = ",1)[1]
    require(count=="3" and lazy.lower()=="false" and compact(hold)==compact(expected_hold),
            "MAX_JOBS_RUNNING, SHADOW_LAZY_QUEUE_UPDATE or exact HOLD changed")
    require(sorted(admins.replace(","," ").split())==["condor","root"], "unexpected queue administrators")
    require(transforms.replace(","," ").split()==([RESET] if installed else [])+["PelicanRetry"],
            "unexpected submission transforms")
    if installed:
        require(read("PROTECTED_JOB_ATTRS")==[GRANT] and
                [compact(x) for x in read("JOB_TRANSFORM_"+RESET)]==[compact(TRANSFORM)],
                "protected reset is not effective")
    return dict(zip(POLICY_KEYS,values))

def check_gate(raw,read):
    require(digest(raw)==GATE_SHA, "not the exact r10 baseline-open gate")
    rows=dict(line.split(' = ',1) for line in raw.decode().splitlines())
    rows["SUBMIT_REQUIREMENT_Capacity"]=CAPACITY
    expected=[rows[k].replace("$(@@NAMESPACE_UPPER@@_ProductionAdmission)","TRUE").replace("$(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)","TRUE")
              for k in GATE_KEYS]
    require([compact(x) for x in read(*GATE_KEYS)]==[compact(x) for x in expected],
            "native gate, capacity or admission changed")

def verify_shadow(transport):
    require(transport(["/usr/bin/condor_config_val","-subsystem","SHADOW",POLICY_KEYS[2]]).strip().lower()==b"false",
            "new Shadow would see a different setting")


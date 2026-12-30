"""Verify sealed A2-r2 input bytes without executing supplied code."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

STARTS = {"0025":1798503900, "0105":1798506300, "0140":1798508400}
SEAL = "@@RELEASE_SEAL@@"
STATIC = {"a2-limits.py":"@@SHORT_A2_LIMITS_SHA@@",
          "@@SHORT_POLICY_FILENAME@@":"@@SHORT_POLICY_CONFIG_SHA@@",
          "plain-condor_config.local":"@@SHORT_PLAIN_CONFIG_SHA@@"}
WITHDRAWN = {"@@SHORT_WITHDRAWN_SHA@@"}
HEX = re.compile(r"[a-f0-9]{64}")
RUN = "@@LONG_NAMED_RUN@@"
MANIFEST = {*STATIC,"approval.json","condor_config.local"}
PLAIN = (b"MAX_JOBS_RUNNING = 3\n"
         b"SYSTEM_PERIODIC_HOLD = (JobStatus == 2) && (time() - JobCurrentStartDate > 120)\n"
         b"SHADOW_LAZY_QUEUE_UPDATE = False\n")
# Literal reviewed r2 template. Only the contract and its three time bounds vary.
A2_TEMPLATE = """MAX_JOBS_RUNNING = 3
SYSTEM_PERIODIC_HOLD = ((JobStatus == 2) && (time() - JobCurrentStartDate > 120)) && !((CIWorkload =?= "@@LONG_WORKLOAD@@") && (CIRunId =?= "@@LONG_NAMED_RUN@@") && (@@NAMESPACE_UPPER@@Generation =?= "@@GENERATION@@") && (@@NAMESPACE_UPPER@@ContractSha256 =?= "{contract}") && (JobPrio =?= 1) && (ProcId =?= 0) && (Owner =?= "submituser") && (User =?= "submituser@compute.internal") && (JobUniverse =?= 5) && (Cmd =?= "/usr/bin/false") && (RequestCpus =?= 4) && (RequestGpus =?= 0) && (RequestMemory =?= 16384) && (RequestDisk =?= 16777216) && (AllowedExecuteDuration =?= 22680) && (NumJobStarts =?= 1) && (RemoteHost =?= "slot2@@@REMOTE_MACHINE@@") && (JobCurrentStartDate =!= UNDEFINED) && (JobCurrentStartDate >= {start}) && (JobCurrentStartDate < {last}) && (time() >= {start}) && (time() < {end}))
SHADOW_LAZY_QUEUE_UPDATE = False
"""

def require(ok,why):
    if not ok:
        raise ValueError(why)

def digest(raw):
    return sha256(raw).hexdigest()

def read_regular(path,limit=32768):
    path=Path(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=limit,"bad file "+path.name)
        raw=f.read(limit+1)
        require(len(raw)==info.st_size,"changed file "+path.name)
        return raw

def unique(items):
    data=dict(items)
    require(len(data)==len(items),"duplicate key")
    return data

def manifest(raw,expected):
    require(HEX.fullmatch(expected) and digest(raw)==expected,"A2 input seal mismatch")
    pairs=[]
    for line in raw.decode("ascii").splitlines():
        match=re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9_.-]+)",line)
        require(match and match[2] in MANIFEST,"invalid A2 manifest row")
        pairs.append((match[2],match[1]))
    rows=unique(pairs)
    require(set(rows)==MANIFEST and all(rows[k]==v for k,v in STATIC.items()),"A2 r2 script or common policy changed")
    return rows

def validate(seal,listing,approved,old):
    rows=manifest(listing,seal)
    contract=digest(approved)
    require(contract not in WITHDRAWN and rows["approval.json"]==contract
            and rows["condor_config.local"]==digest(old),"revoked or mixed A2 input")
    record=json.loads(approved,object_pairs_hook=unique)
    exact={"run":RUN,"priority":1,"generation":"@@GENERATION@@","release_seal":SEAL,
           "business_key":"@@LONG_BUSINESS_KEY@@","allocation_key":"@@LONG_ALLOCATION_KEY@@"}
    hashes={"reservation_sha256","result_contract_sha256","staging_sha256"}
    times={"opens","locator_until","window_until"}
    require(type(record) is dict and set(record)==set(exact)|hashes|times|{"approval"}
            and all(type(record[k]) is type(v) and record[k]==v for k,v in exact.items())
            and all(type(record[k]) is int for k in times)
            and all(type(record[k]) is str and HEX.fullmatch(record[k]) for k in hashes)
            and type(record["approval"]) is str and re.fullmatch(r"msg_[a-f0-9]{12}",record["approval"]),
            "unexpected A2 identity, release, priority or schema")
    start=record["opens"]
    require(start in STARTS.values() and start+26280<=record["locator_until"]<=record["window_until"]<=start+86400,
            "unknown A2 opening or short locator")
    expected=A2_TEMPLATE.format(contract=contract,start=start,last=start+900,end=start+22680).encode("ascii")
    require(old==expected,"A2 local policy must be the exact single-window rendering")
    return next(k for k,v in STARTS.items() if v==start)

def load_input(path,seal):
    path=Path(path)
    require(path.is_dir() and not path.is_symlink(),"expected A2 source directory")
    listing=read_regular(path/"SHA256SUMS")
    rows=manifest(listing,seal)
    files={name:read_regular(path/name) for name in rows}
    require(all(digest(files[name])==pin for name,pin in rows.items()),"A2 member digest mismatch")
    approved,old=files["approval.json"],files["condor_config.local"]
    label=validate(seal,listing,approved,old)
    return label,{"source.sha256":(seal+"\n").encode("ascii"),"source.SHA256SUMS":listing,
                  "approval.json":approved,"original.local":old}

def pinned(label,root):
    path=root/label
    require(label in STARTS and not path.is_symlink(),"unexpected window")
    seal=read_regular(path/"source.sha256",65).decode("ascii").strip()
    old=read_regular(path/"original.local")
    require(validate(seal,read_regular(path/"source.SHA256SUMS"),read_regular(path/"approval.json"),old)==label,
            "wrong window directory")
    return old

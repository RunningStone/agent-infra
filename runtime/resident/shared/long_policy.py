"""Render exact extensions of a reviewed closed/open base. No install or reload."""
import json
from hashlib import sha256
from coexist import (GEN, LONG, LONG_START, OWNER, USER, CLOSED_LONG, need,
                     opened_long_gate)
from long_ticket import PROFILE
from schedd_gate import SUBMIT, LIMIT, CAPACITY, BASES


def literal(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False)


def pred(fields, target=""):
    return " && ".join("("+target+k+" =?= "+literal(v)+")" for k,v in fields.items())


def scope(verified):
    o,a,g,d = verified
    return dict(run=o["run"], contract_sha256=d, key=o["key"], priority=a["priority"],
                cpus=o["limits"]["cpus"], memory=o["limits"]["memory_mib"],
                disk=o["limits"]["disk_mib"]*1024, duration=g["hard_until"]-g["opens"])


def ad(s):
    return {"CIWorkload": PROFILE, "CIRunId": s["run"], "@@NAMESPACE_UPPER@@Generation": GEN, "@@NAMESPACE_UPPER@@ContractSHA256": s["contract_sha256"], "@@NAMESPACE_UPPER@@BusinessKey": s["key"], "JobPrio": s["priority"], "JobUniverse": 5, "Owner": OWNER, "User": USER, "Cmd": "/usr/bin/false", "TransferExecutable": False, "ShouldTransferFiles": "YES", "RequestCpus": s["cpus"], "RequestGpus": 0, "RequestMemory": s["memory"], "RequestDisk": s["disk"], "AllowedExecuteDuration": s["duration"]}


def submit_gate(legacy, capacity, verified, now):
    need(sha256(legacy).hexdigest()==BASES[True] and capacity==CAPACITY, "require signed open preimage")
    g = verified[2]
    until = min(g["cutoff"], now+45)
    need(type(now) is int and g["opens"] <= now < until, "start window ended")
    held = pred(dict(**ad(scope(verified)),JobStatus=5,HoldReasonCode=15))
    extra = (f"({held} && (time() < {until}) && "
             "((NumJobStarts =?= 0) || (NumJobStarts =?= UNDEFINED)))")
    lines = legacy.decode("ascii").splitlines()
    pos, = [i for i,line in enumerate(lines) if line.startswith(SUBMIT+" = ")]
    lines[pos] = SUBMIT+" = ("+lines[pos].split(" = ",1)[1]+") || "+extra
    # The original Capacity branch is unchanged. Expand only for the exact named Held request.
    # The effective ProductionRetry requirement already enforces EVERY named field.
    # Capacity also checks the contract, workload, limits and Held state. Keep the gate under 4 KiB.
    cap = pred({k:v for k,v in ad(scope(verified)).items() if k in ("CIWorkload","@@NAMESPACE_UPPER@@ContractSHA256",
                 "RequestCpus","RequestGpus","RequestMemory","RequestDisk","AllowedExecuteDuration")})
    cap = f"({cap} && (JobStatus =?= 5) && (HoldReasonCode =?= 15) && (time() < {until}))"
    lines.append(LIMIT+" = ("+CAPACITY+") || ("+cap+")")
    raw = ("\n".join(lines)+"\n").encode("ascii")
    need(len(raw) <= 4096, "native gate budget")
    return raw, until


def hold(base, reviewed, t):
    """Suppression applies to this bound global ID exactly once. All r4 transforms remain intact."""
    need(base==reviewed and isinstance(base,bytes), "hold preimage mismatch")
    lines=base.decode("ascii").splitlines(keepends=True)
    need(lines[0]=="MAX_JOBS_RUNNING = 3\n" and lines[1].startswith("SYSTEM_PERIODIC_HOLD = ")
         and "time() - JobCurrentStartDate > 120" in lines[1] and "@@NAMESPACE_UPPER@@ShortGrant" in lines[1]
         and sum(x.startswith("SYSTEM_PERIODIC_HOLD = ") for x in lines)==1,"wrong r4 base")
    same = pred({**t.signature,"RemoteHost":LONG,"NumJobStarts":1,"ShouldTransferFiles":"YES",
                 "TransferExecutable":False})
    bounds = (f"isInteger(JobCurrentStartDate) && (JobCurrentStartDate >= {t.opens}) && "
              f"(JobCurrentStartDate < {t.cutoff}) && (time() >= JobCurrentStartDate) && "
              f"(time() < {t.hard_until})")
    key, old = lines[1].rstrip("\n").split(" = ",1)
    lines[1] = key+" = ("+old+") && !(("+same+" && "+bounds+") =?= TRUE)\n"
    return "".join(lines).encode("ascii")


EXTRA = {"@@NAMESPACE_UPPER@@LongKey": "UNDEFINED", "@@NAMESPACE_UPPER@@LongCpu": "-1", "@@NAMESPACE_UPPER@@LongMemory": "-1", "@@NAMESPACE_UPPER@@LongDisk": "-1", "@@NAMESPACE_UPPER@@LongWall": "-1"}
MAP = {"CIRunId": "@@NAMESPACE_UPPER@@LongRun", "@@NAMESPACE_UPPER@@ContractSHA256": "@@NAMESPACE_UPPER@@LongContract", "GlobalJobId": "@@NAMESPACE_UPPER@@LongGlobal", "ClusterId": "@@NAMESPACE_UPPER@@LongCluster", "JobPrio": "@@NAMESPACE_UPPER@@LongPriority", "@@NAMESPACE_UPPER@@BusinessKey": "@@NAMESPACE_UPPER@@LongKey", "RequestCpus": "@@NAMESPACE_UPPER@@LongCpu", "RequestMemory": "@@NAMESPACE_UPPER@@LongMemory", "RequestDisk": "@@NAMESPACE_UPPER@@LongDisk", "AllowedExecuteDuration": "@@NAMESPACE_UPPER@@LongWall"}


def ep_config(raw, pin):
    need(sha256(raw).hexdigest() == pin, "EP preimage differs")
    old = " ".join(LONG_START.split())
    start = [f'(MY.Name =?= "{LONG}")',"(@@NAMESPACE_UPPER@@LongAdmission =?= TRUE)","(time() < @@NAMESPACE_UPPER@@LongUntil)",
             pred({"CIWorkload": PROFILE, "@@NAMESPACE_UPPER@@Generation": GEN, "JobUniverse": 5, "Owner": OWNER, "User": USER, "Cmd": "/usr/bin/false", "ProcId": 0, "RequestGpus": 0},"TARGET."),
             "((TARGET.NumJobStarts =?= UNDEFINED) || (TARGET.NumJobStarts =?= 0))"]
    start += ["(TARGET."+k+" =?= "+v+")" for k,v in MAP.items()]
    text = raw.decode("ascii")
    need(text.count(old)==1 and text.count(CLOSED_LONG)==1 and text.count("\nSTARTD_ATTRS = ")==1,
         "unexpected EP configuration")
    defaults="".join(f"{k} = {v}\n" for k,v in EXTRA.items())
    text=text.replace(old," && ".join(start)).replace(CLOSED_LONG,CLOSED_LONG+defaults)
    return text.replace("\nSTARTD_ATTRS = ","\nSTARTD_ATTRS = "+" ".join(EXTRA)+" ").encode("ascii")


def ep_gate(t,now):
    values = [t.key,t.cpus,t.memory_mib,t.disk_mib*1024,t.hard_until-t.opens]
    return (opened_long_gate(t,now)+"".join(k+" = "+literal(v)+"\n"
                              for k,v in zip(EXTRA,values))).encode("ascii")

#!/usr/bin/env python3
"""NODEB callback after the single real schedd Running/Starts=1 attestation.

Called by the approved native starter/broker branch, never by users or an identity
renewal process. It cannot submit or release an HTCondor job.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from coexist import RETURN_SECONDS
from owner_boundary import dbus_values

BINDING=Path(__file__).with_name("a2-runtime-binding.py")
WATCH=Path(__file__).with_name("a2-root-watch.py")


def transient(command, unit, values):
    """One StartTransientUnit call; returns the systemd job number. Without "--", busctl reads "-IBS" as its own option."""
    response=command("/usr/bin/busctl","--user","--","call","org.freedesktop.systemd1",
                     "/org/freedesktop/systemd1","org.freedesktop.systemd1.Manager","StartTransientUnit",
                     "ssa(sv)a(sa(sv))",unit,"fail",str(len(values)),
                     *(v for row in values for v in row),"0")
    start_job=re.fullmatch(r'o "/org/freedesktop/systemd1/job/([0-9]+)"',response)
    if start_job is None or int(start_job[1])<=0:
        raise ValueError("actual transient job ID; do not repeat send")
    return int(start_job[1])


def exec_start(*argv):
    return ("ExecStart","a(sasb)","1",argv[0],str(len(argv)),*argv,"false")


def monitor(api, run, opened, where):
    """The budget monitor must be measuring before any payload unit is requested."""
    left=opened+RETURN_SECONDS+60-int(time.time())
    values=[("Description","s","Agent-Infra A2 root budget "+run),("Type","s","exec"),
            exec_start("/usr/bin/python3","-IBS",str(WATCH),run),
            ("CPUQuotaPerSecUSec","t","500000"),("MemoryMax","t",str(128*1024**2)),("MemorySwapMax","t","0"),
            ("TasksMax","t","16"),("RuntimeMaxUSec","t",str(left*1000000)),("NoNewPrivileges","b","true"),
            ("StandardOutput","s","null"),("StandardError","s","null"),
            ("Restart","s","on-failure"),("RestartUSec","t","1000000"),
            ("StartLimitIntervalUSec","t",str(RETURN_SECONDS*1_000_000)),("StartLimitBurst","u","20"),
            ("CollectMode","s","inactive-or-failed")]
    transient(api["command"],run+"-rootwatch.service",values)
    until=time.monotonic()+7
    while time.monotonic()<until:
        try:
            row=json.loads(api["read"](where/"root-watch.json"))
        except FileNotFoundError:
            time.sleep(.2)
            continue
        api["require"](row["run_id"]==run and 0<=time.time()-row["at"]<=10,"live root budget monitor")
        return
    raise ValueError("root budget monitor did not report; payload not requested")


def keep(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400),"w") as f:
        json.dump(data,f,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
    parent=os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def start(run):
    api=runpy.run_path(str(BINDING))
    require,read,command=api["require"],api["read"],api["command"]
    where,grant,bounds=api["ticket_for"](run)
    api["verify_entry"]()
    claim=json.loads(read(where/"native-running.json"))
    job=claim["global_job_id"]
    require(claim["run_id"]==run and claim["state"]=="Running" and claim["starts"]==1
            and claim["site"]=="nodeb" and re.fullmatch(r"submit@submit#[0-9]+\.0#[0-9]+",job),
            "exact resident A2 claim")
    # This file is a real one-time site-allocator receipt, not a job-authored request.
    reserve=json.loads(read(where/"site-reservation.json"))
    require(reserve["run_id"]==run and reserve["global_job_id"]==job and reserve["uid_gid"]=="@@REMOTE_OPERATOR_UID@@:@@REMOTE_OPERATOR_GID@@"
            and reserve["cpus"]==4 and reserve["memory_bytes"]==16*1024**3 and reserve["swap_bytes"]==0
            and reserve["disk_soft_bytes"]==15*1024**3 and reserve["disk_budget_bytes"]==16*1024**3
            and reserve["mounts_and_mpi_closed"] is True and reserve["return_by"]==bounds["return_by"],
            "physical reservation, input/output and MPI witness")
    stage=api["BASE"]/"stages"/run
    api["secure_dir"](stage)
    require(not os.path.lexists(stage/"case"),"single writer path starts clean")
    unit=run+".service"
    values = [
        ("Description", "s", "Agent-Infra original A2 " + run),
        ("Type", "s", "exec"),
        exec_start("/usr/bin/python3","-IBS",str(BINDING),"enter",run),
    ]
    values += dbus_values(run, grant["open_at"], int(time.time()))
    outer = {name: os.readlink("/proc/self/ns/" + name) for name in ("mnt", "ipc", "net", "user")}
    keep(where/"outer-namespaces.json", {"run_id": run, "outer_namespaces": outer})
    monitor(api, run, grant["open_at"], where)
    keep(where/"unit-intent.json",{"run_id":run,"global_job_id":job,"unit":unit,
                                   "at":int(time.time()),"possible_start":True})
    # D-Bus retains the real launch job object. Ambiguous exit always preserves the one intent.
    start_job=transient(command,unit,values)
    until=time.monotonic()+8
    while time.monotonic()<until:
        reply=command("/usr/bin/systemctl","--user","show",unit,"-p",
                      "Id,MainPID,InvocationID,ActiveState,ExecMainStartTimestampMonotonic")
        real=dict(line.split("=",1) for line in reply.splitlines() if "=" in line)
        pid=int(real.get("MainPID","0"))
        if real["Id"]==unit and real["ActiveState"]=="active" and pid>1:
            mono=int(real["ExecMainStartTimestampMonotonic"])
            actual_start=int(time.time()-time.monotonic()+mono/1000000)
            keep(where/"unit-launch.json",{"unit":unit,"job_id":start_job,"global_job_id":job,
                    "invocation_id":real["InvocationID"],"main_pid":pid,"main_start_ticks":api["proc_ticks"](pid),
                    "process_started_at":actual_start})
            api["capture"](run)
            return
        time.sleep(.2)
    raise ValueError("exact A2 MainPID unavailable; preserve single intent and reconcile existing unit")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("run")
    p.add_argument("--after-native-attestation",action="store_true",required=True)
    start(p.parse_args().run)

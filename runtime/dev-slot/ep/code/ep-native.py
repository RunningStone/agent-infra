#!/usr/bin/python3 -IBS
"""Exact local FS-only inspection and reconfiguration of the production NODEB startd."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

ENV = {"PATH":"/usr/bin:/usr/sbin","CONDOR_CONFIG":"/etc/@@NAMESPACE@@/ep.conf","LANG":"C"}
ADDRESS_FILE = Path("/state/run/.startd_address")
GATE = Path("/run/@@NAMESPACE@@/admission/99-gate.conf")
FIELDS = ("@@NAMESPACE_UPPER@@Admission","@@NAMESPACE_UPPER@@AdmissionUntil","@@NAMESPACE_UPPER@@RunId","@@NAMESPACE_UPPER@@Cluster")
A2 = Path("/run/@@NAMESPACE@@/a2-admission/99-gate.conf")
LONG_FIELDS = ("@@NAMESPACE_UPPER@@LongAdmission", "@@NAMESPACE_UPPER@@LongUntil", "@@NAMESPACE_UPPER@@LongRun", "@@NAMESPACE_UPPER@@LongContract",
               "@@NAMESPACE_UPPER@@LongGlobal", "@@NAMESPACE_UPPER@@LongCluster", "@@NAMESPACE_UPPER@@LongPriority")


def supported(path, limit, uid):
    fd = os.open(path,os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                and not info.st_mode & 0o022 and 0 < info.st_size <= limit):
            raise ValueError("protected local daemon data")
        return stream.read(limit+1).decode("ascii")


def native(*argv):
    process = subprocess.run(argv,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL,timeout=3,check=True)
    if len(process.stdout) > 32768:
        raise ValueError("large daemon response")
    return process.stdout.decode("ascii")


def main(action):
    if action not in ("probe","reload","reload-a2","inspect-all","reload-dev","inspect-dev") or os.getuid() != 64 or os.geteuid() != 64 or os.getgid() != 64:
        raise ValueError("bound local FS identity")
    address = supported(ADDRESS_FILE,4096,64).splitlines()[0]
    if (not re.fullmatch(r"<"+re.escape("@@POOL_NODEB_EP@@")+r":19620\?[A-Za-z0-9:.;_,%+?&=@/-]+>",address)
            or "sock=startd" not in address or "CCBID" in address):
        raise ValueError("local exact startd address")
    gate = dict(x.strip().split(" = ",1) for x in supported(GATE,4096,0).splitlines())
    a2 = dict(line.split(" = ", 1) for line in supported(A2,4096,0).splitlines())

    def read_gate(path,expected):
        rows = [x.split(" = ",1) for x in supported(Path(path),4096,0).splitlines()]
        values = dict(rows)
        if len(rows)!=len(values) or list(values)!=expected:
            raise ValueError("unreviewed gate fields")
        return values
    checking_dev = action in ("inspect-dev","reload-dev")
    if checking_dev:
        short = read_gate('/run/@@NAMESPACE@@/admission/97-eval-declared.conf',['@@NAMESPACE_UPPER@@EvalAdmission', '@@NAMESPACE_UPPER@@EvalUntil', '@@NAMESPACE_UPPER@@EvalRun', '@@NAMESPACE_UPPER@@EvalGlobal', '@@NAMESPACE_UPPER@@EvalCluster', '@@NAMESPACE_UPPER@@EvalContract', '@@NAMESPACE_UPPER@@EvalCpus', '@@NAMESPACE_UPPER@@EvalMemoryMiB', '@@NAMESPACE_UPPER@@EvalDiskMiB', '@@NAMESPACE_UPPER@@EvalSeconds'])
        dev = read_gate('/run/@@NAMESPACE@@/lf-dev-admission/98-gate.conf',['@@NAMESPACE_UPPER@@DevAdmission', '@@NAMESPACE_UPPER@@DevUntil', '@@NAMESPACE_UPPER@@DevRun', '@@NAMESPACE_UPPER@@DevContract', '@@NAMESPACE_UPPER@@DevGlobal', '@@NAMESPACE_UPPER@@DevCluster', '@@NAMESPACE_UPPER@@DevPriority', '@@NAMESPACE_UPPER@@DevKey', '@@NAMESPACE_UPPER@@DevCpu', '@@NAMESPACE_UPPER@@DevMemory', '@@NAMESPACE_UPPER@@DevDisk', '@@NAMESPACE_UPPER@@DevWall'])
    fields_wanted = LONG_FIELDS if action == "reload-a2" else FIELDS
    if action in ("reload","reload-a2","reload-dev"):
        native("/usr/sbin/condor_reconfig","-addr",address)
    end = time.monotonic()+6
    while True:
        fields = native("/usr/bin/condor_config_val","-address",address,*fields_wanted).splitlines()
        values = [(a2 if action == "reload-a2" else gate)[name] for name in fields_wanted]
        all_gates = (gate,short,a2,dev) if checking_dev else ()
        live = [native("/usr/bin/condor_config_val","-address",address,*source).splitlines()
                for source in all_gates]
        if fields == values and all(current==list(source.values())
                                    for current,source in zip(live,all_gates)):
            break
        if time.monotonic() >= end:
            raise ValueError("native startd does not show protected gate")
        time.sleep(.25)
    ads = json.loads(native("/usr/bin/condor_status","-direct",address,"-json","-attributes",
                            "Name,Machine,DaemonStartTime,MyAddress,State,Activity,Cpus,Memory,Disk,Gpus"))
    expected = {"slot1@@@REMOTE_MACHINE@@", "slot2@@@REMOTE_MACHINE@@"}
    if checking_dev:
        expected.add("slot3@@@REMOTE_MACHINE@@")
    elif type(ads) is list:
        ads = [item for item in ads if item.get("Name") in expected]
    if (type(ads) is not list or len(ads) != len(expected) or
            {item["Name"] for item in ads} != expected or
            any(item["Machine"] != "@@REMOTE_MACHINE@@" or item["MyAddress"] != address for item in ads)):
        raise ValueError("unexpected local native inventory")
    lookup = {item["Name"].split("@")[0]:item for item in ads}
    report = {"site":"nodeb", "source":"local-fs-direct-startd",
              "gate": gate if action == "reload-a2" else dict(zip(FIELDS,fields)),
              "slot":lookup["slot1"]}
    if action in ("reload-a2","inspect-all"):
        report.update(a2_gate=a2, a2_slot=lookup["slot2"])

    if checking_dev:
        slot = lookup["slot3"]
        if (slot["Cpus"],slot["Memory"],slot["Gpus"]) != (8, 16384, 0) or slot["Disk"] < 31457280:
            raise ValueError("dev capacity")
        report.update(short_gate=short,dev_gate=dev,dev_slot=slot,a2_gate=a2,a2_slot=lookup["slot2"])
    print(json.dumps(report,sort_keys=True))



if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError):
        sys.exit("@@NAMESPACE@@ local startd readback refused")

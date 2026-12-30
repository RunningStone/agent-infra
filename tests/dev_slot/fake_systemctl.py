#!/usr/bin/python3
"""安装测试用的假 systemctl --user。会引发 reload 的写法一律报错，并把现有 Runner 的限额改回 4 GiB，让测试看得见。"""
import json
import sys
import time
from pathlib import Path

H = Path.home()
S, U = H/"units.json", H/".config/systemd/user"
a = sys.argv[2:]
x = json.loads(S.read_text())
if a[0] == "show":
    now = int(time.monotonic()*1e6)                             # 看门狗一直在喂，除非测试另写了一个时刻
    u = dict(dict(WatchdogTimestampMonotonic=now, LoadState="loaded" if (U/a[1]).exists() else "not-found", ActiveState="inactive", MainPID="0", NeedDaemonReload="no"), **x["units"].get(a[1], {}))
    print("\n".join(k+"="+str(u.get(k, "")) for k in a[2].partition("=")[2].split(",")))
elif a[0] in ("daemon-reload", "enable", "disable", "mask", "edit", "set-property", "revert"):
    (H/"cg/r/memory.max").write_text("4294967296\n")
    sys.exit("this reloads the user manager")
elif a[0] in ("start", "stop"):
    if a[0] == "start" and not (U/a[1]).exists():
        sys.exit("no unit")
    x["units"][a[1]] = dict(ActiveState="active", MainPID="7", FragmentPath=str(U/a[1]), MemoryMax="268435456", CPUQuotaPerSecUSec="500ms", ControlGroup="/site",
                               ActiveEnterTimestampMonotonic=int(time.monotonic()*1e6-1e6)) if a[0] == "start" else {}
    if a[0] == "start":
        p = H/".agent-infra-resident/resident-example-v1/lf-site/ledger/dev-occupancy.json"
        p.write_text(json.dumps(dict(at=int(time.time()), revision=1, jobs=[])))
else:
    sys.exit("unexpected systemctl verb "+a[0])
S.write_text(json.dumps(x))

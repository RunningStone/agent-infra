#!/usr/bin/python3
"""安装测试用的假 docker。状态在 $HOME/docker.json；$HOME/docker-fault 写一个命令名，那个命令就失败。"""
import json
import sys
from pathlib import Path

H = Path.home()
S = H/"docker.json"
a = sys.argv[3:]                                                # 跳过 --host unix://…
x = json.loads(S.read_text())


def save():
    S.write_text(json.dumps(x))


def find(name):
    for k, c in x["c"].items():
        if name in (k, c["Name"].lstrip("/")):
            return c
    sys.exit("no such container")


fault = (H/"docker-fault").read_text().strip() if (H/"docker-fault").exists() else ""
x["log"].append(a[0]+" "+(a[-1] if a[0] != "create" else ""))
save()
if fault == a[0]:
    sys.exit("fault "+fault)
if a[0] == "inspect":
    print(json.dumps([x["image"] if a[2] == "image" else find(a[3])]))
elif a[0] == "ps":
    print("\n".join(k for k, c in x["c"].items() if c["Name"] == a[a.index("--filter")+1][len("name=^"):-1]))
elif a[0] == "create":
    c, opt, i = json.loads(json.dumps(x["c"][x["old"]])), {}, 1
    while a[i].startswith("--"):
        if "=" in a[i] or a[i] == "--read-only":
            opt.setdefault(a[i].split("=")[0], []).append(a[i].partition("=")[2])
            i += 1
        else:
            opt.setdefault(a[i], []).append(a[i+1])
            i += 2
    c.update(Id="c"*64, Name="/"+opt["--name"][0], State=dict(Status="created", Running=False))
    c["HostConfig"].update(
        Memory=int(opt["--memory"][0]), MemorySwap=int(opt["--memory-swap"][0]), NanoCpus=round(float(opt["--cpus"][0])*1e9),
        PidsLimit=int(opt["--pids-limit"][0]), CapDrop=opt["--cap-drop"], SecurityOpt=opt["--security-opt"], ReadonlyRootfs="--read-only" in opt,
        OomScoreAdj=int(opt.get("--oom-score-adj", ["0"])[0]), Tmpfs=dict(t.split(":", 1) for t in opt["--tmpfs"]),
        LogConfig=dict(Type=opt["--log-driver"][0], Config=dict(o.split("=", 1) for o in opt["--log-opt"])))
    c["Mounts"] = []
    for m in opt["--mount"]:
        f = dict(p.partition("=")[::2] for p in m.split(","))
        row = dict(Type=f["type"], Source=f["src"], Destination=f["dst"], RW="readonly" not in f)
        if f["type"] == "volume":
            row.update(Name=f["src"], Source="/volumes/"+f["src"])
        elif not Path(f["src"]).is_dir():
            sys.exit("bind source missing: "+f["src"])
        c["Mounts"].append(row)
    c["Config"].update(User=opt["--user"][0], Entrypoint=opt["--entrypoint"], Cmd=a[i+1:], Hostname=opt["--hostname"][0])
    x["c"][c["Id"]] = c
    save()
    print(c["Id"])
elif a[0] in ("stop", "start"):
    c, up = find(a[-1]), a[0] == "start"
    if up and any(k["State"]["Running"] for k in x["c"].values()):
        sys.exit("address in use")
    c["State"].update(Status="running" if up else "exited", Running=up)
    save()
elif a[0] == "exec":
    c = find(a[a.index("/usr/bin/python3")-1])
    if not c["State"]["Running"] or x.get("mute") == c["Id"]:
        sys.exit("not running, or it does not answer")
    if a[-1] in ("inspect-all", "inspect-dev"):
        three = any(m["Destination"].endswith("lf-dev-admission") for m in c["Mounts"])
        if a[-1] == "inspect-dev" and not three:
            sys.exit("unknown verb")

        def ad(k):
            return dict(Name="slot%d@test" % k, State="Unclaimed", Activity=x.get("activity", "Idle"), DaemonStartTime=len(x["log"]), MyAddress="<fake>")
        row = dict(slot=ad(1), a2_slot=ad(2), gate=dict(AGENTINFRAAdmission="FALSE"), a2_gate=dict(AGENTINFRALongAdmission=x.get("a2_gate", "FALSE")))
        if a[-1] == "inspect-dev":
            row.update(dev_slot=ad(3), dev_gate=dict(AGENTINFRADevAdmission=x.get("dev_gate", "FALSE")))
        print(json.dumps(row))
elif a[0] == "top":
    if not find(a[1])["State"]["Running"]:
        sys.exit("not running")
    looks = x.get("top") or [[]]                                # 一次一行；最后一行一直用
    now = looks[0]
    x["top"] = looks[1:] or looks
    save()
    print("PID COMMAND")
    for n, line in enumerate(now):
        print(100+n, line)
else:
    sys.exit("unexpected docker verb "+a[0])

"""Renew only the old short brokers' lease fields in the hot branch, preserving their work keys."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

GEN = "@@GENERATION@@"
SITE = {
    "mac": (int("@@MAC_OPERATOR_UID@@"), Path("@@GUEST_HOME@@/@@GUEST_BROKER_DOTDIR@@/state/profile.json"),
            "@@NAMESPACE@@-prod-mac-broker-v2.service", Path("@@GUEST_HOME@@/@@GUEST_BROKER_DOTDIR@@/broker-code/broker.py")),
    "nodeb": (int("@@REMOTE_OPERATOR_UID@@"), Path("@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@")/GEN/"nodeb/profile.json",
             "@@NAMESPACE@@-prod-nodeb-broker-v1.service", Path("@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@")/GEN/"nodeb/code/broker.py"),
}
CTRL = "/usr/bin/systemctl"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def profile(path, uid):
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= 4096,"sealed old broker profile")
        return stream.read(4097)


def atomic(path, data, replace):
    target = path.with_name("." + path.name + "." + str(os.getpid())) if replace else path
    with os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400),"wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if replace:
        os.replace(target,path)
    fd = os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def current(unit, program, path):
    args = [CTRL,"--user","show","-p","MainPID,Id,ActiveState,ExecStart","--",unit]
    uid=os.getuid()
    raw = subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, timeout=4,
                         env={"PATH":"/usr/bin:/bin","LANG":"C","XDG_RUNTIME_DIR":f"/run/user/{uid}",
                              "DBUS_SESSION_BUS_ADDRESS":f"unix:path=/run/user/{uid}/bus"}).stdout.decode()
    value = dict(line.split("=",1) for line in raw.splitlines())
    expected = f"/usr/bin/python3 -IBS {program} serve {path}"
    need(value["Id"]==unit and value["ActiveState"]=="active" and f"argv[]={expected} ;" in value["ExecStart"],
         "original broker service identity")
    return int(value["MainPID"])


def run(site, req):
    uid,path,unit,program = SITE[site]
    need(os.getuid()==os.geteuid()==uid and req["generation"]==GEN and req["site"]==site
         and sha256(program.read_bytes()).hexdigest() == req["broker_sha256"],"pinned hot-compatible broker")
    now = int(time.time())
    need(now < req["effective_until"] <= req["common_not_after"] <= now+86400,"bounded identity lease")
    before = current(unit,program,path)
    raw = profile(path,uid)
    old = json.loads(raw)
    need(before > 1 and before == req["pid"] and old["generation"]==GEN and old["ep_id"]==req["ep_id"],
         "same short broker and bounded lease")
    batch = req["batch"]
    need(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",batch),"original generation batch name")
    evidence = path.parent/("lease-"+batch+"-prior.json")
    rollback = req.get("rollback") is True
    if not evidence.exists():
        if rollback:
            need(old["lease_end"] == req["effective_until"], "unchanged prior short broker")
            return {"site": site, "pid": before, "ep_id": old["ep_id"], "effective_until": old["lease_end"],
                    "observed_at": int(time.time()), "profile_sha256": sha256(raw).hexdigest()}
        need(old["lease_end"] <= req["effective_until"], "never increase authority by replay")
        atomic(evidence,raw,False)
    prior = profile(evidence, uid)
    original = json.loads(prior)
    expected = (json.dumps({**original, "lease_end":req["forward_until"] if rollback else req["effective_until"]},
                           sort_keys=True,separators=(",",":"))+"\n").encode()
    need(raw in (prior, expected), "only exact same-batch broker profile")
    data = prior if rollback else expected
    if rollback and raw != prior:
        need(original["lease_end"] == req["effective_until"], "return to exact recorded previous lease")
        marker = path.parent / "hot-lease-rollback.json"
        permit = {"site": site, "batch": batch, "pid": before, "generation": GEN,
                  "from_sha256": sha256(expected).hexdigest(), "to_sha256": sha256(prior).hexdigest(),
                  "not_after": min(int(time.time())+45, original["lease_end"])}
        atomic(marker, (json.dumps(permit,sort_keys=True)+"\n").encode(), True)
    if raw != data:
        atomic(path,data,True)
    target = path.parent/"hot-lease-loaded.json"
    until = time.monotonic()+5
    while time.monotonic()<until:
        try:
            seen = json.loads(profile(target,uid))
            if (seen["pid"]==before and seen["lease_end"]==req["effective_until"]
                and seen["profile_sha256"]==sha256(data).hexdigest() and current(unit,program,path)==before):
                return {"site":site,"pid":before,"ep_id":old["ep_id"],"effective_until":seen["lease_end"],
                        "observed_at":int(time.time()),"profile_sha256":seen["profile_sha256"]}
        except FileNotFoundError:
            pass
        time.sleep(.2)
    raise ValueError("existing short broker did not load the same epoch")


if __name__ == "__main__":
    os.umask(0o077)
    data = sys.stdin.buffer.read(4097)
    need(len(sys.argv)==2 and 0<len(data)<=4096,"short broker fixed request")
    print(json.dumps(run(sys.argv[1],json.loads(data)),sort_keys=True))

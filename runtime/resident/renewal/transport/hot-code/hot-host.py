"""Fixed host operations for the production controller's in-process TLS promotion."""
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

GEN = "@@GENERATION@@"
SITE = {"mac": (int("@@MAC_OPERATOR_UID@@"), "@@MAC_HOME@@"), "nodeb": (int("@@REMOTE_OPERATOR_UID@@"), "@@NODEB_HOME@@")}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def private(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and info.st_uid == os.getuid() and info.st_nlink == 1
         and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and 0 < info.st_size <= 32768,
         "trusted host rotation file")
    return path.read_bytes()


def keep(path, obj):
    if os.path.lexists(path):
        need(json.loads(private(path)) == obj, "same prior hot operation")
        return
    with os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400),"w") as stream:
        json.dump(obj,stream,sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    parent=os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def command(*argv):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=12).stdout


def main():
    site, action = sys.argv[1:]
    uid, home = SITE[site]
    need(os.geteuid() == os.getuid() == uid, "same trusted host owner")
    root = Path(home)/"@@RESIDENT_DOTDIR@@"/GEN/"transport"
    info=root.lstat()
    need(root.resolve(strict=True)==root and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700,
         "private locator tree")
    package = root/"hot-code"
    # Controller pin, checked before invoking any persistent host-side program.
    request = json.loads(sys.stdin.buffer.read(131073))
    if action != "inspect":
        lock = os.open(root / ".hot-rotation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        info = os.fstat(lock)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600, "same host mutation lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(time.time() < request["end"], "current rotation window")
    for name in ("phase-pointer.py","hot-relay.py","hot-epochs.py","relay-data-route.py"):
        p = root/name if name=="relay-data-route.py" else package/name
        need(sha256(p.read_bytes()).hexdigest()==request["code"][name], "exact hot code digest")
    locator=json.loads(private(root/"locator-envelope.json"))
    old=json.loads(private(root/"hot-epochs.json"))
    loaded=json.loads(private(root/"hot-epochs.loaded.json"))
    now=int(time.time())
    need(locator["generation"]==old["generation"]==loaded["generation"]==GEN and
         locator["site"]==old["site"]==loaded["site"]==site and
         locator["not_before"]<=now<locator["not_after"] and
         locator["not_after"]>=request["return_by"] and
         not os.path.lexists(root/"STOP"),"independent locator must cover writer return")
    stock=json.loads(private(root/"gateway.json"))
    need(stock["site"]==site and stock["not_after"]==locator["not_after"],"gateway uses the same locator")
    def selected(role, pid):
        need(type(pid) is int and pid>1, "actual identity process PID")
        record=command("/bin/ps","-ww","-p",str(pid),"-o","uid=,command=").decode().strip().split(None,1)
        need(len(record)==2 and int(record[0])==uid and
             str(package/"hot-relay.py")+" "+role+" " in record[1], "actual non-retiring program")
    if action == "inspect" and request.get("discover") is True:
        # Ordinary inspect and all mutations still require the original selected() checks.
        def manager(role, config):
            name = "@@NAMESPACE@@-prod-" + role + "-v1.service"
            if site == "nodeb":
                meta = command("/usr/bin/systemctl", "--user", "show", "-p", "ActiveState,MainPID", name)
                view = dict(line.split("=", 1) for line in meta.decode().splitlines())
                need(view["ActiveState"] == "active", "not active")
                pid = int(view["MainPID"])
            else:
                label = "gui/%d/local.@@ACCOUNT@@.@@NAMESPACE@@.production-mac-%s" % (uid, role)
                meta = command("/bin/launchctl", "print", label).decode()
                hit = re.findall(r"(?m)^\s*pid = ([0-9]+)$", meta)
                need(len(hit) == 1, "no unique launchd PID")
                pid = int(hit[0])
            selected(role, pid)
            argv = [str(package/"hot-relay.py"), role, str(root/config), "--route-sha256",
                    request["code"]["relay-data-route.py"], "--locator-envelope", str(root/"locator-envelope.json"), "--execute"]
            if site == "nodeb":
                actual = (Path("/proc")/str(pid)/"cmdline").read_bytes().rstrip(b"\0").decode().split("\0")
                need(actual == ["/usr/bin/python3", "-IBS", *argv], "relay argv drift")
            else:
                args = meta.partition("arguments = {")[2].partition("}")[0]
                need([x.strip() for x in args.splitlines() if x.strip()] == ["/usr/bin/python3", "-IBS", *argv],
                     "launchd relay argv drift")
                need(command("/bin/ps","-ww","-p",str(pid),"-o","command=").decode().strip().endswith(
                    " -IBS " + " ".join(argv)), "mac relay command drift")
            return pid
        gateway = manager("gateway", "gateway.json")
        need(manager("tls", "hot-epochs.json") == loaded["pid"], "old TLS readback")
        print(json.dumps(dict(site=site, generation=GEN, locator_end=locator["not_after"], gateway_pid=gateway,
                              pointer=old, loaded=loaded, pointer_hash=sha256(private(root/"hot-epochs.json")).hexdigest(),
                              observed_at=now)))
        return
    selected("tls",loaded["pid"])
    need(loaded["pid"] == request["tls_pids"][site], "original hot TLS process")
    gateway_pid=request["gateway_pids"][site]
    selected("gateway",gateway_pid)
    snapshot={"site":site,"generation":GEN,"locator_end":locator["not_after"],"gateway_pid":gateway_pid,
              "pointer":old,"loaded":loaded,"observed_at":now}
    if action == "inspect":
        print(json.dumps(snapshot))
        return
    batch=request["batch"]
    need(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",batch) and re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",request["previous"]),"exact batch")
    where=root/("hot-"+batch)
    if action=="prepare":
        need(old["active"]==request["previous"],"same old epoch")
        where.mkdir(mode=0o700, exist_ok=True)
        need(where.resolve(strict=True) == where and where.stat().st_uid == uid
             and stat.S_IMODE(where.stat().st_mode) == 0o700, "private same-batch preparation")
        proof=request["pair"]
        need(proof["generation"]==GEN and proof["batch"]==batch and proof["port"]==19641
             and proof["lanes"]==["C","S","E"],"reviewed original data lanes")
        pair_file=where/"tls-pair.json"
        keep(pair_file,proof)
        profile=root/("hot-"+batch+".json")
        end=request["transport_end"]
        need(now+120<end<=proof["not_after"]<=locator["not_after"],"approved short TLS interval")
        keep(profile,{**proof["profiles"][site],"generation":GEN,"site":site,"tls_uid":uid,
                      "gateway_uid":uid,"stop_file":str(root/"STOP"),"not_after":end})
        leaf={"batch":batch,"profile":str(profile),"issued_at":request["issued_at"],
              "expires_at":proof["not_after"],"transport_not_after":end,"pair":str(pair_file),
              "pair_sha256":sha256(private(pair_file)).hexdigest()}
        previous=[e for e in old["epochs"] if e["batch"]==old["active"]]
        need(len(previous)==1,"one existing active epoch")
        desired={**old,"epochs":[previous[0],leaf]}
        incoming=where/"prepare.json"
        keep(incoming,desired)
        print(command("/usr/bin/python3","-IBS",str(package/"phase-pointer.py"),site,"prepare",str(incoming)).decode())
        return
    if action=="promote":
        need(old["active"] in (request["previous"], batch), "original transitional epochs")
        for peer in SITE:
            note=request["prepared"][peer]
            need(note["site"]==peer and note["generation"]==GEN and note["old"]==request["previous"]
                 and note["next"]==batch and note["loaded_dual_overlap"] is True,
                 "two actual prepared receipts")
            keep(where/("prepared-"+peer+".json"),note)
        incoming=where/"promote.json"
        keep(incoming,{**old,"active":batch})
        print(command("/usr/bin/python3","-IBS",str(package/"phase-pointer.py"),site,"promote",str(incoming)).decode())
        return
    if action in ("rollback", "discard"):
        need(old["active"] in (request["previous"], batch), "cannot restore a foreign active epoch")
        epochs = {item["batch"]:item for item in old["epochs"]}
        predecessor = epochs[request["previous"]]
        need(now + 45 < predecessor["transport_not_after"] <= request["previous_end"],
             "previous TLS remains usable")
        if batch not in epochs:
            need(old["active"] == request["previous"], "prior transport already selected")
            print(json.dumps(snapshot))
            return
        if action == "rollback" and old["active"] == request["previous"]:
            print(json.dumps(snapshot))
            return
        if action == "discard":
            need(old["active"] == request["previous"], "both sites must select the predecessor before discard")
        earlier = {**old, "active":request["previous"],
                   "epochs":old["epochs"] if action == "rollback" else [predecessor]}
        incoming = where/(action + ".json")
        keep(incoming, earlier)
        print(command("/usr/bin/python3", "-IBS", str(package/"phase-pointer.py"),
                      site, action, str(incoming)).decode())
        return
    raise ValueError("unsupported host rotation operation")


if __name__=="__main__":
    os.umask(0o077)
    try:main()
    except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):
        sys.exit(2)

"""Runs on the end where the broker is, sent there by restart_broker.py. Everything is asked before the first change."""
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

HOME = Path.home()
ENDS = {
    "mac": dict(uid=int("@@MAC_OPERATOR_UID@@"), root=HOME/"@@GUEST_BROKER_DOTDIR@@", code="broker-code/broker.py", state="state", unit="@@NAMESPACE@@-prod-mac-broker-v2",
                cpu="5%", memory="96M", docker=["/usr/bin/docker", "--host", "unix:///run/docker.sock"],
                gate="@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n"),
    "nodeb": dict(uid=int("@@REMOTE_OPERATOR_UID@@"), root=HOME/"@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb", code="code/broker.py", state=".", unit="@@NAMESPACE@@-prod-nodeb-broker-v1",
                 cpu="10%", memory="64M", docker=[str(HOME/"@@REMOTE_ROOTLESS_DOCKER_REL@@"), "--host", "unix:///run/user/@@REMOTE_OPERATOR_UID@@/docker.sock"],
                 gate="@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n@@NAMESPACE_UPPER@@RunId = UNDEFINED\n@@NAMESPACE_UPPER@@JobGlobalId = UNDEFINED\n@@NAMESPACE_UPPER@@Cluster = -1\n"),
}
STOPPED = False


def need(good, words):
    if not good:
        raise ValueError(words)


def run(*argv, checked=True):
    uid = os.getuid()
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(HOME), "LANG": "C", "XDG_RUNTIME_DIR": "/run/user/%d" % uid,
                               "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/%d/bus" % uid})
    need(done.returncode == 0 or not checked, "%s 退出码 %d" % (" ".join(argv[:4]), done.returncode))
    return done.stdout.decode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def put(path, data, mode):
    spare = path.with_name("."+path.name+".next")
    spare.unlink(missing_ok=True)
    with os.fdopen(os.open(spare, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(spare, path)


def unit(name):
    text = run("/usr/bin/systemctl", "--user", "show", name+".service", "-p", "LoadState,ActiveState,MainPID,ExecStart,FragmentPath")
    row = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    return {**row, "MainPID": int(row["MainPID"])}


def settled(name):
    until=time.monotonic()+90
    while True:
        row=unit(name)
        if row["ActiveState"] not in ("activating","deactivating"):
            return row
        need(time.monotonic()<until, "broker 90 秒后仍在启停")
        time.sleep(.5)


def stop_broker(name, old, argv):
    """The EP may already be down. Stop only the registered unit and wait for its original pid."""
    pid = old["MainPID"]
    if pid:
        need(pid > 1 and "argv[]="+" ".join(argv)+" ;" in old["ExecStart"], "未知的 broker 进程")
        run("/usr/bin/systemctl", "--user", "stop", name+".service")
    end = time.monotonic()+30
    while True:
        if not settled(name)["MainPID"]:
            if not pid:
                return
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
        need(time.monotonic()<end, "原 broker 尚未退出")
        time.sleep(.25)


def main(ask):
    global STOPPED
    end = ENDS[ask["site"]]; root, state = end["root"], end["root"]/end["state"]
    need(os.getuid() == os.geteuid() == end["uid"] and root.resolve(strict=True) == root, "不是这一端的账户或目录")
    code, profile, socket = root/end["code"], state/"profile.json", state/"ep-bridge/request.sock"
    row = json.loads(profile.read_bytes())
    need(row["generation"] == "@@GENERATION@@" and re.fullmatch("[0-9a-f]{64}", row["ep_id"]), "broker 的 profile.json 不是认得的样子")
    old = settled(end["unit"])
    seen = run(*end["docker"], "container", "inspect", "--format", "{{.Id}} {{.State.Running}} {{.State.StartedAt}}", row["ep_id"], checked=False).split()
    running = seen[:2] == [row["ep_id"], "true"]
    shut = (root/"admission/99-gate.conf").read_text() == end["gate"]
    fences = [str(path.name) for path in (root/"STOP", state/"STOP") if os.path.lexists(path)]
    have = code.read_bytes(); want = base64.b64decode(ask["program"]) if "program" in ask else have
    facts = {"site": ask["site"], "pid": old["MainPID"], "active": old["ActiveState"] == "active", "ep_id": row["ep_id"], "ep_running": running,
             "ep_started": seen[2] if running else None, "lease_end": row["lease_end"], "gate_closed": shut, "stop_marks": fences,
             "broker_sha256": sha(have), "wanted_sha256": sha(want), "observed_at": int(time.time())}
    if ask["look"] or (ask.get("ensure") and old["MainPID"]):
        return facts
    if ask.get("stop"):
        need(shut and not fences, "门未关或有停止标记")
        stop_broker(end["unit"],old,["/usr/bin/python3", "-IBS", str(code), "serve", str(profile)])
        return {**facts, "pid":0, "active":False}
    need(running, "profile.json 里的执行容器没有在跑")
    need(shut, "这一端的门还开着，有作业可能正在用 broker")
    need(not fences, "立着停止标记："+"、".join(fences))
    need(row["lease_end"] > time.time()+60, "broker 的期限马上到，或已经过了")
    compile(want, str(code), "exec")
    argv = ["/usr/bin/python3", "-IBS", str(code), "serve", str(profile)]
    need(not old["MainPID"] or "argv[]="+" ".join(argv)+" ;" in old["ExecStart"], "在跑的 broker 不是认得的那一个")
    kept = root/("broker-before-%d" % int(time.time()))
    kept.mkdir(mode=0o700)
    put(kept/"broker.py", have, 0o400); put(kept/"profile.json", profile.read_bytes(), 0o400)
    # From here on the broker may be down.
    STOPPED = True
    run("/usr/bin/systemctl", "--user", "stop", end["unit"]+".service", checked=bool(old["MainPID"]))
    need(not unit(end["unit"])["MainPID"], "broker 停不下来")
    if want != have:
        put(code, want, 0o400)
    if os.path.lexists(socket):
        need(stat.S_ISSOCK(socket.lstat().st_mode), "request.sock 不是套接字")
        os.rename(socket, kept/"request.sock")
    run("/usr/bin/systemctl", "--user", "reset-failed", end["unit"]+".service", checked=False)
    if unit(end["unit"])["LoadState"] == "loaded":          # a unit with a file of its own; otherwise it is gone once it has stopped
        run("/usr/bin/systemctl", "--user", "start", end["unit"]+".service")
    else:
        run("/usr/bin/systemd-run", "--user", "--unit="+end["unit"], "--property=Type=exec", "--property=Restart=no",
            "--property=CPUQuota="+end["cpu"], "--property=MemoryMax="+end["memory"], *argv)
    until = time.monotonic()+12
    while True:
        now = unit(end["unit"])
        if now["ActiveState"] == "active" and now["MainPID"] not in (0, old["MainPID"]) and os.path.lexists(socket):
            time.sleep(1)                                    # one that refuses its profile ends at once
            if unit(end["unit"])["MainPID"] == now["MainPID"]:
                break
        need(time.monotonic() < until, "broker 没有起来，原来的程序和配置在 "+kept.name)
        time.sleep(.3)
    need(json.loads(profile.read_bytes()) == row and sha(code.read_bytes()) == sha(want), "重启期间程序或配置被别人换过")
    return {**facts, "old_pid": old["MainPID"], "pid": now["MainPID"], "active": True, "broker_sha256": sha(want), "kept": kept.name, "observed_at": int(time.time())}


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(json.dumps(main(json.load(sys.stdin)), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, IndexError, SyntaxError, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, ValueError) else type(error).__name__+" "+str(getattr(error, "strerror", "") or ""), file=sys.stderr)
        sys.exit(3 if STOPPED else 1)

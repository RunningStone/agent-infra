"""Is the Mac's Linux guest there? Seen from outside, and only asked. Two programs need the same answer: reboot_watch.py may start a dead guest again, and resident_notice.py has to tell a guest that is down from an Alertmanager that is down alone."""
import json
import os
from pathlib import Path
import subprocess

GUEST, LIMA = "default", "colima"       # its name for Colima, and the name of its folder underneath
COMING = 180                            # seconds that somebody's start or stop of it may take
OWN = Path(__file__).resolve()


class Unsure(ValueError):
    """It cannot be told. Never to be taken for "down"."""


def need(ok, words):
    if not ok:
        raise Unsure(words)


def ask(argv, seconds, codes=(0,)):
    """(what it printed, what it complained about)"""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds,
                              env={"PATH": "@@LOCAL_BIN_DIR@@:/usr/bin:/bin", "HOME": os.path.expanduser("~"), "LANG": "C"})
    except (OSError, subprocess.SubprocessError) as error:
        raise Unsure("%s 没有回答：%s" % (Path(argv[0]).name, type(error).__name__)) from None
    need(done.returncode in codes, "%s 没成，退出码 %d" % (Path(argv[0]).name, done.returncode))
    return done.stdout.decode(errors="replace"), done.stderr.decode(errors="replace")


def answers():
    """Docker in the guest."""
    try:
        return bool(ask(["@@DOCKER_BIN@@", "--host", "unix://%s/.colima/%s/docker.sock" % (os.path.expanduser("~"), GUEST), "version", "--format", "{{.Server.Version}}"], 10)[0].strip())
    except Unsure:
        return False


def lasted(age):
    """[[days-]hours:]minutes:seconds, as ps says it."""
    days, _, rest = age.rpartition("-")
    total = 0
    for part in rest.split(":"):
        total = total*60+int(part)
    return total+86400*int(days or 0)


def loaded():
    """Whether launchd has its agent. That it calls the agent running says nothing about the guest: the agent outlives it."""
    found = [path.stem for path in (Path(os.path.expanduser("~"))/"Library/LaunchAgents").glob("*.colima-%s.plist" % GUEST) if path.name[0] != "."]
    need(len(found) == 1, "虚拟机的启动项应该正好一份，现在是 %d 份" % len(found))
    said, complaint = ask(["/bin/launchctl", "print", "gui/%d/%s" % (os.getuid(), found[0])], 10, (0, 113))
    need(said or "Could not find service" in complaint, "launchctl 说不清虚拟机的启动项在不在")
    return bool(said)


def guest():
    """"up": Docker answers. "coming": somebody starts or stops it right now. "dead": it is down although its agent is loaded. "away": its agent is not loaded either, so most likely a person has stopped it.
    Down means that Docker is silent and three more signs agree: Colima calls it stopped, it has no process, nobody has its disks open. What cannot be read or does not agree raises Unsure."""
    if answers():
        return "up"
    listing = ask(["@@COLIMA_BIN@@", "list", "--json"], 15)[0]
    try:
        status = {row["name"]: row["status"] for row in map(json.loads, listing.splitlines())}
    except (ValueError, KeyError, TypeError):
        raise Unsure("colima list 的回答读不懂") from None
    need(status.get(GUEST) in ("Running", "Stopped"), "colima list 说不清虚拟机停没停")
    others, process, seen = {word for name in status if name != GUEST for word in (name, "colima-"+name)}, False, set()
    for line in ask(["/bin/ps", "-axww", "-o", "pid=,etime=,command="], 10)[0].splitlines():
        pid, age, command = (line.split(None, 2)+["", ""])[:3]
        words = command.split()
        seen.add(pid)
        if words and Path(words[0]).name in ("colima", "limactl"):
            process = process or "hostagent" in words and "/_lima/%s/ha.pid" % LIMA in command
            if {"start", "stop", "restart", "delete"} & set(words) and not others & set(words) and lasted(age) < COMING:
                return "coming"
    need(str(os.getpid()) in seen, "ps 没有答全")
    lima = Path(os.path.expanduser("~"))/".colima/_lima"
    with open(OWN):                     # so that one name at least has to be in the answer
        said, complaint = ask(["/usr/sbin/lsof", "-nPw", "-Fpn", "--", str(OWN), str(lima/LIMA/"disk"), str(lima/"_disks"/LIMA/"datadisk")], 20, (0, 1))
    names = {row[1:] for row in said.splitlines() if row.startswith("n")}
    need(not complaint and str(OWN) in names, "lsof 说不清虚拟机的磁盘有没有人开着")
    signs = {"colima list 说在跑": status[GUEST] == "Running", "有它的进程": process, "它的磁盘有人开着": names != {str(OWN)}}
    need(not all(signs.values()), "Docker 不应答，但虚拟机还在")
    need(not any(signs.values()), "几样证据对不上："+"、".join(name for name, there in signs.items() if there))
    return "dead" if loaded() else "away"


if __name__ == "__main__":
    try:
        print(guest())
    except Unsure as error:
        raise SystemExit("说不清："+str(error))

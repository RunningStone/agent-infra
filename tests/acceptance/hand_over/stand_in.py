#!/usr/bin/python3
"""交接隔离试验的替身，只在测试虚拟机的两个容器里用，见 docs/ACCEPTANCE.md。

    launchctl <...>      当 Mac 的那个容器里的 launchctl：登记、撤下、查进程号
    stand_in.py mac      它背后常驻的程序，照登记起进程；同时当 开发平台，答门、排队和报到。接了真平台就不当，只在旁边看着它
    stand_in.py site     当远端节点 node-b 的那个容器里的现场服务：收下开位申请，记下来，不真开位"""
import json
import os
import plistlib
import socket
import socketserver
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

NOTES = Path.home() / "trial"                   # 替身写下的记录、步骤改的数，都在这里
CONTROL = str(Path.home() / "launchctl.sock")
IDLE = ["/bin/sleep", "infinity"]
# 真 Mac 上一直在跑的几个：监督器、远端驱动、现有 Runner。这里只占名字和进程号。最后一条让远端节点看得到平台
ALWAYS = {"local.acceptance.agentinfra.supervisor": IDLE, "local.acceptance.agent-infra.remote-driver": IDLE, "local.agent-infra.mac-runner": IDLE,
          "trial.tunnel": ["/usr/bin/ssh", "-NT", "-oBatchMode=yes", "-oExitOnForwardFailure=yes", "-oServerAliveInterval=5", "-R18090:127.0.0.1:18090", "acceptance@node-b"]}


def note(name, *words):
    with open(NOTES / name, "a") as stream:
        print("%.2f" % time.time(), *words, file=stream)


class Entry:
    """launchd 的一条登记。every 是隔多少秒起一次，0 是没了就再起。"""
    def __init__(self, words, every=0, env=()):
        self.words, self.every, self.env, self.process, self.due, self.leaving = words, every, dict(env), None, 0, False

    def look(self):
        """该起就起。返回这一条还在不在。"""
        if self.process and self.process.poll() is not None:
            self.process = None
        if not self.leaving and not self.process and time.monotonic() >= self.due:
            self.due = time.monotonic() + (self.every or 1)
            with open(NOTES / "launchd.log", "ab") as log:
                self.process = subprocess.Popen(self.words, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env={**os.environ, **self.env}, start_new_session=True)
        return bool(self.process) or not self.leaving


def launchctl(entries, words):
    """(退出码, 输出)。退出码照真的 launchctl：不认识这个名字是 113，已经在是 5，还没退干净是 36。"""
    verb, name = words[0], words[-1].rsplit("/", 1)[-1]
    if verb == "bootstrap":
        spec = plistlib.loads(Path(words[-1]).read_bytes())
        if spec["Label"] in entries:
            return 5, ""
        entries[spec["Label"]] = Entry(spec["ProgramArguments"], spec.get("StartInterval", 0), spec.get("EnvironmentVariables", {}))
        return 0, ""
    if words == ["list"]:
        return 0, "PID\tStatus\tLabel\n" + "".join("%s\t0\t%s\n" % (one.process.pid if one.process else "-", label) for label, one in entries.items())
    if name not in entries:
        return 113, 'Bad request.\nCould not find service "%s" in domain for user gui: %d\n' % (name, os.getuid())
    entry = entries[name]
    pid = entry.process and entry.process.pid
    if verb == "list":
        return 0, '{\n\t"Label" = "%s";\n%s};\n' % (name, '\t"PID" = %d;\n' % pid if pid else "")
    if verb == "print":
        return 0, "%s = {\n\tstate = %s}\n" % (words[-1], "running\n\tpid = %d\n" % pid if pid else "not running\n")
    if verb == "bootout":
        entry.leaving = True
        if entry.process:
            entry.process.terminate()
        return (36 if entry.process else 0), ""
    return 64, ""


class Platform(BaseHTTPRequestHandler):
    """开发平台里两边会问到的那几个地址。排着多少活由 work.json 说。"""
    gate = {"id": "mac", "mode": "resident", "closedUntil": None, "residentRunnerId": "runner-mac"}

    def answer(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        work = json.loads((NOTES / "work.json").read_text())
        if self.path.startswith("/api/runners/development-slots/"):
            if self.command == "PUT":
                assert body["expected"] == self.gate["mode"], body
                self.gate.update(mode=body["mode"], closedUntil=int(time.time()) + body["holdSeconds"] if body["mode"] == "closed" else None)
                note("gate.log", self.gate["mode"])
            told = {**self.gate, "residentActiveTasks": 0, "dedicatedActiveTasks": 0, "residentWaitingTasks": 0, "anyWaitingTasks": work["mac"]}
        elif self.path == "/api/runners?mine=1":
            told = [{"id": "runner-mac", "name": "Mac", "load": {"queuedRuns": 0}}]
        else:
            note("node-b.log", self.path)
            told = {"taskAvailable": bool(work["node-b"])}
        raw = json.dumps(told).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_PUT = do_POST = answer

    def log_message(self, *_):
        pass


def mac():
    import trial_platform                             # 装成 launchctl 的那一份旁边没有它，只在这里用
    entries = {name: Entry(words) for name, words in ALWAYS.items()}
    lock = threading.Lock()

    class Ask(socketserver.StreamRequestHandler):
        def handle(self):
            words = json.loads(self.rfile.readline())
            with lock:
                self.wfile.write(json.dumps(launchctl(entries, words)).encode())
    platform = (trial_platform.follow, note) if trial_platform.WHERE.exists() else (HTTPServer(("127.0.0.1", 18090), Platform).serve_forever,)
    for run, *words in (platform, (socketserver.UnixStreamServer(CONTROL, Ask).serve_forever,)):
        threading.Thread(target=run, args=words, daemon=True).start()
    while True:
        with lock:
            for name in [name for name, one in entries.items() if not one.look()]:
                del entries[name]
        time.sleep(.2)


def site():
    sys.path.insert(0, str(Path.home() / ".agent-infra-resident/resident-example-v1/dev-site/code"))
    import lf_ipc as ipc
    path = Path("/run/user/%d/agent-infra-dev/seat/seat.sock" % os.getuid())
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    NOTES.mkdir(exist_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        server.listen()
        while True:
            with server.accept()[0] as one:
                note("site.log", json.dumps(ipc.recv(one, ipc.WIRE)[0], sort_keys=True))
                ipc.send(one, {"event": "noted"})


def main(words):
    if Path(sys.argv[0]).name != "launchctl":
        return {"mac": mac, "site": site}[words[0]]()
    with socket.socket(socket.AF_UNIX) as line:
        line.connect(CONTROL)
        line.sendall(json.dumps(words).encode() + b"\n")
        code, told = json.loads(line.makefile().read())
    (sys.stderr if code else sys.stdout).write(told)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

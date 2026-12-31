"""交接隔离试验的附加段，主线走完以后才做：门关着时新开一个平台自己的 Run，工作区照样准备得好、不失败，开门后接着走完。

真的 Runner 跑在 Mac 上，平台还是主线那一个，在测试虚拟机里，端口不转出来：这里临时听一个只有本机连得到的端口，每来一条连接起一条
docker exec 送进去。Runner 是复制出来的程序，HOME、工作根、登记都在一个临时目录里，它连不到任何 Docker。停的时候只认自己起的那个进程号。
只从 lab.sh native 进。"""
import contextlib
import hashlib
import json
import os
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import trial_platform

MAC, THING = "hand-over-trial-mac", "trial-native"
HOLD = json.loads((Path(__file__).resolve().parents[3] / "config/dual-host-example/dev-slot/mac/seat.json").read_text())["hold_seconds"]
RELAY = """import os, socket, threading
line = socket.create_connection(("127.0.0.1", 18090))
def up():
    for data in iter(lambda: os.read(0, 65536), b""):
        line.sendall(data)
    line.shutdown(socket.SHUT_WR)
threading.Thread(target=up, daemon=True).start()
with open(1, "wb", buffering=0, closefd=False) as out:
    for data in iter(lambda: line.recv(65536), b""):
        while data:
            data = data[out.write(data):]
"""
# 不带仓库，不用模型。两段脚本，第二段走到了才说明开门以后接着往下走。
# 第二段带着 runOnWorkspaceRebuild：流程里有这样的节点，平台才会在每一段排队之前先到 Runner 上准备工作区，没有的话它不去准备，直接当作备好
FLOW = {"id": THING, "projectId": THING, "name": "交接隔离试验", "sandboxProfileId": THING, "edges": [{"source": "first", "target": "second"}],
        "nodes": [{"id": name, "name": name, "type": "script", "position": {"x": x, "y": 100}, "executionScope": "run", "scriptLanguage": "shell",
                   "script": "printf '%%s\\n' %s >> trial.txt" % name, "maxAttempts": 1, "runOnWorkspaceRebuild": name == "second"} for name, x in (("first", 100), ("second", 340))]}


SITE = Path(os.environ.get("AGENT_INFRA_SITE_DIR", Path(__file__).resolve().parents[3] / "config/dual-host-example"))
VALUES = dict(line.split("=", 1) for line in (SITE / "site-vars.env").read_text().splitlines()
              if line and not line.startswith("#") and "=" in line)
os.environ["TRIAL_DATABASE"] = VALUES["TRIAL_DATABASE"]
SHARED = Path(os.environ["TRIAL_CACHE_ROOT"]).resolve() / (VALUES["TRIAL_CACHE_PREFIX"] + str(os.getuid()))        # 这台 Mac 上每个 Runner 共用的
# Runner 和它自己会起的程序，照平台的源码列的，和 docs/HAND_OVER_TRIAL.md 写的一样
KNOWN = {"trial-runner", "claude", "sandbox-exec", "true", "git", "sh", "bash", "path_helper", "mkdir", "cp"}


def say(*words):
    print(time.strftime("%H:%M:%S", time.gmtime()), *words, flush=True)


def until(what, look, seconds):
    begun = time.monotonic()
    while True:
        found = look()
        if found:
            say("等到了：%s，%.0f 秒" % (what, time.monotonic() - begun))
            return found
        assert time.monotonic() - begun < seconds, "%d 秒没等到：%s" % (seconds, what)
        time.sleep(1)


@contextlib.contextmanager
def tunnel(docker):
    """本机的一个临时端口，通到平台。退出时等每条 docker exec 自己走完。"""
    going = []

    class Through(socketserver.BaseRequestHandler):
        def handle(self):
            one = subprocess.Popen([*docker, "exec", "-i", MAC, "python3", "-c", RELAY], stdin=self.request, stdout=self.request, stderr=subprocess.DEVNULL)
            going.append(one)
            one.wait()

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        block_on_close = False

    with Server(("127.0.0.1", 0), Through) as server:
        assert server.server_address[1] != 18090                    # 那是线上平台的端口
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield "http://127.0.0.1:%d" % server.server_address[1]
        finally:
            server.shutdown()
            for one in going:
                try:
                    one.wait(10)
                except subprocess.TimeoutExpired:
                    one.terminate()


class Watch(threading.Thread):
    """旁边一直看着 Runner 和它起的进程：各是什么程序，正开着写的文件有没有在临时目录外面的。只看，不动它们。"""

    def __init__(self, root, pid):
        super().__init__(daemon=True)
        self.root, self.pid, self.programs, self.wrote, self.over = str(root), str(pid), set(), set(), threading.Event()

    def run(self):
        while not self.over.wait(.3):
            rows = [line.split(None, 2) for line in subprocess.run(["ps", "-axo", "pid=,ppid=,comm="], capture_output=True, text=True).stdout.splitlines()]
            family = {self.pid}
            for _ in range(5):
                family |= {row[0] for row in rows if row[1] in family}
            self.programs |= {os.path.basename(row[2].strip("()-")) for row in rows if row[0] in family}
            mode = ""
            for line in subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(family), "-Ffan"], capture_output=True, text=True).stdout.splitlines():
                if line[0] in "fa":
                    mode = line[1:] if line[0] == "a" else ""
                elif line[0] == "n" and mode in ("w", "u") and line[1] == "/" and not line[1:].startswith((self.root + "/", "/dev/")):
                    self.wrote.add(line[1:])

    def alike(self):
        ours = SHARED / hashlib.sha256((self.root + "/work").encode()).hexdigest()[:32]
        self.wrote |= {str(ours)} if ours.exists() else set()       # 它要是存了仓库的缓存，就是这个名字
        extra = sorted(self.programs - KNOWN) + sorted(self.wrote)
        say("对照：起过的程序", sorted(self.programs), "，在临时目录外面写的", sorted(self.wrote) or "没有")
        assert self.is_alive() and self.programs and not extra, "和说明里列的不一样，停下来：%s" % extra


@contextlib.contextmanager
def runner(root, program, code):
    """真的 Runner。退出时只停这一个进程号，再看还有没有用着这个目录的进程，有就留着目录、报出来，不去停它们。"""
    home, work = root / "home", root / "work"
    home.mkdir()
    work.mkdir()
    shutil.copyfile(program, root / "trial-runner")
    (root / "trial-runner").chmod(0o700)
    env = {"HOME": str(home), "TMPDIR": str(home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "SHELL": "/bin/zsh", "LANG": "en_US.UTF-8", "USER": os.environ["USER"],
           "DOCKER_HOST": "unix://%s/no-docker.sock" % root, VALUES["RUNNER_BOOTSTRAP_ENV"]: code}
    with open(root / "runner.log", "wb") as log:
        one = subprocess.Popen([str(root / "trial-runner"), "-server", trial_platform.BASE, "-workspace", str(work), "-state", str(home / "runner.json"),
                                "-name", "Mac-native", "-auto-update=false", "-heartbeat", "4s"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=home, env=env, start_new_session=True)
    say("Runner 的进程号", one.pid)
    beside = Watch(root, one.pid)
    beside.start()
    try:
        yield one, beside
    finally:
        one.terminate()
        try:
            one.wait(40)                                            # 它自己收沙箱最多 30 秒
        except subprocess.TimeoutExpired:
            one.kill()
            one.wait()
        beside.over.set()
        beside.join(5)
        say("Runner 停了，退出码", one.returncode, "；从头到尾起过的程序", sorted(beside.programs), "，在临时目录外面写的", sorted(beside.wrote) or "没有")


def walk(docker, root, program, slot):
    api = lambda method, path, body=None: trial_platform.must(method, path, body, key=trial_platform.own()["key"])
    mine = json.loads(subprocess.run([*docker, "exec", MAC, "sh", "-c", "cat ~acceptance/platform.json"], capture_output=True, check=True).stdout)
    trial_platform.WHERE = root / "platform.json"
    trial_platform.WHERE.write_text(json.dumps(mine))
    assert trial_platform.slot("mac")[0] == 404, "主线还没有把 Mac 那一行撤掉"
    with runner(root, program, api("POST", "/api/runners/bind-codes", {})["code"]) as (process, beside):
        state = root / "home/runner.json"
        until("Runner 登记好了", lambda: process.poll() is None and state.exists() and json.loads(state.read_text()).get("runnerId"), 30)
        time.sleep(10)                                              # 探命令行工具、探沙箱、报到，都在头几秒
        beside.alike()
        mine["mac"] = {"runnerId": json.loads(state.read_text())["runnerId"]}
        trial_platform.WHERE.write_text(json.dumps(mine))
        machine = trial_platform.machine(mine, "mac")
        assert (machine["os"], machine["ownerUserId"]) == ("darwin", mine["owner"]), machine
        api("PUT", "/api/projects", {"id": THING, "name": THING, "ownerId": mine["owner"]})
        api("PUT", "/api/sandboxes", {"id": THING, "projectId": THING, "name": THING, "driver": "native", "toolchain": "Developer", "networkDisabled": True, "readOnlyRootFS": False})
        api("PUT", "/api/runners/%s/shared-projects" % machine["id"], {"projectIds": [THING]})
        api("PUT", "/api/workflows", {**FLOW, "nodes": [{**one, "executionRunnerId": machine["id"]} for one in FLOW["nodes"]]})
        api("POST", "/api/workflows/%s/publish" % THING, {})
        rows, told = trial_platform.change_row(docker, slot / "add-mac-slot.sql")
        say("加行 →", told.replace("\n", " | "))
        assert rows == 1

        trial_platform.door("resident", "closed", HOLD)
        want = {"projectId": THING, "workflowId": THING, "repositoryId": "", "input": "隔离试验，没有仓库，不用模型"}
        seen = api("POST", "/api/runs/preflight", want)
        say("关着门预检：机器", seen.get("machine"), "，拦住的原因", seen.get("blocker") or "没有")
        assert seen.get("machine") == "Mac-native" and not seen.get("blocker") and not seen.get("repositories"), seen
        run = api("POST", "/api/runs", want)["id"]

        def status():
            told = api("GET", "/api/runs/%s" % run)
            assert told["status"] in ("running", "succeeded"), (told["status"], {name: one.get("error") for name, one in told["nodes"].items()})
            return told["status"]

        def prepared():                                             # 还没好时平台回 409
            code, told = trial_platform.ask("GET", "/api/runs/%s/workspace/preparation" % run, key=mine["key"])
            return status() and code == 200 and told["status"] == "ready"
        until("关着门，工作区准备好了", prepared, 120)               # 它先把系统的 Git 抄一份进自己的 HOME，约 300 MB
        beside.alike()
        one, = until("第一段排着", lambda: status() and trial_platform.tasks("mac", "queued"), 30)
        queued = time.time()
        while time.time() < queued + 60:
            assert (status(), trial_platform.tasks("mac", "queued"), trial_platform.slot("mac")[1]["mode"]) == ("running", [one], "closed")
            time.sleep(3)
        assert not list((root / "work").rglob("trial.txt"))
        say("排着的 60 秒里，Run", run, "没有失败，任务", one, "一直排着，脚本没有跑")

        trial_platform.door("closed", "resident")
        until("Run 走完", lambda: status() == "succeeded", 120)
        beside.alike()
        done = trial_platform.tasks("mac", "success")
        wrote = [path.read_text().split() for path in (root / "work").rglob("trial.txt")]
        say("交回的任务：", done, "；脚本写下的：", wrote)
        assert done.count(one) == 1 and len(done) == 2 and wrote == [["first", "second"]]
        trial_platform.row_open(docker)
        rows, told = trial_platform.change_row(docker, slot / "remove-mac-slot.sql")
        say("撤行 →", told.replace("\n", " | "))
        assert rows == 1 and trial_platform.slot("mac")[0] == 404


def main(engine, program, slot, notes):
    if engine != "unix://%s/.colima/infra-accept/docker.sock" % Path.home():
        print("只从 lab.sh native 进，由它核过是不是登记过的测试虚拟机。什么都没做", file=sys.stderr)
        return 2
    if not SHARED.is_dir():
        print("Runner 一起来就要有这个目录，没有会自己建，而它和线上的 Runner 共用。平时线上的已经建好了；现在没有，就先看线上的 Runner 怎么了。什么都没做", file=sys.stderr)
        return 2
    signals = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)

    def stop(number, frame):                                        # 被叫停也走下面的收尾，收尾时不再理会第二次
        for name in signals:
            signal.signal(name, signal.SIG_IGN)
        sys.exit(128 + number)
    for name in signals:
        signal.signal(name, stop)
    docker, root = ("docker", "--host", engine), Path(tempfile.mkdtemp(prefix="hand-over-native.", dir=tempfile.gettempdir()))
    Path(notes).mkdir()
    say("临时目录", root)
    try:
        with tunnel(docker) as trial_platform.BASE:
            walk(docker, root, program, Path(slot))
        say("过了")
        return 0
    finally:
        if (root / "runner.log").exists():
            shutil.copyfile(root / "runner.log", Path(notes) / "runner.log")
        left = [line for line in subprocess.run(["ps", "-axo", "pid,ppid,command"], capture_output=True, text=True).stdout.splitlines() if str(root) in line]
        if left:
            print("还有进程用着临时目录，没有去停，目录也留着，要人看：\n" + "\n".join(left), file=sys.stderr)
        else:
            shutil.rmtree(root)
            say("没有剩下的进程，临时目录删了")


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(*sys.argv[1:]))

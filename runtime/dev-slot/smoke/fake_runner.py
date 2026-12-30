#!/usr/bin/python3 -IBS
"""冒烟用的替身 Runner：按 @@DEVSLOT_OWNER@@ 的次序领任务，用同样的 bwrap 参数起步骤。不含任何身份。

开关脚本会核 Runner 认不认 @@RUNNER_REFRESH_ENV@@，写在这里好通过那道核对。"""
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

given = dict(zip(sys.argv[1::1], sys.argv[2::1]))
SERVER, STATE, WORK, LIMIT = given["-server"], Path(given["-state"]), Path(given["-workspace"]), int(given["-concurrency"])
free = threading.Semaphore(LIMIT)
running = []


def ask(path, body):
    request = urllib.request.Request(SERVER + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=60) as answer:
        raw = answer.read()
        return json.loads(raw) if raw else {}


def sandbox(root, allowed=None):
    """@@DEVSLOT_OWNER@@ internal/runtime/sandbox_process.go 的 bwrapArgsCommand，逐项照抄。

    allowed 是专用 Runner 才有的名单，照抄 sandbox_development_slot.go：先遮住 /home、/run、/data，再只读挂回名单里的。
    现役 Runner 没有这一段。"""
    program = shutil.which("bwrap")
    if not program:                 # 本机单元测试里没有 bwrap，@@REMOTE_NODE@@ 上一定有
        return []
    slot = []
    if allowed:
        slot = ["--tmpfs", "/home", "--tmpfs", "/run", "--tmpfs", "/data"]
        for path in allowed:
            slot += ["--ro-bind", path, path]
    return [program, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--ro-bind", "/", "/", *slot, "--tmpfs", "/tmp", "--bind", root, root, "--chdir", root,
            "--proc", "/proc", "--dev-bind", "/dev", "/dev", "--"]


def step(task):
    root = WORK / task["id"]
    root.mkdir(parents=True)
    for name, text in task["files"].items():
        (root / name).write_text(text)
    with open(root / "output.txt", "w") as out:
        process = subprocess.Popen([*sandbox(str(root), json.loads(Path(os.environ["@@RUNNER_MOUNTS_ENV@@"]).read_text())), "/bin/bash", "-c", task["script"]], cwd=root, stdout=out, stderr=out,
                                   stdin=subprocess.DEVNULL)
        running.append(process)
        while process.poll() is None:
            time.sleep(0.2)
            if int(time.time() * 5) % 25 == 0:
                ask(f"/runners/tasks/{task['id']}/lease/renew", {})
    ask(f"/runners/tasks/{task['id']}/complete", {"code": process.returncode, "output": (root / "output.txt").read_text()})
    free.release()


def beat():
    while True:
        try:
            ask("/runners/heartbeat", {"status": "idle", "runtimes": []})
        except OSError:
            pass
        time.sleep(5)


def stop(*_):
    for process in running:
        process.poll() is None and process.kill()
    os._exit(0)


signal.signal(signal.SIGTERM, stop)
threading.Thread(target=beat, daemon=True).start()
while True:
    free.acquire()
    try:
        task = ask("/runners/tasks/claim", {"preflight": True}).get("taskAvailable") and ask("/runners/tasks/claim", {}).get("task")
    except OSError:
        time.sleep(0.5)
        task = None
    if task:
        threading.Thread(target=step, args=(task,), daemon=True).start()
    else:
        free.release()

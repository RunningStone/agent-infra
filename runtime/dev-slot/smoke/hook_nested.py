#!/usr/bin/python3
"""在独立的 Linux cgroup v2 委派 scope 里核对同一条试跑里的 nested。

    systemd-run --user --scope --unit="devslot-hook-smoke-$$" -p Delegate=yes \
      -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% -p TasksMax=128 \
      /usr/bin/python3 -B runtime/dev-slot/smoke/hook_nested.py

用真的 hook.py、broker.py、devslot_run.py 和 devslot_lease.py。只替换 takt
的排队客户端，让它立即起租约。systemd 清理这个临时 scope，没安装程序或服务。
"""
import asyncio
import contextlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

SWITCH = Path(__file__).resolve().parents[1] / "switch"
sys.dont_write_bytecode = True
sys.path[:0] = [str(SWITCH), str(SWITCH / "agent")]
import broker
import cgroups
import hook

PYTHON = "/usr/bin/python3"
RUNNER = SWITCH / "devslot_run.py"


class LocalPod:
    """替身 takt 起真正的租约客户端，broker 的私有套接字和分支核对照常走。"""

    healthy = True

    def __init__(self, branch, socket):
        self.branch, self.socket = branch, socket
        self.leases = []

    async def submit(self, trial, *_):
        job = str(len(self.leases) + 1)
        child = await asyncio.create_subprocess_exec(
            *cgroups.enter(self.branch, [PYTHON, "-IS", str(SWITCH / "devslot_lease.py"), self.socket, trial]),
            env=dict(os.environ, TAKT_JOB_ID=job))
        self.leases.append(child)
        return job

    def jobs(self):
        return {}

    async def stop(self):
        for child in self.leases:
            if child.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    child.kill()
            await child.wait()


def prepare():
    if sys.platform != "linux" or not hasattr(os, "pidfd_open"):
        raise SystemExit("本冒烟需要 Linux pidfd 和 cgroup v2")
    tree = cgroups.Tree()
    scope = tree.root.name
    if not scope.startswith("devslot-hook-smoke-") or not scope.endswith(".scope"):
        raise RuntimeError("请按文件开头的命令在专用的 Linux scope 中运行")
    tree.verify(2048, 2, scope)
    tree.build(2048 * cgroups.MIB, 256 * cgroups.MIB)
    return tree


async def check(tree, cwd):
    socket, private = str(cwd / "broker.sock"), str(cwd / "lease.sock")
    pod = LocalPod(tree.branch("takt"), private)
    limits = dict(request_mib=64, request_cores=1, seconds=10, memory_mib=128, cores=1, pids=32)
    service = broker.Broker(tree, pod, limits, socket, private, print, attempts=1)
    prefix = shlex.join([PYTHON, "-IS", str(RUNNER)])
    (cwd / "launch.sh").write_text(
        f"set -e\n{PYTHON} -m unittest test_outer\n{prefix} {PYTHON} -m unittest test_inner\n")
    for suffix in ("outer", "inner"):
        (cwd / f"test_{suffix}.py").write_text(
            "import unittest\n"
            "from pathlib import Path\n"
            "class Case(unittest.TestCase):\n"
            "    def test_trial(self):\n"
            "        cgroup = Path('/proc/self/cgroup').read_text().strip()\n"
            "        self.assertIn('/jobs/takt-1-r1.scope', cgroup)\n"
            f"        print('{suffix}', cgroup)\n")
    raw = "bash launch.sh"
    await service.start()
    child = None
    try:
        env = dict(os.environ, DEVSLOT_RUN=str(RUNNER), DEVSLOT_SOCKET=socket, PYTHONDONTWRITEBYTECODE="1")
        event = json.dumps(dict(cwd=str(cwd), tool_input=dict(command=raw)))
        # 钩子用子进程启动，让代理能同时接注记。
        hook_cmd = cgroups.enter(tree.branch("agents"), [PYTHON, "-IS", str(SWITCH / "agent/hook.py")])
        reply = await asyncio.to_thread(subprocess.run, hook_cmd, input=event, text=True, capture_output=True,
                                        env=env, check=True, timeout=3)
        command = json.loads(reply.stdout)["hookSpecificOutput"]["updatedInput"]["command"]
        if command != prefix + " " + raw or hook.inspect(command, prefix, cwd, str(RUNNER))[0] != command:
            raise RuntimeError(f"外层前缀应当恰好一次：{command}")
        child = await asyncio.create_subprocess_exec(
            *cgroups.enter(tree.branch("agents"), ["/bin/bash", "-c", command]), cwd=cwd, env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(child.communicate(), 15)
        if child.returncode or out.count(b"outer 0::") != 1 or out.count(b"inner 0::") != 1 or b"devslot:" in err:
            raise RuntimeError((child.returncode, out, err))
        if len(service.records) != 1 or len(pod.leases) != 1 or service.records[0]["outcome"] != "finished":
            raise RuntimeError(service.records)
        if await asyncio.wait_for(pod.leases[0].wait(), 3):
            raise RuntimeError("外层租约没有正常归还")
        print(out.decode(), end="")
        print("同一个试跑 cgroup，外层和内层各执行一次，只有一个 broker 试跑和一个租约。")
    finally:
        if child and child.returncode is None:
            service.cut()
            await asyncio.wait_for(child.wait(), 12)
        await service.stop()
        await pod.stop()


if __name__ == "__main__":
    tree = prepare()
    with tempfile.TemporaryDirectory(prefix="devslot-hook-", dir="/tmp") as folder:
        asyncio.run(check(tree, Path(folder)))

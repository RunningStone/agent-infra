"""takt 的协调端和执行端，关在一个只属于它的空间里。

- 网络是空的：它监听的 127.0.0.1 只有它自己看得见，步骤沙箱连不到。
- 看不见 systemd 和 D-Bus，所以它不用 systemd-run，作业就在本单元的 cgroup 里起。
- 家目录是临时的：不装它的钩子、skill、自启动，也不碰真实的 ~/.config。
- 它的进程空间是独立的：这个空间一停，里面的进程由内核全部收掉。
"""
import asyncio
import contextlib
import hashlib
import json
import os
import re
import time
from pathlib import Path

import cgroups

LINK = "127.0.0.1:7743"
JOB = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{8}")
OVER = ("done", "failed", "cancelled", "lost")


class Unavailable(Exception):
    """takt 现在用不了。"""


async def request(path, target, wait=5):
    """从套接字上问一次。HTTP/1.0，读到对方关闭为止。"""
    async def ask():
        reader, writer = await asyncio.open_unix_connection(path, limit=1 << 24)
        try:
            writer.write(f"GET {target} HTTP/1.0\r\nHost: takt\r\n\r\n".encode())
            await writer.drain()
            head, _, body = (await reader.read(-1)).partition(b"\r\n\r\n")
        finally:
            writer.close()
        if b" 200 " not in head.split(b"\r\n")[0] + b" ":
            raise Unavailable("takt 拒绝了查询")
        return json.loads(body)
    try:
        return await asyncio.wait_for(ask(), wait)
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.LimitOverrunError) as error:
        raise Unavailable(f"takt 没有应答（{type(error).__name__}）") from None


class Pod:
    def __init__(self, tree, view, program, sha256, folder, lease, log):
        self.tree, self.view, self.program, self.sha256 = tree, view, Path(program), sha256
        self.folder, self.lease, self.log = Path(folder), lease, log
        self.process, self.healthy, self.why, self.restarts = None, False, "takt 还没起来", 0
        self.stopping, self.state = False, {}
        self.environment = {
            "HOME": str(self.folder / "home"), "TAKT_STATE_DIR": str(self.folder / "state"),
            "TAKT_CACHE_DIR": str(self.folder / "cache"), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
            "TAKT_NO_ADVERTISE": "1", "TAKT_NO_AGENTS": "1", "TAKT_MXC": "off", "TAKT_SCRATCH": "off"}

    @property
    def socket(self):
        return str(self.folder / "state" / "coord.sock")

    def check_program(self):
        digest = hashlib.sha256(self.program.read_bytes()).hexdigest()
        if "sha256:" + digest != self.sha256:
            raise Unavailable("takt 程序的摘要和固定的版本不符")

    def argv(self):
        for name in ("home", "state", "cache", "cwd"):
            (self.folder / name).mkdir(parents=True, exist_ok=True)
        Path(self.socket).unlink(missing_ok=True)       # 上一次留下的，免得被当成已经起来了
        runtime = f"/run/user/{os.getuid()}"
        hide = [word for path in ("/run/systemd", "/run/dbus", runtime) if os.path.isdir(path)
                for word in ("--tmpfs", path)]
        script = ('"$0" serve --web "" --link ' + LINK + ' & '
                  'for n in 1 2 3 4 5 6 7 8 9 10; do [ -S "$TAKT_STATE_DIR/coord.sock" ] && break; sleep 0.2; done; '
                  '"$0" setup --user --no-agents </dev/null || exit 1; exec "$0" worker serve')
        return cgroups.enter(self.tree.branch("takt"), [
            "/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-net", "--unshare-pid",
            "--dev-bind", "/", "/", "--proc", "/proc", *hide, *self.view.mounts(),
            "--chdir", str(self.folder / "cwd"), "--", "/bin/sh", "-c", script, str(self.program)])

    async def start(self):
        self.check_program()
        with open(self.folder.parent / "takt.log", "ab") as out:
            self.process = await asyncio.create_subprocess_exec(
                *self.argv(), env=self.environment, stdin=asyncio.subprocess.DEVNULL, stdout=out, stderr=out)

    async def refresh(self):
        """问一次状态。机器在线才算可用。"""
        try:
            if self.process is None or self.process.returncode is not None:
                raise Unavailable("takt 没有在运行")
            self.state = await request(self.socket, "/status")
            if not any(machine.get("online") for machine in self.state.get("machines") or ()):
                raise Unavailable("takt 的执行端还没连上")
            self.healthy, self.why, self.restarts = True, None, 0
        except Unavailable as error:
            self.healthy, self.why = False, str(error)
        return self.healthy

    def jobs(self):
        """takt 知道的作业，按编号。外部编号在 kind 里。"""
        rows = {}
        for value in self.state.values():
            if isinstance(value, list):
                rows.update({row["id"]: row for row in value if isinstance(row, dict) and "id" in row and "kind" in row})
        return rows

    async def find(self, trial):
        """按外部编号找没结束的作业。重投之前必须先问这一句。"""
        self.state = await request(self.socket, "/status")
        return next((row["id"] for row in self.jobs().values()
                     if row["kind"] == trial and row.get("state") not in OVER), None)

    async def command(self, *words, wait=20):
        process = await asyncio.create_subprocess_exec(
            *cgroups.enter(self.tree.branch("takt"), [str(self.program), *words]), env=self.environment,
            cwd=self.folder / "cwd", stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, error = await asyncio.wait_for(process.communicate(), wait)
        except asyncio.TimeoutError:
            process.kill()
            with contextlib.suppress(asyncio.TimeoutError):     # 3.12 的 wait() 要等输出也关上；它的后台进程还握着，就不等了
                await asyncio.wait_for(process.wait(), 2)
            raise Unavailable("takt 命令超时") from None
        if process.returncode:
            raise Unavailable("takt 拒绝了命令：" + error.decode(errors="replace").strip()[-200:])
        return out.decode(errors="replace")

    async def submit(self, trial, memory_mib, cores, seconds):
        """提交占位作业。命令是固定程序加编号，不含 agent 给的任何内容。"""
        if not self.healthy:
            raise Unavailable(self.why)
        try:
            text = await self.command(
                "run", "--here", "--detach", "--json", "--name", trial, "--mem", f"{memory_mib}M",
                "--cores", str(cores), "--timeout", str(seconds), "--cwd", str(self.folder / "cwd"),
                "--", "/usr/bin/python3", "-IS", *self.lease, trial)
            job = json.loads(text[text.index("{"):])["id"]
        except (Unavailable, ValueError, KeyError):
            job = await self.find(trial)        # 可能已经收下了，只是回话没到
            if job is None:
                raise Unavailable("takt 没有收下这条试跑") from None
        if not JOB.fullmatch(job):
            raise Unavailable("takt 给的作业号格式不对")
        return job

    async def cancel(self, job):
        try:
            await self.command("cancel", job)
        except Unavailable as error:
            self.log(f"取消 takt 作业 {job} 没有成功：{error}")

    async def keep(self):
        """看着它。停了就重新起，间隔逐次加长；这段时间测试退回原沙箱。"""
        last = time.monotonic()
        while not self.stopping:
            if self.process is None or self.process.returncode is not None:
                self.healthy, self.why = False, "takt 没有在运行"
                await asyncio.sleep(min(2 ** self.restarts, 60) if self.restarts else 0)
                if self.stopping:
                    return
                self.restarts += 1
                self.log(f"启动 takt，第 {self.restarts} 次")
                try:
                    await self.start()
                except (OSError, Unavailable) as error:
                    self.why = str(error)
            elif await self.refresh():
                last = time.monotonic()
            elif time.monotonic() - last > 60:
                self.log("takt 一分钟没有应答，重新启动")
                cgroups.kill(self.tree.branch("takt"))
                last = time.monotonic()
            await asyncio.sleep(1 if not self.healthy else 3)

    async def stop(self):
        self.stopping, self.healthy, self.why = True, False, "开发位正在收尾"
        cgroups.kill(self.tree.branch("takt"))
        if self.process is not None:
            await self.process.wait()

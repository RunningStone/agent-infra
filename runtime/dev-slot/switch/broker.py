"""试跑代理：决定一条测试能不能开跑，并把它关进自己的资源上限。

它不执行 agent 给的任何内容。沙箱里的客户端来要许可，这里向 takt 提交一个占位作业；
占位作业被 takt 起动时，才放行。客户端在自己的沙箱里起子进程，这里只核对它的身份，
再把它挪进这条试跑的 cgroup。

两个套接字：公开的给步骤沙箱，私有的只给 takt 作业，步骤沙箱里看不到。
"""
import asyncio
import json
import os
import secrets
import socket
import struct
import time
import unicodedata

import cgroups
from takt_pod import OVER, Unavailable

MIB = 1 << 20
RETRY, TIMEOUT, OOM = 75, 124, 137
NOTE_KEYS = frozenset({"op", "v", "kind", "label", "why", "command"})
NOTE_LIMITS = (("label", 40), ("why", 120), ("command", 300))


def clean_text(value, limit):
    return "".join(ch for ch in value if unicodedata.category(ch)[0] != "C")[:limit]


def clean_note(message):
    if (type(message) is not dict or set(message) != NOTE_KEYS or message.get("op") != "note"
            or type(message.get("v")) is not int or message["v"] != 1
            or type(message.get("kind")) is not str or message["kind"] not in ("routed", "missed")
            or not all(type(message.get(k)) is str for k, _ in NOTE_LIMITS)):
        return None
    return {
        "kind": message["kind"],
        **{k: clean_text(message[k], limit) for k, limit in NOTE_LIMITS},
    }


def peer(writer):
    """对方的进程号，由内核给出，对方改不了。不是同一个用户就拒绝。"""
    raw = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    pid, uid, _ = struct.unpack("3i", raw)
    if uid != os.getuid() or pid <= 0:
        raise PermissionError("不是本用户的进程")
    return pid


def parent(pid):
    with open(f"/proc/{pid}/status") as f:
        return int(next(line.split()[1] for line in f if line.startswith("PPid:")))


async def receive(reader):
    line = await reader.readline()
    value = json.loads(line) if line.endswith(b"\n") else None
    return value if isinstance(value, dict) else None


def send(writer, **fields):
    if not writer.is_closing():
        writer.write(json.dumps(fields, ensure_ascii=False).encode() + b"\n")


class Command:
    """一条测试命令，从要许可到结束。编号固定，重投前按它查。"""

    def __init__(self, label, pid, writer):
        self.trial = "devslot-" + secrets.token_hex(6)
        self.label, self.pid, self.writer = label, pid, writer
        self.events = asyncio.Queue()
        self.phase, self.job, self.token, self.lease, self.turn = "queued", None, None, None, 0
        self.group, self.asked = None, time.time()
        self.record = dict(label=label, trial=self.trial, takt_job=None, asked_at=self.asked, started_at=None,
                           ended_at=None, exit_code=None, outcome="not_started", attempts=0, wait_ms=None, background_left=0, usage_final=True,
                           cpu_ms=None, memory_peak=None)


class Broker:
    def __init__(self, tree, pod, trial, public, private, log, attempts=5, queue=32, patience=10, grace=10):
        self.tree, self.pod, self.limits, self.log = tree, pod, trial, log
        self.public_path, self.private_path = str(public), str(private)
        self.attempts, self.queue, self.patience, self.grace = attempts, queue, patience, grace
        self.commands, self.records, self.closed_why = {}, [], None
        self.notes, self.note_counts, self.note_limit = [], {"routed": 0, "missed": 0}, 200
        self.note_seen = set()
        self.servers, self.lingering, self.direct, self.stuck = [], [], 0, False
        self.last_activity = time.time()

    async def start(self):
        for path, handler in ((self.public_path, self.public), (self.private_path, self.private)):
            if os.path.exists(path):
                os.unlink(path)
            self.servers.append(await asyncio.start_unix_server(self.guard(handler), path, limit=1 << 16))
            os.chmod(path, 0o600)

    def guard(self, handler):
        async def run(reader, writer):
            try:
                await handler(reader, writer)
            except (OSError, ValueError, KeyError, TypeError, StopIteration, asyncio.LimitOverrunError) as error:
                self.log(f"代理丢弃了一个连接：{type(error).__name__}")
            finally:
                writer.close()
        return run

    def count(self, phase):
        return sum(command.phase == phase for command in self.commands.values())

    def branch_of(self, pid):
        """进程在本单元的哪个分支里。"""
        base = cgroups.path_of().rsplit("/main", 1)[0].rstrip("/")
        path = cgroups.path_of(pid)
        if not path.startswith(base + "/"):
            return None
        return path[len(base) + 1:].split("/")[0]

    # ---- 沙箱里来的 ----

    async def public(self, reader, writer):
        pid = peer(writer)
        branch = self.branch_of(pid)
        message = await asyncio.wait_for(receive(reader), 10) or {}
        if message.get("op") == "join" and branch == "agents":
            return self.join(pid, message.get("token"), writer)
        if message.get("op") == "note":
            return await self.take_note(branch, message, writer, pid=pid)
        if message.get("op") != "run":
            return None
        if branch == "jobs":
            return send(writer, ev="nested")
        if branch != "agents":
            return send(writer, ev="refused", why="这个进程不在开发位的步骤里")
        if self.closed_why:
            return send(writer, ev="refused", why=self.closed_why)
        if why := self.too_big(message.get("need_mib")):
            self.records.append(dict(Command(str(message.get("label"))[:40], pid, writer).record, exit_code=RETRY))
            return send(writer, ev="refused", why=why)
        if len(self.commands) >= self.queue:
            return send(writer, ev="refused", why="排队的测试太多")
        command = Command(str(message.get("label"))[:40], pid, writer)
        self.commands[command.trial] = command
        self.records.append(command.record)
        listen = asyncio.ensure_future(self.listen(command, reader))
        try:
            await self.conduct(command)
            await writer.drain()
        finally:
            listen.cancel()
            await self.finish(command)
            del self.commands[command.trial]
            self.last_activity = time.time()

    def too_big(self, need):
        """命令自己写明要多少内存时，超过单条上限的当场说不行，不等它跑到一半被停。没写的照常，上限一样由内核管。"""
        if need is None:
            return None
        most = self.limits["memory_mib"]
        if type(need) is not int or need <= 0:
            return "DEVSLOT_NEED_MIB 要写成正整数，单位 MiB"
        if need > most:
            return f"这条命令要 {need} MiB，开发位里单条最多 {most} MiB。请拆小，或减少并行；拆不小的，按正式作业从 Agent-Infra 提交"
        return None

    async def listen(self, command, reader):
        try:
            while message := await receive(reader):
                if message.get("token") != command.token:
                    continue
                if message.get("op") == "exit":
                    command.events.put_nowait(("exit", command.turn, int(message["code"])))
                elif message.get("op") == "unstarted":
                    command.events.put_nowait(("unstarted", command.turn, None))
        except (OSError, ValueError, KeyError):
            pass
        command.events.put_nowait(("gone", None, None))

    def join(self, pid, token, writer):
        """把刚起的子进程挪进试跑的 cgroup。只认拿到许可的那个客户端自己的子进程。"""
        command = next((c for c in self.commands.values() if c.phase == "granted" and token and c.token == token), None)
        if command is None or self.closed_why or parent(pid) != command.pid:
            return send(writer, ev="no")
        command.group.admit(pid)
        command.phase = "running"
        send(writer, ev="ok")
        return command.events.put_nowait(("joined", command.turn, pid))

    async def take_note(self, branch, message, writer, pid=None):
        """只收步骤里发来的改写/漏判说明，不占名额、不改 closed_why、不推迟空闲归还。"""
        try:
            if branch not in ("agents", "jobs"):
                return None
            note = clean_note(message)
            if note is None:
                return None
            dedup = (pid, note["kind"], note["command"]) if pid is not None else None
            if dedup is None or dedup not in self.note_seen:
                if dedup is not None and len(self.note_seen) < 4096:
                    self.note_seen.add(dedup)
                self.note_counts[note["kind"]] += 1
                if len(self.notes) < self.note_limit:
                    self.notes.append({"at": time.time(), **note})
            send(writer, ev="noted")
            await writer.drain()
        except Exception:
            pass
        return None

    # ---- takt 作业来的 ----

    async def private(self, reader, writer):
        if self.branch_of(peer(writer)) != "takt":
            return
        message = await asyncio.wait_for(receive(reader), 10) or {}
        command = self.commands.get(message.get("trial"))
        if command is None or command.phase != "queued" or command.lease is not None:
            return send(writer, code=1)             # 已经开跑或已经结束：绝不起第二次
        command.lease, command.job = writer, str(message["job"])
        command.turn += 1
        turn = command.turn
        command.events.put_nowait(("lease", turn, None))
        try:
            while message := await receive(reader):
                if message.get("op") == "term":
                    command.events.put_nowait(("term", turn, None))
        finally:                                    # 怎么断的都算丢了
            command.events.put_nowait(("lost", turn, None))

    # ---- 一条测试的全程 ----

    async def next_event(self, command, wait):
        """下一件和这一轮有关的事。上一轮迟到的消息直接丢掉。"""
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            try:
                name, turn, value = await asyncio.wait_for(command.events.get(), left)
            except asyncio.TimeoutError:
                break
            if turn is None or turn == command.turn:
                return name, value
        return "timeout", None

    async def conduct(self, command):
        """原命令最多执行一次。只有确认还没执行，才会重新排队；执行过又被停的，如实说没有结论。"""
        for _ in range(self.attempts):
            word = await self.wait_turn(command)
            if word is None:
                word = await self.run_once(command)
            if word:
                self.tell(command, word)
            if not word or word.get("outcome") != "requeue":
                return
        self.tell(command, dict(ev="down", why="排了几次都没能开始"))

    def tell(self, command, word):
        """最后一道：停收以后不许再放任何命令，包括退回原沙箱直跑。"""
        if word["ev"] == "down":
            if self.closed_why:
                word = dict(ev="refused", why=self.closed_why)
            else:
                self.direct += 1
                command.record["outcome"] = "direct"
        if word["ev"] == "refused":
            command.record.update(outcome="not_started", exit_code=RETRY)
        send(command.writer, **word)

    async def wait_turn(self, command):
        """等 takt 放行。放行返回 None；否则返回该告诉客户端的话，客户端已走时返回空。"""
        command.phase, sick = "queued", None
        while True:
            if self.closed_why:
                return dict(ev="refused", why=self.closed_why)
            try:
                if command.job is None:
                    command.job = await self.pod.submit(command.trial, self.limits["request_mib"],
                                                        self.limits["request_cores"], self.limits["seconds"] + 120)
                    command.record["takt_job"] = command.job
                elif not self.pod.healthy:
                    raise Unavailable(self.pod.why)
                elif sick is None and self.pod.jobs().get(command.job, {}).get("state") in OVER \
                        and await self.pod.find(command.trial) is None:
                    command.job = None              # takt 确认旧作业已经结束，才重投
                    continue
                sick = None
            except Unavailable as error:
                sick = sick or time.monotonic()
                if command.job is None or time.monotonic() - sick > self.patience:
                    return dict(ev="down", why=str(error))
            name, _ = await self.next_event(command, 3)
            if name == "lease" and not self.closed_why:
                return None
            if name == "gone":
                return {}

    async def run_once(self, command):
        """放行，跟到结束。返回告诉客户端的话；客户端已走时返回 None。"""
        limits, record = self.limits, command.record
        record["attempts"] += 1
        command.group = cgroups.Trial(self.tree, command.job, record["attempts"], limits["memory_mib"] * MIB,
                                      limits["cores"], limits["pids"])
        command.phase, key = "granted", secrets.token_hex(16)
        command.token = key
        send(command.writer, ev="go", token=key)
        name, _ = await self.next_event(command, 20)
        if name != "joined":
            return await self.unstarted(command, name)
        started = time.time()
        record.update(started_at=started, wait_ms=round((started - command.asked) * 1000), outcome="cut")
        end = time.monotonic() + limits["seconds"]
        while (name := (word := await self.next_event(command, max(end - time.monotonic(), 0)))[0]) == "joined":
            pass
        value = word[1]
        if name == "unstarted":
            return await self.unstarted(command, name)
        if name in ("term", "cut", "lost") and not cgroups.members(command.group.path):
            name, value = await self.last_word(command, name)       # 它其实已经跑完，只是退出码还在路上
        ran = time.time() - started
        if name == "exit" and not command.group.used()["killed"] and (left := len(cgroups.members(command.group.path))):
            return self.leave(command, value, left)
        used = await self.settle(command)
        record.update(ended_at=time.time(), cpu_ms=used["cpu_ms"], memory_peak=used["peak"])
        if name == "gone":
            return None
        if name == "timeout":
            answer = dict(outcome="timeout", code=TIMEOUT, why=f"单条试跑满 {limits['seconds']} 秒，被停")
        elif used["killed"] and used["own_limit"]:
            answer = dict(outcome="oom", code=OOM, why=f"内存超过单条上限 {limits['memory_mib']} MiB，整条被停")
        elif name == "exit" and not used["killed"]:
            record.update(outcome="finished", exit_code=value)
            return dict(ev="done", outcome="ok", why="")
        else:
            cause = {"cut": "开发位被收回", "lost": "takt 中途断开"}.get(name, "开发位内存紧张")
            advice = "" if name == "cut" else "。它不会自动重跑，需要结论就重新执行这一条"
            answer = dict(outcome="cut", code=RETRY,
                          why=f"{cause}，本条运行了 {ran:.0f} 秒后被停，没有测试结论，不是测试失败{advice}")
        record.update(outcome=answer["outcome"], exit_code=answer["code"])
        return dict(answer, ev="done")

    def leave(self, command, value, left):
        """测试留下了后台进程。原来的沙箱会让它们活到步骤结束，这里也一样：上限照旧，名额先还。"""
        group, command.group = command.group, None
        used = group.used()
        command.phase, command.token = "ended", None
        command.record.update(ended_at=time.time(), cpu_ms=used["cpu_ms"], memory_peak=used["peak"], outcome="finished",
                              exit_code=value, background_left=left, usage_final=False)
        self.give_back(command)
        self.lingering.append(asyncio.ensure_future(self.outlive(group, command.record)))
        return dict(ev="done", outcome="ok", why=f"测试结束后还有 {left} 个后台进程在跑，留到本步骤结束，用量未结清")

    @staticmethod
    async def outlive(group, record):
        """后台进程都结束了，才补上最终用量。"""
        while cgroups.populated(group.path):
            await asyncio.sleep(1)
        used = group.used()
        record.update(cpu_ms=used["cpu_ms"], memory_peak=used["peak"], usage_final=True)
        cgroups.remove(group.path)

    async def unstarted(self, command, name):
        """子进程没有进来，所以原命令一次也没执行。这时重新排队或改走原沙箱都是安全的。"""
        await self.settle(command)
        if name == "gone":
            return None
        if self.closed_why:
            return dict(ev="refused", why=self.closed_why)
        if name in ("term", "lost"):
            return dict(ev="done", outcome="requeue", why="开发位内存紧张" if name == "term" else "takt 中途断开")
        return dict(ev="down", why="没能放进试跑的资源上限")

    async def last_word(self, command, name):
        while True:
            late, value = await self.next_event(command, 3)
            if late in ("exit", "gone"):
                return late, value
            if late == "timeout":
                return name, None

    async def settle(self, command):
        """停掉还在的进程，量用量，删 cgroup，再把名额还给 takt。

        没退净就不还名额，也不再放任何新命令：主进程看到 stuck 会停收。"""
        group, command.group = command.group, None
        command.phase, command.token = "queued", None
        if cgroups.members(group.path):
            cgroups.kill(group.path)
        end = time.monotonic() + self.grace
        while cgroups.populated(group.path) and time.monotonic() < end:
            await asyncio.sleep(0.05)
        used = group.used()
        if cgroups.remove(group.path):
            self.give_back(command)
        else:
            self.stuck, self.closed_why = True, "上一条试跑没有退净，开发位已停收"
            self.log(f"{command.trial} 停了还没退净，不再放新命令")
        return used

    @staticmethod
    def give_back(command):
        if command.lease is not None:
            send(command.lease, code=0)
            command.lease = None

    async def finish(self, command):
        command.phase = "ended"
        if command.group is not None:
            await self.settle(command)
            command.phase = "ended"
        if not self.stuck:
            self.give_back(command)
        if command.job is not None and self.pod.healthy and self.pod.jobs().get(command.job, {}).get("state") == "queued":
            await self.pod.cancel(command.job)

    # ---- 收尾 ----

    def cut(self, why="开发位被收回"):
        """停掉在跑的，拒绝还在排的。"""
        self.closed_why = why
        for command in self.commands.values():
            command.events.put_nowait(("cut", None, None))

    async def stop(self, wait=5):
        self.closed_why = self.closed_why or "开发位正在收尾"
        for server in self.servers:
            server.close()
        end = time.monotonic() + wait
        while self.commands and time.monotonic() < end:
            await asyncio.sleep(0.05)
        for task in self.lingering:
            task.cancel()

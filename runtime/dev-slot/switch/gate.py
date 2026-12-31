"""停领闸门：专用 Runner 和 @@DEVSLOT_OWNER@@ 平台之间的一个开关。

关上时只挡领取：预检和正式领取，两种入口都挡。登记、心跳、续租、控制、事件、产物、
收尾和回执照常通过。它不判断哪个任务能不能领，那是平台的事。它起来时是关着的。
"""
import asyncio
import json
import re
import time

CLAIM = re.compile(r"/runners/tasks/claim/?")
MANAGED = re.compile(r"/internal/runner/v1/(ready|claim)/?")
TASK = re.compile(r"/runners/tasks/([^/]+)(/.*)?")
HEARTBEAT = re.compile(r"/runners/heartbeat/?")
HEAD_LIMIT, BODY_LIMIT = 1 << 16, 1 << 20
EMPTY = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
BROKEN = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def split_head(head):
    """返回 (方法, 路径, 头部表)。"""
    first, *rows = head.decode("latin-1").split("\r\n")
    method, target, _ = first.split(" ", 2)
    fields = {}
    for row in rows:
        name, colon, value = row.partition(":")
        if colon:
            fields[name.strip().lower()] = value.strip()
    return method, target.partition("?")[0], fields


def one_shot(head):
    """每个连接只走一个请求，这样每个请求都会经过这里的判断。"""
    rows = [row for row in head.rstrip(b"\r\n").split(b"\r\n")
            if row.partition(b":")[0].strip().lower() not in (b"connection", b"keep-alive", b"accept-encoding")]
    return b"\r\n".join(rows) + b"\r\nConnection: close\r\n\r\n"


def body_of(answer):
    """拆开一个读完了的回复，返回 (状态码, 正文)。没收全就抛 ValueError，半截的回复不算数。"""
    head, end, body = answer.partition(b"\r\n\r\n")
    first, _, rows = head.decode("latin-1").partition("\r\n")
    fields = {name.strip().lower(): value.strip() for name, _, value in (row.partition(":") for row in rows.split("\r\n"))}
    if not end or not first.startswith("HTTP/1."):
        raise ValueError("回复的头没收全")
    status = int(first.split(" ")[1])
    if "chunked" in fields.get("transfer-encoding", "").lower():
        rest, body = body, b""
        while True:
            size, end, rest = rest.partition(b"\r\n")
            size = int(size.split(b";")[0], 16)
            if not end or len(rest) < size + 2:
                raise ValueError("回复没收全")
            if not size:
                break
            body, rest = body + rest[:size], rest[size + 2:]
    elif "content-length" in fields:
        if len(body) != int(fields["content-length"]):
            raise ValueError("回复没收全")
    elif status != 204:
        raise ValueError("回复没写长度，分不清收没收全")
    return status, body


def verdict(answer):
    """平台对收尾的答复：收下了是 finished，说租约已经没了是 cut，其余都不算有结论。"""
    try:
        status, body = body_of(answer)
        value = json.loads(body)
        if status == 200 and value.get("ok") is True:
            return "finished"
        return "cut" if status == 409 and value.get("error") == "task lease lost" else None
    except (ValueError, AttributeError, IndexError):
        return None


def refused(answer):
    """平台完整地回了一个错误。这种原样交给 Runner，由它决定怎么重报。"""
    try:
        return body_of(answer)[0] >= 400
    except (ValueError, IndexError):
        return False


class Gate:
    def __init__(self, upstream, port, slots, log, on_heartbeat=None, hold=5):
        self.upstream, self.port, self.slots, self.log = upstream, port, slots, log
        self.on_heartbeat, self.hold = on_heartbeat, hold
        self.open = False
        self.changed = asyncio.Event()
        self.claiming, self.steps, self.history, self.server = 0, {}, [], None
        self.closed_at, self.last_activity = time.time(), time.time()

    async def start(self):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", self.port, limit=HEAD_LIMIT)
        self.port = self.server.sockets[0].getsockname()[1]

    def set(self, value):
        if value != self.open:
            self.open = value
            if not value:
                self.closed_at = time.time()
            self.changed.set()
            self.changed = asyncio.Event()

    def running(self):
        """还没有明确结束的步骤。没有消息不等于结束：一直算在跑，直到平台确认或开位到点。"""
        return [step["task_id"] for step in self.history if step["ended_at"] is None]

    def room(self):
        return self.open and len(self.running()) + self.claiming < self.slots

    async def serve(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 60)
            method, path, fields = split_head(head)
            if CLAIM.fullmatch(path) or MANAGED.fullmatch(path):
                await self.claim(head, path, fields, reader, writer)
            else:
                await self.forward(head, method, path, fields, reader, writer)
            await writer.drain()
        except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    async def body(self, fields, reader):
        size = int(fields.get("content-length", 0))
        if not 0 <= size <= BODY_LIMIT or "transfer-encoding" in fields:
            raise ValueError("领取请求的正文不合规")
        return await reader.readexactly(size)

    def nothing(self, path, body):
        """按各自的协议回答“现在没有活”。"""
        if not MANAGED.fullmatch(path):
            return EMPTY
        asked = json.loads(body)
        text = json.dumps({**{key: asked[key] for key in ("v", "op", "id", "key")}, "code": "NO_WORK", "body": {}}).encode()
        return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                + str(len(text)).encode() + b"\r\n\r\n" + text)

    async def claim(self, head, path, fields, reader, writer):
        body = await self.body(fields, reader)
        if MANAGED.fullmatch(path):         # 开发位不走托管领取，开着也一律答没有活
            await asyncio.sleep(self.hold)
            return writer.write(self.nothing(path, body))
        look = bool(json.loads(body or b"{}").get("preflight"))
        if not self.room():
            try:                        # 别让 Runner 空转，也别让它等到超时
                await asyncio.wait_for(self.changed.wait(), self.hold)
            except asyncio.TimeoutError:
                pass
        if not self.room():
            return writer.write(EMPTY)
        if not look:
            self.claiming += 1
        try:
            asking = asyncio.ensure_future(self.ask(one_shot(head) + body))
            if look:                    # 预检会挂着等活，关闸时直接断开，它不占租约
                closing = asyncio.ensure_future(self.closing())
                await asyncio.wait((asking, closing), return_when=asyncio.FIRST_COMPLETED)
                closing.cancel()
                if not asking.done() or not self.open:
                    asking.cancel()
                    await asyncio.gather(asking, return_exceptions=True)
                    return writer.write(EMPTY)
            answer = await asking       # 正式领取发出去了就等到底并交回，否则任务会悬着
            return writer.write(answer if look or self.note(answer) else EMPTY)
        except (OSError, ValueError, asyncio.TimeoutError):
            return writer.write(BROKEN)
        finally:
            if not look:
                self.claiming -= 1

    async def closing(self):
        while self.open:
            await self.changed.wait()

    async def ask(self, data):
        reader, writer = await asyncio.open_connection(*self.upstream)
        try:
            writer.write(data)
            await writer.drain()
            return await asyncio.wait_for(reader.read(-1), 120)
        finally:
            writer.close()

    def note(self, answer):
        """记下领到的步骤，返回能不能交给 Runner。

        同一个任务还在跑，或者来的是已经交过的那一轮，都不交第二份，原记录不动。
        平台每次新租约都会把 attempt 加一，靠它认新一轮；多出来的租约由平台到期收回。"""
        status, body = body_of(answer)
        task = (json.loads(body).get("task") or {}) if status == 200 and body else {}
        name = task.get("id")
        if not name:
            return True
        turn, last = int(task.get("attempt") or 0), self.steps.get(name)
        if last and (last["ended_at"] is None or turn <= last["turn"]):
            self.log("平台又给了一次已经交过的任务，没有再交给 Runner")
            return False
        now = self.last_activity = time.time()
        step = dict(task_id=name, claimed_at=now, ended_at=None, outcome=None, turn=turn)
        self.steps[name] = step         # 同一个任务的新一轮另记一条
        self.history.append(step)
        return True

    async def forward(self, head, method, path, fields, reader, writer):
        """原样转发。升级成 WebSocket 的连接两边对接，直到一方断开。"""
        match = TASK.fullmatch(path)
        step = self.steps.get(match[1]) if match else None
        if step:
            self.last_activity = time.time()
        beat = method == "POST" and HEARTBEAT.fullmatch(path) and self.on_heartbeat
        finishing = method == "POST" and step and match[2] == "/complete"
        body = await self.body(fields, reader) if beat else b""
        try:
            up_reader, up_writer = await asyncio.open_connection(*self.upstream)
        except OSError:
            return writer.write(BROKEN)
        upload = None
        try:
            up_writer.write((head if "upgrade" in fields else one_shot(head)) + body)
            upload = asyncio.ensure_future(self.pump(reader, up_writer))
            if not (beat or finishing):
                return await self.pump(up_reader, writer)
            answer = await asyncio.wait_for(up_reader.read(-1), 120)
            outcome = verdict(answer) if finishing else None
            if finishing and outcome is None and not refused(answer):
                answer = BROKEN         # Runner 只看状态行，半截的成功不能交给它，让它重报
            writer.write(answer)
            await writer.drain()
            if beat and answer[:12].endswith(b" 200"):
                self.on_heartbeat(body)
            if outcome and step["ended_at"] is None:        # 没确认的留在途中，等 Runner 重报
                step.update(ended_at=time.time(), outcome=outcome)
                self.last_activity = time.time()
        finally:
            if upload:
                upload.cancel()
            up_writer.close()
        return None

    @staticmethod
    async def pump(reader, writer):
        try:
            while data := await reader.read(1 << 16):
                writer.write(data)
                await writer.drain()
        except OSError:
            pass

    def cut(self):
        """收尾时还没结束的步骤，如实记成中断。"""
        for step in self.history:
            if step["ended_at"] is None:
                step.update(ended_at=time.time(), outcome="cut")

    def receipts(self):
        return [{key: step[key] for key in ("task_id", "claimed_at", "ended_at", "outcome")}
                for step in self.history]

    async def stop(self):
        self.set(False)
        if self.server:
            self.server.close()

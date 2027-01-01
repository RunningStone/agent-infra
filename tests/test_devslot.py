"""开发 slot 里不需要 Linux 就能核的部分：闸门、代理的状态、钩子、看门、期限和给 takt 的读数。"""
from tests.runtime_fixture import RUNTIME
import asyncio
import contextlib
import errno
import hashlib
import importlib
import io
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SWITCH = RUNTIME / "dev-slot/switch"
SITE_SWITCH = ROOT / "config/dual-host-example/dev-slot/switch"
NAMES = ("cgroups", "machine_view", "takt_pod", "broker", "gate", "supervisor", "watch", "devslot")
sys.path[:0] = [str(SWITCH), str(SWITCH / "agent")]
cgroups, machine_view, takt_pod, broker, gate, supervisor, watch, devslot = map(importlib.import_module, NAMES)
hook = importlib.import_module("hook")
devslot_run = importlib.import_module("devslot_run")
del sys.path[:2]


def quiet(_text):
    pass


def enter(test, manager):
    """进入一个 with，测试结束时退出。"""
    value = manager.__enter__()
    test.addCleanup(manager.__exit__, None, None, None)
    return value


def http(status, body=b"", kind=b"application/json"):
    return (b"HTTP/1.1 %d X\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n" % (status, kind, len(body))) + body


class Platform:
    """假平台。记下收到的请求，按路径给答复；claim 可以先扣住不答。"""

    def __init__(self):
        self.seen, self.answers, self.hold = [], {}, None

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.address = self.server.sockets[0].getsockname()
        return self

    async def __aexit__(self, *_):
        self.server.close()

    async def serve(self, reader, writer):
        with contextlib.suppress(asyncio.IncompleteReadError, OSError):
            head = await reader.readuntil(b"\r\n\r\n")
            method, path, fields = gate.split_head(head)
            body = await reader.readexactly(int(fields.get("content-length", 0)))
            self.seen.append((method, path, body, fields))
            if self.hold:
                await self.hold.wait()
            writer.write(self.answers.get(path, http(200, b'{"ok":true}')))
            await writer.drain()
        writer.close()


async def call(port, method, path, body=b"{}"):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
    answer = await asyncio.wait_for(reader.read(-1), 10)
    writer.close()
    return gate.body_of(answer)


CLAIM = "/runners/tasks/claim"
LOOK = json.dumps({"preflight": True}).encode()


class GateTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.platform = await Platform().__aenter__()
        self.addAsyncCleanup(self.platform.__aexit__)
        self.beats = []
        self.gate = gate.Gate(self.platform.address, 0, 2, quiet, self.beats.append, hold=0.1)
        await self.gate.start()
        self.addAsyncCleanup(self.gate.stop)

    def task(self, name):
        self.platform.answers[CLAIM] = http(200, json.dumps({"task": {"id": name, "attempt": 1}}).encode())

    async def test_starts_closed_and_blocks_both_ways_of_claiming(self):
        self.task("t1")
        self.assertEqual((204, b""), await call(self.gate.port, "POST", CLAIM, LOOK))
        self.assertEqual((204, b""), await call(self.gate.port, "POST", CLAIM))
        for word in ("ready", "claim"):
            asked = {"v": 1, "op": word, "id": "i", "key": "k", "body": {}}
            for opened in (False, True):            # 开发位不走托管领取，开着也不放
                self.gate.set(opened)
                status, body = await call(self.gate.port, "POST", f"/internal/runner/v1/{word}", json.dumps(asked).encode())
                self.assertEqual((200, dict(asked, code="NO_WORK")), (status, json.loads(body)))
        self.assertEqual([], self.platform.seen)

    async def test_everything_else_passes_while_closed(self):
        paths = ["/runners/register", "/runners/heartbeat", "/runners/tasks/t/lease/renew", "/runners/tasks/t/control",
                 "/runners/tasks/t/events", "/runners/tasks/t/artifacts", "/runners/tasks/t/complete",
                 "/internal/runner/v1/pulse", "/internal/runner/v1/finish"]
        for path in paths:
            self.assertEqual(200, (await call(self.gate.port, "POST", path, b'{"a":1}'))[0], path)
        self.assertEqual(paths, [path for _, path, _, _ in self.platform.seen])
        self.assertEqual([b'{"a":1}'], self.beats)

    async def test_counts_steps_and_stops_at_the_slot_count(self):
        self.gate.set(True)
        for name in ("t1", "t2"):
            self.task(name)
            self.assertEqual(200, (await call(self.gate.port, "POST", CLAIM))[0])
        self.task("t3")
        self.assertEqual(204, (await call(self.gate.port, "POST", CLAIM))[0])
        self.platform.answers["/runners/tasks/t1/complete"] = http(200, b'{"ok":true}')
        await call(self.gate.port, "POST", "/runners/tasks/t1/complete")
        self.assertEqual(["t2"], self.gate.running())
        self.assertEqual(200, (await call(self.gate.port, "POST", CLAIM))[0])
        self.gate.cut()
        self.assertEqual(["finished", "cut", "cut"], [step["outcome"] for step in self.gate.receipts()])

    async def test_only_a_whole_confirmed_answer_ends_a_step(self):
        self.gate.set(True)
        self.task("t1")
        await call(self.gate.port, "POST", CLAIM)
        path, whole = "/runners/tasks/t1/complete", http(200, b'{"ok":true}')
        for answer, told in ((whole[:-1], 502), (whole[:40], 502), (b"", 502), (http(200, b"{}"), 502), (http(204), 502),
                             (b"HTTP/1.1 200 OK\r\n\r\n" + b'{"ok":true}', 502), (http(500), 500), (http(413, b"{}"), 413)):
            self.platform.answers[path] = answer
            self.assertEqual(told, (await call(self.gate.port, "POST", path))[0], answer)
            self.assertEqual(["t1"], self.gate.running())
        self.platform.answers[path] = whole
        self.assertEqual(200, (await call(self.gate.port, "POST", path))[0])
        self.assertEqual(["finished"], [step["outcome"] for step in self.gate.receipts()])

    async def test_lost_lease_ends_the_step_as_cut(self):
        self.gate.set(True)
        self.task("t1")
        await call(self.gate.port, "POST", CLAIM)
        self.platform.answers["/runners/tasks/t1/complete"] = http(409, b'{"error":"task lease lost"}')
        self.assertEqual(409, (await call(self.gate.port, "POST", "/runners/tasks/t1/complete"))[0])
        self.assertEqual(["cut"], [step["outcome"] for step in self.gate.receipts()])

    async def test_the_same_running_task_is_delivered_once(self):
        self.gate.set(True)
        self.task("t1")
        self.assertEqual(200, (await call(self.gate.port, "POST", CLAIM))[0])
        first = dict(self.gate.receipts()[0])
        self.assertEqual((204, b""), await call(self.gate.port, "POST", CLAIM))
        self.assertEqual([first], self.gate.receipts())
        self.platform.answers["/runners/tasks/t1/complete"] = http(200, b'{"ok":true}')
        await call(self.gate.port, "POST", "/runners/tasks/t1/complete")
        self.assertEqual((204, b""), await call(self.gate.port, "POST", CLAIM))     # 迟到的同一轮
        self.platform.answers[CLAIM] = http(200, b'{"task": {"id": "t1", "attempt": 2}}')
        self.assertEqual(200, (await call(self.gate.port, "POST", CLAIM))[0])       # 新一轮照给，另记一条
        self.assertEqual(["finished", None], [step["outcome"] for step in self.gate.receipts()])

    async def test_silence_never_frees_a_step(self):
        self.gate.set(True)
        self.task("t1")
        await call(self.gate.port, "POST", CLAIM)
        with mock.patch.object(gate.time, "time", lambda: 9e9):
            self.assertEqual(["t1"], self.gate.running())

    async def test_closing_drops_the_look_but_delivers_the_claim(self):
        self.gate.set(True)
        self.task("t1")
        self.platform.hold = asyncio.Event()
        look = asyncio.ensure_future(call(self.gate.port, "POST", CLAIM, LOOK))
        real = asyncio.ensure_future(call(self.gate.port, "POST", CLAIM))
        while len(self.platform.seen) < 2:
            await asyncio.sleep(0.01)
        self.gate.set(False)
        self.assertEqual(204, (await look)[0])
        self.assertFalse(real.done())
        self.platform.hold.set()
        self.assertEqual("t1", json.loads((await real)[1])["task"]["id"])
        self.assertEqual(["t1"], self.gate.running())

    async def test_websocket_and_dead_platform(self):
        async def echo(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            writer.write(await reader.readexactly(4))
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.gate.upstream = server.sockets[0].getsockname()
        reader, writer = await asyncio.open_connection("127.0.0.1", self.gate.port)
        writer.write(b"GET /runners/connect HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        self.assertIn(b" 101 ", await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"ping")
        self.assertEqual(b"ping", await asyncio.wait_for(reader.read(-1), 5))
        writer.close()
        server.close()
        await server.wait_closed()
        self.assertEqual(502, (await call(self.gate.port, "POST", "/runners/heartbeat"))[0])

    def test_reads_chunked_answers(self):
        raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n"
        self.assertEqual((200, b"abcde"), gate.body_of(raw))
        for size in range(len(raw) - 1):
            with self.assertRaises((ValueError, IndexError), msg=raw[:size]):
                gate.body_of(raw[:size])


class FakeGroup:
    """代替试跑的 cgroup：记下上限和进来的进程。"""

    made = []

    def __init__(self, _tree, job, attempt, memory, cpus, pids):
        self.name, self.limits = f"takt-{job}-r{attempt}.scope", (memory, cpus, pids)
        self.path, self.pids, self.killed = self, [], False
        self.usage = dict(peak=5, cpu_ms=7, killed=False, own_limit=False)
        FakeGroup.made.append(self)

    def admit(self, pid):
        self.pids.append(pid)

    def used(self):
        return self.usage


class FakePod:
    healthy, why = True, None

    def __init__(self):
        self.submitted, self.state, self.cancelled = [], {}, []

    async def submit(self, trial, *_):
        if not self.healthy:
            raise takt_pod.Unavailable(self.why)
        self.submitted.append(trial)
        self.state[f"j{len(self.submitted)}"] = {"kind": trial, "state": "queued"}
        return f"j{len(self.submitted)}"

    def jobs(self):
        return self.state

    async def find(self, trial):
        return next((job for job, row in self.state.items()
                     if row["kind"] == trial and row["state"] not in takt_pod.OVER), None)

    async def cancel(self, job):
        self.cancelled.append(job)


class Talk:
    """测试里的客户端或占位作业。

    真的那一头是另一个进程，连接到它自己关才断。这里留着引用，因为从 3.12 起，没人引用的连接会被解释器顺手关掉。"""

    kept = []

    @classmethod
    def drop(cls):
        for one in cls.kept:
            one.writer.close()
        cls.kept.clear()

    @classmethod
    async def open(cls, path, **message):
        self = cls()
        cls.kept.append(self)
        self.reader, self.writer = await asyncio.open_unix_connection(path)
        self.say(**message)
        return self

    def say(self, **message):
        self.writer.write(json.dumps(message).encode() + b"\n")

    async def hear(self, wait=5):
        line = await asyncio.wait_for(self.reader.readline(), wait)
        return json.loads(line) if line else None


class BrokerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = enter(self, tempfile.TemporaryDirectory(dir="/tmp"))
        self.pub, self.priv = folder + "/p", folder + "/l"
        self.branch = "agents"
        FakeGroup.made = []
        for target, name, value in ((broker, "peer", lambda _w: 100), (broker, "parent", lambda _p: 100),
                                    (cgroups, "Trial", FakeGroup), (cgroups, "members", lambda g: g.pids),
                                    (cgroups, "populated", lambda g: False), (cgroups, "remove", lambda g: True),
                                    (cgroups, "kill", lambda g: setattr(g, "killed", True))):
            enter(self, mock.patch.object(target, name, value))
        self.pod = FakePod()
        limits = dict(request_mib=2048, request_cores=2, memory_mib=6144, cores=4, seconds=3600, pids=99)
        self.broker = broker.Broker(None, self.pod, limits, self.pub, self.priv, quiet, patience=0)
        self.broker.branch_of = lambda _pid: self.branch
        await self.broker.start()
        self.addCleanup(Talk.drop)
        self.addAsyncCleanup(self.broker.stop, 0.2)

    async def ask(self):
        client = await Talk.open(self.pub, op="run", v=1, label="pytest")
        await self.until(lambda: self.pod.submitted)
        return client

    async def until(self, check):
        for _ in range(500):
            if check():
                return
            await asyncio.sleep(0.01)
        self.fail("等不到")

    async def lease(self, trial=None):
        self.branch = "takt"
        talk = await Talk.open(self.priv, op="lease", trial=trial or self.pod.submitted[-1], job="j1")
        await asyncio.sleep(0.05)
        self.branch = "agents"
        return talk

    async def join(self, token):
        child = await Talk.open(self.pub, op="join", token=token)
        return await child.hear()

    async def finished(self, client, token, code):
        FakeGroup.made[-1].pids.clear()
        client.say(op="exit", code=code, token=token)
        return await client.hear()

    async def begin(self):
        client = await self.ask()
        lease = await self.lease()
        word = await client.hear()
        self.assertEqual({"ev": "ok"}, await self.join(word["token"]))
        return client, lease, word["token"]

    async def test_runs_once_and_returns_the_slot(self):
        client, lease, token = await self.begin()
        self.assertEqual((6144 << 20, 4, 99), FakeGroup.made[0].limits)
        self.assertEqual("takt-j1-r1.scope", FakeGroup.made[0].name)
        self.assertEqual({"ev": "done", "outcome": "ok", "why": ""}, await self.finished(client, token, 3))
        self.assertEqual({"code": 0}, await lease.hear())
        await self.until(lambda: not self.broker.commands)
        row = self.broker.records[0]
        self.assertEqual(("finished", 3, 7, 5, "j1"), tuple(
            row[key] for key in ("outcome", "exit_code", "cpu_ms", "memory_peak", "takt_job")))

    async def test_a_command_that_says_it_needs_too_much_is_refused_at_once(self):
        for need, why in ((16384, "这条命令要 16384 MiB，开发位里单条最多 6144 MiB"), (6145, "单条最多 6144 MiB"), ("16G", "正整数"), (0, "正整数"), (True, "正整数")):
            client = await Talk.open(self.pub, op="run", v=1, label="make", need_mib=need)
            word = await client.hear()
            self.assertEqual("refused", word["ev"])
            self.assertIn(why, word["why"])
        self.assertEqual([], self.pod.submitted)            # 没有排队，也没有起过
        self.assertEqual({("not_started", 75)}, {(row["outcome"], row["exit_code"]) for row in self.broker.records})
        await Talk.open(self.pub, op="run", v=1, label="make", need_mib=6144)
        await self.until(lambda: self.pod.submitted)

    async def test_a_started_trial_is_never_started_twice(self):
        client, _, token = await self.begin()
        again = await self.lease()
        self.assertEqual({"code": 1}, await again.hear())
        self.assertEqual({"code": 1}, await (await self.lease("devslot-unknown")).hear())
        self.assertEqual({"ev": "no"}, await self.join(token))
        self.assertEqual(1, len(FakeGroup.made))
        client.writer.close()
        await self.until(lambda: not self.broker.commands)
        self.assertTrue(FakeGroup.made[0].killed)

    async def test_only_the_clients_own_child_may_join(self):
        client = await self.ask()
        await self.lease()
        token = (await client.hear())["token"]
        with mock.patch.object(broker, "parent", lambda _p: 555):
            self.assertEqual({"ev": "no"}, await self.join(token))
        self.assertEqual({"ev": "no"}, await self.join("guess"))
        self.assertEqual([], FakeGroup.made[0].pids)

    async def test_a_started_trial_taken_back_is_never_replayed(self):
        for word in ("term", None):
            FakeGroup.made, self.pod.submitted = [], []
            client, lease, _ = await self.begin()
            FakeGroup.made[0].pids.append(1)
            lease.say(op="term") if word else lease.writer.close()
            told = await client.hear()
            self.assertEqual(("done", "cut", 75), (told["ev"], told["outcome"], told["code"]))
            self.assertIn("没有测试结论，不是测试失败。它不会自动重跑", told["why"])
            self.assertTrue(FakeGroup.made[0].killed)
            self.assertIsNone(await client.hear())
            await self.until(lambda: not self.broker.commands)
            self.assertEqual(1, len(FakeGroup.made))
            self.assertEqual("cut", self.broker.records[-1]["outcome"])

    async def test_a_result_already_there_wins_over_being_taken_back(self):
        client, lease, token = await self.begin()
        FakeGroup.made[0].pids.clear()                      # 进程已经退了，退出码还在路上
        lease.say(op="term")
        await asyncio.sleep(0.1)
        client.say(op="exit", code=4, token=token)
        self.assertEqual("ok", (await client.hear())["outcome"])
        self.assertEqual(("finished", 4), tuple(self.broker.records[0][key] for key in ("outcome", "exit_code")))

    async def test_taken_back_before_starting_waits_again(self):
        client = await self.ask()
        lease = await self.lease()
        old = (await client.hear())["token"]
        lease.say(op="term")
        self.assertEqual("requeue", (await client.hear())["outcome"])
        self.assertEqual({"ev": "no"}, await self.join(old))
        await self.lease()
        word = await client.hear()
        self.assertEqual({"ev": "ok"}, await self.join(word["token"]))
        client.say(op="exit", code=0, token=word["token"])
        self.assertEqual("ok", (await client.hear())["outcome"])
        self.assertEqual(1, len(self.pod.submitted))

    async def test_a_group_that_will_not_empty_stops_everything(self):
        client, lease, _ = await self.begin()
        with mock.patch.object(cgroups, "populated", lambda g: True), mock.patch.object(cgroups, "remove", lambda g: False):
            self.broker.grace = 0.1
            lease.say(op="term")
            self.assertEqual("cut", (await client.hear())["outcome"])
        self.assertTrue(self.broker.stuck)
        with self.assertRaises(asyncio.TimeoutError):
            await lease.hear(0.2)                           # 名额不还
        late = await Talk.open(self.pub, op="run", v=1, label="x")
        self.assertEqual("refused", (await late.hear())["ev"])

    async def test_nothing_gets_through_after_closing(self):
        """停收以后，迟到的名额、已经发出的许可和退回直跑三条路都要挡住。"""
        waiting = await self.ask()
        self.broker.closed_why = "停"
        await self.lease()
        self.assertEqual({"ev": "refused", "why": "停"}, await waiting.hear())
        self.broker.closed_why, self.pod.submitted = None, []
        granted = await self.ask()
        await self.lease()
        token = (await granted.hear())["token"]
        self.broker.closed_why = "停"
        self.assertEqual({"ev": "no"}, await self.join(token))
        granted.say(op="unstarted", token=token)
        self.assertEqual({"ev": "refused", "why": "停"}, await granted.hear())
        self.assertEqual([("not_started", 75)] * 2, [(row["outcome"], row["exit_code"]) for row in self.broker.records])

    async def test_background_processes_live_on_like_before(self):
        client, lease, token = await self.begin()
        client.say(op="exit", code=0, token=token)
        FakeGroup.made[0].pids.append(7)
        told = await client.hear()
        self.assertEqual("ok", told["outcome"])
        self.assertIn("个后台进程在跑，留到本步骤结束", told["why"])
        self.assertFalse(FakeGroup.made[0].killed)
        self.assertEqual({"code": 0}, await lease.hear())
        await self.until(lambda: self.broker.records[0]["usage_final"])

    async def test_resubmits_only_after_takt_says_the_old_job_is_over(self):
        await self.ask()
        self.pod.state["j1"]["state"] = "lost"
        with mock.patch.object(self.broker, "next_event", mock.AsyncMock(
                side_effect=lambda *_: asyncio.sleep(0.01, ("timeout", None)))):
            await asyncio.sleep(0)
        await self.until(lambda: len(self.pod.submitted) == 2)
        self.assertEqual(self.pod.submitted[0], self.pod.submitted[1])

    async def test_takt_down_sends_the_test_back_to_the_old_sandbox(self):
        self.pod.healthy, self.pod.why = False, "takt 没有在运行"
        client = await Talk.open(self.pub, op="run", v=1, label="pytest")
        self.assertEqual({"ev": "down", "why": "takt 没有在运行"}, await client.hear())

    async def test_memory_limits_are_told_apart(self):
        client, _, token = await self.begin()
        FakeGroup.made[0].usage.update(killed=True, own_limit=True)
        client.say(op="exit", code=137, token=token)
        told = await client.hear()
        self.assertEqual(("oom", 137), (told["outcome"], told["code"]))

    async def test_slot_level_oom_is_not_a_test_result(self):
        client, _, token = await self.begin()
        FakeGroup.made[0].usage.update(killed=True)
        client.say(op="exit", code=137, token=token)
        told = await client.hear()
        self.assertEqual(("cut", 75), (told["outcome"], told["code"]))

    async def test_cut_stops_running_and_refuses_waiting(self):
        client, _, _ = await self.begin()
        waiting = await Talk.open(self.pub, op="run", v=1, label="make")
        await self.until(lambda: len(self.pod.submitted) == 2)
        self.broker.cut()
        told = await client.hear()
        self.assertEqual(("cut", 75), (told["outcome"], told["code"]))
        self.assertRegex(told["why"], r"^开发位被收回，本条运行了 \d+ 秒后被停，没有测试结论，不是测试失败$")
        self.assertEqual("refused", (await waiting.hear())["ev"])
        self.assertTrue(FakeGroup.made[0].killed)
        await self.until(lambda: not self.broker.commands)
        self.assertEqual(["cut", "not_started"], [row["outcome"] for row in self.broker.records])

    async def test_nested_and_outside_callers(self):
        for branch, event in (("jobs", "nested"), ("main", "refused"), (None, "refused")):
            self.branch = branch
            client = await Talk.open(self.pub, op="run", v=1, label="x")
            self.assertEqual(event, (await client.hear())["ev"])
        self.branch = "agents"
        spy = await Talk.open(self.priv, op="lease", trial="x", job="j")
        # 拒绝时服务端直接关闭尚有未读数据的套接字。Linux 可返回 ECONNRESET。
        with contextlib.suppress(ConnectionResetError):
            self.assertIsNone(await spy.hear())

    async def test_leaving_while_queued_cancels_the_job(self):
        client = await self.ask()
        client.writer.close()
        await self.until(lambda: self.pod.cancelled)
        self.assertEqual([], FakeGroup.made)

    async def test_note_accepts_steps_validates_truncates_and_caps(self):
        activity_before = self.broker.last_activity
        with mock.patch.object(broker, "peer", side_effect=[201, 202] + [203] * 12 + list(range(300, 600))):
            for branch in ("agents", "jobs"):
                self.branch = branch
                c = await Talk.open(self.pub, op="note", v=1, kind="routed", label="pytest\x00\n",
                                    why="rewritten\x1b[31m", command="/srv/work/test_a.py\r\n pytest -q")
                self.assertEqual({"ev": "noted"}, await c.hear())
                self.assertIsNone(await c.hear())

            for branch in ("main", None):
                self.branch = branch
                c = await Talk.open(self.pub, op="note", v=1, kind="missed", label="pytest", why="outside", command="pytest")
                self.assertIsNone(await c.hear())

            self.branch = "agents"
            bad_payloads = [
                dict(op="note", v=2, kind="routed", label="p", why="w", command="c"),
                dict(op="note", v=True, kind="routed", label="p", why="w", command="c"),
                dict(op="note", v=1, kind="other", label="p", why="w", command="c"),
                dict(op="note", v=1, kind="missed", label=123, why="w", command="c"),
                dict(op="note", v=1, kind="missed", label="p", why=None, command="c"),
                dict(op="note", v=1, kind="missed", label="p", why="w", command=["c"]),
                dict(op="note", v=1, kind="missed", label="p", why="w"),
                dict(op="note", v=1, kind="missed", label="p", why="w", command="c", extra="x"),
            ]
            for bad in bad_payloads:
                c = await Talk.open(self.pub, **bad)
                self.assertIsNone(await c.hear(), bad)
            self.assertEqual({"routed": 2, "missed": 0}, self.broker.note_counts)
            self.assertEqual(("pytest", "rewritten[31m", "/srv/work/test_a.py pytest -q"),
                             (self.broker.notes[0]["label"], self.broker.notes[0]["why"], self.broker.notes[0]["command"]))

            # Duplicate (same pid + command) replies noted but does not inflate counts; different pid counts.
            for _ in range(2):
                dup = await Talk.open(self.pub, op="note", v=1, kind="missed",
                                      label="L" * 80, why="W" * 200, command="C" * 500)
                self.assertEqual({"ev": "noted"}, await dup.hear())
            self.assertEqual({"routed": 2, "missed": 1}, self.broker.note_counts)
            self.assertEqual((40, 120, 300), (len(self.broker.notes[-1]["label"]),
                                              len(self.broker.notes[-1]["why"]),
                                              len(self.broker.notes[-1]["command"])))

            # Exceeding 200 entries stores only 200 notes while keeping total counts, and never changes closed_why/last_activity/commands.
            for i in range(205):
                kind = "routed" if i % 2 == 0 else "missed"
                c = await Talk.open(self.pub, op="note", v=1, kind=kind, label=f"p{i}", why=f"r{i}", command=f"cmd {i}")
                self.assertEqual({"ev": "noted"}, await c.hear())
            self.assertEqual(200, len(self.broker.notes))
            self.assertEqual(208, sum(self.broker.note_counts.values()))
            self.assertEqual(activity_before, self.broker.last_activity)
            self.assertEqual({}, self.broker.commands)
            self.assertIsNone(self.broker.closed_why)

            # Notes arriving after closed_why do not alter closed_why or block a run/close.
            self.broker.closed_why = "开发位被收回"
            late = await Talk.open(self.pub, op="note", v=1, kind="routed", label="late", why="late", command="pytest")
            self.assertEqual({"ev": "noted"}, await late.hear())
            self.assertEqual("开发位被收回", self.broker.closed_why)
            self.assertEqual(activity_before, self.broker.last_activity)


class HookTest(unittest.TestCase):
    ON = {"DEVSLOT_RUN": "/opt/a b/devslot_run.py", "DEVSLOT_SOCKET": "/run/x"}
    CHANGED = {
        "pytest -q": "@ pytest -q", "cd a && FOO=1 pytest -q 2>&1 | tail -5": "cd a && FOO=1 @ pytest -q 2>&1 | tail -5",
        "timeout 60 pytest x": "@ timeout 60 pytest x", "bash -c 'cd x; make test'": "@ bash -c 'cd x; make test'",
        "for i in 1 2; do pytest $i; done": "for i in 1 2; do @ pytest $i; done", "! pytest": "! @ pytest",
        "cat <<EOF > f\npytest\nEOF\npytest a": "cat <<EOF > f\npytest\nEOF\n@ pytest a",
        "(cd x && make -j4)": "(cd x && @ make -j4)", "npm run test:unit": "@ npm run test:unit",
        "$PY -m unittest": "@ $PY -m unittest", "2>/dev/null pytest": "2>/dev/null @ pytest",
        "uv run pytest": "@ uv run pytest", "sleep 5 & pytest &": "sleep 5 & @ pytest &",
        "x=$(pytest -q)": "x=$(@ pytest -q)", "A=(1 2); pytest": "A=(1 2); @ pytest",
        "ls | xargs pytest": "ls | @ xargs pytest",
        "time pytest -q": "time @ pytest -q", "time -p pytest | cat": "time -p @ pytest | cat",
        "TIMEFORMAT=slot; time FOO=1 pytest": "TIMEFORMAT=slot; time FOO=1 @ pytest",
        "env time -o runtime.log pytest": "@ env time -o runtime.log pytest",
        "/usr/bin/time -o runtime.log pytest": "@ /usr/bin/time -o runtime.log pytest",
        "cat <<'EOF' | bash\npytest -q\nEOF": "cat <<'EOF' | @ bash\npytest -q\nEOF",
        "bash <<< 'pytest -q'": "@ bash <<< 'pytest -q'"}
    SAME = ["echo pytest", "git commit -m 'run pytest'", "npm install", "python3 foo.py",
            "pytest --version", "grep -rn pytest . # pytest", "echo 'pytest", "cat <<EOF\npytest",
            "@/devslot_run.py pytest", "cat tests/run_test.sh", "", "$(", "`"]

    def test_rewrites_only_test_commands(self):
        for before, after in self.CHANGED.items():
            with self.subTest(before=before):
                self.assertEqual(after, hook.rewrite(before, "@"))
                self.assertEqual(after, hook.rewrite(after, "@"))
        for text in self.SAME:
            self.assertEqual(text, hook.rewrite(text, "@"))

    def test_does_nothing_outside_the_slot(self):
        event = {"tool_input": {"command": "pytest"}}
        self.assertIsNone(hook.answer(event, {}))
        self.assertIsNone(hook.answer({"tool_input": {"command": ["pytest"]}}, self.ON))
        self.assertIsNone(hook.answer({"tool_input": {"command": "ls"}}, self.ON))

    def test_answers_each_cli_the_way_it_reads(self):
        event = {"tool_input": {"command": "pytest", "description": "d"}}
        told = hook.answer(event, self.ON)["hookSpecificOutput"]
        self.assertEqual({"command": "/usr/bin/python3 -IS '/opt/a b/devslot_run.py' pytest", "description": "d",
                          "timeout": 300000}, told["updatedInput"])
        self.assertNotIn("permissionDecision", told)
        told = hook.answer(dict(event, turn_id="1"), self.ON)["hookSpecificOutput"]
        self.assertEqual("allow", told["permissionDecision"])
        self.assertNotIn("timeout", told["updatedInput"])

    def test_sanitized_commands(self):
        fixtures = Path(__file__).parent / "dev_slot/hook-commands.jsonl"
        for row in map(json.loads, fixtures.read_text(encoding="utf-8").splitlines()):
            before = row["command"]
            with self.subTest(command=before), tempfile.TemporaryDirectory() as root:
                for name, source in row.get("files", {}).items():
                    path = Path(root, name)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding="utf-8")
                runner = self.ON["DEVSLOT_RUN"]
                prefix = "/usr/bin/python3 -IS '/opt/a b/devslot_run.py'"
                after, plan = hook.inspect(before, prefix, root, runner)
                self.assertEqual(row["expect"] == "该改", after != before)
                kind = row.get("kind", "routed" if after != before else None)
                note = plan.note(before)
                self.assertEqual(kind, note["kind"] if note else None)
                self.assertEqual(after, hook.inspect(after, prefix, root, runner)[0])

    def test_reads_literal_scripts_across_directories_and_symlinks(self):
        with tempfile.TemporaryDirectory() as parent:
            cwd = Path(parent, "project")
            cwd.mkdir()
            outside = Path(parent, "external script.sh")
            outside.write_text("pytest\n")
            python = Path(parent, "external.py")
            python.write_text("import unittest; unittest.main()\n")
            (cwd / "outside.sh").symlink_to(outside)
            (cwd / "external").symlink_to(parent, target_is_directory=True)
            before = (f"bash {shlex.quote(str(outside))}", f"python3 {shlex.quote(str(python))}", "bash outside.sh",
                      "bash 'external/external script.sh'", "bash '../external script.sh'")
            for command in before:
                with self.subTest(command=command):
                    self.assertEqual("@ " + command, hook.rewrite(command, "@", cwd))
            link = Path(parent, "project-link")
            link.symlink_to(cwd, target_is_directory=True)
            self.assertEqual("@ bash outside.sh", hook.rewrite("bash outside.sh", "@", link))
            activate = Path(parent, "activate")
            activate.write_text("export BIN=tools\n")
            command = f"source {shlex.quote(str(activate))}"
            for suffix, kind in ((" && ls", None), (" && pytest", "routed")):
                after, plan = hook.inspect(command + suffix, "@", cwd)
                self.assertEqual(command + suffix.replace("pytest", "@ pytest"), after)
                self.assertEqual(kind, plan.note(command + suffix)["kind"] if kind else plan.note(command + suffix))

    def test_skips_special_inaccessible_or_oversize_scripts(self):
        with tempfile.TemporaryDirectory() as cwd:
            cwd = Path(cwd)
            os.mkfifo(cwd / "fifo.sh")
            (cwd / "large.sh").write_text("#" * hook.SCRIPT_LIMIT + "\npytest\n")
            for name in ("fifo.sh", "large.sh", '"$FILE"'):
                with self.subTest(name=name):
                    before = f"bash {name}"
                    after, plan = hook.inspect(before, "@", cwd)
                    self.assertEqual(before, after)
                    self.assertEqual("missed", plan.note(before)["kind"])
            with mock.patch.object(hook, "read_script", side_effect=PermissionError(errno.EACCES, "denied")):
                before = "python3 helper.py"
                after, plan = hook.inspect(before, "@", cwd)
                self.assertEqual(before, after)
                self.assertEqual("missed", plan.note(before)["kind"])

    def test_preserves_command_substitution_bytes_timing_and_stdin(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = root / "devslot_run.py"
            runner.write_text("import os, sys\nsys.stderr.write('runner note\\n')\nos.execvp(sys.argv[1], sys.argv[1:])\n")
            test = root / "pytest"
            test.write_text("#!/bin/sh\nprintf 'A\\377\\n\\nB\\n\\n'\n")
            test.chmod(0o700)
            env = dict(os.environ, PATH=str(root) + ":" + os.environ["PATH"])
            prefix = "/usr/bin/python3 -IS " + str(runner)
            # Newer interpreters return 5 for an empty unittest suite.
            case = 'type("Probe", (unittest.TestCase,), {"test_ok": lambda self: self.assertTrue(True)})'
            test_commands = (
                """result="$(pytest -q)"; printf '%s' "$result" """,
                "TIMEFORMAT='shell timing'; time FOO=1 pytest | cat",
                "python3 - <<'PY'\nimport unittest\nprint('stdin reached Python')\nunittest.main()\nPY",
                "cat <<'EOF' | bash\npytest -q\nEOF",
                "cat <<'PY' | python3 -\nimport unittest\nprint('piped body')\nunittest.main()\nPY",
                "bash <<< 'pytest -q'",
                "python3 - <<< 'import unittest; print(\"here-string\"); unittest.main()'",
            )
            for before in test_commands:
                before = before.replace("unittest.main()", "Probe = " + case + "; unittest.main()")
                with self.subTest(command=before):
                    after = hook.rewrite(before, prefix, root)
                    original, routed = [subprocess.run(["/bin/bash", "-c", command], env=env, cwd=root,
                                                       capture_output=True, check=True) for command in (before, after)]
                    self.assertNotEqual(before, after)
                    self.assertEqual(original.stdout, routed.stdout)
                    self.assertTrue(routed.stderr.startswith(b"runner note\n"))
                    if before.startswith("TIMEFORMAT"):
                        self.assertIn(b"shell timing", original.stderr)
                        self.assertIn(b"shell timing", routed.stderr)

    def test_sends_one_note_and_prefers_missed(self):
        command = "pytest --collect-only; find . -exec pytest {} +"
        with mock.patch.object(hook, "send_note") as send:
            output = hook.answer({"tool_input": {"command": command}}, self.ON)
            send.assert_called_once()
            path, note, _deadline = send.call_args.args
            self.assertEqual(self.ON["DEVSLOT_SOCKET"], path)
            self.assertEqual(dict(op="note", v=1, kind="missed", label="pytest",
                                  why="find 的执行动作保留原命令", command=command), note)
            self.assertIn(command, output["systemMessage"])
            self.assertTrue(output["hookSpecificOutput"]["updatedInput"]["command"].endswith(command))

    def test_old_socket_and_slow_reply_keep_rewrite(self):
        with tempfile.TemporaryDirectory() as root, socket.socket(socket.AF_UNIX) as server:
            path = str(Path(root, "sock"))
            server.bind(path)
            server.listen()
            held = threading.Event()
            received = []

            def listen():
                for slow in (False, True):
                    with server.accept()[0] as client, client.makefile("rb") as stream:
                        received.append(json.loads(stream.readline()))
                        if slow:
                            held.wait(3)

            worker = threading.Thread(target=listen, daemon=True)
            worker.start()
            try:
                env = dict(os.environ, **dict(self.ON, DEVSLOT_SOCKET=path))
                for _ in range(2):
                    result = subprocess.run(
                        [sys.executable, "-IS", str(SWITCH / "agent/hook.py")],
                        input=json.dumps({"tool_input": {"command": "pytest"}}), text=True,
                        capture_output=True, env=env, check=True, timeout=2)
                    output = json.loads(result.stdout)
                    self.assertIn("devslot_run.py", output["hookSpecificOutput"]["updatedInput"]["command"])
            finally:
                held.set()
                worker.join(3)
            self.assertEqual([dict(op="note", v=1, kind="routed", label="pytest",
                                   why="测试或构建程序", command="pytest")] * 2, received)

    def test_embedded_hooks_match_source_bytes(self):
        source = (SWITCH / "agent/hook.py").read_bytes()
        import hashlib
        import runpy
        from tests.runtime_fixture import CONSTANTS
        update = runpy.run_path(str(SWITCH.parent / "sync-hook.py"))["update"]
        roles = [{"id": "example-nodeb-takt-" + name, "hooks": [{"id": "nodeb-takt-pre-tool", "script": ""}]}
                 for name in ("implement", "review", "design")]
        config = {"runtimeAssets": {"sha256": {"hook.py": ""}}}
        update(roles, config, CONSTANTS, {"agent/hook.py": source})
        self.assertEqual(config["runtimeAssets"]["sha256"]["hook.py"], "sha256:" + hashlib.sha256(source).hexdigest())
        scripts = {role["id"]: item["script"].encode("utf-8")
                   for role in roles for item in role.get("hooks", []) if item["id"] == "nodeb-takt-pre-tool"}
        self.assertEqual({"example-nodeb-takt-" + name: source for name in ("implement", "review", "design")}, scripts)


class SeatTest(unittest.TestCase):
    def setUp(self):
        self.path = Path(enter(self, tempfile.TemporaryDirectory())) / "seat.json"
        now = time.time()
        self.value = dict(schema="agentinfra.lf-seat/1", seat="s", state="OPEN", reason=None, threads=list(range(8)),
                          memory_mib=16384, slots=3, accept_until=now + 100, stop_at=now + 400, at=now)
        self.write()

    def write(self, **change):
        self.value.update(change)
        self.path.write_text(json.dumps(self.value))

    def test_follows_the_ticket(self):
        now = time.time()
        seat = supervisor.Seat(self.path, "s", "u")
        self.assertEqual(dict(memory_mib=16384, cpus=8, slots=3), seat.limits())
        self.assertEqual((True, None), seat.order(now, 0)[:2])
        self.assertEqual((False, None), seat.order(now + 31, 0)[:2])            # 没人更新：先停收，不急着退
        self.assertEqual((False, "TERM"), seat.order(now + 101, 0)[:2])
        self.write(state="DRAINING", reason="EVAL", stop_at=now + 60)
        self.assertEqual((False, "EVAL", now + 40), seat.order(now, 0))
        self.path.write_text("{")
        self.assertEqual((False, "EVAL", now + 40), seat.order(now, 0))

    def test_refuses_another_ticket(self):
        with self.assertRaises(cgroups.NotContained):
            supervisor.Seat(self.path, "other", "u")
        self.write(state="DRAINING")
        with self.assertRaises(cgroups.NotContained):
            supervisor.Seat(self.path, "s", "u")

    def test_alone_closes_when_idle_or_asked(self):
        config = dict(seconds=18000, drain_s=600, idle_s=1800, last_claim_s=3600)
        stop = self.path.with_name("stop")
        alone = supervisor.Alone(config, None, stop)
        now = time.time()
        self.assertEqual((True, None), alone.order(now, 0)[:2])
        self.assertEqual((False, "IDLE"), alone.order(now, 1800)[:2])
        self.assertEqual((False, None), alone.order(now + 14500, 0)[:2])
        self.assertEqual((False, "TERM"), alone.order(now + 17500, 0)[:2])
        stop.write_text("540")
        _, reason, end = alone.order(now, 0)
        self.assertEqual("CLOSE", reason)
        self.assertAlmostEqual(now + 520, end, delta=5)


class WatchTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(enter(self, tempfile.TemporaryDirectory()))
        self.seen, self.answer, test = [], {CLAIM: (204, b"")}, self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                test.seen.append((self.path, body, self.headers["Authorization"]))
                status, raw = test.answer.get(self.path, (200, b"{}"))
                self.send_response(status)
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.calls = self.folder / "calls"
        fake = self.folder / "cli.py"
        fake.write_text(f"import sys\nopen({str(self.calls)!r}, 'a').write(sys.argv[1] + ' ' + sys.stdin.read() + '\\n')\n")
        config = dict(platform="127.0.0.1:%d" % server.server_port, providers=["claude"],
                      runner=dict(state=str(self.folder / "runner.json")), phase=dict(copy=str(self.folder / "copy.json"), seconds=900))
        self.watch = watch.Watch(config, quiet, [sys.executable, str(fake)])
        self.switch()

    def switch(self, phase="handed-over", version=1, age=0, **odd):
        row = {"schema": "agent-infra.phase-copy/1", "phase": phase, "version": version, "written_at": int(time.time()) - age, **odd}
        (self.folder / "copy.json").write_text(json.dumps(row))

    def words(self):
        return [line.split()[0] for line in self.calls.read_text().splitlines()] if self.calls.exists() else []

    def registered(self, age=100):
        (self.folder / "runner.json").write_text('{"runnerId": "r", "sessionToken": "s"}')
        (self.folder / "heartbeat.json").write_text('{"status": "busy", "runningTasks": 2, "runtimes": [1]}')
        os.utime(self.folder / "heartbeat.json", (time.time() - age,) * 2)

    def test_waits_for_registration(self):
        self.watch.once()
        self.assertEqual([], self.seen)

    def test_does_nothing_unless_the_copy_says_handed_over(self):
        """交接断在半路时本服务可能已经在跑：读不到、读不懂、说的不是已交接，都不报到、不问、不申请。"""
        self.registered()
        self.answer[CLAIM] = (200, b'{"taskAvailable": true}')
        copy = self.folder / "copy.json"
        for change in (dict(phase="trial"), dict(phase="returning"), dict(phase="open"), dict(schema="x"), dict(more=1), dict(version="1"), dict(version=True), dict(written_at=None)):
            self.switch(**change)
            self.watch.once()
        for raw in ("", "{", "[]", "null"):
            copy.write_text(raw)
            self.watch.once()
        copy.unlink()
        self.watch.once()
        self.assertEqual(([], []), (self.seen, self.words()))

    def test_an_old_copy_keeps_the_runner_online_but_opens_nothing(self):
        self.registered()
        self.answer[CLAIM] = (200, b'{"taskAvailable": true}')
        self.watch.once()
        self.assertEqual(["want"], self.words())
        for age in (902, -120):                                  # 太久没更新；写入时刻在将来
            self.seen.clear()
            self.switch(age=age)
            self.watch.once()
            self.assertEqual(["/runners/heartbeat"], [path for path, _, _ in self.seen])
        self.assertEqual(["want", "done"], self.words())
        self.switch(age=890)
        self.watch.once()
        self.assertEqual(["want", "done", "want"], self.words())

    def test_going_back_lets_the_seat_go_even_if_nobody_stops_this_service(self):
        self.registered(age=0)
        self.answer[CLAIM] = (200, b'{"taskAvailable": true}')
        self.watch.once()
        self.switch(phase="returning", version=2)
        self.watch.once()
        self.watch.once()
        self.assertEqual(["want", "done"], self.words())

    def test_a_copy_that_comes_late_does_not_undo_the_newer_one(self):
        copy, text = self.folder / "taken.json", lambda *row: json.dumps(dict(zip(("schema", "phase", "version", "written_at"), ("agent-infra.phase-copy/1", *row))))
        watch.take(copy, text("handed-over", 5, 100))
        watch.take(copy, text("handed-over", 5, 400))
        watch.take(copy, text("returning", 6, 390))
        for late in (text("handed-over", 5, 500), text("returning", 6, 100), "{", "", text("open", 9, 900)):
            with self.assertRaises(ValueError):
                watch.take(copy, late)
        self.assertEqual("returning", watch.read_copy(copy)["phase"])
        self.assertEqual(0o600, copy.stat().st_mode & 0o777)
        self.assertEqual([], list(self.folder.glob("*.new")))

    def test_one_version_says_one_state(self):
        """同一个版本号只能刷新时刻。状态不同的那份，先到后到、写入时刻新旧都不收；版本号变大就收。"""
        copy, text = self.folder / "taken.json", lambda *row: json.dumps(dict(zip(("schema", "phase", "version", "written_at"), ("agent-infra.phase-copy/1", *row))))
        for mine, others in (("returning", ("handed-over", "trial")), ("handed-over", ("returning", "trial"))):
            copy.unlink(missing_ok=True)
            watch.take(copy, text(mine, 5, 100))
            for other in others:
                for at in (100, 400):
                    with self.assertRaisesRegex(ValueError, "同一个版本号说的是另一个状态，手上是 " + mine):
                        watch.take(copy, text(other, 5, at))
            watch.take(copy, text(mine, 5, 300))
            self.assertEqual((mine, 300), (watch.read_copy(copy)["phase"], watch.read_copy(copy)["written_at"]))
            watch.take(copy, text(others[0], 6, 301))
            self.assertEqual(others[0], watch.read_copy(copy)["phase"])
        self.assertEqual([], list(self.folder.glob("*.new")))

    def test_the_installed_command_takes_the_copy_where_the_service_reads_it(self):
        home = self.folder / "home"
        where = json.loads((SITE_SWITCH / "devslot.json").read_text())["phase"]["copy"]
        (home / where[2:]).parent.mkdir(parents=True)
        row = {"schema": "agent-infra.phase-copy/1", "phase": "handed-over", "version": 3, "written_at": int(time.time())}
        for given, code in ((json.dumps(row), 0), (json.dumps(dict(row, version=2)), 1), (json.dumps(dict(row, version=4, written_at=1)), 1)):     # 太旧的「已交接」不收，Mac 才知道没送到
            done = subprocess.run([sys.executable, "-IBS", str(SWITCH / "watch.py"), "take"], input=given, text=True, capture_output=True, env={"HOME": str(home)})
            self.assertEqual(code, done.returncode, done.stderr)
        self.assertEqual(3, watch.read_copy(home / where[2:])["version"])

    def test_the_way_back_that_arrives_while_the_platform_is_asked_stops_this_round(self):
        self.registered(age=0)

        def waiting():
            self.switch(phase="returning", version=2)
            return True
        with mock.patch.object(self.watch, "waiting", waiting):
            self.watch.once()
        self.assertEqual([], self.words())
        self.switch(version=3)

        def renewed():
            self.switch(version=4)
            return True
        with mock.patch.object(self.watch, "waiting", renewed):
            self.watch.once()
        self.assertEqual(4, json.loads(self.calls.read_text().split(" ", 1)[1])["version"])      # 带的是发出这一刻的版本

    def test_reports_in_and_asks_without_claiming(self):
        self.registered()
        self.watch.once()
        self.assertEqual(["/runners/heartbeat", CLAIM], [path for path, _, _ in self.seen])
        self.assertEqual({"status": "idle", "runningTasks": 0, "runtimes": [1]}, self.seen[0][1])
        self.assertTrue(self.seen[1][1]["preflight"])
        self.assertEqual("Bearer " + "s", self.seen[1][2])
        self.assertFalse(self.calls.exists())

    def test_asks_for_the_seat_and_lets_it_go(self):
        self.registered(age=0)
        self.answer[CLAIM] = (200, b'{"taskAvailable": true}')
        self.watch.once()
        self.watch.once()
        self.answer[CLAIM] = (204, b"")
        self.watch.once()
        self.watch.once()
        self.assertEqual(["want", "want", "done"], [line.split()[0] for line in self.calls.read_text().splitlines()])
        self.assertNotIn("/runners/heartbeat", [path for path, _, _ in self.seen])


class FakeTree:
    """代替单元的 cgroup。进程照常起，只是不分组。"""

    def verify(self, *_):
        pass

    def build(self, *_):
        pass

    def limits(self):
        return dict(memory=16 << 30)

    def branch(self, name):
        return name


class Whole(unittest.IsolatedAsyncioTestCase):
    """真的主进程、闸门、代理和替身 Runner。takt、cgroup 和 bwrap 用替身。"""

    ready = True            # 开位时 takt 好了没有

    async def asyncSetUp(self):
        self.folder = Path(enter(self, tempfile.TemporaryDirectory(dir="/tmp")))
        (self.folder / "view").mkdir()
        (self.folder / "io").mkdir()
        self.platform = await Platform().__aenter__()
        self.addAsyncCleanup(self.platform.__aexit__)
        self.platform.answers[CLAIM] = http(204)
        self.config = json.loads((SITE_SWITCH / "devslot.json").read_text())
        self.config.update(platform="127.0.0.1:%d" % self.platform.address[1], gate_port=0)
        self.config["runner"].update(state=str(self.folder / "runner.json"), workspace=str(self.folder / "ws"))
        now = time.time()
        self.value = dict(schema="agentinfra.lf-seat/1", seat="s", state="OPEN", reason=None, threads=list(range(8)),
                          memory_mib=16384, slots=3, accept_until=now + 100, stop_at=now + 400, at=now)
        self.write()
        fake = SWITCH.parent / "smoke/fake_runner.py"

        def argv(_config, _tree, _private, port, slots, _extra):
            # 只在单元测试的替身 Runner 中模拟没有安装 bwrap，不创建嵌套命名空间。
            start = ("import runpy, sys, shutil; which = shutil.which; "
                     "shutil.which = lambda name, *a, **kw: None if name == 'bwrap' else which(name, *a, **kw); "
                     "sys.argv.pop(0); runpy.run_path(sys.argv[0], run_name='__main__')")
            return [sys.executable, "-c", start, str(fake), "-server", f"http://127.0.0.1:{port}", "-state", str(self.folder / "runner.json"),
                    "-workspace", str(self.folder / "ws"), "-concurrency", str(slots)]

        class Pod(FakePod):
            def __init__(self, *_):
                super().__init__()

            async def keep(self):
                await asyncio.sleep(3600)

            async def stop(self):
                pass

        self.main = supervisor.Supervisor.__new__(supervisor.Supervisor)

        def signal_runner(_group):
            with contextlib.suppress(ProcessLookupError):
                self.main.runner.terminate()
        for target, name, value in ((supervisor, "runner_argv", argv), (supervisor, "Pod", Pod), (supervisor, "View", mock.Mock()),
                                    (cgroups, "terminate", signal_runner), (cgroups, "kill", lambda g: None),
                                    (cgroups, "populated", lambda g: self.main.runner.returncode is None),
                                    (cgroups, "members", lambda g: []), (cgroups, "remove", lambda g: True),
                                    (Pod, "healthy", self.ready), (Pod, "why", None if self.ready else "takt 的执行端还没连上")):
            enter(self, mock.patch.object(target, name, value))
        self.main.__init__(self.config, supervisor.Seat(self.folder / "view/seat.json", "s", "u"), FakeTree(), self.folder / "io")
        self.main.log = quiet
        self.running = asyncio.ensure_future(self.main.run())
        self.addCleanup(Talk.drop)
        self.addAsyncCleanup(self.end)

    async def end(self):
        """测试没有收位的，在这里收。直接取消的话，3.12 会一直等那个刚起、管道还没接好的 Runner。"""
        if not self.running.done():
            self.main.term()
            await asyncio.wait_for(self.running, 15)

    def write(self, **change):
        self.value.update(change, at=time.time())
        draft = self.folder / "view/.seat"
        draft.write_text(json.dumps(self.value))
        os.replace(draft, self.folder / "view/seat.json")

    async def until(self, check, seconds=15):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.running.done():
                self.fail(f"主进程提前结束：{self.running.result()}")
            with contextlib.suppress(OSError, ValueError, KeyError):
                if check(json.loads((self.folder / "io/status.json").read_text())):
                    return
            await asyncio.sleep(0.05)
        self.fail("等不到")

    def give(self, name, script):
        self.platform.answers[CLAIM] = http(200, json.dumps({"taskAvailable": True, "task": dict(
            id=name, script=script, files={})}).encode())

    async def one_running(self, script):
        await self.until(lambda now: now["accepting"])
        self.give("t1", script)
        await self.until(lambda now: self.main.gate.running())
        self.platform.answers[CLAIM] = http(204)

    def receipt(self):
        value = json.loads((self.folder / "io/drain-receipt.json").read_text())
        self.assertEqual(("s", 0, False), (value["seat"], value["processes_left"], value["cgroup_populated"]))
        self.assertFalse(self.main.private.exists())
        self.assertEqual("closed", json.loads((self.folder / "io/status.json").read_text())["phase"])
        return value


class WholeTest(Whole):
    """走完开位、领取、排空和 TERM。"""

    async def test_seat_change_drains_and_lets_the_step_finish(self):
        await self.one_running("sleep 3")
        self.write(state="DRAINING", reason="MEMORY", stop_at=time.time() + 60)
        await self.until(lambda now: now["phase"] == "draining" and not now["accepting"])
        self.give("t2", "true")
        self.assertEqual(0, await asyncio.wait_for(self.running, 20))
        value = self.receipt()
        self.assertEqual([("t1", "finished")], [(step["task_id"], step["outcome"]) for step in value["steps"]])
        self.assertEqual("MEMORY", value["stop_reason"])
        summary = json.loads((self.folder / "io/summary.json").read_text())
        self.assertEqual(1, len(summary["tasks"]))
        self.assertEqual("unreported", summary["test_route_verdict"])
        self.assertIn("没看到测试命令", summary["test_route_note"])
        self.assertIn("钩子没有报过到", summary["test_route_note"])
        self.assertEqual("unreported", value["test_route_verdict"])
        self.assertNotIn("test_route_note", value)

    async def send_note(self, **payload):
        reader, writer = await asyncio.open_unix_connection(str(self.folder / "io/broker.sock"))
        try:
            writer.write((json.dumps(payload) + "\n").encode())
            await writer.drain()
            raw = await reader.readline()
            return json.loads(raw) if raw else None
        finally:
            writer.close()

    async def test_hook_process_reports_one_rewrite_and_one_miss_in_the_close_receipts(self):
        await self.until(lambda now: now["accepting"])
        routed, missed = "pytest -q", "out=$(pytest 2>&1 | tail -5)"
        environment = dict(os.environ, DEVSLOT_RUN=str(SWITCH / "devslot_run.py"),
                           DEVSLOT_SOCKET=str(self.folder / "io/broker.sock"))
        results = []
        with mock.patch.object(broker, "peer", return_value=101), \
                mock.patch.object(self.main.broker, "branch_of", return_value="agents"):
            for command in (routed, missed):
                hook_process = await asyncio.create_subprocess_exec(
                    sys.executable, "-IBS", str(SWITCH / "agent/hook.py"), env=environment,
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                event = dict(tool_input=dict(command=command), cwd=str(self.folder))
                out, err = await asyncio.wait_for(hook_process.communicate(json.dumps(event).encode()), 5)
                self.assertEqual(hook_process.returncode, 0, err.decode())
                results.append(json.loads(out))
        self.assertIn("devslot_run.py", results[0]["hookSpecificOutput"]["updatedInput"]["command"])
        self.assertIn("systemMessage", results[1])
        self.assertNotIn("hookSpecificOutput", results[1])

        self.write(state="DRAINING", reason="IDLE")
        self.assertEqual(0, await asyncio.wait_for(self.running, 10))
        notes = json.loads((self.folder / "io/hook-notes.json").read_bytes())
        self.assertEqual([(note["kind"], note["command"]) for note in notes["notes"]],
                         [("routed", routed), ("missed", missed)])
        counts = tuple(notes[key] for key in ("routed", "missed", "takt_submitted"))
        self.assertEqual(counts, (1, 1, 0))
        summary = json.loads((self.folder / "io/summary.json").read_bytes())
        for receipt in (self.receipt(), summary):
            self.assertEqual(tuple(receipt[key] for key in ("hook_routed", "hook_missed", "takt_submitted")), counts)
            self.assertEqual(receipt["test_route_verdict"], "warn")

    async def test_close_reports_notes_with_zero_takt_submits_and_never_delays_idle(self):
        await self.until(lambda now: now["accepting"])
        with mock.patch.object(broker, "peer", return_value=101), \
                mock.patch.object(self.main.broker, "branch_of", return_value="agents"):
            self.main.broker.last_activity = 100.0
            self.main.gate.last_activity = 100.0
            res = await self.send_note(op="note", v=1, kind="missed", label="pytest",
                                       why="wrapper script", command="/secret/repo/path/run.sh pytest")
            self.assertEqual({"ev": "noted"}, res)
            self.assertEqual(100.0, self.main.broker.last_activity)
            self.assertEqual(100.0, self.main.gate.last_activity)

            # Late note right after closing starts does not alter closed_why or exit code.
            self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
            self.main.broker.cut("开发位正在收尾")
            await self.send_note(op="note", v=1, kind="routed", label="unittest",
                                 why="matched", command="/secret/other/path python3 -m unittest")
            self.assertEqual("开发位正在收尾", self.main.broker.closed_why)
        self.assertEqual(0, await asyncio.wait_for(self.running, 20))

        receipt = self.receipt()
        summary = json.loads((self.folder / "io/summary.json").read_text())
        notes_path = self.folder / "io/hook-notes.json"
        self.assertEqual(0o600, notes_path.stat().st_mode & 0o777)
        notes = json.loads(notes_path.read_text())
        self.assertEqual(2, notes["kept"])
        self.assertIn("/secret/repo/path/run.sh", json.dumps(notes))
        self.assertEqual(["wrapper script"], notes["missed_reasons"])
        self.assertEqual((1, 1, 0, "warn"),
                         (summary["hook_routed"], summary["hook_missed"],
                          summary["takt_submitted"], summary["test_route_verdict"]))
        self.assertEqual((1, 1, 0, "warn"),
                         (receipt["hook_routed"], receipt["hook_missed"],
                          receipt["takt_submitted"], receipt["test_route_verdict"]))
        for doc in (summary, receipt):
            self.assertNotIn("missed_reasons", doc)
            self.assertNotIn("/secret/", json.dumps(doc))
            self.assertNotIn("wrapper script", json.dumps(doc))
        self.assertEqual(supervisor.ROUTE_NOTES["warn"], summary["test_route_note"])
        self.assertNotIn("test_route_note", receipt)

    async def test_close_records_missed_with_takt_submits_and_no_tests_without_steps(self):
        await self.until(lambda now: now["accepting"])
        self.main.broker.records.append(dict(outcome="finished", takt_job="j1", started_at=1, ended_at=2, exit_code=0))
        with mock.patch.object(broker, "peer", return_value=101), \
                mock.patch.object(self.main.broker, "branch_of", return_value="jobs"):
            self.assertEqual({"ev": "noted"}, await self.send_note(
                op="note", v=1, kind="missed", label="make", why="/fixture/private/why", command="cd /fixture && make test"))
        self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
        self.assertEqual(0, await asyncio.wait_for(self.running, 20))
        receipt = self.receipt()
        summary = json.loads((self.folder / "io/summary.json").read_text())
        self.assertEqual((0, 1, 1, "record"),
                         (receipt["hook_routed"], receipt["hook_missed"],
                          receipt["takt_submitted"], receipt["test_route_verdict"]))
        self.assertNotIn("missed_reasons", receipt)
        self.assertNotIn("/fixture/private/why", json.dumps(receipt))
        self.assertNotIn("/fixture/private/why", json.dumps(summary))
        self.assertEqual(supervisor.ROUTE_NOTES["record"], summary["test_route_note"])

    async def test_close_without_notes_or_finished_steps_writes_no_tests(self):
        await self.until(lambda now: now["accepting"])
        self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
        self.assertEqual(0, await asyncio.wait_for(self.running, 20))
        receipt = self.receipt()
        summary = json.loads((self.folder / "io/summary.json").read_text())
        self.assertEqual((0, 0, 0, "none"),
                         (receipt["hook_routed"], receipt["hook_missed"],
                          receipt["takt_submitted"], receipt["test_route_verdict"]))
        self.assertEqual("没看到测试命令", summary["test_route_note"])

    async def test_hook_notes_dir_or_audit_error_still_writes_formal_receipts(self):
        await self.until(lambda now: now["accepting"])
        (self.folder / "io/hook-notes.json").mkdir()
        with mock.patch.object(self.main, "audit", side_effect=RuntimeError("boom")):
            self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
            self.assertEqual(0, await asyncio.wait_for(self.running, 20))
        receipt = self.receipt()
        summary = json.loads((self.folder / "io/summary.json").read_text())
        self.assertEqual((0, 0, 0, "audit_error"),
                         (receipt["hook_routed"], receipt["hook_missed"],
                          receipt["takt_submitted"], receipt["test_route_verdict"]))
        self.assertEqual(supervisor.ROUTE_NOTES["audit_error"], summary["test_route_note"])
        self.assertTrue((self.folder / "io/hook-notes.json").is_dir())

    async def test_diagnostic_log_broken_pipe_and_put_draft_mode_cleanup(self):
        await self.until(lambda now: now["accepting"])
        # 1. Existing 0644 temp draft must be tightened to 0600 before writing, and unlinked on failure.
        io = self.folder / "io"
        draft = io / f".hook-notes.json.{os.getpid()}"
        draft.write_text("")
        draft.chmod(0o644)
        supervisor.put(io / "hook-notes.json", {"ok": True}, mode=0o600)
        self.assertEqual((io / "hook-notes.json").stat().st_mode & 0o777, 0o600)
        (io / "hook-notes.json").unlink()
        (io / "hook-notes.json").mkdir()
        with mock.patch.object(os, "replace", side_effect=OSError("replace failed")):
            with self.assertRaises(OSError):
                supervisor.put(io / "tmp.json", {"a": 1}, mode=0o600)
        self.assertFalse((io / f".tmp.json.{os.getpid()}").exists())

        # 2. BrokenPipeError in diagnostic logging after formal receipts never blocks close or changes exit code.
        with mock.patch.object(self.main, "log", side_effect=BrokenPipeError("closed pipe")), \
                mock.patch.object(self.main, "audit", side_effect=RuntimeError("boom")):
            self.main.receipt({"agents": 0, "jobs": 0, "takt": 0}, 0)
        self.assertTrue((io / "summary.json").is_file())
        self.assertTrue((io / "drain-receipt.json").is_file())
        self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
        self.assertEqual(0, await asyncio.wait_for(self.running, 20))

    async def test_a_test_taken_back_midway_does_not_make_the_slot_look_cut(self):
        self.main.broker.records.append(dict(outcome="cut", takt_job="j", started_at=1, ended_at=2, exit_code=75))
        self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
        self.assertEqual(0, await asyncio.wait_for(self.running, 20))
        self.assertEqual("cut", self.receipt()["commands"][0]["outcome"])

    async def test_a_trial_larger_than_one_command_may_be_is_not_opened(self):
        config = dict(self.config, trial=dict(self.config["trial"], memory_mib=16384))
        tree = FakeTree()
        tree.build = mock.Mock()
        other = supervisor.Supervisor(config, supervisor.Seat(self.folder / "view/seat.json", "s", "u"), tree, self.folder / "io")
        self.addCleanup(lambda: other.private.rmdir())
        with self.assertRaisesRegex(cgroups.NotContained, "单条命令最多 14336 MiB"):
            await other.start()
        tree.build.assert_not_called()

    async def test_refusing_to_start_leaves_nothing_behind(self):
        tree = FakeTree()
        tree.verify = mock.Mock(side_effect=cgroups.NotContained("x"))
        other = supervisor.Supervisor(self.config, supervisor.Seat(self.folder / "view/seat.json", "s", "u"), tree, self.folder / "io")
        other.log = quiet
        self.assertTrue(other.private.exists())
        self.assertEqual(2, await other.run())
        self.assertFalse(other.private.exists())
        self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
        await asyncio.wait_for(self.running, 20)

    async def test_deadline_cuts(self):
        await self.one_running("sleep 60")
        self.write(state="DRAINING", reason="OWNER", stop_at=time.time() + 21)
        self.assertEqual(3, await asyncio.wait_for(self.running, 20))
        self.assertEqual("cut", self.receipt()["steps"][0]["outcome"])

    async def test_term_alone_stops_within_twelve_seconds(self):
        await self.one_running("sleep 60")
        began = time.monotonic()
        self.main.term()
        self.assertEqual(3, await asyncio.wait_for(self.running, 12))
        self.assertLess(time.monotonic() - began, 12)
        value = self.receipt()
        self.assertEqual(("TERM", 3, "cut"), (value["stop_reason"], value["exit_code"], value["steps"][0]["outcome"]))

    async def finishing_while_stopping(self, how):
        """步骤在停止的那一刻报完成。平台那一侧自己记一份文件，和回执分开。返回 (平台的记录, 回执, 退出码)。"""
        book, tried, main = self.folder / "platform.jsonl", asyncio.Event(), self.main
        book.touch()

        async def platform(reader, writer):
            with contextlib.suppress(asyncio.IncompleteReadError, OSError):
                head = await reader.readuntil(b"\r\n\r\n")
                _, path, fields = gate.split_head(head)
                if path.endswith("/complete"):
                    if how != "没收到":
                        body = json.loads(await reader.readexactly(int(fields["content-length"])))
                        with book.open("a") as f:
                            f.write(json.dumps(dict(task_id=path.split("/")[3], at=time.time(), code=body["code"])) + "\n")
                        whole = http(200, b'{"ok":true}')
                        writer.write(whole if how == "已确认" else whole[:-4])
                        await writer.drain()
                    tried.set()
                    return writer.close()
            writer.write(http(204))
            writer.close()

        await self.one_running("while [ ! -e stop-now ]; do sleep 0.02; done; exit 75")
        server = await asyncio.start_server(platform, "127.0.0.1", 0)
        self.addCleanup(server.close)
        self.main.gate.upstream = server.sockets[0].getsockname()       # 从这里起，平台自己记账
        cut, stop = main.broker.cut, main.broker.stop

        def cut_now(why):
            cut(why)
            (self.folder / "ws/t1/stop-now").touch()

        async def stop_late(seconds):               # 让这一次报告一定赶在 Runner 停之前
            await asyncio.wait_for(tried.wait(), 8)
            await asyncio.sleep(0.2)
            await stop(seconds)
        main.broker.cut, main.broker.stop = cut_now, stop_late
        main.term()
        code = await asyncio.wait_for(self.running, 15)
        return [json.loads(line) for line in book.read_text().splitlines()], self.receipt(), code

    async def test_finished_while_stopping_only_when_the_platform_has_it_and_said_so(self):
        heard, receipt, code = await self.finishing_while_stopping("已确认")
        step = receipt["steps"][0]
        self.assertEqual([("t1", 75)], [(row["task_id"], row["code"]) for row in heard])
        self.assertEqual(("t1", "finished", 3), (step["task_id"], step["outcome"], code))
        self.assertLessEqual(receipt["stop_requested_at"], heard[0]["at"])
        self.assertLessEqual(heard[0]["at"], step["ended_at"])

    async def test_cut_when_the_platform_never_got_the_report(self):
        heard, receipt, code = await self.finishing_while_stopping("没收到")
        self.assertEqual(([], [("t1", "cut")], 3), (heard, [(step["task_id"], step["outcome"]) for step in receipt["steps"]], code))

    async def test_cut_when_the_answer_was_truncated(self):
        """平台其实收下了，但答复缺一截。拿不准就记中断，由平台那边决定，不说成结束。"""
        heard, receipt, code = await self.finishing_while_stopping("缺一截")
        self.assertEqual({"t1"}, {row["task_id"] for row in heard})
        self.assertEqual(([("t1", "cut")], 3), ([(step["task_id"], step["outcome"]) for step in receipt["steps"]], code))

    async def test_stale_ticket_only_pauses(self):
        await self.until(lambda now: now["accepting"])
        self.value["at"] = 0
        (self.folder / "view/seat.json").write_text(json.dumps(self.value))
        await self.until(lambda now: not now["accepting"] and now["phase"] == "open")
        self.write()
        await self.until(lambda now: now["accepting"])
        self.write(state="DRAINING", reason="IDLE")
        self.assertEqual(0, await asyncio.wait_for(self.running, 10))
        self.assertEqual([], self.receipt()["steps"])


class LateTaktTest(Whole):
    """开位时 takt 还没好，任务已经在等。"""

    ready = False

    async def first_test(self):
        """第一个步骤一开跑就要跑测试。返回它和代理的那条连接。"""
        await self.until(lambda now: self.main.gate.running())
        self.platform.answers[CLAIM] = http(204)
        enter(self, mock.patch.object(broker, "peer", lambda _w: 100))
        self.main.broker.branch_of = lambda _pid: "agents"
        talk = await Talk.open(str(self.folder / "io/broker.sock"), op="run", v=1, label="pytest")
        self.addCleanup(talk.writer.close)
        return talk

    async def test_the_first_task_goes_through_takt_even_when_takt_is_three_seconds_late(self):
        self.give("t1", "sleep 60")
        await self.until(lambda now: now["phase"] == "open")
        await asyncio.sleep(3)
        self.assertEqual(([], False), (self.main.gate.history, self.main.accepting))
        came, self.main.pod.healthy = time.time(), True
        await self.first_test()
        await self.until(lambda now: self.main.pod.submitted)
        self.main.term()
        self.assertEqual(3, await asyncio.wait_for(self.running, 12))
        value = self.receipt()
        self.assertLessEqual(came, value["steps"][0]["claimed_at"])
        self.assertEqual((None, ["j1"], 0), (value["takt_late"], [row["takt_job"] for row in value["commands"]], self.main.broker.direct))

    async def test_without_takt_it_works_the_old_way_after_the_wait_and_says_so(self):
        self.assertEqual(15, supervisor.READY)
        enter(self, mock.patch.object(supervisor, "READY", 2))
        said, began = [], time.monotonic()
        self.main.log = said.append
        self.give("t1", "sleep 4")
        talk = await self.first_test()
        self.assertGreaterEqual(time.monotonic() - began, 1.9)
        self.assertEqual({"ev": "down", "why": "takt 的执行端还没连上"}, await talk.hear())
        await self.until(lambda now: now["accepting"] and "takt 的执行端还没连上" in now["takt"]["late"])
        self.write(state="DRAINING", reason="IDLE", stop_at=time.time() + 60)
        self.assertEqual(0, await asyncio.wait_for(self.running, 20))
        value = self.receipt()
        self.assertEqual(("finished", "direct"), (value["steps"][0]["outcome"], value["commands"][0]["outcome"]))
        self.assertIn("takt 的执行端还没连上", value["takt_late"])
        self.assertEqual(1, sum(line.startswith("告警：") for line in said))

    async def ends_while_waiting(self, stop, reason):
        self.give("t1", "true")
        await self.until(lambda now: now["phase"] == "open")
        began = time.monotonic()
        stop()
        self.assertEqual(0, await asyncio.wait_for(self.running, 5))
        self.assertLess(time.monotonic() - began, 3)
        value = self.receipt()
        self.assertEqual((reason, [], None), (value["stop_reason"], value["steps"], value["takt_late"]))

    async def test_term_while_waiting_ends_at_once(self):
        await self.ends_while_waiting(self.main.term, "TERM")

    async def test_draining_while_waiting_ends_at_once(self):
        await self.ends_while_waiting(lambda: self.write(state="DRAINING", reason="OWNER", stop_at=time.time() + 60), "OWNER")

    async def test_takt_switched_off_is_not_waited_for(self):
        enter(self, mock.patch.object(supervisor.Supervisor, "takt_off", staticmethod(lambda: True)))
        await self.until(lambda now: now["accepting"], 4)
        self.main.term()
        self.assertEqual(0, await asyncio.wait_for(self.running, 5))
        self.assertIsNone(self.receipt()["takt_late"])


class TaktCommandTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_command_that_hangs_is_given_up_even_when_its_child_keeps_the_pipes(self):
        """takt 命令超时被停，它起的后台进程还握着输出。3.12 的 wait() 会等到那个进程也退，不能跟着等。"""
        folder = Path(enter(self, tempfile.TemporaryDirectory()))
        (folder / "cwd").mkdir()
        program = folder / "takt"
        program.write_text("#!/bin/sh\nsleep 6 &\nsleep 6\n")
        program.chmod(0o755)
        enter(self, mock.patch.object(cgroups, "enter", lambda _group, argv: argv))
        pod = takt_pod.Pod(FakeTree(), None, program, "", folder, [], quiet)
        began = time.monotonic()
        with self.assertRaisesRegex(takt_pod.Unavailable, "takt 命令超时"):
            await pod.command("run", wait=0.2)
        self.assertLess(time.monotonic() - began, 4)


class LeavingTest(unittest.TestCase):
    def test_a_child_started_at_the_last_moment_does_not_keep_the_main_process(self):
        """收位的那一刻看守正好又起了一次 takt。主进程返回以后，asyncio 收尾要取消它；3.12 上它管道还没接好就被取消，会一直等。"""
        folder = Path(enter(self, tempfile.TemporaryDirectory()))
        for name in ("populated", "kill", "remove", "members"):
            enter(self, mock.patch.object(cgroups, name, lambda _group, answer=[] if name == "members" else False: answer))

        class Pod:
            async def stop(self):
                self.late = asyncio.ensure_future(asyncio.create_subprocess_exec("/usr/bin/true"))

        async def leave():
            main = supervisor.Supervisor.__new__(supervisor.Supervisor)
            main.tree, main.folder, main.private, main.runner, main.stop_at = FakeTree(), folder, folder / "private", None, None
            main.gate, main.pod = mock.Mock(stop=mock.AsyncMock()), Pod()
            return await main.close(False)

        def stuck(*_):
            raise AssertionError("主进程收尾时停不下来")
        self.addCleanup(signal.signal, signal.SIGALRM, signal.signal(signal.SIGALRM, stuck))
        self.addCleanup(signal.alarm, 0)
        signal.alarm(5)
        self.assertEqual(dict(agents=0, jobs=0, takt=0), asyncio.run(leave()))


class SmallPartsTest(unittest.TestCase):
    def test_memory_text_is_what_takt_reads_and_never_changes_length(self):
        gib = 1 << 30
        text = machine_view.memory_text(16 * gib, 4 * gib, gib)
        rows = dict(re.findall(r"^(\w+): +(\d+) kB$", text, re.M))
        self.assertEqual((16 << 20, 12 << 20), (int(rows["MemTotal"]), int(rows["MemAvailable"])))
        self.assertEqual(len(text), len(machine_view.memory_text(16 * gib, 16 * gib, 0)))
        self.assertEqual(len(machine_view.cpu_text(8, 0, 0, 0, "1")), len(machine_view.cpu_text(8, 9e12, 9e12, 9e6, "1")))

    def test_runner_sees_no_docker_and_no_bus(self):
        config = json.loads((SITE_SWITCH / "devslot.json").read_text())
        config["runner"]["state"] = enter(self, tempfile.TemporaryDirectory()) + "/runner.json"
        with mock.patch.dict(os.environ, {"DOCKER_HOST": "x", "DBUS_SESSION_BUS_ADDRESS": "x", "XDG_RUNTIME_DIR": "x"}):
            env = supervisor.runner_environment(config, "/s")
        self.assertFalse({"DOCKER_HOST", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"} & set(env))
        self.assertNotIn("docker", env["PATH"])
        words = supervisor.runner_argv(config, None, "/tmp", 1, 3)
        self.assertIn("-auto-update=false", words)
        self.assertIn("http://127.0.0.1:1", words)
        given = next(v for k, v in env.items() if k.endswith("_BWRAP_SLOT_MOUNTS"))
        self.assertIn(["--ro-bind", given, given], [words[at:at + 3] for at in range(len(words))])
        self.assertEqual([*config["runner"]["mounts"], "/s"], json.loads(Path(given).read_text()))

    def test_step_mounts_are_what_the_runner_accepts_and_show_no_login(self):
        """照沙箱开发位挂载白名单规则：有一条不合，每个步骤都起不来。"""
        runner = devslot.expand(json.loads((SITE_SWITCH / "devslot.json").read_text())["runner"], "/home" + "/me")
        inside = runner["environment"]
        private = [inside[name] for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "TASK_RUNNER_AUTH_DIR")] + [
            runner["state"], runner["workspace"]]
        given = runner["mounts"] + ["/run/lf-seat/io/broker.sock"]
        self.assertLessEqual(len(given), 32)
        for path in given:
            self.assertEqual(os.path.normpath(path), path)
            self.assertTrue(path.startswith(("/home/", "/run/", "/data/")) and path.count("/") >= 3, path)
            self.assertFalse(path.startswith("/run/user/"), path)
            for one in private:
                self.assertFalse((one + "/").startswith(path + "/") or path.startswith(one + "/"), path)
        self.assertIn(inside["TASK_RUNNER_BINARY"], given)

    def test_runner_program_is_placed_only_when_it_is_the_pinned_one(self):
        home = Path(enter(self, tempfile.TemporaryDirectory()))
        program, good = home / "runner/task-runner", b"KNOWS"
        config = dict(seat_unit="u", runner=dict(program=str(program), must_know="KNOWS",
                                                 digest="sha256:" + hashlib.sha256(good).hexdigest()))
        enter(self, mock.patch.object(devslot, "say"))
        open_now = enter(self, mock.patch.object(devslot, "active", return_value=False))

        def do(word, raw=b""):
            with mock.patch.object(devslot.sys, "stdin", mock.Mock(buffer=io.BytesIO(raw))):
                return devslot.runner(config, mock.Mock(word=word))
        self.assertEqual((2, 2, False), (do("check"), do("put", b"KNOWS other"), program.exists()))
        self.assertEqual((0, 0), (do("put", good), do("check")))
        self.assertEqual(0o700, program.stat().st_mode & 0o777)
        open_now.return_value = True
        self.assertEqual((2, 2, True), (do("put", good), do("drop"), program.exists()))
        open_now.return_value = False
        keep = program.parent / "keep"
        keep.write_bytes(b"other")
        old = program.stat().st_ino
        self.assertEqual(0, do("put", good))
        self.assertEqual(program.stat().st_ino, old)
        self.assertEqual(0,do("drop"))
        self.assertEqual(keep.read_bytes(),b"other")
        self.assertEqual(program.read_bytes(),good)
        program.write_bytes(b"other version")
        self.assertEqual(2,do("put",good))
        self.assertEqual(program.read_bytes(),b"other version")

    def test_runner_drop_preserves_its_neighbours(self):
        folder = Path(enter(self,tempfile.TemporaryDirectory()))/"runner"
        folder.mkdir()
        program,keep=folder/"program",folder/"note"
        keep.write_bytes(b"other")
        config=dict(seat_unit="u",runner=dict(program=str(program)))
        with mock.patch.object(devslot,"active",return_value=False):
            self.assertEqual(devslot.runner(config,mock.Mock(word="drop")),0)
        self.assertEqual(keep.read_bytes(),b"other")

    def test_fetch_retries_network_once(self):
        program = Path(enter(self,tempfile.TemporaryDirectory()))/"takt"
        pin=dict(source="https://example.invalid/file",archive="bad",digest="bad")
        with mock.patch.object(devslot.urllib.request,"urlopen",side_effect=TimeoutError) as get, mock.patch.object(devslot,"say"):
            self.assertEqual(2,devslot.fetch(pin,program))
            self.assertEqual(get.call_count,2)
            self.assertFalse(program.exists())

    def unit(self, **change):
        """一个假的单元目录，默认样样都对。"""
        folder = Path(enter(self, tempfile.TemporaryDirectory())) / "lf-dev-seat.service"
        folder.mkdir()
        files = {"memory.max": "17179869184", "memory.swap.max": "0", "cpu.max": "800000 100000", "pids.max": "2048",
                 "cgroup.controllers": "cpu memory pids", "cgroup.procs": str(os.getpid())}
        for name, value in {**files, **{key.replace("_", "."): value for key, value in change.items()}}.items():
            (folder / name).write_text(value + "\n")
        return cgroups.Tree(folder)

    def told(self, delegated=b"1"):
        """有单元名时听 systemctl 的，在名字空间里看标记。两边给同样的答复。"""
        both = contextlib.ExitStack()
        both.enter_context(mock.patch.object(os, "getxattr", lambda *_: delegated, create=True))
        both.enter_context(mock.patch.object(cgroups.subprocess, "run", return_value=mock.Mock(
            stdout="yes\n" if delegated == b"1" else "no\n")))
        return both

    def refuses(self, tree, delegated=b"1"):
        """拒绝时一个字节都不能动。"""
        def seen():
            return {str(path): path.read_text() if path.is_file() else None for path in tree.root.rglob("*")}
        before = seen()
        with self.told(delegated), self.assertRaises(cgroups.NotContained):
            tree.verify(16384, 8, "lf-dev-seat.service")
        self.assertEqual(before, seen())

    def test_limits_must_be_sealed(self):
        with self.told():
            self.unit().verify(16384, 8, "lf-dev-seat.service")
        for change in ({"memory_max": "max"}, {"memory_max": "17179869185"}, {"memory_swap_max": "1"}, {"cpu_max": "max 100000"},
                       {"cpu_max": "900000 100000"}, {"pids_max": "max"}, {"cgroup_controllers": "cpu"}):
            self.refuses(self.unit(**change))

    def test_no_command_reaches_sixteen_gib_whichever_way_it_starts(self):
        config, gib = json.loads((SITE_SWITCH / "devslot.json").read_text()), 1 << 30
        reserve = config["reserve_mib"] << 20
        tree = self.unit()
        tree.build(16 * gib, reserve)
        top = {name: int((tree.root / name / "memory.max").read_text()) for name in ("agents", "jobs")}
        self.assertEqual({"agents": 14 * gib, "jobs": 14 * gib}, top)
        self.assertEqual(14 * gib, cgroups.command_top(16 * gib, reserve))
        self.assertLessEqual(config["trial"]["memory_mib"] << 20, top["jobs"])
        trial = cgroups.Trial.__new__(cgroups.Trial)
        with mock.patch.object(Path, "mkdir"), mock.patch.object(cgroups.Trial, "write", lambda _s, name, value: put.update({name: value})):
            put = {}
            trial.__init__(tree, "j1", 1, config["trial"]["memory_mib"] << 20, 4, 99)
        self.assertEqual((6 * gib, 0, 1), (put["memory.max"], put["memory.swap.max"], put["memory.oom.group"]))
        self.assertEqual(16383 << 20, cgroups.command_top(32 * gib, reserve))      # 位再大也一样

    def test_a_command_states_its_need_in_front(self):
        for text, sent in ((b"", {}), (b"4000", {"need_mib": 4000}), (b"16G", {"need_mib": "16G"}), (b"9" * 40, {"need_mib": "9" * 20})):
            self.assertEqual(sent, devslot_run.needed({b"DEVSLOT_NEED_MIB": text}))
        self.assertEqual({}, devslot_run.needed({}))

    def test_someone_elses_unit_is_left_alone(self):
        tree = self.unit()
        tree.root = tree.root.rename(tree.root.with_name("external-runner.service"))
        self.refuses(tree)
        self.refuses(self.unit(), delegated=b"0")
        self.refuses(self.unit(cgroup_procs=f"{os.getpid()}\n1"))
        self.refuses(self.unit(cgroup_procs="1"))
        for name in ("agents", "jobs", "other"):
            tree = self.unit()
            (tree.root / name).mkdir()
            self.refuses(tree)
        tree = self.unit()
        (tree.root / "owner").mkdir()           # 长票那一侧的看守进程，认得
        with self.told():
            tree.verify(16384, 8, "lf-dev-seat.service")

    def test_nothing_reloads_systemd(self):
        """任何一次重载都会把现役 Runner 的内存上限改回旧值。"""
        words = re.compile(r"""["'](daemon-reload|daemon-reexec|enable|disable|mask|unmask|edit|set-property|revert|link|preset)["']""")
        for path in SWITCH.rglob("*.py"):
            self.assertIsNone(words.search(path.read_text()), path.name)
        self.assertNotIn("[Install]", (SITE_SWITCH / "devslot-watch.service").read_text())

    def test_runner_is_checked_before_taking_work_not_at_install(self):
        """安装只核 takt。专用 Runner 后放，没放对就不开位、不登记、不打开看门。"""
        home = Path(enter(self, tempfile.TemporaryDirectory()))
        takt, runner, state = home / "takt", home / "runner", home / "runner.json"
        config = dict(takt=dict(program=str(takt), digest=None), runner=dict(
            program=str(runner), state=str(state), digest=None, must_know="KNOWS", mounts=[str(runner), str(home / "bin")]))
        real = os.path.isfile
        enter(self, mock.patch.object(devslot.os.path, "isfile", lambda path: str(path) == "/usr/bin/bwrap" or real(path)))
        started = enter(self, mock.patch.object(devslot.subprocess, "run"))
        said = enter(self, mock.patch.object(devslot, "say"))
        on, look = mock.Mock(word="on"), mock.Mock(word="check")
        self.assertEqual(2, devslot.takt(config, look))
        takt.write_text("takt")
        self.assertEqual(2, devslot.takt(config, look))
        config["takt"]["digest"] = devslot.digest_of(takt)
        self.assertEqual(0, devslot.takt(config, look))
        self.assertEqual(2, devslot.check(config, None))
        self.assertEqual(2, devslot.watcher(config, on))
        self.assertIn("步骤要用的不在：" + str(home / "bin"), devslot.missing(config))
        (home / "bin").mkdir()
        runner.write_text("KNOWS")
        state.write_text("{}")
        self.assertEqual(2, devslot.watcher(config, on))         # 摘要还没固定
        self.assertIn("摘要", said.call_args[0][0])
        started.assert_not_called()
        config["runner"]["digest"] = devslot.digest_of(runner)
        self.assertEqual([], devslot.missing(config))
        takt.write_text("changed")
        self.assertEqual(1, len(devslot.missing(config)))

    def test_fetch_never_replaces_takt(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(devslot,"say"), \
             mock.patch.object(devslot.urllib.request,"urlopen") as download:
            program = Path(root)/"takt"
            program.write_bytes(b"old")
            with self.subTest("wrong"):
                self.assertEqual(devslot.fetch(dict(digest="bad"),program),2)
            self.assertEqual(program.read_bytes(),b"old")
            self.assertEqual(devslot.fetch(dict(digest=devslot.digest_of(program)),program),0)
            download.assert_not_called()

    def test_manifest_matches(self):
        manifest_file = SITE_SWITCH / "MANIFEST.sha256" if (SITE_SWITCH / "MANIFEST.sha256").exists() else SWITCH / "MANIFEST.sha256"
        if not manifest_file.exists():
            self.skipTest("MANIFEST.sha256 is generated at site render time")
        self.assertEqual([], devslot.wrong_files())
        listed = {line.split("  ")[1] for line in manifest_file.read_text().splitlines()}
        here = {str(path.relative_to(SWITCH)) for path in SWITCH.rglob("*")
                if path.is_file() and "__pycache__" not in path.parts}
        self.assertEqual(here - {"MANIFEST.sha256", "takt.off"}, listed)


if __name__ == "__main__":
    unittest.main()

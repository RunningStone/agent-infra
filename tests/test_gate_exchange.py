"""Regression tests for the Darwin gate exchange and the seat's HTTP gate."""
import asyncio
import gzip
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from integration import gate_exchange


class GateExchangeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        gate = self.root / "gate"
        gate.mkdir()
        self.path = gate / "gate.conf"
        self.path.write_bytes(b"old policy\n")

    @unittest.skipUnless(sys.platform == "darwin", "real renameatx_np requires Darwin")
    def test_exchange_keeps_the_old_inode_outside_the_mounted_directory(self):
        old_inode = self.path.stat().st_ino
        gate_exchange.exchange(self.path, b"new policy\n")

        (spare,) = self.root.glob(gate_exchange.LEFT + "*")
        self.assertEqual(spare.stat().st_ino, old_inode)
        self.assertEqual(spare.read_bytes(), b"old policy\n")
        self.assertEqual(self.path.read_bytes(), b"new policy\n")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o444)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_identical_bytes_on_old_inode_do_not_count_as_settled(self):
        previous = self.root / (gate_exchange.LEFT + "previous")
        previous.write_bytes(self.path.read_bytes())
        old_mtime = self.path.stat().st_mtime_ns - 2_000_000_000
        os.utime(previous, ns=(old_mtime, old_mtime))
        self.assertNotEqual(previous.stat().st_mtime_ns, self.path.stat().st_mtime_ns)

        def seen(path):
            mtime = str(path.stat().st_mtime_ns).encode()
            return mtime + b"\n" + path.read_bytes()

        client = Mock()
        client.p = {"submit_id": "fixture"}
        # One new read before another stale read must also reset the counter.
        samples = iter((previous, self.path, previous, self.path, self.path))

        def probe(_command):
            self.assertTrue(previous.exists())
            return seen(next(samples))

        client.command.side_effect = probe
        with patch.object(gate_exchange.time, "sleep"):
            gate_exchange.settled(client, self.path)

        self.assertEqual(client.command.call_count, 5)
        self.assertFalse(previous.exists())

    def test_unknown_guest_state_keeps_old_inode_on_timeout(self):
        previous = self.root / (gate_exchange.LEFT + "previous")
        previous.write_bytes(b"previous policy\n")
        client = Mock()
        client.p = {"submit_id": "fixture"}
        client.command.side_effect = OSError("fixture guest is unavailable")

        with self.assertRaisesRegex(ValueError, "does not show the new gate"):
            gate_exchange.settled(client, self.path, seconds=0)

        self.assertEqual(previous.read_bytes(), b"previous policy\n")


class SeatGateEncodingTest(unittest.IsolatedAsyncioTestCase):
    CLAIM = "/runners/tasks/claim"
    TASK = "task-gzip-1"
    ACK = b'{"ok":true}'

    async def asyncSetUp(self):
        switch = Path(__file__).resolve().parents[1]/"runtime/dev-slot/switch"
        self.gate_code = runpy.run_path(str(switch/"gate.py"))
        self.task = json.dumps({"task": {"id": self.TASK, "attempt": 1, "input": "x"*3_500_000}}).encode()
        self.requests = []
        self.platform = await asyncio.start_server(self.answer, "127.0.0.1", 0)
        self.addAsyncCleanup(self.close, self.platform)
        self.gate = self.gate_code["Gate"](self.platform.sockets[0].getsockname(), 0, 1, lambda _: None)
        await self.gate.start()
        self.addAsyncCleanup(self.close, self.gate.server)
        self.gate.set(True)

    async def close(self, server):
        server.close()
        await server.wait_closed()

    async def answer(self, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            _, path, fields = self.gate_code["split_head"](head)
            request = await reader.readexactly(int(fields.get("content-length", 0)))
            self.requests.append((path, fields, request))
            body = self.task if path == self.CLAIM else self.ACK
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n")
            if fields.get("accept-encoding") == "gzip":
                writer.write(b"Content-Encoding: gzip\r\n")
                body = gzip.compress(body)
            writer.write(b"\r\n")
            for i in range(0, len(body), 32768):
                chunk = body[i:i+32768]
                writer.write(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
            writer.write(b"0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def post(self, path, body=b"{}", encoding=b"Accept-Encoding"):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.gate.port)
        head = b"POST %s HTTP/1.1\r\nHost: platform.test\r\nContent-Length: %d\r\n" % (path.encode(), len(body))
        if encoding:
            head += encoding + b": gzip\r\n"
        try:
            writer.write(head + b"\r\n" + body)
            await writer.drain()
            return await asyncio.wait_for(reader.read(), 5)
        finally:
            writer.close()
            await writer.wait_closed()

    def check_reply(self, answer, expected):
        status, body = self.gate_code["body_of"](answer)
        self.assertEqual(status, 200)
        self.assertNotIn(b"content-encoding:", answer.partition(b"\r\n\r\n")[0].lower())
        self.assertTrue(body == expected, "decoded response body changed")

    async def test_preflight_delivers_the_large_json_without_claiming(self):
        look = b'{"preflight":true}'
        self.check_reply(await self.post(self.CLAIM, look), self.task)
        self.assertEqual(self.gate.receipts(), [])
        self.assertEqual(self.requests[0][2], look)
        self.assertNotIn("accept-encoding", self.requests[0][1])

    async def test_claim_delivers_the_large_json_and_records_the_task(self):
        self.check_reply(await self.post(self.CLAIM, encoding=b"aCcEpT-EnCoDiNg"), self.task)
        self.assertEqual(self.gate.running(), [self.TASK])
        self.assertNotIn("accept-encoding", self.requests[0][1])

    async def test_complete_returns_200_and_finishes_the_task(self):
        self.check_reply(await self.post(self.CLAIM, encoding=None), self.task)
        self.check_reply(await self.post(f"/runners/tasks/{self.TASK}/complete"), self.ACK)
        step, = self.gate.receipts()
        self.assertEqual((step["task_id"], step["outcome"]), (self.TASK, "finished"))
        self.assertIsNotNone(step["ended_at"])
        self.assertNotIn("accept-encoding", self.requests[1][1])


if __name__ == "__main__":
    unittest.main()

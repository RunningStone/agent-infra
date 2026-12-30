"""NODEB 登录过期：用替身 ssh 真的起进程，模拟挂住、主人点过、真断线。不连任何机器，也不等真过期。"""
from tests.runtime_fixture import RUNTIME
import contextlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RESIDENT = RUNTIME / "resident"
CONTROL = RUNTIME / "dev-slot/control"
CONTRACT = "c" * 64
RUN = "example-run-0001"

# 每次调用记一行。how 里写这一次新登录会怎样，socket 在就算已有连接。
SSH = r'''#!/usr/bin/python3 -IBS
import json, os, sys, time
home, args = os.path.dirname(os.path.realpath(__file__)), sys.argv[1:]
how = open(home + "/how").read()
path = next(a.split("=", 1)[1] for a in args if a.startswith("-oControlPath="))
def note(kind):
    with open(home + "/calls", "a") as f:
        f.write(json.dumps([kind, args[-1]]) + "\n")
if "-O" in args:
    sys.exit(0 if os.path.exists(path) else 255)
if "-oProxyCommand=/usr/bin/false" not in args and not (path != "none" and os.path.exists(path)):
    note("login")
    asks = "# Tailscale SSH requires an additional check.\r\n# To authenticate, visit: https://example.invalid/a/x\r\n"
    if how in ("waits", "stuck-after"):
        sys.stderr.write(asks); sys.stderr.flush()
    if how == "stuck-after":
        sys.stderr.write("# Authentication checked with Tailscale SSH.\r\n"); sys.stderr.flush()
    if how in ("waits", "silent", "stuck-after"):
        time.sleep(60)
    if how == "refused":
        sys.stderr.write("Permission denied (publickey).\n"); sys.exit(255)
    if "-oControlMaster=auto" in args:
        import socket
        s = socket.socket(socket.AF_UNIX); s.bind(path)
elif not os.path.exists(path):
    sys.exit(255)
if args[-1] == "/usr/bin/true":
    sys.exit(0)
note("asked")
raw = sys.stdin.read()
sys.stdout.write(open(home + "/reply").read() if os.path.exists(home + "/reply") else raw)
'''


class Fake(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir="/private/tmp" if sys.platform == "darwin" else None)
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        ssh = self.home / "ssh"
        ssh.write_text(SSH)
        ssh.chmod(0o700)
        self.how("passes")
        real = subprocess.run

        def run(args, *more, **named):
            self.assertEqual(args[0], "/usr/bin/ssh")
            return real([str(ssh), *args[1:]], *more, **named)
        self.patch(subprocess, "run", run)
        self.saved = dict(sys.modules), list(sys.path)
        self.addCleanup(self.restore)

    def restore(self):
        sys.modules.clear()
        sys.modules.update(self.saved[0])
        sys.path[:] = self.saved[1]

    def patch(self, *words, **named):
        one = mock.patch.object(*words, **named)
        self.addCleanup(one.stop)
        return one.start()

    def modules(self, folders, *names):
        for path in {file.stem for folder in folders for file in folder.glob("*.py")}:
            sys.modules.pop(path, None)
        sys.path[:0] = [str(folder) for folder in folders]
        found = [importlib.import_module(name) for name in ("nodeb_login", *names)]
        self.login = found[0]
        self.patch(self.login.dial, "__defaults__", (.6,))
        return found[1:]

    def how(self, word):
        (self.home / "how").write_text(word)

    def calls(self, kind):
        path = self.home / "calls"
        return [json.loads(line)[1] for line in path.read_text().splitlines() if json.loads(line)[0] == kind] if path.exists() else []


class Dial(Fake):
    def test_only_the_line_itself_proves_a_login_that_waits(self):
        self.modules([RESIDENT / "shared"])
        command = ["/usr/bin/ssh", "-oControlPath=none", "-T", "example-host"]
        self.login.dial(command)
        for word, waits in (("waits", True), ("silent", False), ("stuck-after", False), ("refused", False)):
            self.how(word)
            with self.assertRaises(TimeoutError) as seen:
                self.login.dial(command)
            self.assertEqual(isinstance(seen.exception, self.login.LoginWait), waits, word)
            self.assertNotIn("example.invalid", str(seen.exception))

    def test_a_longer_text_that_only_mentions_it_is_no_proof(self):
        self.modules([RESIDENT / "shared"])
        self.assertFalse(self.login.asked(b"error: " + self.login.ASKED))
        self.assertTrue(self.login.asked(b"Warning: something\n" + self.login.ASKED + b"\r\n"))


class Long(Fake):
    """NODEB 长作业的跟踪。"""

    def setUp(self):
        super().setUp()
        self.rpc, self.watch = self.modules([RESIDENT / "supervisor", RESIDENT / "shared"], "long_rpc", "long_supervisor")
        self.root, admin = self.home / "eval-long", self.home / "admin"
        self.base = self.root / "runs" / RUN
        for folder in (admin, self.home / "lm", self.base, self.root / "connections" / RUN):
            folder.mkdir(mode=0o700, parents=True)
        for folder in (self.root, self.root / "runs", self.root / "connections"):
            folder.chmod(0o700)
        self.ledger = self.root / "connections" / RUN / "logins"
        self.ledger.touch(mode=0o600)
        for module in (self.rpc, self.watch):
            self.patch(module, "ROOT", self.root)
            self.patch(module, "ADMIN", admin)
        self.notices = self.patch(self.watch, "notice")
        self.payload = {"generation": self.rpc.GEN, "run": RUN, "contract": CONTRACT, "job": "submit@submit#1.0#1"}

    def used(self):
        return self.ledger.stat().st_size

    def later(self):
        self.rpc.quiet = 0

    def test_waiting_costs_nothing_and_goes_on_after_the_approval(self):
        self.how("waits")
        for _ in range(3):
            with self.assertRaises(self.login.LoginWait):
                self.rpc.request("observe", self.payload)
            self.assertEqual(self.used(), 0)
            self.later()
        self.assertEqual((len(self.calls("login")), self.calls("asked")), (3, []))
        self.how("passes")
        self.assertEqual(self.rpc.request("observe", self.payload), self.payload)
        self.assertEqual((self.used(), self.calls("asked")), (1, ["observe"]))
        self.rpc.request("observe", self.payload)
        self.assertEqual((self.used(), len(self.calls("login"))), (1, 4))

    def test_there_is_a_pause_between_two_logins(self):
        self.how("waits")
        for _ in range(5):
            with self.assertRaises(self.login.LoginWait):
                self.rpc.request("observe", self.payload)
        self.assertEqual(len(self.calls("login")), 1)
        self.assertGreaterEqual(self.rpc.quiet - time.monotonic(), 25)

    def test_a_real_failure_still_counts_and_still_ends(self):
        self.patch(self.rpc, "WATCH_LOGINS", 3)
        for number, word in enumerate(("silent", "refused", "stuck-after"), 1):
            self.how(word)
            with self.assertRaises(TimeoutError) as seen:
                self.rpc.request("observe", self.payload)
            self.assertNotIsInstance(seen.exception, self.login.LoginWait)
            self.assertEqual(self.used(), number)
        self.how("passes")
        with self.assertRaisesRegex(ValueError, "login limit"):
            self.rpc.request("observe", self.payload)
        self.assertEqual((len(self.calls("login")), self.calls("asked")), (3, []))

    def monitor(self, phase, error):
        one = self.watch.Monitor(mock.Mock(), None)

        def tick(_):
            one.phase, one.target = phase, self.base
            raise error
        one.tick = tick
        one.run()
        return one

    def test_the_watcher_asks_no_person_unless_an_intent_is_spent(self):
        for phase in ("identity", "preflight", "close", "observe", "abandon", "history"):
            one = self.monitor(phase, self.login.LoginWait())
            self.assertEqual(one.failures, 0)
            self.assertGreaterEqual(one.next_poll - time.monotonic(), 25)
        self.assertFalse((self.base / "attention.json").exists())
        self.assertEqual(self.monitor("observe", TimeoutError()).failures, 1)
        self.notices.assert_not_called()
        self.monitor("arm", self.login.LoginWait())
        self.assertTrue((self.base / "attention.json").exists())

    def test_the_one_start_is_not_spent_on_a_login_that_waits(self):
        ticket = SimpleNamespace(run=RUN, binding_hash=CONTRACT, job=self.payload["job"], signature={}, cutoff=time.time() + 600,
                                 admissible=lambda _: True)
        sup = mock.Mock()
        sup.queue.return_value = [{"globaljobid": ticket.job, "numjobstarts": 1, "jobstatus": 2, "remotehost": self.watch.LONG,
                                   "jobcurrentstartdate": int(time.time())}]
        self.patch(self.watch.c, "claim", return_value=(ticket, self.base))
        self.patch(self.watch.c, "released")
        self.patch(self.watch.c, "identity", return_value=self.payload)
        one = self.watch.Monitor(sup, None)
        one.close, one.observe, one.issue = mock.Mock(), mock.Mock(side_effect=StopIteration), mock.Mock()
        self.how("waits")
        one.run()
        self.assertEqual(sorted(path.name for path in self.base.iterdir()), ["waiting.json"])       # 只写了在等登录，起跑意向没有写
        self.assertIs(json.loads((self.base/"waiting.json").read_text())["login"], True)
        self.how("passes")
        self.later()
        one.next_poll = 0
        with self.assertRaises(StopIteration):
            one.run()
        self.assertEqual(self.calls("asked"), ["start"])
        self.assertTrue((self.base / "start-response.json").exists())


class Channel(Fake):
    """NODEB 开发位：管理通道和每张票自己的通道。"""

    def setUp(self):
        super().setUp()
        channel, transport, store, protocol, joint = self.modules([CONTROL, CONTROL.parent / "site-eval", RESIDENT / "supervisor", RESIDENT / "shared"],
                                                                  "lf_channel", "lf_transport", "lf_store", "lf_protocol", "joint")
        self.patch(sys.modules["lf_link"], "min", create=True, side_effect=lambda *_: .6)
        self.P, self.key = protocol, {"allocation_id": RUN, "contract_sha256": CONTRACT}
        self.books = {}
        for name, first in (("control", {"allocations": {RUN: {"key": self.key, "contract": {"site": "nodeb"}, "state": "ARMED"}}}), ("management", {})):
            folder = self.home / name
            folder.mkdir(mode=0o700)
            (folder / "site.lock").touch(mode=0o600)
            self.books[name] = store.Store(folder, folder / "site.lock")
            with self.books[name].transaction(initialize=first):
                pass
        (self.home / "lm").mkdir(mode=0o700)
        self.station = channel.Station.__new__(channel.Station)
        channel.SiteClient.__init__(self.station, self.station._rpc)
        self.station.i = SimpleNamespace(order={"seat_order_sha256": "d" * 64, "change_id": "msg_" + "0" * 12})
        self.station.log, self.station.now, self.station.store = self.books["management"], lambda: 100, self.books["control"]
        self.station.bucket, self.station.mux = self.home / "lm", "-oControlPath=example"
        self.station.command, self.station.host = list(joint.SSH), "@@NODEB_SSH@@"
        self.station.command[self.station.command.index(joint.MUX)] = self.station.mux
        self.station.reserve = None
        self.link = transport.Link(self.books["control"], lambda: 100, self.station)
        self.station.bind_budget(self.link.reserve, self.link.refund)

    def counts(self):
        ticket = self.books["control"].read().get("connection_budget", {}).get(RUN, {}).get("count", 0)
        return self.books["management"].read().get("admin_budget", {}).get("count", 0), ticket

    def packet(self, op, key):
        return dict(v=1, op=op, id="lf-" + "e" * 60, key=key, body={})

    def reply(self, packet):
        (self.home / "reply").write_text(self.P.encode(dict(packet, code="OK", body={})).decode())

    def ways(self):
        """管理通道、管理类动作走票的通道、票自己的动作。"""
        return ((0, lambda: self.station._rpc("health", self.P.encode(self.packet("health", None)))),
                (1, lambda: self.station._rpc("revision", self.P.encode(self.packet("revision", self.key)))),
                (1, lambda: self.link(self.packet("observe", self.key))))

    def test_waiting_costs_nothing_in_any_of_the_three_ways(self):
        for book, ask in self.ways():
            with self.subTest(book=book), contextlib.suppress(FileNotFoundError):
                (self.home / "calls").unlink()
            before = self.counts()
            self.how("waits")
            for _ in range(3):
                self.station.quiet = 0
                with self.assertRaises(self.login.LoginWait):
                    ask()
                self.assertEqual(self.counts(), before)
            for _ in range(3):                          # 没到时间不再连
                with self.assertRaises(self.login.LoginWait):
                    ask()
            self.assertEqual((len(self.calls("login")), self.calls("asked")), (3, []))
            self.station.quiet = 0
            for word in ("silent", "refused"):
                self.how(word)
                with self.assertRaises(TimeoutError) as seen:
                    ask()
                self.assertNotIsInstance(seen.exception, self.login.LoginWait)
            self.assertEqual(self.counts()[book], before[book] + 2)
            for path in (self.home / "lm").iterdir():
                path.unlink()

    def test_it_goes_on_after_the_approval(self):
        self.how("waits")
        ask, packet = self.ways()[0][1], self.packet("health", None)
        with self.assertRaises(self.login.LoginWait):
            ask()
        self.how("passes")
        self.station.quiet = 0
        self.reply(packet)
        self.assertEqual(self.P.decode(ask())["code"], "OK")
        ask()
        self.assertEqual((self.counts()[0], len(self.calls("login")), len(self.calls("asked"))), (1, 2, 2))

    def test_a_real_failure_still_ends_at_the_limit(self):
        with self.books["management"].transaction() as db:
            db["admin_budget"] = dict(identity=dict(site="nodeb", generation=self.P.GEN, order="d" * 64, change="msg_" + "0" * 12), count=95)
        self.how("refused")
        ask = self.ways()[0][1]
        with self.assertRaises(TimeoutError):
            ask()
        with self.assertRaisesRegex(self.P.Wait, "budget exhausted"):
            ask()
        self.assertEqual(len(self.calls("login")), 1)


if __name__ == "__main__":
    unittest.main()

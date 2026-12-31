"""Mac 端通用提交：不连 Docker，用一个假的 Docker 走完起跑、收尾、取消和各种中断。"""
from tests.runtime_fixture import RUNTIME
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

from tests.switch_turns import turning

ROOT = Path(__file__).resolve().parent.parent
JOBS = RUNTIME / "resident/jobs"
SITE = ROOT / "config/dual-host-example"
IMAGE = "sha256:" + "1" * 64
NOON = time.mktime((2026, 12, 29, 15, 0, 0, 0, 0, -1))       # far from the quiet hours
FREE = {"cores": 10, "memory": 32 * 2 ** 30, "cpu_busy": .1, "memory_used": 8 * 2 ** 30, "pressure": 2, "disk_free": 200 * 2 ** 30}


def module(name, path):
    about = importlib.util.spec_from_file_location(name, path)
    made = importlib.util.module_from_spec(about)
    about.loader.exec_module(made)
    return made


@unittest.skipUnless((JOBS / "spec.py").exists(), "spec.py is not in this branch yet")
class MacNode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # node 的读数由 look_at_mac 提供。仅在没有 Mach 端口的系统上替代动态库。
        library = nullcontext() if sys.platform == "darwin" else mock.patch("ctypes.CDLL")
        with mock.patch.object(sys, "path", [str(JOBS.parent / "shared"), *sys.path]), \
                mock.patch.dict(sys.modules), library:
            cls.node_module = module("mac_node", JOBS / "mac/node.py")
        cls.spec, cls.ledger = cls.node_module.spec, cls.node_module.ledger

    def setUp(self):
        self.box = tempfile.TemporaryDirectory()
        self.addCleanup(self.box.cleanup)
        self.base = Path(self.box.name).resolve()
        (self.base / "main.py").write_bytes(b"print(1)\n")
        settings = {**json.loads((SITE / "resident/jobs/mac/settings.json").read_text()), "environments": {"mac-linux-python3": IMAGE}, "state": self.base / "state", "account": self.base / "account.json",
                    "seat_program": self.base / "mac_seat.py", "receipts": self.base / "receipts.py", "socket": self.base / "no-socket", "switch": self.base / "base/phase.json"}
        self.switch("trial", ["key-1"])
        (self.base / "account.json").write_text('{"remaining": [1000, 1414]}')
        self.now, self.mac, self.containers, self.calls, self.breaks = NOON, dict(FREE), {}, [], {}
        self.node = self.node_module.Node(settings, clock=lambda: self.now, look_at_mac=lambda base: dict(self.mac))
        self.node.docker = self.docker
        self.assertTrue(self.node.ready(make=True)["ready"])
        self.calls.clear()

    def switch(self, phase, allow=(), go=None):
        """这台 Mac 的总开关：写法和 integration/phase.py 一样，整份换掉。"""
        path = self.base / "base/phase.json"
        path.parent.mkdir(exist_ok=True)
        path.with_name("new").write_text(json.dumps({"schema": "agent-infra.phase/1", "phase": phase, "allow": list(allow), "changed_at": 1, "go": go}))
        path.with_name("new").replace(path)

    # ---- the made-up Docker: a container runs until self.ends(...) is called
    def docker(self, *words, timeout=40):
        self.calls.append(words)
        verb, broken = words[0], self.breaks.pop(words[0], None)
        if broken == "before":
            raise self.node_module.Docker(verb + ": did not answer")
        out = b""
        if verb == "image":
            out = IMAGE.encode() + b"\n"
        elif verb == "ps":
            for c in self.containers.values():
                if "--all" in words:
                    out += ("%s %s\n" % (c["Id"], c["Name"][1:])).encode()
                elif c["State"]["Running"]:
                    out += c["Name"][1:].encode() + b"\n"
        elif verb == "create":
            flag = lambda name: words[words.index(name) + 1]
            name = flag("--name")
            if any(c["Name"] == "/" + name for c in self.containers.values()):
                raise self.node_module.Docker("create: the name is taken")
            key = hashlib.sha256((name + str(len(self.calls))).encode()).hexdigest()
            self.containers[key] = {"Id": key, "Name": "/" + name, "Image": IMAGE, "Config": {"Labels": dict(w.split("=", 1) for a, w in zip(words, words[1:]) if a == "--label")},
                "HostConfig": {"NanoCpus": int(flag("--cpus")) * 10 ** 9, "Memory": int(flag("--memory")), "MemorySwap": int(flag("--memory-swap")), "NetworkMode": flag("--network"), "ReadonlyRootfs": "--read-only" in words, "RestartPolicy": {"Name": "no"}},
                "State": {"Status": "created", "Running": False, "Pid": 0, "ExitCode": 0, "OOMKilled": False, "Error": "", "StartedAt": "", "FinishedAt": ""}}
        elif verb == "container":
            out = json.dumps([self.containers[words[2]]]).encode()
        elif verb == "start" and broken == "for good":
            self.containers[words[1]]["State"].update(Error="no such thing", ExitCode=128)
            raise self.node_module.Docker("start: no such thing")
        elif verb == "start":
            self.containers[words[1]]["State"].update(Status="running", Running=True, Pid=99)
        elif verb == "kill":
            self.containers[words[1]]["State"].update(Status="exited", Running=False, Pid=0, ExitCode=137)
        elif verb == "rm":
            self.assertFalse(self.containers[words[1]]["State"]["Running"], "a running container is never removed")
            del self.containers[words[1]]
        elif verb == "logs":
            out = b"said\n"
        if broken == "after":
            raise self.node_module.Docker(verb + ": the answer got lost")
        return out

    def ends(self, run, code=0, files=(("result.json", b"{}"),), reason=None, **state):
        c = next(c for c in self.containers.values() if c["Name"] == "/ai-job-" + run)
        folder = self.node.jobs / run
        for name, raw in files:
            (folder / "out" / name).write_bytes(raw)
        (folder / "control/end.json").write_text(json.dumps({"reason": reason, "exit": code, "wall_seconds": 3.0}))
        c["State"].update(Status="exited", Running=False, Pid=0, ExitCode=120 if reason else code, **state)

    def job(self, run="run-20261229-1", **changes):
        raw = (self.base / "main.py").read_bytes()
        job = {"schema": "agent-infra.job/1", "team": "team-alpha", "requester": "session-of-the-team", "key": "key-1", "run": run, "not_submitted_elsewhere": True,
               "authority": {"request_ref": "e19999", "business_ref": "e19999", "not_before": int(NOON) - 100, "not_after": int(NOON) + 90000}, "priority": 0,
               "command": ["python3", "-IBS", "/job/in/main.py"], "variables": {"OMP_NUM_THREADS": "1"}, "environment": "mac-linux-python3",
               "inputs": [{"path": "code/main.py", "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "at": "Mac", "source": str(self.base / "main.py")}],
               "outputs": [{"path": "result.json", "required": True, "max_bytes": 100, "return": True}, {"path": "extra.txt", "required": False, "max_bytes": 100, "return": False}],
               "resources": {"cpus": 1, "memory_mib": 512, "disk_mib": 100, "minutes": 10}, "node": "Mac", "retention": {"policy": "protect"}, "finish_by": int(NOON) + 80000}
        job.update(changes)
        return json.dumps(job).encode()

    def ask(self, verb, raw):
        told = self.node_module.run(self.node, verb, raw)
        self.assertEqual(set(told), {"state", "job", "gaps", "outputs", "folder", "usage"})
        json.dumps(told)
        return told

    def count(self, verb):
        return sum(words[0] == verb for words in self.calls)

    # ---- the plain way
    def test_whole_way(self):
        raw = self.job()
        self.assertEqual(self.ask("status", raw)["gaps"], ["this run was never submitted here"])
        self.assertEqual((self.ask("check", raw)["state"], self.ask("check", raw)["gaps"], self.containers), ("waiting", [], {}))
        first = self.ask("submit", raw)
        self.assertEqual((first["state"], len(first["job"])), ("running", 12), first)
        words = next(w for w in self.calls if w[0] == "create")
        for pair in (("--network", "none"), ("--memory", str(512 * 2 ** 20)), ("--memory-swap", str(512 * 2 ** 20)), ("--cpus", "1"), ("--cap-drop", "ALL"), ("--pull", "never"), ("--restart", "no"), ("--env", "JOB_CPUS=1"), ("--env", "OMP_NUM_THREADS=1")):
            self.assertIn(pair, list(zip(words, words[1:])))
        self.assertIn("--read-only", words)
        self.assertTrue(any(w.endswith("/in,dst=/job/in,readonly") for w in words))
        self.assertEqual(words[words.index(IMAGE) + 1:], ("-IBS", "/job-inside.py", "600", str(int(NOON) + 600), str(100 * 2 ** 20), "python3", "-IBS", "/job/in/main.py"))
        self.assertEqual(list(self.ledger.rows(self.node.s["state"])), ["ai-job-run-20261229-1"])
        for verb in ("submit", "status", "submit"):
            self.assertEqual((self.ask(verb, raw)["state"], self.count("create"), self.count("start")), ("running", 1, 1))
        self.ends("run-20261229-1")
        done = self.ask("status", raw)
        self.assertEqual((done["state"], done["gaps"], done["outputs"]), ("returned", [], [{"path": "result.json", "bytes": 2, "sha256": hashlib.sha256(b"{}").hexdigest()}]))
        folder = self.node.jobs / "run-20261229-1"
        self.assertEqual((self.containers, (folder / "in").exists(), (folder / "tmp").exists(), (folder / "log.txt").read_bytes(), done["usage"]["released"]["container_gone"]), ({}, False, False, b"said\n", True))
        self.assertEqual((self.ledger.rows(self.node.s["state"]), done["folder"]), ({}, str(folder / "out")))
        for verb in ("submit", "status", "fetch", "cancel"):
            self.assertEqual((self.ask(verb, raw), self.count("create"), self.count("start")), (done, 1, 1))
        (folder / "out/result.json").write_bytes(b"[]")
        self.assertEqual(self.ask("fetch", raw)["state"], "held")

    def test_refused_here(self):
        for word, changes in {"at most 1 on": {"resources": {"cpus": 2, "memory_mib": 512, "disk_mib": 100, "minutes": 10}}, "14401 seconds": {"resources": {"cpus": 1, "memory_mib": 512, "disk_mib": 100, "seconds": 14401}},
                              "for NODEB": {"node": "NODEB"}, "environment": {"environment": "nodeb-python3"}, "finish_by": {"finish_by": int(NOON) + 700},
                              "authority": {"authority": {"request_ref": "e19999", "business_ref": "e19999", "not_before": int(NOON) + 5, "not_after": int(NOON) + 90000}}, "a field": {"team": "Other"}}.items():
            with self.subTest(word):
                told = self.ask("submit", self.job(**changes))
                self.assertEqual((told["state"], list(self.node.jobs.iterdir()), self.count("create")), ("unsupported", [], 0), told)
                if word != "a field":
                    self.assertIn(word, " ".join(told["gaps"]))

    def test_not_now(self):
        def waits(word):
            told = self.ask("submit", self.job())
            self.assertEqual((told["state"], list(self.node.jobs.iterdir()), self.count("create")), ("waiting", [], 0), told)
            self.assertIn(word, " ".join(told["gaps"]))
        self.mac["cpu_busy"] = .75
        waits("CPU")
        self.mac = {**FREE, "memory_used": int(.79 * FREE["memory"])}
        waits("memory")
        self.mac = {**FREE, "pressure": 4}
        waits("critical")
        self.mac = {**FREE, "disk_free": 50 * 2 ** 30}
        waits("disk")
        self.mac = dict(FREE)
        (self.base / "account.json").write_text('{"remaining": [900, 1414]}')
        waits("budget")
        (self.base / "account.json").write_text('{"remaining": [1000, 1414]}')
        for hour, minute in ((12, 22), (12, 35), (13, 49), (13, 25)):
            self.now = time.mktime((2026, 12, 29, hour, minute, 0, 0, 0, -1))
            told = self.ask("check", self.job(authority={"request_ref": "e19999", "business_ref": "e19999", "not_before": 1, "not_after": int(NOON) + 90000}))
            self.assertIn("budget is renewed", " ".join(told["gaps"]), (hour, minute))
        self.now = time.mktime((2026, 12, 29, 12, 50, 0, 0, 0, -1))
        self.assertEqual(self.ask("check", self.job(authority={"request_ref": "e19999", "business_ref": "e19999", "not_before": 1, "not_after": int(NOON) + 90000}))["gaps"], [])
        self.now = NOON
        self.assertEqual(self.ask("submit", self.job("run-20261229-0"))["state"], "running")
        told = self.ask("submit", self.job())
        self.assertEqual((told["state"], self.count("create")), ("waiting", 1))
        self.assertIn("the Mac slot has a job", told["gaps"][0])

    def test_development_seat(self):
        state = self.node.s["state"]
        self.mac["cpu_busy"] = .5                           # 5 of 10 cores, so 3 are free under the line
        self.assertEqual(self.ask("check", self.job())["gaps"], [])
        row = {"kind": "dev-slot", "owner": "team-alpha", "cpus": 4, "memory_mib": 6144, "disk_mib": 0, "until": None, "note": "Mac Runner"}
        self.ledger.put(state, "team-alpha-local", row)
        self.assertIn("4.0 cores and 6144 MiB (the whole seat", " ".join(self.ask("check", self.job())["gaps"]))      # its program is not there: the whole seat
        program = self.base / "mac_seat.py"
        program.write_text("def withheld():\n    return {'cpus': 0, 'memory_mib': 0, 'busy': False, 'why': 'no task'}\n")
        self.assertEqual(self.ask("check", self.job())["gaps"], [])
        program.write_text("def withheld():\n    return {'cpus': 2.5, 'memory_mib': 10, 'busy': True, 'why': 'a task runs'}\n")
        self.assertIn("2.5 cores and 10 MiB (a task runs)", " ".join(self.ask("check", self.job())["gaps"]))
        with self.assertRaises(ValueError):
            self.ledger.put(state, "team-alpha-local", {**row, "owner": "team-beta"})
        with self.assertRaises(ValueError):
            self.ledger.drop(state, "team-alpha-local", "team-beta")
        with self.assertRaises(ValueError):
            self.ledger.put(state, "team-alpha-local", {**row, "cpus": -1})
        self.ledger.drop(state, "team-alpha-local", "team-alpha")
        self.ledger.drop(state, "team-alpha-local", "team-alpha")
        self.assertEqual(self.ledger.rows(state), {})

    def test_receipt(self):
        raw, folder = self.job(), self.node.jobs / "run-20261229-1"
        self.mac["cpu_busy"] = .9
        self.ask("submit", raw)
        self.now += 60
        self.ask("submit", raw)
        self.mac["cpu_busy"], self.now = .1, self.now + 60
        self.ask("submit", raw)
        self.ends("run-20261229-1")
        done = self.ask("status", raw)
        self.assertEqual((done["state"], done["usage"]["waited_seconds"], list((self.base / "state/asked").iterdir())), ("returned", 120, []))
        taken = module("usage_receipt", JOBS.parent / "receipts/usage_receipt.py").from_generic(json.loads((folder / "receipt.json").read_bytes()))
        self.assertEqual((taken["node"], taken["state"], taken["queued_at"], taken["asked"]["seconds"], taken["used"]["wall_seconds"], taken["used"]["cpu_seconds"]), ("Mac", "returned", int(NOON), 600, 3.0, None))
        program = self.base / "receipts.py"                 # taken once it can be taken, and then not again
        program.write_text("import sys; open(%r, 'ab').write(sys.stdin.buffer.read()); sys.exit(1)" % str(self.base / "sent"))
        self.ask("status", raw)
        self.assertFalse((folder / "receipt-sent.json").exists())
        program.write_text(program.read_text().replace("sys.exit(1)", "sys.exit(0)"))
        for _ in range(3):
            self.ask("status", raw)
        self.assertEqual((self.base / "sent").read_bytes(), (folder / "receipt.json").read_bytes() * 2)
        raw = self.job("run-20261229-2")
        self.ask("cancel", raw)
        self.assertEqual({k: json.loads((self.node.jobs / "run-20261229-2/receipt.json").read_bytes())[k] for k in ("state", "started_at", "job")}, {"state": "cancelled", "started_at": None, "job": None})

    # ---- cut off in the middle: at most one start
    def test_cut_off_before_the_start(self):
        raw = self.job()
        for verb, when in (("create", "before"), ("create", "after"), ("container", "before")):
            self.breaks = {verb: when}
            self.assertEqual((self.ask("submit", raw)["state"], self.count("start")), ("waiting", 0), (verb, when))
        self.assertEqual((self.ask("status", raw)["state"], self.count("start")), ("waiting", 0))
        self.assertEqual((self.ask("submit", raw)["state"], self.count("start"), len(self.containers)), ("running", 1, 1))

    def cut_off(self, raw, at):
        """建容器之后断掉：在记账之前，或在写起跑令之前。"""
        real = self.node_module.save if at == "start" else self.ledger.put

        def cut(where, *more):
            if at == "ledger" or where.name == "start.json":
                raise KeyboardInterrupt
            return real(where, *more)
        with mock.patch.object(*((self.node_module, "save") if at == "start" else (self.ledger, "put")), cut), self.assertRaises(KeyboardInterrupt):
            self.ask("submit", raw)
        self.assertEqual((self.ask("status", raw)["gaps"], len(self.containers), self.count("start")), (["prepared, but not started"], 1, 0))
        self.assertEqual(list(self.ledger.rows(self.node.s["state"])), ["ai-job-run-20261229-1"] if at == "start" else [])

    def test_a_run_cut_off_before_its_start_gives_back_and_waits_on(self):
        raw = self.job()
        for at in ("start", "ledger"):
            with self.subTest(at=at):
                self.cut_off(raw, at)
                for _ in range(2):
                    told = self.ask("unprepare", raw)
                    self.assertEqual((told["state"], told["gaps"], self.containers, self.ledger.rows(self.node.s["state"])), ("waiting", ["prepared, but not started"], {}, {}))
                self.assertFalse((self.node.jobs / "run-20261229-1/result.json").exists())
        self.assertEqual((self.ask("submit", raw)["state"], self.count("start")), ("running", 1))
        before = self.ledger.rows(self.node.s["state"])
        self.assertEqual((self.ask("unprepare", raw)["state"], self.ledger.rows(self.node.s["state"]), len(self.containers)), ("running", before, 1))        # 起跑令在，就不碰

    def test_nothing_is_given_back_when_it_may_have_run_or_nobody_knows(self):
        raw = self.job()
        self.cut_off(raw, "start")
        box, before = next(iter(self.containers.values())), self.ledger.rows(self.node.s["state"])
        good = dict(box["State"])
        for change in ({"Status": "running", "Running": True, "Pid": 9}, {"Status": "exited"}, {"StartedAt": "2026-12-29T15:00:00Z"}):
            box["State"].update(change)
            self.assertEqual(self.ask("unprepare", raw)["state"], "held", change)
            box["State"].clear()
            box["State"].update(good)
        for verb, how in (("ps", "before"), ("container", "before"), ("rm", "before")):
            self.breaks = {verb: how}
            self.assertIn("not known just now", self.ask("unprepare", raw)["gaps"][0], verb)
        self.assertEqual((self.ledger.rows(self.node.s["state"]), len(self.containers)), (before, 1))

    def nothing_left(self, raw):
        """没有起跑令，没有容器，台账里没有它占的。"""
        folder = self.node.jobs / "run-20261229-1"
        self.assertEqual(((folder / "start.json").exists(), self.containers, self.count("start"), self.ledger.rows(self.node.s["state"])), (False, {}, 0, {}))
        self.assertEqual(self.ask("status", raw)["state"], "waiting")

    def test_the_way_back_while_the_container_is_made(self):
        """job.py 看总开关是在复制输入以前。容器建好了、起跑令还没写，这时退回：不起跑，占的还回去；再放行照样能跑。"""
        raw, docker = self.job(), self.node.docker

        def slow(*words, **more):
            out = docker(*words, **more)
            if words[0] == "create":
                self.switch("returning")
            return out
        self.node.docker = slow
        said = self.ask("submit", raw)
        self.assertEqual((said["state"], said["gaps"]), ("waiting", [self.node_module.TURNED]))
        self.nothing_left(raw)
        self.node.docker = docker
        for phase, allow in (("returning", ["key-1"]), ("trial", ["key-2"])):
            self.switch(phase, allow)
            self.assertEqual(self.ask("submit", raw)["gaps"], [self.node_module.TURNED])
            self.nothing_left(raw)
        self.switch("handed-over", go="msg_0")
        self.assertEqual(self.ask("submit", raw)["state"], "running")

    def test_the_way_back_and_the_start_order_never_cross(self):
        started = self.node.jobs / "run-20261229-1/start.json"
        for inside in (False, True):
            raw = self.job()
            self.switch("trial", ["key-1"])
            with turning(self.node_module.phase_switch, self.node.s["switch"], started.exists, inside) as seen:
                state = self.ask("submit", raw)["state"]
            self.assertEqual((seen, state, started.exists()), ([inside], "running" if inside else "waiting", inside))
            inside or self.nothing_left(raw)
        self.assertEqual(self.ask("status", raw)["state"], "running")

    def test_a_lock_that_nobody_gives_back_starts_nothing(self):
        raw, real = self.job(), self.node_module.phase_switch.still
        with real(self.node.s["switch"]), mock.patch.object(self.node_module.phase_switch, "still", lambda switch: real(switch, .1)):
            told = self.ask("submit", raw)
        self.assertIn("phase.lock was not free", " ".join(told["gaps"]))
        self.assertEqual((told["state"], self.count("start")), ("waiting", 0))
        self.assertEqual(self.ask("submit", raw)["state"], "running")

    def test_a_start_order_from_before_the_way_back_is_carried_out_with_the_gate_shut(self):
        """起跑令写了、容器还没起来就退回：查状态时补起，跑完、归还。这期间平台开发位的门一次也没开过。"""
        raw, state = self.job(), self.node.s["state"]
        self.breaks = {"start": "before"}
        self.assertEqual(self.ask("submit", raw)["state"], "queued")
        mac_seat = module("mac_seat_here", JOBS.parent.parent / "dev-slot/mac/mac_seat.py")
        base, moves, gate = self.base / "base", [], {"mode": "closed", "closedUntil": self.now + 300, "residentRunnerId": "r", **dict.fromkeys(mac_seat.COUNTS, 0)}
        (base / "jobs").mkdir(parents=True)
        (base / "dev-slot-mac/state").mkdir(parents=True)
        (base / "dev-slot-mac/state/shut").write_text(str(int(self.now)))
        self.switch("returning")
        code = self.base / "code"
        code.mkdir()
        (code / "ledger.py").write_bytes((JOBS / "mac/ledger.py").read_bytes())
        (code / "settings.json").write_text(json.dumps({**json.loads((SITE / "resident/jobs/mac/settings.json").read_text()), "state": str(state)}))

        class Platform:
            def look(one):
                return dict(gate)

            def move(one, expected, mode, hold=None):
                moves.append(mode)
                gate.update(mode=mode, closedUntil=self.now + hold if hold else None)
                return dict(gate)
        s = {**json.loads((SITE / "dev-slot/mac/seat.json").read_text()), "jobs": code, "base": base, "state": base / "dev-slot-mac/state"}

        def look():
            self.now += 20
            with mock.patch.object(mac_seat, "general_containers", lambda s: {c["Name"][1:] for c in self.containers.values()}, create=True):
                mac_seat.Seat(s, platform=Platform(), clock=lambda: self.now, use=lambda label: (0, 0, 0), full=lambda s: False).tick()
            return gate["mode"]
        self.assertEqual(look(), "closed")
        self.assertEqual((self.ask("status", raw)["state"], self.count("start")), ("running", 2))
        for _ in range(20):
            self.assertEqual(look(), "closed")
        self.ends("run-20261229-1")
        self.assertEqual(look(), "closed")                      # 跑完了，还没收
        self.assertEqual(self.ask("status", raw)["state"], "returned")
        self.assertNotIn("resident", moves)
        self.assertEqual(look(), "resident")

    def test_start_without_an_answer(self):
        raw = self.job()
        self.breaks = {"start": "after"}                    # it runs, but nobody said so
        told = self.ask("submit", raw)
        self.assertEqual((told["state"], "not confirmed" in told["gaps"][0], self.ask("submit", raw)["state"], self.count("start"), self.count("create")), ("queued", True, "running", 1, 1))

    def test_start_that_fails(self):
        raw = self.job()
        self.breaks = {"start": "for good"}
        for verb in ("submit", "submit", "status"):
            told = self.ask(verb, raw)
            self.assertEqual((told["state"], "could not be started: no such thing" in told["gaps"][0], self.count("start"), self.count("create"), self.containers), ("failed", True, 1, 1, {}), told)
        raw = self.job("run-20261229-2")                    # nobody asked again until its time was over
        self.breaks = {"start": "before"}
        self.assertEqual(self.ask("submit", raw)["state"], "queued")
        self.now += 700
        self.assertEqual((self.ask("status", raw)["state"], self.count("start"), self.containers), ("failed", 2, {}))

    def test_start_that_got_lost(self):
        raw = self.job()
        self.breaks = {"start": "before"}
        self.assertEqual(self.ask("submit", raw)["state"], "queued")
        self.assertEqual((self.ask("status", raw)["state"], self.count("start"), self.count("create")), ("running", 2, 1))

    def test_docker_away_is_no_end(self):
        raw = self.job()
        self.ask("submit", raw)
        self.breaks = {"ps": "before"}
        told = self.ask("status", raw)
        self.assertEqual((told["state"], "not known" in told["gaps"][0], (self.node.jobs / "run-20261229-1/result.json").exists()), ("running", True, False))

    def test_container_gone(self):
        raw = self.job()
        self.ask("submit", raw)
        self.containers.clear()
        for verb in ("status", "submit"):
            told = self.ask(verb, raw)
            self.assertEqual((told["state"], "nobody saw" in told["gaps"][0], self.count("create")), ("failed", True, 1))

    def test_closing_cut_off(self):
        raw = self.job()
        self.ask("submit", raw)
        self.ends("run-20261229-1")
        self.breaks = {"logs": "before"}
        self.assertIn("not known", self.ask("status", raw)["gaps"][0])
        shut = self.node.jobs / "run-20261229-1/tmp/shut/inner"
        shut.mkdir(parents=True)
        shut.parent.chmod(0)
        self.breaks = {"rm": "before"}
        with mock.patch.object(self.node, "hand_over"):
            done = self.ask("status", raw)
        self.assertEqual((done["state"], done["gaps"], done["usage"]["released"]["container_gone"], len(self.containers)), ("returned", [], False, 1))
        self.ask("status", self.job("run-20261229-9"))      # any later call tidies up
        self.assertEqual((self.containers, shut.parent.parent.exists(), self.ask("status", raw)["usage"]["released"]["container_gone"]), ({}, False, True))

    def test_job_cannot_reach_out(self):
        outside, raw = self.base / "outside", self.job()
        outside.write_text("mine")
        self.ask("submit", raw)
        control = self.node.jobs / "run-20261229-1/control"
        self.assertTrue(any(w.endswith("/ask,dst=/job-ask,readonly") for w in next(w for w in self.calls if w[0] == "create")))
        for name in ("stop", "end.json"):
            (control / name).symlink_to(outside)
        self.mac["cpu_busy"] = .95                          # a stop is asked for
        for _ in range(3):
            self.now += 60
            self.ask("status", raw)
        self.assertTrue((control.parent / "ask/stop").read_text().startswith("stopped to make way"))
        self.mac["cpu_busy"], self.now = .1, self.now + 700      # it does not listen: ended by its number, and its link is not followed
        self.ask("status", raw)
        self.assertEqual((self.ask("status", raw)["state"], self.count("kill"), outside.read_text()), ("failed", 1, "mine"))
        self.now = NOON
        for number, bad in enumerate((lambda p: os.mkfifo(p), lambda p: p.symlink_to("/dev/zero"), lambda p: p.mkdir(), lambda p: p.write_text("[1]"), lambda p: p.write_text('{"reason": 5, "exit": "x"}'))):
            run = "run-20261229-%d" % (number + 2)
            self.ask("submit", self.job(run))
            self.ends(run)
            end = self.node.jobs / run / "control/end.json"
            end.unlink()
            bad(end)
            told = self.ask("status", self.job(run))
            self.assertEqual((told["state"], len(told["outputs"])), ("failed", 1), told)

    def test_second_start_found_the_mark(self):
        for number, (state, how) in enumerate({"returned": {}, "failed": dict(reason="disk limit: much")}.items()):
            run = "run-20261229-%d" % number
            self.ask("submit", self.job(run))
            self.ends(run, **how)
            next(iter(self.containers.values()))["State"]["ExitCode"] = 125
            self.assertEqual(self.ask("status", self.job(run))["state"], state)

    # ---- not ours, not the same, not plain
    def test_same_run_other_content(self):
        self.ask("submit", self.job())
        told = self.ask("submit", self.job(priority=1))
        self.assertEqual((told["state"], "another specification" in told["gaps"][0], self.ask("cancel", self.job(priority=1))["state"], self.count("create")), ("failed", True, "failed", 1))
        self.assertEqual(self.ask("status", self.job())["state"], "running")

    def test_foreign_container(self):
        self.containers["f" * 64] = {"Id": "f" * 64, "Name": "/ai-job-run-20261229-1", "Config": {"Labels": {}}, "State": {"Status": "exited", "Running": False, "Pid": 0}}
        for verb in ("submit", "cancel"):
            told = self.ask(verb, self.job())
            self.assertIn("is not the one of this run", json.dumps(told))
        self.assertEqual((len(self.containers), self.count("rm"), self.count("start"), self.count("kill")), (1, 0, 0, 0))

    def test_inputs(self):
        (self.base / "link.py").symlink_to(self.base / "main.py")
        good = json.loads(self.job())["inputs"][0]
        for word, row in {"cannot be read": {**good, "source": str(self.base / "none.py")}, "cannot be read ": {**good, "source": str(self.base / "link.py")}, "not the file": {**good, "sha256": "2" * 64}, "not the file ": {**good, "bytes": 1}}.items():
            told = self.ask("submit", self.job(inputs=[row]))
            self.assertEqual((told["state"], word.strip() in told["gaps"][0], list(self.node.jobs.iterdir()), self.count("create")), ("failed", True, [], 0), told)

    def test_inputs_from_a_folder(self):
        gone = json.loads(self.job())["inputs"][0]
        gone["source"] = "/not/readable/from/here.py"
        self.node.inputs = self.base / "copies"
        (self.base / "copies/code").mkdir(parents=True)
        for raw, state in ((b"another", "failed"), (b"print(1)\n", "running")):
            (self.base / "copies/code/main.py").write_bytes(raw)
            self.assertEqual(self.ask("submit", self.job(inputs=[gone]))["state"], state)
        self.assertEqual((self.node.jobs / "run-20261229-1/in/code/main.py").read_bytes(), b"print(1)\n")

    def test_outputs(self):
        (self.base / "secret").write_bytes(b"x")
        for number, (word, files) in enumerate({"is missing": (), "at most 100": (("result.json", b"x" * 101),), "not a plain file": "link"}.items()):
            run = "run-20261229-%d" % number
            self.ask("submit", self.job(run))
            if files == "link":
                (self.node.jobs / run / "out/result.json").symlink_to(self.base / "secret")
                files = ()
            self.ends(run, files=files)
            told = self.ask("status", self.job(run))
            self.assertEqual((told["state"], word in told["gaps"][0], told["outputs"]), ("failed", True, []), told)

    def test_bad_ends(self):
        for number, (word, how) in enumerate({"exit code 3": dict(code=3), "disk limit": dict(reason="disk limit: much"), "memory limit": dict(OOMKilled=True)}.items()):
            run = "run-20261229-%d" % number
            self.ask("submit", self.job(run))
            self.ends(run, **how)
            told = self.ask("status", self.job(run))
            self.assertEqual((told["state"], word in told["gaps"][0], len(told["outputs"])), ("failed", True, 1), told)

    # ---- stopping: only its own container, by its number
    def test_cancel(self):
        raw = self.job()
        self.assertEqual((self.ask("cancel", raw)["state"], self.ask("submit", raw)["state"], self.count("create")), ("cancelled", "cancelled", 0))
        raw = self.job("run-20261229-2")                    # cut off before its start was ordered
        self.breaks = {"container": "before"}
        self.ask("submit", raw)
        self.assertEqual((len(self.containers), self.ask("cancel", raw)["state"], self.containers), (1, "cancelled", {}))
        raw = self.job("run-20261229-3")                    # started: it is left alone
        self.breaks = {"start": "before"}
        job, calls = self.ask("submit", raw)["job"], len(self.calls)
        for _ in range(2):
            told = self.ask("cancel", raw)
            self.assertEqual((told["state"], told["gaps"], told["job"], len(self.calls), (self.node.jobs / "run-20261229-3/ask/stop").exists()), ("running", ["已经起跑，不能撤销"], job, calls, False))
        self.assertEqual(self.ask("status", raw)["state"], "running")
        self.ends("run-20261229-3")
        self.assertEqual((self.ask("cancel", raw)["state"], self.ask("status", raw)["state"], self.count("kill")), ("running", "returned", 0))
        self.assertEqual(self.ask("cancel", raw)["state"], "returned")

    def test_past_its_time(self):
        raw = self.job()
        job = self.ask("submit", raw)["job"]
        self.now += 650
        self.assertEqual((self.ask("status", raw)["state"], self.count("kill")), ("running", 0))
        self.now += 20
        self.ask("status", raw)
        self.assertEqual([w[1][:12] for w in self.calls if w[0] == "kill"], [job])
        self.assertEqual(self.ask("status", raw)["state"], "failed")

    def test_makes_way(self):
        raw, stop = self.job(), self.node.jobs / "run-20261229-1/ask/stop"
        self.ask("submit", raw)
        def look(over, later=60):
            self.now += later
            self.mac["cpu_busy"] = .9 if over else .1
            self.ask("status", raw)
            return stop.exists()
        self.assertEqual([look(True), look(True), look(False), look(True), look(True)], [False] * 5)
        self.assertEqual([look(True, 1), look(True)], [False, True])
        self.assertTrue(stop.read_text().startswith("stopped to make way: the Mac's CPU"), stop.read_text())
        self.assertEqual(self.count("kill"), 0)
        self.ends("run-20261229-1", code=1, files=(), reason=stop.read_text())      # 被要求收尾的，要写明原因，不能让业务以为是自己的程序错了
        told = self.ask("status", raw)
        self.assertRegex(told["gaps"][0], "stopped to make way: the Mac's CPU .*the job itself did nothing wrong, run it again")

    def test_makes_way_not_after_a_gap(self):
        raw, stop = self.job(), self.node.jobs / "run-20261229-1/ask/stop"
        self.ask("submit", raw)
        self.mac["memory_used"] = int(.9 * FREE["memory"])
        for later in (10, 40, 301, 60):
            self.now += later
            self.ask("status", raw)
        self.assertFalse(stop.exists())


if __name__ == "__main__":
    unittest.main()

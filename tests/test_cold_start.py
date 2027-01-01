"""冷启动工具里不靠现役代码也能查的部分。真的流程、真的锁和真的文件，现役的各方用替身，全在临时目录里。
要读现役续期程序的离线试跑，见 docs/COLD_START.md。"""
from tests.runtime_fixture import RUNTIME
import contextlib
import fcntl
import io
import json
import os
import plistlib
import re
import runpy
import subprocess
import sys
import tempfile
import time
import types
import unittest
import unittest.mock
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = RUNTIME / "recovery"
SITE_RECOVERY = ROOT / "config" / "dual-host-example" / "recovery"
FAKE = "REVIEW_" + "FAKE_IDENTITY"                  # 合成的身份字样，任何输出里都不许出现
IDLE = ("Unclaimed", "Idle", False)
ORDER = "msg_" + "%012d"                             # 假放行号
RESIDENT = "1 python3\n7 condor_master\n8 condor_procd\n9 condor_shared_p\n10 condor_startd\n"     # NODEB 的 1 号是启动它的脚本，Mac 的 1 号就是 condor_master


class Killed(BaseException):
    """像 SIGKILL：工具自己的收尾一句都不跑。"""


def tool(name="cold_start_test"):
    return runpy.run_path(str(TOOL / "cold_renewal.py"), run_name=name)["main"].__globals__


def sealed(path, row):
    """长票的程序就是这样写的：一行，不留空格，写完不能再改。"""
    path.unlink(missing_ok=True)
    path.write_bytes(row if isinstance(row, bytes) else (json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode())
    path.chmod(0o400)


def never_sent(long, opened, now, run="infra-probe-no-release", intent=(), restored=(), **more):
    """一张备好了、从没送出去的长票，和现场留下的那张同一个样子。"""
    folder = long / "runs" / run
    folder.mkdir(mode=0o700, parents=True)
    intent = {"run": run, "generation": "fixture", "contract": "c" * 64, "go": ORDER % 5, "gate_sha256": "d" * 64, "original": opened, "at": now - 100, "until": now - 55, **dict(intent)}
    rows = {"submit-intent.json": intent, "gate-restored.json": {"at": now - 96, "sha256": opened, **dict(restored)}, **{name.replace("_", "-") + ".json": row for name, row in more.items()}}
    for name, row in rows.items():
        sealed(folder / name, row)
    sealed(long / "issuing.json", intent)
    return folder


class World:
    """一处假现场。events 按顺序记下工具做了什么。"""

    def __init__(self, folder):
        self.root = Path(os.path.realpath(folder))
        self.m = m = tool()
        self.now = int(time.time())
        self.sup, self.retry, self.batches = self.root / "run/sup", self.root / "issue/retry", self.root / "batches"
        self.old, self.legacy = self.retry / "a2-controller-r12", self.root / "legacy"
        for path in (self.old / "release/continuity", self.batches / "b000001", self.sup / "a2", self.sup / "eval-declared", self.sup / "a2-v2",
                     self.sup / "journal", self.sup / "ready", self.root / "run/supervisor", self.root / "run/transport", self.retry.parent / "journal", self.legacy):
            path.mkdir(parents=True)
        self.locks = [self.retry, self.retry.parent / "journal/intake.lock", self.sup / "eval-declared/drive.lock", self.root / "run/supervisor/queue-mutation.lock"]
        for path in self.locks[1:]:
            path.touch()
        (self.old / "release/continuity/window-rotation.py").write_text("# stand-in\n")
        self.pause, self.runtime, self.plist = self.sup / "ROTATION-PAUSE", self.sup / "a2/hot-runtime.json", self.root / "agent.plist"
        self.plist.write_bytes(plistlib.dumps({"Label": "x", "ProgramArguments": ["/usr/bin/python3", "-IBS", str(self.old / "release/continuity/window-rotation.py")],
                                               "WorkingDirectory": str(self.old / "release/continuity")}))
        self.law = dict(ep_containers={"mac": "ep-mac", "nodeb": "ep-nodeb"}, supervisor_sha256=m["digest"](b"supervisor"), code={}, locator_until=self.now + 90000,
                        gateway_pids={"mac": 21, "nodeb": 22}, tls_pids={"mac": 31, "nodeb": 32}, short_broker_pids={"mac": 11, "nodeb": 12}, broker_code={"mac": "a", "nodeb": "b"})
        self.put(self.runtime, self.law)
        m["swap"](self.sup / "a2-v2/supervisor.py", b"supervisor")
        self.order = dict(go=ORDER % 77, code_sha256="fixture", ep_containers=self.law["ep_containers"], a2_hot_runtime_sha256=m["digest"](self.runtime.read_bytes()),
                          business_until=self.now + 90000)
        self.put(self.old / "release/continuity/authority.json", self.order)
        self.put(self.sup / "plan.json", {"submit_container_id": "submit"})
        self.put(self.legacy / "live-policy.json", {"submit_id": "submit"})
        self.activate("b000001", self.now - 1000, self.now + 1000)
        self.events, self.loaded, self.said = [], None, []
        self.queue, self.pending, self.slots, self.inside = [], None, IDLE, RESIDENT
        self.gates = {}                             # {(站, 字段): 正在用的值}，没写的就是关
        self.slots_there = 3                        # NODEB 有几个槽位
        m["named"] = lambda sup, site: {"mac": "far-mac", "nodeb": "far-nodeb"}[site]
        m["approved"] = lambda: {site: {"sha256:" + m["digest"](("START " + site).encode()): "synthetic"} for site in ("mac", "nodeb")}
        self.cleared, self.sent = [], {}            # NODEB 上空着的长票运行目录；{运行号: 历史里那一行}
        self.runs, self.history, self.epochs = ["run-one"], b"synthetic-job 1 4\n", ["b000001"]
        self.health = dict(rc=0, red=set(), names=set(m["CHECKS"]))
        self.known = {"mac": 11, "nodeb": 12}        # 真在跑的 broker
        self.lease = {"mac": self.now - 5, "nodeb": self.now - 5}
        self.lost = self.fail = None
        self.on = {}
        self.signed = 1
        contract = types.SimpleNamespace(SSH=["/fixture/ssh"], GENERATION="fixture", CHANGE="fixture", ROOT=self.batches, STOP_FILE=self.batches / "REVOKED.json")
        self.supervisor = types.SimpleNamespace(queue=lambda: self.queue, pending=lambda: self.pending, station=self.station, rows=lambda *a: [{"jobssubmitted": 23}],
                                                p=dict(submit_container_id="submit"), submit_exec=["/fixture/submit"])
        self.gate = self.root / "gate.conf"
        self.gate.write_bytes(b"open\n")
        entry = {"N": types.SimpleNamespace(OPEN=b"open\n")}
        fence = types.SimpleNamespace(ENTRY=self.legacy, NativeGate=lambda prod, deadline: types.SimpleNamespace(path=self.gate, entry=entry))
        hot = types.SimpleNamespace(LEGACY=self.legacy, check_native_recovery=lambda prod: None, await_contexts=lambda *a: self.step("await"),
                                    deliver_native=lambda *a: self.step("deliver"), native_permissions=lambda *a: self.step("ping") or {"mac": 1},
                                    update_supervisor_plan=lambda *a: self.step("plan") or {"submit_container_id": "submit", "plan": 1},
                                    put=lambda path, row, **a: self.put(path, row), put_whole=lambda path, row: self.put(path, row))
        w = dict(batch_name=self.batch_name, stage=self.stage, controller=lambda: {"staged": self.staged}, single_operator=self.single, INFRASTRUCTURE_CEILING=self.now + 10**6)
        self.program = [self.order, w, hot, None, contract, fence]
        m.update(SUP=self.sup, RETRY=self.retry, BATCHES=self.batches, OLD=self.old, RUNTIME=self.runtime, PAUSE=self.pause, PLIST=self.plist, LONG=self.sup / "eval-long",
                 RUNS={"mac": "x", "nodeb": "x"}, HEALTH=self.root / "health.py", LOCKS=self.locks,
                 FENCES=[self.sup / "STOP", self.root / "run/transport/STOP", self.batches / "REVOKED.json", self.legacy / "STOP"],
                 locate=self.locate, program=lambda: tuple(self.program), seals=lambda path: "fixture",
                 production=lambda *a: (None, types.SimpleNamespace(supervisor=self.supervisor, ep_exec=self.ep_exec)),
                 ends=self.ends, agent=lambda: self.loaded, agent_on=self.agent_on, agent_off=self.agent_off, broker=self.broker,
                 patiently=self.patiently, subprocess=types.SimpleNamespace(run=self.run_command, PIPE=-1, DEVNULL=-3))

    def put(self, path, row):
        self.m["swap"](Path(path), self.m["encode"](row))

    def activate(self, batch, due, end):
        folder = self.batches / batch
        folder.mkdir(exist_ok=True)
        self.put(folder / "activation.json", {"batch": batch, "renew_at": due, "common_not_after": end, "transport_stop": end - 60, "activated_at": self.now - 20})

    def step(self, name):
        self.events.append(name)
        self.on.get(name, lambda: None)()
        if self.fail == name:
            raise ValueError("stand-in " + FAKE)

    def locate(self):
        """像真的一样，跟着启动项走。"""
        self.m["OLD"] = self.old = Path(plistlib.loads(self.plist.read_bytes())["ProgramArguments"][2]).parents[2]
        self.program[0] = self.order = json.loads((self.old / "release/continuity/authority.json").read_bytes())

    @contextlib.contextmanager
    def single(self, label):
        yield

    def patiently(self, seconds, words, probe):
        value = probe()
        self.m["need"](value, words)
        return value

    def station(self, site):
        self.events.append("ad-" + site)
        return dict(zip(("state", "activity", "admission_open"), self.slots))

    def ep_exec(self, site, *command):
        if self.m["EFFECT"] in command:
            self.step("gates-" + site)
            count, machine = {"mac": (1, "far-mac"), "nodeb": (self.slots_there, "far-nodeb")}[site]
            own = self.gates.get((site, "own"), [str(count), machine])
            names = command[-2].split() + (command[-1].split() if own[:1] == ["3"] else [])       # 没有第三个槽位的站，问那几个字段会直接出错
            shut = dict(line.split(" = ") for text in (*self.m["GATES"][site].values(), self.m["BUILT_IN"][site], *self.m["THIRD"][site].values()) for line in text.splitlines())
            now = [self.gates.get((site, name), shut[name]) for name in names]
            slot = ["false", *(self.gates.get((site, "slot", name), value).lower() for name, value in zip(names, now))]
            told = self.gates.get((site, "names"), ["slot%d@%s" % (n, machine) for n in range(1, count + 1)])
            seen = [name.lower() for name in names if name.endswith(("Admission", "Until"))] + self.gates.get((site, "more"), [])
            return types.SimpleNamespace(stdout=json.dumps({"start": self.gates.get((site, "START"), "START " + site), "plain": "start " + site, "starts": self.gates.get((site, "starts"), ["start " + site] * len(told)), "set": now, "own": own, "names": told, "slots": [[name, *self.gates.get((site, "busy", name), ("Unclaimed", "Idle")), self.gates.get((site, "last"), "false") if name == (told or [""])[-1] else "false", *slot[1:]] for name in self.gates.get((site, "read"), told)], "gates": seen}).encode())
        self.events.append("inside-" + site)
        return types.SimpleNamespace(stdout=self.inside.encode())

    def ends(self, action, q, contract):
        self.step("ends-" + action)
        if action == "select":
            self.epochs = [q["batch"]]
        now = int(time.time())
        self.asked = q
        row = lambda site: dict(runs=self.runs and list(self.runs), long_runs=[] if (self.sup / "eval-long").exists() else None, long_empty=self.cleared if site == "nodeb" else [], locator_end=q["return_by"], observed_at=now, pointer_file="f",
                                pointer=dict(active=self.epochs[-1], epochs=[dict(batch=b, issued_at=int(b[1:]), transport_not_after=self.until - 60) for b in self.epochs]),
                                loaded=dict(active=self.epochs[-1], accepted=self.epochs, at=now, pid=self.law["tls_pids"][site], pointer_sha256="f"))
        return {site: row(site) for site in ("mac", "nodeb")}

    def batch_name(self, due):
        self.signed += 1
        return "b%06d" % self.signed

    def stage(self, where, order, previous, due):
        self.step("sign")
        assert self.pause.exists()
        where.mkdir()

    until = 0

    def staged(self, batch):
        self.until = int(time.time()) + 3590
        return None, {"not_before": self.now}, {}, {}, {"common_not_after": self.until}, ""

    def broker(self, site, batch, lease, law, only_look, rebind, contract):
        ours = [json.loads(path.read_bytes())["lease"] for path in self.retry.glob("a2-cold-msg_*/batch.json")]
        assert self.known[site] == law["short_broker_pids"][site] or self.lease[site] in ours
        if only_look:
            self.events.append("look-broker-" + site)
            return {}
        self.known[site] += 100
        self.lease[site] = lease
        self.step("broker-" + site)                  # 停在这里就是：broker 起来了，回执丢了
        return {"site": site, "pid": self.known[site]}

    def agent_on(self, plist):
        assert self.pause.exists() and self.loaded is None and self.free(self.locks[-1])
        self.plist.write_bytes(plist)
        program = Path(plistlib.loads(plist)["ProgramArguments"][2])
        self.loaded = (601, program.parents[2].name)
        order = json.loads((program.parent / "authority.json").read_bytes())
        assert order["a2_hot_runtime_sha256"] == self.m["digest"](self.runtime.read_bytes())
        mark = program.parent / ("window-" + order["go"])
        mark.mkdir()
        self.step("agent-on")
        (mark / "resident-controller-started.json").write_text("{}")
        self.upcoming = self.until - 14400                  # 它每十秒左右报一次
        self.put(mark / "status.json", {"batch": order["anchor_batch"], "next_attempt": self.upcoming})

    def agent_off(self):
        self.events.append("agent-off")
        self.loaded = None

    def run_command(self, args, **unused):
        if args[0] == "/fixture/submit" and "-constraint" in args:
            self.events.append(args[args.index("-constraint") + 1])
            return subprocess.CompletedProcess(args, self.sent.get("rc", 0), self.sent.get(self.events[-1], b""), b"")
        if args[0] == "/fixture/submit":
            return subprocess.CompletedProcess(args, 0, self.history, b"")
        if args[2:] == [str(self.root / "health.py"), "--read-only"]:
            self.step("health")
            red = self.health["red"] | ({"intake"} if self.pause.exists() else set())
            return subprocess.CompletedProcess(args, self.health["rc"], json.dumps({"checks": {name: name not in red for name in self.health["names"]}}).encode(), b"")
        raise AssertionError("unexpected command: " + args[0])

    def go(self, number=1, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.m["main"](list(args) or ["run", "--go", ORDER % number])
        self.said.append(out.getvalue() + err.getvalue())
        return code

    def free(self, path):
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
        finally:
            os.close(fd)

    def files(self):
        return {str(path.relative_to(self.root)): path.read_bytes() for path in self.root.rglob("*") if path.is_file()}


class Case(unittest.TestCase):
    def world(self):
        folder = tempfile.TemporaryDirectory(prefix="cold-start-")
        self.addCleanup(folder.cleanup)
        one = World(folder.name)
        self.addCleanup(lambda: self.assertFalse([text for text in one.said if FAKE in text]))
        return one

    def refused(self, w, number=1):
        """没有动手：退出 1，没签新批，现役的文件一个字节都没变，锁都放开了。"""
        before = w.files()
        self.assertEqual(w.go(number), 1, w.said)
        self.assertNotIn("sign", w.events)
        self.assertEqual({k: v for k, v in w.files().items() if k in before or "a2-cold-msg_" not in k}, before)
        self.assertTrue(all(w.free(path) for path in w.locks))
        self.assertIn("现役什么都没换", w.said[-1])


class RunTest(Case):
    def test_everything_is_asked_before_anything_is_changed(self):
        w = self.world()
        self.assertEqual(w.go(), 0, w.said)
        first = w.events.index("sign")
        for asked in ("ends-look", "inside-mac", "inside-nodeb", "ad-mac", "ad-nodeb", "look-broker-mac", "look-broker-nodeb", "health"):
            self.assertLess(w.events.index(asked), first, asked)
        self.assertFalse(w.pause.exists())
        self.assertEqual(w.loaded, (601, "a2-controller-r13"))
        self.assertEqual(json.loads(w.runtime.read_bytes())["short_broker_pids"], w.known)
        self.assertIn("七项健康全绿", w.said[-1])
        self.assertTrue(all(w.free(path) for path in w.locks))
        # 从新装上的那一版再来一次
        w.loaded, w.events[:] = None, []
        w.activate("b000002", w.now - 1000, w.now + 1000)
        self.assertEqual(w.go(2), 0, w.said)
        self.assertEqual(w.loaded, (601, "a2-controller-r14"))

    def test_work_in_the_queue(self):
        w = self.world()
        w.queue = ["one job"]
        self.refused(w)
        w.queue, w.pending = [], "ticket"
        self.refused(w, 2)

    def test_a_busy_station(self):
        w = self.world()
        w.slots = ("Claimed", "Busy", False)
        self.refused(w)
        w.slots = ("Unclaimed", "Idle", True)
        self.refused(w, 2)

    def test_a_job_inside_an_execution_container(self):
        """旧身份已经过期时，执行节点报不出自己的状态，只能看容器里面。"""
        w = self.world()
        w.activate("b000001", w.now - 2000, w.now - 800)
        for number, job in enumerate(("11 condor_starter\n", "11 python3\n"), 1):
            w.inside = RESIDENT + job
            with unittest.mock.patch("time.sleep"):
                self.refused(w, number)
        self.assertNotIn("ad-mac", w.events)
        w.inside = "1 condor_master\n"
        self.refused(w, 3)
        w.inside = "1 condor_master\n7 condor_procd\n8 condor_shared_p\n9 condor_startd\n"
        self.assertEqual(w.go(4), 0, w.said)

    def test_guards(self):
        def failed(w):
            where = w.retry / "a2-controller-r9/release/continuity/window-msg_x"
            where.mkdir(parents=True)
            (where / "FAILED.json").write_text(json.dumps({"at": w.now - 1, "reason": FAKE}))
        def torn(w):
            (w.batches / "b000009").mkdir()
            (w.batches / "b000009/a2-hot-attempt.json").write_text(json.dumps({"at": w.now - 1}))
        cases = {
            "stop": lambda w: (w.sup / "STOP").touch(),
            "entry stop": lambda w: (w.legacy / "STOP").touch(),
            "revoked": lambda w: (w.batches / "REVOKED.json").touch(),
            "loaded": lambda w: setattr(w, "loaded", (601, "a2-controller-r12")),
            "loaded without a process": lambda w: setattr(w, "loaded", (0, "a2-controller-r12")),
            "not due": lambda w: w.activate("b000001", w.now + 1200, w.now + 2400),
            "an older controller failed": failed,
            "a renewal cut off in the middle": torn,
            "somebody's pause": lambda w: w.put(w.pause, {"reason": "manually-paused"}),
            "another record of processes": lambda w: w.put(w.runtime, {**w.law, "short_broker_pids": {"mac": 1, "nodeb": 2}}),
            "a closed native gate": lambda w: w.gate.write_bytes(b"closed\n"),
            "authority over": lambda w: w.put(w.old / "release/continuity/authority.json", {**w.order, "business_until": w.now + 60}),
        }
        for name, prepare in cases.items():
            with self.subTest(name):
                w = self.world()
                prepare(w)
                self.refused(w)

    def test_run_folders_that_cannot_be_read(self):
        w = self.world()
        w.runs = None
        self.refused(w)

    def test_a_health_command_that_fails(self):
        w = self.world()
        w.health["rc"] = 1                           # 输出是绿的，命令自己却失败了
        self.refused(w)
        w.health = dict(rc=0, red=set(), names={"c%d" % n for n in range(7)})
        self.refused(w, 2)

    def test_what_gets_the_new_limit_is_read_before_anything_is_changed(self):
        def another(w): w.put(w.legacy / "live-policy.json", {"submit_id": "another"})
        def open_to_all(w): (w.legacy / "live-policy.json").chmod(0o644)
        def not_there(w): (w.legacy / "live-policy.json").unlink()
        def two_names(w): w.put(w.sup / "OPEN.json", {}); os.link(w.sup / "OPEN.json", w.sup / "OPEN-2.json")
        def another_plan(w): w.put(w.sup / "plan.json", {"submit_container_id": "another"})
        for spoil in (another, open_to_all, not_there, two_names, another_plan):
            with self.subTest(spoil.__name__):
                w = self.world()
                spoil(w)
                self.refused(w)
        w = self.world()
        w.m["moved"] = lambda new: w.m["need"](False, "启动项换不到新编号")
        self.refused(w)

    def test_an_order_is_used_once(self):
        w = self.world()
        (w.retry / ("a2-cold-" + ORDER % 1)).mkdir()
        self.assertEqual(w.go(), 1)
        self.assertFalse(w.pause.exists())

    def test_a_lock_that_is_taken(self):
        for path in range(4):
            w = self.world()
            w.m["lock"] = lambda p, until, real=w.m["lock"]: real(p, 0)
            fd = os.open(w.locks[path], os.O_RDONLY)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(w.go(), 1)
            os.close(fd)
            self.assertTrue(all(w.free(one) for one in w.locks))
            self.assertEqual(w.events, [])

    def test_no_history(self):
        w = self.world()
        w.history = b""
        self.assertEqual(w.go(), 0, w.said)
        self.assertIn("历史 是空的", w.said[-1])

    def test_times_have_their_day_and_the_next_try_is_what_the_program_says(self):
        """一批管 24 小时，只写时刻会看成马上到期。下次续期不自己算，读续期程序报的。"""
        day = lambda t: time.strftime("%m-%d %H:%M:%SZ", time.gmtime(t))
        w = self.world()
        self.assertEqual(w.go(), 0, w.said)
        self.assertIn("到期 %s\n下次续期 %s\n" % (day(w.until), day(w.upcoming)), w.said[-1])
        w.go(1, "check")
        for said in w.said:
            self.assertRegex(said, r"\d\d:\d\d:\d\dZ")
            self.assertNotRegex(said, r"(?<!\d\d-\d\d )\d\d:\d\d:\d\dZ")
        mark = lambda w: w.retry / "a2-controller-r13/release/continuity" / ("window-" + ORDER % 1) / "status.json"
        for name, change in {"还没写": lambda w: mark(w).unlink(), "说的是别的批": lambda w: w.put(mark(w), {"batch": "b000001", "next_attempt": w.upcoming}),
                             "它停了": lambda w: w.put(mark(w), {"batch": "b000002", "next_attempt": None})}.items():
            with self.subTest(name):
                w = self.world()                     # 只差这一行，别的都做完了，不算没做成
                w.on["health"] = lambda: "agent-on" in w.events and not w.pause.exists() and mark(w).exists() and change(w)
                self.assertEqual(w.go(), 0, w.said)
                self.assertIn("下次续期 续期程序还没报", w.said[-1])
                self.assertNotIn(day(w.upcoming), w.said[-1])

    def test_many_numbers_are_taken(self):
        w = self.world()
        for number in range(13, 113):
            (w.retry / ("a2-controller-r%d" % number)).mkdir()
        (w.retry / "a2-controller-r112-back-msg_1").mkdir()
        self.assertEqual(w.go(), 0, w.said)
        self.assertEqual(w.loaded[1], "a2-controller-r113")


class HalfSignedTest(Case):
    def half(self, w, name="b000009", started=None, ready=False):
        folder = w.batches / name
        folder.mkdir()
        w.put(folder / "stage-attempt.json", {"batch": name, "started": w.now - 5 if started is None else started})
        if ready:
            w.put(folder / "stage-ready.json", {})

    def test_it_is_named_and_another_one_is_signed(self):
        for ready, words in ((False, "只开始了签发，没签完"), (True, "已经签完，没开始换批")):
            with self.subTest(words):
                w = self.world()
                self.half(w, ready=ready)
                self.assertEqual(w.go(0, "check"), 0, w.said)
                self.assertIn("b000009 " + words, w.said[-1])
                self.assertEqual(w.go(), 0, w.said)
                self.assertIn("b000009 " + words, w.said[-1])
                self.assertNotEqual(w.epochs, ["b000009"])

    def test_an_end_already_has_it(self):
        for ready in (False, True):
            for epochs in (["b000009"], ["b000009", "b000001"]):     # 选中的就是它；没选中，但登记和载入里有它
                with self.subTest(ready=ready, epochs=epochs):
                    w = self.world()
                    self.half(w, ready=ready)
                    w.epochs = epochs
                    self.refused(w)
                    self.assertIn("已经登记或载入了签到一半的那一批 b000009", w.said[-1])

    def test_one_that_cannot_be_read_is_asked_about(self):
        w = self.world()
        self.half(w)
        (w.batches / "b000009/stage-attempt.json").chmod(0o600)
        (w.batches / "b000009/stage-attempt.json").write_bytes(b"{")
        self.assertEqual(w.go(0, "check"), 0, w.said)
        self.assertIn("b000009", w.said[-1])

    def test_older_ones_and_ones_that_were_switched_to_are_no_such_case(self):
        w = self.world()
        self.half(w, "b000007", started=w.now - 5000)
        self.half(w, "b000008")
        w.put(w.batches / "b000008/a2-hot-attempt.json", {"at": w.now - 4})
        w.put(w.batches / "b000008/a2-hot-rollback-verified.json", {})
        self.assertEqual(w.go(0, "check"), 0, w.said)
        self.assertNotIn("签到一半", w.said[-1].replace("查过有没有签到一半的新批", ""))

    def test_a_renewal_that_is_under_way(self):
        """check 正好碰上续期程序自己在换批：等等，不是不认得。"""
        w = self.world()
        w.loaded = (601, "a2-controller-r12")
        self.half(w, ready=True)
        w.put(w.batches / "b000009/a2-hot-attempt.json", {"at": w.now - 1})
        self.assertEqual(w.go(0, "check"), 2, w.said)
        self.assertIn("正在换批：b000009", w.said[-1])


class EffectiveGateTest(Case):
    def test_a_station_goes_by_an_open_gate_whatever_its_file_says(self):
        cases = [("mac", "AGENTINFRAAdmission", "TRUE"), ("nodeb", "AGENTINFRAAdmission", "TRUE"), ("nodeb", "AGENTINFRAAdmission", "-1"), ("nodeb", "AGENTINFRAEvalUntil", "9999999999"), ("nodeb", "AGENTINFRALongAdmission", "1"),
                 ("mac", "AGENTINFRACheckpointAdmission", "TRUE")]
        for site, name, value in cases:
            for key in ((site, name), (site, "slot", name)):       # 配置里读出来的，和槽位自己报的
                with self.subTest(key=key, value=value):
                    w = self.world()
                    w.gates[key] = value
                    self.refused(w)
                    self.assertIn(site + " ", w.said[-1])

    def test_the_slots_that_answer_are_the_slots_that_are_configured(self):
        both = ["slot1@far-nodeb", "slot2@far-nodeb", "slot3@far-nodeb"]
        for site, names in (("nodeb", both[:2]), ("nodeb", both[1:]), ("nodeb", []), ("nodeb", [*both[:2], both[0]]), ("nodeb", [*both, both[1]]), ("nodeb", [*both, "slot4@far-nodeb"]), ("nodeb", [*both[:2], "slot1_1@far-nodeb"]),
                            ("nodeb", [*both[:2], "slot3@elsewhere"]), ("mac", []), ("mac", ["slot1@far-mac"] * 2), ("mac", ["slot1@far-mac", "slot2@far-mac"])):
            for key in ("names", "read"):                  # 原回答里的名字，和逐行读出来的名字
                with self.subTest(site=site, names=names, key=key):
                    w = self.world()
                    w.gates[site, key] = names
                    if key == "names":
                        w.gates[site, "read"] = {"mac": ["slot1@far-mac"], "nodeb": both}[site]
                    self.refused(w)
                    self.assertIn(site + " 报回来的槽位和它自己配置的对不上", w.said[-1])

    def test_any_slot_that_works_means_not_now(self):
        """关门的闸门说明不了已经在里面的作业，三个槽位都要空着。"""
        for site, name in (("mac", "slot1@far-mac"), ("nodeb", "slot2@far-nodeb"), ("nodeb", "slot3@far-nodeb")):
            for seen in (("Claimed", "Busy"), ("Claimed", "Idle"), ("Preempting", "Vacating"), ("Unclaimed", "Benchmarking")):
                with self.subTest(name=name, seen=seen):
                    w = self.world()
                    w.gates[site, "busy", name] = seen
                    self.assertEqual(w.go(), 1, w.said)
                    self.assertIn(site + " 有槽位不空闲", w.said[-1])

    def test_the_second_slot_alone_is_open(self):
        w = self.world()
        w.gates["nodeb", "last"] = "TRUE"
        self.refused(w)
        self.assertIn("nodeb 有槽位报的闸门不是全关", w.said[-1])

    def test_the_start_of_every_slot_is_the_approved_one(self):
        """没有作业时算出来都是关，原式不同就不行。"""
        w = self.world()
        w.gates["nodeb", "START"] = "START nodeb || (TARGET.Owner =?= 1)"
        self.refused(w)
        self.assertIn("nodeb 正在用的 START 不是批准过的原文", w.said[-1])
        for starts in (["start nodeb"] * 2 + ["TARGET.Owner =?= 1"], ["true"] + ["start nodeb"] * 2, ["start nodeb"] * 2, ["start nodeb"] * 2 + [None], []):
            with self.subTest(starts=starts):
                w = self.world()
                w.gates["nodeb", "starts"] = starts
                self.refused(w)
                self.assertIn("nodeb 有槽位的 START 和批准的原文不一样", w.said[-1])

    def test_the_approved_texts(self):
        rows = json.loads((SITE_RECOVERY / "starts.json").read_bytes())
        self.assertIn(set(rows), ({"mac", "nodeb"}, {"node-a", "node-b"}))
        for row in rows.values():
            self.assertTrue(row and all(re.fullmatch("sha256:[0-9a-f]{64}", key) for key in row))

    def test_a_station_that_cannot_say_what_it_has(self):
        for own in (["Not defined", "far-nodeb"], ["0", "far-nodeb"], ["3", "elsewhere"], ["3"], [], ["2", "far-nodeb"], ["4", "far-nodeb"]):
            with self.subTest(own=own):
                w = self.world()
                w.gates["nodeb", "own"] = own
                self.refused(w)
                self.assertIn("nodeb ", w.said[-1])

    def test_the_question_itself(self):
        """真的那段代码，只把 condor 的两个命令换成替身：槽位只问一次，同一个槽位在原回答里出现两次也带得回来。"""
        w, asked = self.world(), []
        ad = lambda name, start, more="": 'MyType = "Machine"\nName = "%s"\nStart = %s\nAGENTINFRAAdmission = false\nAGENTINFRAAdmissionUntil = 0\n%s\n' % (name, start, more)
        ads = ad("slot1@far-nodeb", "a =?= true") + ad("slot1@far-nodeb", "true", "agentinfraOtherAdmission = true\nAGENTINFRAOther = 1\n")
        place = w.root / "address"
        place.write_text("<far>\nmore\n")
        self.addCleanup(warnings.resetwarnings)
        warnings.simplefilter("ignore", ResourceWarning)

        def run(argv, input, **how):
            tool, more = argv[0].rsplit("/", 1)[1], argv[1:]
            asked.append((tool, *more))
            if tool == "condor_config_val":
                out = {"STARTD_ADDRESS_FILE": str(place)} if more[0] != "-address" else {"AGENTINFRAAdmission": "FALSE", "AGENTINFRAAdmissionUntil": "0", "NUM_SLOTS": "2", "FULL_HOSTNAME": "far-nodeb", "START": "A =?= TRUE"}
                out = "".join(out[name] + "\n" for name in (more if more[0] != "-address" else more[2:]))
            elif more[0] == "-direct":
                out = ads
            elif more[2:] == ["-long"]:
                self.assertEqual((more[:2], input), (["-ads", "/dev/stdin"], b'MyType = "Machine"\nName = "approved"\nStart = A =?= TRUE\n'))
                out = 'MyType = "Machine"\nName = "approved"\nStart = a =?= true\n\n'
            else:
                self.assertEqual((more[:2], input), (["-ads", "/dev/stdin"], ads.encode()))
                out = "slot1@far-nodeb\tUnclaimed\tIdle\tfalse\tfalse\t0\n"             # 就算它把重复的并成一行
            return types.SimpleNamespace(stdout=out.encode())
        out = io.StringIO()
        with unittest.mock.patch.object(subprocess, "run", run), unittest.mock.patch.object(sys, "argv", ["-c", "AGENTINFRAAdmission AGENTINFRAAdmissionUntil", "AGENTINFRADevAdmission"]), contextlib.redirect_stdout(out):
            exec(compile(w.m["EFFECT"], "<question>", "exec"), {"__name__": "__main__"})
        self.assertEqual(json.loads(out.getvalue()), {"start": "A =?= TRUE", "plain": "a =?= true", "starts": ["a =?= true", "true"], "set": ["FALSE", "0"], "own": ["2", "far-nodeb"], "names": ["slot1@far-nodeb"] * 2, "slots": [["slot1@far-nodeb", "Unclaimed", "Idle", "false", "false", "0"]],
                                                      "gates": ["agentinfraadmission", "agentinfraadmissionuntil", "agentinfraotheradmission"]})
        self.assertEqual([more for more in asked if "-direct" in more], [("condor_status", "-direct", "<far>", "-long")])

    def test_the_third_slot_counts_where_it_is(self):
        """装上第三个槽位之前和之后都能用。有就连它的闸门一起核，没有就不能多出它的字段。"""
        w = self.world()
        w.slots_there = 2
        self.assertEqual(w.go(0, "check"), 0, w.said)
        w.gates["nodeb", "more"] = ["agentinfradevadmission"]
        self.refused(w)
        self.assertIn("nodeb 有这个工具不认得的闸门字段", w.said[-1])
        for name, value in (("AGENTINFRADevAdmission", "TRUE"), ("AGENTINFRADevUntil", "9999999999"), ("AGENTINFRADevKey", '"x"')):
            for key in (("nodeb", name), ("nodeb", "slot", name)):
                with self.subTest(key=key):
                    w = self.world()
                    self.assertEqual(w.go(0, "check"), 0, w.said)
                    w.gates[key] = value
                    self.refused(w)

    def test_an_empty_folder_of_the_third_slot(self):
        """拆下开发位以后留着的空目录不算装着。站点自己说有三个槽时照旧要那份文件：它内存里的值还是关，问它是问不出来的。"""
        for slots, files, good in ((2, {}, True), (3, {}, False), (2, {"98-gate.conf": b"AGENTINFRADevAdmission = TRUE\n"}, False), (2, {"note.txt": b""}, False), (3, {"98-gate.conf": None}, True)):
            with self.subTest(slots=slots, files=files):
                w = self.world()
                w.slots_there, root, third = slots, w.root / "site/nodeb", w.m["THIRD"]["nodeb"]
                for name, text in w.m["GATES"]["nodeb"].items():
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text(text)
                (root / "lf-dev-admission").mkdir()
                for name, data in files.items():
                    (root / "lf-dev-admission" / name).write_bytes(third["lf-dev-admission/" + name].encode() if data is None else data)
                rebind = types.SimpleNamespace(BROKER_HOST=w.root / "broker-rebind-host.py", callback_sources=lambda: {"nodeb-broker-lease.py": b"x"})
                rebind.BROKER_HOST.write_text("def gates(root, expected):\n    if True:\n" + w.m["GATE_BEFORE"] + "\ndef other():\n" + w.m["BEFORE"] + "\ndef last():\n    try:\n        pass\n" + w.m["QUIET_BEFORE"] + "\n")
                plain = w.broker

                def broker(site, batch, lease, law, only_look, *rest):
                    if site == "nodeb":                   # 真的发过去的那几行，对着真的目录跑
                        head, body, _ = w.m["broker_text"](site, batch, lease, "e", 1, "", [], only_look, rebind)
                        space = {"need": lambda ok: w.m["need"](ok, "闸门文件不对")}
                        with unittest.mock.patch.object(sys, "argv", []):
                            exec(head + body, space)
                        space["gates"](root, w.m["GATES"]["nodeb"]["admission/99-gate.conf"].encode())
                    return plain(site, batch, lease, law, only_look, *rest)
                w.m["broker"] = broker
                if good:
                    self.assertEqual(w.go(), 0, w.said)
                else:
                    self.refused(w)
                    self.assertIn("gates-nodeb", w.events)

    def test_only_the_last_answer_says_that_there_are_fewer_slots(self):
        w = self.world()
        prod = types.SimpleNamespace(supervisor=None, ep_exec=w.ep_exec)
        for slots, spoil, fewer in ((2, {}, {"mac", "nodeb"}), (3, {}, {"mac"}), (2, {}, {"mac", "nodeb"}), (2, {("nodeb", "AGENTINFRAAdmission"): "TRUE"}, {"mac"}), (2, {("mac", "names"): []}, set())):
            w.slots_there, w.gates = slots, spoil
            with contextlib.suppress(w.m["Stop"]):
                w.m["shut"](prod)
            self.assertEqual(w.m["FEWER"] & ({"mac", "nodeb"} if ("mac", "names") not in spoil else {"mac"}), fewer)

    def test_one_station_can_be_asked_alone(self):
        """重启恢复动手之前只问还在跑的那一站。"""
        w = self.world()
        w.slots_there = 2
        w.m["shut"](types.SimpleNamespace(supervisor=None, ep_exec=w.ep_exec), ("nodeb",))
        self.assertEqual((w.events, w.m["FEWER"]), (["gates-nodeb"], {"nodeb"}))
        w.gates["nodeb", "AGENTINFRAAdmission"] = "TRUE"
        with self.assertRaises(w.m["Stop"]):
            w.m["shut"](types.SimpleNamespace(supervisor=None, ep_exec=w.ep_exec), ("nodeb",))

    def test_a_gate_that_nobody_approved(self):
        w = self.world()
        w.gates["nodeb", "more"] = ["agentinfraotheradmission"]
        self.refused(w)
        self.assertIn("不认得的闸门字段", w.said[-1])

    def test_no_answer_is_a_no(self):
        for site in ("mac", "nodeb"):
            w = self.world()
            w.fail = "gates-" + site
            self.refused(w)
            w.fail = None
            w.gates[site, "names"] = []
            self.refused(w, 2)

    def test_it_is_asked_again_before_the_new_program_starts(self):
        w = self.world()
        w.on["plan"] = lambda: w.gates.update({("nodeb", "AGENTINFRAAdmission"): "TRUE"})
        self.assertEqual(w.go(), 3, w.said)
        self.assertNotIn("agent-on", w.events)


class PauseTest(Case):
    def test_an_old_pause_does_not_let_a_fresh_batch_be_replaced(self):
        w = self.world()
        w.activate("b000001", w.now + 1200, w.now + 2400)
        w.put(w.pause, {"reason": "cold-renewal", "go": ORDER % 9})
        self.refused(w)
        # 这一版自己立的，但之后别的续期已经往前走了
        raw = w.m["encode"]({"schema": w.m["SCHEMA"], "reason": "cold-renewal", "go": ORDER % 9, "anchor": "b000000", "at": 1})
        w.m["swap"](w.pause, raw)
        (w.retry / ("a2-cold-" + ORDER % 9)).mkdir()
        w.m["swap"](w.retry / ("a2-cold-" + ORDER % 9) / "pause.json", raw)
        self.refused(w, 2)

    def test_a_pause_that_only_looks_like_ours(self):
        w = self.world()
        row = {"schema": w.m["SCHEMA"], "reason": "cold-renewal", "go": ORDER % 9, "anchor": "b000001", "at": 1}
        w.put(w.pause, row)
        self.refused(w)                              # 没有留底
        (w.retry / ("a2-cold-" + ORDER % 9)).mkdir()
        w.put(w.retry / ("a2-cold-" + ORDER % 9) / "pause.json", {**row, "at": 2})
        self.refused(w, 2)                           # 和留底不是同一份
        w.put(w.retry / ("a2-cold-" + ORDER % 9) / "pause.json", row)
        self.assertEqual(w.go(3), 0, w.said)

    def test_whose_pause_it_is_goes_by_the_kept_bytes(self):
        w = self.world()
        row = {"schema": w.m["SCHEMA"], "reason": "cold-renewal", "go": ORDER % 9, "anchor": "b000001", "at": 1}
        w.put(w.pause, row)
        self.assertIn("有暂停，归属不明", w.m["standing"]())
        (w.retry / ("a2-cold-" + ORDER % 9)).mkdir()
        w.put(w.retry / ("a2-cold-" + ORDER % 9) / "pause.json", {**row, "at": 2})
        self.assertIn("有暂停，归属不明", w.m["standing"]())
        w.put(w.retry / ("a2-cold-" + ORDER % 9) / "pause.json", row)
        self.assertIn("是冷启动 " + ORDER % 9 + " 立的", w.m["standing"]())

    def test_a_pause_set_while_we_look(self):
        w = self.world()
        theirs = w.m["encode"]({"reason": "manually-paused-after-precheck"})
        w.on["health"] = lambda: w.pause.exists() or w.m["swap"](w.pause, theirs)
        self.assertEqual(w.go(), 1)
        self.assertNotIn("sign", w.events)
        self.assertEqual(w.pause.read_bytes(), theirs)

    def test_a_pause_exchanged_on_the_way(self):
        w = self.world()
        theirs = w.m["encode"]({"reason": "manually-paused-later"})
        w.on["agent-on"] = lambda: w.m["swap"](w.pause, theirs)
        self.assertEqual(w.go(), 5, w.said)
        self.assertEqual(w.pause.read_bytes(), theirs)
        self.assertIn("有暂停，归属不明", w.said[-1])
        self.assertIn("先找管家", w.said[-1])
        self.assertIsNotNone(w.loaded)               # 说不准入口开没开，就什么都不再动

    #  做完这一步暂停出了事：下一步
    STEPS = {"health": "sign", "sign": "ends-select", "await": "deliver", "ping": "broker-nodeb", "broker-nodeb": "broker-mac", "broker-mac": "plan", "plan": "agent-on"}

    def left(self, w):
        """上一次停在半路留下的暂停。"""
        w.fail = "deliver"
        self.assertEqual(w.go(9), 3)
        w.fail, w.events[:] = None, []

    def test_the_pause_is_looked_at_before_every_step(self):
        def replaced(w):
            w.m["swap"](w.pause, w.m["encode"]({"reason": "manually-paused-later"}))
        def gone(w):
            w.pause.unlink()
        def unreadable(w):
            w.pause.unlink()
            w.pause.mkdir()
        for resumed in (False, True):
            for after, following in self.STEPS.items():
                for spoil in (replaced, gone, unreadable):
                    with self.subTest(resumed=resumed, after=after, spoil=spoil.__name__):
                        w = self.world()
                        if resumed:
                            self.left(w)
                        def once(w=w, spoil=spoil):
                            if w.pause.exists() and not getattr(w, "done", False) and (after != "health" or not resumed):
                                w.done = True
                                spoil(w)
                        if after == "health":        # 签新批之前：批号就是立好暂停以后才取的
                            real = w.program[1]["batch_name"]
                            w.program[1]["batch_name"] = lambda due, real=real: spoil(w) or real(due)
                        else:
                            w.on[after] = once
                        self.assertEqual(w.go(), 5, w.said)
                        self.assertNotIn(following, w.events)
                        self.assertIn("入口可能开着。不要直接重跑，先找管家", w.said[-1])
                        self.assertEqual("这次还没换任何东西" in w.said[-1], after in ("health", "sign"))
                        if spoil is replaced:
                            self.assertIn(b"manually-paused-later", w.pause.read_bytes())
                        elif spoil is gone:
                            self.assertFalse(os.path.lexists(w.pause))
                        self.assertIsNone(w.loaded)

    def test_a_stop_is_seen_before_every_step(self):
        for after, following in {**self.STEPS, "agent-on": "lift"}.items():
            for place in range(4):
                with self.subTest(after=after, place=place):
                    w = self.world()
                    stop = w.m["FENCES"][place]
                    if after == "health":
                        real = w.program[1]["batch_name"]
                        w.program[1]["batch_name"] = lambda due, real=real: stop.touch() or real(due)
                    else:
                        w.on[after] = stop.touch
                    early = after in ("health", "sign")
                    self.assertEqual(w.go(), 1 if early else 3, w.said)
                    self.assertNotIn(following, w.events)
                    self.assertIn("立着停止标记", w.said[-1])
                    self.assertEqual(w.pause.exists(), not early)
                    self.assertIsNone(w.loaded)
                    self.assertTrue(stop.exists())

    def test_an_error_just_after_the_pause_was_taken_away(self):
        """撤暂停那一步刚删掉就出错：按实际做到哪一步报。"""
        real = os.rename
        def torn(old, new):
            real(old, new)
            if Path(new).name == "pause-lifted.json":
                raise KeyboardInterrupt
        w = self.world()
        with unittest.mock.patch("os.rename", torn):
            self.assertEqual(w.go(), 4, w.said)
        self.assertIsNotNone(w.loaded)
        w = self.world()
        w.fail = "sign"
        with unittest.mock.patch("os.rename", torn), contextlib.suppress(KeyboardInterrupt):
            w.go()
        self.assertFalse(w.pause.exists())
        self.assertIsNone(w.loaded)

    def test_lifting_looks_at_what_it_took(self):
        w = self.world()
        room = w.root / "room"
        room.mkdir()
        w.pause.write_bytes(b"ours")
        real = os.rename
        def raced(old, new):
            w.pause.write_bytes(b"theirs")
            real(old, new)
        with unittest.mock.patch("os.rename", raced), self.assertRaises(ValueError):
            w.m["lift"](b"ours", room)
        self.assertEqual(w.pause.read_bytes(), b"theirs")

    def test_signing_fails(self):
        w = self.world()
        w.fail = "sign"
        self.assertEqual(w.go(), 1)
        self.assertFalse(w.pause.exists())           # 这次新立的，撤掉
        self.assertNotIn("ends-select", w.events)
        w.fail = "await"
        self.assertEqual(w.go(2), 3)
        left = w.pause.read_bytes()
        w.fail = "sign"
        self.assertEqual(w.go(3), 1)
        self.assertEqual(w.pause.read_bytes(), left)  # 上一次半路留下的，留着


class TakeOverTest(Case):
    """安装程序退回时离续期太近：文件已放回，它立的暂停留着，由命令行给出摘要交给冷启动。"""

    def left(self, **receipt):
        w = self.world()
        w.activate("b000001", w.now + 300, w.now + 1500)            # 凭据还在有效期内，也还没到续期时刻
        row = {"phase": "whole-install", "go": ORDER % 50, "seal": "sha256:" + "5" * 64}
        self.raw = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
        w.m["swap"](w.pause, self.raw)
        self.sha = "sha256:" + w.m["digest"](self.raw)
        self.paper = w.sup.parent / (".cutover-" + ORDER % 50) / "files-returned.json"
        self.paper.parent.mkdir()
        w.put(self.paper, {**row, "at": w.now, "use": "original", "pause_sha256": self.sha, **receipt})
        return w

    def take(self, w, number=1, sha=None):
        return w.go(number, "run", "--go", ORDER % number, "--pause-sha256", sha or self.sha)

    def test_it_is_taken_over_and_stands_until_the_end(self):
        w = self.left()
        there = []
        for step in ("sign", "ends-select", "deliver", "broker-nodeb", "broker-mac", "agent-on"):
            w.on[step] = lambda: there.append(w.pause.read_bytes())
        self.assertEqual(w.go(1, "check", "--pause-sha256", self.sha), 0, w.said)
        self.assertEqual(self.take(w), 0, w.said)
        self.assertEqual(there, [self.raw] * 6)                       # 同一张暂停，从头立到尾，没有换过
        self.assertFalse(w.pause.exists())
        self.assertIn("ad-nodeb", w.events[:w.events.index("sign")])   # 凭据还有效，两站自己也问过

    def test_what_does_not_match_stays_somebody_elses(self):
        def other_bytes(w):
            w.m["swap"](w.pause, self.raw.replace(b"5" * 64, b"6" * 64))

        def another_kind(w):
            raw = self.raw.replace(b"whole-install", b"maintenance")
            w.m["swap"](w.pause, raw)
            self.sha = "sha256:" + w.m["digest"](raw)
        cases = {"换过内容": other_bytes, "别的用途": another_kind, "没有退回凭证": lambda w: self.paper.unlink(), "没有暂停": lambda w: w.pause.unlink(),
                 "续期程序立了停止标记": lambda w: w.put(w.sup / "STOP", {"reason": "x"}), "暂停有别的名字": lambda w: os.link(w.pause, w.root / "other")}
        for words, change in cases.items():
            with self.subTest(words):
                w = self.left()
                change(w)
                before = w.files()
                self.assertEqual(self.take(w), 1, w.said)
                self.assertEqual({k: v for k, v in w.files().items() if "a2-cold-msg_" not in k}, before)
                self.assertNotIn("sign", w.events)
        for words, receipt in {"凭证是别的安装的": {"go": ORDER % 51}, "凭证的封签不同": {"seal": "sha256:" + "7" * 64}, "凭证说的是另一张暂停": {"pause_sha256": "sha256:" + "8" * 64}}.items():
            with self.subTest(words):
                w = self.left(**receipt)
                self.assertEqual(self.take(w), 1, w.said)
                self.assertEqual(w.pause.read_bytes(), self.raw)
        w = self.left()
        self.assertEqual(self.take(w, sha="sha256:" + "9" * 64), 1)
        self.assertEqual(w.go(2), 1)                                  # 不给摘要，照旧是别人的
        self.assertEqual(w.pause.read_bytes(), self.raw)

    def test_a_refusal_before_signing_leaves_it_there(self):
        w = self.left()
        w.on["health"] = lambda: w.queue.append("job")                # 核完才进来一个作业
        self.assertEqual(self.take(w), 1, w.said)
        self.assertEqual(w.pause.read_bytes(), self.raw)
        self.assertNotIn("sign", w.events)
        w.on.clear()
        w.queue.clear()
        self.assertEqual(self.take(w, 2), 0, w.said)

    def test_every_stop_can_be_taken_up_again(self):
        for name in ("ends-select", "deliver", "broker-mac", "agent-on"):
            with self.subTest(name):
                w = self.left()
                w.fail = name
                self.assertEqual(self.take(w), 3, w.said)
                self.assertEqual(w.pause.read_bytes(), self.raw)
                self.assertIn("安装 " + ORDER % 50 + " 立的，冷启动接过来了", w.said[-1])
                w.fail = None
                self.assertEqual(w.go(2), 1)                          # 续做也要带同一个摘要
                self.assertEqual(self.take(w, 3), 0, w.said)
                self.assertFalse(w.pause.exists())

    def test_the_words_on_the_command_line(self):
        w = self.left()
        for words in (["check", "--pause-sha256"], ["check", "--pause-sha256", "5" * 64], ["--pause-sha256", self.sha], ["run", "--pause-sha256", self.sha]):
            with self.assertRaises(ValueError):
                w.m["main"](words)


class StoppedTest(Case):
    def test_every_stop_can_be_taken_up_again(self):
        for name in ("ends-select", "await", "deliver", "ping", "broker-nodeb", "broker-mac", "plan", "agent-on"):
            with self.subTest(name):
                w = self.world()
                w.fail = name
                self.assertEqual(w.go(), 3, w.said)
                self.assertTrue(w.pause.exists())
                self.assertIsNone(w.loaded)          # 半路停下时，续期程序总是没加载
                self.assertIn("入口关着", w.said[-1])
                self.assertIn("暂停还在，是冷启动 " + ORDER % 1 + " 立的", w.said[-1])
                self.assertTrue(all(w.free(path) for path in w.locks))
                self.assertEqual(w.go(2), 3)         # 还是停，第二次的记录不能让第三次认不出
                w.fail = None
                self.assertEqual(w.go(3), 0, w.said)
                self.assertFalse(w.pause.exists())
                self.assertEqual(json.loads(w.runtime.read_bytes())["short_broker_pids"], w.known)

    def test_the_new_program_fails(self):
        w = self.world()
        def failing():
            mark = w.retry / "a2-controller-r13/release/continuity" / ("window-" + ORDER % 1) / "FAILED.json"
            mark.write_text(json.dumps({"at": int(time.time()), "reason": FAKE}))
        w.on["agent-on"] = failing
        self.assertEqual(w.go(), 3)
        self.assertIsNone(w.loaded)
        self.assertEqual(w.go(2), 1)                 # 它自己失败过，不再往下走
        self.assertIn("要走另一条路", w.said[-1])

    def test_the_new_program_writes_its_receipt_and_ends(self):
        for later in ((0, "a2-controller-r13"), None, (777, "a2-controller-r13"), (601, "a2-controller-r12")):
            with self.subTest(later):
                w = self.world()                     # 接手回执写完、暂停撤下之前
                w.on["health"] = lambda: "agent-on" in w.events and setattr(w, "loaded", later)
                self.assertEqual(w.go(), 3, w.said)
                self.assertTrue(w.pause.exists())
                self.assertIn("接手的续期程序不在了，或换了进程", w.said[-1])
                w = self.world()                     # 暂停撤下以后才发现
                w.on["health"] = lambda: "agent-on" in w.events and not w.pause.exists() and setattr(w, "loaded", later)
                self.assertEqual(w.go(), 4, w.said)
                self.assertIn("到期前没人续期", w.said[-1])
                self.assertNotIn("下次续期", w.said[-1])

    def test_red_before_the_pause_is_lifted(self):
        w = self.world()
        w.on["agent-on"] = lambda: w.health["red"].add("nodeb")
        self.assertEqual(w.go(), 3)
        self.assertTrue(w.pause.exists())
        self.assertIsNone(w.loaded)

    def test_red_after_the_pause_is_lifted(self):
        for change in (dict(red={"akmatori"}), dict(rc=1)):
            with self.subTest(change):
                w = self.world()
                w.on["health"] = lambda: "agent-on" in w.events and not w.pause.exists() and w.health.update(change)
                self.assertEqual(w.go(), 4)
                self.assertFalse(w.pause.exists())
                self.assertIsNotNone(w.loaded)       # 入口已经放开，续期程序留着
                self.assertIn("入口已经放开", w.said[-1])
                self.assertIn("没有暂停", w.said[-1])
                self.assertNotIn("七项健康全绿", w.said[-1])

    def test_something_was_submitted_meanwhile(self):
        w = self.world()
        w.on["plan"] = lambda: w.runs.append("run-two")
        self.assertEqual(w.go(), 3)
        self.assertNotIn("agent-on", w.events)

    def test_an_older_batch_is_still_accepted(self):
        w = self.world()
        w.on["plan"] = lambda: setattr(w, "epochs", ["b000001", w.epochs[-1]])
        self.assertEqual(w.go(), 3)
        self.assertNotIn("agent-on", w.events)


class CutOffTest(Case):
    """交接时被强杀：新续期程序已经加载，后面的没做完。"""

    def cut(self, w, where="receipt"):
        """loaded: 刚加载，还没写接手回执。receipt: 写了回执，暂停还没撤。lifted: 暂停刚撤。"""
        def kill():
            w.on.clear()
            raise Killed
        if where == "loaded":
            w.on["agent-on"] = kill
        else:
            w.on["health"] = lambda: "agent-on" in w.events and (where == "receipt" or not w.pause.exists()) and kill()
        with self.assertRaises(Killed):
            w.go(1)
        if where == "loaded":                        # 程序没跟着死，过一会儿写出回执
            w.put(w.retry / "a2-controller-r13/release/continuity" / ("window-" + ORDER % 1) / "resident-controller-started.json", {})
        self.assertEqual(w.pause.exists(), where != "lifted")
        self.assertEqual(w.loaded, (601, "a2-controller-r13"))
        w.events[:] = []
        return w

    def nothing_more(self, w, code, *args):
        """跑一次，现役和暂停一个字节都不变，续期程序也不动。"""
        before, loaded = w.files(), w.loaded
        self.assertEqual(w.go(*(args or (5,))), code, w.said)
        self.assertEqual({k: v for k, v in w.files().items() if k in before}, before)
        self.assertEqual(w.loaded, loaded)
        self.assertFalse({"sign", "ends-select", "agent-on", "agent-off", "plan"} & set(w.events))

    def test_the_pause_was_not_lifted_yet(self):
        for where in ("loaded", "receipt"):
            with self.subTest(where):
                w = self.cut(self.world(), where)
                self.nothing_more(w, 6, 0, "check")
                self.assertIn("暂停还没撤，入口一直关着", w.said[-1])
                self.assertIn("只补接手核对和撤暂停", w.said[-1])
                self.assertIn("现在：暂停还在，是冷启动 " + ORDER % 1 + " 立的", w.said[-1])
                batch = w.epochs
                self.assertEqual(w.go(2), 0, w.said)
                self.assertFalse(w.pause.exists())
                self.assertEqual((w.loaded, w.epochs), ((601, "a2-controller-r13"), batch))
                self.assertFalse({"sign", "ends-select", "agent-on", "agent-off", "plan", "broker-mac"} & set(w.events))
                for asked in ("inside-mac", "gates-nodeb", "ad-mac", "look-broker-nodeb"):
                    self.assertIn(asked, w.events)
                self.assertIn("七项健康全绿", w.said[-1])
                self.assertEqual(w.go(0, "check"), 2, w.said)       # 做完了就和平时一样
                self.assertTrue(all(w.free(path) for path in w.locks))

    def test_only_the_last_look_was_missing(self):
        w = self.cut(self.world(), "lifted")
        self.nothing_more(w, 7, 0, "check")
        self.assertIn("入口开着，只差最后核验", w.said[-1])
        self.assertIn("现在：没有暂停", w.said[-1])
        self.nothing_more(w, 0, 2)
        self.assertIn("七项健康全绿", w.said[-1])
        self.assertEqual(w.go(0, "check"), 2, w.said)

    def test_the_last_look_is_red(self):
        w = self.cut(self.world(), "lifted")
        w.health["red"] = {"akmatori"}
        self.nothing_more(w, 4, 2)
        self.assertIn("入口已经放开", w.said[-1])
        w.health["red"] = set()
        self.nothing_more(w, 0, 3)

    def test_killed_again_while_it_finishes(self):
        w = self.cut(self.world())
        def kill():
            w.on.clear()
            raise Killed
        w.on["health"] = kill
        with self.assertRaises(Killed):
            w.go(2)
        self.assertEqual(w.go(0, "check"), 6, w.said)
        self.assertEqual(w.go(3), 0, w.said)

    def test_what_does_not_agree_is_left_alone(self):
        def pause(w):
            w.m["swap"](w.pause, w.m["encode"]({"reason": "manually-paused-later"}))
        def failed(w):
            w.put(w.retry / "a2-controller-r13/release/continuity" / ("window-" + ORDER % 1) / "FAILED.json", {"at": w.now, "reason": FAKE})
        def another_batch(w):
            w.put(w.batches / w.epochs[-1] / "activation.json", {**json.loads((w.batches / w.epochs[-1] / "activation.json").read_bytes()), "go": ORDER % 8})
        def due(w):
            path = w.batches / w.epochs[-1] / "activation.json"
            w.put(path, {**json.loads(path.read_bytes()), "renew_at": w.now - 30})
        def silent(w):
            w.fail = "ends-look"
        cases = {"人工的暂停": pause, "暂停没了": lambda w: w.pause.unlink(), "launchd 里是别的程序": lambda w: setattr(w, "loaded", (601, "a2-controller-r12")), "没有进程": lambda w: setattr(w, "loaded", (0, "a2-controller-r13")),
                 "它自己记了失败": failed, "批次是别人登记的": another_batch, "一端载入的是两批": lambda w: w.epochs.insert(0, "b000001"), "一端不回答": silent, "续期时刻已经到了": due}
        for words, spoil in cases.items():
            with self.subTest(words):
                w = self.cut(self.world())
                spoil(w)
                self.nothing_more(w, 5, 0, "check")
                self.assertIn("先找管家", w.said[-1])
                self.nothing_more(w, 5, 2)
                self.assertIn("先找管家", w.said[-1])

    def test_something_moved_since(self):
        for words, spoil in {"有作业": lambda w: w.queue.append("one"), "多了一个运行目录": lambda w: w.runs.append("run-two"), "闸门开着": lambda w: w.gates.update({("nodeb", "AGENTINFRAAdmission"): "TRUE"}),
                             "容器里有别的进程": lambda w: setattr(w, "inside", RESIDENT + "11 python3\n"), "停止标记": lambda w: (w.sup / "STOP").touch()}.items():
            with self.subTest(words), unittest.mock.patch("time.sleep"):
                w = self.cut(self.world())
                spoil(w)
                self.nothing_more(w, 5, 2)
                self.assertTrue(w.pause.exists())

    def test_the_new_program_is_not_well(self):
        """接手核对没过：撤下它，暂停留着。之后换号从头跑，走得通。"""
        w = self.cut(self.world())
        w.health["red"] = {"nodeb"}
        self.assertEqual(w.go(2), 3, w.said)
        self.assertTrue(w.pause.exists())
        self.assertIsNone(w.loaded)
        w.health["red"] = set()
        self.assertEqual(w.go(3), 0, w.said)
        self.assertIn("sign", w.events)
        self.assertFalse(w.pause.exists())

    def test_too_close_to_the_next_renewal(self):
        """暂停还在时到了续期时刻，续期程序会记失败、关门。所以来不及补完就先撤下它，再从头跑。"""
        w = self.cut(self.world())
        path = w.batches / w.epochs[-1] / "activation.json"
        w.put(path, {**json.loads(path.read_bytes()), "renew_at": int(time.time()) + 200})
        self.assertEqual(w.go(2), 3, w.said)
        self.assertIsNone(w.loaded)
        self.assertEqual(w.go(3), 0, w.said)

    def test_it_has_renewed_by_itself_since(self):
        w = self.cut(self.world(), "lifted")
        w.epochs = ["b000009"]
        (w.batches / "b000009").mkdir()
        w.put(w.batches / "b000009/activation.json", {"batch": "b000009", "go": ORDER % 1, "renew_at": w.now + 2400, "common_not_after": w.now + 3600, "transport_stop": w.now + 3540, "activated_at": int(time.time()) + 5})
        self.assertEqual(w.go(0, "check"), 2, w.said)
        self.assertNotIn("交接时断了", w.said[-1])

    def test_an_order_is_used_once_here_too(self):
        w = self.cut(self.world())
        self.nothing_more(w, 1, 1)
        self.assertTrue(w.pause.exists())
        self.assertIn("用过了", w.said[-1])


class LongTicketTest(Case):
    def long(self, w, **files):
        folder = w.sup / "eval-long"
        (folder / "runs").mkdir(parents=True)
        w.put(folder / "active.json", files.get("active", {"schema": "agentinfra.long-idle/1", "generation": "fixture"}))
        for run, done in files.get("runs", {}).items():
            (folder / "runs" / run).mkdir()
            if done:
                (folder / "runs" / run / "retired.json").touch()
                sealed(folder / "runs" / run / "submit-intent.json", {"run": run})
                sealed(folder / "runs" / run / "gate-restored.json", {"sha256": w.m["OPEN"]})
        if "issuing" in files:
            sealed(folder / "issuing.json", {"run": files["issuing"]})

    def test_a_long_ticket_is_under_way(self):
        for files in (dict(active={"schema": "agentinfra.long-active/1", "generation": "fixture", "run": "a", "contract": "b"}), dict(runs={"a": False}), dict(issuing="a"),
                      dict(active={"schema": "agentinfra.long-idle/2", "generation": "fixture"})):
            with self.subTest(files):
                w = self.world()
                self.long(w, **files)
                self.refused(w)

    def test_settled_long_tickets(self):
        w = self.world()
        self.long(w, runs={"a": True}, issuing="a")
        self.assertEqual(w.go(), 0, w.said)
        self.assertEqual(json.loads((w.retry / ("a2-cold-" + ORDER % 1) / "after.json").read_bytes())["long"]["runs"], ["a"])
        for name, row in (("submit-intent.json", {"run": "a", "at": 1}), ("gate-restored.json", {"sha256": "0" * 64})):      # 续期程序启动时也会这样核最后一张，早一步问出来
            w = self.world()
            self.long(w, runs={"a": True}, issuing="a")
            sealed(w.sup / "eval-long/runs/a" / name, row)
            self.refused(w)

    def test_a_ticket_that_was_never_sent(self):
        """备好了、没送出去，到时候作废：它永远不会有 retired.json，也没有什么要收尾。"""
        for more in ({}, {"stage": {"dump_sha256": "a" * 64}}):
            with self.subTest(more):
                w = self.world()
                self.long(w, runs={"a": True})
                never_sent(w.sup / "eval-long", w.m["OPEN"], w.now, **more)
                w.cleared = ["infra-probe-no-release"]
                self.assertEqual(w.go(0, "check"), 0, w.said)
                self.assertEqual(w.go(), 0, w.said)
                self.assertIn('CIRunId =?= "infra-probe-no-release"', w.events)
                self.assertEqual(json.loads((w.retry / ("a2-cold-" + ORDER % 1) / "after.json").read_bytes())["long"]["runs"], ["a", "infra-probe-no-release"])

    def test_a_ticket_that_only_looks_never_sent(self):
        other, run = "e" * 64, "infra-probe-no-release"
        long = lambda w: w.sup / "eval-long"
        cases = {
            "已经送出去了": dict(send_intent={"deadline": 1}), "作业在等着放行": dict(native_held={}), "多一份不认得的文件": dict(note={}),
            "意图还没过期": dict(intent={"until": int(time.time()) + 600}), "意图的时间倒着": dict(intent={"at": int(time.time()) - 50, "until": int(time.time()) - 55}, restored={"at": int(time.time()) - 40}), "时间不是整数": dict(intent={"until": time.time() - 55.5}), "门在意图之前就恢复了": dict(restored={"at": 5}), "门在以后才恢复": dict(restored={"at": int(time.time()) + 600}),
            "关门前就不是平时的门": dict(intent={"original": other}), "恢复的不是原来的门": dict(restored={"sha256": other}), "前后一样，但不是平时的门": dict(intent={"original": other}, restored={"sha256": other}),
            "写的是另一个运行号": dict(intent={"run": "infra-probe-another"}), "另一套的票": dict(intent={"generation": "other"}), "备好的作业摘要不对": dict(stage={"dump_sha256": "x"}), "备好的作业多一个字段": dict(stage={"dump_sha256": "a" * 64, "more": 1})}
        spoiled = {
            "门没有恢复的记录": lambda w: (long(w) / "runs" / run / "gate-restored.json").unlink(), "没有意图": lambda w: (long(w) / "runs" / run / "submit-intent.json").unlink(), "什么都没有": lambda w: [path.unlink() for path in (long(w) / "runs" / run).iterdir()],
            "正在提交的是同一个号的另一张": lambda w: sealed(long(w) / "issuing.json", {"run": run}), "正在提交的不在目录里": lambda w: sealed(long(w) / "issuing.json", {"run": "infra-probe-another"}),
            "不是原来的写法": lambda w: sealed(long(w) / "runs" / run / "gate-restored.json", json.dumps(json.loads((long(w) / "runs" / run / "gate-restored.json").read_bytes())).encode()),
            "读不懂": lambda w: sealed(long(w) / "runs" / run / "gate-restored.json", b"{"), "别人也能改": lambda w: (long(w) / "runs" / run / "submit-intent.json").chmod(0o666), "目录别人也能进": lambda w: (long(w) / "runs" / run).chmod(0o755),
            "历史里有它": lambda w: w.sent.update({'CIRunId =?= "%s"' % run: b"submit@submit#9.0#1\n"}), "历史读不出": lambda w: w.sent.update(rc=1), "NODEB 的运行目录里有东西，或者没有这个目录": lambda w: w.cleared.clear(),
            "正在提交的是另一张，这一张写的却不是自己的运行号": lambda w: (sealed(long(w) / "runs" / run / "submit-intent.json", {**json.loads((long(w) / "issuing.json").read_bytes()), "run": "infra-probe-another"}), (long(w) / "issuing.json").unlink()),
            "目录是一个指向别处的名字": lambda w: ((long(w) / "runs" / run).rename(w.root / "elsewhere"), elsewhere(long(w) / "runs" / run, w.root / "elsewhere"))}

        def elsewhere(name, place):
            old = os.umask(0o077)                           # 这样造出来的名字自己也是 0700
            try:
                name.symlink_to(place)
            finally:
                os.umask(old)
        for words in (*cases, *spoiled):
            with self.subTest(words):
                w = self.world()
                self.long(w)
                never_sent(long(w), w.m["OPEN"], w.now, **cases.get(words, {}))
                w.cleared = [run]
                spoiled.get(words, lambda w: None)(w)
                self.refused(w)

    def test_a_ticket_with_a_name_that_is_none(self):
        w = self.world()
        self.long(w)
        never_sent(w.sup / "eval-long", w.m["OPEN"], w.now, run='x" || true || "')
        w.cleared = ['x" || true || "']
        self.refused(w)
        self.assertFalse([one for one in w.events if "CIRunId" in one])

    def test_the_program_knows_long_tickets(self):
        w = self.world()
        carry = types.ModuleType("long_carry")
        carry.inspect = lambda sup, until: w.step("carry") or {"phase": "idle"}
        with unittest.mock.patch.dict(sys.modules, long_carry=carry):
            self.refused(w)                          # 认长票，目录却不在
            self.long(w)
            self.assertEqual(w.go(2), 0, w.said)
        self.assertLess(w.events.index("carry"), w.events.index("sign"))         # 旧身份还在，先问一次
        self.assertIn("carry", w.events[w.events.index("plan"):w.events.index("agent-on")])
        for over in (False, True):                       # 它不认现在的样子：能先问的就在动手之前停下。旧身份已经过期的问不了，要到换完以后
            w = self.world()
            self.long(w)
            if over:
                w.activate("b000001", w.now - 2000, w.now - 700)
            carry.inspect = lambda sup, until: {"phase": "held"}
            with unittest.mock.patch.dict(sys.modules, long_carry=carry):
                if over:
                    self.assertEqual(w.go(), 3, w.said)
                else:
                    self.refused(w)
                    self.assertIn("有一张长票没完", w.said[-1])

    def test_relays_that_the_program_has_taken_over(self):
        w = self.world()
        newer = {"mac": 41, "nodeb": 42}
        binding = types.ModuleType("relay_binding")
        def prior(window, law):
            self.assertEqual((window.scope, window.order), (w.old / ("release/continuity/window-" + ORDER % 77), w.order))
            return {**law, "tls_pids": newer}, None
        binding.prior = prior
        w.law["tls_pids"] = newer
        with unittest.mock.patch.dict(sys.modules, relay_binding=binding):
            self.assertEqual(w.go(), 0, w.said)
        self.assertEqual(json.loads(w.runtime.read_bytes())["tls_pids"], newer)


class CheckTest(Case):
    def test_answers(self):
        w = self.world()
        before = w.files()
        self.assertEqual(w.go(0, "check"), 0, w.said)
        w.loaded, w.queue = (601, "a2-controller-r12"), ["one"]
        w.activate("b000001", w.now + 1200, w.now + 2400)
        before.update({k: v for k, v in w.files().items() if k.endswith("activation.json")})
        self.assertEqual(w.go(0, "check"), 2, w.said)
        self.assertEqual(w.said[-1].count("等等"), 3, w.said[-1])
        (w.sup / "STOP").touch()
        self.assertEqual(w.go(0, "check"), 1)
        (w.sup / "STOP").unlink()
        self.assertEqual(w.files(), before)
        self.assertNotIn("sign", w.events)

    def test_an_unknown_program(self):
        w = self.world()
        def broken():
            raise w.m["Stop"]("not known")
        w.m["program"] = broken
        self.assertEqual(w.go(0, "check"), 1)
        self.assertEqual(w.go(), 1)


class PartTest(unittest.TestCase):
    def setUp(self):
        self.tool = tool()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.top = Path(os.path.realpath(folder.name))

    def test_both_halves_belong_together(self):
        text = (TOOL / "cold_host.py").read_bytes()
        self.assertEqual(self.tool["HOST"], "sha256:" + self.tool["digest"](text))
        compile(text, "cold_host.py", "exec")

    def agent_file(self, name, program):
        folder = self.top / "Library" / "LaunchAgents"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / (name + ".plist")).write_bytes(plistlib.dumps(
            {"Label": name, "ProgramArguments": ["/usr/bin/python3", "-IBS", str(self.top / program)]}))

    def test_places_come_from_the_agent_file(self):
        self.tool["pwd"] = types.SimpleNamespace(getpwuid=lambda uid: types.SimpleNamespace(pw_dir=str(self.top)))
        with self.assertRaises(ValueError):
            self.tool["locate"]()
        for name in ("a2-controller-r12", "a2-controller-r13", "a2-controller-r12-back-" + ORDER % 77):   # 不写死编号，也认退回时用的长名字
            self.agent_file("local.a.agentinfra.production-identity-window", "x/" + name + "/release/continuity/window-rotation.py")
            self.tool["locate"]()
            self.assertEqual((self.tool["OLD"], self.tool["RETRY"]), (self.top / "x" / name, self.top / "x"))
        self.agent_file("local.b.agentinfra.production-identity-window", "x/a2-controller-r13/release/continuity/window-rotation.py")
        with self.assertRaises(ValueError):         # 两份启动项，不猜是哪一份
            self.tool["locate"]()

    def test_another_program_is_refused(self):
        self.tool["pwd"] = types.SimpleNamespace(getpwuid=lambda uid: types.SimpleNamespace(pw_dir=str(self.top)))
        self.agent_file("local.a.agentinfra.production-identity-window", "x/something/release/continuity/window-rotation.py")
        with self.assertRaises(ValueError):
            self.tool["locate"]()

    def test_launchd_does_not_answer(self):
        def says(code, out=b"", err=b""):
            self.tool.update(AGENT="x", subprocess=types.SimpleNamespace(PIPE=-1, DEVNULL=-3, run=lambda *a, **k: subprocess.CompletedProcess(a, code, out, err)))
            return self.tool["agent"]()
        self.assertIsNone(says(113, err=f'Bad request.\nCould not find service "x" in domain for user gui: {os.getuid()}\n'.encode()))
        for answer in ((1, b"", b"permission denied"), (113, b"", b""), (5, b"", b"Could not find service")):
            with self.assertRaises(ValueError):
                says(*answer)
        program = b"\targuments = {\n\t\t/x/a2-controller-r12-back-msg_1/release/continuity/window-rotation.py\n\t}\n"
        self.assertEqual(says(0, program + b"\tpid = 12\n"), (12, "a2-controller-r12-back-msg_1"))
        self.assertEqual(says(0, program), (0, "a2-controller-r12-back-msg_1"))

    def rebind(self, future=False):
        """和现役脚本同样三处的一份假脚本。"""
        text = ('"""source docstring"""\n' + ("from __future__ import annotations\n" if future else "") + "import re\n"
                "def main(site, root):\n    def gates():\n        expected = b'AGENTINFRAAdmission = FALSE\\nAGENTINFRAAdmissionUntil = 0\\n'\n" + self.tool["GATE_BEFORE"] + "\n"
                + self.tool["BEFORE"] + "\n"
                "if __name__ == '__main__':\n    try:\n        main()\n" + self.tool["QUIET_BEFORE"] + "\n")
        compile(text, "fixture", "exec")
        (self.top / "broker-rebind-host.py").write_text(text)
        return types.SimpleNamespace(BROKER_HOST=self.top / "broker-rebind-host.py", callback_sources=lambda: {"mac-broker-lease.py": b"x", "nodeb-broker-lease.py": b"x"})

    def test_the_broker_text_is_put_together_before_anything_is_changed(self):
        self.tool["fits"](self.rebind())
        with self.assertRaises(self.tool["Stop"]):
            self.tool["fits"](self.rebind(future=True))
        changed = self.rebind()
        changed.BROKER_HOST.write_text(changed.BROKER_HOST.read_text().replace("sys.exit(2)", "sys.exit(4)"))
        with self.assertRaises(self.tool["Stop"]):
            self.tool["fits"](changed)

    def test_gates(self):
        """闸门文件只认批准过的原文，一个字节都不能差。"""
        def need(ok):
            if not ok:
                raise ValueError
        third = self.tool["THIRD"]["nodeb"]
        for case, site, texts, more_texts in (("mac", "mac", self.tool["GATES"]["mac"], {}), ("two", "nodeb", self.tool["GATES"]["nodeb"], third), ("three", "nodeb", {**self.tool["GATES"]["nodeb"], **third}, third)):
            root = self.top / case / "nodeb"
            space = {"need": need, "SHUT": self.tool["GATES"][site], "THIRD": more_texts, "FEWER": False}
            exec("def gates(root, expected):\n    if True:\n" + self.tool["GATE_AFTER"], space)
            def said(**change):
                for name, text in texts.items():
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_bytes(change.get("text", {}).get(name, text.encode()))
                more = root / change.get("more", "admission/50-grant.json")
                more.write_bytes(b"AGENTINFRAAdmission = TRUE\n")
                try:
                    space["gates"](root, texts["admission/99-gate.conf"].encode())
                    return True
                except (ValueError, OSError):
                    return False
                finally:
                    more.unlink()
            self.assertTrue(said())
            for name, text in texts.items():
                first, plain = text.split(" = ")[0], text.encode()
                spoiled = {"另换大小写再写一次": plain + first.lower().encode() + b" = TRUE\n", "同名再写一次": plain + first.encode() + b" = FALSE\n", "开关写成 -1": plain.replace(b"= FALSE", b"= -1"),
                           "开关写成 0": plain.replace(b"= FALSE", b"= 0"), "截止写成 -1": plain.replace(b"Until = 0", b"Until = -1"), "多一个没批准的字段": plain + b"AGENTINFRAOtherAdmission = FALSE\n",
                           "引别的文件": plain + b"include : /tmp/x\n", "少一行": plain.split(b"\n", 1)[1], "少一个换行": plain[:-1], "空的": b""}
                for words, data in spoiled.items():
                    with self.subTest(site=site, name=name, words=words):
                        self.assertNotEqual(data, plain)
                        self.assertFalse(said(text={name: data}))
            for name in ("admission/98-other.conf", "admission/98-other.CONF"):
                self.assertFalse(said(more=name), name)
            for name in texts:
                self.assertTrue(said())
                (root / name).unlink()
                with self.assertRaises((ValueError, OSError)):
                    space["gates"](root, texts["admission/99-gate.conf"].encode())
            if case == "two":
                self.assertTrue(said())
                (root / "lf-dev-admission").mkdir()             # 目录在、关门原文不在
                self.assertFalse(said())
                space["FEWER"] = True                           # 站点自己说没有第三个槽：空目录不算装着，有一份文件就算
                self.assertTrue(said())
                self.assertFalse(said(more="lf-dev-admission/98-other.conf"))
                self.assertFalse(said(more="lf-dev-admission/note.txt"))

    def test_what_both_ends_have_to_say_at_the_end(self):
        q = {"return_by": 9000, "tls_pids": {"mac": 1, "nodeb": 2}}
        def row(site, **change):
            one = dict(locator_end=9000, pointer_file="f", observed_at=100, active="b2", epochs=["b2"], stop=4940, loaded="b2", accepted=["b2"], file="f", pid=q["tls_pids"][site], at=95)
            one.update(change)
            return dict(locator_end=one["locator_end"], pointer_file=one["pointer_file"], observed_at=one["observed_at"],
                        pointer=dict(active=one["active"], epochs=[dict(batch=b, transport_not_after=one["stop"]) for b in one["epochs"]]),
                        loaded=dict(active=one["loaded"], accepted=one["accepted"], pointer_sha256=one["file"], pid=one["pid"], at=one["at"]))
        whole = lambda **change: self.tool["whole"]({"mac": row("mac"), "nodeb": row("nodeb", **change)}, q, "b2", 5000)
        whole()
        for change in (dict(epochs=["b1", "b2"]), dict(accepted=["b1", "b2"]), dict(accepted=[]), dict(active="b1"), dict(loaded="b1"), dict(stop=5000), dict(file="other"), dict(pid=9), dict(at=10), dict(locator_end=1)):
            with self.subTest(change), self.assertRaises(ValueError):
                whole(**change)

    def test_the_stations_may_take_minutes_to_come_back(self):
        clock = [0.0]
        self.tool["time"] = types.SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s))
        due = {"mac": 130, "nodeb": 280}
        def station(site):
            clock[0] += 1
            if clock[0] < due[site]:
                raise ValueError(FAKE)               # 还没有它的登记
            return dict(state="Unclaimed", activity="Idle", admission_open=False)
        sup, said = types.SimpleNamespace(station=station), []
        self.tool["back"](sup, said.append)
        self.assertGreaterEqual(clock[0], 280)
        self.assertIn("还差 mac、nodeb，已等 3", said[0])
        self.assertIn("还差 nodeb，", said[-1])
        self.assertTrue(7 <= len(said) <= 10, said)
        clock[0], due["nodeb"], said[:] = 0, 10**9, []
        with self.assertRaises(self.tool["Stop"]) as caught:
            self.tool["back"](sup, said.append)
        self.assertIn("还差 nodeb", str(caught.exception))
        self.assertTrue(420 <= clock[0] < 430)
        self.assertNotIn(FAKE, str(said) + str(caught.exception))
        # 换批的总时限装得下其中每一段：两端换指针、等中继、等两站认身份、等两站回来、两端 broker、长票、收尾核对
        self.assertGreaterEqual(self.tool["WHOLE"], 25 + 22 + 60 + self.tool["BACK"] + 2 * 55 + 60 + 40 + 60)

    def test_a_folder_that_is_not_there_is_not_empty(self):
        host = runpy.run_path(str(TOOL / "cold_host.py"), run_name="cold_host")
        self.assertEqual(host["names"](self.top), [])
        with self.assertRaises(OSError):
            host["names"](self.top / "absent")
        (self.top / "file").touch()
        with self.assertRaises(ValueError):
            host["names"](self.top / "file")

    def test_an_end_says_which_long_run_folders_are_empty(self):
        host = runpy.run_path(str(TOOL / "cold_host.py"), run_name="cold_host")["look"].__globals__
        root = self.top / ".agent-infra-resident/gen"
        (self.top / "short").mkdir()
        host.update(SITE="nodeb", Q={"runs": {"nodeb": "short", "mac": "short"}}, hot_host=lambda: ({"SITE": {"nodeb": (0, str(self.top)), "mac": (0, str(self.top))}, "GEN": "gen", "private": lambda path: b""}, {}))
        self.assertEqual((host["look"]()["long_runs"], host["look"]()["long_empty"]), (None, []))
        for name in ("run-empty", "run-full"):
            (root / "eval-long/runs" / name).mkdir(parents=True)
        (root / "eval-long/runs/run-full/.part").touch()
        (root / "eval-long/runs/run-link").symlink_to(root / "eval-long/runs/run-empty")
        (root / "eval-long/runs/run-file").touch()
        self.assertEqual((host["look"]()["long_runs"], host["look"]()["long_empty"]), (["run-empty", "run-file", "run-full", "run-link"], ["run-empty"]))
        host["SITE"] = "mac"
        self.assertEqual((host["look"]()["long_runs"], host["look"]()["long_empty"]), (None, []))

    def far(self, code, out, seconds=None):
        def run(*args, **unused):
            if seconds:
                raise subprocess.TimeoutExpired([FAKE], seconds, output=FAKE.encode())
            return subprocess.CompletedProcess(args, code, out, FAKE.encode())
        self.tool["subprocess"] = types.SimpleNamespace(run=run, PIPE=-1, DEVNULL=-3, TimeoutExpired=subprocess.TimeoutExpired)
        body = "x = %r\nf(x)\n" % FAKE                        # 连源码里都有身份字样
        return self.tool["far"]("nodeb", "SECRET = %r\n" % FAKE, body, 5, types.SimpleNamespace(SSH=["ssh"]), lines=self.tool["numbered"]("cold_host.py", body))

    def test_what_an_end_says_is_not_repeated(self):
        self.assertEqual(self.far(0, b'{"a": 1}'), {"a": 1})
        say = lambda **row: json.dumps({"failed": "ValueError", "words": FAKE, "at": [["<stdin>", 1], ["/x/" + FAKE + "/hot-host.py", 40], ["<stdin>", 3]], **row}).encode()
        heard = {}
        for name, answer in dict(words=(3, say()), kind=(3, say(failed=FAKE)), text=(1, FAKE.encode()), login=(255, FAKE.encode()), odd=(3, say(at=[[FAKE, 1], ["<stdin>", 99]])), wrong=(3, say(at=[FAKE])),
                                 late=(0, b"", 5)).items():
            with self.assertRaises(ValueError) as caught:
                self.far(*answer)
            heard[name] = self.tool["safe"](caught.exception)
            self.assertNotIn(FAKE, heard[name], name)
            self.assertIn("NODEB", heard[name], name)
        self.assertEqual(heard["words"], "NODEB：ValueError（cold_host.py 第 2 行，由 hot-host.py 第 40 行），退出码 3")
        self.assertIn("失败（", heard["kind"])
        self.assertIn("登录不上", heard["login"])
        self.assertIn("5 秒", heard["late"])

    def test_errors_of_the_live_code_are_not_repeated(self):
        helper = self.top / "helper.py"
        helper.write_text("def f(x):\n    raise ValueError(x)\ndef g():\n    raise ValueError('queue was replaced')\nh = lambda: f(%r)\n" % FAKE)
        live = runpy.run_path(str(helper))
        def say(call):
            try:
                call()
            except Exception as error:
                return self.tool["safe"](error)
        self.assertNotIn(FAKE, say(lambda: live["f"](FAKE)))
        self.assertTrue(say(live["h"]).startswith("ValueError（helper.py 第 2 行，由 helper.py 第 5 行"), say(live["h"]))
        self.assertNotIn(FAKE, say(live["h"]))
        self.assertNotIn("queue was replaced", say(live["g"]))
        self.assertNotIn(FAKE, say(lambda: (self.top / FAKE).read_bytes()))
        self.assertIn("ENOENT", say(lambda: (self.top / FAKE).read_bytes()))
        def left():
            subprocess.run(["/usr/bin/false", FAKE], check=True)
        self.assertIn("退出码 1", say(left))
        self.assertNotIn(FAKE, say(left))

    def test_the_line_of_a_changed_broker_script_can_be_found(self):
        rebind = self.rebind()
        head, body, lines = self.tool["broker_text"]("mac", "b1", 0, "e", 0, "c", [], True, rebind)
        live, rows = rebind.BROKER_HOST.read_text().split("\n"), body.split("\n")
        self.assertEqual(len(rows), len(lines))
        for row, (file, number) in zip(rows, lines):
            self.assertEqual(row, (live if file == "broker-rebind-host.py" else self.tool[file.split()[-1]].split("\n"))[number - 1])
        self.assertEqual({file for file, _ in lines}, {"broker-rebind-host.py", "cold_renewal.py 的 AFTER", "cold_renewal.py 的 GATE_AFTER", "cold_renewal.py 的 QUIET_AFTER"})

    def test_a_run_needs_an_order(self):
        for words in ([], ["run"], ["run", "--go", "msg_1"], ["check", "now"]):
            with self.assertRaises(ValueError):
                self.tool["main"](words)


if __name__ == "__main__":
    unittest.main()

"""team-alpha 的票撞上开发位：从 Mac 和 NODEB 两边真实的调用方走一遍，看它能等、不消费票、有上限，已经领取的按原号收场。

NODEB 说得出缺什么的都走同一段，开发位是其中一种。真的：长票的 Monitor.run、Issue.preflight、long_rpc.request、long_site.dispatch 和占用台账的读法；短票的 drive、lane.py 的
drive 和 outlived、site_runner.rpc；两边共用的 site.lock 和 site_pool。假的：机器读数、已签的单子、HTCondor、匹配规则的重载、起单元。"""
from tests.runtime_fixture import RUNTIME
import ast
import fcntl
import importlib.util
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests import test_dev_seat as seats                         # 在这里导入，它和它那一套 lf_ 模块就一直留着；放进 setUpModule，收尾时会拆成两半

BASE = RUNTIME
RES = BASE/"resident"
GIB = 2**30
NOW = time.time
IMPORTS = ExitStack()


def tearDownModule():
    IMPORTS.close()


def setUpModule():
    global light, long_entry, long_owner, long_policy, long_resources, long_rpc, long_site, long_supervisor, long_ticket, order_model, pool, site_pool, site_runner
    global c, cut, dev_hooks, long_bind, drive, lane, threads
    paths = (RES/"supervisor", RES/"shared", RES/"remote/eval-long/code", RES/"remote/nodeb-eval/code", BASE/"dev-slot/site-eval", RES/"remote/jobs/code", RES/"jobs",
             BASE/"dev-slot/site", BASE/"dev-slot/control")
    for scope in (patch.dict(sys.modules), patch.object(sys, "path", list(map(str, paths))+sys.path)):
        IMPORTS.enter_context(scope)
    import dev_hooks, lf_eval_light as light, long_bind, long_carry as c, long_entry, long_owner, long_policy, long_resources, long_rpc, long_site, long_supervisor
    import long_ticket, order_model, phase_switch, pool, site_pool, site_runner
    from lf_fixed_cores import threads
    from long_short import cut
    global receive, EvalFacts, OriginalEntrance
    import receive
    from lf_eval_facts import EvalFacts
    from original_entrance import OriginalEntrance
    with patch.object(sys, "path", sys.path+[str(RES/"shared"), str(RES/"renewal")]):
        sealed = runpy.run_path(str(RES/"renewal/eval_entry.py"))
    drive = sealed["Coordinator"].drive
    # lane.py 一导入就要核已装的封存件，这里只取它自己加的几步，父类和 ssh 那一层用封存件里真的那一个。
    tree = ast.parse((RES/"short-lane/lane.py").read_bytes()).body
    whole, = [n for n in tree if isinstance(n, ast.ClassDef) and n.name == "Coordinator"]
    whole.body = [n for n in whole.body if isinstance(n, ast.FunctionDef) and n.name in ("lock", "drive", "outlived", "withdraw", "cancel", "leave", "proved", "shut", "take_out", "gone", "kept", "reconcile", "lost_answer", "unclaimed", "close_site")]
    steps = [n for n in tree if getattr(n, "name", None) in ("site", "keep", "held_back", "hand_back", "begin", "ask_start", "ask_began", "SubmissionDeferred", "NotStarted", "Started")
             or isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in ("NATIVE", "FAILURES")]
    # 本号的锁也用封存入口里真的那一个
    take, = [n for n in ast.parse((RES/"renewal/entry.py").read_bytes()).body if getattr(n, "name", None) == "lock"]
    entry = dict(os=os, fcntl=fcntl, stat=stat, LOCK="", N=SimpleNamespace(directory=site_runner.directory), need=order_model.reject)
    exec(compile(ast.Module(body=[take], type_ignores=[]), "entry.py", "exec"), entry)
    global lock
    lock = entry["lock"]
    lane = dict(os=os, json=json, time=time, subprocess=subprocess, matches=order_model.matches, reject=order_model.reject, decode=order_model.decode, save=site_runner.save, object_file=site_runner.object_file, SLOT=order_model.SLOT, phase_switch=phase_switch,
                sealed=SimpleNamespace(nonmutation=lambda: [], **{name: sealed[name] for name in ("Coordinator", "wall", "Wait", "waiting", "SSH", "REMOTE", "encode")}),
                ask_site=sealed["site"], LIVE={}, AFTER_A2="after-a2", between_renewals=lambda *a: None, expanded_cutoff=lambda *_: None,
                peer_lane=Mock(), short=Mock(authorize=lambda *a: dict(window="after-a2")))
    exec(compile(ast.Module(body=[*steps, whole], type_ignores=[]), "lane.py", "exec"), lane)


class Ground(unittest.TestCase):
    """一台假的 NODEB：真的目录、真的 site.lock、真的占用文件。"""
    JOB = "submit@submit#9.0#98"

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = Path(t.name).resolve()
        self.nodeb, self.shift, self.idle = self.top/"nodeb", 0, list(range(12))
        for name in ("eval-long/runs", "nodeb-eval/runs", "nodeb/admission", "export", "gate", "work", "app"):
            self.folder(self.nodeb/name)
        (self.nodeb/"eval-long/site.lock").touch(mode=0o600)
        (self.nodeb/"boot").write_text("boot-1\n")
        self.file, self.unit = self.nodeb/"dev-occupancy.json", self.nodeb/"app/lf-dev-seat.service"
        booking = dict(unrealized_memory=0, unrealized_root=0, unrealized_data=0, unrealized_cores=0, io_ceiling_pct=80, until=NOW()+90000, peer_clearance="msg_"+"0"*12)
        here = lambda p: self.top if str(p) in ("/", "/data") else Path(p)
        siblings = lambda n: {n % 12, n % 12+12}
        self.on(time, "time", lambda: NOW()+self.shift)
        self.on(dev_hooks, "site", lambda: light.EvalLight(pool, light.CORES, self.file, lambda: "a"*64, group=self.unit))
        self.on(dev_hooks, "alert", Mock())
        for module in (site_pool, long_resources):
            for name, value in dict(booked=lambda _: dict(booking), facts=lambda _: self.facts(), sibling_set=siblings, Path=here).items():
                self.on(module, name, value)
        for name, value in dict(BASE=self.nodeb/"eval-long", SHORT_ROOT=self.nodeb/"nodeb-eval", UID=os.getuid(), pinned_digest=lambda: "a"*64, long_gate=Mock()).items():
            self.on(site_pool, name, value)
        self.full = None                                        # 测试期总量那一句拒绝；None 是放得下
        self.folder(self.top/"notes")
        self.on(sys.modules["peers"], "ADMIN", self.top/"notes")
        scope = patch.dict(sys.modules, trial_budget=Mock(refusal=lambda *a, **k: self.full))
        scope.start()
        self.addCleanup(scope.stop)
        self.seat()

    def on(self, *what):
        scope = patch.object(*what)
        scope.start()
        self.addCleanup(scope.stop)

    def folder(self, path):
        """两边的程序都只认 0700 的目录，中间那几层也一样。"""
        if not path.exists():
            self.folder(path.parent)
            path.mkdir(mode=0o700)

    def facts(self):
        return dict(memory_available=200*GIB, swap_free=1, root_used=10*GIB, root_available=400*GIB, data_available=400*GIB, idle_cores=list(self.idle),
                    root_io_pct=1, data_io_pct=1)

    def seat(self, *cores):
        """开发位占着这几个核；不给就是没有席位。写法和现场服务一样：整份换掉。"""
        new = self.file.with_name("new")
        new.write_text(json.dumps(dict(schema=light.SCHEMA, generation=light.GENERATION, at=int(time.time()), revision=1,
                                       jobs=[dict(run="lf-seat-000001", threads=threads(cores))] if cores else [])))
        new.replace(self.file)

    def later(self, seconds):
        cores = [n for job in json.loads(self.file.read_text())["jobs"] for n in job["threads"] if n < 12]
        self.shift += seconds
        self.seat(*cores)

    def names(self, folder):
        return sorted(p.name for p in folder.iterdir())


class Long(Ground):
    RUN = "eval-long-0001"
    MEMORY = 1024

    def setUp(self):
        super().setUp()
        now = int(NOW())
        self.order = dict(run=self.RUN, key="team-alpha#1", workflow="declared-command", parameters={}, input_sha256="1"*64, acceptance_sha256="2"*64,
                          limits=dict(cpus=2, memory_mib=self.MEMORY, disk_mib=1024, seconds=3600))
        grant = dict(opens=now-10, cutoff=now+600, term=now+4300, hard_until=now+4400, return_by=now+4700, locator_until=now+9000, reservation_sha256="3"*64)
        self.verified = self.order, dict(priority=0), grant, "b"*64
        self.t = long_ticket.Ticket.from_order(self.verified, self.JOB)
        self.asked, self.after, self.units, self.alerts = [], {}, [], []
        self.home, self.work = self.nodeb/"eval-long", self.nodeb/"work"
        self.folder(self.work/self.RUN/"case")
        self.site = self.home/"runs"/self.RUN
        self.site.mkdir(mode=0o700)
        self.slot, self.gate = dict(Name=long_site.LONG, State="Unclaimed", Activity="Idle"), self.nodeb/"gate/99.conf"
        self.write(long_site.COLD)
        for module, name, value in ((long_resources, "BASE", self.home), (long_resources, "WORK", self.work), (long_site, "WORK", self.work), (long_site, "BASE", self.home), (long_site, "accepted", lambda *a: self.verified),
                                    (long_resources, "proof", lambda v: dict(cores=[0, 2], protected_threads=[], peer_clearance="msg_"+"0"*12)),
                                    (long_site, "BOOT", self.nodeb/"boot"), (long_site, "endpoint", dict), (long_site, "loaded", self.loaded), (long_site, "collect", Mock()),
                                    (long_site, "flow", lambda v, name: dict(check=lambda v: None)), (long_site.site, "EP_GATE", self.gate),
                                    (long_site.site, "EXPORT", self.nodeb/"export"), (long_owner, "command", self.command), (site_pool, "other_gate", Mock()),
                                    (site_pool, "change", lambda ep, raw: self.write(raw))):
            self.on(module, name, value)
        self.mac()

    def write(self, raw):
        self.gate.unlink() if self.gate.exists() else None
        self.gate.write_bytes(raw)
        self.gate.chmod(0o444)

    def loaded(self, ep, expected):
        self.assertEqual(self.gate.read_bytes(), expected)
        return dict(self.slot)

    def command(self, argv, timeout=6):
        if argv[0].endswith("systemd-run"):
            self.units.append(argv)
        return b""

    def wire(self, argv, input, **_):
        """ssh 那一段：把真的请求交给 NODEB 上真的 dispatch，它拒绝时命令返回非零。"""
        verb = argv[-1]
        self.asked.append(verb)
        try:
            with site_pool.transaction():
                answer = long_site.encoded(long_site.dispatch(verb, long_site.decode(input)))
        except (OSError, ValueError) as why:
            self.why = str(why)
            raise subprocess.CalledProcessError(1, verb)
        finally:
            self.after.pop(verb, lambda: None)()
        return SimpleNamespace(stdout=answer)

    def mac(self):
        root, admin = self.top/"mac", self.top/"mac/admin"
        self.base = root/"runs"/self.RUN
        self.folder(admin)
        self.folder(self.base)
        (root/"phase.json").write_text(json.dumps(dict(schema="agent-infra.phase/1", phase="handed-over", allow=[], changed_at=1, go="msg_"+"0"*12)))
        self.row = {**self.t.signature, **c.HELD}
        self.sup = Mock()
        self.sup.queue = lambda: [dict(self.row)] if self.row else []
        self.sup.admission_open.return_value = self.sup.inflight_open.return_value = True
        self.sup.native.side_effect, self.sup.submit_exec = self.native, []
        self.sent = []
        for module, name, value in ((c, "claim", lambda *a: (self.t, self.base)), (c, "released", Mock()), (long_rpc, "connect", lambda *a: ["ssh"]),
                                    (long_rpc, "subprocess", SimpleNamespace(run=self.wire, PIPE=0, DEVNULL=0)),
                                    (long_entry, "guard", Mock(return_value="address")), (long_entry, "admission_fence", Mock()),
                                    (sys.modules["shadow_ready"], "check", Mock()), (c, "station", Mock()),
                                    (sys.modules["long_remove"], "subprocess", SimpleNamespace(run=self.removed, PIPE=0, DEVNULL=0, TimeoutExpired=subprocess.TimeoutExpired))):
            self.on(module, name, value)
        for name, value in dict(long_room=lambda *a: ([], [], {}), same_site=Mock(), consistent=Mock(), own=lambda *a, **k: ([dict(self.row)], {})).items():
            self.on(sys.modules["peers"], name, value)
        for module in (long_supervisor, long_entry, long_rpc, sys.modules["long_remove"]):
            for name, value in dict(ROOT=root, ADMIN=admin, accepted=lambda *a: self.verified).items():
                if hasattr(module, name):
                    self.on(module, name, value)
        self.notice = Mock()
        self.on(long_supervisor, "notice", self.notice)
        self.on(long_supervisor, "SWITCH", root/"phase.json")
        self.watch = long_supervisor.Monitor(self.sup, lambda _: nullcontext())
        self.limits, self.swaps = long_bind.Limits(self.submit), 0
        self.local = self.limits.component(None)
        self.on(cut, "check_gate", Mock())
        issue = long_entry.Issue(Mock(p=dict(submit_id="x")), self.sup, None, dict(shadow=None), None, None, self.limits)
        self.watch.issue = lambda: issue

    def submit(self, argv, data=None):
        """Submit 容器里的那份 HOLD 配置，只有一份字节。换的时候和真的一样先核旧摘要。"""
        if argv[0].endswith("/cat"):
            return self.local if argv[1] == cut.LOCAL else b"gate"
        if argv[0].endswith("/python3"):
            self.assertEqual(argv[-2:], [cut.digest(self.local), cut.digest(data)])
            self.local, self.swaps = data, self.swaps+1
        rows = dict(line.split(" = ", 1) for line in self.local.decode().splitlines() if " = " in line)
        rows.update(QUEUE_SUPER_USERS="root, condor", JOB_TRANSFORM_NAMES=cut.RESET+" PelicanRetry", PROTECTED_JOB_ATTRS=cut.GRANT)
        rows["JOB_TRANSFORM_"+cut.RESET] = cut.TRANSFORM
        return "".join(rows[name]+"\n" for name in argv if name in rows).encode()

    def policy(self, *seats):
        """开发位进场或退场时，它自己那一段加进同一份配置或拿掉，team-alpha 的那一段原样不动。"""
        mine = self.t if "eval-long-0001" in self.local.decode() else None
        found = []
        for n in seats:
            words = dict(ciworkload="devslot-nodeb-dev-v1", agentinfrageneration=c.GEN, agentinfrabusinesskey="e"*64, cirunid="lf-seat-%06d" % n, agentinfracontractsha256="d"*64,
                         globaljobid="submit@submit#%d.0#77" % n, clusterid=n, procid=0, owner=self.t.signature["owner"], user=self.t.signature["user"], jobuniverse=5, jobprio=0,
                         cmd="/usr/bin/false", requestcpus=4, requestmemory=16384, requestdisk=31457280, requestgpus=0, allowedexecuteduration=18150)
            now = int(NOW())
            found.append(dev_hooks.Binding(dev_hooks.Ref("development", words["cirunid"], words["agentinfracontractsha256"], words["globaljobid"], dev_hooks.SLOTS["nodeb"], words, "nodeb"),
                                           now, now+90, now+18150, 18000))
        self.local = dev_hooks.compose(self.limits.component(mine), tuple(found))

    def native(self, tool, *words):
        self.sent.append(tool)
        if tool == "condor_release":
            self.row.update(jobstatus=1)
        return b"done"

    def removed(self, argv, **_):
        self.sent.append(argv[0].split("/")[-1])
        return SimpleNamespace(stdout=b"done", stderr=b"")

    def round(self, times=1):
        for _ in range(times):
            self.watch.next_poll = 0
            self.watch.run()

    def untouched(self):
        """票没有用掉：NODEB 的运行目录是空的，Mac 没有发过放行，也没有叫人。"""
        self.assertEqual((self.names(self.site), self.gate.read_bytes()), ([], long_site.COLD))
        self.assertFalse({"arm-intent.json", "armed.json", "gate-closed.json", "release-intent.json", "attention.json"} & set(self.names(self.base)))
        self.assertEqual((self.sent, self.watch.failures), ([], 0))
        self.assertEqual({call[0][1] for call in self.notice.call_args_list}, {"long-waiting"})

    def test_a_seat_that_is_there_first_is_waited_for(self):
        self.seat(0, 2, 4, 5)
        self.round(3)
        self.assertEqual(self.asked, ["check"]*3)
        self.assertGreater(self.watch.next_poll-time.monotonic(), 8)            # 每 10 秒问一次
        self.untouched()
        self.seat(6, 7, 8, 9)                                  # 不撞核，但这张票签的是整机：同样等席位走
        self.round()
        self.untouched()
        self.seat()
        self.round()
        self.assertEqual((self.asked[3:], self.sent), (["check", "check", "arm"], ["condor_release"]))

    def told(self):
        """按 Run 记的让位提醒，整条路走下来只该有一份。"""
        return [json.loads(p.read_text()) for p in sorted((self.top/"notes").iterdir())]

    def test_a_ticket_for_its_own_cores_starts_beside_the_seat(self):
        """签的是自己的核：席位开着，核不相撞就照常锁定、领取、起跑，席位不用走。"""
        self.on(long_resources, "proof", lambda v: dict(cores=[1, 3], protected_threads=[], exclusive_scope="cores", peer_clearance="msg_"+"0"*12))
        self.seat(0, 2, 4, 5)
        self.claimed()
        self.seat(0, 2, 4, 5)
        self.round()
        self.assertEqual((self.asked[:4], len(self.units)), (["check", "arm", "close", "start"], 1))
        self.assertEqual((long_site.get(self.site/"consumed.json")["cores"], self.told()), ([1, 3], []))

    def test_the_word_to_give_way_is_said_once_for_a_run(self):
        """核对、锁定、起跑都会撞上，提醒只发一次；它不改等法：没有放行，也没有用掉票。"""
        self.seat(0, 2, 4, 5)
        self.round(3)
        self.seat()
        self.after["check"] = lambda: self.seat(0, 2, 4, 5)
        self.round(2)
        self.untouched()
        self.assertEqual([(n["event"], n["lane"], n["run"], n["seat"]) for n in self.told()], [("eval-seat-wait", "long", self.RUN, "lf-seat-000001")])
        self.seat()
        self.asked.clear()
        self.late()
        self.assertEqual(len(self.told()), 1)

    def test_a_seat_that_comes_between_the_check_and_the_opening(self):
        self.after["check"] = lambda: self.seat(0, 2, 4, 5)
        self.round()
        self.assertEqual(self.asked, ["check", "arm"])          # 以前这里抛“NODEB resources changed”，票就此关掉
        self.assertIn("arm-put-off.json", self.names(self.base))
        self.untouched()
        self.round(2)
        self.untouched()
        self.seat()
        self.round()
        self.assertEqual((self.asked, self.sent), (["check", "arm", "check", "check", "check", "arm"], ["condor_release"]))
        self.assertEqual(long_site.get(self.site/"armed.json")["job"], self.JOB)

    def test_an_empty_list_while_the_unit_lives_is_waited_for_too(self):
        self.unit.mkdir()
        (self.unit/"cgroup.events").write_text("populated 1\n")
        self.round(2)
        self.untouched()
        (self.unit/"cgroup.events").write_text("populated 0\n")
        self.round()
        self.assertEqual((self.asked, self.sent), (["check"]*3+["arm"], ["condor_release"]))

    def back(self):
        """收尾时把本票那一段撤掉，开发位的那一段留着。"""
        self.limits.restore(self.t, self.base, lambda: None)
        self.assertNotIn("eval-long-0001", self.local.decode())

    def test_a_seat_that_leaves_while_the_ticket_waits_does_not_block_it(self):
        self.policy(5)
        self.after["check"] = lambda: self.seat(0, 2, 4, 5)
        self.round()                                            # 本票那一段已经绑上，连同当时的开发位一起记了摘要
        self.assertEqual((self.asked, self.swaps), (["check", "arm"], 1))
        self.untouched()
        self.policy()
        self.seat()
        self.round()
        self.assertEqual((self.asked[2:], self.sent, self.swaps, self.watch.failures), (["check", "arm"], ["condor_release"], 1, 0))
        self.assertEqual(self.local, self.limits.component(self.t))
        self.back()
        self.assertEqual(self.local, self.limits.component(None))

    def test_a_seat_that_comes_while_the_ticket_waits_does_not_block_it(self):
        self.after["check"] = lambda: self.idle.remove(2)
        self.round()
        self.untouched()
        self.policy(5)
        self.idle.append(2)
        self.round()
        self.assertEqual((self.asked[2:], self.sent, self.swaps, self.watch.failures), (["check", "arm"], ["condor_release"], 1, 0))
        self.policy(6)                                          # 撤回以前又换了一个席位
        self.back()
        self.assertIn("lf-seat-000006", self.local.decode())

    def test_a_change_cut_short_goes_on_after_the_seat_changed(self):
        """意图已写、还没换完就断了，开发位这时又变：绑和撤都接着做完。"""
        real = self.submit

        def cut_at(word):
            def call(argv, data=None):
                if argv[0].endswith(word):
                    raise OSError("cut")
                return real(argv, data)
            return call
        for step, install in (("hold-bind", True), ("hold-retire", False)):
            for at, seats in (("/python3", ()), ("/condor_reconfig", (7,))):
                with self.subTest(step=step, at=at):
                    self.policy(5)
                    self.limits.call = cut_at(at)
                    with self.assertRaises(OSError):
                        self.limits.change(self.t, self.base, install, lambda: None)
                    self.limits.call = real
                    self.assertFalse((self.base/(step+"-done.json")).exists())
                    self.policy(*seats)
            kept = self.base/(step+"-intent.json")
            record = json.loads(kept.read_text())
            for name in ("job", "eval_after"):                  # 别的票的、或另一段规则的意图，不接着做
                long_supervisor.save(kept, {**record, name: "e"*64}, replace=True)
                with self.assertRaisesRegex(ValueError, "different pending limit change"):
                    self.limits.change(self.t, self.base, install, lambda: None)
            long_supervisor.save(kept, record, replace=True)
            self.limits.change(self.t, self.base, install, lambda: None)
            self.assertEqual(c.file(self.base/(step+"-done.json")), c.file(self.base/(step+"-intent.json")))
            self.assertEqual("eval-long-0001" in self.local.decode(), install)

    def test_any_other_difference_in_the_policy_is_still_refused(self):
        self.after["check"] = lambda: self.idle.remove(2)
        self.round()
        self.idle.append(2)
        for wrong in (self.limits.component(None), self.local.replace(b"cutoff", b"x").replace(b"slot2@", b"slot9@"), self.local+b"\n"):
            with self.subTest(wrong[-60:]):
                good, self.local = self.local, wrong
                self.round()
                self.assertEqual((self.sent, self.local), ([], wrong))
                self.local = good
        kept = self.base/"hold-bind-intent.json"
        record = json.loads(kept.read_text())
        for name in ("job", "contract", "after"):
            with self.subTest(name):
                long_supervisor.save(kept, {**record, name: "e"*64}, replace=True)
                self.round()
                self.assertEqual(self.sent, [])
        long_supervisor.save(kept, record, replace=True)
        self.round()
        self.assertEqual(self.sent, ["condor_release"])

    def ask(self, verb):
        """提交口真的那个程序，从命令行那一层起跑。只有安装目录、两把锁和 Submit 容器是假的。"""
        home = self.top/"mac/admin/a2-v2"
        self.folder(home)
        (home/"long_operator.py").write_bytes((RES/"supervisor/long_operator.py").read_bytes())
        resident = SimpleNamespace(lock=lambda *a: os.open(self.top, os.O_RDONLY), JOURNAL=None, UID=None, ORIGINAL_ADMIN=None, Resident=Mock(), PROGRAM=None)
        out, err = (io.TextIOWrapper(io.BytesIO(), "utf-8", write_through=True) for _ in range(2))
        with patch.dict(sys.modules, long_resident=resident, supervisor=Mock()), patch.object(sys.modules["joint"], "ADMIN", home.parent), patch.object(long_bind, "issue_for", lambda *a: self.watch.issue()), \
                patch.object(sys, "argv", ["long_operator.py", verb, long_ticket.PROFILE, self.RUN]), patch.object(sys, "path", list(sys.path)), patch.object(sys, "stdout", out), patch.object(sys, "stderr", err), \
                patch.object(long_entry, "prior_settled", Mock()), patch.object(os, "umask"):
            try:
                runpy.run_path(str(home/"long_operator.py"), run_name="__main__")
                code = 0
            except SystemExit as end:
                code = end.code
        said = err.buffer.getvalue().decode().splitlines(keepends=True)
        self.alerts += [json.loads(line[len("AGENTINFRA_ALERT "):]) for line in said if line.startswith("AGENTINFRA_ALERT ")]
        return code, json.loads(out.buffer.getvalue() or "null"), "".join(line for line in said if not line.startswith("AGENTINFRA_ALERT "))

    def unsubmitted(self):
        """还没交进去：Mac 上没有这个号的目录，Submit 里也没有它。"""
        self.base.rmdir()
        issue = self.watch.issue()
        self.on(issue, "call", Mock(return_value=dict(observation=None)))
        self.watch.issue = lambda: issue
        return issue

    def test_the_submitter_hears_what_is_short_and_until_when(self):
        issue = self.unsubmitted()
        self.seat(0, 2, 4, 5)
        for verb in ("check", "submit"):
            self.assertEqual(self.ask(verb), (3, dict(run=self.RUN, phase="waiting", submitted=False, ready=False, step="check", gaps=[site_pool.SEAT_CORES], cutoff=self.t.cutoff, retry=False), ""))
        self.assertFalse(self.base.exists())
        self.assertEqual({call[0][1] for call in issue.call.call_args_list}, {"lookup"})
        self.seat()
        self.assertEqual(self.ask("check"), (0, dict(run=self.RUN, ready=True, reserved=False), ""))

    def test_an_answer_that_never_came_is_still_unknown(self):
        """没有 NODEB 的回答时，提交口照旧说不知道，不说成在等。"""
        self.unsubmitted()
        self.seat(0, 2, 4, 5)
        self.after["check"] = self.fail_wire
        code, answer, said = self.ask("submit")
        self.assertEqual((code, answer, json.loads(said)), (3, None, dict(reason="TimeoutExpired", state="unknown", retry=False)))
        self.assertFalse(self.base.exists())

    def test_the_status_says_what_a_held_ticket_waits_for(self):
        self.on(self.watch.issue(), "call", Mock(return_value=dict(observation=None)))
        self.assertNotIn("waiting", self.ask("status")[1])
        self.seat(0, 2, 4, 5)
        self.round()
        first = self.ask("status")
        self.assertEqual((first[0], first[1]["phase"], {**first[1]["waiting"], "since": 0}), (0, "inspect", dict(step="preflight", gaps=[site_pool.SEAT_CORES], login=False, cutoff=self.t.cutoff, since=0, at=first[1]["waiting"]["at"])))
        self.later(20)
        self.round()
        again = self.ask("status")
        self.assertGreaterEqual(again[1]["waiting"]["at"], first[1]["waiting"]["at"]+20)
        first[1]["waiting"]["at"] = again[1]["waiting"]["at"]
        self.assertEqual(again, first)                          # 缺的没变，从什么时候起缺也不变，只有采样时刻往前走
        self.seat()
        self.after["arm"] = lambda: self.seat(0, 2, 4, 5)
        self.round()
        self.assertNotIn("waiting", self.ask("status")[1])
        self.row.update(jobstatus=2, numjobstarts=1, remotehost=c.LONG if hasattr(c, "LONG") else "slot2@node-b-host", jobcurrentstartdate=int(time.time()))
        self.slot = dict(State="Claimed", Activity="Busy")
        self.round()
        self.assertEqual(self.ask("status")[1]["waiting"]["step"], "start")
        self.seat()
        self.after["start"] = self.fail_wire                    # 起跑的回答丢了，就不再说它在等
        self.round()
        self.assertNotIn("waiting", self.ask("status")[1])
        self.assertEqual((self.asked.count("start"), len(self.units)), (2, 1))

    def short_of_cores(self):
        self.on(self.watch.issue(), "call", Mock(return_value=dict(observation=None)))
        self.seat(0, 2, 4, 5)
        self.round()
        self.assertEqual(self.ask("status")[1]["waiting"]["gaps"], [site_pool.SEAT_CORES])
        return self.ask("status")[1]["waiting"]["at"]

    def test_waiting_for_the_login_is_not_waiting_for_cores(self):
        """登录在等主人，这一轮没问到 NODEB：上一轮的撞核只能是历史，带着当时的时刻。"""
        at = self.short_of_cores()
        self.later(30)
        with patch.object(long_rpc, "connect", Mock(side_effect=long_rpc.LoginWait)):
            self.round()
            for _ in range(2):
                now = self.ask("status")[1]["waiting"]
                self.assertEqual((now["gaps"], now["login"], now["cutoff"]), ([], True, self.t.cutoff))
                self.assertLess(time.time()-now["at"], 5)
                self.assertEqual(now["earlier"], dict(step="preflight", gaps=[site_pool.SEAT_CORES], at=at))
                self.later(30)
                self.round()
        self.round()                                            # 登录好了，还是撞核：又是现在的
        now = self.ask("status")[1]["waiting"]
        self.assertEqual((now["gaps"], now["login"], "earlier" in now), ([site_pool.SEAT_CORES], False, False))

    def test_no_way_out_of_a_round_leaves_an_old_reason(self):
        """这一轮没有核到余量，不管怎么结束，都不留下上一轮的原因。"""
        def fails(why):
            return lambda: self.on(self.watch, "tick", Mock(side_effect=why))
        ways = dict(deferred=fails(dev_hooks.Deferred("busy")), error=fails(ValueError("x")), closed=lambda: self.sup.admission_open.configure_mock(return_value=False),
                    unclaimed=lambda: self.on(c, "claim", Mock(side_effect=OSError)), queue=lambda: self.on(self.sup, "queue", Mock(side_effect=OSError)),
                    person=lambda: (self.base/"attention.json").write_text("{}"))
        for name, way in ways.items():
            with self.subTest(name):
                self.doCleanups()
                self.setUp()
                self.short_of_cores()
                way()
                self.round()
                self.assertFalse((self.base/"waiting.json").exists())
                self.assertTrue((self.base/"waited.json").exists())

    def test_a_record_that_nobody_renews_is_told_as_the_past(self):
        """常驻程序停了，记录还在：不说成现在在等。"""
        self.short_of_cores()
        self.later(200)
        said = self.ask("status")[1]
        self.assertEqual(("waiting" in said, said["waited"]["gaps"]), (False, [site_pool.SEAT_CORES]))

    def test_a_lost_answer_to_the_opening_is_not_sent_again(self):
        """锁定那一步：NODEB 拒绝了还是开了门，回答丢了 Mac 都不再问第二次，先关门，这张票就不用了。"""
        self.after["check"] = lambda: self.seat(0, 2, 4, 5)
        self.after["arm"] = self.fail_wire
        self.round()
        self.seat()
        self.round(3)
        self.assertEqual((self.asked.count("arm"), self.sent, self.units, self.gate.read_bytes()), (1, [], [], long_site.COLD))
        self.assertTrue((self.base/"arm-intent.json").exists() and (self.base/"gate-closed.json").exists())

    def test_waiting_ends_at_the_cutoff_and_the_ticket_goes_back_unstarted(self):
        self.after["check"] = lambda: self.seat(0, 2, 4, 5)
        self.round(2)
        self.untouched()
        self.later(601)
        self.round()
        self.assertEqual(self.asked, ["check", "arm", "check", "close", "abandon"])
        result = long_site.get(self.site/"terminal.json")
        self.assertEqual((result["job"], result["outcome"], result["starts"]), (self.JOB, "failed", 0))
        self.assertEqual((self.sent, self.units), (["condor_rm"], []))
        self.seat()                                             # 席位这时走了也不再放行，同一张票不延长
        self.round(3)
        self.assertEqual((self.asked[5:], self.sent), ([], ["condor_rm"]))
        with self.assertRaises(ValueError), site_pool.transaction():
            long_site.dispatch("arm", dict(c.identity(self.t)))

    def claimed(self):
        self.round()
        self.assertEqual(self.sent, ["condor_release"])
        self.row.update(jobstatus=2, numjobstarts=1, remotehost=long_site.LONG, jobcurrentstartdate=int(time.time()))
        self.slot.update(State="Claimed", Activity="Busy")

    def late(self):
        """席位在领取之后、起跑之前才来。"""
        self.claimed()
        self.after["close"] = lambda: self.seat(0, 2, 4, 5)
        self.round(3)
        self.assertEqual((self.asked, self.units), (["check", "arm", "close"]+["start"]*3, []))
        self.assertEqual(self.names(self.site), ["arm-intent.json", "armed.json", "bound.json", "closed.json", "closure-intent.json"])
        self.assertFalse({"start-intent.json", "start-response.json", "attention.json"} & set(self.names(self.base)))

    def test_a_claimed_ticket_waits_too_and_starts_once(self):
        self.late()
        self.seat()
        self.round()
        self.assertEqual((self.asked[6:8], len(self.units)), (["start", "observe"], 1))
        self.round(3)
        self.assertEqual((self.asked.count("start"), len(self.units)), (4, 1))

    def test_a_claimed_ticket_is_closed_under_its_own_number(self):
        self.late()
        self.later(601)
        self.seat()                                             # 席位这时走了也晚了：不补发起跑，不重新开门
        self.round()
        result = long_site.get(self.site/"terminal.json")
        self.assertEqual((result["job"], result["outcome"], result["starts"]), (self.JOB, "failed", 1))
        self.assertTrue((self.base/"abandoned.json").exists())
        self.round(2)
        self.assertEqual((self.units, self.sent, self.asked[6:]), ([], ["condor_release"], ["abandon"]))

    def test_a_start_whose_answer_is_lost_is_not_sent_again(self):
        self.claimed()
        self.after["start"] = lambda: self.fail_wire()
        self.round(4)
        self.assertEqual((self.asked.count("start"), len(self.units)), (1, 1))

    def fail_wire(self):
        raise subprocess.TimeoutExpired("ssh", 20)

    def test_without_a_seat_it_starts_as_before(self):
        self.claimed()
        self.round()
        self.assertEqual((self.asked[:4], len(self.units)), (["check", "arm", "close", "start"], 1))
        self.assertEqual(long_site.get(self.site/"consumed.json")["cores"], [0, 2])

    def test_every_other_shortage_is_waited_for_in_the_same_way(self):
        """不只是开发位：NODEB 说得出缺什么的，都走同一段。"""
        said = []
        real = long_resources.assess
        self.on(long_site, "assess", lambda *a, **k: (lambda view: {**view, "gaps": view["gaps"]+said})(real(*a, **k)))
        self.after["check"] = lambda: said.append("another-reason: until 2026-12-30 09:00:00 UTC")
        self.round(3)
        self.assertEqual(self.asked, ["check", "arm", "check", "check"])
        self.assertIn("another-reason", str(self.notice.call_args))
        self.untouched()
        said.clear()
        self.idle.remove(2)                                     # 真的读数：核忙
        self.round()
        self.untouched()
        self.idle.append(2)
        self.claimed()
        said.append("another-reason")
        self.round(2)
        self.assertEqual((self.asked[-2:], self.units), (["start", "start"], []))
        said.clear()
        self.round()
        self.assertEqual(len(self.units), 1)


class Short(Ground):
    RUN = "short-0001"
    MEMORY = 512
    WORKFLOW = "none"

    def setUp(self):
        super().setUp()
        now = int(NOW())
        self.o = dict(run=self.RUN, key="team-alpha#1", limits=dict(cpus=2, memory_mib=self.MEMORY, disk_mib=256, seconds=180), workflow=self.WORKFLOW)
        self.a = dict(priority=0, not_before=now-60, not_after=now+3600)
        self.scope = order_model.pins(self.o, "b"*64, self.a)
        self.idle, self.asked, self.started, self.after = [0, 2, 4, 5], [], [], {}
        home, active = self.nodeb/"nodeb-eval", self.nodeb/"nodeb/admission"
        self.site_run = home/"runs"/self.RUN
        self.exported = active/("eval-"+self.RUN+"-terminal.json")
        for name, value in dict(BASE=home, UID=os.getuid(), ACTIVE=active, GATE=active/"97.conf", load=lambda run: (self.o, self.a, self.scope, dict(backend="container")),
                                inputs=lambda *a: ((), ()), load_workflow=lambda *a: SimpleNamespace(), live_ep=lambda: "ep",
                                binding_probe=lambda o, e, cpus, *a: dict(affinity=threads(cpus)),
                                load_gate=lambda raw, ep: dict(gate=dict(line.split(" = ", 1) for line in site_runner.gate_bytes(raw).decode().splitlines()),
                                                               slot=dict(Name=order_model.SLOT, State="Unclaimed", Activity="Idle")),
                                launch_unit=lambda unit, words: self.started.append(unit), unit_proved=Mock(), unit_known=lambda unit: unit in self.started).items():
            self.on(site_runner, name, value)
        site_runner.write(active/"97.conf", site_runner.gate_bytes(site_runner.CLOSED), mode=0o444)
        self.path = self.top/"mac/runs"/self.RUN
        self.folder(self.path)
        self.row = dict(globaljobid=self.JOB, cirunid=self.RUN, agentinfracontractsha256=self.scope["contract"], jobstatus=5, holdreasoncode=15, numjobstarts=0, numshadowstarts=0)
        self.lane = lane["Coordinator"].__new__(lane["Coordinator"])
        vars(self.lane).update(run=self.RUN, path=self.path, scope=self.scope, contract=self.scope["contract"], o=self.o, a=self.a, room=None, resident=None, peers=[], stopped=lambda view: None,
                               status=self.status, mac=self.native, timebox=self.timebox, live=dict(lock=lock), submitting=False, withdrawing=None)
        self.sent, self.end = [], 0
        slot = dict(Name=order_model.SLOT, State="Unclaimed", Activity="Idle", AGENTINFRAAdmission=False, AGENTINFRAEvalAdmission=False, MyAddress="x")
        rows = lambda _: {order_model.SLOT: dict(slot, LastHeardFrom=time.time())}
        ssh = SimpleNamespace(run=self.wire, PIPE=0, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
        vars(lane["sealed"]).update(slot_rows=rows, site=lane["site"], ROOT=self.top/"mac")
        for scope in (patch.object(lane["sealed"].Coordinator, "lock", lambda one: os.open(self.top, os.O_RDONLY)), patch.dict(drive.__globals__, site=lane["site"], save=lane["keep"], subprocess=ssh, next_legacy=lambda *a: None, slot_rows=rows),
                      patch.dict(lane, LIVE={self.RUN: self.lane}, ADMIN=self.top/"mac/admin", subprocess=ssh)):
            scope.start()
            self.addCleanup(scope.stop)

    def timebox(self, now):
        """和真的一样：定下一个截止，放得下就不再动它。"""
        if not now+order_model.wall(self.o) < self.end <= now+3480:
            self.end = min(now+600, self.a["not_after"])
        return self.end, False, dict(sites=dict(nodeb=dict(address="x")))

    def status(self):
        state = {1: "idle", 2: "running", 3: "removed", 4: "completed", 5: "held"}[self.row["jobstatus"]]
        return dict(run=self.RUN, state=state, source="history" if state in ("removed", "completed") else "queue", native=dict(self.row))

    def wire(self, command, input, **_):
        """ssh 那一段：真的请求交给 NODEB 上真的 rpc，它拒绝时命令返回 2。after 里登记的一次，是 NODEB 做完以后回答丢了。"""
        verb = command[-1]
        self.asked.append(verb)
        try:
            code, out, said = 0, site_runner.encode(site_runner.rpc(verb, site_runner.decode(input))), b""
        except (OSError, ValueError, KeyError, TypeError) as why:
            code, out, said = 2, b"", str(why).encode()
        self.after.pop(verb, lambda: None)()
        return SimpleNamespace(returncode=code, stdout=out, stderr=said)

    def lost(self):
        raise subprocess.TimeoutExpired("ssh", 40)

    def native(self, action, global_job_id):
        self.assertEqual(global_job_id, self.JOB)
        self.sent.append(action)
        if action == "release":
            self.row.update(jobstatus=2, remotehost=order_model.SLOT, numjobstarts=1, numshadowstarts=1)
        elif action == "cancel":
            self.row.update(jobstatus=3)
        return dict(job=global_job_id)

    def nothing(self):
        """票没有用掉：NODEB 什么都没写，Mac 只记着上一次问过、答的是不开。"""
        self.assertEqual((self.names(self.site_run.parent), self.names(self.path), self.sent, self.started), ([], ["arm-intent.json"], [], []))
        self.assertIs(json.loads((self.path/"arm-intent.json").read_text())["answer"], False)

    def test_it_waits_unused_and_then_starts_once(self):
        self.seat(0, 2, 4, 5)
        for _ in range(3):
            self.assertEqual(self.lane.drive()["state"], "waiting")
        self.nothing()
        self.seat(0, 6, 7, 9)                                   # 核够了，测试期总量不够：同样等
        self.full = "测试期总量不足，等待归还"
        self.assertEqual(self.lane.drive()["gaps"], [self.full])
        self.nothing()
        self.full = None                                        # 总量够了，席位还在：和它同时跑
        self.lane.drive()
        self.lane.drive()
        self.lane.drive()
        self.assertEqual((self.asked, self.sent, len(self.started)), (["arm"]*5+["start"], ["release"], 1))

    def test_the_word_to_give_way_is_said_once_for_a_run(self):
        """锁定和起跑都只差开发位：同一个 Run 只提醒一次。另外还缺别的，或席位读不清，就不说是它。"""
        notes = lambda: [json.loads(p.read_text()) for p in sorted((self.top/"notes").iterdir())]
        with patch.object(lane["peer_lane"], "peers", sys.modules["peers"]), patch.object(sys.modules["peers"], "require_releasable", Mock()):
            self.seat(0, 2, 4, 5)
            self.full = "测试期总量不足，等待归还"               # 席位走了也不够
            self.lane.drive()
            self.assertEqual(notes(), [])
            self.full = None
            for _ in range(2):
                self.lane.drive()
            self.nothing()
            said = [("short", self.RUN, "lf-seat-000001")]
            self.assertEqual([(n["lane"], n["run"], n["seat"]) for n in notes()], said)
            for again in (True, False):                         # 已经提醒过；到起跑才第一次撞上
                if not again:
                    [p.unlink() for p in (self.top/"notes").iterdir()]
                self.seat()
                self.asked.clear()
                if again:
                    self.claimed()
                else:
                    self.seat(0, 2, 4, 5)
                    self.assertEqual(self.lane.drive()["step"], "start")
                self.assertEqual([(n["lane"], n["run"], n["seat"]) for n in notes()], said)

    def test_a_seat_that_comes_during_the_core_check(self):
        real, came = site_runner.binding_probe, []

        def probe(*words):
            came or self.seat(0, 2, 4, 5)
            came.append(1)
            return real(*words)
        with patch.object(site_runner, "binding_probe", probe):
            view = self.lane.drive()
        self.assertEqual((view["state"], view["step"], view["gaps"]), ("waiting", "arm", [site_pool.SEAT_CORES]))
        self.assertEqual(view["cutoff"], self.lane.a["not_after"]-order_model.wall(self.o))       # 再晚，完整一轮就放不进批准期限
        self.nothing()

    def test_waiting_ends_when_the_whole_run_no_longer_fits(self):
        self.seat(0, 2, 4, 5)
        self.assertEqual(self.lane.drive()["state"], "waiting")
        self.later(3600-order_model.wall(self.o)-30)
        self.assertEqual(self.lane.drive()["state"], "waiting")
        self.later(40)
        view = self.lane.drive()
        self.assertEqual((view["state"], self.sent, self.started), ("removed", ["cancel"], []))
        self.assertIn("not started", view["reason"])
        self.seat()
        self.assertEqual(self.lane.drive()["state"], "removed")                 # 席位走了也不重投
        self.assertEqual((self.asked, self.sent, self.names(self.site_run.parent)), (["arm"]*2, ["cancel"], []))

    def test_a_lost_answer_to_the_removal_is_asked_for_again(self):
        self.seat(0, 2, 4, 5)
        self.later(3600)
        with patch.object(self.lane, "mac", Mock(side_effect=OSError)), self.assertRaises(OSError):
            self.lane.drive()
        self.assertEqual(self.lane.drive()["state"], "removed")
        self.assertEqual((self.asked, self.sent), ([], ["cancel"]))

    def claimed(self):
        self.lane.drive()
        self.assertEqual((self.asked, self.sent), (["arm"], ["release"]))
        self.seat(0, 2, 4, 5)                                  # 席位在领取之后、起跑之前才来
        view = self.lane.drive()
        self.assertEqual((view["state"], view["step"], view["gaps"], view["cutoff"]), ("waiting", "start", [site_pool.SEAT_CORES], self.starts_by()))
        self.assertFalse((self.site_run/"native-running.json").exists() or (self.path/"payload-started.json").exists())

    def starts_by(self):
        return json.loads((self.path/"release-intent.json").read_text())["ticket"]["starts_by"]

    def test_a_claimed_ticket_may_still_start_within_its_start_interval(self):
        self.claimed()
        self.seat()
        self.lane.drive()
        self.lane.drive()
        self.assertEqual((self.asked, self.sent, len(self.started)), (["arm", "start", "start"], ["release"], 1))

    def test_a_claimed_ticket_is_closed_under_its_own_number(self):
        self.claimed()
        self.later(46)
        for _ in range(2):
            self.assertIn("start interval is over", self.lane.drive()["reason"])
        end = json.loads(self.exported.read_text())             # 占着槽的那个作业读到它就退出，交回槽
        self.assertEqual((end["job"], end["run"], end["outcome"], end["reason"]), (self.JOB, self.RUN, "failed", "never started: development-seat-cores"))
        self.seat()
        self.assertEqual(self.lane.drive()["state"], "waiting")
        self.assertEqual((self.sent, self.started, self.asked), (["release"], [], ["arm", "start"]+["began"]*3))
        self.assertEqual(site_runner.rpc("result", dict(run=self.RUN, job=self.JOB)), end)
        self.exported.unlink()                                  # 写出一半时断电：下一次补上，内容不变
        self.lane.drive()
        self.assertEqual(json.loads(self.exported.read_text()), end)

    def test_a_run_that_did_start_is_never_called_unstarted(self):
        self.lane.drive()
        self.lane.drive()
        self.later(46)
        (self.path/"payload-started.json").unlink()             # 收到了回答，写下来以前程序断了
        self.lane.drive()
        self.assertTrue((self.path/"payload-started.json").exists())
        self.assertFalse((self.site_run/"terminal.json").exists() or self.exported.exists())
        self.assertEqual((self.asked, len(self.started)), (["arm", "start", "began"], 1))

    def test_a_lost_answer_to_a_start_that_began(self):
        """NODEB 已经起了单元，回答丢了：只问这一次的下落，不再发起跑。"""
        self.lane.drive()
        self.after["start"] = self.lost
        with self.assertRaises(subprocess.TimeoutExpired):
            self.lane.drive()
        for _ in range(3):
            self.lane.drive()
        self.assertEqual((self.asked.count("start"), len(self.started), self.sent), (1, 1, ["release"]))
        self.assertTrue(json.loads((self.path/"payload-started.json").read_text())["observing"])

    def test_a_lost_answer_to_a_refusal(self):
        """NODEB 拒绝了，回答丢了：余量回来也不再发起跑，到时限凭 NODEB 上同号没有起步的记录收场。"""
        self.lane.drive()
        self.seat(0, 2, 4, 5)
        self.after["start"] = self.lost
        with self.assertRaises(subprocess.TimeoutExpired):
            self.lane.drive()
        self.seat()
        for _ in range(3):
            self.lane.drive()
        self.assertEqual((self.asked.count("start"), self.started), (1, []))
        self.assertFalse((self.site_run/"terminal.json").exists() or (self.path/"payload-started.json").exists())
        self.later(46)
        self.lane.drive()
        end = json.loads(self.exported.read_text())
        self.assertEqual((end["job"], end["outcome"], end["reason"]), (self.JOB, "failed", "never started: development-seat-cores"))
        self.assertEqual((self.asked.count("start"), self.started, self.sent), (1, [], ["release"]))

    def test_a_connection_that_breaks_is_a_lost_answer_too(self):
        """ssh 自己断线的退出码，和 NODEB 说不行的退出码，都不是一份写明没有起步的回答。"""
        self.lane.drive()
        self.seat(0, 2, 4, 5)
        real = self.wire

        def cut(command, input, **more):
            real(command, input, **more)
            return SimpleNamespace(returncode=255, stdout=b"", stderr=b"Connection closed")
        for where in (drive.__globals__, lane):
            where["subprocess"].run = cut
        with self.assertRaises(ValueError):
            self.lane.drive()
        for where in (drive.__globals__, lane):
            where["subprocess"].run = real
        self.seat()
        self.lane.drive()
        self.assertEqual((self.asked.count("start"), self.started), (1, []))

    def test_a_request_that_was_never_sent_is_not_sent_later(self):
        """意向写下以后、发出以前程序断了：Mac 分不清，就按回答丢了算。"""
        self.lane.drive()
        with patch.dict(lane, ask_site=Mock(side_effect=KeyboardInterrupt)), self.assertRaises(KeyboardInterrupt):
            self.lane.drive()
        self.lane.drive()
        self.assertEqual((self.asked, self.started), (["arm", "began"], []))

    def test_only_an_answer_to_this_very_request_allows_another(self):
        self.lane.drive()
        self.seat(0, 2, 4, 5)
        real = lane["ask_site"]
        for number, wrong in enumerate((dict(job="submit@submit#8.0#98"), dict(run="short-0002"), dict(contract="c"*64), dict(attempt=7), dict(refused=False), dict(started=None), dict(gaps=[]))):
            with self.subTest(wrong=wrong):
                (self.path/"start-intent.json").unlink(missing_ok=True)
                with patch.dict(lane, ask_site=lambda verb, data: {**real(verb, data), **wrong}), self.assertRaises(ValueError):
                    self.lane.drive()
                self.lane.drive()
                self.assertEqual((self.asked.count("start"), self.asked.count("began")), (number+1, number+1))

    def test_a_refusal_for_another_reason_is_said_too(self):
        """锁忙、现场封停：标记没有写下，就明说没有起；标记写下以后出的错不算拒绝。"""
        self.lane.drive()
        (site_runner.BASE/"STOP").touch()
        self.assertEqual(self.lane.drive()["gaps"], ["lost or repeated start"])
        (site_runner.BASE/"STOP").unlink()
        with patch.object(site_runner, "launch_unit", Mock(side_effect=OSError)), self.assertRaises(ValueError):
            self.lane.drive()
        self.assertTrue((self.site_run/"native-running.json").exists())
        self.lane.drive()
        self.assertEqual((self.asked.count("start"), self.started), (2, []))

    def beside(self, when):
        """另一处（手工入口）正好在 when 那一刻也走一遍 drive，只走一次。"""
        seen = []

        def other(*_):
            if not seen:
                seen.append(None)
                seen[0] = self.lane.drive()
        real = lane["save"] if when == "before the intent" else lane["ask_site"]

        def save(path, value, **more):
            if path.name == "start-intent.json":
                other()
            real(path, value, **more)

        def ask(verb, data):
            if verb == "start" and when == "before the answer":
                other()
            reply = real(verb, data)
            if verb == "start" and when == "after the answer":
                other()
            return reply
        scope = patch.dict(lane, **({"save": save} if when == "before the intent" else {"ask_site": ask}))
        scope.start()
        self.addCleanup(scope.stop)
        return seen

    def test_two_calls_at_once_send_one_start(self):
        """后台和手工同时走到起跑：只有拿着本号那把锁的一个发，另一个什么都不发。"""
        for when in ("before the intent", "before the answer", "after the answer"):
            with self.subTest(when=when):
                self.doCleanups()
                self.setUp()
                self.lane.drive()
                seen = self.beside(when)
                self.assertEqual(self.lane.drive()["state"], "running")
                self.assertIn("another call is starting", seen[0]["reason"])
                self.assertNotIn("gaps", seen[0])
                self.assertEqual((self.asked, len(self.started)), (["arm", "start"], 1))
                self.assertEqual(json.loads((self.path/"start-intent.json").read_text())["attempt"], 1)
                self.lane.drive()
                self.assertEqual(self.asked, ["arm", "start"])

    def test_the_second_call_counts_on_from_what_the_first_wrote(self):
        self.lane.drive()
        self.seat(0, 2, 4, 5)
        seen = self.beside("before the answer")
        self.assertEqual(self.lane.drive()["step"], "start")
        self.assertNotIn("gaps", seen[0])
        self.lane.drive()
        self.assertEqual((self.asked, json.loads((self.path/"start-intent.json").read_text())["attempt"]), (["arm", "start", "start"], 2))

    def test_a_call_that_looked_before_the_receipt_was_there(self):
        """它看的时候还没有起跑的收据，等拿到锁，别处已经起好写下了：不再问，也不改收据。"""
        self.lane.drive()
        claim = {k: self.row[k] for k in ("globaljobid", "remotehost", "jobstatus", "numjobstarts", "numshadowstarts")}
        self.lane.drive()
        before = (self.path/"payload-started.json").read_bytes()
        with self.assertRaises(lane["Started"]):
            lane["site"]("start", dict(run=self.RUN, job=self.JOB, claim=claim))
        self.assertEqual((self.asked, (self.path/"payload-started.json").read_bytes()), (["arm", "start"], before))

    def test_a_call_that_looked_before_another_opened_or_withdrew_it(self):
        """锁定那一步：等锁的时候，别处已经放行（回执丢了，队列里还是 Held）或撤回。拿到锁以后不再开第二次门，也不改那次的意向。"""
        for name in ("release-intent.json", "cancel-intent.json"):
            with self.subTest(name=name):
                (self.path/"arm-intent.json").unlink(missing_ok=True)
                real = self.lane.timebox

                def meanwhile(now):
                    (self.path/name).write_text("{}")
                    return real(now)
                with patch.object(self.lane, "timebox", meanwhile), self.assertRaisesRegex(ValueError, "another call has just"):
                    self.lane.drive()
                self.assertEqual((self.asked, self.started, (self.path/"arm-intent.json").exists()), ([], [], False))
                (self.path/name).unlink()

    def test_asking_what_became_of_a_start_never_starts(self):
        """起步标记没了，或在两次读之间没了：报不明，不起第二次，也不收场。"""
        proof = dict(globaljobid=self.JOB, remotehost=order_model.SLOT, jobstatus=2, numjobstarts=1, numshadowstarts=1)
        ask = lambda: site_runner.rpc("began", dict(run=self.RUN, job=self.JOB, claim=proof))
        self.lane.drive()
        self.lane.drive()
        marker, budget = self.site_run/"native-running.json", self.site_run/"launch-budget.json"
        unit, = self.started
        kept, launch, real = marker.read_bytes(), Mock(side_effect=AssertionError("launched")), Path.exists
        with patch.object(site_runner, "launch", launch):
            self.assertTrue(ask()["observing"])

            def fading(path):                                   # 头一次看还在，看过就没了
                there = real(path)
                if path == marker and there:
                    marker.unlink()
                return there
            with patch.object(Path, "exists", fading):
                try:
                    ask()
                except (ValueError, OSError):
                    pass
            marker.unlink(missing_ok=True)
            for late in (0, 46):
                self.later(late)
                with self.assertRaisesRegex(ValueError, "start marker is missing"):
                    ask()
            self.started.clear()                                # 单元跑完被收走了，预算还在
            with self.assertRaisesRegex(ValueError, "start marker is missing"):
                ask()
            budget.unlink()
            site_runner.save(self.site_run/"terminal.json", dict(json.loads(kept), usage=dict(wall_seconds=3), reason=None))     # 只剩看守写的结果
            with self.assertRaisesRegex(ValueError, "start marker is missing"):
                ask()
            (self.site_run/"terminal.json").unlink()
            self.started.append(unit)                           # 预算也没了，单元还在：照样说不明
            with self.assertRaisesRegex(ValueError, "start marker is missing"):
                ask()
            site_runner.write(marker, kept.replace(b"#9.0#", b"#8.0#"))
            with self.assertRaisesRegex(ValueError, "claim differs"):
                ask()
        launch.assert_not_called()
        self.assertEqual((len(self.started), (self.site_run/"terminal.json").exists(), self.exported.exists()), (1, False, False))

    def test_a_missing_marker_neither_starts_nor_reopens(self):
        """标记没了但还有起步的痕迹：再发起跑、关门作废，都不能当成没起过。"""
        proof = dict(globaljobid=self.JOB, remotehost=order_model.SLOT, jobstatus=2, numjobstarts=1, numshadowstarts=1)
        self.lane.drive()
        self.lane.drive()
        (self.site_run/"native-running.json").unlink()
        with self.assertRaisesRegex(ValueError, "lost or repeated start"):
            site_runner.rpc("start", dict(run=self.RUN, job=self.JOB, claim=proof, attempt=2))
        with self.assertRaisesRegex(ValueError, "already has a start"):
            site_runner.rpc("close", dict(run=self.RUN, job=self.JOB, attempt=time.time_ns(), unused=True))
        (self.site_run/"launch-budget.json").rename(self.site_run/"terminal.json")          # 只剩结果，也不算拒绝
        with self.assertRaisesRegex(ValueError, "lost or repeated start"):
            site_runner.rpc("start", dict(run=self.RUN, job=self.JOB, claim=proof, attempt=2))
        (self.site_run/"terminal.json").rename(self.site_run/"launch-budget.json")
        self.later(46)
        with self.assertRaisesRegex(ValueError, "start marker is missing"):
            site_runner.rpc("start", dict(run=self.RUN, job=self.JOB, claim=proof, attempt=3))
        self.assertEqual((len(self.started), self.site_run.exists(), self.exported.exists()), (1, True, False))

    def test_the_older_mac_program_still_gets_a_failure(self):
        """换文件的那几分钟里，旧的 Mac 程序会把任何正常回答当成已经起跑。它的请求不带编号，照旧用退出码拒绝。"""
        self.lane.drive()
        self.seat(0, 2, 4, 5)
        proof = dict(globaljobid=self.JOB, remotehost=order_model.SLOT, jobstatus=2, numjobstarts=1, numshadowstarts=1)
        with self.assertRaisesRegex(ValueError, "start refused for now"):
            site_runner.rpc("start", dict(run=self.RUN, job=self.JOB, claim=proof))

    def test_a_lost_answer_to_the_opening_is_closed_first(self):
        """锁定那一步：回答丢了，先让 NODEB 关门并作废那一次，确认以后才按同一个号再开。"""
        for refused in (True, False):
            with self.subTest(refused=refused):
                self.asked.clear()
                self.seat(*(0, 2, 4, 5)[:4 if refused else 0])
                self.after["arm"] = self.lost
                with self.assertRaises(subprocess.TimeoutExpired):
                    self.lane.drive()
                self.seat()
                self.assertEqual((self.lane.drive()["gate97"], self.asked, self.sent), ("closed", ["arm", "close"], []))
        self.lane.drive()
        self.lane.drive()
        self.assertEqual((self.asked, self.sent, len(self.started)), (["arm", "close", "arm", "start"], ["release"], 1))



class SeatLimits(type("Long", (Long,), {name: None for name in dir(Long) if name.startswith("test")})):
    """开发位退场时把自己那段从 HOLD 配置里拿掉。这时长票在哪一步都可能，用真的 hold_change、真的 Limits 走一遍。"""

    def setUp(self):
        super().setUp()
        from lf_bridge import GateBridge
        from lf_custody import Custody
        from lf_protocol import key
        run, self.gates = "lf-seat-000007", dict(hold_pending=None, hold_active={}, last_hold=None)
        self.contract = dict(allocation_id=run, site="nodeb", return_by=int(NOW())+18300)
        self.held, now = dict(GlobalJobId="submit@submit#7.0#77", ClusterId=7), int(NOW())
        self.record = dict(contract=self.contract, key=key(self.contract), held=self.held, armed_revision=1, send_intent=dict(at=now), release_at=now,
                           state="EXECUTING", site_release=None, history=None)
        rows = dict(allocations={run: self.record})
        store = SimpleNamespace(read=lambda: rows, snapshot=lambda: rows)
        self.policy(7)
        self.mine, = dev_hooks.carried(self.local)
        self.local = self.limits.component(None)

        @contextmanager
        def transaction():
            yield self.gates
        journal = SimpleNamespace(read=lambda: json.loads(json.dumps(self.gates)), transaction=transaction)
        client = SimpleNamespace(binding=1, inspect=lambda: 1)
        permit = Custody.__new__(Custody)
        permit.guard = SimpleNamespace(module=SimpleNamespace(QUEUE_MUTATION_HELD=SimpleNamespace(get=lambda: True)), client=client, eval_first=lambda c: {})
        permit.i, permit.sup, permit.store = SimpleNamespace(open_for=lambda _: True), self.sup, store
        self.bridge = GateBridge.__new__(GateBridge)
        hooks = SimpleNamespace(require_control=lambda: None, compose=dev_hooks.compose)
        self.bridge.provider = SimpleNamespace(hooks=hooks, c=SimpleNamespace(store=store), pool=pool, binding=lambda r: self.mine)
        self.bridge.permit, self.bridge.limits, self.bridge.journal = permit, self.limits, journal
        self.permit = permit

    def change(self, install):
        if not install:
            self.record.update(state="DRAINING", site_release=dict(site_state="FREED"), history=dict(transfer_done=True))
        self.bridge.hold_change(self.contract, self.held, self.record["release_at"], install)

    def bind(self, on=True):
        self.limits.change(self.t, self.base, on, lambda: None)

    def with_claim(self, present):
        self.on(c, "claim", lambda *a: (self.t, self.base) if present else None)

    def test_a_long_ticket_that_came_while_the_seat_was_open_and_still_waits(self):
        """整机独占的长票在席位开着时交上来，挂着等。它还没有自己那段配置，席位照样退得干净，之后它照常绑定。"""
        self.with_claim(False)
        self.change(True)
        self.with_claim(True)
        self.change(False)
        self.assertEqual((self.local, self.gates["hold_active"], self.gates["hold_pending"]), (self.limits.component(None), {}, None))
        self.bind()
        self.assertEqual(self.local, self.limits.component(self.t))

    def test_a_long_ticket_that_is_bound_keeps_its_own_part(self):
        self.with_claim(False)
        self.change(True)
        self.with_claim(True)
        self.bind()
        self.change(False)
        self.assertEqual(self.local, self.limits.component(self.t))

    def test_a_long_ticket_that_has_retired_but_is_still_the_active_one(self):
        self.bind()
        self.change(True)
        self.bind(False)
        self.change(False)
        self.assertEqual(self.local, self.limits.component(None))

    def test_a_change_of_the_long_ticket_cut_in_half_is_waited_for(self):
        from lf_protocol import Wait
        self.bind()
        self.change(True)
        for name in ("hold-bind-done.json", "hold-retire-intent.json"):
            with self.subTest(name):
                path, before = self.base/name, self.local
                kept = path.read_bytes() if path.exists() else None
                path.unlink() if kept else path.write_text("{}")
                with self.assertRaises(Wait):
                    self.change(False)
                self.assertEqual((self.local, self.gates["hold_pending"]), (before, None))
                path.write_bytes(kept) if kept else path.unlink()


class WholeWay(type("Short", (Short,), {name: None for name in dir(Short) if name.startswith("test")})):
    """开发位从头走到尾，测试期总量那一道是真的：选核、起空盒子、check、arm、permit、enter、续报、退场。盒子的 cgroup 真的显示活着。
    中间放一张走统一入口的 team-alpha 短票，两边共用一把锁、一份占用文件、一本总量。"""
    MEMORY = 4096

    def setUp(self):
        super().setUp()
        self.idle = list(range(12))
        self.w = seats.World(self.nodeb/"eval-long/site.lock")
        self.addCleanup(self.w.close)
        self.occupancy, group = self.w.root/"ledger/dev-occupancy.json", self.w.root/"app.slice"/light.UNIT
        group.parent.mkdir(exist_ok=True)
        for module in {light, seats.lf_eval_light}:
            self.on(module, "GROUP", str(group))
        self.on(dev_hooks, "site", lambda: light.EvalLight(pool, light.CORES, self.occupancy, lambda: "a"*64, clock=self.w.clock, group=group))
        # 总量那本账看的目录：票的登记、两条道的运行目录、站点服务的台账
        (self.nodeb/"lf-site").symlink_to(self.w.root)
        self.signed = self.nodeb/"nodeb-eval/authority/approvals"/self.RUN
        self.folder(self.signed.parent)
        self.folder(self.nodeb/"eval-long/authority/approvals")
        self.folder(self.nodeb/"jobs/runs"/self.RUN)
        (self.nodeb/"jobs/runs"/self.RUN/"lane").write_text("short\n")
        (self.nodeb/"jobs/runs"/self.RUN/"spec.json").write_text(json.dumps(dict(resources=dict(self.o["limits"]))))
        spec = importlib.util.spec_from_file_location("trial_budget_whole_way", RES/"shared/trial_budget.py")
        self.budget = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.budget)
        self.asks, real = [], self.budget.refusal

        def refusal(*size, **more):
            self.asks.append(real(*size, root=self.nodeb, clock=self.w.clock, **more))
            return self.asks[-1]
        scope = patch.dict(sys.modules, trial_budget=SimpleNamespace(refusal=refusal))
        scope.start()
        self.addCleanup(scope.stop)
        tickets = EvalFacts(self.nodeb/"nodeb-eval", self.nodeb/"eval-long", self.nodeb/"work", lambda run: (self.o, self.a, self.scope, {}), Mock(side_effect=ValueError),
                            long_resources.proof, lambda c: {c % 12, c % 12+12}, lambda run: False, "8:1", lambda p: "8:2")
        self.w.eval = tickets, lambda now, until: set(), lambda: int(time.time())

    def lift(self, cpus=8, memory_mib=28672):
        now = self.w.now
        (self.nodeb/"trial-budget.json").write_text(json.dumps(dict(schema="agent-infra.trial-budget/1", limited=False, at=now, until=now+10**6, cpus=cpus, memory_mib=memory_mib)))

    def booked(self):
        return [e["phase"] for e in self.w.book()["snapshot_v1"]["entries"] if e["kind"] == "lf_dev" and e["phase"] != "RETAINED"]

    def empty_box(self):
        """走到盒子活着、账还没记的那一小段。"""
        self.w.ctl("open", "30")
        for _ in range(20):
            if self.w.unit.identity:
                break
            self.w.second()
        self.assertEqual((self.booked(), json.loads(self.occupancy.read_text())["jobs"]), ([], []))
        self.assertTrue(light.alive(self.w.root/"app.slice"/light.UNIT))

    def look_once(self, c):
        return self.w.service.manage(dict(v=1, op="check", key=self.w.last()["key"], id="look-000001", body=dict(contract=c)))

    def looked(self):
        """只看一眼的 check。常驻程序现在跳过它，直接 arm，这里照样走一次。"""
        while not self.w.rows():
            self.w.second()
        c = self.w.last()["contract"]
        self.w.now = max(self.w.now, c["opens"])
        self.w.native._prepare(c)
        self.assertEqual((self.booked(), self.w.last()["state"]), ([], "PENDING"))
        said = self.look_once(c)
        self.assertEqual((said["code"], said["body"]["available"]), ("OK", True))
        return c

    def whole(self):
        self.w.until("EXECUTING", most=30)
        run, rows = self.w.run(), self.w.book()["runs"]
        self.assertEqual((self.w.starts, len(rows), rows[run]["state"], self.booked()), ([run], 1, "CONSUMED", ["ACTIVE"]))
        seq = rows[run]["seq"]
        self.w.jump(120)                                        # 续报
        self.assertGreater(self.w.book()["runs"][run]["seq"], seq)
        self.assertEqual(self.w.last()["state"], "EXECUTING")

    def back(self):
        self.w.ctl("close")
        self.w.until("RELEASED", most=60)
        self.w.second(light.FRESH+1)                            # 名单要到下一次有人拿锁才改，没有人拿，过了时效也一样不算
        self.assertEqual((self.booked(), self.w.unit.identity), ([], None))
        self.assertEqual([one for one in self.budget.state(self.nodeb, self.w.clock)["used"] if one["lane"] != "short"], [])
        self.assertEqual([r["state"] for r in self.w.book()["runs"].values()], ["FREED"])

    def refused(self, *gaps):
        self.signed.is_dir() or self.folder(self.signed)
        view = self.lane.drive()
        self.assertEqual(view["state"], "waiting")
        for gap in gaps:
            self.assertTrue(any(gap in said for said in view["gaps"]), view["gaps"])
        self.assertEqual((self.names(self.site_run.parent), self.started, self.sent), ([], [], []))

    def begins(self):
        self.signed.is_dir() or self.folder(self.signed)
        for _ in range(3):
            self.lane.drive()
        self.assertEqual((len(self.started), self.sent), (1, ["release"]))

    def test_the_seat_goes_the_whole_way_within_either_ceiling(self):
        for lifted in (False, True):
            with self.subTest(lifted=lifted):
                if lifted:
                    self.setUp()
                    self.lift()
                self.empty_box()
                self.looked()
                self.whole()
                self.assertEqual([said for said in self.asks if said], [])      # 一次也没有把自己算成别人
                self.assertGreaterEqual(len(self.asks), 5)                      # offer、check、arm、permit、enter 各问过
                self.back()
                self.assertIsNone(self.budget.refusal(4, 16384, root=self.nodeb, clock=self.w.clock))

    def test_a_box_that_is_not_proved_its_own_is_charged_in_full(self):
        self.lift()
        self.empty_box()
        c, private = self.looked(), self.w.service.private
        run, true = c["allocation_id"], private.read()
        self.assertTrue(self.w.service.own_box(c))
        for name, change in dict(another=lambda p: p["box"].update(run="lf-dev-20990101-000000-000000"), none=lambda p: p.update(box=None),
                                 unoffered=lambda p: p["offers"].clear(), used=lambda p: p["steps"].update({run: {}}),
                                 recreated=lambda p: p["box"]["identity"].update(pid=1)).items():
            told = json.loads(json.dumps(true))
            change(told)
            with self.subTest(box=name), patch.object(private, "read", lambda told=told: told):
                self.assertFalse(self.w.service.own_box(c))
        with patch.object(private, "read", side_effect=OSError("unread")):
            self.assertFalse(self.w.service.own_box(c))
        with patch.object(self.w.unit, "box_main", lambda: dict(pid=1, ticks=5)):       # 活着的主进程不是登记的那个
            self.assertFalse(self.w.service.own_box(c))
        with patch.object(seats.ipc, "alive", lambda identity: False):
            self.assertFalse(self.w.service.own_box(c))
        with patch.object(self.w.service, "own_box", lambda c: False):
            self.w.service.endpoint.ctx["own_box"] = self.w.service.own_box
            said = self.look_once(c)
        self.assertEqual(said["code"], "BUSY")
        self.assertIn("测试期总量不足", self.asks[-1])

    def test_only_a_fresh_and_empty_list_frees_the_box(self):
        self.lift()
        self.empty_box()
        ask = lambda own=True: self.budget.refusal(4, 16384, root=self.nodeb, clock=self.w.clock, own_box=own)
        whole = json.loads(self.occupancy.read_text())
        self.occupancy.chmod(0o600)
        write = lambda **new: self.occupancy.write_text(json.dumps(dict(whole, **dict(dict(at=self.w.now), **new))))
        write()
        self.assertIsNone(ask())
        for own in (False, None, 1):
            self.assertIn("测试期总量不足", ask(own))
        job = lambda cores: dict(run="lf-dev-20990101-000000-000000", phase="RESERVED", threads=threads(cores))
        for name, new in dict(listed=dict(jobs=[job(self.w.allocator.authority(self.w.last()["contract"])[1]["cores"])]), odd_cores=dict(jobs=[job([1])]), stale=dict(at=self.w.now-light.FRESH-1), ahead=dict(at=self.w.now+5), odd=dict(jobs=None)).items():
            with self.subTest(list=name):
                write(**new)
                self.assertIn("测试期总量不足", ask())
        for text in ("{", ""):
            self.occupancy.write_text(text)
            self.assertIn("测试期总量不足", ask())
        self.occupancy.unlink()
        self.assertIn("测试期总量不足", ask())

    def test_another_seat_in_the_ledger_takes_the_exemption_away(self):
        self.empty_box()
        c, seen = self.looked(), []
        ledger = self.w.book()["snapshot_v1"]
        other = dict(ledger["entries"][0], kind="lf_dev", run="lf-dev-20990101-000000-000000")
        for phase, frees in ((None, True), ("RETAINED", True), ("RESERVED", False), ("ACTIVE", False), ("EXITING", False)):
            book = json.loads(json.dumps(ledger))
            book["entries"] += [dict(other, phase=phase)] if phase else []
            with patch.dict(sys.modules, trial_budget=SimpleNamespace(refusal=lambda *a, **more: seen.append(more["own_box"]) or "asked")):
                with self.assertRaisesRegex(Exception, "asked"):
                    sys.modules["lf_booking_v1"].reserve(book, c, self.w.allocator.authority(c)[1], self.w.sample, self.w.clock, own_box=True)
            self.assertIs(seen[-1], frees, phase)

    def test_a_short_ticket_waits_all_the_way_under_the_trial_ceiling(self):
        self.empty_box()
        self.refused("测试期总量不足")                          # 对 team-alpha，没有登记的盒子照旧是一整份，还占着整个候选池
        self.whole()
        self.refused("测试期总量不足")
        self.back()
        self.begins()

    def test_a_short_ticket_starts_beside_the_open_seat_under_the_higher_ceiling(self):
        self.lift()
        self.empty_box()
        self.idle = list(seats.POOL)
        self.refused("idle-physical-cores")                                   # 总量够了，可盒子还没登记，整个候选池都算它的
        self.idle = list(range(12))
        self.whole()
        self.begins()
        cores = json.loads((self.site_run/"armed.json").read_text())["cpus"]
        self.assertFalse(set(threads(cores)) & set(threads(self.w.allocator.authority(self.w.last()["contract"])[1]["cores"])))
        self.w.jump(60)
        self.assertEqual(self.w.last()["state"], "EXECUTING")
        self.back()

    def test_a_short_ticket_between_offer_and_arm_costs_the_seat_one_ticket_and_no_order(self):
        """短票用候选池以外的核，在盒子活着、账还没记时先开始了。那张开发位票的 offer 里没有它，等到过期；下一张票把它算进去，照常开。"""
        self.lift()
        self.empty_box()
        first = self.w.run()
        self.begins()
        self.assertFalse(set(json.loads((self.site_run/"armed.json").read_text())["cpus"]) & set(seats.POOL))
        for _ in range(120):
            if self.w.last()["state"] == "EXECUTING":
                break
            self.w.second()
        rows = {run: r["state"] for run, r in self.w.rows().items()}
        self.assertEqual((len(rows), rows[first], self.w.last()["state"], self.booked()), (2, "REJECTED", "EXECUTING", ["ACTIVE"]))
        self.assertEqual(self.w.starts, [self.w.last()["contract"]["allocation_id"]])


class Checked(type("Long", (Long,), {name: None for name in dir(Long) if name.startswith("test")})):
    """反过来：长票先签、先看过，开位在后。从真的 check 一直走到开位真的登记，它的核和内存都要扣掉。
    开位那一头也是真的：选核、登记、permit、enter，读的就是 check 留下的那几个目录。"""

    def setUp(self):
        super().setUp()
        self.folder(self.home/"authority/approvals"/self.RUN)
        self.folder(self.nodeb/"nodeb-eval/authority/approvals")
        self.folder(self.nodeb/"commitments")
        (self.nodeb/"commitments/.admission.lock").touch(mode=0o600)
        self.w = seats.World(self.home/"site.lock")             # team-alpha 和站点服务拿的是同一把锁
        self.addCleanup(self.w.close)
        self.scope = dict(exclusive_scope="cores")
        tickets = EvalFacts(self.nodeb/"nodeb-eval", self.home, self.work, Mock(side_effect=ValueError), lambda run: self.verified,
                            lambda v: {**long_resources.proof(v), **self.scope}, lambda c: {c % 12, c % 12+12}, lambda run: False, "8:1", lambda p: "8:2")
        self.w.eval = tickets, OriginalEntrance(self.nodeb/"commitments"), lambda: int(time.time())
        self.w.busy_cores = {7, 8, 9}                           # 挑不出另外四个核，除非用例另说

    def checked(self):
        """看过了，还没有放行：缺一个核，票没有用掉，NODEB 上留着一个空的运行目录。"""
        self.after["check"] = lambda: self.idle.remove(2)
        self.round()
        self.assertEqual(self.asked, ["check", "arm"])
        self.untouched()
        self.idle.append(2)

    def places(self):
        return [e["cores"] for e in self.w.book()["snapshot_v1"]["entries"] if e["kind"] == "lf_dev"]

    def test_no_seat_on_its_cores_until_it_can_no_longer_start(self):
        self.checked()
        self.w.ctl("open", "5")
        self.w.second(60)
        self.assertEqual((self.places(), self.w.rows(), self.w.units), ([], {}, 0))
        self.later(700)                                         # 过了它最晚的起跑时间
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), [[0, 2, 4, 5]])

    def test_a_seat_that_may_choose_takes_others_and_its_memory_is_kept(self):
        self.w.busy_cores = set()
        self.checked()
        seat_floor = (40+16)*1024 + self.w.unit.runner_max//(1<<20) + 128
        self.w.free_mib = seat_floor+self.MEMORY+127            # 差 1 MiB，长票也有 128 MiB 管理增量
        self.w.ctl("open", "5")
        self.w.second(60)
        self.assertEqual((self.places(), self.w.starts), ([], []))
        self.w.free_mib += 1
        self.w.until("EXECUTING", most=200)
        self.assertEqual(self.places(), [[4, 5, 6, 7]])

    def test_a_seat_booked_first_does_not_start_beside_it(self):
        """开位已经登记、还没有起，长票这时签好、看过，后来又真的放行。"""
        approval = self.home/"authority/approvals"/self.RUN
        approval.rmdir()
        self.w.ctl("open", "5")
        while not self.places():
            self.w.second()
        self.folder(approval)
        self.checked()
        self.w.second(120)
        self.assertEqual(self.w.starts, [])
        self.round()                                            # 真的放行：从这里起它是台账里的一行
        self.assertEqual(self.sent, ["condor_release"])
        self.w.second(120)
        self.assertEqual((self.w.starts, [r["run"] for r in self.w.eval[0].rows(int(time.time()))[0]]), ([], [self.RUN]))

    def test_no_seat_beside_a_ticket_for_the_whole_node(self):
        """预约里没有写明只要自己的核：签了、还没起跑，也和起跑以后一样是整机独占。能从八个核里挑也不开。"""
        self.w.busy_cores = set()
        self.scope = {}
        self.checked()
        self.w.ctl("open", "5")
        self.w.second(60)
        self.assertEqual((self.places(), self.w.rows(), self.w.units), ([], {}, 0))
        self.later(700)
        self.w.until("EXECUTING", most=200)

    def test_no_seat_while_the_replacement_of_a_ticket_is_half_done(self):
        """换签断在两次改名之间，只剩 .old：能从八个核里挑也不开，过了多久都一样。改回去以后，按那张票自己的时间算。"""
        self.w.busy_cores = set()
        self.checked()
        place = self.home/"authority/approvals"/self.RUN
        old = place.rename(place.with_name("."+self.RUN+".old"))
        self.w.ctl("open", "5")
        self.w.second(60)
        self.assertEqual((self.places(), self.w.rows(), self.w.units), ([], {}, 0))
        self.later(700)
        self.w.second(60)
        self.assertEqual((self.places(), self.w.rows(), self.w.units), ([], {}, 0))
        old.rename(place)
        self.w.until("EXECUTING", most=200)

    # ---- 签发文件落位和席位最后入场，谁先谁后

    def papers(self, cores=(0, 2)):
        """落位那一步要的几样。它前面的核对在 test_generic_jobs，这里的锁、改名和席位的占用都是真的。"""
        self.place = self.home/"authority/approvals"/self.RUN
        self.place.rmdir()
        self.site.rmdir()
        fresh, old = (self.place.with_name("."+self.RUN+end) for end in (".new", ".old"))
        self.folder(fresh)
        (fresh/"request.json").write_text("{}")
        self.on(dev_hooks, "site", lambda: light.EvalLight(pool, light.CORES, self.w.root/"ledger/dev-occupancy.json", lambda: "a"*64, clock=self.w.clock, group=self.unit))
        self.on(dev_hooks, "install_site", lambda provider: None)
        for name, value in dict(LONG=self.home, SHORT=self.nodeb/"nodeb-eval").items():
            self.on(receive, name, value)
        self.on(long_ticket, "accepted", lambda *a: self.verified)
        spec = dict(resources=dict(cpus=2, memory_mib=self.MEMORY))
        return lambda: receive.publish(spec, self.RUN, "long", {"reservation.json": json.dumps(dict(cores=list(cores)))}, self.place, fresh, old)

    def at_the_last_look(self, act):
        """席位进场前最后一次核对刚回来、CONSUMED 还没写的那一刻。"""
        import lf_site_v1
        seen, real = [], lf_site_v1.reserve

        def reserve(ledger, contract, res, sample, clock, existing=False, **more):
            out = real(ledger, contract, res, sample, clock, existing, **more)
            if existing:
                seen.append(contract)
                if len(seen) == 2:
                    act()
            return out
        self.on(lf_site_v1, "reserve", reserve)
        self.w.ctl("open", "5")

    def test_a_ticket_signed_after_the_last_look_meets_the_seat(self):
        publish, said, started = self.papers(), [], threading.Event()

        def sign():
            started.set()
            try:
                publish()
                said.append("sealed")
            except ValueError as why:
                said.append(str(why))
        other = threading.Thread(target=sign)

        def act():
            other.start()
            started.wait(5)
            other.join(.5)
            self.assertEqual((said, self.place.exists()), ([], False))          # 它在等同一把锁
        self.at_the_last_look(act)
        self.w.until("EXECUTING", most=200)
        other.join(10)
        self.assertEqual((said, self.places()), (["the development seat has taken cores of this reservation"], [[0, 2, 4, 5]]))
        self.assertEqual((self.place.exists(), self.site.exists()), (False, False))

    def test_a_ticket_signed_between_the_booking_and_the_start(self):
        """席位登记了、还没入场时落位：撞核的签不进去，席位照常起；不撞核的签进去，两边都看得见，席位也照常起。"""
        for cores, sealed in (([0, 2], False), ([17, 1], False), ([1, 3], True)):
            with self.subTest(cores):
                self.setUp()
                publish, said = self.papers(cores), []
                self.on(long_resources, "proof", lambda v: dict(cores=cores, protected_threads=[], peer_clearance="msg_"+"0"*12))
                real = self.w.service.enter

                def enter(*a):
                    self.w.service.enter = real
                    try:
                        publish()
                        said.append("sealed")
                    except ValueError as why:
                        said.append(str(why))
                    return real(*a)
                self.w.service.enter = enter
                self.w.ctl("open", "5")
                self.w.until("EXECUTING", most=200)
                self.assertEqual((said, self.place.exists()), (["sealed"] if sealed else ["the development seat has taken cores of this reservation"], sealed))

    def test_signing_while_the_lock_is_busy_leaves_nothing(self):
        publish, clock = self.papers(), [0.0]

        def sleep(seconds):
            clock[0] += seconds
        self.on(site_pool, "time", SimpleNamespace(time=time.time, monotonic=lambda: clock[0], sleep=sleep))
        with open(self.home/"site.lock") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertRaisesRegex(ValueError, "still busy", publish)
        self.assertEqual((self.place.exists(), self.site.exists()), (False, False))
        publish()
        self.assertEqual((self.place.exists(), self.names(self.site)), (True, []))


if __name__ == "__main__":
    unittest.main()

"""reboot_watch.py 每五分钟看一次时做什么。机器全是假的，不碰现役。真流程的离线试跑见 docs/REBOOT.md。"""
from tests.runtime_fixture import RUNTIME
import contextlib, fcntl, hashlib, io, json, os, runpy, shutil, subprocess, sys, tempfile, time, types, unittest, unittest.mock
from pathlib import Path
from tests.test_cold_start import never_sent, sealed
HERE = RUNTIME / "recovery"; g = runpy.run_path(str(HERE/"reboot_watch.py"), run_name="try")["main"].__globals__
top = Path(os.path.realpath(tempfile.mkdtemp(prefix="tick."))); T0 = int(time.time())-90000
LEDGER = dict(queue=[], history=[["j2", "4", "1", "0"], ["j1", "4", "1", "0"]], journal=["a"], ready=["a.json"], runs={"r1": ["finished.json"]})
SAY = g["say"]; g.update(say=lambda words: None, START=0, AGAIN=0)
class Fake:
    def __init__(self, mode="recover", tries=2, until=T0+10**7):
        self.state = Path(tempfile.mkdtemp(prefix="s.", dir=top)); self.boots = dict(mac="M1", guest="G1", nodeb="P1"); self.at = dict(mac=1, guest=1, nodeb=1); self.bad = None; self.off = set(); self.posts, self.screen, self.closed, self.asked, self.tried = [], [], 0, 0, []; self.results = []; self.can_post = True; self.engine, self.busy = True, False; self.jobs = 0; self.ups = []; self.woken = 0; self.seen_guest = "dead"; self.wakes = None; self.noted = []; self.now_phase, self.orders, self.refuse = "trial", [], False
        self.ledger_now = json.loads(json.dumps(LEDGER)); self.write(mode, tries, until); self.t = T0; self.cold = {"read": lambda p: Path(p).read_bytes(), "agent": lambda: None, "Later": g["COLD"]["Later"]}
    def write(self, mode, tries, until): (self.state/"authority.json").write_text(json.dumps(dict(go="msg_"+"0"*12, mode=mode, tries=tries, not_after=until))); (self.state/"authority.json").chmod(0o600)
    def boot(self, name):
        if name in self.off: raise OSError(name+" is off")
        return dict(id=self.boots[name], at=self.at[name])
    def mac_boot(self): return self.boot("mac")
    def guest_boot(self): return self.boot("guest")
    def host_do(self, site, action, extra=None, seconds=0):
        if action == "note": self.noted.append(extra["facts"]); return {}
        if action == "up": self.ups.append(site); return dict(started=["ep"])
        assert action == "look"; self.asked += 1; return dict(boot=self.boot(site), engine=self.engine, busy=self.busy)
    def law(self): return dict(ep_containers=dict(nodeb="e"*64), code={"a": "b"})
    def under(self): return self.jobs
    def guest(self):
        """Up, or what the test says, or one thing after the other. None: it cannot be told."""
        if "guest" not in self.off: return "up"
        now = self.seen_guest.pop(0) if type(self.seen_guest) is list else self.seen_guest
        if now is None: raise g["No"]("Docker 不应答，但虚拟机还在")
        return now
    def wake(self):
        assert self.guest() == "dead" and self.state.joinpath("state.json").exists() and len(json.loads((self.state/"state.json").read_bytes())["woken"]) > 0, "counted before it begins"
        self.woken += 1
        if self.wakes: self.off.discard("guest"); self.restart("guest"); return
        raise g["No"]("拉过了，Docker 还没应答")
    def phase(self): return self.now_phase
    def order_to(self, host, argv, seconds):
        self.orders.append((host, argv))
        if self.refuse: raise g["No"]("退出码 1")
    def inside(self, *a): self.boot("guest"); return ""
    def gate_open(self): return True
    def ledger(self): return self.ledger_now
    def fences(self): return {}
    def post(self, firing, words, since):
        if not self.can_post: raise OSError("no Alertmanager")
        self.posts.append((firing, words))
    def on_screen(self, words): self.screen.append(words)
    def restart(self, *names):
        for n in names: self.boots[n] += "x"; self.at[n] = self.t; 
        self.bad = "red"
    def tick(self, later=300): self.t += later; return g["tick"](self, self.t)
def recovery(s, go, good, case, note, save):
    s.tried.append((s.t, g["earliest"](good, case["what"]))); assert json.loads((s.state/"state.json").read_bytes())["case"]["tries"] == len(s.tried), "counted before it begins"
    r = s.results.pop(0)
    if r == "ok": s.bad = None; return dict(batch="b1", until=1, renewal="r13", seconds=9)
    raise r
def shut_door(s, go, good, case, save): s.closed += 1
REAL = {name: g[name] for name in ("well", "recover", "shut_door", "shut_again")}
g.update(well=lambda s: s.bad, recover=recovery, shut_door=shut_door, shut_again=lambda s, go, case, save: "")
P, F = g["Person"], ValueError


def ok(*words):
    """每一句是一条用例的名字，断言都在它前面。"""


class Touched(BaseException):
    """像断电：后面的一句都不跑。"""


class RebootWatchTest(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(top)

    def test_the_log_says_the_day(self):
        with contextlib.redirect_stdout(io.StringIO()) as out: SAY("新批已签")
        self.assertRegex(out.getvalue(), r"^\d\d-\d\d \d\d:\d\d:\d\dZ 新批已签\n$")

    def test_the_two_files_belong_together(self):
        self.assertEqual("sha256:" + hashlib.sha256((HERE / "reboot_host.py").read_bytes()).hexdigest(), g["HOST"])

    def test_what_else_is_started_after_a_restart(self):
        """总开关还是测试期就什么都不起；已交接才起，只对重启过的那台，没起来要报。"""
        rows = [{"id": "one", "host": "nodeb", "phase": "handed-over", "timeout": 5, "argv": ["/x"]}]
        real, g["load"] = g["load"], lambda path, plain: rows if path.name == "after-boot.json" else real(path, plain)
        self.addCleanup(g.update, load=real)
        for phase, which, refuse in (("trial", "nodeb", False), ("handed-over", "mac", False), ("handed-over", "nodeb", False), ("handed-over", "nodeb", True)):
            s = Fake()
            s.tick()
            s.restart(which)
            s.now_phase, s.refuse, s.results = phase, refuse, ["ok"]
            self.assertIsNone(s.tick()["case"])
            self.assertEqual(s.orders, [("nodeb", ["/x"])] if (phase, which) == ("handed-over", "nodeb") else [])
            self.assertEqual([firing for firing, _ in s.posts], [True] if refuse else [])

    def test_what_is_started_whatever_the_phase(self):
        rows = [{"id": "one", "host": "nodeb", "phase": "any", "timeout": 5, "argv": ["/x"]}]
        real, g["load"] = g["load"], lambda path, plain: rows if path.name == "after-boot.json" else real(path, plain)
        self.addCleanup(g.update, load=real)
        for phase in ("trial", "handed-over"):
            s = Fake()
            s.tick()
            s.restart("nodeb")
            s.now_phase, s.results = phase, ["ok"]
            self.assertIsNone(s.tick()["case"])
            self.assertEqual(s.orders, [("nodeb", ["/x"])])

    def test_the_phase_is_the_trial_unless_the_file_says_otherwise(self):
        """和 integration/phase.py 的 valid() 逐个样本对过：缺一个字段、多一个字段、类型差一点，都是测试期。"""
        sys.path.insert(0, str(HERE.parents[2]))
        self.addCleanup(sys.path.remove, str(HERE.parents[2]))
        from integration import phase
        home = Path(tempfile.mkdtemp(prefix="p.", dir=top))
        read = lambda: g["Site"].phase(type("S", (), {"home": home}))
        self.assertEqual(read(), "trial")
        good = {"schema": "agent-infra.phase/1", "phase": "handed-over", "allow": ["slot"], "changed_at": 5, "go": "msg"}
        rows = [good, {**good, "allow": []}, {**good, "phase": "trial", "go": None}, [], None, "handed-over", {**good, "more": 1}]
        rows += [{key: value for key, value in good.items() if key != gone} for gone in good]
        rows += [{**good, key: value} for key, value in (("schema", "other"), ("phase", "handed over"), ("allow", "slot"), ("allow", [""]), ("allow", [1]), ("allow", None), ("changed_at", "5"), ("changed_at", True), ("changed_at", 5.0), ("go", ""), ("go", None), ("go", 7))]
        for number, row in enumerate(rows):
            with self.subTest(row=row):
                want = "handed-over" if number < 2 else "trial"
                (home / "phase.json").write_text(json.dumps(row))
                self.assertEqual((read(), phase.read(home / "phase.json")["phase"]), (want, want))
        (home / "phase.json").write_text("{")
        self.assertEqual(read(), "trial")

    def test_after_boot_list_host_runs_once_on_mac_or_guest_and_logs_recovered(self):
        """host 写成 [mac, guest] 时，Mac 或虚拟机或两者一起重启都只跑一次，仅 NODEB 重启不跑；cases.log 记下 recovered。"""
        rows = [{"id": "budget", "host": ["mac", "guest"], "phase": "any", "timeout": 180, "argv": ["/b"]}]
        real, g["load"] = g["load"], lambda path, plain: rows if path.name == "after-boot.json" else real(path, plain)
        self.addCleanup(g.update, load=real)
        for which, want_orders, refuse in (
            (("nodeb",), [], False),
            (("mac",), [("mac", ["/b"])], False),
            (("guest",), [("mac", ["/b"])], False),
            (("mac", "guest"), [("mac", ["/b"])], False),
            (("guest",), [("mac", ["/b"])], True),
        ):
            with self.subTest(which=which, refuse=refuse):
                s = Fake()
                s.tick()
                s.restart(*which)
                s.refuse, s.results = refuse, ["ok"]
                self.assertIsNone(s.tick()["case"])
                self.assertEqual(s.orders, want_orders)
                self.assertEqual([firing for firing, _ in s.posts], [True] if refuse else [])
                log = json.loads((s.state / "cases.log").read_text())
                self.assertEqual(log["state"], "done")
                self.assertEqual(log["recovered"]["go"], "msg_" + "0" * 12)

    def test_order_to_includes_stderr_reason_on_nonzero_exit(self):
        site = type("S", (), {"ssh": lambda self: []})()
        argv = [sys.executable, "-c", "import sys; sys.stderr.write('拒绝：条件不足\\n'); sys.exit(1)"]
        with self.assertRaisesRegex(g["No"], "退出码 1：拒绝：条件不足"):
            g["Site"].order_to(site, "mac", argv, 5)

    def test_what_the_installer_waits_for(self):
        now, fine = 10**9, {"at": 10**9 - 60, "bad": None, "case": None}
        self.assertTrue(g["looked"](fine, {"at": 1}, now))
        self.assertTrue(g["looked"]({**fine, "bad": g["PAUSED"]}, None, now))
        for st, good in (({}, None), (fine, None), ({**fine, "at": now - 700}, {"at": 1}), ({**fine, "bad": "监督器没在跑"}, {"at": 1}), ({**fine, "bad": g["PAUSED"] + "、supervisor"}, {"at": 1}), ({**fine, "case": {"state": "waiting"}}, {"at": 1})):
            self.assertFalse(g["looked"](st, good, now), st)

    def test_from_tick_to_tick(self):
        s = Fake(); st = s.tick(); assert st["case"] is None and json.loads((s.state/"last-good.json").read_bytes())["boots"] == s.boots; n = s.asked; [s.tick() for _ in range(5)]; assert s.asked == n and not s.posts and not s.closed; ok("all well: writes it down, asks NODEB once a day, says nothing")
        s.bad = "red"; st = s.tick(); assert st["case"] is None and not s.closed and not s.posts and not s.tried; ok("red without a restart: leaves it alone")
        s = Fake(); s.tick(); s.bad = "red"; s.off = {"nodeb"}; s.asked = 0; [s.tick() for _ in range(6)]; assert s.asked == 6; [s.tick() for _ in range(12)]; assert s.asked == 10 and not s.closed; ok("a silent NODEB is asked six times, then every 15 minutes, and nothing is closed for it")
        for names in (("mac", "guest"), ("nodeb",), ("mac", "guest", "nodeb"), ("guest",)):
            s = Fake(); s.tick(); s.restart(*names); s.results = ["ok"]; st = s.tick(); assert len(s.tried) == 1 and s.closed == 1 and st["case"] is None and json.loads((s.state/"last-good.json").read_bytes())["boots"] == s.boots and s.posts == []
            st = s.tick(); assert len(s.tried) == 1 and st["bad"] is None; log = json.loads((s.state/"cases.log").read_text()); assert set(log["what"]) == set(names); ok("restart of", "+".join(names), "recovered at the first try, quietly, and not again")
        s = Fake(); s.tick(); s.restart("nodeb"); s.results = [F("x"), F("y")]; st = s.tick(); assert st["case"]["state"] == "waiting" and not s.posts; st = s.tick(); assert st["case"]["state"] == "gave up" and "y" in st["case"]["why"] and s.posts[-1][0]; [s.tick() for _ in range(50)]; assert len(s.tried) == 2 and len(s.posts) == 51; ok("two tries, then never again; the alert stays up")
        s.restart("mac"); s.tick(); assert len(s.tried) == 2; ok("another restart after giving up does not start it again"); s.bad = None; st = s.tick(); assert st["case"] is None and s.posts[-1][0] is False; ok("put right by a person: noticed, alert withdrawn")
        s = Fake(tries=1); s.tick(); s.restart("mac"); s.results = [F("x")]; assert s.tick()["case"]["state"] == "gave up"; ok("one try if the order says one")
        s = Fake(); s.tick(); s.restart("mac"); s.results = [P("x")]; st = s.tick(); [s.tick() for _ in range(5)]; assert st["case"]["state"] == "person" and len(s.tried) == 1 and s.posts[0][0]; ok("something for a person: one try, no second")
        s = Fake(); s.tick(); s.restart("mac"); st = json.loads((s.state/"state.json").read_bytes()); st["case"] = dict(what={"mac": s.mac_boot()}, since=s.t, tries=2, state="waiting", why=""); (s.state/"state.json").write_text(json.dumps(st)); st = s.tick(); assert st["case"]["state"] == "gave up" and not s.tried; ok("a try that never came back counts")
        s = Fake(mode="watch"); s.tick(); s.restart("mac"); st = s.tick(); assert st["case"]["state"] == "person" and s.closed == 1 and not s.tried and s.posts; ok("order says watch: closes and calls, does not recover")
        s = Fake(until=T0+400); s.tick(); s.restart("mac"); st = s.tick(); assert st["case"]["state"] == "gave up" and not s.tried and not s.closed and s.posts; ok("the order has ended: calls, and touches nothing")
        s = Fake(); s.tick(); s.restart("mac", "nodeb"); s.off = {"nodeb"}; st = s.tick(); assert st["case"]["state"] == "waiting" and s.closed == 1 and not s.tried; [s.tick() for _ in range(10)]; assert not s.posts; [s.tick() for _ in range(3)]; assert s.posts and not s.tried; s.off = set(); s.results = ["ok"]; [s.tick() for _ in range(4)]; assert len(s.tried) == 1 and s.posts[-1][0] is False; ok("NODEB waits for its disk password: calls after an hour, waiting is no try, recovers when it is there")
        s = Fake(); s.tick(); s.restart("mac", "nodeb"); s.off = {"nodeb"}; [s.tick(3600) for _ in range(26)]; assert not s.tried and json.loads((s.state/"state.json").read_bytes())["case"]["state"] == "gave up"; ok("a day of waiting is the end")
        s = Fake(); s.tick(); s.restart("nodeb"); s.busy = True; assert s.tick()["case"]["state"] == "waiting" and not s.tried; s.busy, s.results = False, ["ok"]; s.tick(); assert len(s.tried) == 1; ok("waits for NODEB's own boot unit")
        s = Fake(); s.tick(); s.restart("mac"); s.off = {"guest"}; s.can_post = False; [s.tick() for _ in range(13)]; assert not s.screen; [s.tick() for _ in range(20)]; assert len(s.screen) == 1 and not s.tried; ok("Docker never comes, no alert gets out: one line on the screen, once")
        s = Fake(); s.tick(); at = json.loads((s.state/"last-good.json").read_bytes())["at"]; s.t += 7200; s.restart("mac"); s.results = ["ok"]; s.tick(0); assert s.tried[0][1] == s.at["mac"]-900 > at; ok("only stops younger than 15 minutes before the restart count as left behind by it")
        s = Fake(); s.restart("mac"); s.tick(); assert not s.closed and not s.tried; ok("nothing on file to compare with: does nothing")

    def test_the_ledger(self):
        c = lambda **k: g["compare"](LEDGER, {**json.loads(json.dumps(LEDGER)), **k}); assert c() == ([], []); h = LEDGER["history"]
        assert c(history=[["j3", "4", "1", "0"]]+h) == ([], ["j3"]) and c(runs={**LEDGER["runs"], "r2": []})[1] == ["r2"]; assert all(c(**k)[0] for k in (dict(history=h[:1]), dict(history=[]), dict(history=[["j2", "4", "2", "0"], h[1]]), dict(journal=[]), dict(ready=[]), dict(runs={}), dict(runs={"r1": []})))
        assert g["compare"]({**LEDGER, "queue": [["j9", "5", "0"]]}, LEDGER)[0] and not g["compare"]({**LEDGER, "queue": [["j9", "5", "0"]]}, {**LEDGER, "history": [["j9", "4", "1", "0"]]+h})[0]; ok("the ledger: something new is told, anything lost or changed is for a person")

    def test_whose_stop_it_is(self):
        raw = lambda row: row if type(row) is bytes or row is None else json.dumps(row).encode()
        def j(since=50, mine=None, **k): return g["judge"](types.SimpleNamespace(marks=lambda: {n: (Path("/"+n), raw(row)) for n, row in k.items()}), since, "msg_1", {"pause": mine} if mine else {})
        own = dict(reason="native command failed", utc=100, generation="x"); entry = dict(generation="x", authority="msg_1", closed_at=100, reason="r"); ours = json.dumps(dict(reason="reboot", go="msg_1", at=1, boots={"mac": "M2"}))
        assert j(supervisor=own, entry=entry, pause=ours.encode(), mine=ours) == [(Path("/supervisor"), raw(own)), (Path("/entry"), raw(entry))] and j() == []
        for k in (dict(supervisor={**own, "reason": "maintenance"}), dict(supervisor={**own, "go": "msg_2"}), dict(supervisor=own, since=101), dict(supervisor={**own, "utc": "100"}), dict(supervisor={**own, "reason": "resident schedd restarted during job"}), dict(entry={**entry, "authority": "msg_2"}), dict(entry=entry, since=101), dict(pause=dict(batch="b1")),
                  dict(pause=ours.encode()), dict(pause=ours.encode()+b" ", mine=ours), dict(pause=dict(reason="reboot"), mine=ours), dict(pause=None, mine=ours), dict(supervisor=None), dict(supervisor=b"{"), dict(entry=b"[]"), dict(relays={}), dict(identities={}), dict(relays=None)):
            try: j(**k); raise SystemExit("NOT REFUSED %r" % k)
            except P: pass
        ok("a stop that is older, somebody else's, unreadable, or from a running job is for a person; a pause is ours only by the very bytes that this case has on file")

    def test_work_under_way_and_colima(self):
        s = Fake(); s.tick(); s.restart("mac", "guest"); s.jobs = 1; st = s.tick(); assert st["case"]["state"] == "waiting" and st["case"]["tries"] == 0 and not s.tried and s.ups == ["nodeb", "mac"] and s.posts and "不会重投" in s.posts[0][1] and s.closed == 1; s.tick(); s.jobs = 0; s.results = ["ok"]; st = s.tick(); assert st["case"] is None and len(s.tried) == 1 and s.posts[-1][0] is False; ok("a job was under way: containers and relays come back, called at once, no try; recovers when the queue is empty")
        s = Fake(); s.tick(); s.restart("mac"); s.jobs = 1; [s.tick(3600) for _ in range(26)]; assert not s.tried and json.loads((s.state/"state.json").read_bytes())["case"]["state"] == "person"; ok("a job that never ends is for a person after a day")
        s = Fake(); s.tick(); s.restart("mac"); s.results = [g["Under"]("x"), "ok"]; st = s.tick(); assert st["case"]["tries"] == 0 and st["case"]["state"] == "waiting"; s.tried.clear(); assert s.tick()["case"] is None; ok("a job that came in while it began is no try")
        for names in (("mac", "guest"), ()):
            s = Fake(); s.tick(); s.restart(*names); s.off = {"guest"}; s.seen_guest = "coming"; s.tick(200); assert s.woken == 0; s.seen_guest = "dead"; [s.tick() for _ in range(9)]; assert s.woken == 2 and not s.tried; ok("the guest is down, after a restart of the Mac or without one: it is started twice, not more, and not while it still starts")
        s = Fake(mode="watch"); s.tick(); s.restart("mac", "guest"); s.off = {"guest"}; [s.tick() for _ in range(9)]; assert s.woken == 0; ok("order says watch: Colima is left alone too")
        s = Fake(until=T0+400); s.tick(); s.bad = "red"; s.off = {"guest"}; [s.tick() for _ in range(3)]; assert s.woken == 0; ok("the order has ended: the same")
        s = Fake(); s.tick(); assert s.noted == [{"ep": "e"*64, "code": {"a": "b"}, "wait": 900}]; [s.tick() for _ in range(5)]; assert len(s.noted) == 1; s.law = lambda: dict(ep_containers=dict(nodeb="f"*64), code={"a": "b"}); s.tick(); s.tick(); assert len(s.noted) == 2; ok("what NODEB's boot unit needs is sent once, and again when it changes")

        s = Fake(); s.tick(); s.restart("mac"); s.results = [s.cold["Later"]("x"), "ok"]; st = s.tick(); assert st["case"]["tries"] == 0 and st["case"]["state"] == "waiting" and not s.posts; ok("a switch-over that began meanwhile is no try either")

    def test_a_guest_that_crashed_comes_back_and_the_usual_way_follows(self):
        """Mac 没重启，只有虚拟机崩了：拉起来就先放手，因为 Colima 还要把 Docker 重启一次；五分钟后的下一次才按虚拟机重启恢复。"""
        s = Fake(); s.tick(); s.bad = "red"; s.off = {"guest"}; s.wakes = True; s.results = ["ok"]
        s.tick()
        self.assertEqual((s.woken, s.tried, s.closed), (1, [], 0))
        st = s.tick()
        self.assertEqual((s.woken, len(s.tried), st["case"]), (1, 1, None))
        self.assertEqual(set(json.loads((s.state/"cases.log").read_text())["what"]), {"guest"})
        for crash in (1, 2):                                             # 一天两次，不管隔没隔着恢复；满一天才重新算
            s.bad = "red"; s.off = {"guest"}; s.results = ["ok"]
            s.tick()
            self.assertEqual(s.woken, 2)
        s.tick(86400)
        self.assertEqual(s.woken, 3)

    def test_a_guest_that_may_be_alive_is_left_alone(self):
        for seen in (None, "away", "coming", ["dead", None, "dead", None], ["dead", "coming"], ["dead", "up"], [None, "dead", None, "dead"], ["dead", "away", "dead", "away"]):
            with self.subTest(seen):
                s = Fake(); s.tick(); s.bad = "red"; s.off = {"guest"}; s.seen_guest = seen
                s.tick()
                self.assertEqual((s.woken, s.closed, s.posts), (0, 0, []))
                self.assertFalse(json.loads((s.state/"state.json").read_bytes()).get("woken"), "没动手就不算一次")

    def test_it_counts_only_what_was_really_down_twice_in_a_row(self):
        s = Fake(); s.tick(); s.bad = "red"; s.off = {"guest"}; s.seen_guest = [None, "dead", "dead", "dead"]
        s.tick()
        self.assertEqual(s.woken, 1)


class Real(Fake):
    """真文件、真锁、真的归属判断和关门。只有机器、队列、launchd 和换批以后的事是假的。"""

    def __init__(self, **k):
        super().__init__(**k)
        self.home = self.state/"home"; self.sup, self.legacy, self.identity, self.batches = self.home/"sup", self.home/"legacy", self.home/"identity", self.home/"batches"
        for path in (self.sup/"eval-declared", self.home/"supervisor", self.home/"transport", self.legacy, self.identity, self.batches/"b1"): path.mkdir(parents=True)
        for path in (self.home/"supervisor/queue-mutation.lock", self.sup/"eval-declared/drive.lock", self.identity/".native.lock", self.identity/".tls.lock"): path.touch()
        self.did, self.loaded, self.sv, self.gate = [], (7, "r"), 55, "open"
        self.cold = dict(g["COLD"]); self.cold.update(agent=lambda: self.loaded, AGENT="x", newest=lambda: dict(batch="b1", activated_at=T0-9), BATCHES=self.batches)
        g["COLD"].update(PAUSE=self.sup/"ROTATION-PAUSE")
        g["subprocess"] = types.SimpleNamespace(run=self.launch, DEVNULL=0, PIPE=0, SubprocessError=subprocess.SubprocessError)
        me = self
        @contextlib.contextmanager
        def single_operator(name):
            with open(me.identity/("."+name+".lock")) as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                yield
        self.single_operator = single_operator
    def program(self): self.order, self.w, self.contract = dict(go="msg_"+"9"*12, ep_containers={}), dict(single_operator=self.single_operator), None; self.hot = self.rebind = self.fence = None
    def marks(self): return g["Site"].marks(self)
    def fences(self): return g["Site"].fences(self)
    def supervisor_pid(self): return self.sv
    def supervisor_label(self): return "sv"
    def launch(self, argv, **k):
        self.did.append(argv[1])
        if argv[1] == "bootout": self.loaded = None
        if argv[1] == "kill": self.sv = 0
        return types.SimpleNamespace(returncode=0)
    def everything(self): return {str(p.relative_to(self.home)): p.read_bytes() for p in self.home.rglob("*") if p.is_file()}, self.loaded, self.sv, self.gate, list(self.did)


class NothingIsTouchedTest(unittest.TestCase):
    """审查要的三个反例，和它们周围的几种。走真的 tick、recover、判断和锁，不换替身。"""

    def setUp(self):
        keep = {name: g[name] for name in (*REAL, "subprocess")}
        self.addCleanup(g.update, keep)
        self.addCleanup(g["COLD"].pop, "PAUSE", None)
        g.update(recover=REAL["recover"], shut_door=REAL["shut_door"], shut_again=self.never)

    def never(self, *unused):
        raise AssertionError("shut_again after a refusal")

    def by_hand(self, s):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return g["by_hand"](s, "msg_"+"1"*12, json.loads((s.state/"last-good.json").read_bytes()), s.t), out.getvalue()

    def test_by_hand_with_the_same_boot_ids(self):
        """同一开机编号下手工 recover：监督器不停，计划、入口和续期程序都不动。"""
        s = Real()
        s.tick()
        was = s.everything()
        for bad in (None, "red"):                       # 红不红都一样，没有重启就不做
            s.bad = bad
            with self.assertRaisesRegex(g["No"], "没有机器重启过"):
                self.by_hand(s)
        self.assertEqual(s.everything(), was)
        self.assertFalse(s.ups)
        s.off = {"nodeb"}
        with self.assertRaisesRegex(g["No"], "没有应答"):
            self.by_hand(s)
        self.assertEqual(s.everything(), was)

    def test_by_hand_after_the_order_has_ended(self):
        s = Real(until=T0+400)
        s.tick()
        s.restart("nodeb")
        s.t += 600
        was = s.everything()
        with self.assertRaisesRegex(g["No"], "授权已到期"):
            self.by_hand(s)
        self.assertEqual(s.everything(), was)

    def test_by_hand_with_a_job_or_a_ticket(self):
        """真的重启过，但还有作业、短票没收尾、站里有进程：监督器先不停。"""
        for change, want in (("job", "队列里有 1 个作业"), ("ticket", "短票没收尾"), ("inside", "别的进程"), ("ledger", "少了东西")):
            with self.subTest(change):
                s = Real()
                s.tick()
                s.restart("nodeb")
                s.host_do = lambda site, action, *a, **k: dict(boot=s.boot("nodeb"), engine=True, busy=False, boxes=dict(ep=dict(running=True)))
                supervisor = types.SimpleNamespace(pending=lambda: "j" if change == "ticket" else None)
                def quiet(prod, sites):
                    if change == "inside": raise s.cold["Later"]("里面还有别的进程")
                s.cold.update(production=lambda *a: (None, types.SimpleNamespace(supervisor=supervisor)), tickets=lambda *a: None, undeveloped=lambda sup: None, quiet=quiet)
                if change == "job": s.ledger_now["queue"] = [["j9", "2", "1"]]
                if change == "ledger": s.ledger_now["journal"] = []
                was = s.everything()
                code, words = self.by_hand(s)
                self.assertEqual(code, 1, words)
                self.assertIn(want, words)
                self.assertEqual(s.everything(), was)

    def test_a_long_ticket_that_was_never_sent(self):
        """它不会有 retired.json，恢复不能因此停下。别的没收尾的长票照旧交给人。"""
        run = "infra-probe-no-release"
        def full(s): s.cleared = []
        def known(s): s.known = b"submit@submit#9.0#1\n"
        def sent(s): sealed(s.sup/"eval-long/runs"/run/"send-intent.json", {})
        for spoil in (None, full, known, sent):
            with self.subTest(spoil and spoil.__name__):
                s = Real(); s.program(); s.contract = types.SimpleNamespace(GENERATION="fixture"); s.cleared, s.known = [run], b""
                never_sent(s.sup/"eval-long", g["COLD"]["OPEN"], int(time.time()), run=run)
                sealed(s.sup/"eval-long/active.json", {"schema": "agentinfra.long-idle/1", "generation": "fixture"})
                if spoil: spoil(s)
                s.host_do = lambda site, action, *a, **k: dict(engine=True, boxes=dict(ep=dict(running=False, dev=False)), **(dict(long_empty=s.cleared) if site == "nodeb" else {}))
                supervisor = types.SimpleNamespace(pending=lambda: None, submit_exec=["/fixture/submit"])
                s.cold.update(production=lambda *a: (None, types.SimpleNamespace(supervisor=supervisor)), undeveloped=lambda sup: None)
                history = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=s.known), PIPE=-1, DEVNULL=-3)
                with unittest.mock.patch.dict(g["COLD"], LONG=s.sup/"eval-long", subprocess=history), unittest.mock.patch.dict(g, sites_fit=lambda *a: None):
                    if spoil:
                        with self.assertRaisesRegex(P, "有一张长票没收尾"): g["resting"](s, dict(batch="b1"), dict(ledger=LEDGER))
                    else:
                        self.assertEqual(g["resting"](s, dict(batch="b1"), dict(ledger=LEDGER)), (s.ledger_now, []))

    def test_a_station_that_has_just_started(self):
        """执行服务刚起来时先不应答，接着自己跑分。等它静下来，不算失败；一直有别的进程才是有作业，闸门没关照旧拒绝。"""
        silent, bench, gate = ValueError("执行容器里看不到常驻进程"), g["COLD"]["Later"]("里面还有别的进程"), ValueError("闸门不是全关")
        for answers, wait, want in (((silent, bench, bench, None), 90, None), ((None, silent, None, None), 90, None), ((bench,), 0, (g["Under"], "别的进程")), ((None, gate), 0, (ValueError, "闸门不是全关"))):
            with self.subTest([str(a) for a in answers]):
                s = Real(); left = list(answers)
                def answer(prod, sites):
                    no = left.pop(0) if left else None
                    if no: raise no
                s.host_do = lambda site, action, *a, **k: dict(engine=True, boxes=dict(ep=dict(running=True)))
                s.cold.update(production=lambda *a: (None, types.SimpleNamespace(supervisor=types.SimpleNamespace(pending=lambda: None))), tickets=lambda *a: None, undeveloped=lambda sup: None, quiet=answer, shut=answer)
                s.program()
                with unittest.mock.patch.dict(g, sites_fit=lambda *a: None, START=wait), unittest.mock.patch("time.sleep"):
                    if want is None:
                        self.assertEqual(g["resting"](s, dict(batch="b1"), dict(ledger=LEDGER)), (s.ledger_now, []))
                    else:
                        with self.assertRaisesRegex(*want): g["resting"](s, dict(batch="b1"), dict(ledger=LEDGER))
                self.assertFalse(left)

    def test_what_would_stop_it_half_way_is_asked_first(self):
        """闸门、容器、队列、启动项、两端 broker：以前都是关了门、签了新批以后才核。现在核不过就一样都没动。"""
        def stop(s): s.seen["mac"]["stop"] = True
        def gate(s): s.seen["nodeb"]["gates"]["nodeb/admission/99-gate.conf"] = False
        def no_gate(s): s.seen["nodeb"]["gates"] = {}
        def box(s): s.seen["nodeb"]["boxes"]["relay-gateway"] = dict(running=False, status="dead")
        def queue(s): s.queue = "应答的队列不是登记的那个"
        def agent_file(s): s.cold["moved"] = lambda new: s.cold["need"](False, "启动项换不到新编号")
        def open_gate(s): s.seen["mac"]["boxes"]["ep"]["running"] = True; s.effective = "nodeb 正在用的闸门不是全关"
        def helpers(s): s.hot.check_native_recovery = lambda prod: s.cold["need"](False, "少了恢复用的函数")
        def broker(site):
            def change(s): s.refuse_broker = site
            return change
        def empty(s): s.folder = "empty"                                  # NODEB 上的空目录，执行容器是两个槽的
        def empty_three(s): s.folder, s.seen["nodeb"]["boxes"]["ep"]["dev"] = "empty", True
        def empty_running(s): s.folder, s.slots = "empty", 2; s.seen["nodeb"]["boxes"]["ep"].update(running=True, dev=True)
        def empty_running_three(s): s.folder, s.slots = "empty", 3; s.seen["nodeb"]["boxes"]["ep"].update(running=True, dev=False)
        cases = ((None, None), (empty, None), (empty_running, None), (stop, "停止标记"), (gate, "闸门没关"), (no_gate, "闸门没关"), (box, "起不了"), (queue, "不是登记的那个"), (agent_file, "新编号"), (open_gate, "闸门不是全关"), (helpers, "少了恢复用的函数"),
                 (broker("mac"), "mac broker"), (broker("nodeb"), "nodeb broker"), (empty_three, "空目录"), (empty_running_three, "空目录"))
        for change, want in cases:
            with self.subTest(change and change.__name__, want=want):
                s = Real(); s.tick(); s.restart("nodeb")
                s.seen = {site: dict(engine=True, busy=False, boot=s.boot(site), stop=False, gates={}, boxes={"ep": dict(running=False, status="exited", dev=False), "relay-gateway": dict(running=False, status="exited", dev=False)}, broker=dict(pid=5)) for site in ("mac", "nodeb")}
                s.seen["nodeb"]["gates"] = {"nodeb/admission/99-gate.conf": True}
                s.queue = s.effective = s.refuse_broker = s.folder = None; s.slots = 2; asked = []; plain = s.program
                def program(s=s, plain=plain): plain(); s.contract = types.SimpleNamespace(GENERATION="fixture"); s.hot = s.fix
                s.fix = types.SimpleNamespace(check_native_recovery=lambda prod: None); s.hot = s.fix; s.program = program; s.guest_broker = lambda: 4; s.plan = dict; s.law = lambda: dict(short_broker_pids=dict(mac=1, nodeb=2), ep_containers=dict(mac="m", nodeb="e"))
                (s.legacy/"live-policy.json").write_text("{}"); (s.legacy/"live-policy.json").chmod(0o600)
                s.host_do = lambda site, action, *a, s=s, **k: s.seen[site] if action == "look" else self.fail(action)
                def shut(prod, sites, s=s):
                    s.cold["need"](not s.effective, s.effective)
                    for site in sites: (s.cold["FEWER"].add if s.slots < 3 else s.cold["FEWER"].discard)(site)
                def one(site, batch, lease, law, look, *more, s=s):
                    asked.append(site); self.assertTrue(look); self.assertEqual(law["short_broker_pids"][site], dict(mac=4, nodeb=5)[site])
                    s.cold["need"](s.refuse_broker != site, site+" broker 不是登记的那一个")
                    s.cold["need"](site != "nodeb" or s.folder != "empty" or site in s.cold["FEWER"], "空目录")
                supervisor = types.SimpleNamespace(pending=lambda: None)
                s.cold.update(production=lambda *a: (None, types.SimpleNamespace(supervisor=supervisor)), tickets=lambda *a: None, undeveloped=lambda sup: None, quiet=lambda *a: None, shut=shut, broker=one, FEWER=set(), free=lambda: s.home/"next", moved=lambda new: b"",
                              patiently=lambda seconds, words, probe: probe())
                def pins(who, plan, policy, s=s): s.cold["need"](not s.queue, s.queue)
                if change: change(s)
                was = s.everything()
                with unittest.mock.patch.dict(g, queue_pins=pins, close=self.touched):
                    if want is None:
                        with self.assertRaises(Touched): self.by_hand(s)
                        self.assertEqual(asked, ["mac", "nodeb"])
                    else:
                        code, words = self.by_hand(s)
                        self.assertEqual(code, 1, words); self.assertIn(want, words)
                self.assertEqual(s.everything(), was)

    def touched(self, *unused):
        raise Touched                                                    # 问完了，正要动第一处

    def test_nodeb_says_what_a_container_was_made_with(self):
        h = runpy.run_path(str(HERE/"reboot_host.py"), run_name="host")["main"].__globals__
        for mounts, dev in (([], False), (["/run/agent-infra/admission"], False), (["/run/agent-infra/admission", "/run/agentinfra/lf-dev-admission"], True)):
            row = [dict(Id="e", Name="/ep", State=dict(Running=False, StartedAt="", ExitCode=0, Status="exited"), Mounts=[dict(Destination=one) for one in mounts])]
            end = types.SimpleNamespace(docker=lambda *a: json.dumps(row))
            self.assertEqual(h["End"].box(end, "e"), dict(name="ep", running=False, started="", exit=0, status="exited", dev=dev))

    def test_nodeb_says_which_long_run_folders_are_empty(self):
        h = runpy.run_path(str(HERE/"reboot_host.py"), run_name="host")["main"].__globals__
        root = Path(tempfile.mkdtemp(prefix="nodeb.", dir=top))
        end = types.SimpleNamespace(engine_up=lambda: False, gates=dict, envelope=dict(not_after=1), socket=root/"no", loaded=dict, service=lambda role: ("", 0))
        h.update(ROOT=root, BASE=root, End=lambda site, code: end, boot_of=lambda site: {}, private=lambda path: b'{"active": "b1"}')
        self.assertNotIn("long_empty", h["look"]("nodeb", {}))
        for name in ("run-empty", "run-full"): (root/"eval-long/runs"/name).mkdir(parents=True)
        (root/"eval-long/runs/run-full/.part").touch(); (root/"eval-long/runs/run-file").touch(); (root/"eval-long/runs/run-link").symlink_to(root/"eval-long/runs/run-empty")
        self.assertEqual(h["look"]("nodeb", {})["long_empty"], ["run-empty"])
        self.assertNotIn("long_empty", h["look"]("mac", {}))

    def test_a_switch_over_under_way_and_the_installers_pause(self):
        """只有 NODEB 重启，Mac 正在换批，安装程序的暂停也立着：续期程序不撤，暂停不动，什么都不关。"""
        s = Real()
        s.tick()
        theirs = json.dumps(dict(phase="whole-install", go="msg_"+"5"*12, seal="sha256:"+"5"*64)).encode()
        (s.sup/"ROTATION-PAUSE").write_bytes(theirs)
        s.restart("nodeb")
        was = s.everything()
        with s.single_operator("native"), s.single_operator("tls"):      # 换批自己拿的锁
            st = s.tick()
            self.assertEqual((st["case"]["state"], st["case"]["tries"]), ("waiting", 0))
            self.assertIn("正在签发或换批", st["case"]["why"])
            self.assertEqual(s.everything(), was)
            s.tick()
            self.assertTrue(s.tick()["case"] and s.posts)                # 十分钟还没完就告警
            self.assertEqual(s.everything(), was)
        st = s.tick()                                                    # 换批完了，暂停还是别人的
        self.assertEqual(st["case"]["state"], "person")
        self.assertIn("不是这次恢复立的", st["case"]["why"])
        self.assertEqual(s.everything(), was)
        s.tick()
        self.assertEqual(s.everything(), was)
        self.assertEqual((s.sup/"ROTATION-PAUSE").read_bytes(), theirs)

    def test_only_one_of_the_locks(self):
        for path in (".native.lock", ".tls.lock"):
            s = Real()
            s.tick()
            s.restart("nodeb")
            was = s.everything()
            with open(s.identity/path) as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                s.tick()
            self.assertEqual(s.everything(), was, path)

    def test_a_switch_over_that_broke_off(self):
        s = Real()
        s.tick()
        s.restart("nodeb")
        (s.batches/"b2").mkdir()
        (s.batches/"b2/a2-hot-attempt.json").write_text(json.dumps(dict(at=T0)))
        was = s.everything()
        st = s.tick()
        self.assertEqual(st["case"]["state"], "person")
        self.assertIn("换批的半路", st["case"]["why"])
        self.assertEqual(s.everything(), was)

    def test_an_empty_boot_id_is_no_answer(self):
        """空的开机编号不算变了，也不会被记成「一切正常」时的编号。"""
        for name in ("mac", "guest", "nodeb"):
            for empty in ("", None, " ", "\n"):
                with self.subTest(name=name, empty=empty):
                    s = Real()
                    s.tick()
                    good = (s.state/"last-good.json").read_bytes()
                    s.boots[name], s.bad = empty, "red"
                    was = s.everything()
                    st = s.tick()
                    self.assertIsNone(st["case"])
                    self.assertEqual(st["silent"], int(name == "nodeb"))
                    with self.assertRaisesRegex(g["No"], "没有应答"):
                        self.by_hand(s)
                    self.assertEqual(s.everything(), was)
                    s.bad = None
                    if name != "nodeb":
                        with self.assertRaises(g["No"]):
                            s.tick()
                    self.assertEqual(json.loads((s.state/"last-good.json").read_bytes())["boots"], json.loads(good)["boots"])

    def test_a_restart_with_nothing_in_the_way(self):
        """对照：同样的现场没有别人的东西，就立自己的暂停、撤续期程序。暂停写着放行号和开机编号，下一次只按原字节认它。"""
        s = Real()
        s.tick()
        s.restart("nodeb")
        s.busy = True                                    # NODEB 自己的开机单元还在做，先不恢复
        st = s.tick()
        self.assertEqual(st["case"]["state"], "waiting")
        self.assertIsNone(s.loaded)
        raw = (s.sup/"ROTATION-PAUSE").read_bytes()
        self.assertEqual({key: json.loads(raw)[key] for key in ("reason", "go", "boots")}, {"reason": "reboot", "go": "msg_"+"0"*12, "boots": {"nodeb": "P1x"}})
        self.assertEqual(json.loads((s.state/"state.json").read_bytes())["case"]["pause"].encode(), raw)
        self.assertEqual(s.tick()["case"]["state"], "waiting")
        (s.sup/"ROTATION-PAUSE").unlink()
        theirs = json.dumps({**json.loads(raw), "at": 1}).encode()       # 看着一样，字节不同
        (s.sup/"ROTATION-PAUSE").write_bytes(theirs)
        self.assertEqual(s.tick()["case"]["state"], "person")
        self.assertEqual((s.sup/"ROTATION-PAUSE").read_bytes(), theirs)


if __name__ == "__main__":
    unittest.main()

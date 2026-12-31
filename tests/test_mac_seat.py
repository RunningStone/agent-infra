"""Mac 开发位：测试期只记账；交接后按需开、空闲关、坏了就放开；不碰 Runner。账本和平台都是假的，整机读数也是假的。"""
from tests.runtime_fixture import RUNTIME
import importlib.util
import json
import os
import plistlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "config/dual-host-example"
SOURCE = RUNTIME / "dev-slot/mac/mac_seat.py"
about = importlib.util.spec_from_file_location("mac_seat", SOURCE)
seat = importlib.util.module_from_spec(about)
about.loader.exec_module(seat)

REAL = Path(os.environ.get("SEAT_TEST_LEDGER") or RUNTIME / "resident/jobs/mac/ledger.py")
LEDGER = '''
import json, os
def rows(state):
    try:
        with open(os.path.join(state, "ledger.json")) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
def _save(state, now):
    with open(os.path.join(state, "ledger.json"), "w") as f:
        json.dump(now, f)
def put(state, name, row):
    assert set(row) == {"kind", "owner", "cpus", "memory_mib", "disk_mib", "until", "note"}
    _save(state, {**rows(state), name: row})
def drop(state, name, owner):
    now = rows(state); now.pop(name, None); _save(state, now)
'''
JOBS = RUNTIME / "resident/jobs/mac"
HOST = (JOBS / "host.py").read_text(encoding="utf-8") + """

def reading(base, seconds=2):
    import json, pathlib
    return json.loads(pathlib.Path(__file__).with_name("seen.json").read_text())
"""
START = 1767225600
SEND = seat.Seat.send
RUNNER = "runner-example"


class Gate:
    """平台那一侧：照约定的字段回答，到期自动读成 resident。"""
    def __init__(self, clock, slot="mac", runner_name="Mac"):
        self.clock, self.mode, self.until, self.calls, self.down, self.queued, self.race = clock, "resident", None, [], None, 0, 0
        self.slot, self.runner_name = slot, runner_name
        self.wrong = {}
        self.counts = dict.fromkeys(seat.COUNTS, 0)

    def view(self):
        if self.mode == "closed" and self.until <= self.clock():
            self.mode, self.until = "resident", None
        return {"id": self.slot, "mode": self.mode, "residentRunnerId": RUNNER, "closedUntil": self.until, **self.counts}

    def answer(self, method, path, body):
        self.calls.append((method, body and body["mode"]))
        if self.down:
            return self.down, {}
        if path == "/api/runners?mine=1":
            return 200, [{"id": "other", "name": "node-b"}, {"id": RUNNER, "name": self.runner_name, "load": {"queuedRuns": self.queued}}]
        if method == "PUT":
            if body["expected"] != self.view()["mode"]:
                return 409, {}
            self.mode, self.until = body["mode"], self.clock() + body["holdSeconds"] if body["mode"] == "closed" else None
            if body["mode"] == "closed":
                self.counts["residentActiveTasks"] += self.race
                self.race = 0
                return 200, {**self.view(), **self.wrong}
        return 200, self.view()

    @property
    def claims(self):
        return self.view()["mode"] == "resident"


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.now, self.below, self.crowded = Path(folder.name), START, 0, False
        self.jobs, self.book_dir, base = self.root / "jobs", self.root / "book", self.root / "base"
        for path in (self.jobs, self.book_dir, base, base / "jobs"):
            path.mkdir()
        (self.jobs / "host.py").write_text(HOST)
        # 保留 host 的真实容量判断。测试读数来自 seen.json，无需获取 Mach 端口。
        load = seat.module

        def load_job(path):
            if path.name == "host.py" and sys.platform != "darwin":
                with mock.patch("ctypes.CDLL"):
                    return load(path)
            return load(path)

        loader = mock.patch.object(seat, "module", load_job)
        loader.start()
        self.addCleanup(loader.stop)
        self.mac()
        self.boxes = set()                                      # 通用作业的容器，Docker 是假的
        (self.jobs / "ledger.py").write_text(REAL.read_text(encoding="utf-8") if REAL.exists() else LEDGER)
        (self.jobs / "settings.json").write_text(json.dumps({**json.loads((SITE / "resident/jobs/mac/settings.json").read_text()), "state": str(self.book_dir)}))
        self.s = {**json.loads((SITE / "dev-slot/mac/seat.json").read_text()), "jobs": self.jobs, "base": base, "state": base / "dev-slot-mac/state"}
        self.s["state"].mkdir(parents=True)
        self.gate = gate = Gate(lambda: self.now, slot=self.s["slot"], runner_name=self.s["runner_name"])

        class Handler(BaseHTTPRequestHandler):
            def do(self):
                size = int(self.headers.get("Content-Length") or 0)
                assert self.headers["Authorization"] == "Bearer example"
                code, told = gate.answer(self.command, self.path, json.loads(self.rfile.read(size)) if size else None)
                raw = json.dumps(told).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            do_GET = do_PUT = do

            def log_message(self, *words):
                pass
        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.s["platform"] = "http://127.0.0.1:%d" % server.server_port
        for patch in (mock.patch.object(seat.Seat, "send", lambda one, text: None),        # 测试里不连 NODEB
                      mock.patch.object(seat, "general_containers", self.docker, create=True)):
            patch.start()
            self.addCleanup(patch.stop)
        (self.s["state"] / "platform.key").write_text("example\n")
        (self.s["state"] / "platform.key").chmod(0o600)

    def docker(self, s):
        if self.boxes is None:
            raise OSError("Docker does not answer")
        return self.boxes

    def mac(self, cores=1.0, gib=10):
        """整机现在的占用：12 核、32 GiB，上限 80%。"""
        (self.jobs / "seen.json").write_text(json.dumps({"cores": 12, "memory": 32 * 2 ** 30, "cpu_busy": cores / 12, "memory_used": gib * 2 ** 30, "pressure": 1, "disk_free": 2 ** 40}))

    def phase(self, phase, **more):
        (self.s["base"] / "phase.json").write_text(json.dumps({"schema": "agent-infra.phase/1", "phase": phase, "allow": [], "changed_at": 1,
                                                               "go": "example" if phase == "handed-over" else None, **more}))

    def seat(self):
        return seat.Seat(self.s, clock=lambda: self.now, use=lambda label: (0.1, 20, self.below), full=lambda s: self.crowded)

    def tick(self, seconds=20):
        self.now += seconds
        return self.seat().tick()

    @property
    def row(self):
        return seat.Book(self.s).row()

    def general(self, name="ai-job-one", until=3600):
        book = seat.Book(self.s)
        book.ledger.put(str(self.book_dir), name, {**book.want, "kind": "job", "owner": "team-alpha", "cpus": 1, "memory_mib": 512, "until": self.now + until})
        return lambda: book.ledger.drop(str(self.book_dir), name, "team-alpha")

    def idle_until_shut(self):
        self.phase("handed-over")
        self.tick()
        for _ in range(91):
            self.tick()
        self.assertFalse(self.gate.claims)


class Trial(Base):
    def test_only_the_row_is_written_and_the_platform_is_never_asked(self):
        odd = {"schema": "agent-infra.phase/1", "phase": "handed-over", "allow": [], "changed_at": 1, "go": "example"}
        for state in (None, "{", {"phase": "handed-over"}, {**odd, "allow": [""]}, {**odd, "allow": [7]}, {**odd, "go": ""}, {**odd, "more": 1}, "trial"):
            if state == "trial":
                self.phase("trial")
            elif state:
                (self.s["base"] / "phase.json").write_text(state if type(state) is str else json.dumps(state))
            with self.subTest(state=state):
                self.tick()
                expected_owner = self.s.get("owner", getattr(seat, "OWNER", "team-alpha"))
                self.assertEqual((self.row["cpus"], self.row["memory_mib"], self.row["kind"], self.row["owner"]), (4, 6144, "dev-slot", expected_owner))
                self.assertEqual(self.gate.calls, [])

    def test_a_lost_row_comes_back(self):
        self.tick()
        seat.Book(self.s).drop()
        self.tick()
        self.assertIsNotNone(self.row)


class Withheld(Base):
    def ask(self, use):
        with mock.patch.object(seat, "setting", return_value=self.s), mock.patch.object(seat, "in_use", **use):
            told = seat.withheld()
        return told["cpus"], told["memory_mib"], told["busy"]

    def test_what_is_used_is_not_counted_twice(self):
        seat.Book(self.s).put()
        self.assertEqual(self.ask({"return_value": (0.0, 13, 0)}), (0.0, 0, False))
        self.assertEqual(self.ask({"return_value": (1.5, 2048, 3)}), (2.5, 4096, True))
        self.assertEqual(self.ask({"return_value": (6.0, 9000, 3)}), (0.0, 0, True))

    def test_not_seen_means_the_whole_share(self):
        self.assertEqual(self.ask({"side_effect": OSError("ps")}), (4.0, 6144, True))
        with mock.patch.object(seat, "setting", side_effect=ValueError):
            self.assertEqual(seat.withheld()["memory_mib"], 6144)

    def test_an_open_seat_is_held_while_idle_only_after_the_hand_over(self):
        seat.Book(self.s).put()
        self.phase("handed-over")
        self.assertEqual(self.ask({"return_value": (0.0, 44, 0)}), (4.0, 6100, False))
        seat.Book(self.s).drop()
        self.assertEqual(self.ask({"return_value": (0.0, 44, 0)}), (0.0, 0, False))

    def test_idle_can_be_counted_by_setting(self):
        self.s["count_idle"] = True
        self.assertEqual(self.ask({"return_value": (0.0, 44, 0)}), (4.0, 6100, False))


class HandedOver(Base):
    def test_shut_after_thirty_idle_minutes_and_renewed(self):
        self.phase("handed-over")
        self.tick()
        self.tick(29 * 60)
        self.assertTrue(self.gate.claims and self.row)
        self.tick(61)
        self.assertFalse(self.gate.claims)
        self.assertIsNone(self.row)
        for _ in range(40):
            self.tick()
            self.assertFalse(self.gate.claims)

    def test_every_kind_of_work_opens_and_the_share_is_booked_first(self):
        real, booked = seat.Platform.move, []

        def move(platform, expected, mode, hold=None):
            booked.append((mode, self.row is not None))
            return real(platform, expected, mode, hold)
        for name in ("residentWaitingTasks", "anyWaitingTasks", "queued"):
            with self.subTest(name=name):
                self.idle_until_shut()
                if name == "queued":
                    self.gate.queued = 1
                else:
                    self.gate.counts[name] = 1
                booked.clear()
                with mock.patch.object(seat.Platform, "move", move):
                    self.tick()
                self.assertEqual(booked, [("resident", True)])
                self.assertTrue(self.gate.claims and self.row)
                self.gate.queued, self.gate.counts = 0, dict.fromkeys(seat.COUNTS, 0)

    def test_work_keeps_it_open_and_the_thirty_minutes_start_after_it(self):
        self.phase("handed-over")
        self.gate.counts["residentActiveTasks"] = 1
        for _ in range(200):
            self.tick()
            self.assertTrue(self.gate.claims)
        self.gate.counts["residentActiveTasks"] = 0
        self.tick(29 * 60)
        self.assertTrue(self.gate.claims)

    def test_a_full_mac_opens_nothing_new_but_leaves_an_open_seat_open(self):
        self.idle_until_shut()
        self.gate.counts["residentWaitingTasks"], self.crowded = 1, True
        for _ in range(30):
            self.assertIn("上限", self.tick())
            self.assertFalse(self.gate.claims)
        self.crowded = False
        self.tick()
        self.assertTrue(self.gate.claims)
        self.crowded = True
        for _ in range(200):
            self.tick()
            self.assertTrue(self.gate.claims)

    def test_a_task_that_comes_while_it_is_being_shut_goes_on(self):
        self.phase("handed-over")
        self.tick()
        self.gate.race = 1
        self.tick(30 * 60)
        self.assertTrue(self.gate.claims and self.row)

    def test_the_share_is_held_until_the_last_process_is_gone(self):
        self.phase("handed-over")
        self.tick()
        self.below = 2
        self.tick(30 * 60)
        self.assertFalse(self.gate.claims)
        self.assertIsNotNone(self.row)
        self.below = 0
        self.tick()
        self.assertIsNone(self.row)


class BesideAGeneralJob(Base):
    """已交接，通用作业借着份额，平台开发位来了任务。凡是要开门的地方，都走同一个判断。"""
    def setUp(self):
        super().setUp()
        self.idle_until_shut()
        self.back = self.general()
        self.gate.counts["residentWaitingTasks"] = 1

    def test_a_job_that_has_just_begun_counts_with_all_that_it_asked_for(self):
        """通用作业刚起跑，占用还没涨上来：整机读数低，但留给两边的加起来超过 80%，就不开。"""
        for full in ({"cores": 5.0}, {"gib": 19.5}):            # 5+4+1 超过 9.6 核；19.5+6+0.5 超过 25.6 GiB
            self.mac(**full)
            for _ in range(20):
                self.assertIn("ai-job-one", self.tick())
                self.assertEqual((self.gate.claims, self.gate.until - self.now), (False, 300))
                self.assertIn("ai-job-one", self.seat().waiting.read_text())
        self.back()
        self.tick()                                             # 它归还了，就开
        self.assertTrue(self.gate.claims and self.row)

    def test_when_both_fit_it_opens(self):
        self.mac(cores=4.5, gib=18)
        self.tick()
        self.assertTrue(self.gate.claims and self.row)

    def test_what_cannot_be_read_does_not_fit(self):
        (self.jobs / "seen.json").write_text("{")
        self.assertIn("看不清", self.tick())
        self.assertFalse(self.gate.claims)

    def test_the_rescue_after_an_error_asks_as_well(self):
        """读平台失败一次、第二次读成功，也不直接开。"""
        self.mac(cores=8.0)
        real, first = seat.Platform.look, [True]

        def look(platform):
            if first and first.pop():
                raise OSError("cut")
            return real(platform)
        with mock.patch.object(seat.Platform, "look", look), self.assertRaises(OSError):
            self.tick()
        self.assertEqual((self.gate.claims, self.gate.until - self.now), (False, 300))
        self.mac(cores=2.0)
        with mock.patch.object(seat, "mac_is_full"), mock.patch.object(seat.Platform, "queued_runs", side_effect=OSError("cut")), self.assertRaises(OSError):
            self.tick()
        self.assertTrue(self.gate.claims and self.row)          # 两边都装得下，平台出错就照旧放开

    def test_a_task_that_came_in_between_goes_on_but_gets_no_second_one(self):
        self.mac(cores=8.0)
        self.now += 400                                         # 本程序停过一阵，门到期自己开了，Runner 领走一个
        self.gate.counts.update(residentWaitingTasks=0, residentActiveTasks=1)
        self.assertIn("ai-job-one", self.tick())
        self.assertFalse(self.gate.claims)
        self.assertIsNotNone(self.row)                          # 它占着的写回账上

    def test_a_shut_gate_without_our_mark_is_left_alone(self):
        """标记丢了，或是别人关的：不开，也不接过来续；写下从什么时候起，报警要用。它自己到期以后照旧。"""
        self.seat().shut.unlink()
        self.gate.calls.clear()
        for waiting in (1, 0, 1):
            self.gate.counts["residentWaitingTasks"] = waiting
            with self.assertRaisesRegex(seat.Refused, "not by us"):
                self.tick()
        self.assertEqual({method for method, _ in self.gate.calls}, {"GET"})
        self.assertFalse(self.gate.claims or self.seat().shut.exists())
        self.assertEqual(self.seat().foreign.read_text(), str(self.now - 40))
        self.assertIsNotNone(self.row)
        self.now += 300
        self.tick()
        self.assertTrue(self.gate.claims)
        self.assertFalse(self.seat().foreign.exists())

    def test_a_submission_on_its_way_counts_as_the_largest_job(self):
        self.back()
        with open(self.s["base"] / "jobs/worker.lock", "w") as other:
            seat.fcntl.flock(other, seat.fcntl.LOCK_EX)
            self.mac(cores=4.8)                                 # 加上最大的一个作业 1 核就超
            self.assertIn("看不准", self.tick())
            self.assertFalse(self.gate.claims)
            self.mac(cores=4.5)
            self.tick()
            self.assertTrue(self.gate.claims)


class Broken(Base):
    def test_an_error_here_opens_the_gate(self):
        self.idle_until_shut()
        self.gate.counts["residentWaitingTasks"] = 1
        with mock.patch.object(self, "crowded", True), self.assertRaises(OSError):
            seat.Seat(self.s, clock=lambda: self.now, use=lambda label: (0, 0, 0), full=mock.Mock(side_effect=OSError)).tick()
        self.assertTrue(self.gate.claims and self.row)

    def test_without_our_row_in_the_ledger_the_gate_stays_shut(self):
        """账写不进去就不开：先要开门时写不进，再是平台读错一次、补救时写不进。都续关、留标记、记下从什么时候起。"""
        self.idle_until_shut()
        self.gate.counts["residentWaitingTasks"] = 1
        since = self.now + 20
        with mock.patch.object(seat.Book, "put", side_effect=TimeoutError("the ledger is locked")):
            for _ in range(20):                                 # 比 300 秒长
                self.assertIn("账本写不进", self.tick())
                self.assertEqual((self.gate.claims, self.gate.until - self.now), (False, 300))
            with mock.patch.object(seat.Seat, "steer", side_effect=OSError("cut")), self.assertRaisesRegex(OSError, "cut"):
                self.tick()
            self.assertEqual((self.gate.claims, self.gate.until - self.now, self.row), (False, 300, None))
        self.assertTrue(self.seat().shut.exists())
        self.assertEqual(self.seat().unclear.read_text().split()[0], str(since))
        self.tick()
        self.assertTrue(self.gate.claims and self.row)
        self.assertFalse(self.seat().unclear.exists() or self.seat().shut.exists())

    def test_if_this_program_is_gone_the_gate_ends_by_itself(self):
        self.idle_until_shut()
        self.now += 301
        self.assertTrue(self.gate.claims)

    def test_after_a_long_sleep_it_goes_on_from_what_it_finds(self):
        self.idle_until_shut()
        self.now += 8 * 3600
        self.gate.counts["residentActiveTasks"] = 1
        self.tick()
        self.assertTrue(self.gate.claims and self.row)

    def test_the_last_trouble_is_kept_until_a_look_goes_well(self):
        self.phase("handed-over")
        self.gate.down = 500
        with self.assertRaises(seat.Refused):
            seat.look(self.seat())
        self.assertIn("500", (self.s["state"] / "trouble").read_text())
        self.gate.down = None
        seat.look(self.seat())
        self.assertFalse((self.s["state"] / "trouble").exists())

    def test_a_closing_that_is_not_the_one_we_asked_for_is_undone_and_the_share_stays(self):
        for wrong in ({"closedUntil": None}, {"closedUntil": START}, {"closedUntil": START + 10 ** 6}, {"residentRunnerId": "another"}):
            with self.subTest(wrong=wrong):
                self.phase("handed-over")
                self.gate.wrong = {}
                self.seat().busy.unlink(missing_ok=True)
                self.tick()
                self.gate.wrong, self.gate.calls = wrong, []
                with self.assertRaises(seat.Refused):
                    self.tick(30 * 60)
                self.assertIn(("PUT", "closed"), self.gate.calls)
                self.assertTrue(self.gate.mode == "resident" and self.row)

    def test_a_refused_key_never_shuts(self):
        self.phase("handed-over")
        self.gate.down = 403
        for _ in range(3):
            with self.assertRaises(seat.Refused):
                self.tick(30 * 60)
        self.gate.down = None
        self.assertTrue(self.gate.claims and self.row)


class WayBack(Base):
    def test_back_to_trial_opens_at_once_also_with_a_task_and_can_be_repeated(self):
        self.idle_until_shut()
        self.gate.counts["residentActiveTasks"] = 1
        self.phase("trial")
        for _ in range(2):
            self.assertIn("trial", seat.off(self.seat()))
            self.assertTrue(self.gate.claims and self.row)
        self.assertFalse(self.seat().shut.exists())
        calls = len(self.gate.calls)
        self.tick()
        self.assertEqual(len(self.gate.calls), calls)

    def test_a_shut_gate_waits_for_the_general_jobs_and_then_opens_by_itself(self):
        self.idle_until_shut()
        back, other = self.general(), self.general("ai-job-two", 600)
        self.phase("returning")
        for _ in range(40):                                     # 比 300 秒长得多：每 20 秒续一次，门没有自己开
            self.assertIn("ai-job-one、ai-job-two", self.tick())
            self.assertEqual((self.gate.claims, self.gate.until - self.now), (False, 300))
        with self.assertRaisesRegex(seat.Refused, "约还要 47 分钟"):
            seat.off(self.seat())
        other()
        self.assertNotIn("two", self.tick())
        self.now += 3600                                        # 过了它该停的时刻，但还没归还：不看时间，看账
        self.assertIn("已经到时，正在清场", self.tick())
        self.assertFalse(self.gate.claims)
        self.assertTrue(self.seat().waiting.exists())
        back()
        self.tick()
        self.assertTrue(self.gate.claims and self.row)
        self.assertFalse(self.seat().shut.exists() or self.seat().waiting.exists())
        seat.off(self.seat())

    def test_the_trial_look_waits_too_whatever_the_switch_says(self):
        """测试期那一次查看每次都会放开。状态被改成测试期，或读不出，也一样先等。"""
        self.idle_until_shut()
        back = self.general()
        for word in ("trial", None):
            self.phase("trial") if word else (self.s["base"] / "phase.json").write_text("{")
            self.assertIn("ai-job-one", self.tick())
            self.assertFalse(self.gate.claims)
        back()
        self.tick()
        self.assertTrue(self.gate.claims and self.row)

    def test_an_error_while_the_way_back_begins_does_not_open(self):
        """查看做到一半，总开关变成正在退回，接着出错：有通用作业就不放开，没有才放开。"""
        for busy in (True, False):
            self.phase("handed-over")
            self.gate.counts["residentActiveTasks"] = 0
            self.idle_until_shut()
            back = self.general() if busy else lambda: None

            def broken(platform, runner):
                self.phase("returning")
                raise OSError("cut")
            with mock.patch.object(seat.Platform, "queued_runs", broken), self.assertRaises(OSError):
                self.tick()
            self.assertEqual(self.gate.claims, not busy)
            if busy:
                self.assertIn("ai-job-one", self.tick())
            back()
            self.tick()
            self.assertTrue(self.gate.claims)

    def test_uninstall_waits_as_well_and_touches_nothing_before(self):
        """总开关不是测试期就不卸：没人续关，门最多 300 秒就自己开。文件不在算测试期，读不出不算。"""
        self.idle_until_shut()
        back = self.general()
        with mock.patch.object(seat, "call", return_value=mock.Mock(returncode=0)) as asked:
            for free in (False, True):
                if free:
                    back()
                for word in ("handed-over", "returning", "{"):
                    self.phase(word) if word != "{" else (self.s["base"] / "phase.json").write_text(word)
                    with self.subTest(word=word, free=free), self.assertRaisesRegex(seat.Refused, "nothing was taken out.*back-to-trial"):
                        seat.stop(self.seat())
            back = self.general()
            for word in ("trial", None):
                self.phase("trial") if word else (self.s["base"] / "phase.json").unlink()
                with self.subTest(word=word), self.assertRaisesRegex(seat.Refused, "nothing was taken out.*ai-job-one"):
                    seat.stop(self.seat())
            asked.assert_not_called()
        self.assertFalse(self.gate.claims)
        back()
        with mock.patch.object(seat, "call", return_value=mock.Mock(returncode=113)):
            seat.stop(self.seat())
        self.assertTrue(self.gate.claims)

    def test_if_this_program_is_gone_on_the_way_back_the_gate_ends_by_itself(self):
        """已知的缺口，写在说明里：没人续关，300 秒后门自己开，通用作业还在也一样。"""
        self.idle_until_shut()
        self.general()
        self.phase("returning")
        self.tick()
        self.now += 299
        self.assertFalse(self.gate.claims)
        self.now += 1
        self.assertTrue(self.gate.claims)

    def test_what_cannot_be_seen_counts_as_held(self):
        self.idle_until_shut()
        self.phase("returning")
        lock = self.s["base"] / "jobs/worker.lock"
        with open(lock, "w") as held:                           # 后台正在推一张单：账上还没有，但可能马上起跑
            seat.fcntl.flock(held, seat.fcntl.LOCK_EX)
            self.assertIn("看不准", self.tick())
            self.assertFalse(self.gate.claims)
        ledger = self.book_dir / "ledger.json"
        self.seat().book.put()
        good = ledger.read_bytes()

        def spoil_ledger():
            ledger.write_text("{")

        def no_lock():                                          # 不是「不在」，是打不开
            lock.unlink()
            lock.symlink_to(self.root / "elsewhere")

        def silent():
            self.boxes = None

        def stray():                                            # 容器在，账上没有：建好容器还没记账就断了
            self.boxes = {"ai-job-stray"}
        for spoil, words in ((ledger.unlink, "账本不在"), (spoil_ledger, "JSONDecodeError"), (no_lock, "OSError"), (silent, "Docker does not answer"), (stray, "ai-job-stray")):
            with self.subTest(words=words):
                self.phase("returning")
                self.now += 200
                since = int(self.now) + 20
                spoil()
                for _ in range(20):                             # 比 300 秒长：每一轮都续
                    told = self.tick()
                    self.assertIn("看不清", told)
                    self.assertIn(words, told)
                    self.assertEqual((self.gate.claims, self.gate.until - self.now), (False, 300))
                self.assertEqual(self.seat().unclear.read_text().split()[0], str(since))        # 从什么时候起看不清，报警要用
                with self.assertRaises(seat.Refused):
                    seat.off(self.seat())
                self.phase("trial")
                with mock.patch.object(seat, "call") as asked, self.assertRaisesRegex(seat.Refused, "nothing was taken out"):
                    seat.stop(self.seat())
                asked.assert_not_called()
                self.phase("returning")
                ledger.write_bytes(good)
                lock.unlink(missing_ok=True)
                self.boxes = set()
                self.tick()                                     # 核实都还了，才开
                self.assertTrue(self.gate.claims)
                self.assertFalse(self.seat().unclear.exists() or self.seat().shut.exists())
                self.phase("handed-over")
                self.seat().close(self.gate.view(), 300)

    def test_a_missing_worker_lock_alone_says_nothing(self):
        """锁文件不在，账上有作业，照样等。"""
        self.idle_until_shut()
        back = self.general()
        (self.s["base"] / "jobs/worker.lock").unlink(missing_ok=True)
        self.phase("returning")
        self.assertIn("ai-job-one", self.tick())
        self.assertFalse(self.gate.claims)
        back()
        self.tick()
        self.assertTrue(self.gate.claims)

    def test_no_general_job_can_begin_between_the_answer_and_the_opening(self):
        """核完占用到开门、撤掉续关，worker.lock 一直在手里。"""
        def held():
            with open(self.s["base"] / "jobs/worker.lock", "a") as other:
                try:
                    seat.fcntl.flock(other, seat.fcntl.LOCK_EX | seat.fcntl.LOCK_NB)
                    return False
                except BlockingIOError:
                    return True
        real, seen = seat.Platform.move, []

        def move(platform, expected, mode, hold=None):
            if mode == "resident":
                seen.append(held())
            return real(platform, expected, mode, hold)
        with mock.patch.object(seat.Platform, "move", move):
            for word in ("returning", "handed-over"):
                self.gate.counts = dict.fromkeys(seat.COUNTS, 0)
                self.idle_until_shut()
                self.gate.counts["residentWaitingTasks"] = 1
                self.phase(word)
                self.tick()
                self.assertTrue(self.gate.claims)
            self.gate.counts = dict.fromkeys(seat.COUNTS, 0)
            self.idle_until_shut()
            self.phase("trial")
            entry = [0, 113]

            def launchctl(*words):
                seen.append(held())
                return mock.Mock(returncode=0 if words[1] == "bootout" else entry.pop(0) if len(entry) > 1 else entry[0], stdout="")
            with mock.patch.object(seat, "call", side_effect=launchctl):
                real_stopped = mock.patch.object(seat, "stopped", return_value="gone")
                with real_stopped:
                    seat.stop(self.seat())
        self.assertGreaterEqual(len(seen), 5)
        self.assertEqual(set(seen), {True})
        self.assertFalse(held())

    def test_an_open_gate_is_never_shut_on_the_way_back(self):
        self.phase("handed-over")
        self.tick()
        self.general()
        self.phase("returning")
        self.tick()
        self.assertTrue(self.gate.claims)
        seat.off(self.seat())

    def test_a_task_that_the_runner_got_meanwhile_goes_on(self):
        for how in ("before", "race"):
            self.idle_until_shut()
            back = self.general()
            self.now += 400                                     # 本程序停过一阵，门到期自己开了
            self.gate.counts["residentActiveTasks"], self.gate.race = (1, 0) if how == "before" else (0, 1)
            self.phase("returning")
            self.assertIn("ai-job-one", self.tick())            # 只是不再领新的；手上那个照跑，它的份额记回账上
            self.assertEqual((self.gate.claims, self.gate.counts["residentActiveTasks"], self.row is not None), (False, 1, True), how)
            back()
            self.gate.counts["residentActiveTasks"] = 0

    def test_words_that_cannot_be_written_do_not_hold_up_the_renewal(self):
        self.idle_until_shut()
        self.general()
        self.phase("returning")
        save = seat.Seat.save

        def full(one, path, text):
            if path == one.waiting:
                raise OSError("no space left")
            save(one, path, text)
        with mock.patch.object(seat.Seat, "save", full):
            for _ in range(20):                                 # 比 300 秒长
                self.assertIn("ai-job-one", self.tick())
                self.assertEqual((self.gate.claims, self.gate.until - self.now), (False, 300))
        self.tick()
        self.assertIn("ai-job-one", self.seat().waiting.read_text())

    def test_a_gate_that_cannot_be_found_twice_is_shut_on_as_long_as_a_job_borrows(self):
        """平台回 404 也是读不到。关门留据不能丢，退回不能报完，平台一恢复就接着续。"""
        self.idle_until_shut()
        back = self.general()
        self.phase("returning")
        self.gate.down = 404
        for _ in range(2):
            with self.assertRaises(seat.Refused):
                seat.off(self.seat())
            self.now += 20
            self.assertTrue(self.seat().shut.exists())
        self.assertIn("ai-job-one", self.seat().waiting.read_text())
        self.gate.down = None
        for _ in range(40):
            self.assertIn("ai-job-one", self.tick())
            self.assertFalse(self.gate.claims)
        back()
        self.assertIn("trial", seat.off(self.seat()))
        self.assertTrue(self.gate.claims and self.row)

    def test_off_wants_the_switch_first(self):
        self.phase("handed-over")
        with self.assertRaises(seat.Refused):
            seat.off(self.seat())

    def test_a_platform_without_the_gate_does_not_hold_up_the_way_back(self):
        """没有占用，平台一直是 404：正常退完，不卡住。"""
        self.idle_until_shut()
        self.phase("returning")
        self.gate.down = 404
        self.assertIn("trial", seat.off(self.seat()))
        self.assertFalse(self.seat().shut.exists() or self.seat().waiting.exists())
        self.assertIsNotNone(self.row)

    def test_uninstall_takes_out_only_our_row_and_our_entry(self):
        self.tick()
        other = {**self.row, "owner": "team-alpha"}
        seat.Book(self.s).ledger.put(str(self.book_dir), "other-row", other)
        entries, asked = {seat.LABEL}, []

        def launchctl(*words):
            asked.append(words)
            if words[1] == "bootout":
                entries.discard(words[2].rsplit("/", 1)[1])
            return mock.Mock(returncode=0 if words[1] == "bootout" or words[2] in entries else 113, stdout="")
        with mock.patch.object(seat, "call", side_effect=launchctl):
            for _ in range(2):
                seat.stop(self.seat())
        self.assertIsNone(self.row)
        self.assertEqual(seat.Book(self.s).ledger.rows(str(self.book_dir)), {"other-row": other})
        self.assertFalse([words for words in asked if self.s["runner"] in " ".join(words)])

    def test_uninstall_undoes_nothing_before_the_entry_and_its_process_are_gone(self):
        """36 是正在退。哪个后走都等；40 秒还在、launchd 不肯，或读不出，就报错，账上那一行还在。门先开：续关的一停，它五分钟后也会自己开。"""
        for code, label, process, odd, told in ((36, 6, 0, 0, None), (36, 0, 6, 0, None), (0, 39, 3, 0, None), (36, 99, 0, 0, "still there"), (36, 0, 99, 0, "still there"),
                                                (5, 0, 0, 0, "did not let it go: 5"), (0, 0, 0, 5, "launchctl list: 5")):
            with self.subTest(code=code, label=label, process=process, odd=odd):
                self.tick()
                clock, sent = [0.0], []

                def answer(*words):
                    if words[0] == "/bin/ps":
                        self.assertEqual(words[2], "4242")
                        return mock.Mock(returncode=0 if clock[0] < process else 1, stdout="")
                    if words[1] == "bootout":
                        sent.append(words)
                        return mock.Mock(returncode=code, stdout="")
                    there = not sent or clock[0] < label
                    return mock.Mock(returncode=odd or (0 if there else 113), stdout='{\n\t"PID" = 4242;\n};' if there else "")
                one = self.seat()
                with mock.patch.object(seat, "call", side_effect=answer), mock.patch.object(seat.time, "monotonic", lambda: clock[0]), \
                        mock.patch.object(seat.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)), mock.patch.object(one, "reopen") as opened:
                    if told:
                        with self.assertRaisesRegex((seat.Refused, OSError), told):
                            seat.stop(one)
                    else:
                        seat.stop(one)
                self.assertEqual((self.row is None, opened.called), (told is None, True))
                self.assertLessEqual(clock[0], 40)


class Told(Base):
    """NODEB 看不到总开关，由这里送副本。"""
    def setUp(self):
        super().setUp()
        self.sent, self.away = [], False

        def send(one, text):
            if self.away:
                raise seat.Refused("NODEB did not take the copy of the switch: exit 255")
            self.sent.append(json.loads(text))
        patch = mock.patch.object(seat.Seat, "send", send)
        patch.start()
        self.addCleanup(patch.stop)

    def look(self, seconds=20):
        self.now += seconds
        return seat.look(self.seat())

    def test_never_in_the_trial_then_every_five_minutes_then_once_more(self):
        self.phase("trial")
        self.look()
        self.assertEqual(self.sent, [])
        self.phase("handed-over", changed_at=7)
        for _ in range(16):
            self.look()
        self.assertEqual([(row["phase"], row["version"], row["written_at"] - START) for row in self.sent], [("handed-over", 7, 40), ("handed-over", 7, 340)])
        self.phase("returning", changed_at=8)
        for _ in range(20):
            self.look()
        self.phase("trial", changed_at=9)
        for _ in range(20):
            self.look()
        self.assertEqual([row["phase"] for row in self.sent[2:]], ["returning", "trial"])

    def test_nodeb_away_is_noted_tried_again_and_stops_nothing_here(self):
        self.idle_until_shut()
        self.sent.clear()
        self.away = True
        for word, version in (("returning", 8), ("trial", 9)):  # 退到哪一步没送到，都一直补送
            self.phase(word, changed_at=version)
            for _ in range(3):
                with self.assertRaises(seat.Refused):
                    self.look()
        self.assertTrue(self.gate.claims)
        self.assertIn("NODEB did not take", (self.s["state"] / "trouble").read_text())
        self.assertEqual((self.seat().last_copy()["taken"], self.now - self.seat().last_copy()["since"]), (False, 100))
        self.away = False
        for _ in range(3):
            self.look()
        self.assertEqual([(row["phase"], row["version"]) for row in self.sent], [("trial", 9)])
        self.assertFalse(self.seat().copied.exists())           # 送到了，以后又是没交接过的测试期：不送
        self.assertFalse((self.s["state"] / "trouble").exists())

    def test_it_is_written_down_before_it_goes_out(self):
        """NODEB 收下了，回话丢了，或这边正好断电：留着一笔「正要送」，后面就会补。"""
        self.phase("handed-over", changed_at=7)
        lost = []

        def send(one, text):
            lost.append(json.loads(self.seat().copied.read_text()))
            self.sent.append(json.loads(text))
            raise seat.Refused("the answer got lost")
        with mock.patch.object(seat.Seat, "send", send), self.assertRaises(seat.Refused):
            self.seat().tell()
        self.assertEqual((lost[0]["phase"], lost[0]["version"], lost[0]["taken"]), ("handed-over", 7, False))
        self.phase("trial", changed_at=8)                       # 交接没成，退回测试期
        self.look()
        self.assertEqual([row["phase"] for row in self.sent], ["handed-over", "trial"])
        self.look()
        self.assertEqual(len(self.sent), 2)

    def test_nodeb_hears_of_it_although_the_platform_is_down(self):
        self.gate.down = 500
        self.phase("handed-over", changed_at=7)
        with self.assertRaisesRegex(seat.Refused, "500"):
            self.look()
        self.phase("returning", changed_at=8)
        self.seat().shut.write_text("0")
        self.general()
        with self.assertRaises(seat.Refused):
            self.look()
        self.assertTrue(self.seat().shut.exists())
        self.assertEqual([row["phase"] for row in self.sent], ["handed-over", "returning"])

    def test_a_record_of_the_wrong_kind_counts_as_unknown_and_is_sent_again(self):
        self.phase("handed-over", changed_at=7)
        self.look()
        good = json.loads(self.seat().copied.read_text())
        for odd in ({"written_at": None}, {"taken": "yes"}, {"version": "7"}, {"since": None}):
            with self.subTest(odd=odd):
                self.sent.clear()
                self.seat().copied.write_text(json.dumps({**good, **odd}))
                self.look()
                self.assertEqual([row["phase"] for row in self.sent], ["handed-over"])
                self.assertEqual(json.loads(self.seat().copied.read_text())["taken"], True)

    def test_an_unreadable_switch_is_not_told(self):
        (self.s["base"] / "phase.json").write_text("{")
        self.look()
        with self.assertRaises(seat.Refused):
            self.seat().tell()
        self.assertEqual(self.sent, [])

    def test_the_copy_goes_to_the_program_that_reads_it(self):
        told = json.loads((SITE / "dev-slot/mac/seat.json").read_text())
        places = json.loads((SITE / "resident/manifest.json").read_text())["places"]
        self.assertEqual(told["copy_to"].split()[2:], [places["dev-slot-switch"]["to"][2:] + "/watch.py", "take"])
        limit = json.loads((SITE / "dev-slot/switch/devslot.json").read_text())["phase"]["seconds"]
        self.assertGreaterEqual(limit, 3 * told["copy_seconds"])
        with mock.patch.object(seat.subprocess, "run", return_value=mock.Mock(returncode=255, stderr="")) as ran, mock.patch.object(seat.Seat, "send", SEND), self.assertRaises(seat.Refused):
            self.phase("handed-over")
            self.seat().tell()
        remote_target = self.s.get("remote") or self.s.get("nodeb")
        self.assertEqual(ran.call_args[0][0][-2:], [remote_target, self.s["copy_to"]])


class Ready(Base):
    def test_hand_over_is_refused_without_the_gate_the_row_or_during_a_pause(self):
        with self.assertRaises(seat.Refused):
            self.seat().ready()
        self.tick()
        self.assertEqual(self.seat().ready(), "ready")
        self.assertNotIn("PUT", [call[0] for call in self.gate.calls])
        for name in ("STOP", "supervisor-retry-02/ROTATION-PAUSE"):
            path = self.s["base"] / name
            path.parent.mkdir(exist_ok=True)
            path.touch()
            with self.subTest(name=name), self.assertRaises(seat.Refused):
                self.seat().ready()
            path.unlink()
        with mock.patch.object(self.gate, "view", return_value={"id": self.s["slot"], "mode": "resident", "residentRunnerId": RUNNER}), self.assertRaises(seat.Refused):
            self.seat().ready()

    def test_the_key_has_to_be_private(self):
        self.tick()
        (self.s["state"] / "platform.key").chmod(0o644)
        with self.assertRaises(seat.Refused):
            self.seat().ready()


class Processes(unittest.TestCase):
    def test_everything_below_the_runner_is_counted_and_nothing_else(self):
        answers = {"/bin/launchctl": '{\n\t"PID" = 10;\n};', "/bin/ps": "10 1 1024 5.0\n11 10 2048 50,0\n12 11 4096 100.0\n13 1 999999 90.0\n"}
        with mock.patch.object(seat, "call", side_effect=lambda *words: mock.Mock(returncode=0, stdout=answers[words[0]])):
            cores, mib, below = seat.in_use("example")
        self.assertEqual((round(cores, 2), mib, below), (1.55, 7, 2))

    def test_no_signal_no_docker_no_restart(self):
        text = SOURCE.read_text(encoding="utf-8").split('"""', 2)[2]
        for word in ("os.kill", "signal", "kickstart", "SIG"):
            self.assertNotIn(word, text)
        self.assertEqual([line.split("docker(")[1].split(",")[0] for line in text.splitlines() if "docker" in line], ['"ps"'])      # 只列容器


class Registered(unittest.TestCase):
    def test_steps_and_entry(self):
        install = [row for row in json.loads((SITE / "install-steps.json").read_text())["steps"] if row["id"].startswith(("item03-mac-", "item03-local-"))]
        self.assertEqual(len(install), 1)
        self.assertEqual(install[0]["phase"], "start")
        phase = [row for row in json.loads((SITE / "phase-steps.json").read_text())["steps"] if row["id"].startswith(("item03-mac-", "item03-local-"))]
        for row in install + phase:
            for part in ("before", "apply", "verify", "undo", "restored", "hand_over", "back"):
                if part in row and row[part] != ["/usr/bin/true"]:
                    self.assertIn(row[part][-1], (*seat.VERBS, "see", "stopped"))
        places = json.loads((SITE / "resident/manifest.json").read_text())["places"]
        told = json.loads((SITE / "dev-slot/mac/seat.json").read_text())
        self.assertEqual(told["base"] + "/dev-slot-local/code", places["dev-slot-local"]["to"].replace("~", "@@NODE_A_HOME@@"))
        if "jobs" in places:
            self.assertEqual(told["jobs"], places["jobs"]["to"].replace("~", "@@NODE_A_HOME@@") + "/mac")
        entry = plistlib.loads((SITE / "resident/launchd/local.@@ACCOUNT@@.agent-infra.dev-slot-mac.plist").read_bytes())
        self.assertEqual((entry["Label"].replace("@@ACCOUNT@@", os.environ.get("USER", "")), entry["ProgramArguments"][-1]), (seat.LABEL, "tick"))


if __name__ == "__main__":
    unittest.main()

"""交接和退回从头走到尾，在每一步前后各断一次。总开关、Mac 开发位和 NODEB 看门用真的程序，平台、票和单元是替身。"""
from tests.runtime_fixture import RUNTIME
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from integration import phase

SOURCE = RUNTIME
SITE = phase.ROOT / "config/dual-host-example"
GO = "msg_" + "a1" * 6
VERSION = ("c" * 40, "v9.9.9")


def module(name, path):
    about = importlib.util.spec_from_file_location("hand_over_" + name, path)
    made = importlib.util.module_from_spec(about)
    about.loader.exec_module(made)
    return made


seat = module("mac_seat", SOURCE / "dev-slot/mac/mac_seat.py")
watch = module("watch", SOURCE / "dev-slot/switch/watch.py")


class Platform:
    """平台上 Mac 的领取开关，记在文件里，断掉的进程也看得到。"""
    def __init__(self, path):
        self.path = path

    def look(self):
        return json.loads(self.path.read_text())

    def move(self, expected, mode, hold=None):
        gate = self.look()
        assert gate["mode"] == expected, gate
        gate.update(mode=mode, closedUntil=int(time.time()) + hold if mode == "closed" else None)
        self.path.write_text(json.dumps(gate))
        return gate

    def queued_runs(self, runner):
        return 0


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.base, self.copy = self.folder / "mac", self.folder / "nodeb/phase-copy.json"
        self.now = lambda: time.time()
        for path in (self.base / "consents", self.base / "dev-slot-mac/state", self.base / "jobs", self.folder / "nodeb", self.folder / "book"):
            path.mkdir(parents=True)
        (self.base / "jobs/worker.lock").touch(0o600)
        code = self.folder / "code"
        code.mkdir()
        (code / "ledger.py").write_bytes((SOURCE / "resident/jobs/mac/ledger.py").read_bytes())
        (code / "settings.json").write_text(json.dumps({**json.loads((SITE / "resident/jobs/mac/settings.json").read_text()), "state": str(self.folder / "book")}))
        self.s = {**json.loads((SITE / "dev-slot/mac/seat.json").read_text()), "jobs": code, "base": self.base, "state": self.base / "dev-slot-mac/state"}
        self.platform = Platform(self.folder / "gate.json")
        self.platform.path.write_text(json.dumps({"id": self.s["slot"], "mode": "resident", "closedUntil": None, "residentRunnerId": "r", **dict.fromkeys(seat.COUNTS, 0)}))
        self.private = self.folder / "private.env"
        self.private.write_text("NODEB_SSH=someone@example\nNODEB_HOME=/nodeb\nMAC_HOME=/mac\n")
        self.private.chmod(0o600)
        self.count = 0
        for target, name, value in ((phase, "STATE", self.base / "phase.json"), (phase, "HAND_OVER_OPEN", True), (phase, "run", self.run_step),
                                    (phase, "tell", self.tell), (phase, "version", lambda: VERSION), (phase, "installed", lambda private: None),
                                    (phase, "seat_left", lambda: self.world()["seat"]), (phase.signal, "signal", mock.Mock()),
                                    (seat.Seat, "send", lambda one, text: watch.take(self.copy, text)), (seat, "general_containers", lambda s: set())):
            patch = mock.patch.object(target, name, value, create=True)
            patch.start()
            self.addCleanup(patch.stop)
        self.world(lane="OFF", watcher="off", budget="limited", seat="")
        self.call("init", "--allow", "ALPHA#101")
        self.seat().book.put()

    # ---- 替身
    def world(self, **change):
        path = self.folder / "world.json"
        now = {**(json.loads(path.read_text()) if path.exists() else {}), **change}
        if change:
            path.write_text(json.dumps(now))
        return now

    def run_step(self, step, part):
        """四步各做各的。Mac 开发位那一步跑真的 on 和 off。"""
        name = step["id"]
        if name in ("item03-mac-seat", "item03-local-seat"):
            try:
                (seat.off if part == "back" else seat.Seat.ready)(self.seat())
                return ""
            except Exception as problem:
                return str(problem)
        key, over, back = {"item05-budget": ("budget", "lifted", "limited"), "item03-seat-lane": ("lane", "SEAT", "OFF"), "item04-watch": ("watcher", "on", "off")}[name]
        if part == "verify":
            return "" if self.world()[key] == over else "没有生效"
        self.world(**{key: over if part == "hand_over" else back})
        return self.world()["seat"] if part == "back" and name == "item03-seat-lane" else ""      # 还有席位没归还，那一步就没完

    def tell(self, teller):
        assert teller["tell"][-1] == "tell"
        try:
            self.seat().tell()
            return ""
        except Exception as problem:
            return str(problem)

    def seat(self):
        return seat.Seat(self.s, platform=self.platform, clock=self.now, use=lambda label: (0.0, 0, 0), full=lambda s: False)

    def look(self):
        """launchd 每 20 秒跑的那一次。"""
        one = self.seat()
        one.tick()
        one.tell_when_due()

    def watcher(self):
        """NODEB 看门程序的一轮，平台上一直有活。返回它对平台和现场做了什么。"""
        done = []
        config = {"platform": "x", "providers": [], "runner": {"state": str(self.folder / "runner.json")}, "phase": {"copy": str(self.copy), "seconds": 900}}
        one = watch.Watch(config, lambda text: None, ["none"])
        one.state.write_text("{}")
        one.beats.write_text("{}")
        one.beat = lambda: done.append("beat") or True
        one.waiting = lambda: True
        one.seat = lambda word, **body: done.append(word) or True
        one.once()
        return done

    # ---- 动作
    def call(self, *words):
        if words[0] in ("hand-over", "back-to-trial"):
            words += ("--private", str(self.private))
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as said:
            code = phase.main(list(words))
        self.said = said.getvalue()
        return code

    def agree(self, go=GO, **change):
        step_ids = [step["id"] for step in json.loads((SITE / "phase-steps.json").read_text())["steps"]]
        row = {"schema": "agent-infra.consent/1", "id": go, "action": "hand-over", "tag": VERSION[1], "commit": VERSION[0],
               "steps": step_ids, "words": "同意交接。退回时本机开发位最多停领约 4 小时，可以。",
               "said_at": int(time.time()) - 60, "not_after": int(time.time()) + 3600, **change}
        path = self.base / "consents" / (go + ".json")
        path.write_text(json.dumps(row))
        path.chmod(0o600)
        return path

    def general_job(self, minutes=90):
        self.seat().book.ledger.put(str(self.folder / "book"), "ai-job-one", {"kind": "job", "owner": "team-alpha", "cpus": 1, "memory_mib": 512, "disk_mib": 0,
                                                                               "until": int(time.time()) + minutes * 60, "note": ""})

    def job_returned(self):
        self.seat().book.ledger.drop(str(self.folder / "book"), "ai-job-one", "team-alpha")

    def handed_over_and_shut(self):
        """已交接，闲够 30 分钟，门关了，那一行也从账上去掉了。"""
        self.agree()
        self.assertEqual(self.call("hand-over", "--go", GO), 0, self.said)
        one = self.seat()
        one.close(self.platform.look(), 300)
        one.book.drop()

    def broken_off(self, words, point, how):
        """在另一个进程里跑，到第 point 个动作的前或后断掉。how 是 kill（什么都来不及做）或 term（收到停止）。返回有没有断在里面。"""
        child = os.fork()
        if child == 0:
            seen = [0]

            def cut():
                seen[0] += 1
                if seen[0] == point + 1:
                    if how == "kill":
                        os._exit(77)
                    raise SystemExit(143)

            def around(real):
                def one(*given, **named):
                    cut()
                    told = real(*given, **named)
                    cut()
                    return told
                return one
            code = 70
            try:
                for name in ("run", "tell", "write", "spend"):
                    setattr(phase, name, around(getattr(phase, name)))
                code = self.call(*words)
            except SystemExit as end:
                code = end.code
            finally:
                os._exit(code)
        code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) if hasattr(os, "waitstatus_to_exitcode") else os.waitpid(child, 0)[1] >> 8
        self.assertIn(code, (0, 1, 77, 143))
        return code in (77, 143)

    def every_point(self, words):
        """每个动作的前和后，两种断法，每次都从头搭一遍。"""
        for how in ("kill", "term"):
            for point in range(100):
                with self.subTest(how=how, point=point):
                    self.doCleanups()
                    self.setUp()
                    yield how, point
                if self.finished:
                    break
            self.assertGreater(point, 8)

    def clean(self):
        self.assertEqual(phase.stored()["phase"], "trial")
        self.assertEqual(phase.stored()["allow"], ["ALPHA#101"])
        self.assertEqual(self.world(), {"lane": "OFF", "watcher": "off", "budget": "limited", "seat": ""})
        self.assertEqual(self.platform.look()["mode"], "resident")
        self.assertEqual(self.watcher(), [])


class Whole(Base):
    def test_there_and_back(self):
        self.assertEqual(self.watcher(), [])
        self.handed_over_and_shut()
        self.assertEqual(self.world(), {"lane": "SEAT", "watcher": "on", "budget": "lifted", "seat": ""})
        self.assertEqual(self.watcher(), ["beat", "want"])
        self.general_job()
        self.assertEqual(self.call("back-to-trial"), 1)
        self.assertRegex(self.said, "ai-job-one 还没归还，最晚 .* UTC 停，约还要 90 分钟")
        self.assertEqual((phase.stored()["phase"], self.platform.look()["mode"]), ("returning", "closed"))
        self.assertEqual(self.watcher(), [])
        # 同一文件系统时钟刻度内的两次写入也要明确先后，只有新回执才能用于 show。
        waiting = self.s["state"] / "waiting"
        after = phase.STATE.stat().st_mtime_ns + 2_000_000_000
        os.utime(waiting, ns=(after, after))
        self.assertEqual(self.call("show"), 0)
        self.assertIn("约还要 90 分钟", self.said)
        self.assertEqual(self.call("hand-over", "--go", GO), 2)                 # 退到一半不能又交接
        self.look()
        self.assertEqual(self.platform.look()["mode"], "closed")
        self.job_returned()
        self.look()                                                             # 不用人来，它自己放开
        self.assertEqual(self.platform.look()["mode"], "resident")
        self.assertEqual(self.seat().book.row(), self.seat().book.want)
        self.assertEqual(self.call("show"), 0)
        self.assertIn("再跑一次 back-to-trial", self.said)
        self.assertEqual(phase.stored()["phase"], "returning")
        for _ in range(2):
            self.assertEqual(self.call("back-to-trial"), 0, self.said)
            self.clean()

    def test_show_does_not_say_that_nobody_is_waited_for_before_somebody_has_looked(self):
        """「正在退回」刚写下，开发位的程序还没看过一次。交接期间留下的等待记录也不算数。"""
        self.handed_over_and_shut()
        self.general_job()
        state = self.base / "dev-slot-mac/state"
        (state / "waiting").write_text("交接时写的")
        (state / "trouble").write_text("1767225600 Refused: platform answered 500 to GET\n")
        phase.write("returning", ["ALPHA#101"])
        self.assertEqual(self.call("show"), 0)
        self.assertRegex(self.said, "Mac 上在等谁尚未核实，门还关着，最后一次续关在 [0-9:]{8} UTC，上一次出错在 00:00:00 UTC：Refused: platform answered 500")
        self.assertIn("远端节点 还没确认收到总开关现在的状态", self.said)
        self.assertNotIn("交接时写的", self.said)
        self.assertNotIn("没有在等", self.said)
        (state / "shut").write_text("0")
        (state / "trouble").unlink()
        self.call("show")
        self.assertIn("门还关着，还没有一次续关成功。", self.said)
        for name, words in (("copied.json", "送副本的记录读不出"), ("shut", "开发位程序的记录读不出")):
            (state / name).unlink()
            (state / name).mkdir()
            self.call("show")
            self.assertIn(words, self.said)
            (state / name).rmdir()
        self.call("show")
        self.assertIn("总开关的状态还没有往远端节点送过", self.said)

    def test_the_hand_over_broken_off_anywhere(self):
        for how, point in self.every_point("hand-over"):
            self.agree()
            self.finished = not self.broken_off(("hand-over", "--go", GO), point, how)
            now, used = phase.stored()["phase"], (self.base / "consents" / (GO + ".used")).exists()
            if now == "trial":
                self.assertEqual(self.watcher(), [])                            # 看门服务可能已经在跑，也不接活
                self.look()
                self.assertEqual(self.watcher(), [])
                self.assertEqual(self.platform.look()["mode"], "resident")
                if how == "term":
                    self.clean()
                self.assertEqual(self.call("hand-over", "--go", GO), 2 if used else 0)
                self.assertIn("已经用过" if used else "", self.said)
            else:
                self.assertTrue(used)
                self.assertEqual(self.world(), {"lane": "SEAT", "watcher": "on", "budget": "lifted", "seat": ""})
                self.look()                                                     # 副本没送出去的，20 秒内补上
                self.assertEqual(self.watcher(), ["beat", "want"])
                self.assertEqual(self.call("hand-over", "--go", GO), 0)
            self.assertEqual(self.call("back-to-trial"), 0, self.said)
            self.clean()

    def test_the_way_back_broken_off_anywhere(self):
        for busy in (True, False):
            for how, point in self.every_point("back-to-trial"):
                self.handed_over_and_shut()
                if busy:
                    self.general_job()
                self.finished = not self.broken_off(("back-to-trial",), point, how)
                now = phase.stored()["phase"]
                if point:
                    self.assertNotEqual(now, "handed-over")
                if now != "handed-over":
                    self.look()
                    self.assertEqual(self.watcher(), [])
                    self.assertEqual(self.platform.look()["mode"], "closed" if busy else "resident")
                    self.assertEqual(self.call("back-to-trial"), 1 if busy else 0, self.said)
                if busy:
                    self.assertEqual(self.call("back-to-trial"), 1)
                    self.assertEqual(self.platform.look()["mode"], "closed")
                    self.job_returned()
                self.assertEqual(self.call("back-to-trial"), 0, self.said)
                self.clean()


class Consent(Base):
    def refused(self, words, go=GO):
        before = phase.STATE.read_bytes()
        self.assertEqual(self.call("hand-over", "--go", go), 2)
        self.assertIn(words, self.said)
        self.assertEqual(phase.STATE.read_bytes(), before)
        self.assertEqual(self.world(), {"lane": "OFF", "watcher": "off", "budget": "limited", "seat": ""})
        self.assertFalse(list((self.base / "consents").glob("*.used")))

    def test_only_a_record_that_fits_in_every_part_opens_it(self):
        self.refused("没有主人的同意记录")
        for go in ("yes", "msg_1", "../" + GO):
            self.refused("记录号要是", go)
        now = int(time.time())
        for change, words in (({"action": "open-seat"}, "范围"), ({"steps": ["item05-budget"]}, "范围"), ({"tag": "v9.9.8"}, "同意的是 v9.9.8"), ({"commit": "d" * 40}, "同意的是"),
                              ({"words": "  "}, "原话"), ({"words": None}, "原话"), ({"not_after": now - 1}, "过期"), ({"said_at": now + 600}, "还没生效"),
                              ({"not_after": True}, "过期"), ({"not_after": None}, "过期"), ({"id": "msg_" + "b2" * 6}, "记录号和文件名"), ({"schema": "x"}, "格式"), ({"more": 1}, "格式")):
            self.agree(**change)
            with self.subTest(change=change):
                self.refused(words)
        path = self.agree()
        path.chmod(0o644)
        self.refused("权限")
        path.unlink()
        (self.folder / "elsewhere.json").write_text("{}")
        path.symlink_to(self.folder / "elsewhere.json")
        self.refused("没有主人的同意记录")
        path.unlink()
        path.write_text("{")
        self.refused("读不出")
        self.agree()
        for version in ((VERSION[0], None), ("d" * 40, VERSION[1])):
            with mock.patch.object(phase, "version", lambda: version):
                self.refused("同意的是")

    def test_one_agreement_one_attempt(self):
        self.agree()
        self.world(watcher="off")
        real = self.run_step
        with mock.patch.object(phase, "run", lambda step, part: "没成" if (step["id"], part) == ("item04-watch", "hand_over") else real(step, part)):
            self.assertEqual(self.call("hand-over", "--go", GO), 1)
        self.clean()
        self.assertEqual(self.call("hand-over", "--go", GO), 2)
        self.assertIn("已经用过", self.said)
        other = "msg_" + "b2" * 6
        self.agree(other)
        self.assertEqual(self.call("hand-over", "--go", other), 0, self.said)
        self.assertEqual(self.call("back-to-trial"), 0)
        self.assertEqual(self.call("hand-over", "--go", other), 2)

    def test_it_stays_locked_in_this_version(self):
        self.agree()
        with mock.patch.object(phase, "HAND_OVER_OPEN", False):
            self.refused("这一版没有开放交接")


if __name__ == "__main__":
    unittest.main()

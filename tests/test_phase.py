import fcntl
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from integration import phase, resident


INSTALLED, phase_told = getattr(phase, "installed", None), phase.told


class Base(unittest.TestCase):
    opened = False

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.trace = self.folder / "trace"
        for name, path in (("STATE", self.folder / "phase.json"), ("STEPS", self.folder / "steps.json")):
            patch = mock.patch.object(phase, name, path)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(phase.signal, "signal")
        patch.start()
        self.addCleanup(patch.stop)
        if self.opened:
            for name, value in (("HAND_OVER_OPEN", True), ("version", lambda: ("c" * 40, "v9.9.9")), ("installed", lambda private: None)):
                patch = mock.patch.object(phase, name, value, create=True)
                patch.start()
                self.addCleanup(patch.stop)
        self.steps()

    def agreed(self):
        """给现在这几步写一份新的同意记录，返回记录号。每份只能用一次。"""
        folder = self.folder / "consents"
        folder.mkdir(exist_ok=True)
        go = "msg_%012x" % (0xabcdef000000 + len(list(folder.glob("*.json"))))
        steps = sorted(json.loads(phase.STEPS.read_text(encoding="utf-8"))["steps"], key=lambda one: one["order"])
        path = folder / (go + ".json")
        path.write_text(json.dumps({"schema": "agent-infra.consent/1", "id": go, "action": "hand-over", "tag": "v9.9.9", "commit": "c" * 40,
                                    "steps": [step["id"] for step in steps], "words": "yes", "said_at": 1, "not_after": 1 << 33}), encoding="utf-8")
        path.chmod(0o600)
        return go

    def steps(self, *names, bad=()):
        """每一步的三条命令都只在 trace 里记一笔；bad 里的那条记完再报错。"""
        def command(word):
            return ["/bin/sh", "-c", f"echo {word} >> '{self.trace}'; exit {int(word in bad)}"]
        steps = [{"id": name, "host": "mac", "order": 100 - number, "hand_over": command(f"{name}-over"),
                  "back": command(f"{name}-back"), "verify": command(f"{name}-seen")}
                 for number, name in enumerate(names)]
        phase.STEPS.write_text(json.dumps({"steps": steps}), encoding="utf-8")

    def ran(self):
        words = self.trace.read_text(encoding="utf-8").split() if self.trace.exists() else []
        self.trace.unlink(missing_ok=True)
        return words

    def call(self, *words):
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as said:
            code = phase.main(list(words))
        self.said = said.getvalue()
        return code


class LockedTest(Base):
    """这一版的样子：常量不动，交接锁着。"""

    def test_hand_over_is_refused_and_touches_nothing(self):
        self.steps("one", "two")
        self.assertEqual(self.call("hand-over", "--go", "yes"), 2)
        self.assertFalse(phase.STATE.exists())
        self.call("init", "--allow", "key")
        before, seen = phase.STATE.read_bytes(), phase.STATE.stat()
        for go in ("yes", "any-other-word"):
            self.assertEqual(self.call("hand-over", "--go", go), 2)
            self.assertIn("这一版没有开放交接", self.said)
        now = phase.STATE.stat()
        self.assertEqual((phase.STATE.read_bytes(), now.st_ino, now.st_mtime_ns), (before, seen.st_ino, seen.st_mtime_ns))
        self.assertEqual(self.ran(), [])

    def test_back_to_trial_during_the_trial_touches_nothing(self):
        self.steps("one", "two", bad=("one-back",))
        self.call("init", "--allow", "key")
        before, seen = phase.STATE.read_bytes(), phase.STATE.stat()
        for _ in range(3):
            self.assertEqual(self.call("back-to-trial"), 0)
        now = phase.STATE.stat()
        self.assertEqual((phase.STATE.read_bytes(), now.st_ino, now.st_mtime_ns), (before, seen.st_ino, seen.st_mtime_ns))
        self.assertEqual(self.ran(), [])

    def test_a_state_that_is_not_the_trial_can_still_go_back(self):
        self.steps("late", "early")
        handed = json.dumps({"schema": phase.SCHEMA, "phase": "handed-over", "allow": ["key"], "changed_at": 1, "go": "g"})
        for raw, allow in ((handed, ["key"]), ("broken", [])):
            phase.STATE.write_text(raw, encoding="utf-8")
            self.assertEqual(self.call("back-to-trial"), 0)
            self.assertEqual(self.ran(), ["late-back", "early-back"])
            self.assertEqual((phase.stored()["phase"], phase.stored()["allow"]), ("trial", allow))


class OpenedTest(Base):
    """把常量打开以后的行为，等开放交接那一版用。"""

    opened = True

    def test_anything_unreadable_is_trial_with_an_empty_list(self):
        good = {"schema": phase.SCHEMA, "phase": "handed-over", "allow": ["a"], "changed_at": 1, "go": "g"}
        self.assertEqual((phase.read()["phase"], phase.read()["allow"]), ("trial", []))
        for change in ({"phase": "open"}, {"allow": "a"}, {"allow": [""]}, {"go": None}, {"schema": "x"},
                       {"changed_at": True}, {"extra": 1}):
            phase.STATE.write_text(json.dumps({**good, **change}), encoding="utf-8")
            self.assertEqual((phase.read()["phase"], phase.read()["allow"]), ("trial", []), change)
        for raw in ("", "{", "[]", "null"):
            phase.STATE.write_text(raw, encoding="utf-8")
            self.assertEqual(phase.read()["phase"], "trial", raw)
        phase.STATE.write_text(json.dumps(good), encoding="utf-8")
        self.assertEqual(phase.read(), good)
        self.assertEqual(self.call("show"), 0)
        for raw in ("{", None):
            phase.STATE.write_text(raw, encoding="utf-8") if raw else phase.STATE.unlink()
            self.assertEqual(self.call("show"), 1, raw)

    def test_install_only_writes_when_there_is_no_file(self):
        self.assertEqual(self.call("init", "--allow", "one"), 0)
        self.assertEqual((phase.stored()["phase"], phase.stored()["allow"], phase.stored()["go"]), ("trial", ["one"], None))
        self.assertEqual(stat.S_IMODE(phase.STATE.stat().st_mode), 0o600)
        self.call("hand-over", "--go", self.agreed())
        before = phase.STATE.read_bytes()
        self.assertEqual(self.call("init", "--allow", "two"), 0)
        self.assertEqual(phase.STATE.read_bytes(), before)
        phase.STATE.write_text("broken", encoding="utf-8")
        self.call("init")
        self.assertEqual(phase.STATE.read_text(encoding="utf-8"), "broken")

    def test_allow_adds_once_and_keeps_the_phase(self):
        self.call("init")
        for key in ("one", "two", "one"):
            self.assertEqual(self.call("allow", key), 0)
        self.assertEqual((phase.stored()["phase"], phase.stored()["allow"]), ("trial", ["one", "two"]))

    def test_steps_run_in_order_and_the_state_is_written_last(self):
        self.call("init", "--allow", "one")
        self.steps("late", "early")
        go = self.agreed()
        self.assertEqual(self.call("hand-over", "--go", go), 0)
        self.assertEqual(self.ran(), ["early-over", "early-seen", "late-over", "late-seen"])
        self.assertEqual((phase.stored()["phase"], phase.stored()["go"], phase.stored()["allow"]), ("handed-over", go, ["one"]))
        self.assertEqual(self.call("hand-over", "--go", "again"), 0)
        self.assertEqual((self.ran(), phase.stored()["go"]), ([], go))

    def test_the_copy_for_nodeb_goes_out_after_every_state_and_not_before(self):
        self.call("init")
        self.steps("one")
        listed = json.loads(phase.STEPS.read_text(encoding="utf-8"))
        tell = lambda code: ["/bin/sh", "-c", f"/usr/bin/sed 's/.*phase\": \"\\([a-z-]*\\).*/told-\\1/' '{phase.STATE}' >> '{self.trace}'; exit {code}"]
        phase.STEPS.write_text(json.dumps({**listed, "tell": tell(5)}), encoding="utf-8")
        go = self.agreed()
        self.assertEqual(self.call("hand-over", "--go", go), 2)             # 送不到，旧请求就清不掉：不开始，同意也没用掉
        self.assertIn("NODEB 没有收下", self.said)
        self.assertEqual((self.ran(), phase.stored()["phase"], list((self.folder / "consents").glob("*.used"))), (["told-trial"], "trial", []))
        for code, said in ((0, ""), (5, "NODEB 还不知道")):
            phase.STEPS.write_text(json.dumps({**listed, "tell": tell(0)}), encoding="utf-8")
            real = phase.write

            def write(*words):                                              # 写完「已交接」线就断了
                real(*words)
                phase.STEPS.write_text(json.dumps({**listed, "tell": tell(code)}), encoding="utf-8")
            with mock.patch.object(phase, "write", write), mock.patch.object(phase, "told", lambda teller: phase_told(phase.load_steps(None)[1])):
                self.assertEqual(self.call("hand-over", "--go", self.agreed()), int(code > 0))
            self.assertIn(said, self.said)
            self.assertEqual((self.ran(), phase.stored()["phase"]), (["told-trial", "one-over", "one-seen", "told-handed-over"], "handed-over"))
            self.assertEqual(self.call("hand-over", "--go", "again"), int(code > 0))        # 只补送，不再做一遍
            self.assertEqual(self.ran(), ["told-handed-over"])
            self.assertEqual(self.call("back-to-trial"), int(code > 0))
            self.assertEqual((self.ran(), phase.stored()["phase"]), (["told-returning", "one-back"], "returning" if code else "trial"))

    def test_what_is_installed_has_to_be_what_was_agreed_to(self):
        self.call("init")
        self.steps("one")
        go = self.agreed()
        clean = {name: [] for name in ("不同", "缺少", "多出", "将新增", "读不到")}
        for found in ({**clean, "不同": ["nodeb watch.py：内容不同"]}, {**clean, "读不到": ["nodeb：没有回话"]}):
            with mock.patch.object(phase, "installed", INSTALLED), mock.patch.object(phase, "Plan") as plan, mock.patch.object(phase, "check", return_value=(found, 1)) as asked:
                self.assertEqual(self.call("hand-over", "--go", go), 2)
            self.assertEqual(asked.call_args[0], (plan.return_value, "release", ["mac", "colima", "nodeb"]))
            self.assertIn("没有交接", self.said)
            self.assertEqual((self.ran(), phase.stored()["phase"], list((self.folder / "consents").glob("*.used"))), ([], "trial", []))
        phase.STEPS.write_text(json.dumps({**json.loads(phase.STEPS.read_text()), "running": []}))
        with mock.patch.object(phase, "installed", INSTALLED), mock.patch.object(phase, "Plan"), mock.patch.object(phase, "check", return_value=(clean, 9)):
            self.assertEqual(self.call("hand-over", "--go", go), 0, self.said)

    def test_what_runs_has_to_be_younger_than_its_files(self):
        """文件都对，常驻的程序是换文件以前起来的、同一秒的、没在跑的、看不清的，都不交接，同意记录也没用掉。"""
        self.call("init")
        self.steps("one")
        go, plan = self.agreed(), mock.Mock()
        plan.fill = lambda text, name: text.replace("@@ACCOUNT@@", "someone")
        plan.rows = [{"place": place, "host": host, "target": "/" + place + "/code.py"} for place, host in (("a", "mac"), ("b", "nodeb"), ("c", "nodeb"), ("d", "nodeb"))]
        listed = json.loads(phase.STEPS.read_text())
        listed["running"] = [{"unit": "local.@@ACCOUNT@@.a", "host": "mac", "always": True, "places": ["a"]}, {"unit": "b.service", "host": "nodeb", "always": True, "places": ["b", "c"]},
                             {"unit": "d.service", "host": "nodeb", "always": False, "places": ["d"]}]
        phase.STEPS.write_text(json.dumps(listed))
        good, asked = {"local.someone.a": [101, 100, "/a/code.py"], "b.service": [200, 100, "/c/code.py"], "d.service": None}, []

        def ask(host, program, values, programs):
            self.assertIs(program, phase.started)
            asked.append((host, programs))
            if self.wrong is OSError:
                raise OSError("no route")
            return {name: {**good, **self.wrong}[name] for name in programs}
        with mock.patch.object(phase, "installed", INSTALLED), mock.patch.object(phase, "Plan", return_value=plan), mock.patch.object(phase, "check", return_value=({"不同": []}, 9)), \
                mock.patch.object(phase, "ask", ask):
            for self.wrong, words in (({"local.someone.a": [100, 100, "/a/code.py"]}, "mac local.someone.a 01-01 00:01:40 UTC 起来，不晚于 /a/code.py"), ({"b.service": [99, 100, "/c/code.py"]}, "nodeb b.service"),
                                      ({"b.service": None}, "nodeb b.service 没在跑"), ({"b.service": "退出 1"}, "nodeb b.service 停没停看不清：退出 1"), ({"d.service": "退出 1"}, "nodeb d.service 停没停看不清：退出 1"), ({"d.service": [99, 100, "/d/code.py"]}, "nodeb d.service"), (OSError, "看不清：no route")):
                self.assertEqual(self.call("hand-over", "--go", go), 2)
                self.assertIn(words, self.said)
                self.assertEqual((self.ran(), phase.stored()["phase"], list((self.folder / "consents").glob("*.used"))), ([], "trial", []))
            self.wrong = {}
            asked.clear()
            self.assertEqual(self.call("hand-over", "--go", go), 0, self.said)
        self.assertEqual(asked, [("mac", {"local.someone.a": ["/a/code.py"]}), ("nodeb", {"b.service": ["/b/code.py", "/c/code.py"], "d.service": ["/d/code.py"]})])

    ONE = "local.agent-infra.no-such-service-20261230"
    # 12-30 在生产用的这台 Mac 上只读问了一次 launchctl print gui/501/<上面这个不存在的名字>：退出 113，标准输出是空的，错误输出就是这两行
    MISSING = (113, "", 'Bad request.\nCould not find service "local.agent-infra.no-such-service-20261230" in domain for user gui: 501\n')
    HEAD = "gui/501/%s = {\n" % ONE
    MINE = {"launchctl": (0, HEAD + "\tstate = running\n\tpid = %d\n\tevents = {\n\t\tstate = 7\n\t}\n}\n"), "systemctl": (0, "LoadState=loaded\nActiveState=active\nMainPID=%d\n")}
    STOPPED = {"launchctl": ((0, HEAD + "\tstate = not running\n\truns = 3\n}\n"), MISSING), "systemctl": ((0, "MainPID=0\nLoadState=loaded\nActiveState=inactive\n"),)}
    # Mac 上说不准的：113 却没有点名是它、答的是别的服务、自己前后矛盾
    UNSURE = ((113, ""), (113, "", "Bad request.\n"), (113, "", MISSING[2].replace(ONE, "local.someone.else")), (113, "", MISSING[2].replace(ONE, ONE + "-2")), (113, "", MISSING[2].replace("501", "502")),
              (113, "", MISSING[2].replace("user gui: 501", "system")), (113, HEAD + "\tstate = running\n\tpid = %d\n}\n", MISSING[2]), (113, HEAD + "\tstate = running\n}\n", MISSING[2]), (0, "", MISSING[2]), (1, "", MISSING[2]), (0, ""),
              (0, "gui/501/local.someone.else = {\n\tstate = not running\n}\n"), (0, "gui/501/local.someone.else = {\n\tstate = running\n\tpid = %d\n}\n"), (0, "gui/502/%s = {\n\tstate = not running\n}\n" % ONE),
              (0, "\tstate = not running\n"), (0, HEAD + "\tstate = running\n}\n"), (0, HEAD + "\tstate = not running\n\tpid = 7\n}\n"), (0, HEAD + "\tstate = waiting\n}\n"), (0, HEAD + "\tstate = waiting\n\tpid = %d\n}\n"),
              (0, HEAD + "}\n"), (0, HEAD + "\tthing = {\n\t\tstate = not running\n\t}\n}\n"), (1, "", "no answer"), (3, "", "Could not find domain"), (1, HEAD + "\tstate = not running\n}\n"), (1, HEAD + "\tstate = running\n\tpid = %d\n}\n"))

    def seen(self, system, answer, ps=None):
        """started() 看一个服务：登记的那一问是替身，ps 和文件是真的。给了 ps 就用给的那次回答。"""
        run, asked = subprocess.run, []

        def ask(words, **more):
            if words[0] == "/bin/ps":
                return run(words, **more) if ps is None else subprocess.CompletedProcess(words, *ps)
            asked.append(words)
            if isinstance(answer, Exception):
                raise answer
            return subprocess.CompletedProcess(words, answer[0], answer[1].replace("%d", str(os.getpid())), answer[2] if len(answer) > 2 else "")
        with mock.patch.object(subprocess, "run", ask), mock.patch.object(sys, "platform", {"launchctl": "darwin", "systemctl": "linux"}[system]), mock.patch.object(os, "getuid", return_value=501):
            found = phase.started({self.ONE: [str(self.folder / "old.py"), str(self.folder / "new.py")]})[self.ONE]
        self.assertEqual([words[:3] for words in asked], [{"launchctl": ["/bin/launchctl", "print", "gui/501/" + self.ONE], "systemctl": ["/usr/bin/systemctl", "--user", "show"]}[system]])
        return found

    def files(self):
        (self.folder / "old.py").touch()
        os.utime(self.folder / "old.py", (1000, 1000))
        (self.folder / "new.py").touch()

    def test_the_start_of_a_program_is_read_on_either_machine(self):
        """查的是跑着这条测试的进程。两种系统问法不同，进程号之后的一样。"""
        self.files()
        for system, answer in self.MINE.items():
            begun, when, last = self.seen(system, answer)
            self.assertEqual((when, last), (int((self.folder / "new.py").stat().st_mtime), str(self.folder / "new.py")))
            self.assertTrue(-1 <= time.time() - begun < 3600, begun)

    def test_only_a_plain_word_of_the_system_means_stopped(self):
        """以前查询退出 1、ps 没回答也得到 None，和停着的一样。现在只有系统明确说停着才是 None，别的都写出原因。Mac 上退出 113 还要原话点名是这个服务、这个域。"""
        self.files()
        for system, answers in self.STOPPED.items():
            for answer in answers:
                self.assertIsNone(self.seen(system, answer), answer)
        gone = (1, "", "")
        odd = {"launchctl": self.UNSURE,
               "systemctl": ((1, "", "Failed to connect to bus"), (1, "LoadState=loaded\nActiveState=inactive\nMainPID=0\n"), (113, "LoadState=loaded\nActiveState=inactive\nMainPID=0\n"), (0, ""), (0, "MainPID=0\n"),
                             (0, "LoadState=not-found\nActiveState=inactive\nMainPID=0\n"), (0, "LoadState=loaded\nActiveState=failed\nMainPID=0\n"), (0, "LoadState=loaded\nActiveState=activating\nMainPID=0\n"),
                             (0, "LoadState=loaded\nActiveState=active\nMainPID=0\n"), (0, "LoadState=loaded\nActiveState=inactive\nMainPID=7\n"), (0, "LoadState=loaded\nActiveState=inactive\n"),
                             (1, "LoadState=loaded\nActiveState=active\nMainPID=%d\n"), (0, "LoadState=loaded\nActiveState=deactivating\nMainPID=%d\n"))}
        for system, answers in odd.items():
            for answer in (*answers, OSError("no such program"), subprocess.TimeoutExpired("x", 20)):
                with self.subTest(system=system, answer=answer):
                    self.assertTrue(type(self.seen(system, answer)) is str and self.seen(system, answer))
            for ps in (gone, (0, "\n", ""), (0, "what\n", "")):                       # 看着看着进程没了，或 ps 答得不明
                self.assertIs(type(self.seen(system, self.MINE[system], ps)), str, ps)
        (self.folder / "new.py").unlink()                                       # 文件读不到，也不能当停着
        self.assertIs(type(self.seen("launchctl", self.MINE["launchctl"])), str)

    def test_a_program_nobody_could_ask_about_is_not_taken_for_parked(self):
        """可选的那个（NODEB 的看门程序）查不清，照样不交接，同意记录没用掉；明确停着才放过。从查询一路走到命令的退出码。"""
        self.asked_all_the_way("nodeb", "watch.service", (((1, ""), None), (self.MINE["systemctl"], (1, "", "")), ((0, "LoadState=not-found\nActiveState=inactive\nMainPID=0\n"), None)), self.STOPPED["systemctl"][0])

    def test_a_program_of_the_mac_that_launchd_does_not_plainly_name_is_not_taken_for_parked(self):
        """同一条路，Mac 上的：退出 113 却没有点名、答的是别的服务、说在跑又没有进程号，都不交接；真机的那句原话才算没有载入。"""
        self.asked_all_the_way("mac", self.ONE, [(answer, None) for answer in self.UNSURE], self.MISSING)

    def asked_all_the_way(self, host, unit, unsure, parked):
        self.call("init")
        self.steps("one")
        self.files()
        listed, go = json.loads(phase.STEPS.read_text()), self.agreed()
        phase.STEPS.write_text(json.dumps({**listed, "running": [{"unit": unit, "host": host, "always": False, "places": ["w"]}]}))
        plan = mock.Mock(values={}, rows=[{"place": "w", "host": host, "target": str(self.folder / "old.py")}])
        plan.fill = lambda text, name: text
        real = subprocess.run

        def answered(answer, ps=None):
            def ask(words, **more):
                if words[0] in ("/usr/bin/systemctl", "/bin/launchctl"):
                    code, out, err = (*answer, "")[:3]
                    return subprocess.CompletedProcess(words, code, out.replace("501", str(os.getuid())).replace("%d", str(os.getpid())), err.replace("501", str(os.getuid())))
                return subprocess.CompletedProcess(words, *ps) if ps and words[0] == "/bin/ps" else real(words, **more)
            with mock.patch.object(phase, "installed", INSTALLED), mock.patch.object(phase, "Plan", return_value=plan), mock.patch.object(phase, "check", return_value=({"不同": []}, 9)), \
                    mock.patch.object(phase, "ask", lambda host, program, values, programs: program(programs)), mock.patch.object(subprocess, "run", ask), \
                    mock.patch.object(sys, "platform", {"nodeb": "linux", "mac": "darwin"}[host]):
                return self.call("hand-over", "--go", go)
        for answer, ps in unsure:
            self.assertEqual(answered(answer, ps), 2, answer)
            self.assertIn(host + " " + unit + " 停没停看不清", self.said)
            self.assertEqual((self.ran(), phase.stored()["phase"], list((self.folder / "consents").glob("*.used"))), ([], "trial", []))
        self.assertEqual(answered(parked), 0, self.said)
        self.assertEqual(phase.stored()["phase"], "handed-over")

    def test_letting_go_and_the_command_do_not_get_in_each_others_way(self):
        """整条命令拿着目录锁要几分钟，放行方不碰那把，随时能放；放行方手里的锁只拿一小会儿，退回等一下就写进去，不会因此失败。"""
        self.call("init")
        self.steps("one", "two")
        free, real = [], phase.run

        def run(step, part):
            with phase.phase_switch.still(phase.STATE, 0):
                free.append(part)
            with self.assertRaises(phase.Refuse), phase.alone():
                pass
            return real(step, part)
        with mock.patch.object(phase, "run", run):
            self.assertEqual(self.call("hand-over", "--go", self.agreed()), 0, self.said)
            held, seen = threading.Event(), []

            def let_go():
                with phase.phase_switch.still(phase.STATE):
                    held.set()
                    time.sleep(.3)
                    seen.append(phase.stored()["phase"])
            one = threading.Thread(target=let_go)
            one.start()
            held.wait(5)
            self.assertEqual(self.call("back-to-trial"), 0, self.said)
            one.join()
        self.assertEqual((seen, len(free), phase.stored()["phase"]), (["handed-over"], 6, "trial"))

    def test_a_lock_that_is_never_given_back_changes_nothing(self):
        self.call("init", "--allow", "one")
        self.steps("one")
        self.call("hand-over", "--go", self.agreed())
        self.ran()
        before, real = phase.STATE.read_bytes(), phase.phase_switch.still
        with real(phase.STATE), mock.patch.object(phase.phase_switch, "still", lambda switch, seconds: real(switch, .1)):
            for words in (("back-to-trial",), ("allow", "two")):
                self.assertEqual(self.call(*words), 2)
                self.assertIn("总开关没有改", self.said)
        self.assertEqual((phase.STATE.read_bytes(), self.ran(), [path.name for path in self.folder.glob(".phase*")]), (before, [], []))
        self.assertEqual(self.call("back-to-trial"), 0)

    def test_the_question_is_sent_whole_to_nodeb(self):
        """整段发过去的那一份自己跑得起来：这里换成在本机另起一个 python3 执行，没有这个登记就是没在跑。"""
        run = subprocess.run

        def here(words, **more):
            self.assertEqual((words[0], words[-2]), ("ssh", "somebody@example"))
            # 保留整段传输和独立解释器，只模拟远端用户服务管理器的明确停机回答。
            prefix = "python3 -I -c "
            self.assertTrue(words[-1].startswith(prefix))
            manager = """
import sys, subprocess
sys.platform = "linux"
def stopped(argv, **options):
    assert argv == ["/usr/bin/systemctl", "--user", "show", "local.nobody.no-such-program",
                    "-p", "LoadState,ActiveState,MainPID"]
    return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\\nActiveState=inactive\\nMainPID=0\\n", "")
subprocess.run = stopped
"""
            command = prefix + shlex.quote(manager) + words[-1][len(prefix):]
            return run(["/bin/sh", "-c", command], **more)
        with mock.patch.object(resident.subprocess, "run", here):
            self.assertEqual(resident.ask("nodeb", phase.started, {"NODEB_SSH": "somebody@example"}, programs={"local.nobody.no-such-program": [str(self.folder)]}), {"local.nobody.no-such-program": None})
            self.assertEqual(resident.look("nodeb", ["/no/such/file"], [], {"NODEB_SSH": "somebody@example"}), {"files": {"/no/such/file": None}, "folders": {}})

    def test_the_programs_that_stay_are_listed_with_places_of_the_release(self):
        """名单里的每一个都有登记文件，它读的每一处都在清单里。"""
        listed = json.loads((phase.ROOT / "config/dual-host-example/phase-steps.json").read_text())["running"]
        places = json.loads((phase.ROOT / "config/dual-host-example/resident/manifest.json").read_text())["places"]
        files = {path.name for path in (phase.ROOT / "config/dual-host-example").rglob("*") if path.suffix in (".plist", ".service")}
        self.assertEqual([one["host"] for one in listed], ["mac", "nodeb", "nodeb"])
        for one in listed:
            self.assertLessEqual(set(one["places"]), set(places))
            self.assertIn(one["unit"] + (".plist" if one["host"] in ("mac", "node-a") else ""), files)

    def test_the_version_grows_with_every_change_of_the_phase_and_not_with_the_list(self):
        with mock.patch.object(phase.time, "time", return_value=1000.5):
            self.call("init")
            seen = [phase.stored()["changed_at"]]
            for words in (("allow", "one"), ("allow", "two"), ("back-to-trial",)):
                self.call(*words)
                seen.append(phase.stored()["changed_at"])
            self.assertEqual(seen, [1000, 1000, 1000, 1002])
            phase.write("handed-over", ["one"], "g")
            self.call("allow", "three")                         # 交接期间加名单，这次交接里等着首次放行的席位票照样有效
        self.assertEqual({name: phase.stored()[name] for name in ("changed_at", "go", "allow")}, {"changed_at": 1003, "go": "g", "allow": ["one", "three"]})

    def test_any_failure_puts_everything_back(self):
        self.call("init", "--allow", "one")
        before = phase.STATE.read_bytes()
        for bad in ("second-over", "second-seen"):
            self.steps("never", "second", "first", bad=(bad,))
            self.assertEqual(self.call("hand-over", "--go", self.agreed()), 1)
            words = self.ran()
            self.assertEqual(words[-2:], ["second-back", "first-back"])
            self.assertFalse([word for word in words if word.startswith("never")])
            self.assertEqual(phase.STATE.read_bytes(), before)
        self.steps("second", "first", bad=("second-over", "second-back"))
        self.assertEqual(self.call("hand-over", "--go", self.agreed()), 1)
        self.assertIn("first-back", self.ran())
        self.assertIn("second 的 back 没成", self.said)

    def test_interrupted_hand_over_also_goes_back(self):
        self.call("init")
        self.steps("only")
        real = phase.run
        def broken(step, part):
            if part == "verify":
                raise KeyboardInterrupt
            return real(step, part)
        with mock.patch.object(phase, "run", broken), self.assertRaises(KeyboardInterrupt):
            self.call("hand-over", "--go", self.agreed())
        self.assertEqual((self.ran(), phase.stored()["phase"]), (["only-over", "only-back"], "trial"))

    def test_back_to_trial_can_be_repeated_and_keeps_the_list(self):
        self.call("init", "--allow", "one")
        self.steps("late", "early")
        self.call("hand-over", "--go", self.agreed())
        self.ran()
        for _ in range(2):
            self.assertEqual(self.call("back-to-trial"), 0)
            self.assertEqual(self.ran(), ["late-back", "early-back"])
            self.assertEqual((phase.stored()["phase"], phase.stored()["allow"], phase.stored()["go"]), ("trial", ["one"], None))
        self.steps("late", "early", bad=("late-back",))
        self.assertEqual(self.call("back-to-trial"), 1)
        self.assertEqual((self.ran(), phase.stored()["phase"]), (["late-back", "early-back"], "returning"))
        self.assertEqual(self.call("allow", "two"), 0)                      # 名单照样能加，但要退完才生效
        self.assertEqual((phase.stored()["phase"], phase.stored()["allow"]), ("returning", ["one", "two"]))
        self.assertEqual(self.call("hand-over", "--go", self.agreed()), 2)
        self.assertIn("正在退回", self.said)

    def test_bad_steps_and_unreadable_state_refuse_before_doing_anything(self):
        self.assertEqual(self.call("hand-over", "--go", self.agreed()), 2)
        self.call("init")
        self.steps("one", "two")
        steps = json.loads(phase.STEPS.read_text(encoding="utf-8"))
        for change in ({"host": "nodeb"}, {"verify": []}, {"verify": "true"}, {"back": ["@@NODEB_HOME@@/x"]}, {"id": "two"}, {"more": 1}):
            changed = {"steps": [{**steps["steps"][0], **change}, steps["steps"][1]]}
            phase.STEPS.write_text(json.dumps(changed), encoding="utf-8")
            self.assertEqual(self.call("hand-over", "--go", self.agreed()), 2, change)
            self.assertEqual((self.ran(), phase.stored()["phase"]), ([], "trial"))

    def test_nodeb_steps_go_through_ssh_with_the_private_target(self):
        self.call("init")
        self.steps("only")
        steps = json.loads(phase.STEPS.read_text(encoding="utf-8"))
        steps["steps"][0].update(host="nodeb", hand_over=["/bin/do", "two words"], verify=["/bin/see"], back=["/bin/undo"])
        phase.STEPS.write_text(json.dumps(steps), encoding="utf-8")
        private = self.folder / "private.env"
        private.write_text("NODEB_SSH=someone@example\n", encoding="utf-8")
        os.chmod(private, 0o600)
        done, go = subprocess.CompletedProcess([], 0, "", ""), self.agreed()
        with mock.patch.object(phase.subprocess, "run", return_value=done) as called:
            self.assertEqual(self.call("hand-over", "--go", go, "--private", str(private)), 0)
        self.assertEqual([one.args[0][-2:] for one in called.call_args_list],
                         [["someone@example", "/bin/do 'two words'"], ["someone@example", "/bin/see"]])

    def test_only_one_command_changes_it_at_a_time(self):
        with phase.alone():
            other = subprocess.run([sys.executable, "-B", "-c",
                "from pathlib import Path; import sys; from integration import phase; "
                "phase.STATE = Path(sys.argv[1]); sys.exit(phase.main(['init']))", str(phase.STATE)],
                cwd=phase.ROOT, capture_output=True, text=True)
        self.assertEqual(other.returncode, 2)
        self.assertFalse(phase.STATE.exists())


class DropTest(Base):
    """从名单里撤下一个业务键。账都是临时目录里的真文件，开发位的票账用一个替身程序回答。"""

    KEY, RUN = "ALPHA#829", "run-829-0001"

    def setUp(self):
        super().setUp()
        self.jobs, admin = self.folder / "jobs", self.folder / "supervisor-retry-02"
        self.short, self.long = admin / "eval-declared", admin / "eval-long"
        for path in (self.jobs / "keys", self.jobs / "runs", *(base / name for base in (self.short, self.long) for name in ("authority/approvals", "runs"))):
            path.mkdir(parents=True)
        self.book = self.folder / "node/ledger.json"
        self.put(self.jobs / "code/mac/settings.json", {"prefix": "ai-job-", "state": str(self.book.parent)})
        self.put(self.book, {"rows": {"devslot-mac": {}}})
        self.seat = self.folder / "seat.json"
        self.put(self.seat, {"open": [], "prepared": None})
        self.put(admin / "a2-v2/lf_seat_ctl.py", f"import sys; assert sys.argv[1:] == ['status']; print(open({str(self.seat)!r}).read())")
        self.call("init", "--allow", "one", "--allow", self.KEY, "--allow", "two")

    def put(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if type(value) is str else json.dumps(value), encoding="utf-8")

    def taken_in(self, state=None, site="NODEB", folder=True):
        self.put(self.jobs / "keys" / (hashlib.sha256(self.KEY.encode()).hexdigest() + ".json"), {"key": self.KEY, "run": self.RUN, "site": site})
        if folder:
            self.put(self.jobs / "runs" / self.RUN / "job.json", {})
        if state:
            self.put(self.jobs / "runs" / self.RUN / "state.json", {"state": state})

    def seen(self):
        now = phase.STATE.stat()
        return phase.STATE.read_bytes(), now.st_ino, now.st_mtime_ns

    def refused(self, *words):
        before = self.seen()
        self.assertEqual(self.call("drop", self.KEY), 2)
        for word in words:
            self.assertIn(word, self.said)
        self.assertEqual(self.seen(), before, self.said)

    def dropped(self):
        self.assertEqual(self.call("drop", self.KEY), 0, self.said)
        self.assertEqual(phase.stored()["allow"], ["one", "two"])

    def test_one_key_goes_and_nothing_else_changes(self):
        before = phase.stored()
        self.dropped()
        self.assertEqual(phase.stored(), {**before, "allow": ["one", "two"]})
        self.assertEqual(stat.S_IMODE(phase.STATE.stat().st_mode), 0o600)
        self.assertEqual(list(self.folder.glob(".phase*")), [])

    def test_a_key_that_is_not_there(self):
        self.dropped()
        before = self.seen()
        for key in (self.KEY, "One", "ALPHA#82"):
            with redirect_stdout(StringIO()) as told:
                self.assertEqual(phase.main(["drop", key]), 0)
            self.assertIn("名单里没有", told.getvalue())
        self.assertEqual(self.seen(), before)

    def test_every_phase_as_with_allow(self):
        for name, go in (("returning", None), ("handed-over", "g")):
            row = {"schema": phase.SCHEMA, "phase": name, "allow": ["one", self.KEY, "two"], "changed_at": 7, "go": go}
            self.put(phase.STATE, row)
            self.dropped()
            self.assertEqual(phase.stored(), {**row, "allow": ["one", "two"]})
        for raw in ("broken", None):
            phase.STATE.write_text(raw, encoding="utf-8") if raw else phase.STATE.unlink()
            for word in ("allow", "drop"):
                self.assertEqual(self.call(word, self.KEY), 2)
                self.assertIn("先跑 back-to-trial", self.said)
            self.assertEqual(phase.STATE.read_text(encoding="utf-8") if raw else phase.STATE.exists(), raw or False)

    def test_a_job_of_the_unified_entry_that_has_not_ended(self):
        self.taken_in(folder=False)
        self.refused(self.RUN, "还没收完")
        self.taken_in()
        self.refused(self.RUN, "waiting")
        for site in ("NODEB", "Mac"):
            for state in ("waiting", "held", "queued", "running", "some-new-word"):
                self.taken_in(state, site)
                self.refused(self.RUN, site, state)
        for state in ("returned", "failed", "cancelled", "withdrawn"):
            self.taken_in(state)
            self.dropped()
            self.call("allow", self.KEY)
            self.put(phase.STATE, {**phase.stored(), "allow": ["one", self.KEY, "two"]})

    def test_a_job_on_the_mac_has_ended_when_its_row_is_gone(self):
        self.taken_in("returned", "Mac")
        self.put(self.book, {"rows": {"devslot-mac": {}, "ai-job-" + self.RUN: {}}})
        self.refused(self.RUN, "还没归还")
        self.put(self.book, {"rows": {"devslot-mac": {}, "ai-job-another-run-1": {}}})
        self.dropped()

    def test_a_ticket_of_the_older_entries(self):
        for base, word, ends in ((self.short, "短票", ("finished.json", "unstarted.json")), (self.long, "长票", ("retired.json",))):
            for end in ends:
                run = "old-" + end[:4]
                self.put(base / "authority/approvals" / run / "request.json", {"key": self.KEY})
                self.refused(run, word)                                     # 签了，还没交
                self.put(base / "runs" / run / "submit-intent.json", {})
                self.put(base / "runs" / run / "cancel-intent.json", {})    # 想撤不等于撤完
                self.refused(run, word)
                self.put(base / "runs" / run / end, {})
        self.put(self.short / "authority/approvals/other/request.json", {"key": "ALPHA#8290"})
        self.dropped()

    def test_every_ticket_is_named(self):
        self.taken_in("held")
        for base, run in ((self.short, self.RUN), (self.short, "old-1"), (self.long, "old-2")):
            self.put(base / "authority/approvals" / run / "request.json", {"key": self.KEY})
        self.put(self.seat, {"open": [{"run": "seat-000003", "state": "EXECUTING"}], "prepared": None})
        self.refused("old-1", "old-2", "seat-000003")
        self.assertEqual(self.said.count(self.RUN), 1)

    def test_a_development_seat_that_is_not_returned(self):
        for state in ("HELD", "MATCHING", "EXECUTING", "RETIRING"):
            self.put(self.seat, {"open": [{"run": "seat-000003", "state": state}], "prepared": None})
            self.refused("seat-000003", state)
        self.put(self.seat, {"open": [], "prepared": {"run": "seat-000004", "returning": False}})
        self.refused("seat-000004")
        self.assertEqual(self.call("drop", "two"), 0)                       # 别的业务键进不了开发位
        self.put(self.seat, {"open": [], "prepared": None})
        self.assertEqual(self.call("drop", self.KEY), 0)
        self.assertEqual(phase.stored()["allow"], ["one"])

    def test_a_ledger_that_cannot_be_read_is_not_an_empty_one(self):
        state, key = self.jobs / "runs" / self.RUN / "state.json", self.jobs / "keys" / (hashlib.sha256(self.KEY.encode()).hexdigest() + ".json")
        paper = self.short / "authority/approvals/other/request.json"
        self.taken_in("returned", "Mac")
        self.put(paper, {"key": "other"})
        gone = (self.jobs / "keys", self.short / "authority/approvals", self.short / "runs", self.long / "authority/approvals", self.long / "runs", self.book, self.folder / "supervisor-retry-02/a2-v2/lf_seat_ctl.py")
        for path in (*gone, self.jobs / "code/mac/settings.json", paper):
            away = path.with_name("away")
            path.rename(away)
            self.refused("账读不出")
            away.rename(path)
        for path, texts in ((state, ("", "[]", "{}")), (key, ("{", "{}")), (paper, ("{", "{}", "[]")), (self.book, ("{", "{}", '{"rows": null}', '{"rows": []}')),
                            (self.seat, ("", "{}", '{"open": []}', '{"open": null, "prepared": null}'))):
            before = path.read_text(encoding="utf-8")
            for text in texts:
                path.write_text(text, encoding="utf-8")
                self.refused("账读不出")
            path.write_text(before, encoding="utf-8")
        self.put(self.long / "runs/nobody-knows/submit-intent.json", {})    # 有这张票，签发文件没了，不知道是哪个键
        self.refused("账读不出")
        self.put(self.long / "runs/nobody-knows/retired.json", {})          # 已经收尾，是哪个键都不碍事
        self.dropped()

    def test_a_submission_that_is_being_taken_in(self):
        with open(self.jobs / "submit.lock", "w") as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            self.refused("正有一张单在交")
        self.dropped()

    def test_the_lock_of_the_submissions_is_held_until_the_list_is_written(self):
        real, free = phase.os.replace, []

        def replace(*words):
            with open(self.jobs / "submit.lock") as other:
                try:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    free.append(True)
                except BlockingIOError:
                    free.append(False)
            return real(*words)
        with mock.patch.object(phase.os, "replace", replace):
            self.dropped()
        self.assertEqual(free, [False])

    def other(self, *words):
        """另一个进程里跑同一条命令。"""
        return subprocess.run([sys.executable, "-B", "-c", "from pathlib import Path; import sys; from integration import phase; "
                               "phase.STATE = Path(sys.argv[1]); sys.exit(phase.main(sys.argv[2:]))", str(phase.STATE), *words],
                              cwd=phase.ROOT, capture_output=True, text=True)

    def test_allow_and_drop_at_the_same_time_lose_nothing(self):
        real, told = phase.write, []

        def write(other):
            def inner(*words):
                told.append(self.other(*other))
                return real(*words)
            return inner
        with mock.patch.object(phase, "write", write(("allow", "three"))):
            self.dropped()
        with mock.patch.object(phase, "write", write(("drop", "one"))):
            self.assertEqual(self.call("allow", "three"), 0)
        for one in told:
            self.assertEqual((one.returncode, "另一条命令正在改总开关" in one.stderr), (2, True), one.stderr)
        self.assertEqual(phase.stored()["allow"], ["one", "two", "three"])
        self.assertEqual(self.other("drop", "one").returncode, 0)
        self.assertEqual(phase.stored()["allow"], ["two", "three"])

    def test_a_lock_that_is_never_given_back(self):
        real = phase.phase_switch.still
        with real(phase.STATE), mock.patch.object(phase.phase_switch, "still", lambda switch, seconds: real(switch, .1)):
            self.refused("总开关没有改")
        self.dropped()


if __name__ == "__main__":
    unittest.main()

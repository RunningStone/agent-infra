"""一张票在 NODEB 上退了没有：只认通道自己按原号写下的、验得过的回件。"""
from tests.runtime_fixture import RUNTIME
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from tests import lane_papers as papers

BASE = RUNTIME
CODE = BASE / "resident/remote/eval-long/code"
IMPORTS = ExitStack()
NOW, RUN = 1798574400, "before-run-0001"


def setUpModule():
    global given_back
    for scope in (patch.dict(sys.modules), patch.object(sys, "path", [str(CODE), str(BASE / "resident/shared"), *sys.path])):
        IMPORTS.enter_context(scope)
    import given_back


def tearDownModule():
    IMPORTS.close()


class Place(unittest.TestCase):
    def setUp(self):
        keep = tempfile.TemporaryDirectory()
        self.addCleanup(keep.cleanup)
        self.home = Path(keep.name).resolve()
        self.root = self.home / ".agent-infra-resident" / papers.GEN
        self.lanes = [self.root / name for name in ("nodeb-eval", "eval-long")]
        for base in self.lanes:
            for name in ("runs", "authority/approvals"):
                (base / name).mkdir(parents=True, mode=0o700)

    def each(self):
        """两条通道各一张验得过、已归还的重票，每次都是新的。"""
        for base in self.lanes:
            with self.subTest(lane=base.name):
                yield base, self.fresh(base)

    def fresh(self, base):
        shutil.rmtree(base / "runs")
        (base / "runs").mkdir(mode=0o700)
        papers.opened(base, RUN, NOW)
        return papers.ended(base, RUN, NOW + 100)

    def change(self, path, **changes):
        row = json.loads(path.read_bytes())
        for name, value in changes.items():
            if value is KeyError:
                del row[name]
            else:
                row[name] = value
        papers.put(path, row)

    def out(self, base, word=""):
        """没退，而且说得出缺什么。"""
        why = given_back.missing(base, RUN)
        self.assertIsNotNone(why)
        self.assertIn(word, why)
        self.assertEqual([(folder.name, said) for folder, said in given_back.standing(base)], [(RUN, why)])


class Papers(Place):
    def test_whole_papers_are_given_back(self):
        for base, _ in self.each():
            for outcome in ("ok", "failed"):
                papers.ended(base, RUN, NOW + 100, outcome)
                self.assertIsNone(given_back.missing(base, RUN))
                self.assertEqual(list(given_back.standing(base)), [])

    def test_each_paper_is_needed(self):
        """少一份、空的、坏的、别人改得动的、指到别处的，都还没退。"""
        for base in self.lanes:
            names = [path.name for path in self.fresh(base).iterdir()] + \
                    [f"../../authority/approvals/{RUN}/{path.name}" for path in (base / "authority/approvals" / RUN).iterdir()]
            self.assertGreaterEqual(len(names), 6)
            for name in names:
                if name == "native-running.json":
                    continue                        # 见 test_a_short_ticket_that_never_began
                for spoil in (lambda path: path.unlink(), lambda path: papers.put(path, {}), lambda path: papers.put(path, b"{"), lambda path: papers.put(path, b"[]"),
                              lambda path: papers.put(path, b"[" * 5000), lambda path: path.chmod(0o600), lambda path: os.link(path, self.home / "second-name"),
                              lambda path: (shutil.move(path, self.home / "elsewhere"), path.symlink_to(self.home / "elsewhere"))):
                    with self.subTest(lane=base.name, name=name):
                        spoil(self.fresh(base) / name)
                        self.out(base)
                    for left in ("second-name", "elsewhere"):
                        (self.home / left).unlink(missing_ok=True)

    def test_an_end_of_another_ticket_job_or_generation(self):
        for base, folder in self.each():
            for changes in (dict(run="other-run-0001"), dict(job="submit@submit#8.0#80"), dict(contract="c" * 64), dict(slot="slot9@node-b-host"), dict(schema="other"), dict(outcome="gone"),
                            dict(outcome=None), dict(more=1), *([dict(generation="other-v1"), dict(starts=2), dict(starts=True), dict(manifest_sha256="d" * 64)] if base.name == "eval-long" else
                                                               [dict(finished_at=None), dict(usage=KeyError)])):
                with self.subTest(changes):
                    self.change(self.fresh(base) / "terminal.json", **changes)
                    self.out(base, "终态")

    def test_the_other_papers_belong_to_the_same_ticket(self):
        short, long = self.lanes
        for base, name, changes, word in (
                (short, "armed.json", dict(job="submit@submit#8.0#80"), "起跑记录"), (short, "armed.json", dict(scope=dict(run=RUN, contract="c" * 64)), "开场记录"),
                (short, "native-running.json", dict(job="submit@submit#8.0#80"), "起跑记录"),
                (long, "bound.json", dict(binding_hash="c" * 64), "开场记录"), (long, "bound.json", dict(job="submit@submit#8.0#80"), "关场记录"), (long, "closed.json", dict(generation="other-v1"), "关场记录"),
                (long, "exit-evidence.json", dict(invocation_id="b" * 32), "退出证据"), (long, "exit-evidence.json", dict(ok=False), "退出证据"), (long, "exit-evidence.json", dict(ok="yes"), "退出证据"),
                (long, "owner.json", dict(invocation_id="b" * 32), "退出证据"), (long, "custody.json", dict(process={}), "退出证据")):
            with self.subTest(name=name, changes=changes):
                self.change(self.fresh(base) / name, **changes)
                self.out(base, word)
        self.change(self.fresh(short).parents[1] / "authority/approvals" / RUN / "request.json", more=1)      # 签发文件换过
        self.out(short, "开场记录和签发文件不是同一张")

    def sealed(self, folder, name, evidence, **end):
        """证据换过，终态里的摘要也跟着换：只有摘要对得上还不够。"""
        raw = papers.put(folder / name, evidence).read_bytes()
        self.change(folder / "terminal.json", manifest_sha256=papers.digest(raw), **end)
        papers.receipt(folder.parents[1], RUN, NOW + 107)

    def test_evidence_that_agrees_with_the_end_but_is_not_of_this_ticket(self):
        long = self.lanes[1]
        for changes, end in ((dict(job="submit@submit#8.0#80"), {}), (dict(contract="c" * 64), {}), (dict(starts=0), {}), (dict(starts=2), dict(starts=2)), (dict(starts=True), dict(starts=True))):
            with self.subTest(changes=changes):
                folder = self.fresh(long)
                self.change(folder / "owner.json", **changes)
                self.sealed(folder, "custody.json", dict(owner=json.loads((folder / "owner.json").read_bytes()), process={}), **end)
                self.out(long)
        self.change(self.fresh(long) / "owner.json", main_pid=5)             # 封存以后主人那份被换过
        self.out(long, "退出证据")

    def test_a_long_ticket_that_was_abandoned(self):
        long = self.lanes[1]
        for starts in (0, 1):
            folder = self.fresh(long)
            same = json.loads((folder / "closed.json").read_bytes())
            for name in ("owner.json", "custody.json", "exit-evidence.json"):
                (folder / name).unlink()
            right = dict(same, owner=None, use={}, starts=starts, abandoned=True)
            self.sealed(folder, "abandon-evidence.json", right, starts=starts, outcome="failed")
            self.assertIsNone(given_back.missing(long, RUN))
            for evidence, outcome in ((dict(right, job="submit@submit#8.0#80"), "failed"), (dict(right, generation="other-v1"), "failed"), (dict(right, starts=1 - starts), "failed"),
                                      (dict(right, abandoned=False), "failed"), (right, "ok")):
                with self.subTest(starts=starts, evidence=evidence, outcome=outcome):
                    self.sealed(folder, "abandon-evidence.json", evidence, outcome=outcome)
                    self.out(long, "退出证据")
            self.sealed(folder, "abandon-evidence.json", right, outcome="failed")
            self.change(folder / "abandon-evidence.json", use=dict(void=True))
            self.out(long, "退出证据")

    def test_without_the_receipt_nothing_is_given_back(self):
        """team-alpha 复现过的两种：短票的 cutoff 文件先于关闸就写了，长票三件齐了槽还占着。没有归还回执都不算退。"""
        for base, folder in self.each():
            (folder / "returned.json").unlink()
            self.out(base, "没有归还回执")
            self.assertIsNone(given_back.missing(base, RUN, before=True))       # 装上这一版以前的问法
            papers.put(folder / "returned.json", b"{")
            for before in (False, True):
                self.assertEqual(given_back.missing(base, RUN, before), "归还回执读不出")

    def test_the_receipt_names_this_opening_and_the_evidence_is_whole(self):
        wrong = dict(schema="agentinfra.returned/2", lane="other", run="other-run-0001", job="submit@submit#8.0#80", contract="c" * 64, opening="d" * 64, terminal="d" * 64, at=True, by="nobody", more=1,
                     native__globaljobid="submit@submit#8.0#80", native__cirunid="other-run-0001", native__agentinfracontractsha256="c" * 64, native__more=1, native__source=KeyError, native__at="5",
                     native__remotehost="slot1@node-b-host", native__lastremotehost="slot9@node-b-host", native__numjobstarts=0, native__jobstatus=5,
                     matcher__closed=False, matcher__state="Claimed", matcher__activity="Busy", matcher__slot="slot9@node-b-host")
        for base, folder in self.each():
            for name, value in [*wrong.items(), ("terminal", None), ("native__jobstatus", 2), ("native__numjobstarts", 2), ("native__numjobstarts", True), ("native__source", "hearsay"), ("native__lastremotehost", None),
                                ("native", None), ("matcher", {}), ("go", "msg_" + "a" * 12)]:
                with self.subTest(name=name, value=value):
                    papers.receipt(base, RUN, NOW + 107, **{name: value})
                    self.out(base)
            for name in ("matcher", "native", "at", "terminal"):
                papers.receipt(base, RUN, NOW + 107, **{name: KeyError})
                self.out(base)
            for status in (3, 4):
                papers.receipt(base, RUN, NOW + 107, native__jobstatus=status)
                self.assertIsNone(given_back.missing(base, RUN))
            opening = folder / ("armed.json" if base.name == "nodeb-eval" else "bound.json")
            self.change(opening, more=1)                    # 同一个号又开过一场，旧回执不管用
            self.out(base, "这一次开场")

    def test_a_short_ticket_that_never_began(self):
        """开了场没匹配上：没有终态。过了起跑截止，原生记录又是零起跑、没占过槽，才算退。"""
        short = self.lanes[0]
        folder = self.fresh(short)
        for name in ("terminal.json", "native-running.json"):
            (folder / name).unlink()
        clock = patch.object(time, "time", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.now = NOW + 45
        for status in (1, 3, 5):
            papers.receipt(short, RUN, NOW + 50, native__jobstatus=status)
            self.assertIsNone(given_back.missing(short, RUN))
        for changes in (dict(native__numjobstarts=1), dict(native__jobstatus=2), dict(native__jobstatus=4), dict(native__lastremotehost=papers.SHORT_SLOT), dict(native__remotehost=papers.SHORT_SLOT)):
            with self.subTest(changes):
                papers.receipt(short, RUN, NOW + 50, **changes)
                self.out(short)
        papers.receipt(short, RUN, NOW + 50)
        self.now -= 1
        self.out(short, "起跑窗还没过")
        self.now += 500
        papers.put(folder / "launch-budget.json", {})
        self.out(short, "起没起跑不明")
        papers.put(folder / "native-running.json", dict(job=papers.JOB, claim={}, at=NOW))
        self.out(short, "没有终态")
        (folder / "native-running.json").unlink()
        (folder / "launch-budget.json").unlink()
        papers.ended(short, RUN, NOW + 100)         # 没起跑，却写着做成了
        self.out(short, "终态不合格")
        papers.ended(short, RUN, NOW + 100, "failed")
        self.assertIsNone(given_back.missing(short, RUN))

    def by_hand(self, base, **changes):
        folder, seen = base / "runs" / RUN, dict(left=[], start="没有起跑记录", signed_files=False)
        for name in ("native-running.json", "launch-budget.json"):
            if (folder / name).exists():
                seen["start"] = "有起跑记录" if name.startswith("native") else "起没起跑不明，没有终态"
                break
        return papers.receipt(base, RUN, NOW + 900, **{**dict(by="hand", go="msg_" + "a" * 12, seen=seen), **changes})

    def test_a_receipt_by_hand_stands_for_papers_that_will_never_come(self):
        short = self.lanes[0]
        for gone, budget in (((), False), (("terminal.json",), False), (("terminal.json", "native-running.json"), True)):
            with self.subTest(gone=gone):
                folder = self.fresh(short)
                for name in gone:
                    (folder / name).unlink()
                if budget:
                    papers.put(folder / "launch-budget.json", {})
                ran = dict(native__numjobstarts=1, native__jobstatus=4, native__lastremotehost=papers.SHORT_SLOT)
                kept = json.loads(self.by_hand(short, **ran).read_bytes())
                self.assertIsNone(given_back.missing(short, RUN))
                for changes in (dict(go="yes"), dict(go=None), dict(native__source="queue"), dict(native__jobstatus=5), dict(native__jobstatus=1), dict(matcher__closed=False), dict(matcher__state="Claimed"),
                                dict(native__remotehost=papers.SHORT_SLOT), dict(seen=dict(kept["seen"], left=["进程 5"])), dict(seen=dict(kept["seen"], start="别的")), dict(seen={}),
                                dict(native__numjobstarts=0, native__lastremotehost=None)):
                    with self.subTest(changes):
                        self.by_hand(short, **{**ran, **changes})
                        self.out(short)
        shutil.rmtree(short / "authority/approvals" / RUN)          # 早期探针那样，签发文件不在了
        self.fresh(short)
        shutil.rmtree(short / "authority/approvals" / RUN)
        self.out(short, "没有签发文件")
        self.by_hand(short)
        self.assertIsNone(given_back.missing(short, RUN))

    def test_time_does_not_give_anything_back(self):
        for base, folder in self.each():
            (folder / "terminal.json").unlink()
            with patch.object(time, "time", lambda: NOW + 10**8):
                self.out(base, "没有终态")

    def test_folders_that_were_never_an_opening(self):
        for base in self.lanes:
            (base / "runs/never-opened-01").mkdir()
            papers.put(base / "runs/set-aside-0001.unused-1/armed.json", {})
            papers.put(base / "runs/set-aside-0001.cutoff.json", {})
            self.assertEqual(list(given_back.standing(base)), [])
            papers.put(base / "runs/half-opened-01/allocation.json", {})
            self.assertEqual([folder.name for folder, _ in given_back.standing(base)], ["half-opened-01"])

    def test_how_much_it_may_take(self):
        """占用记录和签发文件两样取大的；都读不到就按重票算。"""
        for base, folder in self.each():
            opening = folder / ("armed.json" if base.name == "nodeb-eval" else "bound.json")
            request = base / "authority/approvals" / RUN / "request.json"
            for noted, asked, heavy in ((16384, 16384, True), (16383, 16383, False), (512, 16384, True), (16384, 512, True), (512, None, False), (None, 512, False), (None, None, True),
                                        ("512", None, True), (None, 40960, True)):
                with self.subTest(noted=noted, asked=asked):
                    limits = dict(memory_mib=noted)
                    papers.put(opening, None if noted is None else dict(scope=dict(run=RUN, limits=limits)) if base.name == "nodeb-eval" else dict(run=RUN, **limits))
                    papers.put(request, None if asked is None else dict(run=RUN, limits=dict(memory_mib=asked)))
                    self.assertIs(given_back.heavy(base, RUN), heavy)
            papers.put(opening, None)
            papers.put(request, dict(run="other-run-0001", limits=dict(memory_mib=512)))
            self.assertTrue(given_back.heavy(base, RUN))


class BeforeInstalling(Place):
    """安装前那条命令。它就是这个文件自己。"""

    def said(self, *words):
        text = io.StringIO()
        with contextlib.redirect_stdout(text), patch.object(Path, "home", lambda: self.home), patch.object(time, "time", lambda: NOW + 200):
            code = given_back.main(["check", *words])
        return code, text.getvalue()

    def test_none(self):
        for base in self.lanes:
            self.fresh(base)
            papers.signed(base, "light-run-0001", memory=512)
            papers.signed(base, "too-late-0001", until=NOW + 200)
            papers.opened(base, "light-open-0001", NOW, memory=512)
        for words in ((), ("--before",)):
            code, text = self.said(*words)
            self.assertEqual((code, "可以装" in text, "要补" in text), (0, True, False), text)

    def test_two_with_empty_ends_while_they_may_still_run(self):
        """team-alpha 复现过的：两张重票的终态都是空的，以前报成零。"""
        for base, folder in self.each():
            papers.put(folder / "terminal.json", {})
        for words in ((), ("--before",)):
            code, text = self.said(*words)
            self.assertEqual((code, text.count(RUN + "  开过场，没有归还：终态不合格")), (10, 2), text)
            self.assertIn("有 2 张，先不装", text)

    def test_the_three_kinds_before_the_first_installation(self):
        """旧票只缺回执：装前点名，不拦；装好以后同一张要拦。"""
        for base in self.lanes:
            (self.fresh(base) / "returned.json").unlink()
        code, text = self.said("--before")
        self.assertEqual((code, text.count(RUN + "  只缺归还回执，要补"), "可以装；2 张要补归还回执" in text), (0, 2, True), text)
        code, text = self.said()
        self.assertEqual((code, text.count("开过场，没有归还：没有归还回执"), "有 2 张，先不装" in text), (10, 2, True), text)
        papers.put(self.lanes[0] / "runs" / RUN / "terminal.json", None)
        papers.signed(self.lanes[1], "signed-run-0001", until=NOW + 201)
        code, text = self.said("--before")
        self.assertEqual((code, "没有归还：没有终态" in text, text.count("只缺归还回执"), text.count("已签，还没开场")), (10, True, 1, 1), text)

    def test_one_that_can_still_begin_or_cannot_be_read(self):
        for base in self.lanes:
            papers.signed(base, "signed-run-0001", until=NOW + 201)
            (base / "runs/signed-run-0001").mkdir()
            papers.signed(base, "aside-run-0001", until=NOW + 201)
            papers.put(base / "runs/aside-run-0001.unused-1/armed.json", {})
            papers.signed(base, "broken-run-0001")
            papers.put(base / "authority/approvals/broken-run-0001/request.json", b"{")
        for words in ((), ("--before",)):
            code, text = self.said(*words)
            self.assertEqual((code, text.count("已签，还没开场"), text.count("签发文件读不明白")), (10, 4, 2), text)

    def test_a_replacement_that_was_cut_short(self):
        """换签断在中间，留下 .old：里面是什么、过没过期都不看，开没开过场，都不看，一律拦。"""
        for base in self.lanes:
            word = ".half-run-00001.old  换签没做完"
            for words in ((), ("--before",)):
                for old in papers.leftovers(base, "half-run-00001"):
                    with self.subTest(base.name, words=words):
                        code, text = self.said(*words)
                        self.assertEqual((code, text.count(word), text.count(".old")), (10, 1, 1), text)
                (base / "authority/approvals/.half-run-00001.old").mkdir()
                for runs in papers.records(base, "half-run-00001", NOW):
                    with self.subTest(base.name, words=words, runs=runs):
                        code, text = self.said(*words)
                        self.assertEqual((code, text.count(word)), (10, 1), text)
                (base / "authority/approvals/.half-run-00001.old").rmdir()

    def test_it_runs_from_standard_input_where_it_is_not_installed(self):
        """真的起一个解释器，程序从标准输入来，那边只有旧版的几个公用件。三种退出码分得开。"""
        for name in ("nodeb-eval", "eval-long"):
            code = self.root / name / "code"
            code.mkdir()
            for file in ("coexist.py", "order_model.py", "protected_io.py"):
                for source in (BASE / "resident/shared" / file, CODE / file, BASE / "resident/remote/nodeb-eval/code" / file):
                    if source.exists():
                        shutil.copyfile(source, code / file)
                        break
        program = (CODE / "given_back.py").read_bytes()
        self.assertNotIn(b"@@", program)                # 没有要生成时才填的地方

        def said(*words):
            done = subprocess.run([sys.executable, "-IBS", "-", *words], input=program, capture_output=True, env=dict(HOME=str(self.home)))
            return done.returncode, done.stdout.decode(), done.stderr.decode()
        self.assertEqual(said("check"), (0, "没有还没归还、或者还能起跑的 16 GiB 票，可以装\n", ""))
        self.fresh(self.lanes[0])
        self.assertEqual(said("list")[:2], (0, "[]\n"))
        (self.lanes[0] / "runs" / RUN / "returned.json").unlink()
        self.assertEqual((said("check")[0], said("check", "--before")[0]), (10, 0))
        row, = json.loads(said("list")[1])
        self.assertEqual(row, dict(run=RUN, heavy=True, missing="没有归还回执", unsure=None))
        for words in (("try", "!"), ("try", "/no/such/file"), ("write", RUN, "e30=", "--go"), ("write", RUN, "e30=", "--go", "yes"), ("what",), (), ("check", "--after")):
            with self.subTest(words):
                self.assertEqual(said(*words)[0], 20)
        shutil.rmtree(self.lanes[1] / "runs")
        code, _, wrong = said("check")
        self.assertEqual((code, "程序出错，没有查成" in wrong), (20, True), wrong)


if __name__ == "__main__":
    unittest.main()

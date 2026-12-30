"""按原号补归还回执：旧票、起没起跑不明的、跑到一半断了的。证据齐了才写，一次一张，少一样就拒绝。

票是真的通道自己写的（架子见 test_dev_seat_waits.py），两把锁和 Mac 那一半都是真的。假的只有 docker、systemctl 和 HTCondor 的回答。"""
import base64
import contextlib
import copy
import importlib.util
import io
import json
import os
import sys
import time
import types
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests import lane_papers as papers, test_dev_seat_waits as waits

tearDownModule = waits.tearDownModule
GO = "msg_" + "a"*12


def without_tests(base):
    """只借它的架子，它自己的用例不再跑一遍。"""
    return type(base.__name__, (base,), {name: None for name in dir(base) if name.startswith("test")})


def setUpModule():
    global bookings, external_cfd, given_back, give_back, site_adapter
    waits.setUpModule()
    import bookings, external_cfd, given_back, site_adapter
    spec = importlib.util.spec_from_file_location("give_back", waits.RES/"short-lane/give_back.py")
    give_back = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(give_back)


class Letter:
    MEMORY = 16384

    def setUp(self):
        super().setUp()
        short = self.nodeb/"nodeb-eval"
        for folder in (short/"code/workflows", short/"score", self.nodeb/"commitments"):
            self.folder(folder)
        (self.nodeb/"commitments/.admission.lock").touch()
        self.letter = short/"score/clearance.json"
        for module, values in ((external_cfd, dict(UID=os.getuid(), BASE=self.nodeb/"eval-long")),
                               (bookings, dict(UID=os.getuid(), COMMITMENTS=self.nodeb/"commitments"))):
            for name, value in values.items():
                self.on(module, name, value)
        self.write_letter()
        real = given_back.contract
        self.on(given_back, "contract", lambda base, run: real(base, run) if run != self.RUN else self.scope["contract"] if hasattr(self, "scope") else self.t.binding_hash)

    def left(self):
        return given_back.missing(self.nodeb/("nodeb-eval" if hasattr(self, "scope") else "eval-long"), self.RUN)

    def write_letter(self, raw=None, **changes):
        row = dict(schema="agentinfra.peer-clearance/1", source="msg_"+"1"*12, not_before=int(time.time())-60, not_after=int(time.time())+7200, external_memory_mib=0)
        self.letter.unlink(missing_ok=True)
        self.letter.write_bytes(raw or json.dumps({**row, **changes}).encode())
        self.letter.chmod(0o400)


class ByHand(Letter, without_tests(waits.Short)):
    def setUp(self):
        super().setUp()
        self.units, self.kept, self.asked_nodeb = [], [], []
        self.matcher = dict(state="Unclaimed", activity="Idle", gate=None)
        self.on(waits.site_runner, "engine", self.engine)
        self.on(waits.site_runner, "call", self.systemctl)
        self.on(site_adapter, "docker", lambda ep, *words: "".join(f"{self.RUN} {row['Id']}\n" for row in self.kept if row["State"]["Status"] == "running").encode())
        for folder in (self.top/"proc", self.nodeb/"nodeb-eval/authority/approvals", self.nodeb/"eval-long/authority/approvals"):
            self.folder(folder)
        self.on(given_back, "PROC", self.top/"proc")
        self.on(waits.site_runner, "load", lambda run: (self.o, self.a, self.scope, dict(backend="host-systemd")))
        self.lane.drive()

    def engine(self, *words, **_):
        if words[0] == "exec":
            self.assertEqual(words[-2:], ("/opt/agentinfra/eval_reload.py", "probe"))       # 只看，不重载
            lines = (self.matcher["gate"] or waits.site_runner.gate_bytes(waits.site_runner.CLOSED)).decode().splitlines()
            return json.dumps(dict(gate=dict(line.split(" = ", 1) for line in lines), slot=dict(Name=papers.SHORT_SLOT, State=self.matcher["state"], Activity=self.matcher["activity"]))).encode()
        if words[0] == "ps":
            self.assertIn("label=agentinfra.eval=" + self.RUN, words)
            return "".join(row["Id"] + "\n" for row in self.kept).encode()
        self.assertEqual(words[:3], ("inspect", "--type", "container"))
        return json.dumps([row for row in self.kept if row["Id"] in words]).encode()

    def systemctl(self, argv, timeout=9):
        self.assertIn("list-units", argv)
        return "".join(name + " loaded active running x\n" for name in self.units if name in argv).encode()

    def container(self, state="exited", restart="no"):
        self.kept = [dict(Id="e"*64, State=dict(Status=state, ExitCode=0, FinishedAt="2026-12-29T06:54:13Z"), HostConfig=dict(RestartPolicy=dict(Name=restart)))]

    def shut(self):
        waits.site_runner.write(waits.site_runner.GATE, waits.site_runner.gate_bytes(waits.site_runner.CLOSED), mode=0o444, replace=True)

    def old(self):
        """以前的票：跑完了，关过场，没有回执。"""
        waits.site_runner.save(self.site_run/"native-running.json", dict(job=self.JOB, claim={}, at=int(time.time())))
        waits.site_runner.save(self.site_run/"terminal.json", dict(schema="agentinfra.eval-terminal/1", run=self.RUN, job=self.JOB, contract=self.scope["contract"], slot=papers.SHORT_SLOT, outcome="ok", reason=None,
                                                                   usage={}, retention={}, result=[], finished_at=int(time.time())))
        self.shut()
        self.assertEqual(self.left(), "没有归还回执")

    def unclear(self):
        """写了起跑预算，起跑记录没写成就断了，终态也没有。"""
        waits.site_runner.save(self.site_run/"launch-budget.json", {})
        self.shut()
        self.later(3000)
        self.assertEqual(self.left(), "起没起跑不明：有起跑预算，没有起跑记录")

    def ends(self, starts=1, status=4, **changes):
        row = dict(globaljobid=self.JOB, cirunid=self.RUN, agentinfracontractsha256=self.scope["contract"], jobstatus=status, numjobstarts=starts, completiondate=5)
        if starts:
            row["lastremotehost"] = papers.SHORT_SLOT
        row.update(changes)
        return dict(schema="agentinfra.native-ends/1", at=int(time.time()), runs={self.RUN: dict(queue=[], history=[row])})

    def say(self, *words, ends=None):
        """NODEB 那一半，参数和现场一样。"""
        words = [base64.b64encode(json.dumps(ends).encode()).decode() if word is ... else word for word in words]
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            code = given_back.main(words, self.nodeb)
        return code, text.getvalue()

    def write(self, ends, *more):
        return self.say("write", self.RUN, ..., "--go", GO, *more, ends=ends)

    def everything(self):
        return {str(path.relative_to(self.nodeb)): (path.read_bytes(), path.stat().st_mtime_ns) for path in self.nodeb.rglob("*") if path.is_file() and path.name not in ("gate.lock", "site.lock")}

    def refused(self, ends, word, *more):
        before = self.everything()
        code, said = self.write(ends, *more)
        self.assertEqual((code, word in said, self.everything() == before), (10, True, True), said)
        code, said = self.say("try", ..., *more, ends=ends)
        self.assertEqual((code, word in said, self.everything() == before), (10, True, True), said)

    def test_an_old_ticket_gets_its_receipt_once(self):
        self.old()
        self.container()
        before = self.everything()
        row, = json.loads(self.say("list")[1])
        self.assertEqual(row, dict(run=self.RUN, heavy=True, missing="没有归还回执", unsure=None))
        code, said = self.say("try", ..., ends=self.ends())
        self.assertEqual((code, json.loads(said.splitlines()[0])), (0, dict(run=self.RUN, heavy=True, there=False, can=True, why=None)))
        self.assertEqual(self.everything(), before)                     # 试算什么都不写
        code, said = self.write(self.ends())
        self.assertEqual((code, "归还回执已补" in said, self.left()), (0, True, None), said)
        after = self.everything()
        name = f"nodeb-eval/runs/{self.RUN}/returned.json"
        self.assertEqual({**before, name: after[name]}, after)          # 只多一个文件，旧的一个没动
        note = json.loads(after[name][0])
        self.assertEqual((note["by"], note["go"], note["seen"]["start"], note["seen"]["signed_files"]), ("hand", GO, "有起跑记录", True))
        self.assertEqual(note["seen"]["stopped_containers"], [dict(id="e"*64, state="exited", restart="no", exit_code=0, finished_at="2026-12-29T06:54:13Z")])
        for ends in (self.ends(), self.ends(status=2)):
            code, said = self.write(ends)
            self.assertEqual((code, "没有改动" in said, self.everything()), (0, True, after))
        self.assertEqual(self.say("list"), (0, "[]\n"))
        self.assertEqual(self.say("check")[0], 0)

    def lacks(self, more=()):
        """证据少任何一样都拒，也不留下东西；补齐以后还能补。"""
        def change(**what):
            return lambda: self.matcher.update(what)
        for word, ends in (("查不到这个作业", dict(self.ends(), runs={self.RUN: dict(queue=[], history=[])})), ("查不到这个作业", self.ends(globaljobid="submit@submit#9.0#9")),
                           ("队列里还有它", dict(self.ends(), runs={self.RUN: dict(queue=[{}], history=self.ends()["runs"][self.RUN]["history"])})),
                           ("还没有结束", self.ends(status=2)), ("还没有结束", self.ends(status=5)), ("还占着槽", self.ends(remotehost=papers.SHORT_SLOT)), ("不是这个槽", self.ends(lastremotehost="slot9@x")),
                           ("不是这一个", self.ends(agentinfracontractsha256="c"*64)), ("不是这一个", self.ends(cirunid="other-run-0001")), ("不是这一个", self.ends(starts=True)), ("次数", self.ends(starts=2)),
                           ("两条同号", dict(self.ends(), runs={self.RUN: dict(queue=[], history=self.ends()["runs"][self.RUN]["history"]*2)}))):
            with self.subTest(word=word):
                self.refused(ends, word, *more)
        watch = "agentinfra-eval-watch-" + papers.digest(self.RUN.encode())[:20] + ".service"
        score = f"agentinfra-score-{self.JOB.split('#')[1].split('.')[0]}.service"
        opened = waits.site_runner.gate_bytes({**waits.site_runner.CLOSED, "AGENTINFRAEvalAdmission": True})
        for word, spoil, mend in (("还有它的东西：单元 " + watch, lambda: self.units.append(watch), self.units.clear), (score, lambda: self.units.append(score), self.units.clear),
                                  *(("重启策略 " + restart, lambda state=state, restart=restart: self.container(state, restart), lambda: self.on(self, "kept", [])) for state, restart in
                                    (("running", "no"), ("exited", "always"), ("exited", "unless-stopped"), ("paused", "no"), ("created", "no"), ("restarting", "on-failure"))),
                                  ("还有它的东西：进程 5", lambda: self.process(watch), lambda: self.process("other.service")),
                                  ("闸门没有关好，或槽还占着", change(state="Claimed"), change(state="Unclaimed")), ("闸门没有关好，或槽还占着", change(activity="Busy"), change(activity="Idle")),
                                  ("闸门没有关好，或槽还占着", change(gate=opened), change(gate=None)),
                                  ("闸门没有关好，或槽还占着", lambda: waits.site_runner.write(waits.site_runner.GATE, opened, mode=0o444, replace=True), self.shut)):
            with self.subTest(word=word):
                spoil()
                self.refused(self.ends(), word, *more)
                mend()
        self.kept = []

    def process(self, unit):
        papers.put(self.top/"proc/5/cgroup", f"0::/user.slice/app.slice/{unit}\n".encode())

    def test_processes_that_cannot_be_listed_are_not_none(self):
        self.on(sys.modules["site_adapter"], "docker", lambda *a, **k: b"")
        self.assertEqual(given_back.alive({self.RUN: {"x"}}), {})
        self.addCleanup((self.top/"proc").chmod, 0o700)
        (self.top/"proc").chmod(0o300)
        self.assertRaises(PermissionError, given_back.alive, {self.RUN: {"x"}})

    def test_an_old_ticket_with_any_of_the_evidence_missing(self):
        self.old()
        self.lacks()
        self.assertEqual(self.write(self.ends())[0], 0)

    def test_the_answer_of_the_mac_is_fresh_and_whole(self):
        self.old()
        for ends in (dict(self.ends(), at=int(time.time())-1900), dict(self.ends(), at=int(time.time())+90), dict(self.ends(), schema="x"), dict(self.ends(), more=1), {}):
            with self.assertRaises(ValueError):
                self.write(ends)
        code, said = self.write(dict(self.ends(), runs={}))
        self.assertEqual((code, "ENDS 里没有这一张" in said), (10, True), said)
        with self.assertRaisesRegex(ValueError, "放行号"):
            self.say("write", self.RUN, ..., "--go", "yes", ends=self.ends())
        self.assertEqual(self.left(), "没有归还回执")

    def test_one_that_may_or_may_not_have_begun_is_for_a_person_to_name(self):
        """有起跑预算、没有起跑记录、没有终态：批量补不碰；人点了名，别的证据一样不少才补，回执写明不知道起没起跑。"""
        self.unclear()
        row, = json.loads(self.say("list")[1])
        self.assertEqual(row["unsure"], "起没起跑不明，没有终态")
        self.refused(self.ends(), "只能由人点名补：起没起跑不明，没有终态")
        self.assertEqual(self.say("check", "--before")[0], 10)
        self.lacks(("--by-name",))
        self.refused(self.ends(starts=0, status=3), "没有起跑过", "--by-name")        # 原生记录说一次都没起，和这里的预算对不上
        self.assertEqual(self.write(self.ends(status=3), "--by-name")[0], 0)
        note = json.loads((self.site_run/"returned.json").read_bytes())
        self.assertEqual((note["terminal"], note["seen"]["start"], self.left()), (None, "起没起跑不明，没有终态", None))
        self.assertFalse(any((self.site_run/name).exists() for name in ("terminal.json", "native-running.json")))

    def test_an_end_without_the_marker_is_not_called_endless(self):
        """有起跑预算和终态，起跑记录却没了：也只能点名补，回执不写成没有终态。"""
        waits.site_runner.save(self.site_run/"launch-budget.json", {})
        self.old()
        (self.site_run/"native-running.json").unlink()
        self.refused(self.ends(), "只能由人点名补：起没起跑不明，终态却在")
        self.assertEqual(self.write(self.ends(), "--by-name")[0], 0)
        note = json.loads((self.site_run/"returned.json").read_bytes())
        self.assertEqual((note["seen"]["start"], note["terminal"] is None), ("起没起跑不明，终态却在", False))

    def test_one_that_broke_off(self):
        """起跑记录有，终态一直没写。归还时间过了，证据齐了才补。"""
        waits.site_runner.save(self.site_run/"native-running.json", dict(job=self.JOB, claim={}, at=int(time.time())))
        self.shut()
        self.refused(self.ends(), "归还时间也还没到")
        self.later(3000)
        self.refused(self.ends(starts=0, status=3), "没有起跑过")
        papers.put(self.site_run/"native-running.json", dict(job="submit@submit#9.0#9", claim={}, at=1))
        self.refused(self.ends(status=3), "起跑记录是另一个作业的")
        papers.put(self.site_run/"native-running.json", dict(job=self.JOB, claim={}, at=1))
        self.assertEqual((self.write(self.ends(status=3))[0], self.left()), (0, None))

    def test_one_that_was_opened_and_never_matched(self):
        self.shut()
        self.later(3000)
        self.assertEqual((self.write(self.ends(starts=0, status=3))[0], self.left()), (0, None))
        self.assertEqual(json.loads((self.site_run/"returned.json").read_bytes())["seen"]["start"], "没有起跑记录")

    def test_a_ticket_without_its_signed_files_is_named_too(self):
        self.old()

        def gone(base, run):
            raise given_back.Missing("没有签发文件")
        self.on(given_back, "contract", gone)
        self.refused(self.ends(), "只能由人点名补：没有签发文件")
        self.assertEqual((self.write(self.ends(), "--by-name")[0], self.left()), (0, None))
        self.assertIs(json.loads((self.site_run/"returned.json").read_bytes())["seen"]["signed_files"], False)

    def test_other_papers_are_no_reason_and_a_bad_receipt_stays(self):
        code, said = self.say("write", "never-opened-01", ..., "--go", GO, ends=self.ends())
        self.assertEqual((code, "没有开过场" in said), (10, True), said)
        self.old()
        papers.put(self.site_run/"returned.json", {})
        self.assertEqual((self.write(self.ends())[0], json.loads((self.site_run/"returned.json").read_bytes())), (10, {}))
        papers.put(self.site_run/"returned.json", None)
        end = json.loads((self.site_run/"terminal.json").read_bytes())
        papers.put(self.site_run/"terminal.json", dict(end, job="submit@submit#9.0#9"))
        self.refused(self.ends(), "终态不合格")

    def test_it_takes_both_locks(self):
        self.old()
        with waits.site_pool.transaction(), patch.object(waits.site_pool, "transaction", side_effect=ValueError("site transaction still busy")), self.assertRaises(ValueError):
            self.write(self.ends())
        with patch.object(waits.site_runner, "site_lock", side_effect=ValueError("busy")), self.assertRaises(ValueError):
            self.write(self.ends())
        self.assertEqual(self.left(), "没有归还回执")

    # ---- Mac 那一半

    def condor(self, argv):
        """两样工具的回答，字段名是 HTCondor 自己的写法，没有定义的不出现。"""
        self.assertEqual(argv[:4], ["container", "exec", "--user", "1000:1000"])
        tool = argv[7].split("/")[-1]
        self.tools.append(tool)
        self.assertIn(self.RUN, argv[argv.index("-constraint")+1])
        rows = self.native[tool]
        names = dict(globaljobid="GlobalJobId", cirunid="CIRunId", agentinfracontractsha256="AGENTINFRAContractSHA256", jobstatus="JobStatus", numjobstarts="NumJobStarts", lastremotehost="LastRemoteHost", completiondate="CompletionDate")
        return json.dumps([{names[key]: value for key, value in row.items()} for row in rows]).encode() if rows else b""

    def mac_half(self, *args, stdin=""):
        """真的 give_back.py。ssh 那一段换成直接叫 NODEB 那一半，程序和参数照它送出的来。"""
        self.tools, self.sent_over, held = [], [], []

        def ssh(argv, input, timeout):
            self.assertEqual(argv[-1-len(argv[argv.index("-IBS")+1:]):][0], "-IBS")
            there, words = argv[argv.index("-IBS")+1], argv[argv.index("-IBS")+2:]
            self.sent_over.append((there, input))
            return SimpleNamespace(returncode=given_back.main(words, self.nodeb))

        def lock(folder, uid, *name):
            held.append(folder)
            return os.open(self.top, os.O_RDONLY)
        lane = types.ModuleType("lane")
        lane.sealed = SimpleNamespace(OLD_LOCK="queue-lock", SSH=["ssh", "-oControlPath=x", "host"])
        lane.resident = lambda: dict(lock=lock, Resident=lambda: SimpleNamespace(p=dict(submit_id="s"), command=self.condor))
        text = io.StringIO()
        with patch.dict(sys.modules, lane=lane), patch.object(give_back.subprocess, "run", ssh), patch.object(sys, "stdin", io.StringIO(stdin)), patch.object(sys, "path", list(sys.path)), \
                contextlib.redirect_stdout(text), contextlib.redirect_stderr(io.StringIO()):
            return give_back.main(list(args)), text.getvalue(), held

    def test_the_mac_asks_the_queue_and_the_history_and_nodeb_writes(self):
        self.old()
        self.native = dict(condor_q=[], condor_history=self.ends()["runs"][self.RUN]["history"])
        code, said, held = self.mac_half("history", stdin=self.say("list")[1])
        self.assertEqual((code, json.loads(said)["runs"], held), (0, self.ends()["runs"], []))
        self.assertEqual(self.tools, ["condor_q", "condor_history"])
        code, said, held = self.mac_half(self.RUN)
        self.assertEqual((code, json.loads(said.splitlines()[0])["can"], held, self.left()), (0, True, [], "没有归还回执"))
        self.assertEqual(self.sent_over, [("-", (waits.RES/"remote/eval-long/code/given_back.py").read_bytes())])        # 装前也能用：程序一起送过去
        for changes, word in ((dict(condor_history=[]), "查不到这个作业"), (dict(condor_q=[dict(globaljobid=self.JOB, cirunid=self.RUN)]), "队列里还有它")):
            keep = copy.deepcopy(self.native)
            self.native.update(changes)
            code, said, held = self.mac_half(self.RUN, "--go", GO)
            self.assertEqual((code, word in said, held, self.left()), (10, True, ["queue-lock"], "没有归还回执"), said)
            self.native = keep
        code, said, held = self.mac_half(self.RUN, "--go", GO)
        self.assertEqual((code, held, self.left()), (0, ["queue-lock"], None), said)

    def test_a_person_on_the_mac_names_the_unclear_one(self):
        self.unclear()
        self.native = dict(condor_q=[], condor_history=self.ends()["runs"][self.RUN]["history"])
        self.assertEqual((self.mac_half(self.RUN)[0], self.mac_half(self.RUN, "--go", GO)[0], self.left()), (0, 0, None))

    def test_the_installed_copy_calls_the_installed_one(self):
        self.old()
        self.native = dict(condor_q=[], condor_history=self.ends()["runs"][self.RUN]["history"])
        with patch.object(give_back, "NEAR", self.top/"absent"):
            self.assertEqual(self.mac_half(self.RUN)[0], 0)
        self.assertEqual(self.sent_over, [(".agent-infra-resident/resident-example-v1/eval-long/code/given_back.py", b"")])

    def test_wrong_words_ask_nobody(self):
        self.native = {}
        for words in ((), (self.RUN, "--go"), (self.RUN, "--go", "yes"), ("a b",), (self.RUN, "--by-name", GO)):
            code, _, held = self.mac_half(*words)
            self.assertEqual((code, self.tools, self.sent_over, held), (20, [], [], []))
        for text in ("[]", json.dumps([dict(run='x") || (true')])):
            with self.assertRaises(ValueError):
                self.mac_half("history", stdin=text)


if __name__ == "__main__":
    unittest.main()

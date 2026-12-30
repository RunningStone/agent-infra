"""续期失败以后的清理：只认换证以前的失败，认不清就一个字节都不动，清完以后真的冷启动流程接得上。假现场和冷启动的测试是同一套。"""
from tests.runtime_fixture import RUNTIME
import contextlib
import io
import json
import runpy
import tempfile
import types
import unittest
from pathlib import Path

from tests.test_cold_start import ORDER, Case, World, never_sent

TOOL = RUNTIME / "recovery/after_failure.py"
WHY = "rotation stopped: ValueError: NODEB login unavailable at stage deadline"


class Failed(World):
    """The renewal program gave up before it touched anything: what it leaves then."""

    def __init__(self, folder):
        super().__init__(folder)
        self.scope = self.old/"release/continuity"/("window-"+self.order["go"])
        self.failure, self.stop = self.scope/"FAILED.json", self.legacy/"STOP"
        self.put_new(self.failure, {"generation": "fixture", "go": self.order["go"], "batch": "b000001", "reason": WHY, "at": self.now-10})
        self.put_new(self.stop, {"generation": "fixture", "authority": self.order["go"], "closed_at": self.now-9, "reason": WHY})
        self.m["swap"](self.scope/"native-gate-before.conf", b"open\n")
        self.gate.write_bytes(b"closed\n")
        entry = {"N": types.SimpleNamespace(OPEN=b"open\n")}
        self.program[5].NativeGate = lambda prod, deadline: types.SimpleNamespace(path=self.gate, entry=entry, closed=b"closed\n")
        self.program[2].reopen_native = self.reopen
        self.after = runpy.run_path(str(TOOL), run_name="after_failure_test")["main"].__globals__
        self.after["SPACE"] = self.m

    def put_new(self, path, row):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.put(path, row)

    def reopen(self, gate, raw):
        assert self.pause.exists() and self.stop.exists() and raw == b"open\n"      # something else keeps the entry shut
        self.step("reopen")
        self.gate.write_bytes(raw)

    def ask(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = self.after["main"](list(args))
        self.said.append(out.getvalue())
        return code


class AfterFailure(Case):
    def world(self, prepare=lambda w: None):
        folder = tempfile.TemporaryDirectory(prefix="after-failure-")
        self.addCleanup(folder.cleanup)
        w = Failed(folder.name)
        prepare(w)
        return w

    def test_cleared_and_then_the_cold_start_goes_through(self):
        w = self.world()
        never_sent(w.sup/"eval-long", w.m["OPEN"], w.now); w.put(w.sup/"eval-long/active.json", {"schema": "agentinfra.long-idle/1", "generation": "fixture"})
        w.cleared, w.slots_there = ["infra-probe-no-release"], 2      # what lies about there today: a long ticket that was never sent
        w.loaded = (0, w.old.name)                          # launchd still knows it, without a process
        self.assertEqual(w.go(1), 1)                        # as it is, the cold start refuses
        self.assertEqual(w.ask("look"), 0, w.said)
        self.assertEqual(w.ask("clear", "--go", ORDER % 2), 0, w.said)
        room = w.retry/("a2-cold-"+ORDER % 2)
        self.assertTrue(w.pause.exists())
        self.assertFalse(w.stop.exists() or w.failure.exists())
        self.assertEqual(w.gate.read_bytes(), b"open\n")
        self.assertEqual(json.loads((room/"failed-renewal.json").read_bytes())["reason"], WHY)
        self.assertEqual(json.loads((room/"entry-STOP.json").read_bytes())["authority"], w.order["go"])
        self.assertEqual(json.loads(w.failure.with_name("FAILED-cleared-"+ORDER % 2+".json").read_bytes())["reason"], WHY)
        self.assertNotIn("sign", w.events)
        self.assertTrue(all(w.free(path) for path in w.locks))
        self.assertEqual(w.ask("look"), 2, w.said)
        self.assertEqual(w.go(3), 0, w.said)                # the real flow of cold_renewal.py takes the pause over
        self.assertFalse(w.pause.exists())
        self.assertEqual(w.loaded, (601, "a2-controller-r13"))

    def test_the_batch_before_is_still_on_record(self):
        """After every renewal that went well both ends keep the batch before beside the one in force, until the next renewal."""
        w = self.world(lambda w: w.epochs.insert(0, "b000000"))
        self.assertEqual(w.ask("look"), 0, w.said)
        self.assertEqual(w.ask("clear", "--go", ORDER % 2), 0, w.said)
        self.assertEqual(w.go(3), 0, w.said)
        self.assertRegex(w.said[0], r"到期 \d\d-\d\d \d\d:\d\d:\d\dZ")

    def test_nothing_is_touched_if_anything_is_unclear(self):
        def change(path, **values):
            return lambda w: w.put(getattr(w, path), {**json.loads(getattr(w, path).read_bytes()), **values})
        def begun(back):
            def prepare(w):
                w.put_new(w.batches/"b000009/a2-hot-attempt.json", {"at": w.now-20})
                if back:
                    w.put(w.batches/"b000009/a2-hot-rollback-verified.json", {})
            return prepare
        def another(w):
            w.put_new(w.retry/"a2-controller-r9/release/continuity/window-msg_x/FAILED.json", {"at": w.now-1})
        cases = {
            "换到一半": begun(False), "换过又退回": begun(True), "别人立的 STOP": change("stop", authority=ORDER % 7),
            "原因不同的 STOP": change("stop", reason="manual"), "早就立着的 STOP": lambda w: w.put(w.stop, {**json.loads(w.stop.read_bytes()), "closed_at": w.now-900}),
            "失败说的是别的批": change("failure", batch="b000000"), "别的续期程序记的失败": another,
            "换证以后的失败": change("failure", reason="resident lifecycle completion is missing"),
            "监督器也停了": lambda w: w.put(w.sup/"STOP", {}), "吊销": lambda w: w.put(w.batches/"REVOKED.json", {}),
            "别人的暂停": lambda w: w.put(w.pause, {"reason": "manual"}), "续期程序还在跑": lambda w: setattr(w, "loaded", (600, w.old.name)),
            "队列里有作业": lambda w: w.queue.append("job"), "门不是它关的": lambda w: (w.scope/"native-gate-before.conf").unlink(),
            "门的内容认不得": lambda w: w.gate.write_bytes(b"other\n"), "没有失败记录却有 STOP": lambda w: w.failure.unlink(),
            "中继已经有新批": lambda w: w.epochs.append("b000009"),
            "新批登记了还没切过去": lambda w: w.epochs.insert(0, "b000009"),
        }
        for name, prepare in cases.items():
            with self.subTest(name):
                w = self.world(prepare)
                before = w.files()
                self.assertEqual(w.ask("look"), 1, w.said)
                self.assertEqual(w.ask("clear", "--go", ORDER % 2), 1, w.said)
                self.assertEqual(w.files(), before)
                self.assertNotIn("reopen", w.events)
                self.assertTrue(all(w.free(path) for path in w.locks))
                if name == "换到一半":
                    self.assertIn("马上找管家", w.said[-1])

    def test_a_run_that_stopped_halfway_is_taken_up(self):
        w = self.world()
        w.fail = "reopen"
        self.assertEqual(w.ask("clear", "--go", ORDER % 2), 3, w.said)
        self.assertTrue(w.pause.exists() and w.stop.exists() and w.failure.exists())
        w.fail = None
        self.assertEqual(w.ask("clear", "--go", ORDER % 2), 1, w.said)       # a number is used once
        self.assertEqual(w.ask("clear", "--go", ORDER % 3), 0, w.said)
        self.assertFalse(w.stop.exists() or w.failure.exists())
        self.assertEqual(w.go(4), 0, w.said)

    def test_only_part_of_the_marks_is_there(self):
        w = self.world(lambda w: (w.stop.unlink(), w.gate.write_bytes(b"open\n")))
        self.assertEqual(w.ask("clear", "--go", ORDER % 2), 0, w.said)
        self.assertNotIn("reopen", w.events)
        self.assertFalse(w.failure.exists())

    def test_nothing_failed(self):
        w = self.world(lambda w: (w.stop.unlink(), w.failure.unlink(), w.gate.write_bytes(b"open\n")))
        before = w.files()
        self.assertEqual((w.ask("look"), w.ask("clear", "--go", ORDER % 2), w.ask(), w.ask("clear", "--go", "x")), (2, 0, 1, 1))
        self.assertEqual(w.files(), before)


del Case                                                    # its own tests run in their own file

if __name__ == "__main__":
    unittest.main()

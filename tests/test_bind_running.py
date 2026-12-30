"""bind_release.running：状态文件写了一半或缺字段就接着等，failed 为真立刻失败。只读临时目录，时钟是假的。"""
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

PROGRAM = Path(__file__).resolve().parents[1]/"runtime/identity/bind_release.py"
NOW, END = 1798560000, 1798646400


class Running(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.status = self.root/"continuity/window-go/status.json"
        self.status.parent.mkdir(parents=True)
        self.running = runpy.run_path(str(PROGRAM), run_name="under_test")["running"]
        self.now, self.steps = NOW, []
        self.running.__globals__["time"] = SimpleNamespace(time=lambda: self.now, monotonic=lambda: self.now, sleep=self.sleep)
        self.live = SimpleNamespace(release=self.root, admin=self.root, order=dict(go="go"), loaded=lambda name: True)
        lease = END-600
        (self.root/"plan.json").write_text(json.dumps(dict(sites={s: dict(lease_end=lease) for s in ("mac", "nodeb")})))
        self.good = dict(at=NOW, batch="b1", failed=False, last_error=None, common_not_after=END)
        self.seen = dict(observed_at=NOW, phase="ready", sites={s: dict(enabled=True, route_verified=True, last_heard=NOW, lease_end=lease) for s in ("mac", "nodeb")})
        self.write(self.status, self.good)
        self.write(self.root/"active-readback.json", self.seen)

    def test_again_read_wait_ends_before_renewal(self):
        ns=self.running.__globals__
        self.live.relay=self.root
        self.live.batches=self.root
        self.live.loaded=lambda name:False
        self.live.contract=SimpleNamespace(STOP_FILE=self.root/"STOP")
        (self.root/"b1").mkdir()
        (self.root/"hot-epochs.json").write_text(json.dumps({"active":"b1"}))
        (self.root/"b1/activation.json").write_text(json.dumps({"batch":"b1","renew_at":NOW+432,
                                                                "common_not_after":NOW+1632}))
        def missing(live):
            raise ValueError("joining")
        ns.update(Live=lambda:self.live,measure=missing)
        self.assertEqual(ns["main"](["again","--go","msg_"+"a"*12]),4)
        self.assertEqual(self.now,NOW+12)
        self.assertFalse(ns["WRITING"])

    def sleep(self, seconds):
        self.now += seconds
        if self.steps:
            self.steps.pop(0)()

    def write(self, path, value):
        path.write_text(value if type(value) is str else json.dumps(value))

    def without(self, row, name):
        return {k: v for k, v in row.items() if k != name}

    def test_unfinished_files_are_waited_for(self):
        half = json.dumps(self.good)[:30]
        for path, good in ((self.status, self.good), (self.root/"active-readback.json", self.seen)):
            bad = ["", half, "[]", "null", *(self.without(good, name) for name in good if name != "last_error")]
            for value in bad:
                with self.subTest(path=path.name, value=value):
                    self.now = NOW
                    self.write(path, value)
                    self.steps = [lambda: None, lambda: self.write(path, good)]
                    self.assertEqual(self.running(self.live)["supervisor"]["phase"], "ready")
                    self.assertEqual(self.now, NOW+6)

    def test_cold_supervisor_readback_can_be_incomplete(self):
        read=self.running.__globals__["supervisor_readback"]
        path=self.root/"active-readback.json"
        path.unlink()
        self.assertIsNone(read(self.live,END))
        for raw in ("", "{}", self.without(self.seen,"phase")):
            self.write(path,raw)
            self.assertIsNone(read(self.live,END))
        self.write(path,self.seen)
        def failed(name):
            raise ValueError("launchctl print failed")
        self.live.loaded=failed
        self.assertIsNone(read(self.live,END))
        self.live.loaded=lambda name:True
        self.assertEqual(read(self.live,END)["phase"],"ready")

    def test_never_complete_ends_after_a_minute(self):
        self.write(self.status, "{")
        with self.assertRaisesRegex(ValueError, "一分钟内没有等到"):
            self.running(self.live)
        self.assertEqual(self.now, NOW+60)

    def test_failed_ends_at_once(self):
        for row in (dict(self.good, failed=True, last_error="signing"), dict(at=NOW, failed=True)):
            self.write(self.status, row)
            with self.assertRaisesRegex(ValueError, "已经失败"):
                self.running(self.live)
            self.assertEqual(self.now, NOW)


if __name__ == "__main__":
    unittest.main()

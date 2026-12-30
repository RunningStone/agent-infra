import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from integration import steward_notice

START = 1767225600


class StewardNoticeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.health, self.memory = self.folder / "last.json", self.folder / "state.json"
        self.minute, self.triggered, self.reachable = 0, [], True

    def events(self):
        """events.jsonl 里的 [(什么事, 故障从第几分钟开始)]。"""
        path = self.folder / "events.jsonl"
        lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
        return [(line["event"], line["since"] and (line["since"] - START) // 60) for line in lines]

    def trigger(self, automation):
        """自动任务读的是最后一行，所以记下触发那一刻的最后一行。"""
        self.assertEqual(automation, "example-automation")
        if self.reachable:
            self.triggered.append((self.minute, self.events()[-1][0]))
        return self.reachable

    def tick(self, healthy=True, error=None, write=True):
        """过一分钟：健康检查写一次结果，然后这个程序跑一次。"""
        self.minute += 1
        now = START + 60 * self.minute
        if write:
            self.health.write_text(json.dumps({"at": now - 5, "checks": {"alertmanager": healthy, "mac": False},
                                               "failures": {}, "delivery_error": error}), encoding="utf-8")
        return steward_notice.main(self.health, self.memory, "example-automation", now, self.trigger)

    def test_two_in_a_row_then_one_recovery(self):
        for healthy in (True, False, True, False):
            self.tick(healthy)
        self.assertEqual((self.triggered, self.events()), ([], []), "只坏一次不通知")
        for _ in range(5):
            self.tick(False)
        self.assertEqual(self.triggered, [(5, "broken")])
        for _ in range(3):
            self.tick(True)
        self.assertEqual(self.triggered, [(5, "broken"), (10, "recovered")])
        self.tick(False), self.tick(False)
        self.assertEqual(self.triggered[2:], [(14, "broken")], "新的故障要重新通知")
        self.assertEqual(self.events(), [("broken", 4), ("recovered", 4), ("broken", 13)], "后一次不覆盖前一次")

    def test_reminds_every_hour_until_it_is_over(self):
        """Orca 收下了，不等于任务跑成了。哪次没跑成，下一个小时会补上。"""
        for _ in range(130):
            self.tick(False)
        self.assertEqual(self.triggered, [(2, "broken"), (62, "broken"), (122, "broken")])
        self.assertEqual(self.events(), [("broken", 1)], "提醒不是新的故障")
        for _ in range(130):
            self.tick(True)
        self.assertEqual(self.triggered[3:], [(131, "recovered")])

    def test_alerts_that_cannot_be_handed_over_count_too(self):
        self.tick(True, "CalledProcessError"), self.tick(True, "TimeoutExpired")
        self.assertIn("告警交不给它", (self.folder / "events.jsonl").read_text(encoding="utf-8"))

    def test_same_result_read_twice_counts_once(self):
        self.tick(False), self.tick(write=False)
        self.assertEqual(self.triggered, [])

    def test_health_check_that_stopped_counts_as_unavailable(self):
        self.tick(True)
        for _ in range(7):
            self.tick(write=False)
        self.assertIn("没有新结果", (self.folder / "events.jsonl").read_text(encoding="utf-8"))
        for text in ("{}", "[]", "null", '{"at": Infinity, "checks": {"alertmanager": true}, "delivery_error": null}'):
            self.health.write_text(text, encoding="utf-8")
            self.tick(write=False)
        self.assertEqual(len(self.triggered), 1)

    def test_nothing_is_lost_while_orca_is_closed(self):
        self.reachable = False
        self.assertEqual([self.tick(False), self.tick(False), self.tick(False)], [0, 1, 1])
        self.assertEqual(self.tick(True), 1)
        self.reachable = True
        self.assertEqual(self.tick(True), 0)
        self.assertEqual(self.triggered, [(5, "recovered")])
        self.assertEqual(self.events(), [("broken", 1), ("recovered", 1)], "故障时没触发成，恢复那次仍看得出坏过")
        self.tick(True)
        self.assertEqual(len(self.triggered), 1)

    def test_down_again_before_the_recovery_was_sent_is_one_outage(self):
        """恢复那次没触发成，下一分钟又坏了：不能在坏着的时候说已恢复。"""
        self.tick(False), self.tick(False)
        self.reachable = False
        self.tick(True)
        self.reachable = True
        self.assertEqual(self.tick(False), 0)
        self.assertEqual(self.triggered, [(2, "broken")])
        self.assertEqual(self.events()[-1], ("broken", 1), "最后一行要说还坏着，而且是同一次")
        self.tick(True)
        self.assertEqual(self.triggered, [(2, "broken"), (5, "recovered")])

    def test_a_broken_state_starts_over_and_says_so(self):
        self.tick(True)
        good = json.loads(self.memory.read_text(encoding="utf-8"))
        for number, text in enumerate(("坏的", "[]", "null", json.dumps(dict(good, bad="1")), json.dumps(dict(good, phase="x")),
                                       json.dumps(dict(good, sample=None)), json.dumps({"phase": "ok"})), 1):
            self.memory.write_text(text, encoding="utf-8")
            self.assertEqual(self.tick(True), 0, text)
            self.assertEqual(self.events(), [("reset", 0)] * number, text)
        self.tick(False), self.tick(False)
        self.assertEqual(self.triggered, [(self.minute, "broken")])
        for path in (self.memory, self.folder / "events.jsonl"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_killed_between_accepting_and_writing_repeats_once(self):
        """可以重复，不能漏，也不能让记录多出一次故障。"""
        self.tick(False)
        with mock.patch.object(self, "trigger", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.tick(False)
        self.tick(False), self.tick(False)
        self.assertEqual(self.triggered, [(3, "broken")])
        self.assertEqual(self.events(), [("broken", 1)])

    def test_command_line(self):
        with mock.patch.object(steward_notice.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(steward_notice.trigger("example-automation"))
        self.assertEqual(run.call_args[0][0][1:], ["automations", "run", "example-automation"])
        self.assertEqual(set(run.call_args[1]["env"]), {"HOME", "PATH"})
        for broken in ({"side_effect": OSError}, {"return_value": mock.Mock(returncode=1)}):
            with mock.patch.object(steward_notice.subprocess, "run", **broken):
                self.assertFalse(steward_notice.trigger("example-automation"))


if __name__ == "__main__":
    unittest.main()

"""独立健康检查里只提醒的两项，存储预览和 NODEB 预约表：什么时候提醒、什么级别、不挡安装和重启恢复。"""
from tests.runtime_fixture import RUNTIME
import datetime as dt
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

SOURCE = RUNTIME / "resident/health/check.py"
START = 1798570000
SEVEN = ("controller", "intake", "scheduler", "akmatori", "alertmanager", "mac", "nodeb")


class PreviewWatch(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()/"resident-health-v1"
        self.home.mkdir()
        self.reports = self.home.parent/"storage/reports"
        self.reports.mkdir(parents=True)
        (self.home.parent/"jobs").mkdir()
        self.bookings(START, again=START+10**6)
        self.space = {"__name__": "check", "__file__": str(self.home/"check.py")}
        exec(compile(SOURCE.read_text(encoding="utf-8"), "check.py", "exec"), self.space)
        self.checks, self.sent, self.reachable = dict.fromkeys(SEVEN, True), [], True
        self.db_rows, self.db_ok, self.db_queries = "", True, []

    def run_command(self, argv):
        """往 Alertmanager 发告警，或只读查 PostgreSQL 的 agent_runs。"""
        if "psql" in argv:
            self.db_queries.append(argv)
            if not self.db_ok:
                raise OSError("no postgres")
            return self.db_rows
        if not self.reachable:
            raise OSError("no alertmanager")
        self.sent += json.loads(argv[argv.index("--post-data")+1])
        return ""

    def health(self, at, **bad):
        """预览任务自己写的那一份。"""
        stamp = dt.datetime.fromtimestamp(at, dt.timezone.utc).isoformat()
        (self.reports/"health.json").write_text(json.dumps(
            {node: dict(ok=node not in bad, checked_utc=stamp, error=bad.get(node)) for node in ("Mac", "NODEB")}))

    def bookings(self, at, ok=True, again=None):
        """通用提交的后台记下的那一份。"""
        (self.home.parent/"jobs/bookings.json").write_text(json.dumps(dict(ok=ok, at=at, again_at=again or at+(180 if ok else 30), **({} if ok else dict(reason="x"*420, leftovers=[".a-run.old 没有改回去：x"])))))

    def minute(self, n, *args):
        """第 n 分钟健康检查跑一次，返回这一次发出去的。"""
        self.sent = []
        out = io.StringIO()
        with patch.dict(self.space, run=self.run_command, sample=lambda now: dict(self.checks)), redirect_stdout(out), \
                patch.object(self.space["time"], "time", return_value=START+60*n), patch.object(self.space["sys"], "argv", ["check.py", *args]):
            self.space["main"]()
        self.printed = out.getvalue()
        return [(a["labels"]["alertname"], a["labels"]["severity"], a["endsAt"] <= self.space["timestamp"](START+60*n)) for a in self.sent]

    def play(self, first, last, bad=None):
        """预览每 5 分钟一轮，健康检查每分钟一次。返回哪几分钟发了什么。"""
        said = {}
        for n in range(first, last):
            if bad is not None and n % 5 == 0:
                self.health(START+60*n, **bad)
            got = self.minute(n)
            if got:
                said[n] = got
        return said

    ALERT, OVER = ("ComputeStoragePreviewFailed", "warning", False), ("ComputeStoragePreviewFailed", "warning", True)

    def test_failing_for_three_rounds_is_a_warning_and_ends_by_itself(self):
        self.assertEqual(self.play(0, 10, {}), {})
        said = self.play(10, 31, dict(Mac="PermissionError"))
        self.assertEqual((min(said), set(map(tuple, said.values()))), (25, {(self.ALERT,)}))
        self.assertEqual(self.play(31, 41, {}), {31: [self.ALERT], 32: [self.ALERT], 33: [self.ALERT], 34: [self.ALERT], 35: [self.OVER]})

    def test_one_or_two_lost_rounds_say_nothing(self):
        self.play(0, 5, {})
        self.assertEqual((self.play(5, 15, dict(NODEB="CalledProcessError")), self.play(15, 30, {})), ({}, {}))

    def test_a_job_that_no_longer_runs(self):
        """没有新的一轮，就不会有当天的清单。"""
        self.play(0, 1, {})
        self.assertEqual(min(self.play(1, 40)), 31)

    def test_never_ran_or_unreadable(self):
        self.assertEqual(min(self.play(0, 20)), 15)
        for text in ("", "[]", "{}", '{"Mac": {"ok": true}, "NODEB": null}', '{"Mac": {"ok": true, "checked_utc": 5}}'):
            (self.reports/"health.json").write_text(text)
            self.assertFalse(self.space["preview_ok"](START))

    def test_the_booking_table_is_not_refreshed(self):
        late, over = ("ComputeNODEBBookingsNotRefreshed", "warning", False), ("ComputeNODEBBookingsNotRefreshed", "warning", True)
        said = {}
        for n in range(40):                         # good until minute 6, failing until 20, good again, and from minute 30 on nobody looks
            self.health(START+60*n)
            if n < 6 or 20 <= n < 30:
                self.bookings(START+60*n)
            elif n < 20:
                self.bookings(START+60*n, ok=False)
            got = self.minute(n)
            if got:
                said[n] = got
        self.assertEqual(said, {**{n: [late] for n in range(11, 20)}, 20: [over], **{n: [late] for n in range(39, 40)}})

    def test_the_booking_record_is_missing_or_damaged(self):
        path = self.home.parent/"jobs/bookings.json"
        for text in ("{", "[]", '{"ok": true}', '{"ok": 1, "at": 1, "again_at": 9999999999}'):
            path.write_text(text)
            self.assertFalse(self.space["bookings_ok"](START))
        path.unlink()
        self.assertFalse(self.space["bookings_ok"](START))

    def test_undelivered_warning_is_sent_again(self):
        self.reachable = False
        self.play(0, 20)
        self.reachable = True
        self.assertEqual(self.minute(20), [self.ALERT])

    def test_it_is_not_one_of_the_seven_checks(self):
        """安装和重启恢复要求 checks 全部为真，预览坏了不能挡住它们。"""
        self.minute(0)
        self.assertEqual(set(json.loads((self.home/"last.json").read_text())["checks"]), set(SEVEN))
        self.minute(1, "--read-only")
        self.assertEqual(set(json.loads(self.printed)["checks"]), set(SEVEN))

    def test_the_seven_stay_critical_and_quick(self):
        self.play(0, 2, {})
        self.checks["scheduler"] = False
        self.assertEqual((self.minute(2), self.minute(3)), ([], [("ComputeResidentSchedulerUnavailable", "critical", False)]))

    def test_akmatori_investigation_fails_after_two_failures_and_resolves_on_success(self):
        self.health(START)
        # 仅一次失败或最近一次为 completed 时不报警
        for rows in (f"done|failed|{START - 60}\n", f"done|failed|{START - 60}\ndone|completed|{START - 120}\n"):
            self.db_rows = rows
            self.assertEqual(self.minute(0), [])
            self.assertEqual(self.minute(1), [])

        # 最近两次已结束都是 failed：连续两轮检测后发出 warning，持续期间 startsAt 不变，不反复新建
        self.db_rows = f"done|failed|{START}\ndone|failed|{START - 60}\n"
        self.assertEqual(self.minute(2), [])
        self.assertEqual(self.minute(3), [("ComputeAkmatoriInvestigationFailing", "warning", False)])
        first_start = self.sent[0]["startsAt"]
        for m in (4, 5):
            self.health(START + 60 * m)
            self.assertEqual(self.minute(m), [("ComputeAkmatoriInvestigationFailing", "warning", False)])
            self.assertEqual(self.sent[0]["startsAt"], first_start)

        # 最近一次成功就恢复
        self.db_rows = f"done|completed|{START + 360}\ndone|failed|{START}\n"
        self.assertEqual(self.minute(6), [("ComputeAkmatoriInvestigationFailing", "warning", True)])
        self.assertEqual(self.sent[0]["startsAt"], first_start)
        self.assertEqual(self.minute(7), [])

    def test_nodeb_bookings_alert_includes_truncated_reason_and_ignores_closing_when_ok(self):
        self.health(START)
        (self.home.parent / "jobs/bookings.json").write_text(json.dumps(dict(
            ok=True, at=START, again_at=START + 180, closing={"job-a": START - 3600})))
        self.assertEqual((self.minute(0), self.minute(1)), ([], []))

        reason = "orig-unit\n  swapped: " + "x" * 420
        for n in range(2, 9):
            self.health(START + 60 * n)
            (self.home.parent / "jobs/bookings.json").write_text(json.dumps(dict(
                ok=False, at=START + 60 * n, again_at=START + 60 * n + 30, reason=reason)))
            self.minute(n)
        summary = self.sent[0]["annotations"]["summary"]
        expected = " ".join(reason.split())[:200]
        self.assertIn(expected, summary)
        self.assertNotIn("x" * 201, summary)

        path = self.home.parent / "jobs/bookings.json"
        for text, snippet in (("{", "JSONDecodeError"), ("[]", "not a JSON object")):
            path.write_text(text)
            self.assertIn(snippet, self.space["bookings_reason"](START))
        path.unlink()
        self.assertIn("FileNotFoundError", self.space["bookings_reason"](START))

    def test_akmatori_investigation_fails_when_running_over_30_minutes(self):
        self.health(START)
        # 不超过 30 分钟（1800 秒）不报警
        self.db_rows = f"run|running|{START - 1700}\ndone|completed|{START - 2000}\n"
        self.assertEqual((self.minute(0), self.minute(1)), ([], []))

        # 超过 30 分钟报警；完成后解除
        self.db_rows = f"run|running|{START - 1801}\ndone|completed|{START - 2000}\n"
        self.assertEqual(self.minute(2), [])
        self.assertEqual(self.minute(3), [("ComputeAkmatoriInvestigationFailing", "warning", False)])
        self.db_rows = f"done|completed|{START + 240}\ndone|completed|{START - 2000}\n"
        self.assertEqual(self.minute(4), [("ComputeAkmatoriInvestigationFailing", "warning", True)])

    def test_akmatori_investigation_db_error_does_not_false_alert(self):
        self.health(START)
        self.db_ok = False
        self.assertEqual((self.minute(0), self.minute(1)), ([], []))
        self.db_ok = True
        self.db_rows = "unexpected|bad|row\n"
        self.assertEqual((self.minute(2), self.minute(3)), ([], []))

    def test_akmatori_investigation_query_is_readonly_and_excludes_content(self):
        self.health(START)
        self.minute(0)
        argv = self.db_queries[-1]
        self.assertIn("PGOPTIONS=-c default_transaction_read_only=on", argv)
        sql = argv[-1]
        for forbidden in ("error_message", "raw_payload", "title", "events"):
            self.assertNotIn(forbidden, sql)
        self.assertIn("public.agent_runs", sql)


if __name__ == "__main__":
    unittest.main()

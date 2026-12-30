"""验收时问程序的几条：读错、读不全、对不上，都不能当成通过。"""
import contextlib
import io
import json
import unittest
import urllib.parse
from unittest import mock

from integration.render import Refuse
from tests.acceptance import readings

SOURCE = "0f0f-the-one-we-made"
LABELS = {"alertname": "ComputeScrapeMissing", "instance": "proxy:8099", "job": "pool", "severity": "warning"}
BEGAN = 1798500000.111       # 2026-12-28T23:20:00Z
START = "2026-12-28T23:20:00Z"


class Programs:
    """照网址回答的几个程序。"""
    project = "agent-infra"

    def __init__(self):
        self.up = {job: [[BEGAN + 30 * step, "1"] for step in range(60)] for job in ("grafana", "pool")}
        self.through = None         # 经 Grafana 查到的，默认和直接查的一样
        self.firing = [[BEGAN + 15 * step, "1"] for step in range(8)]
        self.listed, self.events, self.external = [], [], {}
        self.rules = [{"name": "ComputeScrapeMissing", "state": "inactive"}]
        self.asked = []

    def exec(self, container, *command, timeout=30):
        self.asked.append((container, command))
        if command[0] == "psql":
            return json.dumps(self.events)
        url = urllib.parse.urlsplit(command[-1])
        query = dict(urllib.parse.parse_qsl(url.query))
        if url.path.endswith("/api/v2/alerts"):
            return json.dumps(self.listed)
        if url.path.endswith("/status/config"):
            return json.dumps({"status": "success", "data": {"yaml": json.dumps({"global": {"external_labels": self.external}})}})
        if url.path.endswith("/rules"):
            return json.dumps({"status": "success", "data": {"groups": [{"name": "monitoring_health", "rules": self.rules}]}})
        if query["query"].startswith("ALERTS"):
            rows = [{"metric": {"__name__": "ALERTS", "alertstate": "firing", **LABELS}, "values": self.firing}] if self.firing else []
        else:
            source = self.up if self.through is None or "grafana" not in container else self.through
            rows = [{"metric": {"job": job, "instance": job + ":1"}, "values": values} for job, values in source.items()]
        return json.dumps({"status": "success", "data": {"result": rows}})

    def read_yaml(self, *texts):
        return [json.loads(text) for text in texts]


class ReadingsTest(unittest.TestCase):
    def setUp(self):
        self.programs = Programs()

    def ask(self, name, *words, now=BEGAN + 600):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(readings.time, "time", lambda: now):
            code = getattr(readings, name)(self.programs, *words)
        return code, out.getvalue()

    def test_the_same_moment_gives_the_same_answer(self):
        """旧样本没丢，换过容器再问同一个时刻，输出一字不差。丢了一个就不一样。"""
        code, first = self.ask("samples", "1798501800")
        self.assertEqual(code, 0, first)
        self.assertEqual(self.ask("samples", "1798501800", now=BEGAN + 9999), (0, first))
        self.assertIn("pool pool:1 60 个样本，2026-12-28T23:20:00Z 到 2026-12-28T23:49:30Z，最长间隔 30 秒", first)
        del self.programs.up["pool"][7]
        code, text = self.ask("samples", "1798501800")
        self.assertIn("最长间隔 60 秒（2026-12-28T23:23:00Z 起）", text)
        self.assertNotEqual(text, first)

    def test_grafana_must_give_the_same_numbers(self):
        self.programs.through = dict(self.programs.up, pool=[[moment, "0"] for moment, _ in self.programs.up["pool"]])
        code, text = self.ask("samples")
        self.assertEqual(code, 1)
        self.assertIn("数不一样", text)
        self.programs.up = self.programs.through = {}
        self.assertEqual(self.ask("samples")[0], 1, "一个样本都没有，不能算一致")

    def test_rules_say_what_is_firing(self):
        self.programs.rules.append({"name": "Other", "state": "firing"})
        self.assertIn("共 2 条，在响 1 条", self.ask("rules")[1])

    def test_the_number_is_the_one_alertmanager_gives(self):
        """第二个是真的 Alertmanager 给出来的。"""
        self.assertEqual(readings.fingerprint({}), "cbf29ce484222325")
        self.assertEqual(readings.fingerprint({"alertname": "ComputeMacExecutionLeaseUnhealthy", "job": "agent-infra-resident-health",
                                               "severity": "critical"}), "2d22a99aacf029d3")

    def event(self, status, source=SOURCE, start=START, labels=None):
        return [readings.fingerprint(labels or LABELS), start, "0001-01-01T00:00:00Z" if status == "firing" else "2026-12-28T23:22:00Z",
                status, "ComputeScrapeMissing", source, "2026-12-28T23:24:00Z"]

    def test_one_alert_in_all_three_places(self):
        programs, number = self.programs, readings.fingerprint(LABELS)
        during, after = BEGAN + 110, BEGAN + 600

        def look(now):
            return self.ask("alerts", SOURCE, number, START, now=now)

        programs.listed = [{"fingerprint": number, "startsAt": "2026-12-28T23:20:00.111Z", "labels": LABELS}]
        self.assertEqual(look(during)[0], 1, "还没送到 Akmatori")
        programs.events = [self.event("firing")]
        code, text = look(during)
        self.assertEqual(code, 0, text)
        self.assertIn("触发：三处都有", text)
        self.assertEqual(look(after)[0], 1, "已经不响了，Alertmanager 还列着")
        programs.listed = []
        self.assertEqual(look(after)[0], 1, "没有恢复通知")
        self.assertEqual(look(during)[0], 1, "还在响，Alertmanager 却没有")
        programs.events.append(self.event("resolved"))
        code, text = look(after)
        self.assertEqual(code, 0, text)
        self.assertIn("触发和恢复：都有", text)
        self.assertIn("触发和恢复：都有", self.ask("alerts", SOURCE, now=after)[1])
        self.assertNotIn(SOURCE, text, "来源编号是私有值")

    def test_another_record_does_not_count(self):
        """旧的一次、别的来源、别的告警，都不能拿来凑。"""
        number, after = readings.fingerprint(LABELS), BEGAN + 600
        old, other = "2026-12-28T20:00:00Z", dict(LABELS, job="grafana")
        for rows in ([self.event("firing", start=old), self.event("resolved", start=old)],
                     [self.event("firing", "someone-elses"), self.event("resolved", "someone-elses")],
                     [self.event("firing", labels=other), self.event("resolved", labels=other)],
                     [self.event("firing"), self.event("resolved", "someone-elses")]):
            self.programs.events = rows
            code, text = self.ask("alerts", SOURCE, number, START, now=after)
            self.assertEqual(code, 1, text)
            self.assertIn("还没有查全", text)
        self.programs.events = [self.event("firing", ""), self.event("resolved", "")]
        self.assertEqual(self.ask("alerts", None, number, START, now=after)[0], 1, "没登记来源，什么都不算")

    def test_each_time_it_fires_is_its_own_record(self):
        """同一条告警恢复后又响，开始时刻不同，是两条记录。"""
        again = BEGAN + 1200
        self.programs.firing += [[again + 15 * step, "1"] for step in range(4)]
        text = self.ask("alerts", SOURCE, now=again + 600)[1]
        number = readings.fingerprint(LABELS)
        self.assertIn(f"{number} {START}", text)
        self.assertIn(f"{number} 2026-12-28T23:40:00Z", text)

    def test_external_labels_are_part_of_the_number(self):
        self.programs.external = {"site": "somewhere"}
        self.assertIn(readings.fingerprint(dict(LABELS, site="somewhere")), self.ask("alerts", SOURCE)[1])

    def test_half_an_answer_is_not_an_answer(self):
        real = self.programs.exec
        for said in ("", '{"status": "error"}', '{"status": "success", "data": null}'):
            self.programs.exec = lambda *args, **more: said
            for name, more in (("targets", []), ("rules", []), ("samples", []), ("alerts", [SOURCE])):
                with self.assertRaises((Refuse, ValueError, TypeError, KeyError), msg=(name, said)):
                    self.ask(name, *more)
        self.programs.exec = real

    def test_everything_is_read_inside_the_containers(self):
        for name, more in (("rules", []), ("samples", []), ("alerts", [SOURCE])):
            self.ask(name, *more)
        for container, command in self.programs.asked:
            self.assertIn(container, {f"agent-infra-{name}-1" for name in ("prometheus", "grafana", "alertmanager", "postgres")})
            self.assertIn(command[:4], {("wget", "-q", "-O", "-"), ("psql", "-U", "akmatori", "-d")})
            if command[0] == "psql":
                self.assertRegex(command[-1], r"^SELECT [^;]+$")


if __name__ == "__main__":
    unittest.main()

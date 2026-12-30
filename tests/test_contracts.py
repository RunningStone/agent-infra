import importlib.util
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from integration.contracts import alerts, allocation, metrics, read_json, retention

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "integration" / "contracts" / "samples"
CASES = {
    "allocation": (allocation.check, read_json, "json"),
    "allocation-pending": (allocation.check, read_json, "json"),
    "metrics": (metrics.check, metrics.parse, "prom"),
    "alerts": (alerts.check, read_json, "json"),
    "retention": (retention.check, read_json, "json"),
}


def problems(check, parse, text):
    try:
        return check(parse(text))
    except ValueError as reason:
        return [str(reason)]


class SampleTest(unittest.TestCase):
    """反例是在正例上改一处，写在 *.bad.json 里：改什么，以及应该说出的原因。"""

    def test_good_samples_pass(self):
        for name, (check, parse, suffix) in CASES.items():
            text = (SAMPLES / f"{name}.ok.{suffix}").read_text(encoding="utf-8")
            self.assertEqual(problems(check, parse, text), [], name)

    def test_bad_samples_fail_for_the_stated_reason(self):
        for name, (check, parse, suffix) in CASES.items():
            good = (SAMPLES / f"{name}.ok.{suffix}").read_text(encoding="utf-8")
            for case in json.loads((SAMPLES / f"{name}.bad.json").read_text(encoding="utf-8")):
                with self.subTest(name, expect=case["expect"], replace=case["replace"]):
                    old, new = case["replace"]
                    self.assertEqual(good.count(old), 1, "要替换的内容应该正好出现一次")
                    self.assertIn(case["expect"], " ".join(problems(check, parse, good.replace(old, new))))

    def test_every_contract_has_a_version(self):
        for module in (allocation, metrics, alerts, retention):
            self.assertRegex(module.VERSION, r"^[a-z]+/v\d+$")


class AllocationTest(unittest.TestCase):
    def test_every_known_state_passes_and_unknown_still_occupies(self):
        document = json.loads((SAMPLES / "allocation-pending.ok.json").read_text(encoding="utf-8"))
        for state in allocation.STATES:
            self.assertEqual(allocation.check(dict(document, state=state)), [], state)
        self.assertEqual([state for state in allocation.STATES if not allocation.occupies(state)],
                         ["registered_pending_allocation", "released_round_ended"])
        self.assertTrue(allocation.occupies("released"))

    def test_unmetered_is_not_zero(self):
        first, second = json.loads((SAMPLES / "allocation.ok.json").read_text(encoding="utf-8"))["akmatori"]["receipts"]
        self.assertIsNone(allocation.tokens_left(first["tokens"]))
        self.assertIsNone(allocation.tokens_left(dict(second["tokens"], used=None)))
        self.assertEqual(allocation.tokens_left(second["tokens"]), 100000)

    def test_cpu_is_the_difference_within_one_instance(self):
        first, second = [row["reading"]["components"] for row in json.loads(
            (SAMPLES / "allocation.ok.json").read_text(encoding="utf-8"))["akmatori"]["receipts"]]
        self.assertEqual(allocation.cpu_used(first["postgres"], second["postgres"]), 2500000)
        self.assertIsNone(allocation.cpu_used(first["proxy"], second["proxy"]), "换过容器，累计值从头开始")


class RetentionTest(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((SAMPLES / "retention.ok.json").read_text(encoding="utf-8"))
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "job"
        self.document["root"] = str(self.root)
        for path in ("reference/golden.json", "scratch/cache/a.bin", "scratch/cache/keep.bin", "scratch/cache/other.bin",
                     "scratch/cached", "exports/rebuildable.zip", "logs/run.log", "never/labelled"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text("x")

    def policy(self, path):
        return retention.policy_of(self.document, path)[0]

    def test_labelled(self):
        self.assertEqual(self.policy("scratch/cache/a.bin"), "disposable")
        self.assertEqual(self.policy("exports/rebuildable.zip"), "on_pressure")
        self.assertEqual(self.policy("logs/run.log"), "after_days")

    def test_doubt_means_protect(self):
        for path in ("reference/golden.json", "reference/GOLDEN.json", "never/labelled", "scratch", "../elsewhere",
                     "/etc/passwd", "scratch/cache/../../reference/golden.json", "", "scratch/cached"):
            self.assertEqual(self.policy(path), "protect", path)

    def test_conflict_protects_only_what_it_touches(self):
        self.document["items"].append({"path": "scratch/cache/keep.bin", "policy": "protect"})
        self.assertEqual(self.policy("scratch/cache/keep.bin"), "protect")
        self.assertEqual(self.policy("scratch/cache"), "protect", "里面有要保护的，父目录也不能动")
        self.assertEqual(self.policy("scratch/cache/other.bin"), "protect", "它依据的那一项本身就有冲突")
        self.assertEqual(self.policy("exports/rebuildable.zip"), "on_pressure")

    def test_a_path_written_twice_is_protected(self):
        """两项说法一样，但到底哪一项算数说不清。校验拒绝它，分类也不能放行。"""
        self.document["items"].append({"path": "Scratch/Cache", "policy": "disposable"})
        self.assertNotEqual(retention.check(self.document), [])
        self.assertEqual(self.policy("scratch/cache/a.bin"), "protect")

    def test_where_it_really_is_must_be_known(self):
        elsewhere = self.root.parent / "other-job"
        elsewhere.mkdir()
        (elsewhere / "golden.json").write_text("x")
        (self.root / "scratch/cache/link").symlink_to(elsewhere)
        for path in ("scratch/cache/link", "scratch/cache/link/golden.json", "scratch/cache/not-here"):
            self.assertEqual(self.policy(path), "protect", path)
        (self.root.parent / "alias").symlink_to(self.root)
        self.document["root"] = str(self.root.parent / "alias")
        self.assertEqual(self.policy("scratch/cache/a.bin"), "protect")
        self.document["root"] = "/example/on-another-machine"
        self.assertEqual(self.policy("scratch/cache/a.bin"), "protect")

    def test_broken_document_protects_everything(self):
        del self.document["items"][1]["policy"]
        self.assertEqual(self.policy("exports/rebuildable.zip"), "protect")


class AlertTest(unittest.TestCase):
    def test_repeats_and_late_messages_stay_one_event(self):
        firing = json.loads((SAMPLES / "alerts.ok.json").read_text(encoding="utf-8"))
        firing["alerts"] = firing["alerts"][:1]
        resolved = json.loads(json.dumps(firing))
        resolved["status"] = resolved["alerts"][0]["status"] = "resolved"
        resolved["alerts"][0]["endsAt"] = "2026-01-01T00:10:00Z"
        self.assertEqual(alerts.check(resolved), [])
        self.assertEqual(list(alerts.follow([firing, firing, resolved, firing]).values()), ["resolved"])
        again = json.loads(json.dumps(firing))
        again["alerts"][0]["startsAt"] = "2026-01-01T01:00:00Z"
        self.assertEqual(sorted(alerts.follow([firing, resolved, again]).values()), ["firing", "resolved"])


class MetricTest(unittest.TestCase):
    def names(self, *paths):
        return set().union(*(metrics.referenced((ROOT / path).read_text(encoding="utf-8")) for path in paths))

    def test_rules_and_dashboards_use_only_known_metrics(self):
        generic = "config/single-host/monitoring/"
        self.assertLessEqual(self.names(generic + "rules.yml", generic + "rules.scheduler.yml", generic + "overview.json"),
                             set(metrics.METRICS))

    def test_our_site_has_exactly_the_registered_orphans(self):
        ours = "config/dual-host-example/monitoring/"
        self.assertEqual(self.names(ours + "rules.yml", ours + "overview.json") - set(metrics.METRICS)
                         - metrics.RESIDENT, metrics.ORPHANS)

    def test_collectors_write_what_the_contract_says(self):
        for site in ("single-host", "dual-host-example"):
            source = (ROOT / "config" / site / "scheduler" / "collect.py").read_text(encoding="utf-8")
            for name, (group, _, _) in metrics.METRICS.items():
                if group == metrics.SITE and site == "single-host":
                    continue
                stem = re.sub(r"^ci_(jobs_)?", "", name)
                stem = re.sub(r"^(spool|logs)_bytes$", r"\1", stem)
                self.assertIn(stem, source, f"{site} 没有写 {name}")

    def collect(self, answers):
        """跑一次通用模板的采集脚本，condor 的回答换成 answers。返回它写出的指标。"""
        spec = importlib.util.spec_from_file_location("collect", ROOT / "config/single-host/scheduler/collect.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        written = io.StringIO()
        fresh = mock.Mock(write_text=written.write)
        with mock.patch.object(module.subprocess, "check_output", lambda args, **_: answers[
                "totals" if "-totals" in args else args[0]].encode()), \
                mock.patch.object(module, "storage", lambda: {"spool_bytes": 1}), \
                mock.patch.object(module, "Path", lambda path: fresh), mock.patch.object(module.os, "replace"):
            code = module.main()
        return code, {name: value for name, _, value in metrics.parse(written.getvalue())}

    def test_collector_never_turns_silence_into_zero(self):
        good = {"totals": '[{"MyType": "Summary", "Jobs": 1}]', "condor_q": '[{"JobStatus": 1, "EnteredCurrentStatus": 5}]',
                "condor_status": '[{"MyType": "Collector"}, {"MyType": "Machine", "State": "Unclaimed", "Cpus": 1}]'}
        code, found = self.collect(good)
        self.assertEqual((code, found["ci_queue_ok"], found["ci_jobs_idle"], found["ci_slots"]), (0, 1, 1, 1))
        # 明确说了没有，才写 0
        code, found = self.collect(dict(good, totals='[{"MyType": "Summary", "Jobs": 0}]', condor_q="",
                                        condor_status='[{"MyType": "Collector"}]'))
        self.assertEqual((code, found["ci_jobs_idle"], found["ci_slots"]), (0, 0, 0))
        for change in ({"totals": ""}, {"totals": "[{}]"}, {"totals": "[]"}, {"condor_q": ""}, {"condor_q": "[]"},
                       {"condor_q": '[{"JobStatus": "1", "EnteredCurrentStatus": 5}]'}, {"condor_q": '[{"JobStatus": 1}]'},
                       {"condor_q": '[{"JobStatus": 9, "EnteredCurrentStatus": 5}]'}, {"condor_status": ""},
                       {"condor_status": '[{"MyType": "Machine", "State": "Unclaimed"}]'}):
            code, found = self.collect(dict(good, **change))
            self.assertEqual((code, found["ci_queue_ok"]), (1, 0), change)
            self.assertFalse([name for name in found if metrics.METRICS[name][0] == metrics.QUEUE], change)

    def test_stale_sample(self):
        rows = metrics.parse((SAMPLES / "metrics.ok.prom").read_text(encoding="utf-8"))
        self.assertEqual(metrics.check(rows, now=1767225600 + 60), [])
        self.assertIn("过时", " ".join(metrics.check(rows, now=1767225600 + 91)))


if __name__ == "__main__":
    unittest.main()

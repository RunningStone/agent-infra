from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.acceptance import smoke, smoke_condor
from tests.acceptance.smoke_jobs import OfflineJobs


class ReleaseSmokeTest(unittest.TestCase):
    def test_evidence_contains_ordered_rows_and_byte_exact_stdout(self):
        with tempfile.TemporaryDirectory() as work, redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as diagnostics:
            folder = Path(work) / "evidence"
            self.assertEqual(smoke.main(["--output-dir", str(folder), "--tag", "fixture-release"]), 0, diagnostics.getvalue())
            original = (folder / "stdout.txt").read_bytes()
            result = (folder / "result.json").read_bytes()
            report = json.loads(result)
            self.assertEqual(original.decode(), output.getvalue())
            self.assertEqual(report["tag"], "fixture-release")
            self.assertEqual((report["cleanup"], report["passed"], report["failed"]), ("passed", 9, 0))
            self.assertEqual([(case["number"], case["name"]) for case in report["results"]],
                             [(number, title) for number, (title, _, _) in enumerate(smoke.CASES, 1)])
            self.assertEqual(report["stdout"], {"name": "stdout.txt", "sha256": "sha256:" + sha256(original).hexdigest()})
            self.assertIn(f"{sha256(result).hexdigest()}  result.json", (folder / "SHA256SUMS").read_text())

    def test_parallel_cases_keep_results_and_cleanup_on_failure(self):
        inside = threading.Barrier(len(smoke.CASES))
        cleans = []

        class Jobs(OfflineJobs):
            def __init__(self, number):
                super().__init__()
                self.number = number

            def cleanup(self):
                super().cleanup()
                cleans.append(self.number)

        def flow(case):
            inside.wait(timeout=4)
            (case.folder / "data").write_text("temporary")
            case.check(case.number != 2, "intentional assertion failure")
            return "done"

        messages = []
        cases = [(title, flow, native) for title, _, native in smoke.CASES]
        with patch.object(smoke, "CASES", cases):
            results = smoke.run_cases(Jobs, smoke.Budget(time.monotonic()), messages.append)
        self.assertEqual([number for number, row in enumerate(results, 1) if row.state != "通过"], [2])
        self.assertCountEqual(cleans, range(1, len(cases) + 1))
        self.assertEqual(sum("] 清场 " in line for line in messages), len(cases))

    def test_real_path_refuses_default_docker(self):
        with tempfile.TemporaryDirectory() as work:
            box = Path(work)
            (box / "engine.id").write_text("test")
            (box / "logs").mkdir()
            with self.assertRaisesRegex(RuntimeError, "infra-accept"):
                smoke_condor.check_paths(box, f"unix://{Path.home()}/.colima/default/docker.sock", box / "first")

    def test_real_prepare_checks_iso_before_creating_engine(self):
        pool = smoke_condor.Pool(Path("fixture"), "fixture", Path("fixture/first"), smoke.Budget(time.monotonic()),
                                lambda _: None, lambda: None)
        rejected = subprocess.CompletedProcess([], 2, "", "engine mismatch")
        with patch.object(smoke_condor.subprocess, "run", return_value=rejected) as probe, \
                patch.object(smoke_condor, "Engine") as engine:
            with self.assertRaisesRegex(RuntimeError, "engine mismatch"):
                pool.prepare(Path("fixture/logs"))
            self.assertEqual(probe.call_args.args[0][1:], ["snapshot"])
            engine.assert_not_called()
            pool.cleanup()

    def test_cleanup_removes_only_its_run_and_case(self):
        pool = smoke_condor.Pool(Path("fixture"), "fixture", Path("fixture/first"), smoke.Budget(time.monotonic()),
                                lambda _: None, lambda: None)
        jobs = smoke_condor.NativeJobs(pool, 4, f"{pool.folder}/4")
        with patch.object(pool, "in_submit", side_effect=("1.0 1\n", "removed", "", "")) as submit:
            jobs.cleanup()
        calls = [call.args for call in submit.call_args_list]
        self.assertEqual(calls[1], ("condor_rm", "-constraint", f"({pool.constraint}) && (ReleaseSmokeCase =?= 4)"))
        self.assertEqual(calls[-1], ("rm", "-rf", "--", f"{pool.folder}/4"))

    def test_native_inventory_demands_two_open_slots_and_a_closed_dev_slot(self):
        pool = smoke_condor.Pool(Path("fixture"), "fixture", Path("fixture/first"), smoke.Budget(time.monotonic()),
                                lambda _: None, lambda: None)
        hosts = {"mac": "execute", "node-b": pool.sidecar}
        local = "slot1@execute execute 1 True\n"
        native = local + "\n".join(f"slot{i}@{pool.sidecar} {pool.sidecar} 1 {enabled}"
                                   for i, enabled in ((1, "True"), (2, "True"), (3, "False")))
        self.assertTrue(pool.read_slots(native, hosts))
        self.assertEqual(pool.slots[("node-b", "long")], f"slot2@{pool.sidecar}")
        self.assertFalse(pool.read_slots(native.replace("False", "True"), hosts))
        self.assertFalse(pool.read_slots(native.rsplit("\n", 1)[0], hosts))


if __name__ == "__main__":
    unittest.main()

"""Serial coverage tests. On Linux also run the payload with fake commands."""
import ast
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import fcntl
from datetime import date, datetime, timezone
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.test_item07 import NOW, SOURCE, collector, probe, resources
import remote_ops as ops
from nodeb_login import ASKED, PASSED

SITE_WATCH = Path(__file__).resolve().parents[1] / "config/dual-host-example/resident/health/node_watch.json"


def config(home="/fixture", **fields):
    row = json.loads(SITE_WATCH.read_text())
    row.update(home=home, **fields)
    return ops.watch(row)


def utc(at):
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def install_register_readers(root):
    resident = SOURCE.parent
    paths = {
        "original_entrance.py": resident / "remote/eval-long/code/original_entrance.py",
        "trial_budget.py": resident / "shared/trial_budget.py",
        **{name: resident.parent / "dev-slot/site-eval" / name
           for name in ("lf_eval_light.py", "lf_fixed_cores.py")},
    }
    code, original = root / "eval-long/code", root / "commitments"
    code.mkdir(parents=True)
    original.mkdir()
    (original / ".admission.lock").touch()
    for name, source in paths.items():
        shutil.copyfile(source, code / name)
    return dict(eval_code=str(code), original_registrations=str(original))


@contextmanager
def fixture_registers():
    with patch.dict(sys.modules):
        for name in ("original_entrance", "trial_budget", "lf_eval_light", "lf_fixed_cores"):
            sys.modules.pop(name, None)
        yield


class ScanGuardTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.cfg = config(**install_register_readers(self.root))
        self.registrations = Path(self.cfg["original_registrations"])
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        contexts.enter_context(fixture_registers())
        contexts.enter_context(patch.object(probe.time, "time", return_value=NOW))

    def register(self, row):
        (self.registrations / "eval.json").write_text(json.dumps(row))

    def test_original_entrance_active_and_signed_six_minute_window(self):
        self.assertTrue(probe.daily_clear(self.cfg))
        self.register({"phase": "active", "reserved_gib": 1})
        self.assertFalse(probe.daily_clear(self.cfg))
        self.register({"phase": "signed", "signed_start": utc(NOW+300), "signed_end": utc(NOW+900), "cpus": [3]})
        self.assertFalse(probe.daily_clear(self.cfg))
        self.register({"phase": "signed", "signed_start": utc(NOW+361), "signed_end": utc(NOW+900), "cpus": [3]})
        self.assertTrue(probe.daily_clear(self.cfg))

    def test_original_entrance_allows_preparation_until_it_claims_cores(self):
        row = {"phase": "prep", "lanes": 0, "reserved_gib": 5, "lanes_detail": {
            "deploy": {"phase": "prep", "reserved_gib": 5},
            "short": {"phase": "done", "reserved_gib": 0},
            "long": {"phase": "done", "reserved_gib": 0},
        }}
        self.register(row)
        self.assertTrue(probe.daily_clear(self.cfg))
        row["lanes_detail"]["deploy"]["cpus"] = [3]
        self.register(row)
        self.assertFalse(probe.daily_clear(self.cfg))

    def test_unified_entrance_active_and_unread_register(self):
        ticket = self.root / "jobs/runs/fixture-eval"
        run = self.root / "nodeb-eval/runs/fixture-eval"
        ticket.mkdir(parents=True)
        run.mkdir(parents=True)
        (ticket / "lane").write_text("short")
        (run / "running").touch()
        (ticket / "spec.json").write_text(json.dumps({"resources": {"cpus": 1, "memory_mib": 1024}}))
        self.assertFalse(probe.daily_clear(self.cfg))
        (ticket / "spec.json").write_text("{")
        self.assertFalse(probe.daily_clear(self.cfg))

    def test_development_seat_counts_as_occupied(self):
        ledger = self.root / "lf-site/ledger"
        ledger.mkdir(parents=True)
        (ledger / "dev-occupancy.json").write_text(json.dumps({
            "schema": "agentinfra.lf-dev-occupancy/1", "generation": "resident-example-v1",
            "at": NOW, "revision": 1, "jobs": [{"run": "fixture-seat", "threads": [5, 7, 8, 10, 17, 19, 20, 22]}],
        }))
        self.assertFalse(probe.daily_clear(self.cfg))

    def test_original_closing_keeps_daily_guard_closed(self):
        self.assertTrue(probe.daily_clear(self.cfg))
        original_entrance = sys.modules["original_entrance"]
        cgroup = self.root / "cgroup"
        unit = cgroup / "user/job.service"
        unit.mkdir(parents=True)
        (unit / "memory.stat").write_text("anon 1024\nshmem 0\nkernel 0\nslab_reclaimable 0\n")
        (unit / "cgroup.events").write_text("populated 0\nfrozen 0\n")
        info = unit.stat()
        with patch.object(original_entrance, "CGROUPS", cgroup):
            self.register({"phase": "running", "lanes": 1, "reserved_gib": 10, "cpus": [3],
                           "control_group": "/user/job.service", "cgroup_dev": info.st_dev, "cgroup_inode": info.st_ino})
            self.assertFalse(probe.daily_clear(self.cfg))
            shutil.rmtree(unit)
            self.assertFalse(probe.daily_clear(self.cfg))
            unit.mkdir()
            self.assertFalse(probe.daily_clear(self.cfg))
        (self.registrations / "eval.json").unlink()
        self.assertTrue(probe.daily_clear(self.cfg))

    def test_original_unread_lock_and_missing_module_close_the_guard(self):
        with (self.registrations / ".admission.lock").open("rb+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertFalse(probe.daily_clear(self.cfg))
        job = self.registrations / "eval.json"
        job.write_text("{")
        self.assertFalse(probe.daily_clear(self.cfg))
        job.unlink()
        self.assertTrue(probe.daily_clear(self.cfg))
        (Path(self.cfg["eval_code"]) / "trial_budget.py").unlink()
        self.assertFalse(probe.daily_clear(self.cfg))

    def test_new_eval_job_halfway_stops_the_rest_and_keeps_results(self):
        frames = []

        def first(*_args, **_kwargs):
            self.register({"phase": "active", "reserved_gib": 1, "cpus": [3]})
            return "fixture-stats"

        with patch.object(probe, "docker", side_effect=first) as docker, patch.object(
                probe, "directory_size") as du:
            probe.daily(self.cfg, True, probe.time.monotonic()+30, frames.append)
        self.assertEqual(frames, [{"stats": "fixture-stats"}, {"busy": True}])
        docker.assert_called_once()
        du.assert_not_called()


class ResidentTest(unittest.TestCase):
    def test_fast_prefix_survives_remote_timeout_and_bad_slow_frame(self):
        row = dict(resources(), uptime=120, load=[1, 2, 3], paging=[7, 9])
        data = json.dumps(row).encode() + b"\n" + b'{"detail":{'
        request = dict(home="/fixture", containers={}, directories={}, detail=True)
        with patch.object(collector, "DESTINATION", "fixture.example"), patch.object(
                collector, "sign_in") as sign, patch.object(
                    collector, "call", side_effect=subprocess.TimeoutExpired("ssh", 25, output=data)) as run:
            found = collector.collect_remote(request)
        self.assertEqual(found, row)
        self.assertEqual(sign.call_count, 1)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][-3:], ["/usr/bin/python3", "-IBS", "-"])
        self.assertIn(b"NODEB_WATCH_REQUEST = ", run.call_args.args[2])
        metrics = collector.resource_metrics(found, NOW)
        self.assertEqual(metrics["nodeb_uptime_seconds"], 120)
        self.assertEqual(metrics['nodeb_load{minutes="15"}'], 3)
        self.assertEqual(metrics['nodeb_swap_pages_total{direction="out"}'], 9)

    def test_detail_per_field_history_and_expiry(self):
        cfg = config()
        raw = dict(docker=1, containers={"executor": 0}, processes=[9, 3456, 1],
                   dirs={"work": [0, None], "devslot": [1, 0]},
                   units={ops.UNITS[0]: 0, ops.UNITS[1]: 1})
        good = ops.remember_detail(raw, {}, cfg, NOW)
        bad = ops.remember_detail({"docker": 0}, good, cfg, NOW+300)
        metrics = ops.detail_metrics(good, cfg, NOW)
        self.assertEqual(metrics["nodeb_process_zombies"], 1)
        self.assertEqual(metrics['nodeb_container_up{role="executor"}'], 0)
        self.assertEqual(metrics['nodeb_directory_present{location="work"}'], 0)
        self.assertNotIn('nodeb_directory_owner_ok{location="work"}', metrics)
        self.assertEqual(metrics['nodeb_directory_owner_ok{location="devslot"}'], 0)
        partial = ops.detail_metrics(bad, cfg, NOW+300)
        self.assertEqual(partial["nodeb_docker_ok"], 0)
        self.assertNotIn('nodeb_container_up{role="executor"}', partial)
        self.assertNotIn(f'nodeb_service_up{{unit="{ops.UNITS[0]}"}}', partial)
        self.assertEqual(partial['nodeb_detail_seen_seconds{check="container:executor"}'], NOW)
        self.assertNotIn("nodeb_docker_ok", ops.detail_metrics(bad, cfg, NOW+700))
        self.assertEqual(ops.detail_metrics(good, config(containers={"executor": "replacement"}), NOW), {})

    def test_minute_never_requests_daily_and_starts_a_detached_process(self):
        when = int(datetime(2026, 12, 30, 9, tzinfo=timezone.utc).timestamp())
        cfg = config()
        with tempfile.TemporaryDirectory() as scratch, patch.object(collector, "watch_config", return_value=cfg):
            folder = Path(scratch).resolve()
            cache = folder / "resource.json"
            requests = []

            def one(request):
                requests.append(request)
                return dict(resources(), at=int(collector.time.time()), detail={"docker": 1})

            for seconds in (0, 15, 60, 300):
                with patch.object(collector.time, "time", return_value=when+seconds), patch.object(
                        collector, "collect_remote", side_effect=one):
                    self.assertIn("nodeb_cpu_percent", collector.resources(cache, when+seconds))
            self.assertEqual([r["detail"] for r in requests], [True, False, True])
            self.assertTrue(all(not any(k.startswith("daily") for k in r) for r in requests))
            with patch.object(collector.subprocess, "Popen") as spawn:
                collector.start_daily(folder, when-1, nodeb_ok=True)
                spawn.assert_not_called()
                collector.start_daily(folder, when, nodeb_ok=True)
            self.assertEqual(spawn.call_args.args[0][-1], "--nodeb-daily")
            self.assertTrue(spawn.call_args.kwargs["start_new_session"])
            self.assertTrue(spawn.call_args.kwargs["close_fds"])

    def test_daily_waits_for_a_successful_minute_sample_and_keeps_all_three_attempts(self):
        nine = int(datetime(2026, 12, 30, 9, tzinfo=timezone.utc).timestamp())
        eleven = nine + 7200
        with tempfile.TemporaryDirectory() as scratch:
            state = Path(scratch).resolve()
            folder = collector.daily_folder(state)
            page = folder / "nodeb-ops.html"
            page.write_text("yesterday")
            dated = ops.archive_path(folder, date(2026, 12, 30))
            login_path = state / "login.json"
            collector.store_json(login_path, {"wait_at": nine})
            with patch.object(collector, "watch_config", return_value=config()), patch.object(
                    collector, "private", return_value=state), patch.object(sys, "argv", ["resident_metrics.py"]), \
                    patch.object(collector, "renewal", return_value={}), patch.object(
                    collector, "inspection", return_value={}), patch.object(collector, "login", return_value={}), \
                    patch.object(collector, "call"), patch.object(collector.subprocess, "Popen") as spawn:
                for now, reachable in ((nine, True), (nine+600, False), (nine+1200, False), (eleven, False), (eleven+60, True)):
                    if now == eleven:
                        collector.store_json(login_path, {"ok_at": eleven})
                    with patch.object(collector.time, "time", return_value=now), patch.object(
                            collector, "resources", return_value={},
                            side_effect=None if reachable else OSError("fixture probe failed")):
                        collector.main()
                    self.assertEqual(spawn.call_count, int(now == eleven+60))
                    self.assertFalse((folder / "attempt.json").exists())
                    self.assertFalse(dated.exists())
                    self.assertEqual(page.read_text(), "yesterday")

            with patch.object(collector, "watch_config", return_value=config()), patch.object(
                    collector, "collect_daily", side_effect=OSError("fixture scan failed")) as scan:
                for attempt in range(1, 4):
                    with patch.object(collector.time, "time", return_value=eleven+60+(attempt-1)*600):
                        collector.run_daily(state)
                    self.assertEqual(collector.read(folder / "attempt.json")["tries"], attempt)
                    self.assertEqual(dated.exists(), attempt == 3)
                self.assertEqual(scan.call_count, 3)

    def test_daily_login_preflight_wait_keeps_retry_count_and_delays_next_probe(self):
        when = int(datetime(2026, 12, 30, 9, tzinfo=timezone.utc).timestamp())
        cfg = config()
        for prior in (0, 2):
            with self.subTest(prior=prior), tempfile.TemporaryDirectory() as scratch:
                state = Path(scratch).resolve()
                folder = collector.daily_folder(state)
                pending = folder / "attempt.json"
                if prior:
                    collector.store_json(pending, dict(date="2026-12-30", tries=prior,
                                                       again=when, fast={}, daily=ops.daily_values(None, cfg)))
                dated = ops.archive_path(folder, date(2026, 12, 30))
                with patch.object(collector, "watch_config", return_value=cfg), patch.object(
                        collector, "DESTINATION", "fixture.example"), patch.object(
                        collector, "dial", side_effect=collector.LoginWait()) as dial, patch.object(
                        collector, "probe_frames") as scan:
                    for seconds, calls in ((0, 1), (599, 1), (600, 2)):
                        with patch.object(collector.time, "time", return_value=when+seconds):
                            collector.run_daily(state)
                        progress = collector.read(pending)
                        self.assertEqual(progress["tries"], prior)
                        self.assertEqual(progress["again"], when + calls*600)
                        self.assertEqual(dial.call_count, calls)
                        self.assertFalse(dated.exists())
                    scan.assert_not_called()

    def test_daily_second_login_wait_without_a_frame_keeps_retry_count(self):
        when = int(datetime(2026, 12, 30, 9, tzinfo=timezone.utc).timestamp())
        output = (json.dumps(dict(resources(), at=when+600)) + "\n").encode()
        approval = ASKED + b"\n# https://approval.example/fixture\n"
        second_ssh = [subprocess.TimeoutExpired("ssh", 290, output=b"", stderr=approval),
                      subprocess.CalledProcessError(255, "ssh", output=output, stderr=approval)]
        with tempfile.TemporaryDirectory() as scratch, patch.object(collector, "watch_config", return_value=config()), patch.object(
                collector, "DESTINATION", "fixture.example"), patch.object(collector, "dial") as preflight, patch.object(
                collector.subprocess, "run", side_effect=second_ssh) as ssh, redirect_stderr(io.StringIO()) as stderr:
            state = Path(scratch).resolve()
            folder = collector.daily_folder(state)
            pending = folder / "attempt.json"
            with patch.object(collector.time, "time", return_value=when):
                collector.run_daily(state)
            progress = collector.read(pending)
            self.assertEqual((progress["tries"], progress["again"]), (0, when+600))
            self.assertNotIn("approval.example", pending.read_text())
            self.assertEqual(ssh.call_args.kwargs["stderr"], subprocess.PIPE)
            self.assertEqual(stderr.getvalue(), "")
            with patch.object(collector.time, "time", return_value=when+599):
                collector.run_daily(state)
            self.assertEqual(preflight.call_count, 1)
            with patch.object(collector.time, "time", return_value=when+600):
                collector.run_daily(state)
            progress = collector.read(pending)
            self.assertEqual(progress["tries"], 1)
            self.assertEqual(progress["fast"]["nodeb_sample_seconds"], when+600)
            self.assertEqual(preflight.call_count, 2)

    def test_second_login_approval_followed_by_success_is_not_a_wait(self):
        with patch.object(collector, "DESTINATION", "fixture.example"), patch.object(
                collector.subprocess, "run", side_effect=subprocess.TimeoutExpired(
                    "ssh", 5, output=b"", stderr=ASKED + b"\n" + PASSED + b"\n")):
            with self.assertRaises(ValueError):
                list(collector.probe_frames(collector.probe_args(), {"daily_seconds": 5}, 5))

    def test_quiet_window_now_in_five_minutes_and_invalid_never_start_scan(self):
        now = int(datetime(2026, 12, 30, 9, tzinfo=timezone.utc).timestamp())
        cases = (({"windows": [{"start": utc(now-10), "end": utc(now+60)}]}, True),
                 ({"windows": [{"start": utc(now+300), "end": utc(now+600)}]}, True),
                 ({"windows": [{"start": "broken", "end": utc(now+600)}]}, True),
                 ({"windows": [{"start": utc(now-600), "end": utc(now)}]}, False),
                 ({"windows": [{"start": utc(now+361), "end": utc(now+600)}]}, False))
        for quiet, blocked in cases:
            with self.subTest(quiet=quiet), tempfile.TemporaryDirectory() as scratch, patch.object(
                    collector, "watch_config", return_value=config()), patch.object(
                    collector, "collect_daily", side_effect=OSError("fixture scan failed")) as scan, patch.object(
                    collector.time, "time", return_value=now):
                state = Path(scratch).resolve()
                folder = collector.daily_folder(state)
                collector.store_json(folder / "quiet.json", quiet)
                collector.run_daily(state)
                pending = collector.read(folder / "attempt.json")
                self.assertEqual(scan.call_count, 0 if blocked else 1)
                self.assertEqual(pending["tries"], 0 if blocked else 1)
                self.assertEqual(pending["again"], now+600)

    def test_busy_reads_retained_without_using_attempt_and_cutoff_publishes_current_cache(self):
        end = int(datetime(2026, 12, 30, 21, tzinfo=timezone.utc).timestamp())
        cfg = config(directories={"eval": "~/eval", "archive": "/data/arc"})
        prior = collector.resource_metrics(dict(resources(), at=end-60), end-60)
        daily = ops.daily_values({"sizes": {"eval": {"bytes": 2**30, "partial": False}},
                                  "storage": "Images\t12GB\n"}, cfg)
        with tempfile.TemporaryDirectory() as scratch, patch.object(collector, "watch_config", return_value=cfg), patch.object(
                collector, "collect_daily", return_value=(prior, dict(daily, busy=True))) as collect:
            state = Path(scratch).resolve()
            folder = collector.daily_folder(state)
            pending_path = folder / "attempt.json"
            collector.store_json(pending_path, {"date": "2026-12-30", "tries": 2, "again": end-60, "fast": {},
                                                "daily": ops.daily_values(None, cfg)})
            dated = ops.archive_path(folder, date(2026, 12, 30))
            with patch.object(collector.time, "time", return_value=end-60):
                collector.run_daily(state)
            pending = collector.read(pending_path)
            self.assertEqual((pending["tries"], pending["again"]), (2, end+540))
            self.assertEqual(pending["daily"]["sizes"], daily["sizes"])
            self.assertFalse(dated.exists())
            collector.store_json(state / "resource.json", dict(resources(), at=end-1, cpu=77))
            collector.store_json(state / "nodeb-detail.json", ops.remember_detail({"processes": [42, 4096, 1]}, {}, cfg, end-1))
            collector.store_json(folder / "quiet.json", {"windows": [{"start": utc(end-1), "end": utc(end+900)}]})
            with patch.object(collector.subprocess, "Popen") as spawn:
                collector.start_daily(state, end-1, nodeb_ok=True)
                spawn.assert_not_called()
                collector.start_daily(state, end, nodeb_ok=False)
                spawn.assert_called_once()
            with patch.object(collector.time, "time", return_value=end):
                collector.run_daily(state)
                collector.run_daily(state)
            self.assertEqual(collect.call_count, 1)
            self.assertEqual(collector.read(pending_path)["tries"], 2)
            record = collector.read(dated)
            self.assertTrue(record["no_window"])
            self.assertEqual(record["fast"]["nodeb_cpu_percent"], 77)
            self.assertEqual(record["slow"]["nodeb_process_count"], 42)
            page = (folder / "nodeb-ops.html").read_text()
            for text in ("今天没有空档，没有扫", "1.00 GiB", "12GB", "77.00%"):
                self.assertIn(text, page)

    def test_three_daily_attempts_then_publish_partial_and_retain(self):
        when = int(datetime(2026, 12, 30, 9, tzinfo=timezone.utc).timestamp())
        cfg = config(directories={"eval": "~/eval", "archive": "/data/arc"})
        with tempfile.TemporaryDirectory() as scratch, patch.object(collector, "watch_config", return_value=cfg):
            folder = Path(scratch).resolve()
            archive = collector.daily_folder(folder)
            old_file = ops.archive_path(archive, date(2026, 9, 30))
            collector.store_json(old_file, {"schema": ops.DAILY_SCHEMA, "date": "2026-09-30"})
            keep_file = ops.archive_path(archive, date(2026, 10, 2))
            collector.store_json(keep_file, {"schema": ops.DAILY_SCHEMA, "date": "2026-10-02"})
            unrelated = ops.archive_path(archive, date(2026, 9, 1))
            unrelated.write_text('{"date":"2026-09-01"}')
            other = archive / "unrelated.json"
            other.write_text("keep")
            page = archive / "nodeb-ops.html"
            page.write_text("yesterday")
            fast = collector.resource_metrics(dict(resources(), at=when+600), when+600)
            partial = ops.daily_values({
                "stats": "agentinfra-node-b-devslot-ep\t2.1%\t32MiB / 1GiB\nexample-container\t0.20%\t4MiB / 1GiB\n",
                "storage": "Images\t1.2GB\nLocal Volumes\t123MB\n",
                "sizes": {"eval": {"bytes": 32*2**30, "partial": True}}}, cfg)
            dated = ops.archive_path(archive, date(2026, 12, 30))
            with patch.object(collector, "collect_daily", side_effect=[OSError(), (fast, partial), OSError()]) as fake:
                for seconds, count in ((0, 1), (599, 1), (600, 2), (1199, 2)):
                    with patch.object(collector.time, "time", return_value=when+seconds):
                        collector.run_daily(folder)
                    self.assertEqual(fake.call_count, count)
                    self.assertEqual(page.read_text(), "yesterday")
                    self.assertFalse(dated.exists())
                with patch.object(collector.time, "time", return_value=when+1200):
                    collector.run_daily(folder)
                    collector.run_daily(folder)
                self.assertEqual(fake.call_count, 3)
                self.assertEqual(fake.call_args.args[1]["sizes"], partial["sizes"])

            self.assertFalse(old_file.exists())
            for kept in (keep_file, other, unrelated):
                self.assertTrue(kept.exists())
            self.assertEqual(page.stat().st_mode & 0o777, 0o644)
            self.assertTrue(dated.is_file())
            for field in ("整机占用", "Docker 和容器", "关键位置", "2.1%", "32MiB / 1GiB",
                          "1.2GB", "123MB", "32.00 GiB", "没写用途", "未扫完",
                          "远端节点常驻 HTCondor 执行容器", "有子目录没权限读，实际更大"):
                self.assertIn(field, page.read_text())
            self.assertEqual(collector.read(dated)["daily"]["sizes"], partial["sizes"])

    def test_daily_lock_and_publication_retry_do_not_scan_again(self):
        when = int(datetime(2026, 12, 30, 9, tzinfo=timezone.utc).timestamp())
        cfg = config(directories={"eval": "~/eval"})
        fresh = ops.daily_values({"stats": "", "storage": "Images\t1GB\nLocal Volumes\t2MB",
                                  "sizes": {"eval": {"bytes": 10, "partial": False}}}, cfg)
        fast = collector.resource_metrics(dict(resources(), at=when), when)
        atomic = collector.atomic

        def fail_once(path, data, **kwargs):
            if path.name == "nodeb-ops.html":
                raise OSError("fixture publish failure")
            atomic(path, data, **kwargs)

        with tempfile.TemporaryDirectory() as scratch, patch.object(collector, "watch_config", return_value=cfg), patch.object(
                collector.time, "time", return_value=when), patch.object(collector, "collect_daily", return_value=(fast, fresh)) as scan:
            state = Path(scratch).resolve()
            folder = collector.daily_folder(state)
            with (folder / "scan.lock").open("wb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                collector.run_daily(state)
                scan.assert_not_called()
            with patch.object(collector, "atomic", side_effect=fail_once), self.assertRaises(OSError):
                collector.run_daily(state)
            self.assertFalse((folder / "nodeb-ops.html").exists())
            collector.run_daily(state)
            self.assertTrue((folder / "nodeb-ops.html").exists())
            self.assertEqual(scan.call_count, 1)

    def test_executor_watch_name_matches_the_cutover_registration(self):
        source = SOURCE.parents[1] / "dev-slot/site/nodeb_place.py"
        values = [ast.literal_eval(node.value) for node in ast.parse(source.read_text()).body
                  if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "NEW"
                                                         for target in node.targets)]
        self.assertEqual(values, [config()["containers"]["executor"]])

    def test_daily_ssh_timeout_keeps_complete_frames_and_does_not_touch_login_state(self):
        cfg = config()
        row = dict(resources(), at=NOW)
        data = (json.dumps(row) + "\n" + json.dumps({"daily": {"storage": "Images\t1GB\n"}})
                + "\n" + '{"daily":').encode()
        with patch.object(collector, "DESTINATION", "fixture.example"), patch.object(
                collector, "sign_in") as regular, patch.object(collector, "dial") as dial, patch.object(
                collector.time, "time", return_value=NOW), patch.object(
                collector.time, "monotonic", return_value=105), patch.object(
                collector, "call", side_effect=subprocess.TimeoutExpired("ssh", 295, output=data)) as run:
            fast, observed = collector.collect_daily(cfg, ops.daily_values(None, cfg), 400)
        self.assertEqual(fast["nodeb_sample_seconds"], NOW)
        self.assertEqual(observed["storage"], {"Images": "1GB"})
        self.assertEqual(run.call_args.args[1], 295)
        self.assertIn(b"'daily_seconds': 292", run.call_args.args[2])
        dial.assert_called_once()
        regular.assert_not_called()

    def test_daily_per_command_budgets(self):
        cfg = config(directories={"eval": "~/present", "archive": "/data/archive"})
        with patch.object(probe.time, "monotonic", side_effect=[0, 60, 120, 240]), patch.object(
                probe, "docker", return_value="") as dock, patch.object(
                probe, "directory_size") as du, patch.object(probe, "daily_clear", return_value=True) as clear:
            probe.daily(cfg, True, 300, lambda _: None)
        self.assertEqual([x.kwargs["seconds"] for x in dock.call_args_list], [60, 60])
        self.assertEqual([x.args[1] for x in du.call_args_list], [120, 60])
        self.assertEqual(clear.call_count, 5)

    def test_daily_london_clock_in_summer(self):
        at = datetime(2026, 6, 1, 8, tzinfo=timezone.utc).timestamp()
        self.assertIsNone(ops.day_due(at-1))
        self.assertEqual(ops.day_due(at), date(2026, 6, 1))


@unittest.skipUnless(sys.platform == "linux", "Linux payload fixtures")
class LinuxProbeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.cfg = config(str(self.home), containers={"executor": "fixture-executor"},
                          directories={"eval": "~/present"})
        (self.home / "present").mkdir()
        bin_dir = self.home / "agent-infra/tools/docker-rootless/bin"
        bin_dir.mkdir(parents=True)
        dkr = bin_dir / "docker"
        dkr.write_text("""#!/bin/sh
shift 4
printf '%s\\n' "$*" >> "$HOME/docker-calls"
case "$(cat "$HOME/mode")" in
  docker-down) exit 1 ;;
  docker-timeout) exec /usr/bin/sleep 10 ;;
  container-paused) printf 'fixture-executor\\tpaused\\n'; exit ;;
esac
case "$1 $2" in
  'ps --all') printf 'fixture-executor\\trunning\\n' ;;
  'stats --no-stream') printf 'fixture-executor\\t3.1%%\\t64MiB / 1GiB\\n' ;;
  'system df') printf 'Images\\t1GB\\nLocal Volumes\\t9MB\\n' ;;
  *) exit 3 ;;
esac
""")
        dkr.chmod(0o700)
        self.ctl = self.home / "systemctl"
        unit_rows = []
        for i, name in enumerate(ops.UNITS):
            unit_rows.append(f"""printf 'Id={name}\\nLoadState=loaded\\nActiveState=%s\\nSubState=%s\\n\\n' "$a{i}" "$s{i}" """)
        self.ctl.write_text("""#!/bin/sh
mode="$(cat "$FIXTURE_HOME/mode")"
if [ "$mode" = ctl-timeout ]; then exec /usr/bin/sleep 10; fi
a0=active; a1=active; a2=active
s0=running; s1=running; s2=running
if [ "$mode" = service-down ]; then a1=inactive; s1=dead; fi
""" + "\n".join(unit_rows) + "\n")
        self.ctl.chmod(0o700)

    def run_mode(self, mode):
        (self.home / "mode").write_text(mode)
        calls = self.home / "docker-calls"
        calls.write_text("")
        req = dict(self.cfg, detail=True)
        with patch.dict(os.environ, FIXTURE_HOME=str(self.home)), patch.object(probe, "SYSTEMCTL", str(self.ctl)), redirect_stdout(io.StringIO()) as text:
            probe.report(req)
        fast, detail = map(json.loads, text.getvalue().splitlines())
        self.assertEqual(calls.read_text().splitlines(), ["ps --all --format {{.Names}}\t{{.State}}"])
        self.assertGreater(fast["uptime"], 0)
        self.assertEqual(len(fast["load"]), 3)
        self.assertEqual(len(fast["paging"]), 2)
        self.assertGreater(detail["detail"]["processes"][0], 0)
        return detail["detail"]

    def test_five_minute_linux_paths(self):
        first = self.run_mode("okay")
        self.assertEqual(first["docker"], 1)
        self.assertEqual(first["containers"], {"executor": 1})
        self.assertEqual(first["dirs"], {"eval": [1, 1]})
        self.assertEqual(list(first["units"].values()), [1, 1, 1])
        self.assertEqual(list(self.run_mode("service-down")["units"].values()), [1, 0, 1])
        self.assertEqual(self.run_mode("container-paused")["containers"], {"executor": 0})
        for mode in ("docker-down", "docker-timeout"):
            row = self.run_mode(mode)
            self.assertEqual(row["docker"], 0)
            self.assertEqual(row["containers"], {"executor": None})
            self.assertEqual(list(row["units"].values()), [1, 1, 1])
        self.assertEqual(list(self.run_mode("ctl-timeout")["units"].values()), [None, None, None])
        (self.home / "present").rmdir()
        self.assertEqual(self.run_mode("okay")["dirs"], {"eval": [0, None]})

    def test_daily_linux_reads_once_and_sweeps_directory(self):
        (self.home / "mode").write_text("okay")
        (self.home / "present/payload").write_bytes(b"x" * 4096)
        denied = self.home / "present/denied"
        denied.mkdir()
        (denied / "payload").write_bytes(b"x" * 32768)
        denied.chmod(0)
        self.addCleanup(denied.chmod, 0o700)
        guard = install_register_readers(self.home)
        with redirect_stdout(io.StringIO()) as text, fixture_registers():
            probe.report(dict(self.cfg, detail=False, daily_seconds=30, **guard))
        fast, *frames = map(json.loads, text.getvalue().splitlines())
        self.assertGreater(fast["uptime"], 0)
        measured = ops.daily_values({k: v for f in frames for k, v in f["daily"].items()}, self.cfg)
        self.assertEqual(measured["containers"]["fixture-executor"], ["3.1%", "64MiB / 1GiB"])
        self.assertEqual(measured["storage"], {"Images": "1GB", "Local Volumes": "9MB"})
        self.assertGreaterEqual(measured["sizes"]["eval"]["bytes"], 4096)
        self.assertTrue(measured["sizes"]["eval"]["partial"])
        calls = (self.home / "docker-calls").read_text().splitlines()
        self.assertEqual([line.split()[:2] for line in calls], [["stats", "--no-stream"], ["system", "df"]])


if __name__ == "__main__":
    unittest.main()

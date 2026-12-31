"""Offline storage cleanup across two rendered job sites and fake native execution."""
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import resource
import shutil
import stat
import subprocess
import sys
import time
import unittest
import uuid
from unittest import mock

from integration import storage as clean, storage_schedule as schedule
from tests import lane_papers as papers
from tests.test_generic_jobs import Base


DUE = {"policy": "after_days", "days": 2, "starts_at": "terminal-and-last-write"}
FILE = "sub/result.json"
APPROVAL = {"item": 1001, "date": "2026-12-30", "policies": ["disposable", "after_days"]}


class PipeFrames(unittest.TestCase):
    def test_pipe_frames_respect_deadlines_above_the_select_limit(self):
        read, write = os.pipe()
        with os.fdopen(read, "rb") as source, os.fdopen(write, "wb") as sink:
            # Exercise the same round trip on systems with a smaller descriptor limit.
            soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
            if soft == resource.RLIM_INFINITY or soft >= 1026:
                source = os.fdopen(fcntl.fcntl(read, fcntl.F_DUPFD, 1024), "rb")
                self.addCleanup(source.close)
                sink = os.fdopen(fcntl.fcntl(write, fcntl.F_DUPFD, 1024), "wb")
                self.addCleanup(sink.close)
            frames = clean.generic.Frames(source)
            end = time.monotonic() + 5
            clean.generic.write_frame(sink, b'{"ok":true}\n', end)
            self.assertEqual(frames.read(end, 128), {"ok": True})
            with self.assertRaises(TimeoutError):
                frames.read(time.monotonic(), 128)
            with self.assertRaises(TimeoutError):
                clean.generic.write_frame(sink, b"x", time.monotonic())
            self.assertTrue(os.get_blocking(sink.fileno()))


class GenericStorage(Base):
    def setUp(self):
        super().setUp()
        self.live, self.occupied = [], []
        self.local_storage = self.mac / "storage"
        self.remote_storage = self.far / "storage"
        self.long_work = self.far.parents[1] / "agent-infra/work/long/stages"
        self.local_storage.mkdir(mode=0o700, exist_ok=True)
        self.reports = self.local_storage / "reports"
        self.reports.mkdir(mode=0o700, exist_ok=True)
        self.remote_storage.mkdir(mode=0o700, exist_ok=True)
        self.long_work.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.R.stage = lambda run: self.long_work / run / "case"
        self.config = dict(node="node-b", execute_enabled=True, roots=[str(self.long_work.parent.parent)],
                           auto_cleanup_approval=APPROVAL, generic_cleanup_approval=clean.generic.APPROVAL)
        self.put(self.remote_storage / "site.json", self.config)
        with mock.patch.dict(sys.modules, {"receive": self.R}), mock.patch.object(sys, "path", sys.path[:]):
            self.nodeb_jobs = clean.generic.RemoteJobs(self.far)
        self.patches = [mock.patch.object(clean, "BASE", self.remote_storage),
                        mock.patch.object(clean, "local_node", return_value="node-b"),
                        mock.patch.object(clean.socket, "gethostname", return_value="node-b"),
                        mock.patch.object(clean.generic, "RemoteJobs", return_value=self.nodeb_jobs),
                        mock.patch.object(schedule, "REPORTS", self.reports),
                        mock.patch.object(self.nodeb_jobs, "docker", side_effect=lambda *a: b"container" if self.live else b""),
                        mock.patch.object(self.nodeb_jobs.budget, "state", side_effect=lambda *a: dict(unread=None, used=self.occupied)),
                        mock.patch.object(self.nodeb_jobs.back, "alive", return_value={})]
        for patched in self.patches:
            patched.start()
            self.addCleanup(patched.stop)
        self.addCleanup(self.clear_storage)
        self.wall = time.time_ns()

    def clear_storage(self):
        # All of these paths are inside Base's synthetic homes.
        for folder in (self.local_storage, self.remote_storage, self.long_work):
            shutil.rmtree(folder)

    def submit(self, raw=None, lane="short"):
        raw = raw or (self.spec() if lane == "short" else self.long_spec())
        run = json.loads(raw)["run"]
        self.assertEqual(self.J.submit(raw)["state"], "waiting")
        job = self.J.Job(run)
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        if lane == "short":
            self.assertEqual(self.J.step(job)["state"], "running")
        return job

    def ended(self, job, *, finish_mac=True, lane="short", success=True):
        now = self.wall // 10**9 - 2
        site = self.nodeb_jobs.lanes[lane]
        control = site / "runs" / job.run
        root = Path(self.nodeb_jobs.root(job.run, lane))
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        for row in job.s["outputs"]:
            path = root / row["path"]
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(b"result\n")
        listed = self.J.S.collect(job.s, root)
        contract = self.nodeb_jobs.back.contract(site, job.run)
        native = "submit@submit#90.0#1" if lane == "short" else "submit@submit#91.0#1"
        common = dict(run=job.run, job=native, contract=contract)
        if lane == "short":
            self.put(control / "armed.json", dict(job=native, scope=common, starts_by=now - 15))
            self.put(control / "native-running.json", dict(job=native))
            listing = control / "stage/out/record/outputs.json"
            self.put(listing, dict(schema="agent-infra.outputs/1", run=job.run,
                                   spec_sha256=self.J.S.digest(job.raw), files=listed))
            self.put(control / "terminal.json", dict(common, schema="agentinfra.eval-terminal/1", slot=papers.SHORT_SLOT,
                     outcome="ok" if success else "failed", reason=None, finished_at=now, retention=job.s["retention"],
                     usage=dict(ended_ms=now * 1000, exit_code=0 if success else 1),
                     result=[dict(sha256=papers.digest(listing.read_bytes()))] if success else []))
            self.put(self.short / "runs" / job.run / "finished.json",
                     {"state": "verified" if success else "failed", "starts": 1, "job": native})
        else:
            common["generation"] = papers.GEN
            self.put(control / "bound.json", dict(run=job.run, job=native, binding_hash=contract))
            self.put(control / "closed.json", common)
            self.put(control / "owner.json", dict(common, starts=1, invocation_id=papers.UNIT))
            papers.ended(site, job.run, now, outcome="ok" if success else "failed")
            sha = papers.digest((control / "terminal.json").read_bytes())
            self.put(control / "process.json", dict(peak_disk_sample=10, rc=0))
            self.put(control / "usage.json", dict(ended_at=now, reason="complete"))
            self.put(control / "assessment.json", dict(common, returned=sha, assessment=dict(run=job.run, accepted=True,
                                                                                             files=listed, reason=None)))
            self.put(self.long / "runs" / job.run / "retired.json",
                     dict(technical_ok=success, result=dict(starts=1, job=native)))
            self.R.VERBS["accept"] = lambda q: self.R.state({**q, "lane": "long"})
        papers.receipt(site, job.run, now + 1)
        if finish_mac:
            self.assertEqual(self.J.give_back(job)["state"], "returned" if success else "failed")
        return root, control

    def mac_evidence(self, request, _deadline):
        try:
            with mock.patch.object(sys, "path", sys.path[:]):
                return self.J.storage_evidence(request)
        except self.J.ERRORS as exc:
            return dict(ok=False, reason=str(exc))

    def round(self, mac=True, *, days=0):
        attempt = uuid.uuid4().hex
        answer = self.mac_evidence if mac is True else mac or None
        # Advance wall time through the retention period. The monotonic cleanup budget stays real.
        with mock.patch.object(clean.time, "time_ns", return_value=self.wall + (days * 86400 + 10) * 10**9):
            summary = clean.automatic_cleanup(clean.site_config(), mac=answer, attempt=attempt)
        receipt = (self.remote_storage / summary["receipt"]) if summary.get("receipt") else None
        items = json.loads((receipt / "receipt.json").read_bytes()) if receipt else {}
        return summary, items

    def assert_kept(self, receipt, word, *, path=None):
        rows = receipt["items"] + receipt["issues"]
        reasons = [row.get("reason", "") for row in rows if path is None or row.get("path") == path]
        self.assertTrue(any(word in why for why in reasons), (word, reasons))

    def test_submit_return_expire_clean_then_status_fetch_and_retention(self):
        job = self.submit(self.spec(retention=DUE))
        root, control = self.ended(job)
        source_record = control / "stage/out/record/outputs.json"
        files = [root / FILE, source_record, control / "terminal.json", control / "returned.json",
                 self.far / "jobs/runs" / job.run / "spec.json", job.path / "receipt.json"]
        preserved = {name: name.read_bytes() for name in files}
        summary, receipt = self.round(days=1)
        self.assert_kept(receipt, "保留期未满", path=FILE)
        self.assertEqual(summary["counts"]["removed"], 0)
        summary, _ = self.round(days=3)
        self.assertTrue(summary["ok"], summary)
        schedule.record_cleanups(summary)
        self.assertFalse((root / FILE).exists())
        self.assertEqual({name: name.read_bytes() for name in files[1:]}, {name: preserved[name] for name in files[1:]})
        for verb in ("status", "fetch", "retention"):
            result = subprocess.run(["/usr/bin/python3", "-IBS", str(self.mac / "jobs/code/job.py"), verb, job.run],
                                    env={**os.environ, "HOME": str(self.mac.parents[1])}, capture_output=True, check=True)
            answer = json.loads(result.stdout)
            cleaned = answer["nodeb_cleanup"]
            self.assertEqual((cleaned["state"], cleaned["count"], cleaned["size_bytes"]), ("removed", 1, len(preserved[root / FILE])))
            self.assertEqual(cleaned["files"][0]["path"], FILE)
            self.assertGreater(dt.datetime.fromisoformat(cleaned["utc"]).year, 2025)
        self.assertEqual((job.path / "returned/files" / FILE).read_bytes(), preserved[root / FILE])

    def test_long_path_comes_from_work_and_old_registry_cannot_overlap(self):
        job = self.submit(self.long_spec(), "long")
        root, control = self.ended(job, lane="long")
        record = {name: (control / name).read_bytes() for name in ("terminal.json", "usage.json", "process.json", "assessment.json", "returned.json")}
        old = dict(node="node-b", project="old", job_id=job.run, root=str(root.parent))
        self.put(self.remote_storage / "registry.json", {"version": 1, "jobs": [old]})
        self.assertTrue(root.is_relative_to(self.long_work))
        summary, receipt = self.round()
        self.assert_kept(receipt, "与通用作业范围重叠")
        self.assertEqual(summary["counts"]["removed"], 1, receipt)
        self.assertEqual(summary["job_cleanups"][0]["lane"], "long")
        self.assertEqual({name: (control / name).read_bytes() for name in record}, record)
        self.assertFalse((root / FILE).exists())

    def test_no_mark_disallowed_and_unconfirmed_milestone(self):
        job = self.submit()
        root, _ = self.ended(job)
        for rule, why in ((b'{"policy":"protect"}', "明确保护"),
                          (b'{"policy":"on_pressure"}', "通用作业未批准"),
                          (b'{"policy":"after_days","days":1,"starts_at":"business-accepted"}', "业务验收时刻")):
            with self.subTest(rule=rule):
                self.J.retention(job, rule)
                _, receipt = self.round(days=3)
                self.assert_kept(receipt, why)
                self.assertTrue((root / FILE).exists())
        spec_path = self.far / "jobs/runs" / job.run / "spec.json"
        unmarked = json.loads(job.raw)
        del unmarked["retention"]
        self.put(spec_path, unmarked)
        _, receipt = self.round()
        self.assert_kept(receipt, "没有保留标注")
        self.assertTrue((root / FILE).exists())

    def test_mac_and_nodeb_terminal_and_delivery_evidence(self):
        job = self.submit()
        root, control = self.ended(job, finish_mac=False)
        _, receipt = self.round()
        self.assert_kept(receipt, "尚未结束或仍在取回")
        self.assertTrue((root / FILE).exists())
        self.assertEqual(self.J.give_back(job)["state"], "returned")
        returned = job.path / "returned/files" / FILE
        returned.unlink()
        _, receipt = self.round()
        self.assert_kept(receipt, "Mac 上的产物缺失")
        self.put(returned, b"wrong!\n")
        _, receipt = self.round()
        self.assert_kept(receipt, "摘要不符")
        self.put(returned, b"result\n")
        self.put(root / FILE, b"wrong!\n")
        _, receipt = self.round()
        self.assert_kept(receipt, "摘要不符", path=FILE)
        (control / "terminal.json").unlink()
        _, receipt = self.round()
        self.assert_kept(receipt, "没有终态")
        self.assertTrue((root / FILE).exists())

    def test_site_only_file_and_all_unlisted_files_and_links(self):
        paths = (FILE, "only-here.bin", "record/terminal.json", "job.log", "soft.bin", "hard.bin", "open.bin")
        job = self.submit(self.spec(outputs=[dict(path=path, required=True, max_bytes=1000, **{"return": path == FILE}) for path in paths]))
        root, _ = self.ended(job)
        self.put(root / "left-out.bin", b"unlisted")
        soft = root / "soft.bin"
        soft.unlink()
        soft.symlink_to(root / FILE)
        os.link(root / "hard.bin", root / "second-link.bin")
        with (root / "open.bin").open("rb"):
            summary, receipt = self.round()
        for name, reason in (("record/terminal.json", "运行记录受保护"), ("job.log", "运行记录受保护"),
                             ("soft.bin", "链接"), ("hard.bin", "链接"),
                             ("left-out.bin", "没有列在提交件"), ("open.bin", "在用或无法核实占用")):
            self.assert_kept(receipt, reason, path=name)
        self.assertEqual({r["path"] for r in summary["job_cleanups"]}, {FILE, "only-here.bin"}, receipt)
        self.assertFalse((job.path / "returned/files/only-here.bin").exists())
        self.assertTrue(soft.is_symlink())
        self.assertEqual((root / "left-out.bin").read_bytes(), b"unlisted")

    def test_other_lanes_and_old_tickets_are_kept(self):
        job = self.submit()
        self.ended(job)
        legacy = (self.far / "nodeb-eval/runs/older-score-0001/stage/out/job/result.bin",
                  self.long_work / "infra-long-probe/case/out/result.bin")
        for path in legacy:
            self.put(path, b"old")
        summary, receipt = self.round()
        self.assert_kept(receipt, "没有统一入口提交件")
        self.assertEqual(summary["counts"]["removed"], 1, receipt)
        self.assertEqual([path.read_bytes() for path in legacy], [b"old", b"old"])

    def test_existing_occupancy_or_container_blocks_cleanup(self):
        job = self.submit()
        root, _ = self.ended(job)
        self.occupied.append(dict(run=job.run))
        _, receipt = self.round()
        self.assert_kept(receipt, "占用账")
        self.occupied.clear()
        self.live.append(True)
        _, receipt = self.round()
        self.assert_kept(receipt, "仍有本作业的容器或进程")
        self.assertTrue((root / FILE).exists())

    def test_mac_unavailable_and_later_protect_win(self):
        job = self.submit()
        root, _ = self.ended(job)
        _, receipt = self.round(mac=False)
        self.assert_kept(receipt, "无法从 Mac 当场读取最新保留条件")

        calls = 0

        def mac(request, deadline):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.J.retention(job, b'{"policy":"protect"}')
            return self.mac_evidence(request, deadline)

        summary, receipt = self.round(mac)
        self.assertEqual(summary["job_cleanups"], [], receipt)
        self.assert_kept(receipt, "明确保护")
        self.assertTrue((root / FILE).exists())

    def test_interruption_preserves_isolated_item_and_blocks_next_round(self):
        outputs = [dict(path=name, required=True, max_bytes=1000, **{"return": False}) for name in ("a.bin", "b.bin")]
        job = self.submit(self.spec(outputs=outputs))
        root, _ = self.ended(job)
        rename = os.rename

        def interrupt(name, *args, **kwargs):
            rename(name, *args, **kwargs)
            if name == "b.bin":
                raise KeyboardInterrupt

        with mock.patch.object(os, "rename", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.round()
        receipt, = self.remote_storage.glob("auto-receipt-*")
        self.assertFalse((root / "a.bin").exists())
        self.assertFalse((root / "b.bin").exists())
        self.assertEqual((receipt / "1").read_bytes(), b"result\n")
        self.assertFalse((receipt / "receipt.json").exists())
        self.assertEqual(self.round()[0]["blocked_receipt"], receipt.name)
        recovered = clean.automatic_result(receipt.name.removeprefix(clean.AUTO_RECEIPT))
        self.assertFalse(recovered["ok"])
        self.assertEqual([row["path"] for row in recovered["job_cleanups"]], ["a.bin"])

    def test_latest_protect_after_first_removal_keeps_the_second_in_place(self):
        outputs = [dict(path=name, required=True, max_bytes=1000, **{"return": False}) for name in ("a.bin", "b.bin")]
        job = self.submit(self.spec(outputs=outputs))
        root, _ = self.ended(job)

        def mac(request, deadline):
            if request["permit"] and not (root / "a.bin").exists():
                self.assertTrue((root / "b.bin").exists())
                with mock.patch.object(self.J.time, "sleep"):
                    self.J.retention(job, b'{"policy":"protect"}')
            return self.mac_evidence(request, deadline)

        summary, receipt = self.round(mac)
        self.assertTrue(summary["ok"], receipt)
        self.assertEqual(summary["counts"]["removed"], 1)
        self.assertEqual(summary["counts"]["kept"], 1)
        self.assert_kept(receipt, "明确保护", path="b.bin")
        self.assertTrue((root / "b.bin").exists())
        self.assertFalse((self.remote_storage / summary["receipt"] / "1").exists())
        self.assertTrue(self.round()[0]["ok"])

    def test_mac_retention_lock_busy_keeps_file_in_place(self):
        job = self.submit()
        root, _ = self.ended(job)
        held = self.J.retention_lock(job.run)
        try:
            summary, receipt = self.round()
        finally:
            os.close(held)
        self.assertTrue(summary["ok"], receipt)
        self.assertEqual(summary["counts"]["kept"], 1)
        self.assert_kept(receipt, "正在修改保留条件", path=FILE)
        self.assertTrue((root / FILE).exists())
        self.assertFalse((self.remote_storage / summary["receipt"] / "0").exists())
        self.assertEqual(self.round()[0]["counts"]["removed"], 1)

    def test_expired_permit_puts_the_same_file_back(self):
        job = self.submit()
        root, _ = self.ended(job)
        path = root / FILE
        path.chmod(0o640)
        original = path.stat()
        idle = clean.idle
        clock = 0

        def expire(path, fd, deadline=None):
            nonlocal clock
            if Path(path).parent.name.startswith(clean.AUTO_RECEIPT):
                clock = clean.generic.PERMIT_SECONDS
            return idle(path, fd, deadline)

        with mock.patch.object(clean, "idle", side_effect=expire), mock.patch.object(clean.generic, "lease_clock", side_effect=lambda: clock):
            summary, receipt = self.round()
        self.assertTrue(summary["ok"], receipt)
        self.assertEqual(summary["counts"]["kept"], 1)
        self.assert_kept(receipt, "许可已过期，已放回原处", path=FILE)
        self.assertTrue(os.path.samestat(original, path.stat()))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        self.assertEqual(path.read_bytes(), b"result\n")
        self.assertFalse((self.remote_storage / summary["receipt"] / "0").exists())
        self.assertEqual(self.round()[0]["counts"]["removed"], 1)

    def test_new_name_after_isolation_stops_without_overwriting(self):
        job = self.submit()
        root, _ = self.ended(job)
        idle = clean.idle

        def replace(path, fd, deadline=None):
            if Path(path).parent.name.startswith(clean.AUTO_RECEIPT):
                (root / FILE).write_bytes(b"new file\n")
            return idle(path, fd, deadline)

        with mock.patch.object(clean, "idle", side_effect=replace):
            summary, receipt = self.round()
        self.assertFalse(summary["ok"], receipt)
        self.assertEqual(receipt["items"][0]["result"], "preserved-in-receipt")
        self.assert_kept(receipt, "原处已有同名文件", path=FILE)
        self.assertEqual((root / FILE).read_bytes(), b"new file\n")
        self.assertEqual((self.remote_storage / summary["receipt"] / "0").read_bytes(), b"result\n")
        self.assertEqual(self.round()[0]["blocked_receipt"], summary["receipt"])

    def test_open_after_isolation_puts_file_back(self):
        job = self.submit()
        root, _ = self.ended(job)
        idle = clean.idle

        def busy(path, fd, deadline=None):
            if Path(path).parent.name.startswith(clean.AUTO_RECEIPT):
                kept_open = Path(path).open("rb")
                self.addCleanup(kept_open.close)
            return idle(path, fd, deadline)

        with mock.patch.object(clean, "idle", side_effect=busy):
            summary, receipt = self.round()
        self.assertTrue(summary["ok"], receipt)
        self.assertEqual(summary["counts"]["kept"], 1)
        self.assert_kept(receipt, "隔离后占用未核，已放回原处", path=FILE)
        self.assertEqual((root / FILE).read_bytes(), b"result\n")
        self.assertFalse((self.remote_storage / summary["receipt"] / "0").exists())

    def test_lost_isolated_name_leaves_an_unfinished_receipt(self):
        outputs = [dict(path=name, required=True, max_bytes=1000, **{"return": False}) for name in ("a.bin", "b.bin")]
        job = self.submit(self.spec(outputs=outputs))
        self.ended(job)
        idle = clean.idle
        elsewhere = self.remote_storage / "saved-by-another-process"

        def moved_away(path, fd, deadline=None):
            if Path(path).parent.name.startswith(clean.AUTO_RECEIPT) and Path(path).name == "1":
                os.rename(path, elsewhere)
                return False
            return idle(path, fd, deadline)

        with mock.patch.object(clean, "idle", side_effect=moved_away):
            summary = clean.automatic_cleanup(clean.site_config(), mac=self.mac_evidence, attempt=uuid.uuid4().hex)
        self.assertFalse(summary["ok"], summary)
        self.assertIn("放回失败", summary["error"])
        self.assertEqual([row["path"] for row in summary["job_cleanups"]], ["a.bin"])
        self.assertEqual(elsewhere.read_bytes(), b"result\n")
        self.assertEqual(self.round()[0]["blocked_receipt"], summary["receipt"])

    def test_old_mac_reply_without_a_long_enough_guard_stays_in_place(self):
        job = self.submit()
        root, _ = self.ended(job)

        def old_mac(request, deadline):
            reply = self.mac_evidence(request, deadline)
            reply.pop("guard_seconds", None)
            return reply

        summary, receipt = self.round(old_mac)
        self.assertTrue(summary["ok"], receipt)
        self.assert_kept(receipt, "护栏未核", path=FILE)
        self.assertTrue((root / FILE).exists())

    def test_mac_skips_old_scope_without_job_approval_and_switch_stops_cleanup(self):
        job = self.submit()
        root, _ = self.ended(job)
        self.config.pop(clean.generic.APPROVAL_KEY)
        self.put(self.remote_storage / "site.json", self.config)
        _, receipt = self.round()
        self.assert_kept(receipt, "通用作业批准缺失")
        self.config.update(execute_enabled=False, generic_cleanup_approval=clean.generic.APPROVAL)
        self.put(self.remote_storage / "site.json", self.config)
        with self.assertRaisesRegex(ValueError, "执行关闭"):
            self.round()
        self.assertTrue((root / FILE).exists())

    def test_lost_ssh_answer_recovers_from_the_existing_receipt(self):
        job = self.submit()
        root, _ = self.ended(job)
        state = self.reports / "node-b-state.json"
        run = dict(day="2026-12-30", ok=True)

        def query(config, node, trigger, **options):
            if trigger == "auto-clean":
                outcome = clean.automatic_cleanup(clean.site_config(), mac=self.mac_evidence, attempt=options["attempt"])
                self.assertEqual(outcome["counts"]["removed"], 1, outcome)
                raise subprocess.TimeoutExpired("fake-ssh", 180)
            self.assertEqual(trigger, "auto-result")
            return clean.automatic_result(options["attempt"])

        with mock.patch.object(schedule, "query", side_effect=query):
            schedule.run_cleanup({"peer_node": "node-b"}, state, run, jobs=True)
            self.assertFalse((root / FILE).exists())
            self.assertTrue(run["cleanup"]["sync_pending"])
            self.assertNotIn("nodeb_cleanup", job.view())
            schedule.recover_cleanup({"peer_node": "node-b"}, state, run)
        self.assertFalse(run["cleanup"]["sync_pending"])
        self.assertEqual(job.view()["nodeb_cleanup"]["count"], 1)

    def test_stdio_exchange_and_local_job_guard_in_the_installed_layout(self):
        job = self.submit()
        self.ended(job)
        repo = Path(__file__).resolve().parents[1]
        for name in ("__init__.py", "contracts/__init__.py", "contracts/retention.py",
                     "storage.py", "storage_inventory.py", "storage_jobs.py"):
            target = self.local_storage / "integration" / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(repo / "integration" / name, target)
        request = dict(run=job.run, lane="short", spec_sha256=self.J.S.digest(job.raw), job=job.state()["job"],
                       paths=[FILE], permit=True)
        child = "\n".join(("import json, sys, time", "from integration import storage",
                           "reply = storage.stdio_mac()(json.loads(sys.argv[1]), time.monotonic() + 15)", "print(json.dumps(reply))"))
        with mock.patch.object(schedule, "BASE", self.local_storage), mock.patch.dict(os.environ, {"HOME": str(self.mac.parents[1])}):
            code, reply = schedule.over_ssh([sys.executable, "-B", "-c", child, json.dumps(request)])
        self.assertEqual(code, 0)
        self.assertTrue(reply["lease"], reply)
        self.assertEqual(reply["guard_seconds"], 20)
        self.assertEqual(clean.generic.PERMIT_SECONDS, 15)
        self.assertGreater(reply["guard_seconds"], clean.generic.PERMIT_SECONDS)
        self.assertEqual(reply["verified"][FILE]["bytes"], len(b"result\n"))
        with mock.patch.object(self.J.time, "sleep") as wait:
            answer = self.J.retention(job, b'{"policy":"protect"}')
        self.assertIn("个别文件可能刚清掉", answer["notice"])
        self.assertIn("nodeb_cleanup", answer["notice"])
        wait.assert_called_once()
        self.assertGreater(wait.call_args.args[0], 0)

"""Run with tests/storage-sandbox.sh. All fixture data and test keys live under its private root."""
import datetime as dt
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from integration import storage as engine, storage_inventory, storage_schedule as schedule
import importlib.util

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("launch", REPO / "runtime/storage/launch.py")
launch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launch)
REMOTE_SITE = json.loads((REPO / "config/dual-host-example/storage/node-b.json").read_bytes())
APPROVAL = REMOTE_SITE[engine.AUTO_APPROVAL]


def dump(path, doc):
    path.write_bytes(engine.canonical(doc))


def utc(days=0):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()


def old(path, days):
    t = time.time() - days * 86400
    os.utime(path, (t, t))


class Storage(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.scope = self.base / "outputs"
        self.root = self.scope / "job"
        self.root.mkdir(parents=True, mode=0o700)
        self.config = dict(node="Mac", roots=[str(self.scope)], execute_enabled=False, used_percent=100)
        self.identity = dict(node="Mac", project="demo", job_id="run", root=str(self.root))
        self.manifest = dict(self.identity, version=1, items=[])
        self.job = dict(self.identity, in_use=False, dependencies=[], fetched=True, root_verified=True,
                        complete=True, state="completed", terminal_utc=utc(3), worker="worker", files=[])
        self.book = dict(version=1, projects={}, jobs=[self.job])
        self.patches = [patch.object(engine, "BASE", self.base),
                        patch.object(schedule, "REPORTS", self.base / "reports")]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def add(self, name="temp.bin", policy="disposable", **extra):
        path = self.root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(b"a" * 8192)
        if policy:
            self.manifest["items"].append(dict(path=name, policy=policy, **extra))
        self.job["files"].append(dict(path=name, kind="temporary", in_use=False, referenced=False,
                                      anchored=False, dependencies=[], other_retention_cleared=True))
        return path

    def save(self):
        dump(self.base / "site.json", self.config)
        dump(self.base / "registry.json", self.book)
        dump(self.root / "retention.json", self.manifest)

    def plan(self):
        self.save()
        return engine.preview(engine.site_config())

    def candidates(self):
        return {r["path"] for r in self.plan()["report"]["items"] if r["decision"] == "candidate"}

    def approve(self, plan):
        # Test-only signer. The live system neither generates nor installs an owner key.
        key = self.base / "test-key"
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                       check=True)
        (self.base / "owner.allowed_signers").write_text("owner " + key.with_suffix(".pub").read_text())
        message = self.base / plan["digest"][7:]
        message.write_text(plan["digest"] + "\n")
        subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", key, "-n", "agent-infra-storage",
                        message], capture_output=True, check=True)
        self.config["execute_enabled"] = True
        dump(self.base / "site.json", self.config)

    def run_plan(self, plan):
        return engine.execute(engine.site_config(), plan, plan["digest"])["items"]

    def use_nodeb(self):
        self.config.update(node="NODEB", execute_enabled=True, auto_cleanup_approval=APPROVAL)
        self.job["node"] = self.manifest["node"] = "NODEB"
        for mocked in (patch.object(engine, "local_node", return_value="NODEB"),
                       patch.object(engine.socket, "gethostname", return_value="nodeb.example")):
            mocked.start()
            self.addCleanup(mocked.stop)

    def clean(self):
        return engine.automatic_cleanup(engine.site_config())

    def cleanup_items(self, summary):
        receipt = json.loads((self.base / summary["receipt"] / "receipt.json").read_bytes())
        self.assertEqual(receipt["summary"], summary)
        return {row["path"]: row for row in receipt["items"]}

    def test_auto_clean_only_two_approved_policies(self):
        self.use_nodeb()
        gone = self.add("disposable")
        due = self.add("due", "after_days", days=1)
        recent = self.add("recent", "after_days", days=1)
        pressured = self.add("pressure", "on_pressure")
        self.config["free_min_bytes"] = 2**62
        protected = self.add("protected", "protect")
        unmarked = self.add("unmarked", None)
        conflict = self.add("conflict")
        self.manifest["items"].append(dict(path=conflict.name, policy="protect"))
        dependent = self.add("dependent")
        self.job["files"][-1]["dependencies"] = ["downstream"]
        busy = self.add("busy")
        hard = self.add("hard")
        os.link(hard, self.root / "hard-alias")
        soft = self.add("soft")
        soft.unlink()
        outside = self.base / "outside"
        outside.write_bytes(b"outside")
        soft.symlink_to(outside)
        foreign = self.add("foreign")
        foreign_stat = foreign.stat()
        now = time.time_ns() // 10**9 * 10**9 + 10**9
        os.utime(due, ns=(now - engine.DAY, now - engine.DAY))
        second_late = now - engine.DAY + 10**9
        os.utime(recent, ns=(second_late, second_late))
        owned = engine.owned

        def owner(s):
            if os.path.samestat(s, foreign_stat):
                fields = list(s)
                fields[4] = os.getuid() + 1
                s = os.stat_result(fields)
            return owned(s)

        self.save()
        with busy.open("rb"), patch.object(engine, "owned", side_effect=owner), \
                patch.object(engine.time, "time_ns", return_value=now):
            summary = self.clean()
        self.assertTrue(summary["ok"], summary)
        items = self.cleanup_items(summary)
        self.assertEqual({k for k, r in items.items() if r["result"] == "removed"}, {gone.name, due.name})
        self.assertFalse(gone.exists() or due.exists())
        for path in (recent, pressured, protected, unmarked, conflict, dependent, busy, hard, soft, outside, foreign):
            self.assertTrue(path.exists(), path)
        self.assertIn("保留期未满", items[recent.name]["reason"])
        self.assertIn("未批准", items[pressured.name]["reason"])
        self.assertIn("在用", items[busy.name]["reason"])
        self.assertEqual(items[due.name]["size_bytes"], 8192)
        self.assertIn("actual_bytes", items[due.name])

    def test_auto_rejects_unauthorized_sites_and_outside_root(self):
        target = self.add()
        self.save()
        with self.assertRaisesRegex(ValueError, "NODEB 本机"):
            self.clean()
        self.use_nodeb()
        for approval in (None, {}, dict(APPROVAL, policies=["disposable"]),
                         dict(APPROVAL, policies=[*APPROVAL["policies"], "on_pressure"]),
                         dict(APPROVAL, policies=["disposable", "protect"]),
                         dict(APPROVAL, policies=["disposable", "disposable"]),
                         dict(APPROVAL, date="2026-12-29"), dict(APPROVAL, extra=True)):
            with self.subTest(approval=approval):
                self.config.pop(engine.AUTO_APPROVAL, None)
                if approval is not None:
                    self.config[engine.AUTO_APPROVAL] = approval
                self.save()
                with self.assertRaisesRegex(ValueError, "批准不符"):
                    self.clean()
        self.config[engine.AUTO_APPROVAL] = APPROVAL
        self.config["execute_enabled"] = False
        self.save()
        with self.assertRaisesRegex(ValueError, "执行关闭"):
            self.clean()
        self.config["execute_enabled"] = True
        self.save()
        with patch.object(engine.socket, "gethostname", return_value="another-linux"), \
                self.assertRaisesRegex(ValueError, "NODEB 本机"):
            self.clean()
        self.assertFalse(list(self.base.glob("auto-receipt-*")))
        self.job["root"] = str(self.base)
        self.save()
        result = self.clean()
        self.assertFalse(result["ok"], result)
        self.assertIn("越界", result["error"])
        self.assertTrue(target.exists())
        self.assertEqual(self.cleanup_items(result), {})

    def test_auto_interrupt_preserves_staged_item_and_blocks_next_run(self):
        self.use_nodeb()
        selected = self.add("a-first")
        later = self.add("b-later")
        self.save()
        rename = os.rename

        def interrupt(*args, **kwargs):
            rename(*args, **kwargs)
            raise KeyboardInterrupt

        with patch.object(os, "rename", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.clean()
        receipt, = self.base.glob("auto-receipt-*")
        self.assertFalse(selected.exists())
        self.assertEqual((receipt / "0").read_bytes(), b"a" * 8192)
        self.assertFalse((receipt / "receipt.json").exists())
        result = self.clean()
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["blocked_receipt"], receipt.name)
        self.assertTrue((receipt / "0").exists() and later.exists())

    def test_auto_disable_after_staging_preserves_the_file(self):
        self.use_nodeb()
        target = self.add()
        self.save()
        idle = engine.idle

        def disable(path, fd, deadline=None):
            if Path(path).parent.name.startswith(engine.AUTO_RECEIPT):
                self.config["execute_enabled"] = False
                self.save()
            return idle(path, fd, deadline)

        with patch.object(engine, "idle", side_effect=disable):
            summary = self.clean()
        self.assertFalse(summary["ok"], summary)
        item = self.cleanup_items(summary)[target.name]
        self.assertEqual(item["result"], "preserved-in-receipt")
        self.assertIn("执行开关或登记变更", item["reason"])
        self.assertEqual((self.base / summary["receipt"] / item["key"]).read_bytes(), b"a" * 8192)

    def test_auto_cleanup_lock(self):
        self.use_nodeb()
        target = self.add()
        self.save()
        running, release = threading.Event(), threading.Event()
        preview = engine.preview

        def hold(*args, **kwargs):
            running.set()
            self.assertTrue(release.wait(10))
            return preview(*args, **kwargs)

        with patch.object(engine, "preview", side_effect=hold), ThreadPoolExecutor() as pool:
            first = pool.submit(self.clean)
            try:
                self.assertTrue(running.wait(10))
                second = self.clean()
                self.assertFalse(second["ok"], second)
                self.assertIn("已有回收", second["error"])
                self.assertEqual(len(list(self.base.glob("auto-receipt-*"))), 1)
            finally:
                release.set()
            self.assertTrue(first.result(timeout=10)["ok"])
        self.assertFalse(target.exists())

    def test_auto_count_byte_and_time_limits(self):
        self.use_nodeb()
        big = self.add("big")
        big.write_bytes(b"x" * 32768)
        small = self.add("small")
        next_up = self.add("next")
        next_up.write_bytes(b"x" * 4096)
        self.save()
        weight = max(small.stat().st_size, small.stat().st_blocks * 512)
        with patch.multiple(engine, AUTO_ITEMS=1, AUTO_BYTES=weight):
            result = self.clean()
        self.assertTrue(result["ok"], result)
        items = self.cleanup_items(result)
        self.assertIn("字节上限", items[big.name]["reason"])
        self.assertIn("件数上限", items[next_up.name]["reason"])
        self.assertFalse(small.exists())
        self.assertTrue(big.exists() and next_up.exists())

        clock, reclaim = [0], engine.reclaim

        def spend(*args):
            outcome = reclaim(*args)
            clock[0] = engine.AUTO_SECONDS
            return outcome

        with patch.object(engine.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(engine, "reclaim", side_effect=spend) as tried:
            result = self.clean()
        self.assertTrue(result["ok"], result)
        self.assertEqual(tried.call_count, 1)
        self.assertIn("时间上限", self.cleanup_items(result)[next_up.name]["reason"])
        self.assertFalse(big.exists())
        self.assertTrue(next_up.exists())
        self.assertTrue(self.clean()["ok"])
        self.assertFalse(next_up.exists())

    def test_auto_empty_registry(self):
        self.use_nodeb()
        target = self.add()
        self.save()
        (self.base / "registry.json").unlink()
        (self.root / "retention.json").unlink()
        result = self.clean()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["counts"]["removed"], 0)
        self.assertTrue(target.exists())

    def test_real_open_descriptor_and_preview_no_mutation(self):
        target = self.add()
        initial = engine.snapshot(target.stat())
        plan = self.plan()
        self.assertEqual(plan["report"]["items"][0]["decision"], "candidate", plan)
        self.assertFalse(plan["report"]["delete_allowed"])
        self.assertEqual(initial, engine.snapshot(target.stat()))
        with target.open("rb"):
            self.assertFalse(self.candidates())
        with self.assertRaises(ValueError):
            self.run_plan(plan)
        self.assertTrue(target.exists())

    def test_lsof_warning_suppression_still_rejects_other_processes(self):
        target = self.add()
        with target.open("rb") as descriptor:
            fd = descriptor.fileno()
            stdout = f"p{os.getpid()}\nf{fd}\n".encode()

            def lsof(args, **kwargs):
                stderr = b"" if "-w" in args else b"WARNING: can't stat() fuse.portal file system\n"
                return subprocess.CompletedProcess(args, 0, stdout, stderr)

            with patch.object(engine.subprocess, "run", side_effect=lsof) as probe:
                self.assertTrue(engine.idle(str(target), fd))
                self.assertIn("-w", probe.call_args.args[0])
                stdout += f"p{os.getpid() + 1}\nf{fd}\n".encode()
                self.assertFalse(engine.idle(str(target), fd))

    def test_rules_and_pressure(self):
        self.add("a", "protect")
        self.add("b", "on_pressure")
        self.add("c", None)
        self.add("input/source", "disposable")
        self.add("code.py")
        self.add("d")
        self.job["files"][-1]["dependencies"] = ["pending"]
        self.add("e")
        self.job["files"][-1]["kind"] = "personal"
        self.add("f")
        self.job["files"][-1]["in_use"] = True
        self.add("g")
        self.job["files"][-1]["referenced"] = True
        self.add("h")
        self.job["files"][-1].pop("anchored")
        with patch.object(engine, "idle", return_value=True):
            self.assertFalse(self.candidates())
            self.config["free_min_bytes"] = 2**62
            self.assertEqual(self.candidates(), {"b"})
            self.book["projects"]["demo"] = {"policy": "protect"}
            self.assertFalse(self.candidates())
            self.book["projects"].clear()
            self.job["rule"] = {"policy": "disposable"}
            self.assertFalse(self.candidates())

    def test_after_days_and_directory(self):
        a = self.add("logs/one", None)
        b = self.add("logs/two", None)
        self.job["dedicated_dirs"] = ["logs"]
        self.manifest["items"] = [dict(path="logs", policy="after_days", days=2)]
        old(a, 4)
        old(a.parent, 4)
        with patch.object(engine, "idle", return_value=True):
            self.assertFalse(self.candidates())
            old(b, 4)
            self.job["terminal_utc"] = utc(1)
            self.assertFalse(self.candidates())
            self.job["terminal_utc"] = utc(3)
            self.assertEqual(self.candidates(), {"logs/one", "logs/two"})
            self.job["milestone_utc"] = utc(1)
            self.assertFalse(self.candidates())
            del self.job["milestone_utc"]
            self.job["directories"] = [dict(path="logs", policy="protect")]
            self.assertFalse(self.candidates())
            self.job.pop("directories")
            self.manifest["items"].append(dict(path="logs/one", policy="protect"))
            self.assertFalse(self.candidates())

    def test_fail_closed_paths(self):
        t = self.add()
        (self.root / "soft").symlink_to(t)
        os.link(t, self.root / "second")
        self.assertFalse(self.candidates())
        self.manifest["items"].append(dict(path="../no", policy="disposable"))
        self.assertTrue(self.plan()["report"]["issues"])
        self.job["node"] = "NODEB"
        with self.assertRaises(ValueError):
            self.plan()
        self.job["node"] = "Mac"
        self.job["root"] = str(self.base)
        with self.assertRaises(ValueError):
            self.plan()

    def test_evidence_and_active_jobs(self):
        self.add()
        with patch.object(engine, "idle", return_value=True):
            for name, value in [("state", "running"), ("in_use", True), ("terminal_utc", None),
                                ("root_verified", False), ("fetched", False), ("dependencies", ["busy"])]:
                with self.subTest(name=name), patch.dict(self.job, {name: value}):
                    self.assertFalse(self.candidates())
            self.manifest["items"].extend(self.manifest["items"][:])
            self.assertFalse(self.candidates())

    def test_authorized_single_use_changed_and_busy(self):
        gone = self.add("gone")
        changed = self.add("changed")
        busy = self.add("busy")
        plan = self.plan()
        self.assertEqual(sum(r["decision"] == "candidate" for r in plan["report"]["items"]), 3)
        self.approve(plan)
        changed.write_bytes(b"replacement")
        with busy.open():
            result = {r["path"]: r for r in self.run_plan(plan)}
        self.assertEqual(result["gone"]["result"], "removed", result)
        self.assertIn("actual_bytes", result["gone"])
        self.assertFalse(gone.exists())
        self.assertTrue(changed.exists() and busy.exists())
        self.assertEqual(result["changed"]["result"], "skipped")
        self.assertEqual(result["busy"]["result"], "skipped")
        with self.assertRaises(FileExistsError):
            self.run_plan(plan)
        self.assertTrue(busy.exists())

    def test_unapproved_tampered_or_withdrawn(self):
        t = self.add()
        plan = self.plan()
        self.config["execute_enabled"] = True
        dump(self.base / "site.json", self.config)
        with self.assertRaises(FileNotFoundError):
            self.run_plan(plan)
        self.approve(plan)
        with patch.dict(plan["report"], {"trigger": "other"}), self.assertRaises(ValueError):
            self.run_plan(plan)
        self.job["state"] = "running"
        self.save()
        self.assertEqual(self.run_plan(plan)[0]["result"], "skipped")
        self.assertTrue(t.exists())

    def test_replacement_during_rename_is_preserved(self):
        target = self.add()
        plan = self.plan()
        self.approve(plan)
        rename = os.rename

        def race(*args, **kwargs):
            rename(target, self.root / "original")
            target.write_bytes(b"new")
            return rename(*args, **kwargs)
        with patch.object(os, "rename", side_effect=race):
            self.assertEqual(self.run_plan(plan)[0]["result"], "preserved-in-receipt")
        self.assertEqual((self.base / ("receipt-" + plan["digest"][7:]) / "0").read_bytes(), b"new")
        self.assertTrue((self.root / "original").exists())

    def test_metadata_only(self):
        for i in range(35):
            (self.root / str(i)).write_bytes(b"x" * i)
        (self.root / "secrets").mkdir()
        (self.root / "secrets/login").write_bytes(b"x" * 90)
        with patch("builtins.open", side_effect=AssertionError), patch.object(engine, "read_control", side_effect=AssertionError):
            report = storage_inventory.inventory("Mac", [str(self.scope)])
        self.assertEqual([r["size_bytes"] for r in report["items"]], list(range(34, 4, -1)))
        self.assertFalse(report["delete_allowed"])

    def test_daily_and_pressure_edge(self):
        schedule.REPORTS.mkdir()
        self.save()
        with patch.object(schedule, "preview", wraps=engine.preview) as called:
            for threshold in (0, 0, 2**62, 2**62, 0, 2**62):
                self.config["free_min_bytes"] = threshold
                schedule.inspect_node(self.config, "Mac", True)
            self.assertEqual([c.args[1] for c in called.call_args_list], ["daily", "pressure", "pressure"])

    def test_nodeb_daily_preview_then_cleanup_and_health_failure(self):
        self.use_nodeb()
        self.config["free_min_bytes"] = 2**62
        self.save()
        schedule.REPORTS.mkdir()
        calls = []
        mac = dict(node="Mac", execute_enabled=False, roots=[str(self.scope)])

        def query(config, node, trigger=None):
            if node == "Mac":
                report = engine.check(config)
                if trigger is None:
                    return report
                report.update(trigger=trigger, delete_allowed=False)
                return dict(report=report, digest=engine.digest(report))
            calls.append(trigger)
            if trigger == "auto-clean":
                day = dt.datetime.now(dt.timezone.utc).date().isoformat()
                self.assertTrue(list(schedule.REPORTS.glob(f"NODEB-daily-{day}-*.json")))
                state = json.loads((schedule.REPORTS / "NODEB-state.json").read_bytes())
                self.assertFalse(state["cleanup"]["ok"])
                raise subprocess.TimeoutExpired("test-only", 180)
            return engine.preview(self.config, trigger) if trigger else engine.check(self.config)

        with patch.object(schedule, "site_config", return_value=mac), patch.object(schedule, "query", side_effect=query):
            self.assertEqual(schedule.both(True), 1)
            self.assertEqual(schedule.both(True), 1)
        self.assertEqual(calls, [None, "daily", "auto-clean", None])
        health = json.loads((schedule.REPORTS / "health.json").read_bytes())
        self.assertTrue(health["Mac"]["ok"])
        self.assertFalse(health["NODEB"]["ok"])
        cleanup = health["NODEB"]["cleanup"]
        summary = json.loads((schedule.REPORTS / cleanup["latest"]).read_bytes())
        self.assertEqual((summary["ok"], summary["error"]), (False, "TimeoutExpired"))

    def test_nodeb_preview_failure_pause_and_success(self):
        self.use_nodeb()
        target = self.add()
        self.save()
        schedule.REPORTS.mkdir()
        calls = []

        def query(config, node, trigger=None):
            calls.append(trigger)
            if trigger == "auto-clean":
                return self.clean()
            return engine.preview(config, trigger) if trigger else engine.check(config)

        with patch.object(schedule, "query", side_effect=[engine.check(self.config), {"report": {}}]):
            with self.assertRaises(KeyError):
                schedule.inspect_node(self.config, "NODEB", True)
        self.assertTrue(target.exists())
        self.config["execute_enabled"] = False
        self.save()
        with patch.object(schedule, "query", side_effect=query):
            paused = schedule.inspect_node(self.config, "NODEB", True)
            self.assertTrue(paused["ok"])
            self.assertNotIn("cleanup", paused)
            self.assertEqual(calls, [None, "daily"])
            self.assertTrue(target.exists())
            self.config["execute_enabled"] = True
            self.save()
            result = schedule.inspect_node(self.config, "NODEB", True)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["cleanup"]["counts"]["removed"], 1)
            self.assertEqual(calls, [None, "daily", None, "daily", "auto-clean"])
            self.assertFalse(target.exists())

    def test_nodeb_cleanup_uses_fixed_ssh_command_and_exit_status(self):
        reply = dict(node="NODEB", schema=engine.AUTO_SCHEMA, ok=False, error="unfinished receipt")
        output = subprocess.CompletedProcess([], 1, stdout=engine.canonical(reply))
        with patch.object(schedule.subprocess, "run", return_value=output) as ssh:
            self.assertEqual(schedule.query({"peer": "example-peer"}, "NODEB", "auto-clean"), reply)
            command, = ssh.call_args.args
            self.assertEqual(command[-2:], ["example-peer", schedule.REMOTE + "auto-clean"])
            self.assertEqual(ssh.call_args.kwargs["timeout"], 180)
            output.returncode = 0
            with self.assertRaisesRegex(ValueError, "清理回执不符"):
                schedule.query({"peer": "example-peer"}, "NODEB", "auto-clean")

    def test_folder_left_out_is_named_everywhere(self):
        """配置里写明没覆盖的目录：检查、清单、状态都带着它；挪回 roots 就恢复。"""
        gap = dict(root=str(self.base / "closed"), reason="NOT inspected")
        self.config["uncovered"] = [gap]
        schedule.REPORTS.mkdir()
        self.save()
        row = schedule.inspect_node(engine.site_config(), "Mac", True)
        self.assertEqual(row["uncovered"], [gap])
        report = json.loads((schedule.REPORTS / row["latest"]).read_text())["report"]
        self.assertEqual((report["uncovered"], [d["root"] for d in report["disks"]]), ([gap], [str(self.scope)]))
        for wrong in ([dict(gap, reason=" ")], [dict(root=gap["root"])], [dict(gap, root=str(self.scope))]):
            self.config["uncovered"] = wrong
            self.save()
            with self.assertRaises(ValueError):
                engine.site_config()
        del self.config["uncovered"]
        self.save()
        self.assertEqual(engine.check(engine.site_config())["uncovered"], [])

    def test_launch_actions_are_scoped(self):
        active, code, own = False, 0, {n: {"ok": True, "uncovered": []} for n in launch.NODES}
        calls = []

        def fake(*args, **kwargs):
            nonlocal active
            calls.append(args)
            if args[0] == "bootstrap":
                active = True
            if args[0] == "bootout":
                active = False
            if args[0] in ("bootstrap", "kickstart") and own:
                (launch.BASE / "reports").mkdir(parents=True, exist_ok=True)
                dump(launch.BASE / "reports/health.json", {n: dict(row, checked_utc=utc()) for n, row in own.items()})
            rc = 113 if args == ("print", launch.SERVICE) and not active else 0
            return subprocess.CompletedProcess(args, rc, stdout=f"{launch.PLIST}\n\tlast exit code = {code}\n", stderr="")

        source = REPO / "config/dual-host-example/resident/launchd" / (launch.LABEL + ".plist")
        plist = self.base / "agent.plist"
        plist.write_text(source.read_text().replace("@@MAC_HOME@@", str(self.base)).replace("@@NODE_A_HOME@@", str(self.base)).replace("@@ACCOUNT@@", "agent"))
        base = Path(plistlib.loads(plist.read_bytes())["WorkingDirectory"])
        results = {"Mac": dict(node="Mac", ok=True, execute_enabled=False), "node-b": dict(REMOTE_SITE, ok=True)}
        with patch.multiple(launch, BASE=base, PLIST=plist, launchctl=fake), patch.object(os, "getuid", return_value=501), \
                patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(results))):
            for action in ("before", "apply", "apply", "verify", "undo", "undo", "restored"):
                launch.action(action)
            self.assertEqual([a for a in calls if a[0] != "print"],
                             [("bootstrap", launch.DOMAIN, str(plist)), ("kickstart", launch.SERVICE), ("bootout", launch.SERVICE)])
            # The check from here passes throughout. Only the job's own round decides.
            clock = iter(range(0, 10**6, 40))
            with patch.object(launch.time, "monotonic", side_effect=lambda: next(clock)), patch.object(launch.time, "sleep"):
                own["Mac"] = {"ok": False, "error": "PermissionError"}
                with self.assertRaisesRegex(ValueError, "Mac PermissionError"):
                    launch.action("apply")
                with self.assertRaisesRegex(ValueError, "Mac PermissionError"):
                    launch.action("verify")
                own["Mac"] = {"ok": True}
                code = 1                                        # somebody else wrote the file, not this job
                with self.assertRaisesRegex(ValueError, "没有等到"):
                    launch.action("apply")
                code = 0
                launch.action("verify")
                own.clear()                                     # it was started and wrote nothing
                with self.assertRaisesRegex(ValueError, "没有等到"):
                    launch.action("apply")
                health = launch.BASE / "reports/health.json"
                dump(health, {n: {"ok": True, "checked_utc": utc(1)} for n in launch.NODES})
                with self.assertRaisesRegex(ValueError, "没有等到"):
                    launch.action("verify")
            results["node-b"].pop(engine.AUTO_APPROVAL)
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(results))):
                with self.assertRaises(ValueError):
                    launch.action("apply")
            results["node-b"][engine.AUTO_APPROVAL] = APPROVAL
            results["Mac"]["execute_enabled"] = True
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(results))):
                with self.assertRaises(ValueError):
                    launch.action("apply")


def render():
    private = Path.cwd() / "private"
    lines = (REPO / "config/dual-host-example/resident/private.env.example").read_text().splitlines()
    # Use synthetic placeholder values only. Do not read the site's private file.
    values = {line.rstrip("="): "example" for line in lines if line and line.endswith("=") and not line.startswith("#")}
    values.update(NODE_A_HOME=str(Path.cwd() / "mac"), MAC_HOME=str(Path.cwd() / "mac"),
                  NODE_B_HOME=str(Path.cwd() / "linux"), REMOTE_HOME=str(Path.cwd() / "linux"),
                  GUEST_HOME=str(Path.cwd() / "guest"),
                  NODE_A_OUTPUTS=str(Path.cwd() / "outputs"), MAC_OUTPUTS=str(Path.cwd() / "outputs"))
    private.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    out = Path.cwd() / "rendered"
    subprocess.run([sys.executable, "-B", "-m", "integration.resident", "render",
                    "--private", private, "--out", out], check=True, cwd=REPO)
    rows = json.loads((out / "INSTALL.json").read_text())["files"]
    installed = [r for r in rows if r["place"].startswith("storage-") or r["path"] == launch.LABEL + ".plist"]
    assert len(installed) == 14 and all(r["mode"] == "0600" for r in installed)
    mac = json.loads((out / "storage-node-a/site.json").read_text())
    remote = json.loads((out / "storage-node-b/site.json").read_text())
    engine.verify_execution(mac, "node-a")
    engine.verify_execution(remote, "node-b")
    assert remote["execute_enabled"] is True
    print("storage render OK", len(installed))


if __name__ == "__main__":
    if os.environ.get("STORAGE_SANDBOX") != str(Path.cwd()) or not str(Path.cwd()).startswith("/private/tmp/storage-test."):
        raise SystemExit("use tests/storage-sandbox.sh")
    if sys.argv[1:] == ["render"]:
        render()
    else:
        unittest.main()

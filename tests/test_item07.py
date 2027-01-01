"""Offline, serial tests. No SSH, Docker, GUI, real messages, signals or job submissions."""
from tests.runtime_fixture import CONSTANTS, RUNTIME
import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import subprocess
import os
from pathlib import Path
import plistlib
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

from integration import item07_install as install
from integration.contracts import metrics

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "config/dual-host-example"

SOURCE = RUNTIME / "resident/health"
sys.path[:0] = [str(SOURCE), str(RUNTIME / "resident/shared")]
import remote_probe as probe
import resident_metrics as collector
import resident_notice as notice
from tests.test_nodeb_login import SSH

NOW = 1798542000


def _resolve_manifest_ref(ref):
    if ref.startswith("@site/"):
        return SITE / ref[len("@site/"):]
    if ref.startswith("@engine/"):
        return ROOT / ref[len("@engine/"):]
    return ROOT / ref


def put(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    path.chmod(mode)


def resources():
    disk = dict(mounted=1, total=120, used=75, available=25)
    return dict(cpu=22.5, at=NOW, memory=[128, 110, 64, 45],
                disks={"root": disk, "data": dict(disk)}, gpu={"0": [35, 12, 24]})


class ProbeTest(unittest.TestCase):
    def test_coverage(self):
        self.assertEqual(probe.busy([0] * 8, [2, 1, 0, 6, 1, 0, 0, 0]), 30)
        self.assertEqual(probe.mem("MemTotal: 10 kB\nMemAvailable: 2 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB"),
                         [10240, 2048, 0, 0])
        with patch.object(probe, "read_command", return_value="0, 40, 2, 24\n1, 2, 0, 12"):
            self.assertEqual(probe.gpu()[0], [40, 2097152, 24 * 1048576])
            self.assertIn(1, probe.gpu())
        with patch.object(probe, "read_command", return_value="0, N/A, 2, 24"):
            self.assertEqual(probe.gpu(), {})

    def test_amd_card(self):
        def card(drm, name, **files):
            (drm / name / "device").mkdir(parents=True)
            for key, value in files.items():
                (drm / name / "device" / key).write_text(value + "\n")
        good = dict(gpu_busy_percent="7", mem_info_vram_used="274112512", mem_info_vram_total="4278190080")
        with tempfile.TemporaryDirectory() as folder:
            drm = Path(folder)
            self.assertEqual(probe.amd(drm), {})
            for name in ("card0", "card1-DP-1", "renderD128"):          # another maker's card, an output, a render node
                card(drm, name)
            card(drm, "card1", **good)
            card(drm, "card10", **dict(good, gpu_busy_percent="100"))
            card(drm, "card2", **dict(good, gpu_busy_percent="0"))
            found = probe.amd(drm)
            self.assertEqual({k: v[0] for k, v in found.items()}, {0: 7, 1: 0, 2: 100})
            self.assertEqual(found[0][1:], [274112512, 4278190080])
            with patch.object(probe, "read_command", return_value=None), patch.object(probe, "amd", return_value=found):
                self.assertEqual(probe.gpu(), found)                    # no nvidia-smi here
                row = dict(resources(), gpu=json.loads(json.dumps(probe.gpu())))
            result = collector.resource_metrics(row, NOW)
            self.assertEqual((result["nodeb_gpu_ok"], result['nodeb_gpu_percent{gpu="0"}'], result['nodeb_vram_used_bytes{gpu="0"}'],
                              result['nodeb_vram_total_bytes{gpu="0"}']), (1, 7, 274112512, 4278190080))
            for key, bad in (("gpu_busy_percent", "101"), ("gpu_busy_percent", ""), ("mem_info_vram_used", "4278190081"), ("mem_info_vram_total", "0")):
                (drm / "card1/device" / key).write_text(bad)
                self.assertEqual(probe.amd(drm), {}, key)
                (drm / "card1/device" / key).write_text(good[key])
            (drm / "card1/device/gpu_busy_percent").unlink()
            self.assertEqual(probe.amd(drm), {})

    def test_resources_and_disk_threshold(self):
        m = collector.resource_metrics(resources(), NOW)
        self.assertEqual(m['nodeb_disk_percent{volume="root"}'], 75)
        self.assertEqual(m['nodeb_vram_total_bytes{gpu="0"}'], 24)
        self.assertEqual(m["nodeb_swap_free_bytes"], 45)
        self.assertTrue({"ci_" + key.split("{")[0].replace("nodeb_", "remote_") for key in m} <= metrics.RESIDENT)

    def test_missing_is_not_zero(self):
        row = resources()
        row["gpu"] = {}
        row["disks"]["data"] = {"mounted": None}
        result = collector.resource_metrics(row, NOW)
        self.assertEqual(result["nodeb_gpu_ok"], 0)
        self.assertEqual(result['nodeb_disk_mounted{volume="data"}'], 0)
        self.assertNotIn('nodeb_gpu_percent{gpu="0"}', result)
        self.assertNotIn('nodeb_disk_percent{volume="data"}', result)

    def test_malformed(self):
        for extra in ({"gpu": {"x": [0, 1, 2]}}, {"cpu": float("nan")}, {"at": NOW - 80},
                      {"cpu": True}, {"memory": [5, 6, 7, 8]}, {"at": NOW + 9}):
            with self.assertRaises(ValueError):
                collector.resource_metrics({**resources(), **extra}, NOW)

    def test_ssh_stdin_only(self):
        with patch.object(collector, "DESTINATION", "user@example"), patch.object(collector, "sign_in") as alone, patch.object(
                collector, "call", return_value=json.dumps(resources()).encode()) as fake:
            self.assertEqual(collector.collect_remote(), resources())
            argv, _, script = fake.call_args.args
            self.assertIn("-oStrictHostKeyChecking=yes", argv)
            self.assertIn("-oBatchMode=yes", argv)
            self.assertEqual(argv[-3:], ["/usr/bin/python3", "-IBS", "-"])
            self.assertEqual(alone.call_args.args, (argv[:-3],))
            self.assertEqual(argv[-4], "user@example")
            self.assertEqual(script, (SOURCE / "remote_probe.py").read_bytes())

    def test_remote_failure_preserves_local(self):
        with patch.object(collector, "inspection", return_value={"inspection_healthy": 1}), \
                patch.object(collector, "renewal", return_value={"renewal_failed": 1}), \
                patch.object(collector, "resources", side_effect=OSError):
            raw = collector.snapshot(NOW, None)
            self.assertIn(b"ci_renewal_failed 1\n", raw)
            self.assertIn(b"ci_nodeb_ok 0\n", raw)
            self.assertNotIn(b"ci_nodeb_cpu_percent", raw)


class LoginTest(unittest.TestCase):
    """The state of the NODEB login, with a stand-in for ssh that hangs, passes or refuses. The clock is moved, nothing is waited for."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        self.path, self.now = self.home / "login.json", NOW

    def attempt(self, how):
        """One look at NODEB, as collect_remote() takes it. Returns the metrics right after it."""
        def dial(ssh):
            if how == "wait":
                raise collector.LoginWait
            if how == "broken":
                raise TimeoutError("NODEB login not confirmed")
        with patch.object(collector, "dial", dial), patch.object(collector.time, "time", lambda: self.now), contextlib.suppress(TimeoutError):
            collector.sign_in(["ssh", "nodeb"], self.path)
        return self.seen()

    def seen(self):
        row = collector.login(self.now, self.path)
        return row.get("nodeb_login_ok"), row.get("nodeb_login_expiry_seconds")

    def test_estimate_counts_from_the_last_login_that_waited(self):
        self.assertEqual(self.seen(), (None, None))
        self.assertEqual(self.attempt("ok"), (1, None))             # never saw an approval: no estimate made up
        self.now += 60
        self.assertEqual(self.attempt("wait"), (0, None))
        self.now += 15
        self.assertEqual(self.attempt("wait"), (0, None))
        approved, self.now = self.now, self.now + 15
        self.assertEqual(self.attempt("ok"), (1, approved + 43200))
        self.now += 60
        self.assertEqual(self.attempt("ok"), (1, approved + 43200))
        self.now = approved + 43200 - 5
        self.assertEqual(self.attempt("ok"), (1, approved + 43200))
        self.now = approved + 43200 + 121                           # logins still pass: the estimate was wrong
        self.assertEqual(self.attempt("ok"), (1, None))

    def test_other_failures_are_not_a_missing_approval(self):
        self.attempt("ok")
        self.now += 60
        self.assertEqual(self.attempt("broken"), (1, None))
        self.now += 60
        self.assertEqual(self.attempt("broken"), (None, None))      # unknown, not "waits for the owner"
        self.attempt("wait")
        self.now += 91
        self.assertEqual(self.attempt("broken"), (None, None))
        self.path.write_text("{")
        self.assertEqual(self.seen(), (None, None))
        self.assertEqual(self.attempt("ok"), (1, None))

    def test_only_the_published_login_line_counts(self):
        program = self.home / "ssh"
        program.write_text(SSH)
        program.chmod(0o755)
        real = collector.dial
        for mode, state in (("waits", 0), ("passes", 1), ("silent", None), ("refused", None), ("stuck-after", None)):
            self.path.unlink(missing_ok=True)
            (self.home / "how").write_text(mode)
            with patch.object(collector, "dial", lambda ssh: real(ssh, 1)), patch.object(collector.time, "time", lambda: NOW), \
                    contextlib.suppress(TimeoutError):
                collector.sign_in([str(program), "-oControlPath=none", "nodeb"], self.path)
            self.assertEqual(self.seen()[0], state, mode)

    def test_a_waiting_login_asks_nothing_and_leaves_the_seven_checks_alone(self):
        with patch.object(collector, "HERE", self.home), patch.object(collector, "DESTINATION", "user@example"), \
                patch.object(collector, "sign_in", side_effect=collector.LoginWait), patch.object(collector, "call") as call, \
                patch.object(collector, "login", return_value={"nodeb_login_ok": 0}), patch.object(collector, "renewal", return_value={}):
            text = collector.snapshot(NOW, self.home / "resource.json")
        self.assertFalse(call.called)
        self.assertIn(b"ci_nodeb_login_ok 0\n", text)
        self.assertIn(b"ci_nodeb_ok 0\n", text)
        self.assertNotIn("nodeb_login", (SOURCE / "check.py").read_text())

    def test_rules_and_panel_say_that_it_is_an_estimate(self):
        rules = (SITE / "monitoring/rules.yml").read_text()
        expiring_name = "RemoteLoginExpiring" if "- alert: RemoteLoginExpiring\n" in rules else "NODEBLoginExpiring"
        required_name = "RemoteLoginRequired" if "- alert: RemoteLoginRequired\n" in rules else "NODEBLoginRequired"
        early, late = (rules.split("- alert: " + name + "\n")[1].split("- alert:")[0] for name in (expiring_name, required_name))
        self.assertIn("(ci_remote_login_expiry_seconds - time()) and (ci_remote_login_expiry_seconds - time() <= 3600) and (ci_remote_login_ok == 1)", early)
        self.assertIn("Estimated", early)
        self.assertIn("expr: ci_remote_login_ok == 0\n", late)
        for rule in (early, late):
            self.assertIn("severity: warning", rule)
        panel = [p for p in json.loads((SITE / "monitoring/overview.json").read_text())["panels"] if "登录（" in p["title"]]
        self.assertIn("推算", panel[0]["title"] + panel[0].get("description", ""))
        hint_key = "RemoteLoginExpiring" if "RemoteLoginExpiring" in notice.HINTS else "NODEBLoginExpiring"
        self.assertIn("推算", notice.HINTS[hint_key])

    def test_development_management_alert_uses_only_fixed_reasons_and_clears(self):
        rules = (SITE / "monitoring/rules.yml").read_text()
        for reason in ("route_changed", "budget_exhausted", "budget_invalid"):
            self.assertIn(reason, rules)
        self.assertIn("expr: ci_lf_management_blocked == 1", rules)
        fixed = ("route_changed", "budget_exhausted", "budget_invalid")
        state = self.home / "state.json"
        for blocked in (*fixed, "run-address.example", None):
            state.write_text(json.dumps({"admin_blocked": blocked, "offer_intent": "private-run"}))
            state.chmod(0o600)
            with patch.object(collector, "LF_MANAGEMENT", state), patch.object(collector, "resources", return_value={}), \
                    patch.object(collector, "renewal", return_value={}), patch.object(collector, "login", return_value={}):
                raw = collector.snapshot(NOW, None).decode()
            samples = {labels["reason"]: value for name, labels, value in metrics.parse(raw)
                       if name == "ci_lf_management_blocked"}
            self.assertEqual(samples, {reason: int(reason == blocked) for reason in fixed})
            self.assertNotIn("private-run", raw)
            self.assertNotIn("run-address.example", raw)


class RotationTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        self.root, self.control = self.home / "root", self.home / "control"
        self.go = "msg_" + "a" * 12
        self.scope = self.control / ("window-" + self.go)
        self.active = dict(batch="b123456", generation=collector.GEN, activated_at=NOW - 300,
                           common_not_after=NOW + 3300, renew_at=NOW + 2100, go=self.go)
        path = self.root / self.active["batch"] / "activation.json"
        put(path, self.active)
        self.order = dict(go=self.go, generation=collector.GEN, anchor_batch=self.active["batch"],
                          anchor_activation_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        put(self.control / "authority.json", self.order)
        self.next = NOW + 2100
        self.status = dict(at=NOW, batch=self.active["batch"], common_not_after=NOW + 3300,
                           next_attempt=self.next, failed=False, staged=None, login_ok=None)
        self.heartbeat = self.home / "transport/hot-epochs.loaded.json"
        put(self.heartbeat, dict(at=NOW, active=self.active["batch"]), 0o400)

    def sample(self, **extra):
        put(self.scope / "status.json", {**self.status, **extra})
        return collector.renewal(NOW, self.control, self.root, self.home)

    def test_thresholds(self):
        for duration, warning, critical in [(3600, 1200, 300), (7199, 1200, 300),
                                            (7200, 10800, 3600), (86400, 10800, 3600)]:
            row = collector.deadlines({"common_not_after": NOW, "activated_at": NOW - duration})
            self.assertEqual(row["renewal_warning_seconds"], NOW - warning)
            self.assertEqual(row["renewal_critical_seconds"], NOW - critical)
            self.assertEqual(row["renewal_latest_start_seconds"], NOW - 1200)

    def test_fresh_and_failed(self):
        self.assertEqual(self.sample()["renewal_healthy"], 1)
        self.assertEqual(self.sample(at=NOW - 61)["renewal_healthy"], 0)
        self.assertEqual(self.sample(failed=True, next_attempt=None)["renewal_failed"], 1)
        put(self.scope / "FAILED.json", {"at": NOW})
        self.assertEqual(self.sample()["renewal_failed"], 1)
        self.heartbeat.chmod(0o600)
        self.assertEqual(self.sample()["renewal_healthy"], 0)
        self.assertEqual(self.sample()["renewal_expiry_seconds"], NOW + 3300)

    def test_login_evidence(self):
        batch = collector.batch_name(self.next)
        self.assertEqual(self.sample(login_ok=False)["renewal_login_wait"], 1)
        put(self.scope / ("ssh-early-" + batch + "-alert.json"), {"batch": batch}, 0o400)
        self.assertEqual(self.sample()["renewal_login_wait"], 1)
        self.assertEqual(self.sample(login_ok=True)["renewal_login_wait"], 0)
        self.assertEqual(self.sample(next_attempt=self.next + 900)["renewal_login_wait"], 0)
        put(self.root / batch / "stage-attempt.json", {})
        self.assertEqual(self.sample()["renewal_login_wait"], 0)

    def test_require_both_receipts_and_ignore_rollback(self):
        later = dict(self.active, batch="b1811111111", activated_at=NOW, renew_at=NOW + 85200,
                     common_not_after=NOW + 86400)
        path = self.root / later["batch"]
        put(path / "activation.json", later)
        self.assertEqual(self.sample()["renewal_expiry_seconds"], NOW + 3300)
        put(path / "a2-hot-cut-complete.json", {"go": self.go, "batch": later["batch"]})
        self.assertEqual(self.sample()["renewal_expiry_seconds"], NOW + 86400)
        self.assertEqual(self.sample()["renewal_healthy"], 0)
        put(path / "a2-hot-rollback-verified.json", {})
        self.assertEqual(self.sample()["renewal_expiry_seconds"], NOW + 3300)

    def test_batch_left_sealed_by_a_cold_start(self):
        old = self.batch("b123455", 0o400, activated_at=NOW - 3600, go="msg_" + "b" * 12)
        anchor = self.root / self.active["batch"] / "activation.json"
        for mode in (0o600, 0o400):
            anchor.chmod(mode)
            self.steady(self.sample())
        # An open old record is left out, an open anchor still stops the reading.
        (old / "activation.json").chmod(0o644)
        self.steady(self.sample())
        anchor.chmod(0o644)
        with self.assertRaises(ValueError):
            self.sample()

    def test_damaged_old_batch_hides_only_itself(self):
        old = self.batch("b123455", activated_at=NOW - 200, common_not_after=NOW + 9000)
        path = old / "activation.json"
        for text in ("{", "[]", "null", "{}", '{"go": 1, "go": 1}', json.dumps({"go": self.go}),
                     json.dumps({"go": self.go, "activated_at": NOW - 200, "batch": old.name}), "[" * 100000):
            path.write_text(text)
            self.steady(self.sample())
        path.write_bytes(b"\xff")
        self.steady(self.sample())
        path.unlink()
        path.symlink_to(self.control / "authority.json")
        self.steady(self.sample())

    def test_damaged_current_batch_is_unhealthy_with_the_earlier_expiry(self):
        now = self.batch("b123457", activated_at=NOW - 100, common_not_after=NOW + 3500, renew_at=NOW + 2300)
        self.status.update(batch=now.name, common_not_after=NOW + 3500)
        self.heartbeat.unlink()
        put(self.heartbeat, dict(at=NOW, active=now.name), 0o400)
        row = self.sample()
        self.assertEqual((row["renewal_healthy"], row["renewal_expiry_seconds"]), (1, NOW + 3500))
        whole = (now / "activation.json").read_text()
        for name, text, mode in (("activation.json", whole, 0o644), ("activation.json", "{", 0o600),
                                 ("activation.json", whole.replace(collector.GEN, "other"), 0o600),
                                 ("a2-hot-cut-complete.json", "{", 0o600)):
            path = now / name
            path.write_text(text)
            path.chmod(mode)
            row = self.sample()
            self.assertEqual((row["renewal_healthy"], row["renewal_expiry_seconds"]), (0, NOW + 3300))
            (now / "activation.json").write_text(whole)
            (now / "activation.json").chmod(0o600)

    def batch(self, name, mode=0o600, **fields):
        row = {**self.active, "batch": name, **fields}
        put(self.root / name / "activation.json", row, mode)
        put(self.root / name / "a2-hot-cut-complete.json", {"go": row["go"], "batch": name})
        return self.root / name

    def steady(self, row):
        self.assertEqual((row["renewal_healthy"], row["renewal_failed"]), (1, 0))
        self.assertEqual((row["renewal_expiry_seconds"], row["renewal_next_seconds"]), (NOW + 3300, self.next))

    def test_inspection(self):
        put(self.home / "last.json", {"at": NOW, "checks": {"intake": False}})
        self.assertEqual(collector.inspection(NOW, self.home)["admission_closed"], 1)
        self.assertEqual(collector.inspection(NOW + 181, self.home)["inspection_healthy"], 0)

    def _make_controller(self, name, go, active_batch, common_not_after, status_extra=None):
        control = self.home / "overlays" / name / "release/continuity"
        scope = control / ("window-" + go)
        scope.mkdir(parents=True, exist_ok=True)
        anchor_path = self.root / active_batch / "activation.json"
        if not anchor_path.exists():
            put(anchor_path, dict(batch=active_batch, generation=collector.GEN, activated_at=NOW - 300,
                                  common_not_after=common_not_after, renew_at=common_not_after - 1200, go=go))
        put(control / "authority.json", dict(go=go, generation=collector.GEN, anchor_batch=active_batch,
                                             anchor_activation_sha256=hashlib.sha256(anchor_path.read_bytes()).hexdigest()))
        row = dict(at=NOW, batch=active_batch, common_not_after=common_not_after,
                   next_attempt=common_not_after - 1200, failed=False, staged=None, login_ok=None)
        if status_extra:
            row.update(status_extra)
        put(scope / "status.json", row)
        return control / "window-rotation.py"

    def _write_agent(self, program):
        plist = self.home / "Library/LaunchAgents/local.me.agentinfra.production-identity-window.plist"
        plist.parent.mkdir(parents=True, exist_ok=True)
        plist.write_bytes(plistlib.dumps({"Label": "local.me.agentinfra.production-identity-window",
                                          "ProgramArguments": ["/usr/bin/python3", "-IBS", str(program),
                                                               "run", "--policy", str(Path(program).parent / "authority.json")]}))
        plist.chmod(0o600)
        return plist

    def test_renewal_reads_from_launchd_and_follows_r17_to_r18(self):
        p17 = self._make_controller("a2-controller-r17", self.go, self.active["batch"], NOW + 3300)
        self._write_agent(p17)
        go18 = "msg_" + "b" * 12
        b18 = "b234567"
        p18 = self._make_controller("a2-controller-r18", go18, b18, NOW + 7200)
        with patch.object(Path, "home", lambda: self.home), \
                patch.object(collector, "AGENT", "local.me.agentinfra.production-identity-window.plist"), \
                patch.object(collector, "ROOT", self.root), patch.object(collector, "BASE", self.home):
            row17 = collector.renewal(NOW)
            self.assertEqual((row17["renewal_healthy"], row17["renewal_expiry_seconds"]), (1, NOW + 3300))

            # Switch the launchd plist from r17 to r18 without editing or reloading the script.
            self._write_agent(p18)
            self.heartbeat.unlink()
            put(self.heartbeat, dict(at=NOW, active=b18), 0o400)
            row18 = collector.renewal(NOW)
            self.assertEqual((row18["renewal_healthy"], row18["renewal_expiry_seconds"]), (1, NOW + 7200))

            with patch.object(collector, "inspection", return_value={"inspection_healthy": 1, "delivery_healthy": 0}), \
                    patch.object(collector, "resources", side_effect=OSError), \
                    patch.object(collector, "login", return_value={}):
                snap = collector.snapshot(NOW, None).decode("ascii")
            self.assertIn("ci_renewal_healthy 1\n", snap)
            self.assertIn(f"ci_renewal_expiry_seconds {NOW + 7200}\n", snap)
            self.assertIn("ci_inspection_healthy 1\n", snap)

    def test_bad_or_missing_agent_marks_unhealthy_without_crashing(self):
        plist = self.home / "Library/LaunchAgents/local.me.agentinfra.production-identity-window.plist"
        plist.parent.mkdir(parents=True, exist_ok=True)
        put(self.home / "last.json", {"at": NOW, "checks": {"intake": True}})

        def check_unhealthy():
            with patch.object(Path, "home", lambda: self.home), \
                    patch.object(collector, "AGENT", plist.name), \
                    patch.object(collector, "ROOT", self.root), patch.object(collector, "BASE", self.home), \
                    patch.object(collector, "inspection", return_value={"inspection_healthy": 1, "delivery_healthy": 0}), \
                    patch.object(collector, "resources", return_value={"nodeb_cpu_percent": 10}), \
                    patch.object(collector, "login", return_value={}):
                raw = collector.snapshot(NOW, None).decode("ascii")
            self.assertIn("ci_renewal_healthy 0\n", raw)
            self.assertIn("ci_inspection_healthy 1\n", raw)
            self.assertIn("ci_nodeb_ok 1\n", raw)
            self.assertIn("ci_resident_sample_seconds ", raw)

        # 1. Missing plist
        check_unhealthy()

        # 2. Corrupted / malformed plist
        for content in (b"", b"not a plist", b"<plist><dict>", plistlib.dumps(["not", "a", "dict"]),
                        plistlib.dumps({"ProgramArguments": "not-a-list"})):
            plist.write_bytes(content)
            plist.chmod(0o600)
            check_unhealthy()

        # 3. Unrecognizable program paths (and duplicate match / relative path)
        for bad_args in (
            ["/usr/bin/python3", "-IBS", "/tmp/something/release/continuity/window-rotation.py"],
            ["/usr/bin/python3", "-IBS", "/tmp/a2-controller-r/release/continuity/window-rotation.py"],
            ["/usr/bin/python3", "-IBS", "/tmp/a2-controller-r17-extra/release/continuity/window-rotation.py"],
            ["/usr/bin/python3", "-IBS", "a2-controller-r17/release/continuity/window-rotation.py"],
            ["/usr/bin/python3", "-IBS", "/tmp/a2-controller-r17/release/other/window-rotation.py"],
            ["/usr/bin/python3", "-IBS", "/tmp/a2-controller-r17/release/continuity/window-rotation.py",
             "/tmp/a2-controller-r18/release/continuity/window-rotation.py"],
        ):
            plist.write_bytes(plistlib.dumps({"ProgramArguments": bad_args}))
            plist.chmod(0o600)
            check_unhealthy()

        # 4. Valid format pointing to a non-existent directory
        self._write_agent(self.home / "overlays/a2-controller-r19/release/continuity/window-rotation.py")
        check_unhealthy()


def firing(name="RenewalLoginRequired", severity="critical", status="active"):
    return dict(labels=dict(alertname=name, severity=severity, node="nodeb", detail="private"),
                annotations=dict(remaining_seconds="41", description="private"),
                startsAt=notice.iso(NOW), endsAt=notice.iso(NOW + 9000),
                status={"state": status})


SPACE_NAMES = ("ComputeGuestSpaceLow", "ComputeGuestDiskNearlyFull", "ComputeJobSpoolTooLarge", "ComputeSchedulerLogsTooLarge")


def space_alerts(start=0):
    rows = [firing(name) for name in SPACE_NAMES]
    for row in rows:
        del row["labels"]["node"]
        row["startsAt"] = notice.iso(NOW + start)
        row["annotations"] = {"summary": "private"}
    return rows


# KNOWN in v2.0.5. That version stops at every tick if a name that is not in here stands in events.
NAMES_BEFORE = {"UnknownCritical", *"""
ComputeQueueUnavailable ComputeGuestReserve ComputeIdentityControllerUnavailable
ComputeResidentIntakeClosed ComputeResidentSchedulerUnavailable
ComputeMacExecutionLeaseUnhealthy ComputeNODEBExecutionLeaseUnhealthy
ComputeAkmatoriUnavailable ComputeAlertDeliveryUnavailable
NODEBResourceMissing NODEBRootFull NODEBMemoryLow NODEBSwapLow
RenewalNearExpiry RenewalExpired RenewalControllerStopped RenewalLoginRequired
ResidentInspectionStopped ResidentMetricsStopped ResidentDeliveryStopped
""".split()}


class DeliveryTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name).resolve() / "notice.json"
        self.out, self.local, self.shown = [], [], []
        self.guest = "up"

    def ask(self):
        if self.guest is None:
            raise ValueError("cannot be told")
        return self.guest

    def told(self, events=None):
        return [(e["name"], e["state"]) for e in (self.out if events is None else events)]

    def tick(self, seconds, rows, fail=False):
        def poll():
            if rows is None:
                raise OSError("offline")
            return rows

        def queue(event):
            if fail:
                raise OSError("queue")
            self.out.append(event)

        notice.tick(self.file, NOW + seconds, poll, queue, self.local.append, self.shown.append, self.ask)
        state = json.loads(self.file.read_text())                   # whatever happens, the version before this one can go on from this file
        self.assertLessEqual({item["name"] for item in state["events"].values()}, NAMES_BEFORE)
        for row in state["pending"]:
            self.assertEqual((set(row), set(row["event"])), ({"event", "local"}, {"name", "site", "started_at", "state", "remaining_seconds"}))

    def login(self, **row):
        path = self.file.with_name("login.json")
        path.write_text(json.dumps(row))
        path.chmod(0o600)

    def test_a_login_that_ends_is_told_once_on_the_screen_and_in_the_queue(self):
        """The file as resident_metrics.py writes it, over one approval and the next. Alertmanager is not needed for it."""
        self.guest, end = "dead", 43200
        for at, row, count in ((0, dict(ok_at=NOW, approved_at=NOW), 0), (end - 3601, dict(ok_at=NOW, approved_at=NOW), 0),
                               (end - 3600, dict(ok_at=NOW, approved_at=NOW), 1), (end - 3590, dict(ok_at=NOW, approved_at=NOW), 1),
                               (end - 1800, dict(approved_at=NOW), 1), (end - 60, dict(ok_at=NOW, approved_at=NOW), 1),     # NODEB was off for a while
                               (end + 5, dict(wait_at=NOW + end, approved_at=NOW), 2), (end + 15, dict(wait_at=NOW + end + 15, approved_at=NOW), 2),
                               (end + 4000, dict(wait_at=NOW + end + 3999, approved_at=NOW), 2),
                               (end + 4060, dict(ok_at=NOW + end + 4060, approved_at=NOW + end + 3999), 2),                 # approved
                               (2 * end + 3999 - 3600, dict(ok_at=NOW, approved_at=NOW + end + 3999), 3)):                   # and the next time it is due
            self.login(**row)
            self.tick(at, None)
            mine = [e for e in self.out if e["name"].startswith("NODEBLogin")]
            self.assertEqual((len(self.shown), len(mine)), (count, count), at)
        self.assertEqual([e["name"] for e in mine], ["NODEBLoginExpiring", "NODEBLoginRequired", "NODEBLoginExpiring"])
        self.assertEqual([(e["site"], e["started_at"], e["remaining_seconds"]) for e in mine[:2]], [("NODEB", NOW + end - 3600, 3600), ("NODEB", NOW + end, None)])
        at = __import__("time").strftime("%H:%M", __import__("time").localtime(NOW + end))
        self.assertIn(at + " 到期。这是按上次批准加 12 小时推算的", self.shown[0])
        self.assertIn("Tailscale", self.shown[1])
        self.assertFalse([e for e in self.local if e["name"].startswith("NODEBLogin")], "one popup, not two")

    def test_a_login_without_a_known_approval(self):
        """No estimate, so nothing early. The waiting itself is told once, and once more after an approval that was seen and whose estimate was worth nothing."""
        for at, row, count in ((0, dict(ok_at=NOW), 0), (60, dict(wait_at=NOW + 60), 1), (900, dict(wait_at=NOW + 900), 1), (960, dict(ok_at=NOW + 960, approved_at=NOW + 900), 1),
                               (45000, dict(ok_at=NOW + 45000), 1), (50000, dict(wait_at=NOW + 50000), 2)):
            self.login(**row)
            self.tick(at, [])
            self.assertEqual((len(self.shown), len(self.out)), (count, count), at)
        self.file.with_name("login.json").write_text("{")
        self.tick(50010, [])
        self.assertEqual(len(self.out), 2)

    def test_a_queue_that_is_shut_gets_the_reminder_later_and_only_once(self):
        self.login(wait_at=NOW)
        self.tick(0, [], True)
        self.tick(10, [], True)
        self.assertEqual((len(self.shown), self.out), (1, []))
        self.tick(20, [])
        self.tick(30, [])
        self.assertEqual((len(self.shown), self.told()), (1, [("NODEBLoginRequired", "firing")]))

    def test_a_guest_that_crashed(self):
        """Told within seconds, once. Not mixed up with Alertmanager, neither while it is down nor while everything in it comes back."""
        self.tick(0, [])
        self.guest = "dead"
        self.tick(10, None)
        self.assertEqual(self.out, [])                              # one look is not enough
        self.tick(20, None)
        self.assertEqual(self.told(), [(notice.STOPPED, "firing")])
        for at in range(30, 300, 10):
            self.tick(at, None)
        self.guest = "coming"
        self.tick(300, None)
        self.guest = "dead"                                         # the first try came to nothing
        for at in range(310, 600, 10):
            self.tick(at, None)
        self.guest = None
        self.tick(600, None)
        self.guest = "up"
        self.tick(610, None)                                        # Alertmanager still starts
        self.assertEqual(self.told(), [(notice.STOPPED, "firing"), (notice.STOPPED, "resolved")])
        self.tick(620, [])
        for self.guest, at in (("up", 625), (None, 630), ("up", 640)):      # Colima restarts Docker once more. Alertmanager goes before it and comes after it
            self.tick(at, None)
        for at in (650, 660, 700):
            self.tick(at, [])
        self.assertEqual(self.told(), [(notice.STOPPED, "firing"), (notice.STOPPED, "resolved")])
        self.assertEqual({(e["site"], e["started_at"]) for e in self.out}, {("Mac", NOW + 10)})
        self.assertEqual(self.out, self.local)                      # the screen has them too
        self.guest = "dead"
        self.tick(5000, None)
        self.tick(5010, None)                                       # another fault
        self.assertEqual(self.told()[2:], [(notice.STOPPED, "firing")])

    def test_a_guest_that_stays_down_is_for_a_person(self):
        self.guest = "away"
        for at in range(0, 3600, 10):
            self.tick(at, None)
            if at in (890, 900):
                self.assertEqual(len(self.out), 1 if at == 890 else 2)
        self.assertEqual(self.told(), [(notice.STOPPED, "firing"), (notice.STUCK, "firing")])
        self.guest = "up"
        self.tick(3600, None)
        self.assertEqual(self.told()[2:], [(notice.STOPPED, "resolved")])

    def test_alertmanager_alone_is_another_fault(self):
        self.tick(0, [])
        self.tick(10, None)                                         # Docker answers: at once
        self.assertEqual(self.told(), [(notice.DOWN, "firing")])
        for at in range(20, 1200, 10):
            self.tick(at, None)
        self.tick(1200, [])
        self.tick(1230, [])
        self.assertEqual(self.told(), [(notice.DOWN, "firing"), (notice.DOWN, "resolved")])

    def test_a_silent_docker_with_the_guest_still_there(self):
        """It says nothing about a guest that is down, so it is not told as one."""
        self.guest = None
        for at in range(0, 180, 10):
            self.tick(at, None)
        self.assertEqual(self.out, [])
        self.tick(180, None)
        self.assertEqual(self.told(), [(notice.DOWN, "firing")])
        for at in (190, 220):
            self.tick(at, [])
        for at in range(1000, 1180, 10):                            # the next time it is given three minutes again
            self.tick(at, None)
        self.assertEqual(self.told()[1:], [(notice.DOWN, "resolved")])

    def test_after_a_stop_alertmanager_has_its_three_minutes(self):
        for self.guest, at in (("dead", 0), ("dead", 10), ("up", 20), ("up", 180)):
            self.tick(at, None)
        self.assertEqual(self.told(), [(notice.STOPPED, "firing"), (notice.STOPPED, "resolved")])
        self.tick(190, None)
        self.assertEqual(self.told()[2:], [(notice.DOWN, "firing")])

    def test_once_and_resolve(self):
        for at in (1, 11, 350, 601):
            self.tick(at, [firing(), firing()])
        self.tick(611, [])
        self.tick(631, [])
        self.tick(661, [])
        self.assertEqual([e["state"] for e in self.local], ["firing", "resolved"])
        self.assertEqual(self.out, self.local)
        self.assertEqual(self.out[0]["started_at"], self.out[1]["started_at"])
        self.assertEqual(set(self.local[0]), {"name", "site", "started_at", "state", "remaining_seconds"})
        self.assertNotIn("private", str(self.local))

    def test_space_alerts_are_separate_and_safe_to_roll_back(self):
        rows = space_alerts()
        previous = firing("ComputeGuestReserve")
        del previous["labels"]["node"]
        previous["annotations"] = {}
        self.tick(0, [previous])
        self.tick(10, rows, fail=True)
        self.tick(20, rows)
        self.tick(30, rows)
        self.assertEqual(self.told(), [("ComputeGuestReserve", "firing")] + [(name, "firing") for name in SPACE_NAMES]
                         + [("ComputeGuestReserve", "resolved")])
        self.assertEqual(self.local, self.out)
        self.assertNotIn("private", self.file.read_text())
        self.assertTrue(all(event["site"] == "Mac" and event["remaining_seconds"] is None for event in self.out))

    def roll_back_space(self, still_firing=False):
        self.tick(0, space_alerts())
        # v2.1.1 leaves space_events untouched. Keep its two observed snapshots for tagless clones.
        snapshot = json.loads(self.file.read_text())
        self.assertEqual(snapshot["events"], {})
        self.assertEqual(set(snapshot["space_events"]), {name + "/mac" for name in SPACE_NAMES})
        snapshot["at"] = NOW + 30
        if still_firing:
            snapshot["events"]["UnknownCritical/mac"] = dict(name="UnknownCritical", site="mac", start=NOW, until=None, missing=None)

        tag = subprocess.run(["git", "show-ref", "--verify", "--quiet", "refs/tags/v2.1.1"], cwd=ROOT)
        if tag.returncode == 1 or subprocess.run(["git", "cat-file", "-e", "v2.1.1:runtime/resident/health/resident_notice.py"], cwd=ROOT, stderr=subprocess.DEVNULL).returncode != 0:
            put(self.file, snapshot)
            return
        tag.check_returncode()
        source = subprocess.check_output(["git", "show", "v2.1.1:runtime/resident/health/resident_notice.py"], cwd=ROOT)
        self.assertEqual("sha256:" + hashlib.sha256(source).hexdigest(),
                         "sha256:5e67e0fd08ce9513c4ef46eac3f8907327d78c5e8b216fc3128370f41aa06b79")
        old = {"__file__": notice.__file__, "__name__": "notice_v211"}
        with patch.object(sys, "path", sys.path.copy()):
            exec(source, old)
        rows = space_alerts() if still_firing else []
        for at in (10, 30):
            old["tick"](self.file, NOW + at, lambda: rows, self.out.append, self.local.append, self.shown.append, self.ask)
        self.assertEqual(json.loads(self.file.read_text()), snapshot)

    def space_history(self, *expected):
        for name in SPACE_NAMES:
            for stream in (self.out, self.local):
                self.assertCountEqual([(e["state"], e["started_at"] - NOW) for e in stream if e["name"] == name], expected, name)

    def test_space_recovered_while_rolled_back(self):
        self.roll_back_space()
        self.tick(40, [])
        self.tick(59, [])
        self.space_history(("firing", 0))
        self.tick(60, [])
        self.tick(90, [])
        self.space_history(("firing", 0), ("resolved", 0))

    def test_space_fired_again_before_reinstall(self):
        self.roll_back_space()
        self.tick(40, space_alerts(35))
        self.space_history(("firing", 0), ("resolved", 0), ("firing", 35))
        self.tick(50, space_alerts(35))
        self.tick(60, [])
        self.tick(80, [])
        self.space_history(("firing", 0), ("resolved", 0), ("firing", 35), ("resolved", 35))

    def test_same_space_event_across_rollback_and_reinstall(self):
        self.roll_back_space(still_firing=True)
        self.tick(40, space_alerts())
        self.tick(50, space_alerts(-1))
        self.tick(60, [])
        self.tick(80, [])
        self.space_history(("firing", 0), ("resolved", 0))

    def test_space_outage_between_rounds(self):
        self.roll_back_space()
        self.tick(40, [])
        self.tick(60, None)
        self.tick(90, None)
        self.space_history(("firing", 0))
        self.tick(100, space_alerts(70))
        self.space_history(("firing", 0), ("resolved", 0), ("firing", 70))
        self.tick(110, [])
        self.tick(130, [])
        self.space_history(("firing", 0), ("resolved", 0), ("firing", 70), ("resolved", 70))

    def test_later_start_waits_for_an_active_alert(self):
        self.tick(0, space_alerts())
        for at, status in ((10, "unprocessed"), (20, "suppressed")):
            self.tick(at, [dict(row, status={"state": status}) for row in space_alerts(10)])
        self.space_history(("firing", 0))
        self.tick(30, space_alerts(10))
        self.space_history(("firing", 0), ("resolved", 0), ("firing", 10))

    def test_later_start_does_not_split_other_incidents(self):
        self.tick(0, [firing()])
        self.tick(10, [dict(firing(), startsAt=notice.iso(NOW + 10))])
        self.tick(20, [])
        self.tick(40, [])
        self.assertEqual([(e["state"], e["started_at"]) for e in self.out], [("firing", NOW), ("resolved", NOW)])

    def test_outage_does_not_resolve(self):
        self.tick(0, [firing()])
        self.tick(10, None)
        self.tick(30, None)
        self.tick(50, [firing()])
        self.tick(71, [firing()])
        self.assertEqual([(e["name"], e["state"]) for e in self.local],
                         [("RenewalLoginRequired", "firing"), (notice.DOWN, "firing"), (notice.DOWN, "resolved")])

    def test_unknown_name_and_suppression(self):
        self.tick(0, [firing(severity="warning"), firing(status="suppressed")])
        self.assertFalse(self.out)
        self.tick(1, [firing("arbitrary-message")])
        self.assertEqual(self.local[0]["name"], "UnknownCritical")
        self.assertNotIn("arbitrary", self.file.read_text())

    def test_akmatori_investigation_warning_is_forwarded_and_rollback_safe(self):
        inv = firing("ComputeAkmatoriInvestigationFailing", severity="warning")
        del inv["labels"]["node"]
        inv["annotations"] = {"summary": "private"}
        other_warning = firing("ComputeStoragePreviewFailed", severity="warning")
        self.tick(0, [inv, other_warning])
        self.assertEqual(self.told(), [("ComputeAkmatoriInvestigationFailing", "firing")])
        self.tick(10, [inv, other_warning])
        self.tick(20, [inv, other_warning])
        self.assertEqual(self.told(), [("ComputeAkmatoriInvestigationFailing", "firing")])
        self.tick(30, [])
        self.tick(50, [])
        self.assertEqual(self.told(), [
            ("ComputeAkmatoriInvestigationFailing", "firing"),
            ("ComputeAkmatoriInvestigationFailing", "resolved"),
        ])
        self.assertEqual(self.local, self.out)
        self.assertNotIn("private", self.file.read_text())

    def test_queue_failure_is_durable_local_is_immediate(self):
        self.tick(0, [firing()], True)
        self.assertEqual(len(self.local), 1)
        self.assertEqual(self.out, [])
        key = json.loads(self.file.read_text())["pending"][0]["event"]
        self.tick(10, [], True)
        self.tick(31, [], True)
        self.assertEqual(len(self.local), 2)
        self.tick(51, [])
        self.assertEqual(self.out[0], key)
        self.assertEqual(self.out, self.local)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)

    def test_receipt_cli_acknowledges_new_and_duplicate(self):
        self.tick(1, [firing()])
        event = self.local[0]
        for result in (True, False):
            with patch.object(notice, "call", return_value=json.dumps({"recorded": result})) as command:
                notice.enqueue(event)
                args, _, body = command.call_args.args
                self.assertEqual(args[-1], "alert")
                self.assertEqual(json.loads(body), event)
        with patch.object(notice, "call", return_value='{"recorded": "false"}'):
            with self.assertRaises(ValueError):
                notice.enqueue(event)

    def receipt_desk(self):
        spec = importlib.util.spec_from_file_location("desk07", RUNTIME / "resident/receipts/usage_receipt.py")
        receipt = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(receipt)
        return receipt.Desk(self.file.parent, now=lambda: NOW + 60,
                            run=lambda *a, **k: self.fail("unexpected external process"))

    def test_same_second_space_messages_keep_their_own_start_times(self):
        self.roll_back_space()
        self.out.clear()
        self.tick(40, space_alerts(35))
        desk = self.receipt_desk()
        for event in self.out:
            self.assertTrue(desk.alert(json.dumps(event).encode()))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(desk.forward(), (2 * len(SPACE_NAMES), 0))
        self.assertCountEqual([line.split("，剩余")[0] for line in output.getvalue().splitlines()],
                              [f"【{title}】{name}，站点 Mac，开始 2026-12-29 11:00:{second} UTC"
                               for name in SPACE_NAMES for title, second in (("告警解除", "00"), ("严重告警", "35"))])

    def test_actual_receipt_queue_in_sandbox(self):
        desk = self.receipt_desk()

        def put_event(args, timeout, data):
            self.assertEqual(args[-1], "alert")
            recorded = desk.alert(data)
            self.assertFalse(desk.alert(data))
            return json.dumps({"recorded": recorded}).encode()

        active = [firing(), *space_alerts()]
        with patch.object(notice, "call", side_effect=put_event):
            for second, rows in ((0, active), (10, active), (30, []), (50, [])):
                notice.tick(self.file, NOW + second, lambda: rows, notice.enqueue, self.local.append, ask=self.fail)
        self.assertTrue(desk.pending())
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(desk.forward(), (2 * len(active), 0))
            self.assertEqual(desk.forward(), (0, 0))
        lines = output.getvalue().splitlines()
        self.assertNotIn("private", output.getvalue())
        for title, batch in (("严重告警", lines[:len(active)]), ("告警解除", lines[len(active):])):
            self.assertCountEqual([line.split("，开始")[0] for line in batch],
                                  [f"【{title}】{name}，站点 Mac" for name in SPACE_NAMES] + [f"【{title}】RenewalLoginRequired，站点 NODEB"])
        self.assertFalse(desk.pending())

    def test_no_direct_conversation_send(self):
        source = (SOURCE / "resident_notice.py").read_text()
        self.assertNotIn("--from", source)
        self.assertNotIn("STEWARD_SESSION", source)
        self.assertNotIn("webhook", source)
        self.assertNotIn("orca_session_id", source)

    def test_budget_recovery_needs_a_newer_success(self):
        row = dict(labels=notice.BUDGET, startsAt=notice.iso(NOW - 8), updatedAt=notice.iso(NOW - 6),
                   endsAt=notice.iso(NOW + 5000))
        entry = dict(kind="recovered", observed_at=NOW, reading={"observed_at": NOW},
                     start=NOW - 100, end=NOW + 200)
        book = dict(receipts=[entry], alerts=[], next=dict(prepared_at=NOW, start=NOW + 200))

        def seal():
            book.pop("checksum", None)
            encoded = json.dumps(book, sort_keys=True, separators=(",", ":")).encode()
            book["checksum"] = hashlib.sha256(encoded).hexdigest()

        seal()
        self.assertTrue(notice.budget_recovered(row, book, NOW))
        with patch.object(notice, "read", return_value={"akmatori": book}), patch.object(notice, "call") as post:
            notice.resolve_budget(row, NOW)
            argv = post.call_args.args[0]
            self.assertEqual(json.loads(argv[-2])[0], dict(labels=notice.BUDGET, startsAt=row["startsAt"],
                                                            endsAt=notice.iso(NOW)))
            post.reset_mock()
            notice.resolve_budget({**row, "updatedAt": notice.iso(NOW)}, NOW)
            post.assert_not_called()
        book["alerts"] = [{}]
        seal()
        self.assertFalse(notice.budget_recovered(row, book, NOW))
        book["next"]["start"] += 1
        with self.assertRaises(ValueError):
            notice.budget_recovered(row, book, NOW)


class InstallTest(unittest.TestCase):
    def test_the_whole_cutover_moves_every_program_of_this_item_together(self):
        """One of them missing from that list would be put back at another moment than the program that imports it."""
        manifest = json.loads((SITE / "resident/manifest.json").read_text())
        health_files = set(manifest["places"]["health"].get("files", {}))
        self.assertIn("resident_metrics.py", health_files)
        self.assertIn("resident_notice.py", health_files)
        self.assertIn("check.py", health_files)
        listed = (ROOT / "integration/cutover_plan.py").read_text().split("names = {", 1)[1].split("}", 1)[0]
        self.assertTrue({part for part in listed.split('"') if part.startswith("health/")})

    def test_registered(self):
        steps = json.loads((SITE / "install-steps.json").read_text())["steps"]
        manifest = json.loads((SITE / "resident/manifest.json").read_text())
        own = [s for s in steps if s["id"].startswith("item07-")]
        self.assertEqual({s["phase"] for s in own}, {"stop","start"})
        rows={s["id"]:s for s in steps}
        self.assertGreater(rows["item07-monitor-reload"]["order"],rows["item01-running"]["order"])
        self.assertGreater(rows["item07-monitor-agents"]["order"],rows["item07-monitor-reload"]["order"])
        for step in own:
            self.assertIn(step["host"], ("mac", "node-a"))
            self.assertTrue(set(step["places"]) <= set(manifest["places"]))
            for k in ("before", "apply", "verify", "undo", "restored"):
                cmd = step[k]
                self.assertTrue(cmd == ["/usr/bin/true"] or cmd[-1] in install.ACTIONS or cmd[-2:] == ["pin", "@@COMPUTE@@"])
        self.assertFalse(set(install.expected(True).values()) & set(install.expected(False).values()))
        for name in install.JOBS:
            (plist,) = (SITE / "resident/launchd").glob("*resident-" + name + ".plist")
            cfg = plistlib.loads(plist.read_bytes())
            self.assertIn("resident_" + name + ".py", cfg["ProgramArguments"][-1])
            self.assertTrue(cfg["RunAtLoad"])
            self.assertLessEqual(cfg["StartInterval"], 15)

    def test_mounts_must_converge_before_reload(self):
        # No reload or process is actually invoked.
        with patch.object(install, "matches", side_effect=[False, True, False, True, True]) as matches, \
                patch.object(install.time, "sleep"), patch.object(install, "run") as process:
            install.synced(True)
            self.assertEqual(matches.call_count, 5)
            process.assert_not_called()

    def test_stale_mount_blocks(self):
        with patch.object(install, "remount", side_effect=ValueError("unchanged")) as repair, \
                patch.object(install, "matches", return_value=False), patch.object(install.time, "sleep"), \
                patch.object(install.time, "monotonic", side_effect=[0, 1, 40]), \
                patch.object(install, "run") as process:
            with self.assertRaises(ValueError):
                install.synced(False)
            repair.assert_called_once_with(False)
            process.assert_not_called()

    def test_repair_scope_and_budget(self):
        with tempfile.TemporaryDirectory() as base, patch.object(install, "run") as fake:
            path = Path(base).resolve() / "config.json"
            ids = {key: (str(i) * 64) for i, key in enumerate(install.RESTARTABLE)}
            with patch.object(install, "JOURNAL", path), patch.object(install, "identities", return_value=ids), \
                    patch.object(install, "stale", return_value={"prometheus"}), \
                    patch.object(install, "matches", return_value=True), patch.dict(install.PINNED):
                install.save(dict(component="test", ids=ids, attempted=[]))
                install.remount(False)
                with self.assertRaises(ValueError):
                    install.remount(False)
                install.remount(True)
                self.assertEqual(fake.call_count, 2)
                for args, _ in fake.call_args_list:
                    self.assertEqual(args[0], [*install.DOCKER, "restart", "--timeout", "25", ids["prometheus"]])
                with patch.object(install, "identities", return_value={}):
                    with self.assertRaises(ValueError):
                        install.remount(False)
                self.assertEqual(fake.call_count, 2)

    def test_missing_sample_does_not_override_core_failure(self):
        for message, fail in [("no measurement", False), ("wrong rules", True)]:
            with patch.object(install, "loaded", return_value=True), \
                    patch.object(install, "config", side_effect=[None, ValueError(message) if fail else None]), \
                    patch.object(install, "retry", side_effect=ValueError("no measurement")), \
                    contextlib.redirect_stdout(io.StringIO()) as recorded:
                if fail:
                    with self.assertRaises(ValueError):
                        install.verify()
                else:
                    install.verify()
                    self.assertIn("缺测", recorded.getvalue())

    def test_disconnected_mount_repair_and_preflight(self):
        for direction in ("install", "restore", "before", "host-changed", "transient"):
            with self.subTest(direction=direction), tempfile.TemporaryDirectory() as base:
                root = Path(base).resolve()
                manifest = json.loads((SITE / "resident/manifest.json").read_bytes())
                ids = {k: str(i)*64 for i,k in enumerate(install.RESTARTABLE)}
                broken = set(ids)
                mounted = {}
                for key, (_, path) in install.MOUNTS.items():
                    place, name = key.split("/")
                    row = manifest["places"][place]
                    row["to"] = str(root)
                    old = ("original "+name).encode()
                    manifest["baseline"][key] = "sha256:"+hashlib.sha256(old).hexdigest()
                    body = _resolve_manifest_ref(row["files"][name]).read_bytes() if direction == "install" else old
                    (root/name).write_bytes(body)
                    mounted[path] = body
                if direction == "host-changed":
                    (root/"overview.json").write_bytes(b"other")
                put(root/"manifest.json",manifest)
                restarts = []
                def cat(service, command, path):
                    self.assertEqual(command, "/bin/cat")
                    if service in broken:
                        if direction == "transient":
                            broken.clear()
                        raise subprocess.CalledProcessError(1, command, stderr=b"No such file")
                    return mounted[path]
                def restart(argv, **kwargs):
                    self.assertEqual(argv[:-1], [*install.DOCKER,"restart","--timeout","25"])
                    name = next(k for k in ids if ids[k] == argv[-1])
                    broken.remove(name)
                    restarts.append(name)
                with patch.multiple(install, JOURNAL=root/"config.json", MANIFEST=root/"manifest.json",
                                    PINNED={}, inside=cat, run=restart), \
                        patch.object(install,"identities",return_value=ids), \
                        patch.object(install,"supported"), patch.object(install,"unloaded"), \
                        patch.object(install.time,"monotonic",side_effect=itertools.count()), patch.object(install.time,"sleep"):
                    install.save(dict(component="test",ids=ids,attempted=[]))
                    if direction == "before":
                        install.before()
                        self.assertFalse(restarts)
                        install.pin("test")
                    elif direction == "host-changed":
                        with self.assertRaisesRegex(ValueError,"host config"):
                            install.synced(True)
                        self.assertFalse(restarts)
                        continue
                    else:
                        install.synced(direction != "install")
                    self.assertEqual(restarts, [] if direction == "transient" else ["prometheus","grafana","proxy"])
                    self.assertTrue(install.matches(install.expected(direction != "install")))

    def test_unknown_bytes_never_restart(self):
        with tempfile.TemporaryDirectory() as base, patch.object(install, "run") as fake:
            path = Path(base).resolve()
            manifest = json.loads((SITE / "resident/manifest.json").read_bytes())
            for k in ("monitor07", "proxy07"):
                manifest["places"][k]["to"] = str(path)
            for key in install.MOUNTS:
                place, filename = key.split("/")
                (path / filename).write_bytes(_resolve_manifest_ref(manifest["places"][place]["files"][filename]).read_bytes())
            put(path / "manifest.json", manifest)
            with patch.object(install, "MANIFEST", path / "manifest.json"), \
                    patch.object(install, "inside", return_value=b"unrelated"):
                with self.assertRaises(ValueError):
                    install.stale(False, {"component": "fixture"})
            fake.assert_not_called()

    def test_reload_is_live_and_all_rules_must_be_loaded(self):
        from re import findall
        text = (SITE / "monitoring/rules.yml").read_text().split("- name: resident\n", 1)[1]
        rules = [{"name": key} for key in findall(r"- alert: (\w+)", text)]
        self.assertIn({"name": "RenewalLoginRequired"}, rules)
        groups = [{"name": "compute_health"}, {"name": "resident", "rules": rules}]
        for response, ok in [(b"1", True), (b"0", False), (b"10", False), (b"1", False)]:
            raw = json.dumps({"status": "success", "data": {"groups": groups}}).encode()
            metric = b"prometheus_config_last_reload_successful " + response + b"\n"
            with patch.object(install, "prom", side_effect=[raw, metric]):
                if ok:
                    install.healthy_config(False)
                else:
                    with self.assertRaises(ValueError):
                        install.healthy_config(False)
            if response == b"10":
                rules.pop()

    def test_rules_and_panels(self):
        rules = (SITE / "monitoring/rules.yml").read_text()
        self.assertIn("ci_renewal_critical_seconds <= time()", rules)
        self.assertIn("ci_renewal_latest_start_seconds <= time()", rules)
        self.assertIn("RenewalLoginRequired", rules)
        self.assertIn("ci_remote_disk_percent", rules)
        panels = json.loads((SITE / "monitoring/overview.json").read_text())["panels"]
        self.assertEqual(len(panels), len({panel["id"] for panel in panels}))
        self.assertEqual(set(metrics.referenced(rules.split("  - name: resident")[1])) - metrics.RESIDENT, set())
        self.assertIn("ci_remote_vram_used_bytes", metrics.referenced(json.dumps(panels)))

    def test_closing_metric_and_overdue_alert_29m_vs_31m_and_clear(self):
        rules_text = (SITE / "monitoring/rules.yml").read_text(encoding="utf-8")
        alerts = re.findall(r"^\s*- alert:\s*(\w+)", rules_text, re.MULTILINE)
        self.assertEqual(len(alerts), 26)
        self.assertIn("NODEBBookingsClosingOverdue", alerts)
        self.assertIn("NODEBDevSlotTestsBypassedTakt", alerts)
        self.assertNotIn("ComputeNODEBBookingsNotRefreshed", alerts)
        self.assertIn("ci_remote_bookings_closing_since_seconds", metrics.RESIDENT)

        block = rules_text.split("- alert: NODEBBookingsClosingOverdue", 1)[1].split("\n      - alert:", 1)[0]
        self.assertIn("expr: time() - ci_remote_bookings_closing_since_seconds > 1800", block)
        self.assertIn("{{ $labels.registration }}", block)
        self.assertIn("{{ $value | humanizeDuration }}", block)
        self.assertIn("verifier", block.lower())

        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            (root / "resident").mkdir()
            cache = root / "cache.json"
            with patch.object(collector, "BASE", root), patch.object(collector, "BOOKINGS", root / "jobs/bookings.json"), \
                    patch.object(collector, "LOGIN", root / "missing-login.json"), \
                    patch.object(collector, "LF_MANAGEMENT", root / "missing-mgmt.json"), patch.object(
                        collector, "resources", side_effect=OSError("no nodeb probe")), patch.object(
                        collector, "inspection", return_value={"inspection_healthy": 1, "delivery_healthy": 1}), patch.object(
                        collector, "renewal", return_value={}):
                put(root / "jobs/bookings.json", dict(
                    ok=True, at=NOW, again_at=NOW + 180,
                    closing={"job-29m": NOW - 29 * 60, "job 31m/x": NOW - 31 * 60},
                ), mode=0o400)
                text = collector.snapshot(NOW, cache).decode("ascii")
                parsed = metrics.parse(text)
                self.assertEqual({metric.replace("ci_nodeb_", "ci_remote_") for metric in metrics.referenced(text)} - metrics.RESIDENT, set())
                by_reg = {row[1]["registration"]: float(row[2]) for row in parsed if row[0] == "ci_nodeb_bookings_closing_since_seconds"}
                self.assertEqual(by_reg, {"job-29m": NOW - 29 * 60, "job_31m_x": NOW - 31 * 60})
                self.assertFalse(NOW - by_reg["job-29m"] > 1800)
                self.assertTrue(NOW - by_reg["job_31m_x"] > 1800)

                (root / "jobs/bookings.json").unlink()
                put(root / "jobs/bookings.json", dict(ok=True, at=NOW + 60, again_at=NOW + 240, closing={}), mode=0o600)
                cleared = metrics.parse(collector.snapshot(NOW + 60, cache).decode("ascii"))
                self.assertFalse(any(row[0] == "ci_nodeb_bookings_closing_since_seconds" for row in cleared))

                (root / "jobs/bookings.json").unlink()
                put(root / "jobs/bookings.json", dict(ok=True, at=NOW, again_at=NOW + 180, closing={"job-stale": NOW - 2000}), mode=0o400)
                stale = metrics.parse(collector.snapshot(NOW + 901, cache).decode("ascii"))
                self.assertFalse(any(row[0] == "ci_nodeb_bookings_closing_since_seconds" for row in stale))

    def test_devslot_bypass_probe_metric_and_alert_do_not_page_or_leak_paths(self):
        rules_text = (SITE / "monitoring/rules.yml").read_text(encoding="utf-8")
        block = rules_text.split("- alert: NODEBDevSlotTestsBypassedTakt", 1)[1].split("\n      - alert:", 1)[0]
        self.assertIn("ci_remote_devslot_test_bypass_seconds > 0", block)
        self.assertIn(">= -60", block)
        self.assertIn("<= 3600", block)
        self.assertIn("severity: warning", block)
        self.assertIn("hook-reported test commands and zero takt submissions", block)
        self.assertNotIn("NODEBDevSlotTestsBypassedTakt", notice.FORWARD_WARNINGS)
        self.assertIn("ci_remote_devslot_test_bypass_seconds", metrics.RESIDENT)

        with tempfile.TemporaryDirectory() as scratch:
            home = Path(scratch).resolve()
            seat_dir = home / ".agent-infra-resident/resident-example-v1/lf-site/seat"
            seat_dir.mkdir(parents=True)
            self.assertIsNone(probe.seat_audit(str(home), now=NOW))

            audit_file = seat_dir / "last-test-audit.json"
            payload = dict(schema="agentinfra.lf-seat-test-audit/2", last_bypass_at=NOW - 120,
                           last_close_at=NOW - 60, last_close_verdict="clean",
                           routed=3, missed=0, takt_submitted=3, extra_path="/secret/test.py")
            put(audit_file, payload, mode=0o600)
            self.assertEqual(probe.seat_audit(str(home), now=NOW), NOW - 120)
            m = collector.resource_metrics({**resources(), "devslot_bypass": NOW - 120}, NOW)
            self.assertEqual(m["nodeb_devslot_test_bypass_seconds"], NOW - 120)
            self.assertTrue({"ci_" + key.split("{")[0].replace("nodeb_", "remote_") for key in m} <= metrics.RESIDENT)

            # Mode != 0600, hardlink > 1, old v1 schema, missing required fields, or future timestamp > now + 60 are rejected.
            audit_file.chmod(0o644)
            self.assertIsNone(probe.seat_audit(str(home), now=NOW))
            audit_file.chmod(0o600)
            hardlink = seat_dir / "link.json"
            os.link(audit_file, hardlink)
            self.assertIsNone(probe.seat_audit(str(home), now=NOW))
            hardlink.unlink()

            put(audit_file, dict(payload, last_bypass_at=NOW + 61), mode=0o600)
            self.assertIsNone(probe.seat_audit(str(home), now=NOW))
            # A future last_close_at must not hide a valid recent last_bypass_at.
            put(audit_file, dict(payload, last_bypass_at=NOW - 30, last_close_at=NOW + 7200), mode=0o600)
            self.assertEqual(probe.seat_audit(str(home), now=NOW), NOW - 30)
            put(audit_file, dict(schema="agentinfra.lf-seat-test-audit/1", at=NOW, bypass=1), mode=0o600)
            self.assertIsNone(probe.seat_audit(str(home), now=NOW))

            audit_file.unlink()
            audit_file.symlink_to("/etc/passwd")
            self.assertIsNone(probe.seat_audit(str(home), now=NOW))

    def test_dashboard_links_reach_a_served_location(self):
        from tests.test_proxy_recreate import _match_nginx_location, _parse_nginx_blocks

        config = (SITE / "proxy/default.conf").read_text()
        servers = _parse_nginx_blocks(config, "server")
        links = []

        def collect(row):
            if isinstance(row.get("url"), str):
                link = urlsplit(row["url"])
                if link.port in (18760, 18761):
                    links.append(link)
            return row

        from integration.render import fill
        text = (SITE / "monitoring/overview.json").read_text()
        json.loads(fill(text, CONSTANTS, "overview.json"), object_hook=collect)
        self.assertTrue(links)
        for link in links:
            with self.subTest(url=link.geturl()):
                server, = [body for _, body in servers if f'$http_host != "127.0.0.1:{link.port}"' in body]
                matched = _match_nginx_location(server, unquote(link.path) or "/")
                self.assertIsNotNone(matched)
                _, body = matched
                self.assertNotRegex(re.sub(r"\{[^{}]*\}", "", body), r"\breturn\s+[45]\d\d\b")

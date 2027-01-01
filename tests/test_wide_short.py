"""离线验收扩容短票，按真资源规则收票、起跑、推进时钟并归还。"""
import contextlib
import fcntl
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from integration import cutover_checks, hotfix, short_hold
from tests.test_generic_jobs import Base, resident, values

MIB, GIB = 2**20, 2**30
SOURCE = resident.ROOT / resident.FOLDER
JOB = "submit@submit#90.0#1"
RUN = "example-run-0001"


class WideShort(Base):
    def setUp(self):
        super().setUp()
        self.allow(phase="handed-over")
        now = int(time.time())
        self.put(self.far / "trial-budget.json", {"schema": "agent-infra.trial-budget/1", "limited": False, "at": now})
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.batch = {"activated_at": now-200, "renew_at": now+85000, "common_not_after": now+86200}
        self.stack.enter_context(mock.patch.object(self.J, "renewal", lambda: self.batch))
        stack = self.stack
        stack.enter_context(mock.patch.dict(sys.modules))
        stack.enter_context(mock.patch.object(sys, "path", [*self.R.path_of_side, *sys.path]))
        for name in ("authority", "bookings", "external_cfd", "given_back", "long_resources", "order_model",
                     "site_pool", "site_runner", "trial_budget"):
            sys.modules.pop(name, None)
        self.runner = importlib.import_module("site_runner")
        self.pool = self.runner.site_pool
        self.rules = importlib.import_module("authority")
        self.model = importlib.import_module("order_model")
        self.site = self.far / "nodeb-eval"
        self.folder = self.site / "runs" / RUN
        active = self.far / "nodeb/admission"
        active.mkdir(mode=0o700, parents=True, exist_ok=True)
        gate = active / "97.conf"
        gate.unlink(missing_ok=True)
        self.runner.write(gate, self.runner.gate_bytes(self.runner.CLOSED), mode=0o444)
        (self.far / "eval-long/site.lock").touch(mode=0o600, exist_ok=True)
        self.commits = self.top / "commitments"
        self.commits.mkdir(exist_ok=True)
        (self.commits / ".admission.lock").touch(exist_ok=True)
        self.ledger = self.top / "development.json"
        if not (self.top / "unit-parent").exists():
            (self.top / "unit-parent").mkdir()
        self.development()
        import lf_eval_light

        self.booked = dict(unrealized_memory=0, unrealized_root=0, unrealized_data=0, unrealized_cores=0,
                           io_ceiling_pct=80, until=int(time.time()) + 3600, peer_clearance="e10001")
        self.facts = dict(memory_available=100*GIB, swap_free=4*GIB, root_used=50*GIB, root_available=350*GIB,
                          data_available=350*GIB, data_used=50*GIB, idle_cores=[3], root_io_pct=1, data_io_pct=1)
        stack.enter_context(mock.patch.multiple(self.pool, SHORT_ROOT=self.site, BASE=self.far / "eval-long", UID=os.getuid(),
            Path=lambda path: self.top if path in ("/", "/data") else Path(path), facts=lambda _: self.facts,
            booked=lambda _: dict(self.booked), sibling_set=lambda n: {n, n+12}, long_gate=mock.Mock(),
            light_provider=lambda: lf_eval_light.EvalLight(importlib.import_module("pool"), self.pool.FIXED,
                self.ledger, lambda: "a"*64, group=self.top / "unit-parent/lf-dev-seat.service"),
            pinned_digest=lambda: "a"*64, admission_gap=lambda _: None))
        for module, values in (
                (importlib.import_module("bookings"), dict(COMMITMENTS=self.commits)),
                (importlib.import_module("external_cfd"), dict(UID=os.getuid(), BASE=self.far / "eval-long")),
                (self.runner, dict(BASE=self.site, ACTIVE=active, GATE=gate, UID=os.getuid(), load=self.load_order,
                    live_ep=lambda: "ep", load_gate=self.load_gate, launch_unit=mock.Mock(), unit_proved=mock.Mock(),
                    mem_available=lambda: self.facts["memory_available"])),
                (self.rules, dict(SYSTEM_SITE=self.site / "authority"))):
            stack.enter_context(mock.patch.multiple(module, **values))
        self.put(self.site / "score/clearance.json", {
            "schema": "agentinfra.peer-clearance/1", "source": "msg_" + "1"*12, "external_memory_mib": 0,
            "not_before": int(time.time()) - 30, "not_after": int(time.time()) + 3600,
        })
        self.main_lock = self.top / "physical-score.lock"
        self.main_lock.touch(exist_ok=True)
        found = self.main_lock.stat()
        self.book = {"folder": str(self.top), "main": self.main_lock.name, "files": {
            self.main_lock.name: [os.major(found.st_dev), os.minor(found.st_dev), found.st_ino]}}
        self.clock = SimpleNamespace(seconds=0, start=time.time())
        self.clock.time = lambda: self.clock.start + self.clock.seconds
        self.clock.monotonic = lambda: self.clock.seconds
        self.clock.sleep = lambda _: setattr(self.clock, "seconds", self.clock.seconds + 750)
        self.work = None
        self.load_workflow = self.runner.load_workflow
        stack.enter_context(mock.patch.object(self.runner, "load_workflow", self.workflow))

    def development(self, jobs=(), *, at=None):
        self.put(self.ledger, dict(schema="agentinfra.lf-dev-occupancy/1", generation="resident-example-v1",
                                  at=int(time.time()) if at is None else at, revision=1, jobs=list(jobs)))

    def raw(self, **updates):
        resources = {**dict(cpus=1, memory_mib=40960, disk_mib=12288, seconds=1800), **updates}
        return self.spec(team="team-alpha", environment="score-example", resources=resources)

    def load_order(self, run):
        order, authority, contract, env = self.rules.permit(self.site / "authority", run)
        return order, authority, self.model.pins(order, contract, authority), env

    def load_gate(self, expected, _):
        self.assertEqual(self.runner.GATE.read_bytes(), self.runner.gate_bytes(expected))
        return {"slot": {"Name": self.model.SLOT, "State": "Unclaimed", "Activity": "Idle"}}

    def workflow(self, *args):
        if self.work is None:
            flow = self.work = self.load_workflow(*args)
            self.stack.enter_context(mock.patch.multiple(flow, tools=lambda _: {"lock": self.book}, units=lambda: [],
                meminfo=lambda: {"MemAvailable": self.facts["memory_available"], "MemFree": 5*GIB,
                                 "SwapFree": self.facts["swap_free"]}, swapped_out=lambda: 0,
                host_limits=lambda _: {"memory.max": str(40*GIB), "memory.swap.max": "0"},
                layout=lambda order, s, ctx, stop: {"stage": str(ctx.stage), "memory_bytes": s["resources"]["memory_mib"]*MIB,
                                   "cpus": s["resources"]["cpus"], "cpu": list(ctx.cpus),
                                   "readonly": [], "lock": [], "argv": ["/bin/true"]},
                show=lambda _: {"ActiveState": "inactive", "Result": "success"},
                time=self.clock))
        return self.work

    def submit(self):
        self.assertEqual(self.J.submit(self.raw())["state"], "waiting")
        job = self.J.Job(RUN)
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        return job

    def check(self):
        return self.runner.rpc("check", dict(run=RUN, peers=[], a2_active=False))

    def test_a_stale_empty_development_list_still_counts_zero_other_runs(self):
        self.development(at=int(time.time()) - 600)
        self.submit()
        reply = self.check()
        self.assertEqual((reply["facts"]["other_runs"], reply["gaps"]), (0, []))

    def test_resource_bounds_and_fail_closed_occupancy(self):
        now = int(time.time())
        for resources, expected in ((dict(disk_mib=12288, seconds=1800), True), (dict(disk_mib=16385), False), (dict(seconds=1801), False)):
            with self.subTest(resources=resources):
                if expected:
                    self.assertEqual(self.J.where(self.J.S.parse(self.raw(**resources)), now), ("NODEB", "short"))
                else:
                    with self.assertRaises(self.J.S.Unsupported):
                        self.J.where(self.J.S.parse(self.raw(**resources)), now)
        self.submit()
        passed = self.check()
        self.assertEqual((passed["gaps"], passed["facts"]["other_runs"], passed["chosen"]), ([], 0, [3]))
        for changes, gap in (
                (dict(root_available=11*GIB), "root-free-20GiB"),
                (dict(root_used=288*GIB, root_available=112*GIB), "root-disk-75-percent"),
                (dict(memory_available=int(79.9*GIB)), "memory-before-80GiB"),
                (dict(swap_free=3*GIB-1), "swap-free-3GiB")):
            with self.subTest(gap=gap), mock.patch.dict(self.facts, changes):
                self.assertIn(gap, self.check()["gaps"])
        self.development([{"run": "seat-000001", "threads": [0, 2, 4, 5, 12, 14, 16, 17], "phase": "RESERVED"}])
        self.assertEqual(self.check()["facts"]["other_runs"], 1)
        self.assertIn("forty-gib-score-runs-alone", self.check()["gaps"])
        self.put(self.ledger, b"{")
        self.assertIsNone(self.check()["facts"]["other_runs"])
        self.assertIn("forty-gib-score-runs-alone", self.check()["gaps"])
        self.development()
        long = self.far / "eval-long/authority/approvals/long-000001/long-grant.json"
        self.put(long, {"schema": "agentinfra.long-grant/1", "run": long.parent.name, "cutoff": now + 60})
        self.assertEqual(self.check()["facts"]["other_runs"], 1)
        self.assertIn("forty-gib-score-runs-alone", self.check()["gaps"])
        long.unlink()
        long.parent.rmdir()
        prior = self.site / "runs/short-000002/armed.json"
        self.put(prior, {"scope": {"limits": {"memory_mib": 2048}}})
        self.assertEqual(self.check()["facts"]["other_runs"], 1)
        self.assertIn("forty-gib-score-runs-alone", self.check()["gaps"])
        prior.unlink()
        prior.parent.rmdir()
        original = self.commits / "original-run.json"
        self.put(original, {"phase": "running", "reserved_gib": 1, "cpus": [5, 17]})
        self.assertEqual(self.check()["facts"]["other_runs"], 1)
        self.assertIn("forty-gib-score-runs-alone", self.check()["gaps"])
        original.unlink()
        with mock.patch.object(self.work, "tools", return_value={"lock": None}):
            self.assertIn("exclusive-short-requires-score-lock", self.check()["gaps"])
        with self.main_lock.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn("shared-lock-busy", self.check()["gaps"])

    def test_the_target_data_device_has_its_own_headroom_and_stop_line(self):
        pool = importlib.import_module("pool")
        req = pool.Booking("short", RUN, (3,), 40*GIB, 32*MIB, 12*GIB)
        sibling = lambda n: {n, n+12}
        outcomes = ((100, 300, []), (288, 112, ["data-disk-75-percent"]),
                    (50, 15, ["data-disk-75-percent", "data-free-4GiB"]))
        for used, available, gaps in outcomes:
            with self.subTest(used=used, available=available):
                facts = {**self.facts, "data_used": used*GIB, "data_available": available*GIB}
                self.assertEqual(pool.fit([req], req, facts, self.booked, sibling, set(), same_device=False)["gaps"], gaps)
        order = dict(limits=dict(disk_mib=12288))
        with mock.patch.object(self.runner, "occupancy", side_effect=[12*GIB-1, 12*GIB]):
            self.assertEqual(self.runner.disk_stop(order, self.site), (12*GIB-1, 12*GIB, False))
            self.assertEqual(self.runner.disk_stop(order, self.site), (12*GIB, 12*GIB, True))

    def test_downgrade_waits_for_the_new_only_queue_entries(self):
        live = SimpleNamespace(roots={"mac": self.mac}, table={"from": "v2.3.3", "to": "v2.3.4",
                                                              "rows": [{"name": hotfix.SHORT_POLICY}]})
        small = self.spec(key="ALPHA#2", run="small-run-0001")
        self.assertEqual(self.J.submit(small)["state"], "waiting")
        hotfix.rollback_waiting(live)
        with mock.patch.object(self.J, "take_in", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            self.J.submit(self.raw())
        with self.assertRaisesRegex(ValueError, "规格还没保存"):
            hotfix.rollback_waiting(live)
        self.assertEqual(self.J.submit(self.raw())["state"], "waiting")
        with self.assertRaisesRegex(ValueError, RUN):
            hotfix.rollback_waiting(live)
        self.assertEqual(self.J.cancel(self.J.Job(RUN))["state"], "cancelled")
        hotfix.rollback_waiting(live)

    def test_wide_approval_leaves_room_before_the_first_possible_renewal(self):
        now = int(time.time())
        self.assertEqual(self.J.submit(self.raw())["state"], "waiting")
        job = self.J.Job(RUN)
        approval = json.loads(self.J.short_papers(job, now)["approval.json"])
        self.assertEqual(approval["not_after"], self.batch["common_not_after"] - 4*3600 - 300)
        self.batch.update(common_not_after=now + 2500, renew_at=now + 1300)
        with self.assertRaisesRegex(self.J.Later, "next identity cut"):
            self.J.short_papers(job, now)

    def test_a_generic_score_runs_25_minutes_then_returns_with_the_same_receipt(self):
        job = self.submit()
        order, _, scope, _ = self.load_order(RUN)
        self.addCleanup(lambda: self.work.marker(order).unlink(missing_ok=True) if self.work else None)
        now = int(time.time())
        ticket = self.runner.rpc("arm", dict(run=RUN, job=JOB, scope=scope, a2_active=False, peers=[], deadline=now + 3300))
        self.assertTrue(ticket["armed"], ticket.get("gaps"))
        self.assertEqual(ticket["ticket"]["return_by"] - ticket["ticket"]["starts_by"], 1915)
        claim = dict(globaljobid=JOB, remotehost=self.model.SLOT, jobstatus=2, numjobstarts=1, numshadowstarts=1)
        self.assertTrue(self.runner.rpc("start", dict(run=RUN, job=JOB, claim=claim))["observing"])
        self.runner.launch_unit.assert_called_once()
        self.assertEqual(self.J.step(job)["state"], "running")
        begin = int(self.clock.time() * 1000)

        def process(argv, stdin, stdout, **_):
            self.assertEqual(argv[0], "/usr/bin/systemd-run")
            self.assertTrue({"--property=MemorySwapMax=0", "--property=RuntimeMaxSec=1800",
                             "--property=CPUAffinity=3", "--property=CPUQuota=100%",
                             f"--property=MemoryMax={40*GIB}"} <= set(argv))
            self.assertEqual(os.fstat(stdin).st_ino, self.main_lock.stat().st_ino)
            for event in ("locked", "checked", "started"):
                os.write(stdout, (json.dumps({"event": event, "cgroup": "/test", "already_here": [], "ms": begin}) + "\n").encode())

            def poll():
                with self.main_lock.open("rb") as lock, self.assertRaises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if self.clock.seconds >= 1500 and child.returncode is None:
                    out = self.folder / "stage/out/job/sub/result.json"
                    self.put(out, b'{"score":0}\n')
                    with (self.folder / "guard.jsonl").open("a") as stream:
                        stream.write(json.dumps({"event": "finished", "ms": begin + 1500000, "cpu_usec": 10**9,
                                                "memory_peak": 38*GIB, "memory_events": {}}) + "\n")
                    child.returncode = 0
                return child.returncode
            child = SimpleNamespace(poll=poll, returncode=None)
            return child

        with mock.patch.object(self.runner, "time", self.clock), mock.patch.object(self.work, "subprocess", SimpleNamespace(
                Popen=process, SubprocessError=OSError)):
            report = self.runner.monitor(RUN)
        self.assertEqual((report["outcome"], report["usage"]["wall_seconds"]), ("ok", 1500))
        with self.main_lock.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finish = dict(globaljobid=JOB, cirunid=RUN, agentinfracontractsha256=scope["contract"], jobstatus=4,
                      numjobstarts=1, remotehost=None, lastremotehost=self.model.SLOT, source="history", at=int(time.time()))
        self.assertTrue(self.runner.rpc("close", dict(run=RUN, job=JOB, native=finish))["returned"])
        self.put(self.short / "runs" / RUN / "finished.json", {"state": "verified", "job": JOB, "starts": 1})
        self.assertEqual(self.J.step(job)["state"], "returned")
        self.assertEqual((job.path / "returned/files/sub/result.json").read_bytes(), b'{"score":0}\n')
        self.assertEqual(json.loads((job.path / "receipt.json").read_bytes())["usage"]["wall_seconds"], 1500)

"""开发位现场：team-alpha 侧的占用判断、team-alpha 票的读法、从开位到归还的整条路。控制侧源码不在仓库里时，后两组跳过。"""
from tests.runtime_fixture import RUNTIME
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
SLOT = RUNTIME / "dev-slot"
SITE_SLOT = HERE.parent/"config/dual-host-example/dev-slot"
CONTROL = Path(os.environ.get("LF_CONTROL", SLOT/"control"))
sys.path[:0] = [str(SLOT/"site-eval"), str(SLOT/"site"), str(CONTROL)]
sys.path.append(str(SLOT.parent/"resident/remote/eval-long/code"))   # original_entrance, given_back
sys.path.append(str(SLOT.parent/"resident/shared"))    # what given_back needs
import lf_eval_light as light
from lf_fixed_cores import CORES, threads

from tests import lane_papers as papers

READY = (CONTROL/"lf_protocol.py").is_file()


class Pool:
    Row = namedtuple("Row", "role run cores memory root data reflected")

    @classmethod
    def Booking(cls, role, run, *rest):
        if " " in run:
            raise ValueError("run")
        return cls.Row(role, run, *rest)


class Light(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.p, self.g = Path(self.t.name)/"dev-occupancy.json", Path(self.t.name)/"app.slice/lf-dev-seat.service"
        self.g.parent.mkdir()
        self.x = light.EvalLight(Pool, CORES, self.p, lambda: "a"*64, clock=lambda: 1000, group=self.g)

    def tearDown(self):
        self.t.cleanup()

    def put(self, jobs, at=1000, **more):
        self.p.unlink() if self.p.exists() else None
        self.p.write_text(json.dumps(dict(dict(schema=light.SCHEMA, generation=light.GENERATION, at=at, revision=7, jobs=jobs), **more)))
        self.p.chmod(0o444)

    def group(self, populated):
        self.g.mkdir(exist_ok=True)
        (self.g/"cgroup.events").write_text("populated %s\nfrozen 0\n" % populated)

    def booked(self):
        return self.x.view_locked("arm", {})["booking"]

    def full(self, run, cores=(0, 2, 4, 5)):
        v = self.x.view_locked("arm", {})
        b, rest = v["booking"], [6, 7, 8, 9, 18, 19, 20, 21] if run == light.UNKNOWN else []       # 不知道在哪几个核，八个都让
        self.assertEqual((b.run, b.cores, b.memory, b.reflected, v["protected_threads"]), (run, cores, 16512 << 20, (0, 0, 0), rest))
    job = dict(run="lf-seat-000001", phase="ACTIVE", threads=[0, 2, 4, 5, 12, 14, 16, 17])

    def test_exclusive_requires_a_readable_empty_list_and_empty_group(self):
        self.group(0)
        self.put([], at=400)
        self.assertTrue(self.x.idle_for_exclusive())
        for jobs, at, populated in (([self.job], 400, 0), ([], 400, 1), ([], 1001, 0)):
            with self.subTest(jobs=jobs, at=at, populated=populated):
                self.put(jobs, at=at)
                self.group(populated)
                self.assertFalse(self.x.idle_for_exclusive())
        self.p.unlink()
        self.assertFalse(self.x.idle_for_exclusive())
        self.p.write_text("{")
        self.p.chmod(0o444)
        self.assertFalse(self.x.idle_for_exclusive())
        for invalid in (dict(schema="other"), dict(generation="other"), dict(revision=-1)):
            self.put([], at=400, **invalid)
            self.assertFalse(self.x.idle_for_exclusive())
        self.put([], at=400)
        self.p.chmod(0o666)
        self.assertFalse(self.x.idle_for_exclusive())

    def test_fresh_list_is_believed(self):
        self.group(0)
        self.put([], at=980)
        self.assertIsNone(self.booked())
        self.group(1)                                           # 单子上没有票，单元里却还有进程：没证实退净，照全避让
        self.full(light.UNKNOWN)
        (self.g/"cgroup.events").unlink()
        self.g.rmdir()
        self.assertIsNone(self.booked())
        self.group(1)
        self.put([self.job], at=980)
        self.full("lf-seat-000001")
        self.put([dict(self.job, threads=threads([0, 6, 7, 9]))])
        self.full("lf-seat-000001", (0, 6, 7, 9))

    def test_same_generation_as_the_site(self):
        self.assertIs(light.FOLLOWS_POOL, True)
        if READY:
            from lf_protocol import GEN
            self.assertEqual(light.GENERATION, GEN)

    def test_no_usable_list_asks_the_control_group(self):
        def bad():
            yield lambda: self.p.unlink() if self.p.exists() else None
            yield lambda: self.put([], at=979)
            yield lambda: self.put([self.job], at=979)
            yield lambda: self.put([], at=1001)
            yield lambda: self.put([], schema="other")
            yield lambda: self.put([self.job], generation="another-generation")
            yield lambda: self.put([self.job], revision=-1)
            yield lambda: self.p.chmod(0o666)
            yield lambda: self.put([self.job, self.job])
        for make in bad():
            make()
            if self.g.exists():
                (self.g/"cgroup.events").unlink()
                self.g.rmdir()
            self.assertIsNone(self.booked())                    # 单元不在，没有进程，不扣
            self.group(0)
            self.assertIsNone(self.booked())
            self.group(1)
            self.full(light.UNKNOWN)
            (self.g/"cgroup.events").write_text("nonsense")
            self.full(light.UNKNOWN)

    def test_both_unreadable_costs_everything(self):
        self.x.group = Path(self.t.name)/"other-layout/lf-dev-seat.service"
        self.full(light.UNKNOWN)

    def test_unknown_threads_or_name_cost_everything(self):
        for wrong in ([1, 2, 3, 4], threads([1, 2, 4, 5]), [0, 2, 4, 5, 12, 14, 16], [0, 2, 4, 5], threads([0, 2, 4]), threads([0, 2, 4, 5, 6]), threads([0, 2, 4, 10])):
            self.put([dict(self.job, threads=wrong)])
            self.full(light.UNKNOWN)
        self.put([dict(self.job, run="bad name")])
        self.full(light.UNKNOWN)

    def test_never_vetoes(self):
        self.assertIs(self.x.apply_locked("start", {}, 0, "", None, [], {}), True)


@unittest.skipUnless(READY, "控制侧源码不在")
class Facts(unittest.TestCase):
    def setUp(self):
        from lf_eval_facts import EvalFacts
        self.t = tempfile.TemporaryDirectory()
        r = self.r = Path(self.t.name).resolve()
        for d in ("nodeb-eval/runs", "nodeb-eval/authority/approvals", "eval-long/runs", "eval-long/authority/approvals", "w"):
            (r/d).mkdir(parents=True)
        self.alive, self.end = False, 5000
        self.lim = dict(cpus=2, memory_mib=8192, disk_mib=1000)

        def permit(run):
            if run.startswith("old"):
                raise ValueError("workflow disabled")
            return dict(limits=self.lim), dict(not_after=self.end), "", {}
        self.f = EvalFacts(r/"nodeb-eval", r/"eval-long", r/"w", permit, lambda run: (dict(limits=dict(self.lim, cpus=4)), {}, dict(return_by=self.end, cutoff=self.end), "d"*64),
                           lambda v: dict(cores=[1, 2, 3, 4], protected_threads=[0, 12], root_mib=512, exclusive_scope="cores"),
                           lambda c: {c % 12, c % 12+12}, lambda run: self.alive, "1:1", lambda p: "1:1")

    def tearDown(self):
        self.t.cleanup()

    def short(self, run="short-0001", mode=0o400):
        d = self.r/"nodeb-eval/runs"/run
        d.mkdir()
        (d/"armed.json").write_text(json.dumps(dict(scope=dict(run=run, contract="c"*64, limits=self.lim), return_by=self.end, cpus=[4, 6], affinity=[4, 6, 16, 18])))
        (d/"armed.json").chmod(mode)
        return d

    def test_open_ticket_and_its_end(self):
        d = self.short()
        row, = self.f.rows(1000)[0]
        self.assertEqual((row["phase"], row["cores"], row["protected_threads"], row["memory_peak_bytes"]), ("RESERVED", [4, 6], [16, 18], 8 << 30))
        (d/"terminal.json").write_text('{"a":1}')
        self.assertEqual(self.f.rows(1000)[0], [])

    def test_result_with_fractions_ends_the_ticket(self):
        end = self.short()/"terminal.json"
        end.write_text('{"exit_code": 0, "usage": {"wall_seconds": 12.75}}')
        self.assertEqual(self.f.rows(1000)[0], [])
        for bad in ("[1.5]", "{"):                              # still has to be one JSON object
            end.write_text(bad)
            self.assertRaises(ValueError, self.f.rows, 1000)
        end.write_text('{"wall_seconds": 1.5}')
        end.chmod(0o622)                                        # and still protected
        self.assertRaises(ValueError, self.f.rows, 1000)

    def test_unreadable_ticket_makes_the_seat_wait(self):
        from lf_protocol import Wait
        self.short(mode=0o622)
        self.assertRaises(Wait, self.f.rows, 1000)

    def test_overdue_ticket(self):
        from lf_protocol import Wait
        self.short()
        self.assertEqual(self.f.rows(self.end+601)[0], [])
        self.alive = True
        self.assertRaises(Wait, self.f.rows, self.end+601)

    def test_signed_ticket_still_to_come(self):
        from lf_protocol import Wait
        for n in ("next-0001", "old-0001"):
            (self.r/"nodeb-eval/authority/approvals"/n).mkdir()
        self.assertEqual(self.f.rows(1000)[1], dict(memory=(8192+128) << 20, root=1032 << 20, data=0, cores=2))
        self.assertEqual(self.f.promised, set())                # a short one chooses when it starts
        (self.r/"eval-long/authority/approvals/long-0001").mkdir()
        self.f.rows(1000)
        self.assertEqual(self.f.promised, {0, 1, 2, 3, 4, 12, 13, 14, 15, 16})
        whole = self.f.rows(1000)
        (self.r/"eval-long/runs/long-0001").mkdir()                     # made when it was signed; nothing of it was taken yet
        self.assertEqual((self.f.rows(1000), self.f.promised), (whole, {0, 1, 2, 3, 4, 12, 13, 14, 15, 16}))
        self.assertEqual((self.f.rows(self.end)[1]["cores"], self.f.promised), (0, set()))       # too late to start
        (self.r/"eval-long/runs/long-0001/bound.json").touch()
        self.assertEqual([r["run"] for r in self.f.rows(1000)[0]], ["long-0001"])
        (self.r/"eval-long/runs/long-0001").chmod(0)
        try:
            self.assertRaises((OSError, Wait), self.f.rows, 1000)
        finally:
            (self.r/"eval-long/runs/long-0001").chmod(0o700)

    def test_a_ticket_for_the_whole_node_counts_as_that_from_its_signature_on(self):
        from lf_protocol import Wait
        (self.r/"eval-long/authority/approvals/long-0001").mkdir()
        real = self.f.reservation
        for scope in ({}, dict(exclusive_scope="node"), dict(exclusive_scope=None)):
            self.f.reservation = lambda v: {**{k: x for k, x in real(v).items() if k != "exclusive_scope"}, **scope}
            for folder in (False, True):                        # before and after the empty folder of its Run is there
                with self.subTest(scope=scope, folder=folder):
                    if folder:
                        (self.r/"eval-long/runs/long-0001").mkdir()
                    self.assertRaisesRegex(Wait, "whole node", self.f.rows, 1000)
                    self.assertEqual(self.f.rows(self.end)[1]["cores"], 0)      # too late to start
                    if folder:
                        (self.r/"eval-long/runs/long-0001/bound.json").touch()
                        self.assertRaisesRegex(Wait, "whole node", self.f.rows, 1000)
                        (self.r/"eval-long/runs/long-0001/bound.json").unlink()
                        (self.r/"eval-long/runs/long-0001").rmdir()

    def test_a_replacement_that_was_cut_short_makes_the_seat_wait(self):
        """Whatever lies in it, however late it is, and whatever the Run has left in runs/."""
        from lf_protocol import Wait
        for name in ("nodeb-eval", "eval-long"):
            base = self.r/name
            for old in papers.leftovers(base, "next-0001"):
                for now in (1000, 2**41):
                    self.assertRaisesRegex(Wait, "cut short: next-0001", self.f.rows, now)
            (base/"authority/approvals/.next-0001.old").mkdir()
            for runs in papers.records(base, "next-0001", 1000):
                with self.subTest(name, runs=runs):
                    self.assertRaisesRegex(Wait, "cut short: next-0001", self.f.rows, 1000)
            (base/"authority/approvals/.next-0001.old").rmdir()
            (base/"authority/approvals/.next-0002.new").mkdir()                     # never in place
            self.f.rows(1000)

    def test_a_signed_ticket_that_cannot_be_read_makes_the_seat_wait(self):
        from lf_protocol import Wait
        (self.r/"nodeb-eval/authority/approvals/next-0001").mkdir()
        for why, waits in ((PermissionError(13, "no"), True), (OSError(5, "io"), True), (FileNotFoundError(2, "half copied"), False)):
            with self.subTest(why):
                def permit(run):
                    raise why
                self.f.permit = permit
                if waits:
                    self.assertRaisesRegex(Wait, "next-0001", self.f.rows, 1000)
                else:
                    self.assertEqual(self.f.rows(1000)[1]["cores"], 0)


@unittest.skipUnless(READY, "控制侧源码不在")
class Sampler(unittest.TestCase):
    """原入口的登记怎么扣进开发位选核。登记本身的读法在 test_bookings。"""
    NOW = 1798574400                                            # 2026-12-29 20:00 UTC

    def setUp(self):
        from original_entrance import OriginalEntrance
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name).resolve()
        (self.d/".admission.lock").touch(mode=0o600)
        self.read = OriginalEntrance(self.d)

    def put(self, name="a", **row):
        (self.d/(name+".json")).write_text(json.dumps(row))
        (self.d/(name+".json")).chmod(0o600)

    def test_old_short_and_long_tickets_still_hold_their_places(self):
        from lf_eval_facts import SiteSampler
        from lf_nodeb import Endpoint
        from lf_protocol import decode, encode

        row = dict(run="eval-0001", contract_sha256="c"*64)
        eval_facts = SimpleNamespace(promised=set(), rows=lambda now: ([row], dict(memory=0, root=0, data=0, cores=0)))
        station = mock.Mock()
        sample = SiteSampler(station, None, mock.Mock(), eval_facts, lambda: self.NOW, self.read)
        endpoint = Endpoint({}, mock.Mock(verify_binding=lambda: True))
        with mock.patch("lf_nodeb.dispatch", side_effect=lambda packet, ctx: sample(dict(entries=[]))):
            for lane in ("eval_short", "eval_long"):
                row["kind"] = lane
                for phase in (None, "RESERVED", "EXITING", "RETAINED", "ACTIVE"):
                    with self.subTest(lane=lane, phase=phase):
                        row.pop("phase", None)
                        if phase is not None:
                            row["phase"] = phase
                        # The oldest form did not carry a memory reservation. Even an ACTIVE one blocks the seat.
                        self.assertEqual(decode(endpoint.handle(encode(dict(op="enter")), "R", None))["code"], "BUSY")
        station.assert_not_called()

    def test_a_readable_active_old_ticket_reaches_the_normal_resource_check(self):
        from lf_eval_facts import SiteSampler
        from lf_protocol import MIB, Wait
        row = dict(run="eval-0001", contract_sha256="c"*64, phase="ACTIVE", memory_peak_bytes=24576*MIB)
        eval_facts = SimpleNamespace(promised=set(), rows=lambda now: ([row], dict(memory=0, root=0, data=0, cores=0)))
        facts = dict(idle_cores=[], siblings={}, manager_cores=0, memory_available=1, root_available=1,
                     data_available=1, root_used=1, root_device="a", data_device="a")
        station = lambda r: lambda ledger: ({}, dict(facts))
        sample = SiteSampler(station, SimpleNamespace(facts=None, sibling_set=None), lambda now: {}, eval_facts, lambda: self.NOW, self.read)
        with mock.patch("lf_eval_facts.measure", side_effect=lambda peers, read: (read(), {})):
            for lane in ("eval_short", "eval_long"):
                row["kind"] = lane
                ledger = dict(entries=[])
                sample(ledger)
                self.assertEqual(ledger["entries"], [row])
            row.update(kind="eval_short", memory_peak_bytes=40960*MIB)
            with self.assertRaisesRegex(Wait, "exclusive short job"):
                sample(dict(entries=[]))

    def test_sampler_takes_them_out_and_takes_nothing_when_unsure(self):
        from lf_eval_facts import SiteSampler
        class LaneSampler:
            promised = {0, 12}
            def rows(self, now): return [], dict(memory=0, root=0, data=0, cores=0)
        facts = lambda: dict(idle_cores=list(range(12)), siblings={str(n): [n, n+12] for n in range(12)}, manager_cores=0, memory_available=1, root_available=1,
                             data_available=1, root_used=1, root_device="a", data_device="a")
        s = SiteSampler(lambda r: lambda ledger: ({}, facts()), type("R", (), dict(facts=0, sibling_set=0)), lambda now: {}, LaneSampler(), lambda: self.NOW, self.read)
        self.put(phase="running", lanes=1, reserved_gib=10, cpus="5,17", assigned_cpus=[5], excluded_siblings=[17])
        seen = s(dict(entries=[]))[1]
        self.assertEqual((seen["idle_cores"], seen["held_threads"], s.why), ([1, 2, 3, 4, 6, 7, 8, 9], [0, 5, 12, 17], None))
        self.put(phase="new word")
        seen = s(dict(entries=[]))[1]
        self.assertEqual((seen["idle_cores"], seen["held_threads"]), ([], None))
        self.assertIn("a.json", s.why)
        self.put(phase="running", lanes=1, reserved_gib=16, reserved_bytes=16 << 30, cpus="5,17", assigned_cpus=[5], excluded_siblings=[17])
        self.addCleanup(self.d.chmod, 0o700)
        self.d.chmod(0o300)                                     # its lock can still be read, the list of registrations cannot
        seen = s(dict(entries=[]))[1]
        self.assertEqual((seen["idle_cores"], seen["held_threads"]), ([], None))
        self.assertIn("the folder", s.why)
        self.d.chmod(0o700)
        self.assertEqual(s(dict(entries=[]))[1]["idle_cores"], [1, 2, 3, 4, 6, 7, 8, 9])
        (self.d/"a.json").unlink()                              # readable and empty: nobody holds anything
        self.assertEqual((s(dict(entries=[]))[1]["idle_cores"], s.why), (list(range(1, 10)), None))
        self.put(phase="running", lanes=1, reserved_gib=10, cpus="10,22", assigned_cpus=[10], excluded_siblings=[22])
        seen = s(dict(entries=[]))[1]                           # original work on 10/22 is recognized without error and keeps 0-9 untouched
        self.assertEqual((seen["idle_cores"], seen["held_threads"], s.why), ([1, 2, 3, 4, 5, 6, 7, 8, 9], [0, 10, 12, 22], None))

    def test_closing_registration_keeps_cores_taken_in_site_sampler(self):
        import original_entrance, shutil
        from lf_eval_facts import SiteSampler
        class Workload:
            promised = {0, 12}
            def rows(self, now): return [], dict(memory=0, root=0, data=0, cores=0)
        facts = lambda: dict(idle_cores=list(range(12)), siblings={str(n): [n, n+12] for n in range(12)}, manager_cores=0, memory_available=1, root_available=1,
                             data_available=1, root_used=1, root_device="a", data_device="a")
        s = SiteSampler(lambda r: lambda ledger: ({}, facts()), type("R", (), dict(facts=0, sibling_set=0)), lambda now: {}, Workload(), lambda: self.NOW, self.read)
        with tempfile.TemporaryDirectory() as cg:
            cgroup = Path(cg).resolve()
            unit = cgroup / "user/a.service"
            unit.mkdir(parents=True)
            (unit / "cgroup.events").write_text("populated 0\nfrozen 0\n")
            info = unit.stat()
            with mock.patch.object(original_entrance, "CGROUPS", cgroup):
                self.put(phase="running", lanes=1, reserved_gib=10, cpus="5,17", assigned_cpus=[5], excluded_siblings=[17],
                         control_group="/user/a.service", cgroup_dev=info.st_dev, cgroup_inode=info.st_ino)
                seen = s(dict(entries=[]))[1]
                self.assertEqual((seen["idle_cores"], seen["held_threads"], s.why), ([1, 2, 3, 4, 6, 7, 8, 9], [0, 5, 12, 17], None))
                shutil.rmtree(unit)
                seen = s(dict(entries=[]))[1]
                self.assertEqual((seen["idle_cores"], seen["held_threads"], s.why), ([1, 2, 3, 4, 6, 7, 8, 9], [0, 5, 12, 17], None))
                unit.mkdir()
                seen = s(dict(entries=[]))[1]
                self.assertEqual((seen["idle_cores"], seen["held_threads"]), ([], None))
                self.assertIn("a.json", s.why)


@unittest.skipUnless(READY, "控制侧源码不在")
class OccupancyRelease(unittest.TestCase):
    """Real ledger, shared lock and publication, with a local imitation of cgroup.events."""
    def setUp(self):
        from lf_booking_put import PatientStore
        from lf_site_book import SiteBook
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()
        lock = root/"site.lock"
        lock.touch(mode=0o600)
        self.state = PatientStore(root, lock)
        self.path = root/"dev-occupancy.json"
        self.now = 1000
        self.clock = lambda: self.now
        self.book = SiteBook(self.state, self.path, self.clock)
        self.run = "seat-000001"
        self.entry = dict(kind="lf_dev", run=self.run, phase="EXITING", contract_sha256="a"*64,
                          cores=list(CORES), protected_threads=[n+12 for n in CORES], memory_peak_bytes=16<<30)
        with self.state.transaction(initialize=dict(snapshot_v1=dict(revision=1, site="nodeb", entries=[self.entry]),
                                                    runs={self.run:{"state":"EXITED"}})):
            pass
        self.group = root/light.UNIT
        group = mock.patch.object(light, "GROUP", str(self.group))
        group.start()
        self.addCleanup(group.stop)
        with self.book.atomic():
            pass
        self.old = self.path.read_bytes()

    def free(self):
        with self.book.atomic() as (ledger, db):
            ledger["entries"][0]["phase"] = "RETAINED"
            db["runs"][self.run]["state"] = "FREED"

    def listed(self):
        return json.loads(self.path.read_bytes())

    def test_failed_publication_leaves_an_empty_list_without_committing_the_new_seat(self):
        self.free()
        self.book.refresh_returned()
        self.now += 600
        empty = self.path.read_bytes()
        before = self.state.read()
        run = "seat-000002"
        with mock.patch("lf_site_book.swap", side_effect=OSError("disk full")):
            with self.assertRaises(OSError), self.book.atomic() as (ledger, db):
                ledger["entries"].append(dict(self.entry, run=run, phase="RESERVED"))
                db["runs"][run] = {"state": "ARMED"}
        self.assertEqual(self.path.read_bytes(), empty)
        self.assertEqual(self.state.read(), before)

    def test_resident_clears_the_last_return_without_another_request(self):
        from lf_site_service import Service
        service = Service.__new__(Service)
        service.book, service.clock = self.book, self.clock
        service.private = SimpleNamespace(read=lambda: {"steps":{},"box":None})
        service.endpoint = SimpleNamespace(tick=lambda: None, deliver_usage=lambda: None)
        service.reconcile = service.measure_disk = lambda: None
        service.listen = lambda *args: None
        service.box_sock = None
        service.seen_dead, service.alert = {}, mock.Mock()
        service.offering, service.stopping = threading.RLock(), threading.Event()
        ready = threading.Event()
        thread = threading.Thread(target=service.run, kwargs={"ready":ready.set})
        thread.start()
        try:
            self.assertTrue(ready.wait(2))
            self.free()
            end = time.monotonic()+4
            while self.listed()["jobs"] and time.monotonic()<end:
                time.sleep(.05)
            self.assertEqual((self.listed()["revision"], self.listed()["jobs"]), (2, []))
        finally:
            service.stopping.set()
            thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        service.alert.assert_not_called()

    def test_failed_ledger_commit_keeps_the_old_occupancy(self):
        with mock.patch("lf_store.publish", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.free()
        self.book.refresh_returned()
        self.assertEqual(self.state.read()["runs"][self.run]["state"], "EXITED")
        self.assertEqual(self.path.read_bytes(), self.old)

    def test_unreadable_ledger_or_failed_sync_cannot_clear_occupancy(self):
        self.free()
        with mock.patch("lf_store.read_image", side_effect=ValueError("torn ledger")), self.assertRaises(ValueError):
            self.book.refresh_returned()
        with mock.patch("lf_site_book.os.fsync", side_effect=OSError("ledger sync failed")), self.assertRaises(OSError):
            self.book.refresh_returned()
        self.assertEqual(self.path.read_bytes(), self.old)
        self.book.refresh_returned()
        self.assertEqual(self.listed()["jobs"], [])

    def test_restarts_clear_once_and_retry_a_failed_write(self):
        from lf_site_book import SiteBook
        self.free()
        committed = self.state.path.read_bytes()
        after_restart = SiteBook(self.state, self.path, self.clock)
        with mock.patch("lf_site_book.swap", side_effect=OSError("disk full")), self.assertRaises(OSError):
            after_restart.refresh_returned()
        self.assertEqual(self.path.read_bytes(), self.old)
        after_restart.refresh_returned()
        empty = self.path.read_bytes()
        self.now += 6
        SiteBook(self.state, self.path, self.clock).refresh_returned()
        self.assertEqual((self.listed()["revision"], self.listed()["jobs"]), (2, []))
        self.assertEqual((self.path.read_bytes(), self.state.path.read_bytes()), (empty, committed))

    def test_refresh_rechecks_after_a_new_booking_takes_the_lock(self):
        from lf_site_book import occupancy
        self.free()
        first_read = threading.Event()
        parsed = light.read
        def noticed(*args):
            result = parsed(*args)
            first_read.set()
            return result
        new_run = "seat-000002"
        with ThreadPoolExecutor(max_workers=1) as workers, mock.patch.object(light, "read", noticed):
            with self.state.transaction() as db:
                refresh = workers.submit(self.book.refresh_returned)
                self.assertTrue(first_read.wait(2))
                # The new arm holds site.lock and publishes its reservation before committing it.
                ledger = db["snapshot_v1"]
                ledger["entries"].append(dict(self.entry,run=new_run,phase="RESERVED"))
                ledger["revision"] += 1
                db["runs"][new_run] = {"state":"ARMED"}
                self.book.write(occupancy(ledger, db, self.now))
            refresh.result(timeout=3)
        self.assertEqual([j["run"] for j in self.listed()["jobs"]], [new_run])

    def test_live_or_unreadable_cgroup_keeps_the_old_occupancy(self):
        self.free()
        self.group.mkdir()
        events = self.group/"cgroup.events"
        for content in ("populated 1\nfrozen 0\n", "unreadable\n"):
            with self.subTest(content=content):
                events.write_text(content)
                self.book.refresh_returned()
                with self.book.atomic():
                    pass
                self.assertEqual(self.path.read_bytes(), self.old)
        events.write_text("populated 0\nfrozen 0\n")
        self.book.refresh_returned()
        self.assertEqual(self.listed()["jobs"], [])


@unittest.skipUnless(READY, "控制侧源码不在")
class Site(unittest.TestCase):
    """真进程走一遍：报价、记账、放行、起跑、续命、停、归还。"""
    def setUp(self):
        import lf_protocol as q
        from lf_site_client import SiteClient
        self.q = q
        self.t = tempfile.TemporaryDirectory(prefix="b", dir=os.environ.get("TMPDIR"))
        self.root = Path(self.t.name).resolve()/"r"
        (self.root/"fake").mkdir(parents=True)
        self.log = open(Path(self.t.name)/"site.log", "wb")
        self.site = None
        self.start()
        self.client, self.papers = SiteClient(self.call), {}
        self.profiles = q.decode(q.encode(json.loads((SITE_SLOT/"site-authority/site-profiles.json").read_text())))

    def tearDown(self):
        self.kill()
        box = self.note("box.json")
        if box:
            try:
                os.kill(box["pid"], signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.log.close()
        self.t.cleanup()

    def start(self):
        code = ("import runpy, sys; path = sys.argv.pop(1); "
                "sys.path[:0] = [sys.argv.pop(1), sys.argv.pop(1), sys.argv[2]]; "
                "import lf_site_service; lf_site_service.seat_pool = lambda: lf_site_service.POOL; "
                "sys.argv[0] = path; runpy.run_path(path, run_name='__main__')")
        self.site = subprocess.Popen([sys.executable, "-IBS", "-c", code, str(HERE/"dev_slot/fake_site.py"), str(SLOT/"site"), str(SLOT/"site-eval"), str(self.root), str(CONTROL)], stdout=subprocess.PIPE, stderr=self.log)
        if b"ready" not in self.site.stdout.readline():
            self.fail(Path(self.log.name).read_text()[-3000:])

    def kill(self):
        if self.site:
            self.site.kill()
            self.site.wait()
            self.site.stdout.close()

    def note(self, name, value=None):
        p = self.root/"fake"/name
        if value is not None:
            p.write_text(json.dumps(value))
        return json.loads(p.read_text()) if p.exists() else None

    def call(self, op, raw):
        import lf_ipc as ipc
        s = ipc.connect(self.root/"s/admin.sock", 2)
        try:
            s.settimeout(12)
            ipc.send(s, self.q.decode(raw))
            return self.q.encode(ipc.recv(s, ipc.WIRE+16)[0])
        finally:
            s.close()

    def now(self):
        return int(time.time())+(self.note("clock") or 0)

    def wire(self, op, event, **body):
        out = self.q.decode(self.call(op, self.q.encode(self.q.request(op, self.q.key(self.c), body, event))))
        if out["code"] == "BUSY":
            raise self.q.Wait(op)
        self.assertEqual(out["code"], "OK", (op, out))
        return out["body"]

    def approve(self):
        self.client.ask("approval", observed_at=self.now(), current=[self.q.digest(self.grant)])

    def native(self, **more):
        return dict(self.q.native_ad(self.c), GlobalJobId="submit@submit#900.0#%d" % self.c["opens"], ClusterId=900, ProcId=0, **more)

    def ticket(self, run):
        """The same number again is the same contract again, as the driver keeps it (lf_plan): never one with new times."""
        self.run_id = run
        if run in self.papers:
            self.c, self.grant, r = self.papers[run]
            self.approve()
            self.client.ask("offer", run=run, limits=self.c["limits"])
        else:
            r = self.contract(run)
            self.papers[run] = self.c, self.grant, r
        self.client.ask("authority", contract=self.c, grant=self.grant, reservation=r)
        self.wire("check", "c", contract=self.c)
        rev = self.wire("arm", "a", contract=self.c, expected_revision=self.client.revision(self.c))["revision"]
        self.held = self.native(JobStatus=5, HoldReasonCode=15, NumJobStarts=0, RemoteHost=None, JobCurrentStartDate=None)
        self.wire("bind", "b", native=self.held, revision=rev)
        self.seq = 0

    def contract(self, run):
        q, limits, t = self.q, self.profiles["nodeb"]["limits"], self.now()
        self.grant = dict(schema="agentinfra.lf-run-approval/1", work_order_id="agentinfra-dev-seat", run_id=run, approval_ref="fake", approval_revision=1, workflow_sha256=q.digest("w"),
                          business_until=t+90000, site="nodeb", requested=limits, profile_sha256=q.digest(self.profiles), not_after=t+90000)
        self.approve()
        offer = self.client.ask("offer", run=run, limits=limits)
        o = dict(offer_id=run, task_id=run, run_id=run, node_id="seat", action="step", task_attempt=1, node_attempt=1, execution_generation=1, workflow_sha256=self.grant["workflow_sha256"],
                 input_sha256=q.digest("i"), provider="agentinfra-seat", eligible=[dict(site="nodeb", runner_id="dev-seat-nodeb", route_epoch=1)], requested=limits,
                 approval_sha256=q.digest(self.grant), not_after=t+90000)
        opens = self.now()
        hard = opens+90+limits["wall_s"]+60
        r = dict({k: offer[k] for k in ("site", "slot", "cores", "protected_threads", "root_mib", "disk_peak_mib", "swap", "peer_clearance", "coexist", "runner_scope")},
                 schema="agentinfra.lf-reservation/1", allocation_id=run, limits=limits, offer_sha256=q.digest(o), until=hard+600)
        c = self.c = dict(allocation_id=run, generation=q.GEN, offer=o, site="nodeb", runner_id="dev-seat-nodeb", route_epoch=1, slot=q.SLOTS["nodeb"], priority=0, limits=limits, opens=opens,
                          cutoff=opens+90, hard_until=hard, return_by=hard+300, locator_until=hard+600, reservation_sha256=q.digest(r))
        c["profile"] = q.profile(c)
        return r

    def open(self, *argv):
        from lf_policy import ep_gate
        c, F = self.c, self.now()
        self.client.ask("seat", do="stage", run=self.run_id, argv=list(argv), cwd=str(self.root/"home"))
        self.client.change_matcher(c, self.held, F, ep_gate(), ep_gate(c, self.held, F))
        (self.root/"fake/slot3-busy").touch()
        self.T = self.now()
        self.running = self.native(JobStatus=2, HoldReasonCode=None, NumJobStarts=1, RemoteHost=self.q.SLOTS["nodeb"], JobCurrentStartDate=self.T)
        self.client.seal_matcher(c, self.running, ep_gate())
        self.assertTrue(self.client.owner_verified(c, self.running))
        self.lease = dict(lease_id="lease-1", fence=1, instance_id="seat-1", claimed_at=self.now())
        self.permit()

    def proof(self):
        self.seq += 1
        t = self.now()
        return dict(native=self.running, seq=self.seq, observed_at=t, valid_until=min(t+3, self.T+30) if t < self.T+30 else t+3)

    def lived(self):
        return dict(self.lease, lease_until=min(self.now()+120, self.c["hard_until"]))

    def permit(self):
        self.approve()
        self.wire("permit", "p%d" % self.seq, proof=self.proof(), lease=self.lived(), start_by=self.T+30)

    def enter(self):
        return self.client.ask("seat", do="enter", run=self.run_id)

    def seen(self, state, seconds=20):
        end = time.time()+seconds
        while time.time() < end:
            x = self.wire("observe", "o%d" % time.time_ns())
            if x["site_state"] == state and (state == "CONSUMED" or x["receipt"]):
                return x
            time.sleep(.3)
        self.fail((state, x, (self.root/"fake/alerts.log").read_text()[-2000:]))

    def free(self, receipt):
        (self.root/"fake/slot3-busy").unlink() if (self.root/"fake/slot3-busy").exists() else None
        h = self.q.digest(["history", self.run_id])
        self.client.retirement(self.c, h, receipt["manifest_sha256"], self.held["GlobalJobId"])
        self.assertEqual(self.wire("free", "f", history_sha256=h, manifest_sha256=receipt["manifest_sha256"])["site_state"], "FREED")

    def jobs(self):
        return json.loads((self.root/"ledger/dev-occupancy.json").read_text())["jobs"]

    def test_whole_way(self):
        self.ticket("lf-seat-000001")
        self.assertEqual([(j["phase"], j["threads"]) for j in self.jobs()], [("RESERVED", threads(CORES))])
        self.open("/bin/sh", "-c", "echo x >> starts; sleep 3")
        first = self.enter()
        self.assertEqual(first["code"], "OK", first)
        self.assertEqual(self.enter()["body"]["handle"], first["body"]["handle"])     # 重复起跑，只有一次
        self.wire("refresh", "r1", proof=self.proof(), lease=self.lived(), term_at=first["body"]["term_at"])
        got = self.seen("EXITED")["receipt"]
        self.assertEqual((got["reason"], got["exit_code"], (self.root/"home/starts").read_text()), ("OK", 0, "x\n"))
        self.assertEqual(len(self.jobs()), 1)                   # 没归还之前一直算占着
        self.free(got)
        end = time.time()+5
        while self.jobs() and time.time() < end:
            time.sleep(.2)
        self.assertEqual(self.jobs(), [])
        self.assertIsNone(self.client.ask("health")["box"])

    def test_site_restart_keeps_the_seat(self):
        self.ticket("lf-seat-000002")
        self.open("/bin/sh", "-c", "echo x >> starts; sleep 6")
        self.enter()
        box = self.note("box.json")
        self.kill()
        time.sleep(1)
        self.start()
        got = self.seen("EXITED")["receipt"]
        self.assertEqual((got["reason"], (self.root/"home/starts").read_text(), self.note("box.json")), ("OK", "x\n", box))

    def test_controller_lost(self):
        self.ticket("lf-seat-000003")
        self.open("/bin/sleep", "300")
        self.enter()
        self.note("clock", 61)
        got = self.seen("EXITED")["receipt"]
        self.assertEqual((got["reason"], got["exit_code"]), ("DISCONNECTED", 143))
        self.assertEqual(len(self.jobs()), 1)

    def test_disk_counts_only_its_own_growth(self):
        """工作区里上次留下的不算这张票的；这张票自己写过头，停。"""
        self.note("occupancy", 40 << 30)
        self.ticket("lf-seat-000007")
        self.open("/bin/sleep", "300")
        self.enter()
        time.sleep(4)
        self.assertEqual(self.wire("observe", "d1")["site_state"], "CONSUMED")
        self.note("occupancy", 71 << 30)
        self.assertEqual(self.seen("EXITED")["receipt"]["reason"], "FAILED")

    def test_eval_ticket_before_the_start_wins(self):
        """失联期间 team-alpha 先得了位：起跑那一步同锁重读，停住，什么都没起。"""
        self.ticket("lf-seat-000004")
        self.open("/bin/sh", "-c", "echo x >> starts")
        self.note("eval.json", [dict(kind="eval_short", run="short-0001", contract_sha256="c"*64)])
        self.assertEqual(self.enter()["code"], "BUSY")
        self.assertFalse((self.root/"home/starts").exists())
        self.note("clock", 40)
        got = self.seen("SEALED")["receipt"]
        self.assertEqual((got["reason"], got["started_at"]), ("EXPIRED", None))
        self.note("eval.json", [])
        self.free(got)
        self.assertFalse((self.root/"home/starts").exists())

    def test_no_offer_when_anything_is_short(self):
        for name, value in (("eval.json", [dict(kind="eval_long", run="long-0001", contract_sha256="c"*64)]), ("facts.json", dict(memory_available=60 << 30)),
                            ("facts.json", dict(idle_cores=[1, 3, 0, 2, 4, 10, 11])), ("STOP", None)):
            self.note(name, value) if value is not None else None
            with self.assertRaises(self.q.Wait if value is not None else Exception):
                if value is None:
                    (self.root/"fake/STOP").touch()
                self.ticket("lf-seat-000005")
            (self.root/"fake"/name).unlink()
            self.assertEqual((self.jobs(), json.loads((self.root/"ledger/state.json").read_text()).get("runs", {})), ([], {}))
            if value is None:
                break

    def test_trial_budget_full_or_not_readable_is_a_wait(self):
        gen = self.root/"gen"
        module, run = gen/"eval-long/code/trial_budget.py", "example-run-0001"
        aside = module.with_name("aside")
        module.rename(aside)                                    # 装漏了
        with self.assertRaisesRegex(self.q.Wait, "ModuleNotFoundError"):
            self.ticket("lf-seat-000007")
        aside.rename(module)
        for d in ("jobs/runs", "nodeb-eval/runs"):
            (gen/d/run).mkdir()
        (gen/"nodeb-eval/runs"/run/"armed.json").write_text("{}")
        (gen/"jobs/runs"/run/"lane").write_text("short\n")
        with self.assertRaisesRegex(self.q.Wait, "读不出"):      # 账缺一份
            self.ticket("lf-seat-000007")
        (gen/"jobs/runs"/run/"spec.json").write_text(json.dumps(dict(resources=dict(cpus=1, memory_mib=256))))
        with self.assertRaisesRegex(self.q.Wait, run+" 占着 1 核"):
            self.ticket("lf-seat-000007")
        self.assertEqual((self.jobs(), json.loads((self.root/"ledger/state.json").read_text()).get("runs", {}), self.note("box.json")), ([], {}, None))
        (gen/"nodeb-eval/runs"/run/"terminal.json").write_text("{}")
        self.ticket("lf-seat-000007")                           # 归还以后，同一个服务接着能开
        self.assertIsNotNone(self.note("box.json"))

    def test_seat_program_gone(self):
        self.ticket("lf-seat-000006")
        self.open("/bin/sleep", "300")
        self.enter()
        self.note("no-result", True)
        os.kill(self.note("box.json")["pid"], signal.SIGKILL)
        got = self.seen("EXITED")["receipt"]
        self.assertEqual((got["reason"], got["exit_code"]), ("FAILED", 255))


if __name__ == "__main__":
    unittest.main()

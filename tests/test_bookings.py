"""NODEB 共用预约表：读原入口的登记，重算，和手写的那份不打架。登记样式取自现场文件，数值是编的。"""
from tests.runtime_fixture import CONSTANTS, RUNTIME
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from unittest.mock import patch

from tests import lane_papers as papers

BASE = RUNTIME
SITE_EXAMPLE = Path(__file__).resolve().parents[1] / "config/dual-host-example"
GIB = 2**30
IMPORTS = ExitStack()


def setUpModule():
    global entrance, bookings, given_back, resources, site_adapter, site_pool
    paths = [str(BASE / name) for name in ("resident/remote/eval-long/code", "resident/remote/nodeb-eval/code", "resident/shared", "dev-slot/site-eval")]
    for scope in (patch.dict(sys.modules), patch.object(sys, "path", paths + sys.path)):
        IMPORTS.enter_context(scope)
    import bookings, given_back, long_resources as resources, original_entrance as entrance, site_adapter, site_pool


def tearDownModule():
    IMPORTS.close()


class Folder(unittest.TestCase):
    """原入口的登记目录。"""
    NOW = 1798574400                                # 2026-12-29 20:00 UTC
    UNTIL = NOW + 19000
    DONE = dict(phase="idle", lanes=0, reserved_gib=0, reserved_bytes=0, peak_bytes=8 * GIB, cpus="", assigned_cpus=[], excluded_siblings=[], business_affinity=[5],
                released=True, admission_state="released", signed_start="2026-12-29T19:00:00Z", signed_end="2026-12-29T23:00:00Z")
    RUNS = dict(phase="running", lanes=1, reserved_gib=10, reserved_bytes=10 * GIB, cpus="5,17", assigned_cpus=[5], excluded_siblings=[17])
    SIGNED = dict(phase="signed", signed_start="2026-12-29T22:00:00Z", signed_end="2026-12-29T23:00:00Z", business_affinity=[0], peak_gib=12.0)

    def setUp(self):
        keep = tempfile.TemporaryDirectory()
        self.addCleanup(keep.cleanup)
        self.top = Path(keep.name).resolve()
        self.d = self.top / "commitments"
        self.d.mkdir()
        for name in (".admission.lock", "101.json.lock"):
            (self.d / name).touch(mode=0o600)
        for scope in (patch.object(entrance, "CGROUPS", self.top / "cgroup"),):
            scope.start()
            self.addCleanup(scope.stop)
        self.read = entrance.OriginalEntrance(self.d)

    def put(self, name="a", **row):
        (self.d / (name + ".json")).write_text(json.dumps(row))
        (self.d / (name + ".json")).chmod(0o600)

    def unit(self, name="a.service", anon=2 * GIB, shmem=GIB, kernel=3 << 20, slab=1 << 20, populated=1):
        """它的单元，和登记里记下的身份。页缓存写得很大，不该算进去。"""
        group = self.top / "cgroup/user" / name
        group.mkdir(parents=True, exist_ok=True)
        (group / "memory.stat").write_text(f"anon {anon}\nfile {40 * GIB}\nshmem {shmem}\nkernel {kernel}\nslab_reclaimable {slab}\n")
        (group / "cgroup.events").write_text(f"populated {populated}\nfrozen 0\n")
        return dict(unit=name, control_group="/user/" + name, cgroup_dev=group.stat().st_dev, cgroup_inode=group.stat().st_ino)


class Original(Folder):
    def held(self):
        return sorted(self.read(self.NOW, self.UNTIL))

    def unclear(self, word):
        for ask in (self.held, lambda: self.read.claims(self.NOW)):
            with self.assertRaisesRegex(entrance.Unclear, word):
                ask()

    def test_what_holds_nothing(self):
        self.put("a", **self.DONE)
        self.put("b", phase="done")
        self.put("c", phase="signed", signed_start="2026-12-29T10:00:00Z", signed_end="2026-12-29T19:59:00Z", assigned_cpus=[0])
        self.put("100", phase="done", lanes=1, reserved_gib=0)      # legacy record shapes
        self.put("101", phase="idle", lanes=0, reserved_gib=0, cpus="", memory_max="24G", signed_start="2026-12-24T04:41:00Z", signed_end="2026-12-24T05:11:00Z")
        self.put("e", phase="idle", lanes=0, reserved_gib=0, cpus="7", memory_max="12G")
        self.put("g", phase="idle", released=True, released_at="2026-12-23T15:21:59.931Z", lanes=0, reserved_bytes=0, memory_max="24G", assigned_cpus=[])
        self.assertEqual((self.held(), self.read.claims(self.NOW)), ([], []))

    def test_containers_that_stand_without_cores_hold_memory(self):
        self.put("102", phase="prep", lanes=0, reserved_gib=5, lanes_detail=dict(deploy=dict(phase="prep", reserved_gib=5), L1=dict(phase="done", reserved_gib=0)))
        self.assertEqual((self.held(), self.read.claims(self.NOW)), ([], [dict(name="102", threads=set(), memory=5 * GIB, used=0, disk_mib=None)]))

    def test_running_and_signed(self):
        self.put("a", **self.RUNS)
        self.put("b", **self.SIGNED, disk_mib=6144)
        self.put("c", phase="scheduled", cpus="8-9", peak_bytes=GIB)        # no window: may come at any time
        self.put("d", phase="running", lanes=1, lanes_detail=dict(L1=dict(phase="running", reserved_gib="1.5G", cpus=[23])))
        self.assertEqual(self.held(), [0, 5, 8, 9, 11, 12, 17, 20, 21, 23])
        self.assertEqual([(row["name"], row["memory"], row["disk_mib"]) for row in self.read.claims(self.NOW)],
                         [("a", 10 * GIB, None), ("b", 12 * GIB, 6144), ("c", GIB, None), ("d", 3 * GIB // 2, None)])
        self.put("e", phase="idle", lanes=0, cpus="7", memory_max="12G")    # nothing else says what it holds: that counts
        self.assertIn(7, self.held())

    def test_a_window_after_the_time_asked_for(self):
        self.put(**dict(self.SIGNED, signed_start="2026-12-30T04:00:00Z", signed_end="2026-12-30T05:00:00Z"))
        self.assertEqual(self.held(), [])
        self.assertEqual([row["memory"] for row in self.read.claims(self.NOW)], [12 * GIB])     # memory is promised however late it comes

    def test_signed_window_counts_even_when_it_looks_finished(self):
        self.put(**dict(self.DONE, released=None, admission_state=None))
        self.assertEqual(self.held(), [5, 17])
        self.assertEqual([row["memory"] for row in self.read.claims(self.NOW)], [8 * GIB])

    def test_not_understood_is_an_error(self):
        for row in (dict(self.RUNS, cpus="", assigned_cpus=[], excluded_siblings=[]), dict(self.RUNS, cpus="5;6"), dict(self.RUNS, cpus="99"),
                    dict(phase="signed", signed_start="2026-12-29T22:00:00Z", business_affinity=[0], peak_gib=1), dict(phase="new word"), dict(self.RUNS, reserved_bytes=-1),
                    dict(phase="signed", signed_start="2026-12-29T22:00:00", signed_end="2026-12-29T23:00:00", cpus="0", peak_gib=1)):
            with self.subTest(row):
                self.put(**row)
                self.unclear("a.json")
        for damage in (lambda p: p.write_text("{"), lambda p: p.write_text("[]"), lambda p: p.chmod(0o666)):
            self.put(**self.RUNS)
            damage(self.d / "a.json")
            self.unclear("a.json")
        (self.d / "a.json").unlink()
        (self.d / ".admission.lock").unlink()
        self.unclear("cannot be read")

    def test_no_memory_named(self):
        for row in (dict(self.RUNS, reserved_gib=0, reserved_bytes=0), dict(self.SIGNED, peak_gib=None), dict(self.RUNS, disk_mib="7G")):
            with self.subTest(row):
                self.put(**row)
                self.assertEqual(len(self.held()), 2)       # the cores are known all the same
                with self.assertRaises(entrance.Unclear):
                    self.read.claims(self.NOW)

    def test_waits_while_that_entrance_chooses(self):
        import fcntl
        with open(self.d / ".admission.lock") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.unclear("choosing")
        self.assertEqual(self.held(), [])
        self.assertEqual(sorted(p.name for p in self.d.iterdir()), [".admission.lock", "101.json.lock"])

    def test_measured_use_is_what_cannot_be_taken_back(self):
        self.put(**self.RUNS, **self.unit())
        used = lambda: self.read.claims(self.NOW)[0]["used"]
        self.assertEqual(used(), 3 * GIB + (2 << 20))
        self.put(**dict(self.RUNS, phase="queued"), **self.unit())
        self.assertEqual(used(), 0)
        self.put(**self.RUNS, **self.unit())
        (self.top / "cgroup/user/a.service/memory.stat").write_text("anon 5\n")
        self.assertIsNone(used())

    def test_a_unit_that_is_gone_or_another(self):
        bound = self.unit()
        other = self.unit(name="b.service")
        for change in (dict(cgroup_inode=1), dict(control_group="/user/b.service"), dict(control_group="/../x"), dict(cgroup_dev=None)):
            with self.subTest(change):
                self.put(**{**self.RUNS, **bound, **change})
                self.unclear("a.json")
                with self.assertRaisesRegex(entrance.Unclear, "a.json"):
                    self.read.heavy(self.NOW, 10 * GIB)
        shutil.rmtree(self.top / "cgroup/user/b.service")
        for kind, row in (("missing_dir", {**self.RUNS, **other}),
                          ("unpopulated", {**self.RUNS, **self.unit(anon=4 * GIB, populated=0)})):
            with self.subTest(kind):
                self.put(**row)
                if kind == "unpopulated":
                    (self.top / "cgroup/user/a.service/memory.stat").write_text("bad\n")
                claims = self.read.claims(self.NOW)
                self.assertEqual(claims, [dict(name="a", threads={5, 17}, memory=10 * GIB, used=0, disk_mib=None, closing=True)])
                self.assertEqual(self.held(), [5, 17])
                self.assertEqual(self.read.heavy(self.NOW, 10 * GIB), ["a"])

    def test_closing_mid_read_and_swapped_mid_read(self):
        group, real_read = self.top / "cgroup/user/a.service", Path.read_text

        for trigger, action in (("cgroup.events", "vanish"), ("memory.stat", "vanish"), ("cgroup.events", "swap"), ("memory.stat", "swap")):
            with self.subTest(trigger=trigger, action=action):
                self.put(**self.RUNS, **self.unit())
                triggered = False

                def hooked(path, *args, **kwargs):
                    nonlocal triggered
                    if path == group / trigger and not triggered:
                        triggered = True
                        shutil.rmtree(group)
                        if action == "swap":
                            group.mkdir(parents=True)
                    return real_read(path, *args, **kwargs)

                with patch.object(Path, "read_text", hooked):
                    if action == "vanish":
                        claims = self.read.claims(self.NOW)
                        self.assertEqual(claims, [dict(name="a", threads={5, 17}, memory=10 * GIB, used=0, disk_mib=None, closing=True)])
                    else:
                        with self.assertRaisesRegex(entrance.Unclear, "unit is gone or is another one"):
                            self.read.claims(self.NOW)


class Refresh(Folder):
    """在临时目录里真写真读。锁、量机器和查票的几处用替身。"""

    def setUp(self):
        super().setUp()
        self.short, self.long, self.site = self.top / "nodeb-eval", self.top / "eval-long", self.top / "nodeb-eval/authority"
        for folder in (self.short / "runs", self.site / "approvals", self.long / "runs", self.long / "authority/approvals", self.top / "jobs"):
            folder.mkdir(parents=True)
        self.now, self.idle, self.during = self.NOW, list(range(12)), lambda: None
        self.disks = {"/": 1, "/data": 2}
        self.last = {}                              # Run -> until when it may start, or is to be back

        def facts(_):
            self.during()
            return dict(idle_cores=self.idle)

        def paper(_, run):
            bookings.need(run in self.last, "not accepted")
            return None, None, dict(return_by=self.last[run], cutoff=self.last[run])
        me, clock = os.getuid(), patch.object(bookings.time, "time", lambda: self.now)
        for scope in (clock, patch.multiple(bookings, TABLE=self.site / "site.json", HOLD=self.site / "bookings.hold", WRITTEN=self.top / "jobs/bookings.json", COMMITMENTS=self.d,
                                            BASE=self.long, GEN_ROOT=self.top, SYSTEM_SITE=self.site, UID=me, facts=facts, accepted=paper,
                                            permit=lambda _, run: (None, dict(not_after=self.last[run])), device=lambda path: self.disks[path]),
                      patch.multiple(site_pool, SHORT_ROOT=self.short, transaction=nullcontext), patch.multiple(resources, SYSTEM_SITE=self.site, UID=me),
                      patch.object(bookings, "TERMS", self.top / "terms.json"), patch.multiple(given_back, PROC=self.top / "proc"),
                      patch.multiple(site_adapter, docker=self.docker)):
            scope.start()
            self.addCleanup(scope.stop)
        self.save(self.top / "terms.json", (SITE_EXAMPLE / "resident/remote/long-lane/code/bookings.json").read_bytes())
        self.terms = json.loads((self.top / "terms.json").read_bytes())["peer_clearance"]
        (self.top / "proc").mkdir()
        self.looks, self.containers = [], {}

    def docker(self, ep, *words):
        self.looks.append(words)
        return "".join(f"{run} {cid}\n" for cid, run in self.containers.items()).encode()

    def process(self, number, group):
        """一个活着的进程，它在哪个 cgroup 里。"""
        self.save(self.top / "proc" / str(number) / "cgroup", f"0::/user.slice/user-{CONSTANTS['REMOTE_OPERATOR_UID']}.slice/{group}\n".encode())

    def save(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        path.write_bytes(value if type(value) is bytes else json.dumps(value).encode())
        path.chmod(0o400)

    def by_hand(self, **changes):
        row = dict(schema="agentinfra.eval-bookings/1", observed_at=self.now, until=self.now + 1200, io_ceiling_pct=80, peer_clearance="msg_" + "a" * 12,
                   **{"unrealized_" + name: 0 for name in ("memory", "root", "data", "cores")})
        self.save(self.site / "site.json", {**row, **changes})
        return (self.site / "site.json").read_bytes()

    def table(self):
        return json.loads((self.site / "site.json").read_bytes())

    def refused(self, word):
        """不刷新：说得出原因，表原样没动。"""
        before = (self.site / "site.json").read_bytes() if (self.site / "site.json").exists() else None
        with self.assertRaisesRegex(ValueError, word):
            bookings.refresh()
        self.assertEqual((self.site / "site.json").read_bytes() if (self.site / "site.json").exists() else None, before)

    def test_registrations_that_cannot_be_listed(self):
        """目录能进、锁能读，只是列不出来：不发新表，旧表原样留着，到点自己过期。读得到的空目录照常发。"""
        heavy = dict(phase="running", lanes=1, reserved_gib=16, reserved_bytes=16 * GIB, cpus="5,17", assigned_cpus=[5], excluded_siblings=[17])
        self.put("a", **heavy, **self.unit(anon=GIB, shmem=0, kernel=0, slab=0))
        bookings.refresh()
        old, until = self.table(), self.table()["until"]
        self.assertEqual(old["unrealized_memory"], 15 * GIB)
        self.addCleanup(self.d.chmod, 0o700)
        self.d.chmod(0o300)
        for self.now in (self.NOW + 200, until + 1):
            self.refused("the folder")
            with self.assertRaisesRegex(entrance.Unclear, "the folder"):
                self.read.claims(self.now)
        self.assertEqual(self.table(), old)
        self.d.chmod(0o700)
        self.assertEqual(bookings.refresh()["state"], "written")
        (self.d / "a.json").unlink()
        self.now += 200
        self.assertEqual((bookings.refresh()["state"], self.table()["unrealized_memory"]), ("written", 0))

    def test_counted_from_the_registrations_and_the_machine(self):
        self.put("a", **self.RUNS, **self.unit(anon=4 * GIB, shmem=0, kernel=0, slab=0), disk_mib=1024)
        self.put("b", **self.SIGNED)
        self.put("102", phase="prep", lanes=0, reserved_gib=5)
        self.idle = [0, 1, 2, 6]                    # 5 is busy: whoever reads the table sees that for himself
        said = bookings.refresh()
        row = self.table()
        self.assertEqual((said["state"], said["again_at"], row["until"]), ("written", self.NOW + 180, self.NOW + 600))
        self.assertEqual((row["unrealized_memory"], row["unrealized_cores"], row["unrealized_root"]), ((10 - 4 + 12 + 5) * GIB, 1, 65 * GIB))
        self.assertEqual((row["unrealized_data"], row["peer_clearance"], row["io_ceiling_pct"]), (65 * GIB, self.terms, 80))
        self.assertEqual(resources_booked(self.now), row)
        self.assertEqual([one["left_mib"] // 1024 for one in said["counted"]], [5, 6, 12])
        self.now, self.disks["/data"] = self.now + 180, 1               # both on one disk: counted once
        bookings.refresh()
        self.assertEqual((self.table()["unrealized_root"], self.table()["unrealized_data"]), (65 * GIB, 0))

    def test_not_only_the_time_changes(self):
        bookings.refresh()
        self.now += 100
        self.put("a", **self.RUNS)
        self.assertEqual((bookings.refresh()["state"], self.table()["unrealized_memory"]), ("kept", 0))
        self.now += 80
        self.assertEqual((bookings.refresh()["state"], self.table()["unrealized_memory"], self.table()["observed_at"]), ("written", 10 * GIB, self.now))

    def test_use_that_cannot_be_read_or_is_more_than_registered(self):
        self.put("a", **self.RUNS, **self.unit(anon=11 * GIB))
        said = bookings.refresh()
        self.assertEqual((self.table()["unrealized_memory"], said["state"]), (0, "written"))
        self.assertIn("超过登记的 10240 MiB", said["remarks"][0])
        self.now += 180
        self.put("a", **self.RUNS, **self.unit())
        (self.top / "cgroup/user/a.service/memory.stat").unlink()
        said = bookings.refresh()
        self.assertEqual(self.table()["unrealized_memory"], 10 * GIB)
        self.assertIn("按整个登记峰值扣", said["remarks"][0])

    def test_what_is_not_clear_leaves_the_table_to_run_out(self):
        bookings.refresh()
        self.now += 200
        self.put("a", phase="new word")
        self.refused("a.json")
        self.put("a", **self.RUNS, **dict(self.unit(), cgroup_inode=1))
        self.refused("unit is gone")
        (self.d / "a.json").unlink()
        self.now += 400
        with self.assertRaisesRegex(ValueError, "fresh signed-off"):
            resources_booked(self.now)
        self.assertEqual(bookings.refresh()["state"], "written")

    def test_our_own_tickets_are_looked_at_and_not_written_down(self):
        papers.opened(self.short, "short-run-0001", self.now, back=100)
        papers.opened(self.long, "long-run-00001", self.now)
        self.last["long-run-00001"] = self.now + 100
        (self.long / "runs/never-opened-01").mkdir()
        self.containers = {"c" * 64: "short-run-0001"}                  # 还没到时间，跑着是应该的
        self.assertEqual((bookings.refresh()["state"], self.table()["unrealized_memory"], self.looks), ("written", 0, []))
        self.containers = {}
        self.now += 701
        self.assertEqual(bookings.refresh()["state"], "written")        # late, but nothing of it is there any more
        self.now += 180
        self.containers = {"c" * 64: "short-run-0001"}
        self.process(5, "app.slice/agentinfra-eval-long-" + papers.digest(b"long-run-00001")[:24] + ".service")
        self.refused("过了归还时间还没归还：long-run-00001、short-run-0001")
        self.save(self.short / "runs/short-run-0001/terminal.json", {})     # 空的终态不算归还
        self.refused("过了归还时间还没归还：long-run-00001、short-run-0001")
        papers.ended(self.short, "short-run-0001", self.now)
        self.refused("过了归还时间还没归还：long-run-00001")
        self.last.clear()
        self.refused("自己的票读不全：long-run-00001")
        self.save(self.long / "runs/long-run-00001/terminal.json", {})
        self.refused("自己的票读不全：long-run-00001")
        papers.ended(self.long, "long-run-00001", self.now)
        self.assertEqual(bookings.refresh()["state"], "written")

    def test_however_many_are_late_it_looks_once(self):
        """拿着 site.lock 只看一次容器、走一遍进程。单元名里只有票号的摘要或作业号，也认得出是谁的。"""
        runs = [f"short-run-{n:04d}" for n in range(30)]
        for run in runs:
            papers.opened(self.short, run, self.now - 9000, memory=512)
        for number, group in enumerate(("session.slice/other.service", "app.slice/agentinfra-job-77.service", "app.slice/docker-" + "e" * 64 + ".scope")):
            self.process(number + 5, group)
        self.assertEqual(bookings.refresh()["state"], "written")
        self.assertEqual(len(self.looks), 1)
        reads, real = [], Path.read_text

        def counted(path, *more, **options):
            reads.extend([path] if path.name == "cgroup" else [])
            return real(path, *more, **options)
        folder = self.short / "runs" / runs[7]
        papers.put(folder / "container.json", dict(id="e" * 64))
        for group, late in (("app.slice/docker-" + "e" * 64 + ".scope", runs[7]), ("app.slice/agentinfra-eval-watch-" + papers.digest(runs[9].encode())[:20] + ".service", runs[9]),
                            ("app.slice/agentinfra-score-8.service", runs[3])):
            if late == runs[3]:
                papers.put(self.short / "runs" / late / "armed.json", dict(json.loads((self.short / "runs" / late / "armed.json").read_bytes()), job="submit@submit#8.0#80"))
            for old in (self.top / "proc").iterdir():
                (old / "cgroup").unlink()
                old.rmdir()
            self.process(5, group)
            self.now += 180
            self.looks.clear()
            reads.clear()
            with self.subTest(group=group), patch.object(Path, "read_text", counted):
                self.refused("过了归还时间还没归还：" + late + "$")
                self.assertEqual((len(self.looks), len(reads)), (1, 1))

    def test_an_old_ticket_without_its_signed_files_holds_nothing_up(self):
        """现场那张早期探针：签发文件不在了，不算退，但读得全、没有活进程，预约表照刷。"""
        papers.ended(self.short, papers.opened(self.short, "early-probe-0001", self.now - 9000, memory=256).name, self.now - 8000)
        for path in (self.site / "approvals/early-probe-0001").iterdir():
            path.unlink()
        self.assertEqual([(folder.name, why) for folder, why in given_back.standing(self.short)], [("early-probe-0001", "没有签发文件")])
        self.assertEqual(bookings.refresh()["state"], "written")

    def test_a_table_written_by_a_person_stands_until_it_runs_out(self):
        bookings.refresh()
        raw = self.by_hand(unrealized_memory=GIB)
        for self.now in (self.NOW + 200, self.NOW + 900):
            said = bookings.refresh()
            self.assertEqual((said["state"], said["by"], said["until"]), ("kept", "hand", self.NOW + 900))
            self.assertEqual((self.site / "site.json").read_bytes(), raw)
        self.now += 1
        self.assertEqual((bookings.refresh()["state"], self.table()["peer_clearance"]), ("written", self.terms))

    def test_a_person_who_takes_no_lock(self):
        self.put("a", **self.RUNS)
        self.during = lambda: self.by_hand(unrealized_memory=3 * GIB)       # while this program counts
        self.assertEqual((bookings.refresh()["by"], self.table()["unrealized_memory"]), ("hand", 3 * GIB))
        self.during, self.now = lambda: None, self.now + 901
        real = bookings.save

        def overtaken(path, *more, **options):
            real(path, *more, **options)
            if path == bookings.TABLE:              # and once more, just after the replacement
                self.by_hand(unrealized_memory=4 * GIB)
        with patch.object(bookings, "save", overtaken):
            self.assertEqual((bookings.refresh()["by"], self.table()["unrealized_memory"]), ("hand", 4 * GIB))
        self.now += 300
        self.assertEqual(bookings.refresh()["by"], "hand")

    def test_the_old_number_is_kept_for_a_ticket_that_waits_for_its_start(self):
        old = self.by_hand()
        self.now += 901
        for base, begun, name in ((self.short, "native-running.json", "share.json"), (self.long, "consumed.json", "reservation.json")):
            with self.subTest(name):
                ticket = "signed-with-" + name[:5]
                run, self.last[ticket] = base / "runs" / ticket, self.now + 50
                self.save(base / "authority/approvals" / ticket / name, dict(peer_clearance="msg_" + "a" * 12))
                self.refused("msg_a{12}.*" + ticket)
                papers.ended(base, papers.opened(base, ticket, self.now).name, self.now)
                self.save(run / begun, {}) if begun == "consumed.json" else None
                self.assertEqual(bookings.refresh()["state"], "written")
                for file in run.iterdir():
                    file.unlink()
                self.save(self.site / "site.json", old)
                self.now += 60                      # its time to start is over
                self.assertEqual(bookings.refresh()["state"], "written")
                self.save(self.site / "site.json", old)

    def test_no_new_number_while_a_replacement_is_half_done(self):
        """换签断在中间，留下 .old：里面是什么都不看，不换协调编号；没有旧表，也不写新的编号。编号没变就照常重算。"""
        other = self.by_hand()
        self.save(self.site / "site.json", {**json.loads(other), "peer_clearance": self.terms})
        same = (self.site / "site.json").read_bytes()
        self.now += 901

        def tried():
            for table in (other, None):
                (self.site / "site.json").unlink(missing_ok=True)
                if table:
                    self.save(self.site / "site.json", table)
                self.refused("换签没做完.*half-run-00001")
        for base in (self.short, self.long):
            for old in papers.leftovers(base, "half-run-00001"):
                tried()
                self.save(self.site / "site.json", same)
                self.assertEqual(bookings.refresh()["state"], "written")
            (base / "authority/approvals/.half-run-00001.old").mkdir()
            for runs in papers.records(base, "half-run-00001", self.now):
                with self.subTest(base.name, runs=runs):
                    tried()
            (base / "authority/approvals/.half-run-00001.old").rmdir()

    def test_the_old_number_and_a_development_seat(self):
        self.by_hand()
        self.now += 901
        self.save(self.top / "lf-site/service/state.json", dict(box=dict(run="seat-run-00001"), offers={"seat-run-00001": dict(peer_clearance="msg_" + "a" * 12)}))
        self.save(self.top / "lf-site/ledger/dev-occupancy.json", dict(jobs=[dict(run="seat-run-00001", phase="RESERVED")]))
        self.refused("seat-run-00001")
        self.save(self.top / "lf-site/ledger/dev-occupancy.json", dict(jobs=[dict(run="seat-run-00001", phase="ACTIVE")]))
        self.assertEqual(bookings.refresh()["state"], "written")

    def test_nothing_is_written_without_the_settings_or_the_other_check(self):
        good = json.loads((self.top / "terms.json").read_bytes())
        for bad in (b"{", {**good, "peer_clearance": "e1"}, {**good, "peer_clearance": None}, {**good, "io_ceiling_pct": 0}, {**good, "more": 1}, {k: v for k, v in good.items() if k != "peer_clearance"}):
            self.save(self.top / "terms.json", bad)
            self.refused("bookings.json")
        (self.top / "terms.json").unlink()
        self.refused("bookings.json")
        self.save(self.top / "terms.json", good)
        with patch.object(site_pool, "cfd_gap", None):
            self.refused("书面空档的那道检查没有装上")
        with patch.object(bookings, "find_spec", lambda name: None):
            self.refused("书面空档的那道检查没有装上")
        with patch.object(site_pool, "HEAVY", 40960):
            self.refused("书面空档的那道检查没有装上")
        self.save(self.site / "bookings.hold", b"x")
        self.refused("bookings.hold")

    def test_a_table_that_is_not_understood_is_not_covered_up(self):
        self.by_hand(more=1)
        self.refused("格式不对")
        self.by_hand()
        (self.site / "site.json").chmod(0o644)
        self.refused("protected file")

    def test_closing_reserves_full_peak_persists_since_and_clears_on_release(self):
        first_at = self.now
        self.put("a", **self.RUNS, **self.unit(anon=4 * GIB, shmem=0, kernel=0, slab=0, populated=0), disk_mib=1024)
        said = bookings.refresh()
        row = self.table()
        self.assertEqual((said["state"], said["closing"]), ("written", {"a": first_at}))
        self.assertEqual((row["unrealized_memory"], row["unrealized_root"], row["unrealized_cores"]), (10 * GIB, 1024 << 20, 1))
        self.assertEqual(resources_booked(self.now), row)
        self.assertIn("等销账：a，从 2026-12-29 20:00:00 UTC 起", said["remarks"])
        self.assertEqual(bookings.closing_since(), {"a": first_at})

        # Within EVERY (180s), kept response still reports persisted closing state.
        self.now += 60
        kept = bookings.refresh()
        self.assertEqual((kept["state"], kept["closing"]), ("kept", {"a": first_at}))

        # Unit directory disappears completely on later rounds: still closing from first_at across reloads.
        shutil.rmtree(self.top / "cgroup/user/a.service")
        self.now += 120
        said = bookings.refresh()
        self.assertEqual((said["state"], said["closing"], self.table()["unrealized_memory"]), ("written", {"a": first_at}, 10 * GIB))
        self.assertIn("等销账：a，从 2026-12-29 20:00:00 UTC 起", bookings.promised(self.now + 60)[2])

        # Once registration is released/removed, closing state clears from disk and memory.
        (self.d / "a.json").unlink()
        self.now += 180
        said = bookings.refresh()
        self.assertEqual((said["state"], said["closing"], self.table()["unrealized_memory"]), ("written", {}, 0))
        self.assertFalse(bookings.closing_file().exists())

        # A later registration with the same name starts a fresh closing timer.
        self.now += 180
        second_at = self.now
        self.put("a", **self.RUNS, **self.unit(populated=0))
        said = bookings.refresh()
        self.assertEqual(said["closing"], {"a": second_at})
        self.assertNotEqual(second_at, first_at)


def resources_booked(now):
    with patch.object(resources.time, "time", lambda: now):
        return resources.booked(False)


if __name__ == "__main__":
    unittest.main()

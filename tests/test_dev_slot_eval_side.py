"""team-alpha 端怎样避开开发位：短票、长票和长票预约都读同一份占用。只用假的机器读数，不连 NODEB。"""
from tests.runtime_fixture import RUNTIME
import json
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

RES = RUNTIME / "resident"
IMPORTS = ExitStack()
GIB = 2**30


def tearDownModule():
    IMPORTS.close()


def setUpModule():
    global dev_hooks, light, pool, site_pool, threads
    paths = (RES/"shared", RES/"remote/eval-long/code", RES/"remote/nodeb-eval/code", RES.parent/"dev-slot/site-eval")
    for scope in (patch.dict(sys.modules), patch.object(sys, "path", list(map(str, paths))+sys.path)):
        IMPORTS.enter_context(scope)
    import dev_hooks, lf_eval_light as light, pool, site_pool
    from lf_fixed_cores import threads


class EvalSide(unittest.TestCase):
    """The file, the control group and the lock are the only things that say where the seat is."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.file, self.group = Path(t.name)/"dev-occupancy.json", Path(t.name)/"app.slice/lf-dev-seat.service"
        self.group.mkdir(parents=True)
        short_root = Path(t.name).resolve()/"nodeb-eval"
        (short_root/"runs").mkdir(parents=True, mode=0o700)
        self.idle, self.lock = list(range(12)), Mock()
        self.said, self.budget = None, Mock(refusal=lambda *a, **k: self.said)
        self.device = SimpleNamespace(st_dev=(short_root/"runs").stat().st_dev)
        self.booking = dict(unrealized_memory=0, unrealized_root=0, unrealized_data=0, unrealized_cores=0, io_ceiling_pct=80,
                            until=time.time()+600, peer_clearance="clear")
        provider = light.EvalLight(pool, light.CORES, self.file, lambda: "a"*64, group=self.group)
        for scope in (patch.dict(sys.modules, trial_budget=self.budget), patch.object(dev_hooks, "site", return_value=provider),
                      patch.multiple(site_pool, assert_locked=self.lock, pinned_digest=lambda: "a"*64, long_gate=Mock(),
                                     sibling_set=lambda n: {n % 12, n % 12+12}, booked=lambda _: dict(self.booking), facts=lambda _: self.facts(),
                                     SHORT_ROOT=short_root, Path=lambda p: SimpleNamespace(stat=lambda: self.device))):
            scope.__enter__()
            self.addCleanup(scope.__exit__, None, None, None)
        site_pool._lock.owner = object()
        self.addCleanup(lambda: delattr(site_pool._lock, "owner"))
        self.alive(False)
        self.seat()

    def facts(self):
        return dict(memory_available=200*GIB, swap_free=1, root_used=10*GIB, root_available=400*GIB, data_available=400*GIB,
                    idle_cores=list(self.idle), root_io_pct=1, data_io_pct=1)

    def alive(self, yes):
        (self.group/"cgroup.events").write_text("populated %d\n" % yes)

    def seat(self, cores=None, old=0, **more):
        jobs = [] if cores is None else [dict(run="seat-000001", threads=threads(cores))]
        self.file.unlink() if self.file.exists() else None
        self.file.write_text(json.dumps(dict(dict(schema=light.SCHEMA, generation=light.GENERATION, at=int(time.time())-old, revision=3, jobs=jobs), **more)))

    def short(self, cpus=2, probed=None, armed=None, phase="check"):
        order = dict(run="eval-run-0001", limits=dict(cpus=cpus, memory_mib=1024, disk_mib=1024, seconds=60))
        job = "submit@submit#7.0#99" if phase != "check" else None
        if armed:
            armed = dict(cpus=armed, job=job, return_by=int(time.time())+300)
        with patch.object(site_pool, "wall", return_value=300):
            v = site_pool.preview(order, dict(run="eval-run-0001", contract="b"*64), [], probed=probed, armed=armed, phase=phase, job=job)
        return v["gaps"], v["chosen"]

    def long(self, cores, phase="arm", **scope):
        verified = dict(run="eval-long-001", limits=dict(cpus=len(cores), memory_mib=1024, disk_mib=1024)), None, dict(return_by=0), "b"*64
        reserve = dict(dict(cores=cores, protected_threads=[], exclusive_scope="cores"), **scope)
        data, job = SimpleNamespace(stat=lambda: self.device), "submit@submit#8.0#99"
        observed, state, others = site_pool.long_sample(verified, reserve, data, phase, job)
        return site_pool.long_fit(verified, reserve, dict(self.booking), observed, data, phase, job, [], dict(gaps=[]), sample=(state, others))["gaps"]

    def survey(self, cpus=2):
        import importlib.util
        spec = importlib.util.spec_from_file_location("receive_here", RES/"remote/jobs/code/receive.py")
        with patch.object(sys, "path", [str(RES/"jobs")]+sys.path):
            receive = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(receive)
        import long_resources
        here = SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=1))
        with patch.object(site_pool, "transaction", nullcontext), patch.object(light, "install"), patch.object(receive, "directory", lambda *a: here), \
                patch.multiple(long_resources, WORK=here, booked=lambda _: dict(self.booking), facts=lambda _: self.facts(), sibling_set=site_pool.sibling_set):
            return receive.survey(dict(cpus=cpus))["cores"]

    def test_without_a_seat_eval_takes_one_and_three_first(self):
        self.assertEqual(self.short(4), ([], [1, 3, 6, 7]))
        self.idle = [1, 3, 0, 2, 6]
        self.assertEqual(self.short(4), ([], [1, 3, 6, 0]))     # 开发位最先要的 0、2、4、5 最后才拿
        for idle, cpus, taken in (([0, 1, 2, 4, 6, 9], 4, [1, 6, 9, 0]),        # team-alpha 的例子：前两组拿满，只从最后一组补一个
                                  ([0, 1, 3, 6], 4, [1, 3, 6, 0]), ([0, 2, 7, 9], 3, [7, 9, 0]), ([5, 4, 6, 3], 2, [3, 6]), ([0, 2, 4, 5], 4, [0, 2, 4, 5]),
                                  ([3, 9, 10, 11], 2, [3, 9])):
            self.idle = idle
            self.assertEqual(self.short(cpus), ([], taken))
        self.idle = [1, 3, 10, 11]                              # 10、11 空着也不算
        self.assertEqual(self.short(3), (["idle-physical-cores"], []))
        self.idle = [1, 5, 6]
        self.assertEqual(self.short(4), (["idle-physical-cores"], []))
        self.seat([0, 6, 7, 9])                                 # 有席位时次序一样，席位的核和同胞照旧先扣掉
        self.idle = list(range(12))
        self.assertEqual(site_pool.short_cores([18, 1, 12, 5, 11, 8], 3, [], set(threads([0, 6, 7, 9]))), (1, 8, 5))
        self.assertEqual(site_pool.short_cores([1, 13, 3], 2, [], set()), (1, 3))             # 同一个物理核不算两个
        self.idle = [1, 5, 6]
        self.seat()
        self.assertEqual((self.long([0, 6]), self.long([5, 7], "start")), ([], []))

    def test_a_seat_costs_its_own_cores_and_their_siblings(self):
        self.seat([0, 6, 7, 9])
        self.idle = [0, 5, 6, 7, 8, 9]
        self.assertEqual(self.short(2)[1], [8, 5])
        self.assertEqual(self.survey(1), [8])
        for cores in ([6], [18], [5, 9]):
            self.assertEqual(self.long(cores), [site_pool.SEAT_CORES])
        self.idle = list(range(12))
        self.assertEqual((self.long([5, 8]), self.long([5, 8], "start")), ([], []))         # 不撞核就同时跑
        self.assertEqual(self.long([5, 8], exclusive_scope="node"), ["NODEB development seat in use"])      # 签的是整机，就等席位走

    def test_both_chose_the_same_core(self):
        self.idle = [0, 5, 6, 7, 8, 9, 10, 11]
        gaps, chosen = self.short(2)
        reserved = self.survey(2)
        self.assertEqual((gaps, chosen, reserved), ([], [6, 7], [8, 9]))
        self.seat([0, 6, 8, 9])                                # 开发位在两次持锁之间先订下
        self.assertEqual(self.short(2, probed=chosen, phase="arm"), ([site_pool.SEAT_CORES], chosen))
        for phase in ("arm", "start"):
            self.assertEqual(self.long(reserved, phase), [site_pool.SEAT_CORES])
        self.assertEqual(self.short(2, armed=[12, 6], phase="start"), ([site_pool.SEAT_CORES], [12, 6]))
        self.assertGreaterEqual(self.lock.call_count, 2)

    def test_stale_or_unreadable_file_keeps_eval_off_the_whole_pool(self):
        self.alive(True)
        for spoil in (lambda: self.seat([0, 6, 7, 9], old=21), lambda: self.seat(old=21), lambda: self.seat(generation="other"),
                      lambda: self.seat([1, 5, 6, 7]), self.file.unlink):
            spoil()
            self.idle = list(range(12))
            self.assertEqual((self.short(4), self.short(2)), ((["idle-physical-cores"], []), ([], [1, 3])))
            self.assertEqual(self.survey(1), [3])
            for core in (0, 2, 4, 5, 6, 7, 8, 9, 21):
                for phase in ("arm", "start"):
                    self.assertEqual(self.long([core], phase), [site_pool.SEAT_CORES])
            self.assertEqual((self.long([3]), self.long([1, 3])), ([], []))     # 席位之外只剩 1、3，正好给长票
            with patch.dict(self.booking, unrealized_cores=1):
                self.assertEqual((self.long([3]), self.long([1, 3])), ([], ["idle-physical-cores"]))
            self.idle = [1, 3, 5, 6, 7]
            self.assertEqual(self.short(3), (["idle-physical-cores"], []))

    def test_memory_and_disk_of_an_unknown_seat_are_those_of_one_seat(self):
        self.alive(True)
        self.seat(old=21)
        v = site_pool.light_view(site_pool.light_provider(), "arm", {}, "a"*64)
        self.seat([0, 2, 4, 5])
        w = site_pool.light_view(site_pool.light_provider(), "arm", {}, "a"*64)
        self.assertEqual((v["booking"].run, v["booking"].peaks), (site_pool.UNKNOWN, w["booking"].peaks))
        with patch.object(dev_hooks, "site", side_effect=ValueError):       # 避让模块没装上也一样
            f = site_pool.light_view(site_pool.light_provider(), "arm", {}, "a"*64)
        self.assertEqual((f["booking"], f["protected_threads"]), (v["booking"], v["protected_threads"]))
        self.assertEqual(site_pool.seat_threads(f), set(threads(light.POOL)))

    def test_a_return_that_is_not_proven_still_holds_the_cores(self):
        self.alive(True)
        self.seat([0, 6, 7, 9])                                # 台账没有销，票还在表上
        self.assertEqual(self.long([6]), [site_pool.SEAT_CORES])
        self.seat([0, 6, 7, 9], old=30)                        # 现场服务也没了，单元里还有进程
        self.assertEqual((self.long([6]), self.long([5])), ([site_pool.SEAT_CORES],)*2)
        (self.group/"cgroup.events").write_text("nonsense")     # 读不清当作还在
        self.assertEqual(self.long([5]), [site_pool.SEAT_CORES])
        self.alive(False)
        self.assertEqual((self.long([6]), self.long([5])), ([], []))

    def test_an_empty_list_while_the_unit_lives_frees_nothing(self):
        """现场说没有席位，而同一代的执行单元里还有进程：没证实退净，八个核都不给，内存和磁盘按一个席位扣。"""
        self.alive(True)
        self.seat()
        for core in light.POOL:
            self.assertEqual((self.long([core]), self.long([core], "start")), ([site_pool.SEAT_CORES],)*2)
        self.assertEqual((self.short(2), self.survey(1)), (([], [1, 3]), [3]))
        self.idle = [1, 2, 3, 5, 6]
        self.assertEqual(self.short(3), (["idle-physical-cores"], []))
        self.assertEqual(site_pool.light_view(site_pool.light_provider(), "arm", {}, "a"*64)["booking"].peaks, light.peaks(light.MOST))
        self.alive(False)
        self.assertEqual((self.long([5]), self.short(4)), ([], ([], [1, 3, 6, 2])))

    def test_other_siblings_than_expected_count_as_unknown(self):
        self.seat([0, 6, 7, 9])
        with patch.object(site_pool, "sibling_set", lambda n: {n ^ 1, n}):
            v = site_pool.light_view(site_pool.light_provider(), "arm", {}, "a"*64)
        self.assertEqual(v["booking"].run, site_pool.UNKNOWN)


if __name__ == "__main__":
    unittest.main()

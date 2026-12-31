"""Trial seat accounting and release. Only synthetic in-memory projections."""
from tests.runtime_fixture import RUNTIME
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SLOT = RUNTIME / "dev-slot"
SITE_SLOT = ROOT/"config/dual-host-example/dev-slot"
sys.path[:0] = [str(SLOT/"control"), str(SLOT/"site-eval")]
import lf_fixed_cores as cores
from lf_protocol import digest, NODEB_CORES, nodeb_threads, nodeb_limits, SLOTS, GIB, MIB, Refused, Wait
from lf_limits import verify_unit, verify_limits, LIMIT, DROPIN
from lf_booking_v1 import StationSampler, reserve, phase
from lf_nodeb import relabel_receipt


THREADS = nodeb_threads(NODEB_CORES)
NODEB_SIBLINGS = sorted(set(THREADS)-set(NODEB_CORES))


class OnePlace(unittest.TestCase):
    """What cannot import lf_fixed_cores is compared with it here."""
    def test_unit_switch_and_eval_say_the_same(self):
        sys.path[:0] = [str(SLOT.parent/"resident/remote/eval-long/code"), str(SLOT.parent/"resident/shared")]
        import long_resources, runpy
        trial = runpy.run_path(str(SLOT.parent/"resident/shared/trial_budget.py"))
        self.assertEqual(cores.ALLOCATABLE, tuple(range(10)))
        self.assertEqual(long_resources.ALLOCATABLE, cores.ALLOCATABLE)
        self.assertEqual(trial["MOST"][0], len(cores.ALLOCATABLE))
        self.assertEqual(json.loads((SITE_SLOT/"switch/devslot.json").read_text())["alone"]["threads"], cores.threads(cores.CORES))
        pool = (SLOT.parent/"resident/remote/eval-long/code/site_pool.py").read_text()
        self.assertIn("\nFIXED=(%s)\n" % ",".join(map(str, cores.CORES)), pool)
        self.assertIn("\nPOOL=FIXED+(%s)\n" % ",".join(map(str, cores.POOL[4:])), pool)
        self.assertIn("\nSHORT_ORDER=((1,3),POOL[4:],FIXED)\n", pool)

    def test_unit_leaves_affinity_to_the_holder(self):
        unit = (SITE_SLOT/"seat/units/dev-seat.service").read_text()
        self.assertNotRegex(unit, r"(?m)^\s*CPUAffinity\s*=")

    def test_holder_cannot_accept_work_until_its_exact_affinity_is_granted(self):
        with patch.object(sys, "path", [str(SLOT/"seat/nodeb"), str(SLOT/"site"), *sys.path]):
            import lf_seat_holder as holder
        allowed = cores.threads([0, 4, 6, 9])
        ticket = dict(cores=allowed, count=len(allowed))
        job = dict(net=dict(mode="HOST", allow=[]))
        seat = holder.Seat("/unused", "")

        with patch.object(holder.box, "LINUX", True), patch.object(holder, "threads_of", return_value=allowed+[21]) as topology, \
                patch.object(holder.os, "sched_setaffinity", create=True) as pin, \
                patch.object(holder.os, "sched_getaffinity", create=True, side_effect=[set(allowed[:-1]), set(allowed)]), \
                patch.object(holder, "split_group") as split, patch.object(holder.os, "fork") as fork:
            with self.assertRaisesRegex(ValueError, "CPU thread topology"):
                seat.configure(ticket, [])
            pin.assert_not_called()
            topology.return_value = allowed
            pin.side_effect = PermissionError("affinity denied")
            with self.assertRaises(PermissionError):
                seat.configure(ticket, [])
            pin.side_effect = None
            with self.assertRaisesRegex(ValueError, "threads not granted"):
                seat.configure(ticket, [])
            self.assertEqual(seat.state, "IDLE")
            with self.assertRaisesRegex(ValueError, "cannot stage now"):
                seat.stage(job, [0, 1, 2])
            with self.assertRaisesRegex(ValueError, "not a waiting step"):
                seat.wake({}, [])
            split.assert_not_called()
            fork.assert_not_called()

            seat.configure(ticket, [])
            pin.assert_called_with(0, allowed)
            split.assert_called_once()
            self.assertEqual((seat.state, seat.cores), ("READY", allowed))

    def test_pool_leaves_one_and_three_to_eval_and_ten_eleven_to_resident(self):
        self.assertEqual((len(cores.POOL), set(cores.POOL) & {1, 3, 10, 11}, set(cores.POOL) <= set(cores.ALLOCATABLE)), (8, set(), True))

    def test_choice(self):
        self.assertEqual(cores.choose(set(range(12))), [0, 2, 4, 5])
        self.assertEqual(cores.choose({1, 2, 3, 4, 5, 8, 9, 10, 11}), [2, 4, 5, 8])
        self.assertIsNone(cores.choose({1, 3, 4, 5, 6, 10, 11}))
        self.assertIsNone(cores.choose({0, 2, 4, 6, 7, 8, 9}, cores.CORES))
        for wrong in ([0, 2, 4], [0, 2, 4, 4], [2, 0, 4, 5], [1, 2, 4, 5], [0, 2, 4, 10], [0, 2, 4, 11], [0, 2, 4, 5, 6], [0, 2, 4, True], [0, 2, 4, 22]):
            self.assertFalse(cores.allowed(wrong), wrong)


class Budget(unittest.TestCase):
    def setUp(self):
        self.trial = Mock()
        self.trial.refusal.return_value = None
        module = patch.dict(sys.modules, trial_budget=self.trial)
        module.start()
        self.addCleanup(module.stop)
        self.c = dict(route_epoch=1, slot=SLOTS["nodeb"], limits=nodeb_limits(), allocation_id="seat-000001")
        self.res = dict(cores=list(NODEB_CORES),protected_threads=list(NODEB_SIBLINGS),root_mib=256,
                        runner_scope="SEPARATE",peer_clearance="clear",until=2000,coexist=[])
        self.booking = dict(schema="agentinfra.eval-bookings/1",observed_at=999,until=1200,
                            unrealized_memory=0, unrealized_root=0, unrealized_data=0,
                            unrealized_cores=0,io_ceiling_pct=80,peer_clearance="clear")
        runner = dict(kind="runner_base", phase="ACTIVE", run="original-runner", contract_sha256="1"*64,
                      slot="runner", memory_peak_bytes=6144*MIB, memory_seen_bytes=0,
                      devices=[],cores=[],protected_threads=[],until=3000)
        self.ledger = dict(entries=[runner], runner_mode="METERED", site="nodeb", revision=1,
                           observed_at=1000, route_epoch=1, booking_sha256=digest(self.booking))
        self.facts = dict(observed_at=1000,manager_cores=0,peer_clear=True,attribution_verified=True,
                          sources_disjoint=True,root_device="root",data_device="root",
                          memory_available=62*GIB+128*MIB,runner_memory_max_bytes=6*GIB,swap_free=1,root_used=10*GIB,
                          root_available=100*GIB,data_available=100*GIB,
                          siblings={str(k):[k,k+12] for k in range(12)}, idle_cores=list(range(12)), held_threads=[],
                          coexist_approved=True,all_swap_disabled=True,root_io_pct=2,data_io_pct=2)

    def apply(self, existing=False):
        return reserve(self.ledger,self.c,self.res,lambda _: (self.booking,self.facts),lambda:1000,existing)

    def test_whole_machine_floor_and_same_device(self):
        result = self.apply()
        self.assertEqual(result["memory_after"],40*GIB)
        self.assertEqual(result["device_delta"],{"root":30*GIB+288*MIB})
        self.assertEqual(self.apply(True),result)
        self.assertEqual(len(self.ledger["entries"]),2)
        self.facts["memory_available"] -= 1
        with self.assertRaises(Wait):
            self.apply(True)
        for target in ("ACTIVE","EXITING","RETAINED"):
            phase(self.ledger,self.c,target)
        row = next(x for x in self.ledger["entries"] if x["kind"]=="lf_dev")
        self.assertEqual((row["cores"],row["protected_threads"],row["memory_peak_bytes"]),([],[],0))
        self.facts["swap_free"] = 0
        self.assertFalse(relabel_receipt(self.ledger,self.booking,self.facts,1000)["eligible"])

    def test_station_sample_preserves_the_legacy_runner_row(self):
        def proof(ledger, booking, facts):
            return dict(at=facts["observed_at"], sample_sha256=digest(facts), ledger_sha256=digest(ledger), measured={},
                        peer_clear=True, attribution_verified=True, sources_disjoint=True, coexist_approved=True,
                        all_swap_disabled=True)
        resources = Mock(sibling_set=lambda n: {n, n+12})
        sample = StationSampler(resources, "/", proof, 1)
        for seen in (None, 0):
            self.ledger["entries"][0]["memory_seen_bytes"] = seen
            before = copy.deepcopy(self.ledger["entries"])
            with patch("lf_booking_v1.sample_parallel", return_value=(self.booking, dict(self.facts))):
                sample(self.ledger)
            self.assertEqual(self.ledger["entries"], before)

    def test_trial_race_even_if_previous_offer_permitted_coexistence(self):
        self.trial.refusal.return_value = "trial budget full"
        for kind in ("eval_long", "eval_short"):
            peer = dict(self.ledger["entries"][0],kind=kind,run="eval-000001")
            self.ledger["entries"].append(peer)
            self.res["coexist"]=[peer["run"]]
            before = copy.deepcopy(self.ledger)
            with self.assertRaisesRegex(Wait, "trial budget full"):
                self.apply()
            self.trial.refusal.assert_called_with(4, 16384, seat_run=None, own_box=False)
            self.assertEqual(self.ledger,before)
            self.ledger["entries"].pop()

    def test_busy_or_incomplete_topology_never_moves_seat(self):
        self.facts["idle_cores"].remove(5)
        with self.assertRaises(Wait):
            self.apply()
        self.facts["siblings"]["5"] = [5,18]
        with self.assertRaises(Refused):
            self.apply()
        self.assertEqual(len(self.ledger["entries"]),1)

    def test_booked_cores_are_not_measured_again_and_everything_else_is(self):
        """From the booking on the four cores belong to the seat. What other programs do on them is no reason to wait any more."""
        self.apply()
        self.facts["idle_cores"] = [1, 3, 6, 7, 8, 9]
        self.apply(True)
        self.facts["held_threads"] = [22]                       # original work on 10/22 does not touch seat 0,2,4,5
        self.apply(True)
        good = dict(self.facts, held_threads=[])
        for idle in ([], [0, 2, 4, 5], [10, 11]):               # management runs on 10 and 11: no core of 0-9 is asked for on top
            self.facts.update(good, idle_cores=idle)
            self.apply(True)
            self.booking["unrealized_cores"] = 1                # what is promised to others still is, and 10 and 11 cannot pay for it
            self.ledger["booking_sha256"] = digest(self.booking)
            with self.assertRaisesRegex(Wait, "other CPU reservations"):
                self.apply(True)
            self.booking["unrealized_cores"] = 0
            self.ledger["booking_sha256"] = digest(self.booking)
        for change in (dict(held_threads=[5]), dict(held_threads=[17]), dict(held_threads=None),
                       dict(memory_available=good["memory_available"]-1), dict(swap_free=0), dict(root_available=30*GIB, data_available=30*GIB), dict(root_io_pct=80), dict(data_io_pct=80)):
            with self.subTest(change):
                self.facts.update(good, **change)
                with self.assertRaises(Wait):
                    self.apply(True)
        for change in (dict(coexist_approved=False), dict(all_swap_disabled=False), dict(peer_clear=False), dict(siblings={**good["siblings"], "5": [5, 18]})):
            with self.subTest(change):
                self.facts.update(good, **change)
                with self.assertRaises(Refused):
                    self.apply(True)
        self.facts.update(good)
        del self.facts["held_threads"]                          # a sampler that does not say it is no permission
        with self.assertRaises(Refused):
            self.apply(True)
        self.facts.update(good)
        self.ledger["entries"].append(dict(self.ledger["entries"][0], run="another-job-1", kind="other", cores=[7], protected_threads=[19]))
        with self.assertRaises(Wait):
            self.apply(True)

    def test_limits_before_and_after_launch(self):
        self.assertEqual("sha256:"+digest(DROPIN),"sha256:40387274ea001b52a4a7b874dc3a3797bd320b322cdc3a695c95dd7889109c4a")
        spec = dict(source_matches=True,disk_ok=True,persistent_sha256=digest(DROPIN),affinity=sorted(THREADS))
        verify_unit(spec,NODEB_CORES)
        runtime = dict(spec,recreated=True,effective=LIMIT,swap=0,period=100000,quota=800000,
                       ancestors_ok=True, all_descendants=True)
        verify_limits(runtime,NODEB_CORES)
        for key,value in (("quota",400000),("effective",6*GIB),("swap",1),("affinity",list(NODEB_CORES))):
            with self.assertRaises(Refused):
                verify_limits(dict(runtime,**{key:value}),NODEB_CORES)
        other = [6, 7, 8, 9]                                   # another choice is held to its own threads
        verify_limits(dict(runtime,affinity=nodeb_threads(other)),other)
        for affinity,chosen in ((sorted(THREADS),other),(nodeb_threads(other),list(NODEB_CORES)),(nodeb_threads([1,2,3,4]),[1,2,3,4]),(nodeb_threads([0,6,9,11]),[0,6,9,11])):
            with self.assertRaises(Refused):
                verify_limits(dict(runtime,affinity=affinity),chosen)


if __name__ == "__main__":
    unittest.main()

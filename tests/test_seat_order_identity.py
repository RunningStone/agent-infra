"""Repair the management ledger after rolling the driver back from v2.3.3 to v2.2.13."""
from contextlib import redirect_stdout, ExitStack
from io import StringIO
import runpy
from types import MethodType
import unittest
from unittest.mock import patch

from tests import test_dev_seat as seats

from lf_bridge import Monitor
from lf_home_files import exclusive
from lf_protocol import GEN, Refused, Wait, decode, digest, encode, isint, need, same
from lf_runtime import drive_once
from lf_seat_desk import prepared
from nodeb_login import LoginWait

REPAIR = runpy.run_path(str(seats.HERE.parent/"recovery/seat_order_identity.py"))


def management_v2_2_12(self, argv, raw, closing=False):
    """Frozen v2.2.12 Mux.management, also used by v2.2.13."""
    identity = dict(site="nodeb", generation=GEN, order=self.i.order["seat_order_sha256"],
                    change=self.i.order["change_id"])
    session = "lf-"+digest(identity)
    debit = None
    if not self.present(session,identity):
        with self.log.transaction() as db:
            log = db.setdefault("admin_budget",dict(identity=identity,count=0))
            need(same(log["identity"],identity) and isint(log["count"],0,128),"changed site route")
            if log["count"] >= (128 if closing else 96):
                raise Wait("management budget exhausted")
            log.update(count=log["count"]+1,at=self.now())
            debit = log["count"]
    try:
        return self.exchange(session,identity,argv,raw,8,debit)
    except LoginWait:
        with self.log.transaction() as db:
            log = db["admin_budget"]
            if debit is not None and log["count"] == debit:
                log["count"] = debit-1
        raise


class OneRound(Exception):
    pass


class Recovery(unittest.TestCase):
    def setUp(self):
        self.w = w = seats.World()
        self.addCleanup(w.close)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch("lf_home_files.ROOT", w.root))
        (w.root/"admission.lock").touch(mode=0o600)
        self.output = self.stack.enter_context(redirect_stdout(StringIO()))
        self.recorded, self.installed, self.change = "2"*64, "1"*64, "msg_"+"a"*12
        self.calls, self.session = [], None
        station = w.station
        del station.ask
        station.call = station._rpc
        station.management = MethodType(management_v2_2_12,station)
        station.present = lambda session, identity: self.session == session
        station.exchange = self.exchange
        station.i.order.update(change_id=self.change, seat_order_sha256=self.installed)
        with w.management.transaction() as db:
            db["admin_budget"] = dict(count=10,at=w.now,window_started_at=w.now-60,
                                      identity=dict(site="nodeb",generation=GEN,change=self.change,order=self.recorded))
        w.ctl("open","30")
        with self.assertRaisesRegex(Refused,"changed site route"):
            w.drive()
        self.old_run = w.management.snapshot()["offer_intent"]
        w.now = w.store.snapshot()["seat"]["hand"]["until"]

    def exchange(self, session, identity, argv, raw, seconds, debit):
        packet = decode(raw)
        self.calls.append((self.w.now, packet["op"], packet["body"], debit))
        self.session = session
        return self.w.wire(packet["op"], raw)

    def recover(self, expected=None, go="msg_"+"b"*12, rows=(), installed=None):
        order = dict(seat_order_sha256=installed or self.installed,change_id=self.change)
        return REPAIR["migrate"](self.w.store,self.w.management,exclusive,lambda: order,
                                 lambda _: rows,expected or self.recorded,go)

    def retire_plan(self):
        with self.assertRaisesRegex(Refused,"changed site route"):
            self.w.station.maintain(self.w.desk)
        self.assertIn(self.old_run,self.w.store.snapshot()["retired_plans"])

    def verify_recovery(self):
        import lf_driver
        w = self.w
        self.assertTrue(prepared(w.store.snapshot(),self.old_run,w.now)["returning"])
        before = w.management.path.read_bytes()
        expected = decode(before)
        expected["admin_budget"]["identity"]["order"] = self.installed
        debit = expected["admin_budget"]["count"]+1
        self.assertEqual(self.recover(go=None),0)
        self.assertEqual(w.management.path.read_bytes(),before)
        rounds = []
        runtime = dict(generation=GEN,site="nodeb",site_set={"nodeb"},station_transport=w.station,application=w.desk,
                       monitor=Monitor(w.control,None,monotonic=w.clock,site="nodeb"),now=w.clock,
                       alert=lambda code,why: rounds.append((w.now,code)),publish=lambda row:None)
        released = []

        def wait(seconds):
            if not released:
                self.assertEqual(rounds,[(w.now,"driver")])
                self.assertEqual(self.calls,[])
                self.assertEqual(w.management.path.read_bytes(),before)
                self.assertEqual(self.recover(),0)
                released.append(w.now)
                self.assertEqual(w.management.snapshot(),expected)
                backup, = w.management.path.parent.glob("state.before-seat-order-*.json")
                self.assertEqual((backup.read_bytes(),backup.stat().st_mode&0o777),(before,0o600))
                w.ms += int(seconds*1000)
            else:
                raise OneRound

        ledger = w.ledger.path.read_bytes()
        site = w.service.private.read()
        with patch.object(w.service,"close_box",wraps=w.service.close_box) as close_box, self.assertRaises(OneRound):
            lf_driver.serve(runtime,drive_once,wait=wait,mono=w.clock)
        close_box.assert_called_once_with(self.old_run)
        self.assertEqual(self.calls,[(released[0]+1,"discard",{"run":self.old_run},debit)])
        expected["admin_budget"].update(count=debit,at=released[0]+1)
        expected.pop("offer_intent")
        self.assertEqual(w.management.snapshot(),expected)
        self.assertIsNone(prepared(w.store.snapshot(),None,w.now))
        self.assertEqual(w.left(),"")
        self.assertIsNone(site["box"])
        self.assertNotIn(self.old_run,site["offers"])
        site["offers"][self.old_run] = {"discarded":True}
        self.assertEqual(w.service.private.read(),site)
        self.assertEqual(w.ledger.path.read_bytes(),ledger)
        self.assertNotIn(self.old_run,w.rows())
        self.assertEqual(w.native.sent,0)
        w.ctl("open","30")
        r=w.until("EXECUTING")
        new=r["key"]["allocation_id"]
        self.assertNotEqual(new,self.old_run)
        self.assertEqual((w.native.sent,w.starts),(1,[new]))
        self.assertEqual([(op,body["run"],n) for _,op,body,n in self.calls],
                         [("discard",self.old_run,debit),("offer",new,None)])
        self.assertEqual(w.management.snapshot()["admin_budget"],expected["admin_budget"])
        self.assertNotIn(self.old_run,w.rows())

    def test_rollback_discards_then_starts_a_different_allocation(self):
        self.retire_plan()
        self.verify_recovery()

    def test_rollback_with_a_budget_alert_can_discard_and_reuse_the_connection(self):
        # A ledger with its ordinary login budget spent still allows returns.
        with self.w.management.transaction() as db:
            db["admin_budget"]["count"] = 96
            db["admin_blocked"] = "budget_exhausted"
        self.retire_plan()
        self.verify_recovery()

    def test_all_refusals_keep_the_management_file_byte_for_byte(self):
        w=self.w
        before=w.management.path.read_bytes()
        control=w.store.path.read_bytes()
        tests=(
            ("open allocation",lambda db:db["allocations"].update(other={"state":"EXECUTING"}),None,{}),
            ("offer not retired",None,None,{}),
            ("queue",None,None,{"rows":[{"ciworkload":"devslot-nodeb-dev-v1"}]}),
            ("old digest",None,None,{"expected":"9"*64}),
            ("site",None,{"site":"unknown"},{}),
            ("generation",None,{"generation":"other-generation"},{}),
            ("change",None,{"change":"msg_"+"c"*12},{}),
        )
        self.retire_plan()
        retired=w.store.path.read_bytes()
        for name, patch_control, patch_identity, opts in tests:
            with self.subTest(name=name):
                w.store.path.write_bytes(control if name=="offer not retired" else retired)
                w.management.path.write_bytes(before)
                if patch_control:
                    with w.store.transaction() as db:
                        patch_control(db)
                if patch_identity:
                    with w.management.transaction() as db:
                        db["admin_budget"]["identity"].update(patch_identity)
                raw=w.management.path.read_bytes()
                self.assertEqual(self.recover(**opts),10)
                self.assertEqual(w.management.path.read_bytes(),raw)
        with self.subTest(name="invalid budget flagged by the newer driver"):
            w.management.path.write_bytes(before)
            with w.management.transaction() as db:
                db["admin_budget"]["count"] = 129
                db["admin_blocked"] = "budget_invalid"
            raw = w.management.path.read_bytes()
            self.assertEqual(self.recover(),10)
            self.assertEqual(w.management.path.read_bytes(),raw)
        w.management.path.write_bytes(before)
        w.store.path.write_bytes(retired)
        for lock, error in ((lambda:exclusive("admission.lock"),BlockingIOError),
                            (w.management.transaction,RuntimeError),(w.store.transaction,RuntimeError)):
            with lock(), self.assertRaises(error):
                self.recover()
            self.assertEqual(w.management.path.read_bytes(),before)
        self.assertEqual(list(w.management.path.parent.glob("state.before-seat-order-*.json")),[])

    def test_repeating_or_reversing_the_repair(self):
        self.retire_plan()
        w=self.w
        before=w.management.path.read_bytes()
        self.assertEqual(self.recover(),0)
        after=w.management.path.read_bytes()
        self.assertEqual(self.recover(),0)
        self.assertEqual(w.management.path.read_bytes(),after)
        self.assertIn("不用换",self.output.getvalue())
        self.assertEqual(len(list(w.management.path.parent.glob("state.before-seat-order-*.json"))),1)
        self.assertEqual(self.recover(expected=self.installed,installed=self.recorded),0)
        self.assertEqual(w.management.path.read_bytes(),before)

    def test_target_has_the_approved_hash_and_a_complete_activation(self):
        from lf_deploy import create
        order = dict(seat_order_sha256=self.installed, change_id=self.change)
        inventory = dict(files=[])
        stamp = dict(order_sha256=digest(order),inventory_sha256=digest(inventory))
        image = self.w.root/"images"/digest(stamp)
        image.mkdir(parents=True,mode=0o700)
        with patch("lf_home_files.build_image", return_value=(order,inventory)), patch("lf_seat_pin.SEAT_ORDER", self.installed):
            create(image/"sealed.json",0o400,encode(stamp))
            create(image/"order.json",0o400,encode(order))
            with self.assertRaises(FileNotFoundError):
                REPAIR["installed_order"]()
            create(image/"inventory.json",0o400,encode(inventory))
            self.assertEqual(REPAIR["installed_order"](),order)
            with patch("lf_seat_pin.SEAT_ORDER", self.recorded), self.assertRaises(Refused):
                REPAIR["installed_order"]()

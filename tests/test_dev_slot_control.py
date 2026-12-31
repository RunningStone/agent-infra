"""Management tests use a private directory and in-process transports only."""
from tests.runtime_fixture import RUNTIME
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.append(str(RUNTIME / "resident/shared"))      # nodeb_login
sys.path[:0]=[str(RUNTIME / "dev-slot"/d) for d in ("control","site-eval")]
import lf_deploy as deploy
import lf_home_files as home
import lf_driver as driver
from lf_protocol import GEN, Refused, Wait, key, encode, decode
from lf_store import Store
from lf_control_v1 import Control, call, initial
from lf_guard import priority
from lf_channel import Station
from lf_policy import ep_gate
from lf_runtime import drive_once
from lf_bridge import Monitor


class StopLoop(Exception):
    pass


class Home(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=str(ROOT))
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        lock=self.root/"site.lock"
        lock.touch(mode=0o600)
        self.store=Store(self.root,lock)
        with self.store.transaction(initialize=initial()):
            pass
        self.c=dict(allocation_id="lf-nodeb-sample",site="nodeb",route_epoch=1,opens=101,
                    cutoff=191,return_by=19000)
        self.native=Mock()
        self.ctrl=self.control()

    def control(self):
        ctrl=Control(self.store,lambda:110,Mock(),Mock(),self.native,{},None,None,None)
        ctrl.verify=key
        ctrl.require_current=lambda c:None
        return ctrl

    def test_no_second_submit_after_unknown_reply_and_restart(self):
        record=self.ctrl.submit(self.c)
        self.assertEqual(record,self.ctrl.submit(self.c))
        with self.assertRaises(Wait):
            self.ctrl.submit(dict(self.c,allocation_id="lf-nodeb-other"))
        self.ctrl.patch(record,state="ARMED",armed_revision=9)
        self.native.lookup.return_value=None
        def disconnect(c,mark):
            mark()
            raise TimeoutError
        self.native.issue_marked.side_effect=disconnect
        run=self.c["allocation_id"]
        self.assertEqual(self.ctrl.tick(run)["send_intent"],110)
        self.assertEqual(self.control().tick(run)["state"],"ARMED")
        self.native.issue_marked.assert_called_once()
        self.native.release.assert_not_called()

    def test_early_close_binds_original_before_contact(self):
        station=object.__new__(Station)
        calls=[]
        station._original=lambda c:({"g":1},{"r":2})
        def rpc(verb,raw):
            packet=decode(raw)
            calls.append(verb)
            if verb=="authority":
                self.assertIsNone(packet["key"])
                self.assertEqual(packet["body"]["contract"],self.c)
                body=dict(key=key(self.c),accepted=True)
            else:
                self.assertEqual(packet["key"],key(self.c))
                body=dict(closed=True)
            return encode(dict(packet,code="OK",body=body))
        station.call=rpc
        station.seal_matcher(self.c,None,ep_gate())
        self.assertEqual(calls,["authority","close_matcher"])
        station.call=lambda *args: (_ for _ in ()).throw(TimeoutError())
        with self.assertRaises(TimeoutError):
            station.seal_matcher(self.c,None,ep_gate())

    def test_retryable_site_denial_keeps_explicit_refusals_and_binding_errors(self):
        for op in ("permit","refresh","free"):
            generic=dict(state=None,retry_at=None)
            for code in ("DENIED","STALE","BUSY"):
                with self.subTest(op=op,code=code), self.assertRaises(Wait):
                    call(lambda req:dict(req,code=code,body=generic),op,key(self.c),{},1)
            for code,body in (("CONFLICT",generic),("DENIED",{"why":"other execution"})):
                with self.subTest(op=op,code=code), self.assertRaises(Refused):
                    call(lambda req:dict(req,code=code,body=body),op,key(self.c),{},1)
            with self.assertRaisesRegex(Refused,"crossed response"):
                call(lambda req:dict(req,code="DENIED",body=generic,key={}),op,key(self.c),{},1)

    def test_no_trial_overlap_or_undo_during_use(self):
        priority([])
        with self.assertRaises(Wait):
            priority([dict(CIRunId="eval-example")],self.c)
        gates=dict(intake=None,hold_pending=None,hold_active={})
        deploy.idle(initial(),gates)
        for changed in (dict(hold_active={"x":1}),dict(intake={}),dict(hold_pending={})):
            with self.assertRaises(Refused):
                deploy.idle(initial(),dict(gates,**changed))
        for changed in (dict(seat={"lane":"SEAT"}),dict(seat={"hand":{}}),
                        dict(allocations={"ticket":{"state":"EXECUTING"}})):
            with self.assertRaises(Refused):
                deploy.idle(dict(initial(),**changed),gates)

    def test_boot_idle_local_heartbeat(self):
        beats=[]
        runtime=dict(generation=GEN,site="nodeb",site_set={"nodeb"},monitor=Monitor(self.ctrl,None),
                     now=lambda:110,application=Mock(),publish=beats.append,alert=Mock(),
                     can_issue=Mock(),ordered_candidates=lambda:[{"site":"nodeb"}],
                     authorization=lambda _: (200,200),verify_source=None)
        self.ctrl.a.side_effect=lambda req:dict(req,code="NO_WORK",body={})
        times=[]
        def end(_):
            times.append(1)
            if len(times)==2:
                raise StopLoop
        with patch.object(driver,"exclusive",return_value=nullcontext()), \
             patch.object(driver,"admissible",return_value=True), self.assertRaises(StopLoop):
            driver.serve(runtime,drive_once,wait=end)
        self.assertEqual(beats,[dict(generation=GEN,occupied=False,at=110,ready=True)]*2)
        self.ctrl.a.assert_called_once()
        runtime["can_issue"].assert_not_called()
        self.assertEqual(self.native.mock_calls,[])

    def test_initialization_persists_off_and_never_repairs_missing_ledger(self):
        root=self.root/"lf-dev"
        with patch.object(home,"ROOT",root),patch.object(deploy,"ROOT",root), \
             patch.object(deploy,"ADMIN",self.root/"admin"),patch.object(deploy,"operator"), \
             patch.object(deploy,"Installed"),patch.object(deploy,"build_image",return_value=({"a":1},{"b":2})):
            deploy.initialize()
            store=home.state("control")
            self.assertNotIn("seat",store.read())
            with store.transaction() as db:
                db["seat"]=dict(lane="OFF",n=4)
            deploy.initialize()
            self.assertEqual(store.read()["seat"]["n"],4)
            store.path.rename(store.path.with_suffix(".held"))
            with self.assertRaises(FileNotFoundError):
                deploy.initialize()


if __name__ == "__main__":
    unittest.main()

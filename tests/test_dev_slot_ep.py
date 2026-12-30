"""File-only three-slot checks. No native commands or host access."""
from tests.runtime_fixture import RUNTIME
from pathlib import Path
import hashlib
import importlib.util
import json
import sys
import unittest
from unittest.mock import patch

ROOT = RUNTIME
SITE_EXAMPLE = Path(__file__).resolve().parents[1]/"config/dual-host-example"
EP = ROOT/"dev-slot/ep"
CONTROL = ROOT/"dev-slot/control"
RES = ROOT/"resident"
sys.path[:0] = [str(CONTROL), str(CONTROL.parent/"site-eval")]
from lf_protocol import GEN, SHORT, LONG, SLOTS, nodeb_limits, native_ad, Refused
from lf_policy import digest, ep_gate, ep_values, nodeb_ep, Parallel
from lf_wait_v1 import public_grant, wait, stamp


class ThreeSlots(unittest.TestCase):
    def setUp(self):
        self.ticket = dict(offer={"offer_id":"seat-1"}, limits=nodeb_limits(),
                           site="nodeb", slot=SLOTS["nodeb"], allocation_id="lf-nodeb-demo",
                           opens=100, cutoff=190, hard_until=18250, priority=0)
        self.held = dict(native_ad(self.ticket), ClusterId=5, ProcId=0, JobStatus=5,
                         HoldReasonCode=15, GlobalJobId="submit@submit#5.0#99")

    def test_static_slot_and_gate(self):
        raw = (RES/"remote/a2-ep-public/etc/ep.conf").read_bytes()
        ep = (EP/"etc/ep.conf").read_bytes()
        self.assertEqual(ep, nodeb_ep(raw, digest(raw), nodeb_limits(), 3))
        old, = (line[8:] for line in raw.splitlines() if line.startswith(b"START = "))
        new, = (line[8:] for line in ep.splitlines() if line.startswith(b"START = "))
        self.assertTrue(new.startswith(b"("+old+b") || "))
        starts = json.loads((SITE_EXAMPLE/"recovery/starts.json").read_bytes())
        remote_starts = starts.get("node-b") or starts.get("nodeb") or {}
        if remote_starts and not all(v == "example-three-slot-start" for v in remote_starts.values()):
            self.assertIn("sha256:"+hashlib.sha256(new).hexdigest(), remote_starts)
        self.assertEqual((ROOT/"dev-slot/gate/98-gate.conf").read_bytes(), ep_gate())
        self.assertIn(b"SLOT_TYPE_3 = cpus=8, memory=16384, disk=3%, swap=0%", ep)
        self.assertIn(b"SLOT3_EXECUTE = /state/lf-dev-control", ep)
        self.assertEqual(Parallel.starter_image((RES/"remote/a2-ep-public/code/starter.py").read_bytes()),
                         (EP/"code/starter.py").read_bytes())
        self.assertEqual(ep_values()["AGENTINFRADevAdmission"], "FALSE")
        opened = ep_values(self.ticket,self.held,104)
        self.assertEqual([opened["AGENTINFRADev"+k] for k in ("Until","Cpu","Memory","Disk")],
                         ["149","4","16384","31457280"])
        for change in (dict(NumJobStarts=1),dict(RequestCpus=8),dict(RequestMemory=6144)):
            with self.assertRaises(Refused):
                ep_values(self.ticket,dict(self.held,**change),104)

    def test_waiter_no_second_start(self):
        grant = public_grant(self.ticket,self.held,104)
        job = dict(grant["signature"],jobcurrentstartdate=105)
        instance = stamp(grant,105)
        machine = dict(name=SLOTS["nodeb"],agentinfrageneration=GEN)
        class Clock:
            now = mono = staticmethod(lambda:106)
        def read(tag):
            if tag=="terminal":
                return dict(instance,outcome="ok",manifest_sha256="a"*64)
            return dict(instance,started_at=105)
        self.assertEqual(wait(grant,job,machine,Clock,read)[0],0)
        def missing(tag):
            if tag=="consumed":
                raise FileNotFoundError
            return read(tag)
        with self.assertRaises(Refused):
            wait(grant,job,machine,Clock,missing)

    def test_eval_readback_independent(self):
        path=EP/"code/ep-native.py"
        spec=importlib.util.spec_from_file_location("dev_readback",path)
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        address="<@@POOL_NODEB_EP@@:19620?sock=startd>"
        def source(p,*_):
            if p==mod.ADDRESS_FILE:
                return address
            if p==mod.GATE:
                return "".join(k+" = FALSE\n" for k in mod.FIELDS)
            if p==mod.A2:
                return "".join(k+" = FALSE\n" for k in mod.LONG_FIELDS)
            raise FileNotFoundError(p)
        projected = [dict(Name=name,Machine=SHORT.split("@")[1],MyAddress=address) for name in (SHORT,LONG)]
        def query(cmd,*args):
            if cmd.endswith("condor_status"):
                return json.dumps(projected)
            return "FALSE\n"*len(mod.FIELDS)
        with patch.object(mod,"supported",source),patch.object(mod,"native",query), \
             patch.object(mod.os,"getuid",return_value=64),patch.object(mod.os,"geteuid",return_value=64), \
             patch.object(mod.os,"getgid",return_value=64),patch("builtins.print") as log:
            mod.main("inspect-all")
            self.assertEqual(set(json.loads(log.call_args.args[0])),{"site","source","gate","a2_gate","slot","a2_slot"})
            before = json.loads(log.call_args.args[0])
            projected.append(dict(Name=SLOTS["nodeb"], Disk=0, State="Claimed"))
            mod.main("inspect-all")
            self.assertEqual(json.loads(log.call_args.args[0]),before)
            with self.assertRaises(FileNotFoundError):
                mod.main("inspect-dev")


if __name__ == "__main__":
    unittest.main()

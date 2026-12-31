"""Private disposable directories and fake command executors only."""
import base64
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from integration.cutover_files import digest, transaction, write, stamp, state
from integration.cutover_plan import allowed, schedule, STEPS


class HostTransaction(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name).resolve()
        self.old = self.work/"original"
        self.gone = self.work/"retire"
        self.fresh = self.work/"new"/"code"
        write(self.old, b"before", 0o600)
        write(self.gone, b"keep")
        self.args = dict(root=str(self.work/"backup"), rows=[
            dict(target=str(self.old), baseline=digest(b"before"), sha256=digest(b"after"), mode="0400"),
            dict(target=str(self.fresh), baseline=None, sha256=digest(b"new"), mode="0400"),
            dict(target=str(self.gone), baseline=digest(b"keep"))],
            payload={"0":base64.b64encode(b"after"),"1":base64.b64encode(b"new")}, until=time.time()+30)

    def run_op(self, name):
        result = transaction(name, **self.args)
        if name == "backup":
            self.args["seal"] = result["seal"]
        return result

    def test_roundtrip(self):
        self.run_op("inspect")
        self.assertFalse(Path(self.args["root"]).exists())
        self.run_op("backup")
        self.run_op("verify-backup")
        self.run_op("place")
        self.run_op("verify-release")
        self.assertFalse(self.gone.exists())
        self.assertEqual(stamp(self.old), digest(b"after"))
        self.run_op("return")
        self.run_op("verify-return")
        self.assertFalse(self.fresh.exists())
        self.assertEqual(self.old.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.gone.read_bytes(), b"keep")
        self.assertEqual(self.run_op("return")["changed"], 0)

    def test_same_destination_after_interrupted_install(self):
        self.fresh = self.fresh.parent/"release/code"
        self.args["rows"][1]["target"] = str(self.fresh)
        self.run_op("backup")
        def interrupted(path,*args,**kwargs):
            if path == self.fresh:
                raise OSError("interruption after mkdir")
            write(path,*args,**kwargs)
        with patch("integration.cutover_files.write",side_effect=interrupted), self.assertRaises(OSError):
            self.run_op("place")
        self.assertTrue(self.fresh.parent.exists())
        self.run_op("return")
        self.assertFalse((self.work/"new").exists())
        self.args["root"] = str(self.work/"second")
        for op in ("backup","place","verify-release","return","verify-return"):
            self.run_op(op)
        self.assertFalse((self.work/"new").exists())

    def test_nonempty_and_preexisting_directories_survive(self):
        self.run_op("backup")
        self.run_op("place")
        other = self.fresh.parent/"other"
        write(other,b"foreign")
        self.assertEqual(self.run_op("return")["kept_dirs"],[str(other.parent)])
        self.assertEqual(other.read_bytes(),b"foreign")
        other.unlink()
        self.args["root"] = str(self.work/"second")
        for op in ("backup","place","return"):
            self.run_op(op)
        self.assertTrue(other.parent.is_dir())

    def test_reject_before_any_replacement(self):
        self.run_op("backup")
        self.args["payload"]["1"] = b"bad!"
        with self.assertRaises(ValueError):
            self.run_op("place")
        self.assertEqual(self.old.read_bytes(), b"before")

    def test_foreign_original_and_fresh_name(self):
        self.fresh.parent.mkdir()
        write(self.fresh, b"new")
        with self.assertRaises(ValueError):
            self.run_op("backup")

    def test_cannot_replace_operator_edits(self):
        self.run_op("backup")
        self.run_op("place")
        self.fresh.chmod(0o600)
        self.fresh.write_bytes(b"operator")
        with self.assertRaises(ValueError):
            self.run_op("return")
        self.assertEqual(self.old.read_bytes(), b"after")

    def test_preimage_corruption_fails_before_changes(self):
        self.run_op("backup")
        Path(self.args["root"],"0").chmod(0o600)
        with self.assertRaises(ValueError):
            self.run_op("place")
        self.assertEqual(self.old.read_bytes(), b"before")

    def test_no_symlink(self):
        self.fresh.parent.mkdir()
        self.fresh.symlink_to(self.old)
        with self.assertRaises(ValueError):
            self.run_op("inspect")

    def test_deadline(self):
        self.run_op("backup")
        self.args["until"] = 1
        with self.assertRaises(ValueError):
            self.run_op("place")
        self.assertEqual(self.old.read_bytes(), b"before")


    def test_compatibility_is_explicit(self):
        self.args["rows"][0]["alternate"]={"mode":"0400","sha256":digest(b"compatible")}
        self.run_op("backup")
        self.run_op("place")
        self.args.update(compatible=True,payload={"0":base64.b64encode(b"compatible")})
        self.run_op("return")
        self.run_op("verify-return")
        self.assertEqual(self.old.read_bytes(), b"compatible")
        self.assertEqual(self.run_op("return")["changed"], 0)

    def test_monitor_scope(self):
        self.args["rows"][0]["monitor"]=True
        self.run_op("backup")
        self.run_op("place")
        self.args["local_only"]=True
        self.run_op("return")
        self.run_op("verify-return")
        self.assertEqual(self.old.read_bytes(), b"before")
        self.assertEqual(self.fresh.read_bytes(), b"new")
        self.assertFalse(self.gone.exists())


    def test_protected_runtime_records(self):
        policy=self.work/"policy"
        pin=self.work/"policy-pin"
        pointer=self.work/"identity-reference"
        write(policy,b"live policy")
        write(pin,digest(b"live policy")[7:].encode())
        write(pointer,b"reference only")
        self.args["records"] = [
            dict(path=str(policy),sha=digest(b"live policy"),pin=str(pin),retain=True,reference=False),
            dict(path=str(pointer),sha=None,pin=None,retain=False,reference=True)]
        self.run_op("backup")
        folder=Path(self.args["root"])
        self.assertEqual((folder/"runtime-0").read_bytes(),b"live policy")
        self.assertFalse((folder/"runtime-1").exists())
        self.run_op("place")
        write(pointer,b"rotated",previous=state(pointer))
        self.run_op("return")
        self.run_op("verify-return")
        self.assertEqual(pointer.read_bytes(),b"rotated")
        (folder/"runtime-0").chmod(0o600)
        with self.assertRaises(ValueError):
            self.run_op("verify-backup")

    def test_unpinned_policy_no_backup(self):
        bad=self.work/"bad"
        write(bad,b"mismatch")
        self.args["records"]=[dict(path=str(self.old),sha=None,pin=str(bad),retain=True,reference=False)]
        with self.assertRaisesRegex(ValueError,"policy pin"):
            self.run_op("backup")
        self.assertFalse(Path(self.args["root"]).exists())


class Rules(unittest.TestCase):
    def test_registered_actions(self):
        import re
        data = STEPS.read_text()
        names = re.findall(r"@@([A-Z0-9_]+)@@", data)
        values = {name:"/example/"+name for name in names}
        manifest = json.loads((STEPS.parent/"resident/manifest.json").read_bytes())
        rows = [{"place": k} for k, v in manifest["places"].items()
                if not (isinstance(v, dict) and v.get("install") is False)]
        result = schedule(json.loads(data),manifest["places"],rows,values)
        self.assertEqual(1,sum(item["id"]=="nodeb-ep" for item in result))
        self.assertFalse(any("@@" in str(item) for item in result))

    def test_registered_stop_then_start(self):
        rows={r["id"]:r for r in json.loads(STEPS.read_text())["steps"]}
        def ordered(phase):
            return [r["id"] for r in sorted(rows.values(),key=lambda r:r.get("order",0)) if r["phase"]==phase]
        off=ordered("stop")
        on=ordered("switch")
        self.assertLess(off.index("item03-ep-pause"),off.index("item02-broker-nodeb-return"))
        self.assertLess(off.index("item02-broker-mac-return"),off.index("item02-tls-mac-return"))
        self.assertLess(on.index("item02-tls-mac-refresh"),on.index("nodeb-ep"))
        self.assertLess(on.index("nodeb-ep"),on.index("item02-broker-nodeb-refresh"))
        self.assertEqual(rows["item03-ep-pause"]["before"][-1],"ep-old-check")
        self.assertEqual(rows["item03-ep-pause"]["undo"][-1],"ep-old-on")
        self.assertEqual(rows["nodeb-ep"]["undo"][-2:],["-","ep-new-off"])
        self.assertEqual(rows["nodeb-ep"]["restored"][-2:],["-","ep-new-off-verify"])
        for name in ("tls-nodeb","tls-mac","broker-nodeb","broker-mac"):
            for key,expected in (("return",("off","on")),("refresh",("on","off"))):
                r=rows["item02-"+name+"-"+key]
                self.assertEqual((r["apply"][3],r["undo"][3]),expected)
                if name.endswith("-nodeb"):
                    for action in ("before","apply","verify","undo","restored"):
                        self.assertTrue(r[action][-1].endswith("/.cutover-@@GO@@/index.json"))

    def test_no_removal_in_argv(self):
        for row in json.loads(STEPS.read_text())["steps"]:
            for key in ("before","apply","verify","undo","restored"):
                self.assertFalse(any(Path(a).name in ("rm","rmtree","--recursive","-rf","-fr")
                                     for a in row.get(key,[])),row["id"])
        with self.assertRaises(ValueError):
            allowed(["/usr/bin/rm","-rf","somewhere"])

    def test_no_user_manager_changes(self):
        for verb in ("daemon-reload","enable","disable","mask","edit","set-property","revert"):
            with self.subTest(verb=verb), self.assertRaises(ValueError):
                allowed(["/usr/bin/systemctl","--user",verb,"test.service"])
        allowed(["/usr/bin/python3","-IBS","reboot_host.py","link"])

    def test_missing_items_refused(self):
        doc=json.loads(STEPS.read_bytes())
        doc["steps"]=[]
        with self.assertRaisesRegex(ValueError,"item09"):
            schedule(doc, {"ep":{}}, [{"place":"ep"}], {})

class RemoteLock(unittest.TestCase):
    def test_disconnected_stop_loses_permission_before_reverse(self):
        import fcntl
        from integration import cutover_plan as plan, cutover_services as services
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()
            index=root/"index.json"
            index.touch()
            machine=plan.Plan.__new__(plan.Plan)
            machine.homes={"mac":root,"nodeb":root}
            machine.values={}
            machine.deadline=1035
            stop=dict(id="test",host="nodeb",apply=["stop"],undo=["start"],timeout=90)
            received=[]
            def lose(values,code,args,*rest):
                received.append((code,args))
                raise ValueError("client disconnected")
            with patch.object(time,"time",return_value=1000) as now,patch.object(plan,"remote",side_effect=lose):
                with self.assertRaisesRegex(ValueError,"client disconnected"):
                    machine.action(stop,"apply")
                code,args=received[0]
                self.assertEqual(args["start_by"],1010)
                state=["up"]
                def advance(seconds):
                    now.return_value+=seconds
                def reverse_during_lock_wait(*a):
                    # The stop reached the remote worker, but has not acquired its lock yet.
                    with patch.object(time,"sleep",side_effect=advance):
                        plan.wait_pending(machine)
                    self.assertEqual(now(),1012)
                    with patch.object(plan,"remote",return_value={"rc":0,"warning":False}) as start:
                        machine.action(stop,"undo")
                        self.assertEqual(start.call_args.args[2]["start_by"],1035)
                ns={}
                exec(code,ns)
                with patch.object(fcntl,"flock",side_effect=reverse_during_lock_wait), \
                     patch("subprocess.run",side_effect=lambda *a,**k:state.append("down")) as run:
                    with self.assertRaisesRegex(ValueError,"start deadline"):
                        ns["main"](**args)
                    run.assert_not_called()
                self.assertEqual(state,["up"])
                # Both TLS and broker embed the same lock code in their remote program.
                space=dict(state=state)
                with self.assertRaisesRegex(ValueError,"start deadline"):
                    exec(services.remote_lock(index,1010)+"state.append('down')",space)
                space["_journal"].close()
                self.assertEqual(state,["up"])

    def test_clock_skew(self):
        from integration import cutover_checks as checks
        from types import SimpleNamespace
        machine=SimpleNamespace(values={},remaining=lambda seconds:seconds)
        with patch.object(time,"time",return_value=1000),patch.object(checks,"remote") as remote:
            remote.return_value=1002
            checks.clock_check(machine)
            for stamp in (1002.1,997.9):
                remote.return_value=stamp
                with self.assertRaisesRegex(ValueError,"clock"):
                    checks.clock_check(machine)

    def test_contention_before_return(self):
        import fcntl
        from integration.cutover_plan import locked_command
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()/"saved"
            args=dict(root=str(root),rows=[],until=time.time()+5)
            seal=transaction("backup",**args)["seal"]
            for call in (lambda:transaction("return",seal=seal,**args),
                         lambda:locked_command(str(root/"index.json"),["/usr/bin/true"])):
                with self.subTest(call=call), patch.object(fcntl,"flock",side_effect=[BlockingIOError(),None]):
                    call()

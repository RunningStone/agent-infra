"""Exercise the released team-alpha readers, without running an entry point or a native command."""
from tests.runtime_fixture import RUNTIME
import ast
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest

RES = RUNTIME / "resident"


def read_functions(source, scope):
    body = []
    for node in ast.parse(source.read_bytes()).body:
        if isinstance(node, ast.FunctionDef) and node.name == "slot_rows":
            body.append(node)
        if isinstance(node, ast.Assign) and any(isinstance(t,ast.Attribute) and
                t.attr == "slot_rows" for t in node.targets):
            body.append(node)
    exec(compile(ast.Module(body=body,type_ignores=[]), str(source), "exec"), scope)
    return scope["slot_rows"]


def readback(root, rendered):
    lane = root / "short-lane/lane.py"
    release = root / "shared"
    if rendered:
        # Run the exact installed() preamble, including all USED hashes and the rendered seal.
        context = {}
        text = lane.read_text()
        exec(compile(text[:text.index("RELEASE = installed()")], str(lane), "exec"), context)
        assert context["installed"](root / "release-base") == release
        listing = json.loads((root / "INSTALL.json").read_text())
        gate, = (r for r in listing["files"] if r["place"] == "dev-slot-gate" and r["path"] == "98-gate.conf")
        assert gate["host"] == "nodeb" and gate["mode"] == "0444" and gate["dir_mode"] == "0755"
        assert gate["target"].endswith("/resident-example-v1/nodeb/lf-dev-admission/98-gate.conf")
    scope = runpy.run_path(str(release / "order_model.py"))
    sealed = scope["sealed"] = SimpleNamespace()
    row_fn = read_functions(lane, scope)
    assert sealed.slot_rows is row_fn
    renewal = read_functions(root / "renewal/eval_entry.py", scope.copy())
    policy = runpy.run_path(str(root / ("supervisor" if rendered else "shared") / "coexist.py"))
    split = policy["split_station"]
    site = policy["SITE"]
    original = dict(Machine=site, AuthenticatedIdentity="ep-node-b@compute.internal",
                    AGENTINFRAGeneration=policy["GEN"], Gpus=0, MyAddress="fake", DaemonStartTime=9,
                    Disk=policy["DISK_KIB"])
    short = dict(original, Name=policy["SHORT"], Cpus=1, Memory=256, CIWorkload="remote-digest-v1")
    long = dict(original, Name=policy["LONG"], Cpus=4, Memory=16384)
    def both(rows):
        return split([{k.lower():v for k,v in row.items()} for row in rows], 1)
    def query(fn, rows):
        resident = SimpleNamespace(p={"cm_id":"fake"}, command=lambda _:json.dumps(rows).encode())
        return fn(resident)

    for reader in (both, lambda r: query(sealed.slot_rows,r), lambda r: query(renewal,r)):
        before = reader([short,long])
        for other in (dict(Name="slot3@"+site),dict(Name="slot3@"+site,Disk=0,State="Claimed"),{}):
            assert reader([short,other,long]) == before
        for invalid in ([short],[long],[short,long,long],[short,short]):
            try:
                reader(invalid)
            except ValueError:
                continue
            raise AssertionError("accepted missing or duplicate team-alpha slot")
    if rendered:
        print("installed() and 3 readers passed, exact NODEB gate destination and mode verified")


class EvalContinuity(unittest.TestCase):
    def test_independent_slots(self):
        readback(RES,False)


if __name__ == "__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--rendered":
        readback(Path(sys.argv[2]),True)
    else:
        unittest.main()

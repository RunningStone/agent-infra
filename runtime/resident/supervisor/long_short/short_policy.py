"""Deterministic additions to the three sealed A2 policies. No HTCondor imports."""
from hashlib import sha256
from pathlib import Path
import difflib
import json
import re

from .preimage import STARTS as ORIGINS, PLAIN, pinned
GRANT = "@@NAMESPACE_UPPER@@ShortGrant"
RESET = "Reset@@NAMESPACE_UPPER@@ShortGrant"
LEGACY_MAX_WALL = 1200
MAX_WALL = 1960
GRACE = 160
ROLE = "submit@submit"
ID = re.compile(r"submit@submit#([1-9][0-9]*)\.0#([1-9][0-9]*)")
FIXED = {
    "CIWorkload": "eval-nodeb-declared-v1", "@@NAMESPACE_UPPER@@Generation": "@@GENERATION@@",
    "Owner": "submituser", "User": "submituser@compute.internal",
    "JobUniverse": 5, "ProcId": 0, "Cmd": "/usr/bin/false",
    "RequestCpus": 1, "RequestMemory": 256, "RequestDisk": 32768, "RequestGpus": 0,
    "ShouldTransferFiles": "YES", "TransferExecutable": False,
}
# Components are canonical strings or decimal integers. '|' cannot occur in any component.
PARTS = ("GlobalJobId", "@@NAMESPACE_UPPER@@ContractSHA256", "AllowedExecuteDuration",
         "CIRunId", "@@NAMESPACE_UPPER@@BusinessKey", "@@NAMESPACE_UPPER@@EvalSeconds", "@@NAMESPACE_UPPER@@EvalCpus",
         "@@NAMESPACE_UPPER@@EvalMemoryMiB", "@@NAMESPACE_UPPER@@EvalDiskMiB", "JobPrio")
TRANSFORM = 'SET ' + GRANT + ' ""'
CONTROL = ('PROTECTED_JOB_ATTRS = $(PROTECTED_JOB_ATTRS) ' + GRANT + '\n'
           'JOB_TRANSFORM_NAMES = $(JOB_TRANSFORM_NAMES) ' + RESET + '\n'
           'JOB_TRANSFORM_' + RESET + ' @=end\n  ' + TRANSFORM + '\n@end\n')

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def pred(values):
    return " && ".join(f'({name} =?= {json.dumps(value)})' for name,value in values.items())

def rule(max_wall=LEGACY_MAX_WALL):
    claim = 'strcat("v1|", ' + ', "|", '.join('string('+key+')' for key in PARTS) + ')'
    tests = [pred(FIXED), "(NumJobStarts =?= 1)", "isString(GlobalJobId)", "isString(@@NAMESPACE_UPPER@@ContractSHA256)",
             "isInteger(AllowedExecuteDuration)", "isInteger(@@NAMESPACE_UPPER@@EvalSeconds)",
             f"(AllowedExecuteDuration =?= (@@NAMESPACE_UPPER@@EvalSeconds + {GRACE}))",
             f"(AllowedExecuteDuration > {GRACE})", f"(AllowedExecuteDuration <= {max_wall})",
             "isString("+GRANT+")", f"({GRANT} =?= {claim})",
             "((time() - JobCurrentStartDate) < AllowedExecuteDuration)"]
    # Only literal TRUE suppresses the normal hold. UNDEFINED and ERROR do not.
    return " && !((" + " && ".join(tests) + ") =?= TRUE)"

def extend(raw, max_wall=LEGACY_MAX_WALL):
    rows = raw.decode("ascii").splitlines(keepends=True)
    require(len(rows)==3 and rows[0]=="MAX_JOBS_RUNNING = 3\n" and rows[1].startswith("SYSTEM_PERIODIC_HOLD = ")
            and rows[2]=="SHADOW_LAZY_QUEUE_UPDATE = False\n", "unexpected input scope")
    rows[1]=rows[1].removesuffix("\n")+rule(max_wall)+"\n"
    return ("".join(rows)+CONTROL).encode("ascii")

def pair(label, root):
    origin=pinned(label,root)
    return origin,extend(origin)

def short_only():
    return extend(PLAIN)

def current_short():
    return extend(PLAIN, MAX_WALL)

def difference(a,b,frm,to):
    return "".join(difflib.unified_diff(a.decode("ascii").splitlines(True),b.decode("ascii").splitlines(True),
                                        frm+"/condor_config.local",to+"/condor_config.local")).encode("ascii")

def render(root):
    """Render only into the staged output. Every window is independently revalidated."""
    final=short_only()
    (root/"after-a2").mkdir(exist_ok=True)
    (root/"after-a2"/"original.local").write_bytes(PLAIN)
    (root/"after-a2"/"condor_config.local").write_bytes(final)
    summary={}
    for label in ORIGINS:
        old,new=pair(label,root)
        path=root/label
        (path/"condor_config.local").write_bytes(new)
        (path/"from-a2.diff").write_bytes(difference(old,new,"a2-r2/"+label,"short/"+label))
        (path/"to-short-only.diff").write_bytes(difference(new,final,"short/"+label,"short/after-a2"))
        (path/"direct-to-short-only.diff").write_bytes(difference(old,final,"a2-r2/"+label,"short/after-a2"))
        summary[label]={"source_seal":(path/"source.sha256").read_text().strip(),
                        "contract":sha256((path/"approval.json").read_bytes()).hexdigest(),
                        "origin":sha256(old).hexdigest(),"extended":sha256(new).hexdigest()}
    summary["after-a2"]={"short_only":sha256(final).hexdigest()}
    (root/"index.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
    return summary

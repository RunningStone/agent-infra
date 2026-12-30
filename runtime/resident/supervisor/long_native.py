"""Generate a separate sealed in-container adapter from the current offline resident program.
All shape and work variables come from the Home-bound request. No ticket-provided program.
"""
import json
from hashlib import sha256

from coexist import GEN, LONG, need
from long_policy import ad, scope
from long_ticket import PROFILE, LEASE


def template(s):
    data = ["universe = vanilla", "executable = /usr/bin/false", "transfer_executable = False",
            "input = request.txt", "output = result.json", "error = native.err", "log = native.log",
            "should_transfer_files = YES", "when_to_transfer_output = ON_EXIT", "request_gpus = 0",
            f"job_lease_duration = {LEASE}", "hold = True", "periodic_release = False", "periodic_hold = (JobStatus =?= 1) && (NumJobStarts > 0)",
            'requirements = (TARGET.Arch =?= "X86_64") && (TARGET.OpSys =?= "LINUX") && (TARGET.Name =?= "'+LONG+'") && ((MY.NumJobStarts =?= UNDEFINED) || (MY.NumJobStarts =?= 0))']
    for name,k in (("request_cpus","cpus"),("request_memory","memory"),("request_disk","disk"),
                   ("priority","priority"),("allowed_execute_duration","duration")):
        data.append(name+" = "+str(s[k]))
    values=ad(s)
    for k in ("CIWorkload","@@NAMESPACE_UPPER@@Generation","CIRunId","@@NAMESPACE_UPPER@@ContractSHA256","@@NAMESPACE_UPPER@@BusinessKey"):
        data.append("+"+k+" = "+json.dumps(values[k]))
    return ("\n".join(data)+"\nqueue 1\n").encode("ascii")


def one(text, old, new):
    need(text.count(old)==1, "source drift near "+old[:55])
    return text.replace(old,new)


def program(source, expected, verified):
    """Reuse the tested stage/dump/single-cluster and queue/history paths, not the A2 authorization."""
    need(sha256(source).hexdigest()==expected,"wrong native baseline")
    text=source.decode("utf-8")
    s=scope(verified)
    fields={k.lower():v for k,v in ad(s).items() if k not in ("ShouldTransferFiles","TransferExecutable")}
    fields.update(procid=0,jobleaseduration=LEASE)
    lookup=text[text.index("def a2_exact("):text.index("def a2_template(")]
    lookup=one(lookup,'        raw = native(name, *args, "-constraint", expr,',
        '        query = expr if source=="history" else expr + " || (@@NAMESPACE_UPPER@@BusinessKey =?= " + json.dumps(pins["key"]) + ")"\n'
        '        raw = native(name, *args, "-constraint", query,')
    dispatch=text[text.index("def perform_a2("):text.index('    raise Refused("a2-action")')]
    dispatch=one(dispatch, '    if action == "a2-cancel":'+dispatch.split('    if action == "a2-cancel":')[1].split('    if action == "a2-fetch":')[0], "")
    dispatch=one(dispatch, "AllowedExecuteDuration\\s*=\\s*22680", "AllowedExecuteDuration\\s*=\\s*"+str(s["duration"]))
    marker='            dump = checked_file(p / "review.ads", 131072, 1000)\n'
    dispatch=one(dispatch,marker,marker+
        '            requirements = re.findall(rb"(?mi)^\\s*Requirements\\s*=([^\\r\\n]+)", dump)\n'
        '            need(len(requirements)==1 and b"AARCH64" not in requirements[0].upper()\n'
        '                 and b"X86_64" in requirements[0].upper() and b"LINUX" in requirements[0].upper(),\n'
        '                 "long-submit-architecture")\n')
    dispatch=one(dispatch,'proof["global_job_id"]','proof["job"]')
    dispatch=one(dispatch,'proof["run_id"]','proof["run"]')
    dispatch=one(dispatch,'proof["contract_sha256"]','proof["contract"]')
    dispatch=one(dispatch,'(proof["status"] == "complete")','(proof["outcome"] == "ok")')
    image = """
_A2_SLOT = %r
_A2_FIELDS = FIELDS + ",JobPrio,AllowedExecuteDuration,JobCurrentStartDate,JobLeaseDuration"
_A2_MARKER = %r
def a2_pins(req):
    need(req["a2"] == %r, "non-matching operator approval")
    return req["a2"]
def a2_signature(pins):
    return %r
def a2_template(pins):
    return %r

"""
    from peer_lane import CHECK
    dispatch=one(dispatch,"        a2_room()", '        need(eval_peer_empty(req), "long-release-queue-not-clear")')
    extension=CHECK+image+lookup+dispatch+'    raise Refused("unsupported-long-action")\n'
    extension=extension.replace('@@NAMESPACE@@-a2','@@NAMESPACE@@-eval-long').replace('a2-lookup','long-lookup').replace(
        'a2-stage','long-stage').replace('a2-send','long-send').replace('a2-fetch','long-fetch')
    extension=extension.replace('def perform_a2(req):','def perform_long(req):').replace('a2_pins(', 'long_pins(')
    extension=extension.replace('a2_exact(', 'long_exact(').replace('a2_lookup(', 'long_lookup(')
    extension=extension.replace('a2_signature(', 'long_signature(').replace('a2_template(', 'long_template(')
    extension=extension.replace('_A2_', '_TRACKED_')
    # Do not rewrite strings inside approved Run names or business keys.
    extension=extension.replace("_TRACKED_SLOT = %r","_TRACKED_SLOT = "+repr(LONG))
    extension=extension.replace("_TRACKED_MARKER = %r","_TRACKED_MARKER = "+repr((PROFILE+"\n").encode("ascii")))
    extension=one(extension,'req["a2"] == %r','req["a2"] == '+repr(s))
    extension=one(extension,'    return %r\ndef long_template','    return '+repr(fields)+'\ndef long_template')
    extension=one(extension,'    return %r\n','    return '+repr(template(s))+'\n')
    marker='if __name__=="__main__":'
    text=one(text,marker,extension+"\n"+marker)
    return one(text,"value=perform(decode(data))","value=perform_long(decode(data))").encode("utf-8")

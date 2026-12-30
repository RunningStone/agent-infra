"""Hot branch of the current resident-continuity controller; no service lifecycle commands."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import sys
import carry_hooks
import relay_binding
import subprocess
import time

from contract import GENERATION, CHANGE, MAX_TTL, PREFIX, ROOT, SSH, SITES
from contract import open_window, put_json, read_json, require, single_operator
from admission_fence import NativeGate, fsync_parent, managed_file, preserve
from gate_exchange import exchange
from hot_hooks import before_rotate, after_rotate, get_held
from coexist import active_long
from joint import ADMIN, LEGACY, STATE, approved, pinned, put
from recovery_steps import ERRORS, RemoteFailure, Steps, classify, evidence

HERE = Path(__file__).resolve().parent
TOPOLOGY = STATE/"hot-runtime.json"
LAST_START = 455        # with less than this left of the old batch, neither a cut nor the way back is started any more
SETTLE_WAIT = 20


def current_contract(window):
    raw = pinned(TOPOLOGY, 16384)
    require(sha256(raw).hexdigest() == window.order["a2_hot_runtime_sha256"],
            "same deployed hot topology")
    law = json.loads(raw)
    require(law["generation"] == GENERATION and law["release_sha256"] == window.order["a2_release_sha256"]
            and law["fixed_routes"] == ["C","S","E"] and law["ep_containers"] == window.order["ep_containers"]
            and set(law["gateway_pids"]) == set(law["tls_pids"]) == set(SITES)
            and time.time() < law["locator_until"], "actual hot pair topology")
    return relay_binding.prior(window, law)[0]


def remaining(stop, most):
    """Seconds the next call may take: its own limit, or what is left before `stop`."""
    left = stop-time.time()
    require(left > 0, "deadline passed before the call")
    return min(most, left)


def in_time(stop):
    require(time.time() < stop, "answer came after the deadline")


@contextmanager
def native_until(production, stop):
    """Every Docker call of the shared native code inside this block is cut off at `stop`. A helper run, the only call with
    a longer limit of its own, ends 20 s earlier, so that the original code still has time to stop that helper and check it."""
    spaces = (production.native, production.native["restore_retained"].__globals__)
    plain = production.native["command"]

    def command(*args, checked=True, timeout=12):
        result = plain(*args, checked=checked, timeout=remaining(stop-20 if timeout > 12 else stop, timeout))
        in_time(stop)
        return result
    try:
        for space in spaces:
            space["command"] = command
        yield
    finally:
        for space in spaces:
            space["command"] = plain


def site(site_name, action, request):
    helper = HERE/"transport/hot-code/hot-host.py"
    args = ["/usr/bin/python3", "-IBS", str(helper), site_name, action]
    if site_name == "nodeb":
        args = [*SSH, shlex.join(["/usr/bin/python3","-IBS","-c",helper.read_text(),site_name,action])]
    try:
        res = subprocess.run(args, input=json.dumps(request).encode(), stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=remaining(request["end"], 24), check=True)
    except subprocess.TimeoutExpired:
        raise RemoteFailure(action, site_name, "client-timeout") from None
    except subprocess.CalledProcessError as error:
        reason = "ssh-exit-255" if site_name == "nodeb" and error.returncode == 255 else "hot-host-refused"
        raise RemoteFailure(action, site_name, reason) from None
    in_time(request["end"])
    require(0 < len(res.stdout) <= 32768, "bounded existing host control receipt")
    obj = json.loads(res.stdout)
    require(obj["site"] == site_name and obj["generation"] == GENERATION, "actual matching host response")
    return obj


def await_contexts(req, expected, accepted=None, gone=None):
    limit = min(time.monotonic()+22, time.monotonic()+req["end"]-time.time())
    while time.monotonic() < limit:
        result = {role:site(role,"inspect",req) for role in SITES}
        if all(obj["pointer"]["active"] == obj["loaded"]["active"] == expected
               and obj["loaded"]["pid"] == req["tls_pids"][role]
               and obj["gateway_pid"] == req["gateway_pids"][role]
               and 0 <= time.time()-obj["loaded"]["at"] <= 70
               and (accepted is None or obj["loaded"]["accepted"] == accepted)
               and gone not in obj["loaded"]["accepted"]
               for role,obj in result.items()):
            return result
        time.sleep(.6)
    raise ValueError("live dual-site TLS adoption did not settle")


def request(law, limit, **fields):
    return {**fields, "return_by":law["locator_until"], "code":law["code"],
            "gateway_pids":law["gateway_pids"], "tls_pids":law["tls_pids"], "end":limit}


def check_native_recovery(production):
    require(all(callable(production.native.get(name)) for name in
                ("deliver_reconciled", "readback_reconciled", "restore_retained")),
            "same sealed native delivery and recovery helpers")
    # The shared module calls read_json on its retry and restore paths without importing it from contract.
    production.native["restore_retained"].__globals__.setdefault("read_json", read_json)


def check_anchor(window,batch_name):
    law = current_contract(window)
    batch = window.order["anchor_batch"]
    active = read_json(ROOT/batch/"activation.json")
    end = active["common_not_after"]
    carry_hooks.anchor_time(ROOT,window.order,batch,end,batch_name)
    with window.cut["queue_mutation_lock"](window.cut["shared_lock"]()):
        production = window.runtime(batch,window.scope)
        check_native_recovery(production)
        carry_hooks.anchor(production.supervisor,law["locator_until"])
        production.supervisor.station("mac")
        production.supervisor.station("nodeb")
        notes = carry_hooks.anchor_context(sys.modules[__name__],window,production,law,batch,end)
    return {"anchor_batch":batch,"renew_at":end-1200,"at":int(time.time()),"site_pids":
            {role: notes[role]["loaded"]["pid"] for role in SITES}}


def native_permissions(production):
    identities = {"mac":"stock-ep-mac@compute.internal", "nodeb":"@@REMOTE_EP_IDENTITY@@@compute.internal"}
    summary = {}
    for role in SITES:
        result = {}
        for permission in ("READ","ADVERTISE_STARTD"):
            check = production.ep_exec(role,"/usr/bin/condor_ping","-address","<@@POOL_CM@@:9618>",
                                       "-type","COLLECTOR","-table",permission)
            parts = check.stdout.decode("ascii",errors="replace").split()
            require("ALLOW" in parts and "IDTOKENS" in parts and identities[role] in parts,
                    "same new native role authorization")
            result[permission]=sha256(check.stdout).hexdigest()
        summary[role]=result
    return summary


def short_lease_receipts(production, law, new_end, previous, batch, where, until, stop, *, rollback_from=None):
    script = HERE/"short_lease.py"
    require(0 < until-time.time() <= MAX_TTL and until <= new_end, "existing business lease bounded by new identity")
    results={}
    for role in SITES:
        argv=["/usr/bin/python3","-IBS","-c",script.read_text(),role]
        if role=="mac":
            argv=["@@COLIMA_BIN@@","--profile","default","ssh","--",*argv]
        else:
            argv=[*SSH,shlex.join(argv)]
        payload={"generation":GENERATION,"site":role,"batch":batch,"previous":previous,"common_not_after":new_end,
                 "effective_until":until,"broker_sha256":law["broker_code"][role],
                 "ep_id":production.order["ep_containers"][role],"pid":law["short_broker_pids"][role]}
        if rollback_from is not None:
            payload.update(rollback=True, forward_until=rollback_from)
        res = subprocess.run(argv,input=json.dumps(payload).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                             timeout=remaining(stop, 12),check=True,env={"PATH":"@@LOCAL_BIN_DIR@@:/usr/local/bin:/usr/bin:/bin",
                                                        "HOME":"@@MAC_HOME@@","LANG":"C"})
        in_time(stop)
        require(0 < len(res.stdout) <= 4096, "bounded same broker receipt")
        item=json.loads(res.stdout)
        require(item["site"]==role and item["pid"]==payload["pid"] and item["ep_id"]==payload["ep_id"]
                and item["effective_until"]==until and 0<=time.time()-item["observed_at"]<=60,
                "same short broker loaded new lease")
        results[role]=item
    report = where / ("a2-short-lease-rollback.json" if rollback_from is not None else "a2-short-lease-ready.json")
    if not report.exists():
        put_json(report, {"generation":GENERATION,"previous":previous,"batch":batch,
                         "common_not_after":new_end,"brokers":results})
    return results


def update_supervisor_plan(production, until, old_short_allowed):
    plan_path=ADMIN/"plan.json"
    original=json.loads(pinned(plan_path))
    require(original["schedd_start"]==production.supervisor.p["schedd_start"]
            and original["schedd_address"]==production.supervisor.p["schedd_address"]
            and original["submit_container_id"]==production.supervisor.p["submit_container_id"],
            "same persistent queue in supervisor plan")
    for role in SITES:
        original["sites"][role]["lease_end"]=until
    if old_short_allowed:
        put(ADMIN/"OPEN.json",{"generation":GENERATION,"not_after":until},replace=True)
        role_policy=LEGACY/"live-policy.json"
        published=json.loads(pinned(role_policy))
        require(published["submit_id"]==original["submit_container_id"],"old short policy still on the same resident")
        put(role_policy,{**published,"not_after":until},replace=True)
    return original


def reopen_native(gate, raw):
    require(raw == gate.entry["N"].OPEN and time.time() < gate.deadline, "exact original native admission")
    current = managed_file(gate.path, 4096, {0o444})
    require(current in (gate.closed, raw), "foreign native gate")
    gate.within_window()
    if current != raw:
        exchange(gate.path, raw)
    rule = next(line.split(" = ", 1)[1] for line in raw.decode().splitlines()
                if line.startswith("SUBMIT_REQUIREMENT_ProductionRetry = "))
    expanded = rule.replace("$(@@NAMESPACE_UPPER@@_ProductionAdmission)", "TRUE").replace("$(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)", "TRUE")
    tight = lambda word: "".join(word.split())

    def opened():
        data = gate.exact("condor_config_val", "-schedd", "-address", gate.address,
                          "@@NAMESPACE_UPPER@@_ProductionAdmission", "SUBMIT_REQUIREMENT_NAMES", "@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@",
                          "SUBMIT_REQUIREMENT_ProductionRetry").decode().splitlines()
        require(managed_file(gate.path, 4096, {0o444}) == raw
                and len(data) == 4 and data[0].upper() == data[2].upper() == "TRUE"
                and tight(data[1]) == "ProductionRetry,Capacity" and tight(data[3]) == tight(expanded),
                "exact original native admission readback")

    gate.reload(raw)            # a single reconfig; the daemon adopts it a moment later
    gate.settle(opened, 8, "original native admission did not read back")


def projection(path):
    try:
        return json.loads(pinned(path))
    except FileNotFoundError:
        return None


def restore_plan(snapshot, proposed, lease_end):
    plan_path, aperture, policy = ADMIN/"plan.json", ADMIN/"OPEN.json", LEGACY/"live-policy.json"
    original = snapshot["plan"]
    forward = {**original, "sites": {role: {**original["sites"][role], "lease_end": lease_end} for role in SITES}}
    require(projection(plan_path) in (original, forward), "same original resident supervisor plan")
    prior_open = snapshot["open"]
    prior_policy = snapshot["policy"]
    require(projection(aperture) in (prior_open, {"generation":GENERATION,"not_after":proposed})
            and projection(policy) in (prior_policy, {**prior_policy,"not_after":proposed}),
            "no foreign admission values during compensation")
    for path, original in ((plan_path, original), (aperture, prior_open), (policy, prior_policy)):
        if projection(path) == original:
            continue
        if original is None:
            require(path == aperture, "previous control record is missing")
            path.unlink()
            fsync_parent(path)
        else:
            put(path, original, replace=True)


def put_whole(path, value):
    """The commit record is either complete under its name or not there."""
    spare = path.with_name("."+path.name+"."+str(time.time_ns()))
    try:
        put_json(spare, value)
        os.replace(spare, path)
    finally:
        spare.unlink(missing_ok=True)
    fsync_parent(path)


def published(where):
    """The new supervisor plan is out. This is the commit point: the supervisor stops for good if a lease ever gets shorter."""
    record = where/"a2-hot-commit.json"
    return record.is_file() and projection(ADMIN/"plan.json") == read_json(record)["plan"]


class PublishedStop(ValueError):
    """The new plan is out, the batch is unfinished, and the schedd itself was read back as closed."""


class UnfinishedStop(ValueError):
    """An interrupted cut whose plan was not published, too late to take back. The schedd was read back as closed."""


class GateNotVerified(ValueError):
    """Either of the two, but the schedd could not be read back as closed. No STOP file stands in for that reading."""


def shut_published(prod, where, token, error):
    """After the commit point nothing is undone, repeated or completed here. Three independent steps, then an operator."""
    kind = PublishedStop if published(where) else UnfinishedStop
    marker, pause = where/"activation.json", ADMIN/"ROTATION-PAUSE"
    report = {"failure": evidence(error), "at": int(time.time()), "plan_published": kind is PublishedStop}

    def withdraw():
        if os.path.lexists(marker):         # written, yet the write reported an error: keep the original, but not as active
            marker.rename(where/("withdrawn-activation-"+str(time.time_ns())+".json"))
            fsync_parent(marker)

    def hold():
        if not os.path.lexists(pause):
            put(pause, token)
    for name, step in (("activation_withdrawn", withdraw), ("pause_kept", hold),
                       ("gate_read_closed", lambda: NativeGate(prod() if callable(prod) else prod, int(time.time())+30).close(where))):
        try:
            report[name] = step() or True
        except ERRORS as problem:
            report[name] = evidence(problem)
    closed = isinstance(report["gate_read_closed"], dict) and report["gate_read_closed"].get("admission_open") is False
    try:
        put_json(where/("a2-hot-published-stop-"+str(time.time_ns())+".json"), {**report, "gate_verified": closed})
    except ERRORS:
        pass                                # the kind of error below still tells the two outcomes apart
    if closed:
        raise kind("admission closed: an operator finishes this batch") from error
    raise GateNotVerified("unfinished batch, and the gate was not read back as closed") from error


def complete(where):
    try:
        return (where/"a2-hot-cut-complete.json").is_file() and read_json(where/"activation.json")["batch"] == where.name
    except (OSError, ValueError, KeyError, TypeError):
        return False                        # missing or cut short: not an activation


def unfinished(window):
    """The batch this order began to cut over and that only an operator may finish: (folder, its attempt record), else None.
    Read from the records alone, so that no expiry, queue state or time limit can hide it."""
    for record in sorted(ROOT.glob("b*/a2-hot-attempt.json")):
        where = record.parent
        token = read_json(record)
        if token["go"] != window.order["go"] or complete(where) or (where/"a2-hot-rollback-verified.json").is_file():
            continue
        if published(where):
            return where, token
        try:
            previous = read_json(where/"stage-ready.json")["previous_batch"]
            if time.time() <= read_json(ROOT/previous/"activation.json")["common_not_after"]-LAST_START:
                continue                    # still time for cut() to take it back
        except (OSError, ValueError, KeyError):
            pass
        return where, token
    return None


def settle_unfinished(window):
    """A process that died in the middle left no failure record. Under the locks of the cut itself: close, report, stop."""
    if unfinished(window) is None:
        return
    limit = time.monotonic()+SETTLE_WAIT
    while True:
        try:
            with single_operator("native"), single_operator("tls"), \
                    window.cut["queue_mutation_lock"](window.cut["shared_lock"]()):
                found = unfinished(window)
                if found is None:
                    return
                where, token = found
                shut_published(lambda: window.runtime(where.name, where), where, token,
                               ValueError("the controller stopped in the middle of this batch"))
        except BlockingIOError:
            if time.monotonic() > limit:
                raise                       # the usual failure path still closes the gate under the queue lock alone
        time.sleep(.5)


def return_to_previous(window, prod, law, previous, old_end, batch, ready, where, error):
    require(not published(where), "a published plan is never taken back")
    prod.supervisor.renewal_reads = None  # separate existing compensation deadline
    cutoff = min(int(time.time()) + 170, old_end - 75, law["locator_until"] - 45)
    require(time.time() + 95 < cutoff and not (ROOT/"REVOKED.json").exists(),
            "previous hot epoch cannot cover compensation")
    token = read_json(where/"a2-hot-attempt.json")
    snapshot = read_json(where/"a2-hot-rollback-inputs.json")
    pause = ADMIN/"ROTATION-PAUSE"
    gate = NativeGate(prod, cutoff)
    old = managed_file(where/"a2-schedd-before.conf",4096,{0o400})
    require(old in (gate.closed, gate.entry["N"].OPEN), "original hot gate")
    req = request(law, cutoff, batch=batch, previous=previous, previous_end=old_end)
    if not (where/"a2-hot-rollback-intent.json").exists():
        put_json(where/"a2-hot-rollback-intent.json", {"previous":previous,"batch":batch,
                 "cause":classify(error),"end":cutoff,"at":int(time.time())})
    if not pause.exists():
        put(pause, token)
    require(read_json(pause) == token, "same pause during hot compensation")
    steps = Steps(cutoff, lambda name, data: put_json(where/("a2-hot-rollback-"+name+".json"), data))
    steps.call("native-close", lambda: gate.close(where), replay=True)
    require({row["globaljobid"] for row in prod.supervisor.queue()} <= set(snapshot["job_ids"]),
            "unexpected new job after hot fence")
    for role in SITES:
        steps.call("tls-select-"+role, lambda: site(role, "rollback", req), replay=True)
    steps.call("tls-selected", lambda: await_contexts(req, previous), replay=True)
    for role in SITES:
        steps.call("tls-discard-"+role, lambda: site(role, "discard", req), replay=True)
    settled = steps.call("tls-withdrawn", lambda: await_contexts(req, previous, gone=batch), replay=True)     # each TLS process rereads its pointer a moment later
    with native_until(prod, cutoff):
        prod.native["preflight_images"]()
        for role in SITES:
            in_time(cutoff)
            prod.ep_mount(role, prod.order["ep_containers"][role])
            outcome = prod.native["restore_retained"](prod.release, role, where)
            put_json(where/("a2-native-rollback-" + role + ".json"), outcome)
        auth = steps.call("native-permissions", lambda: native_permissions(prod), replay=True)
    proposed = ready["common_not_after"] - 600
    forward_short = snapshot["restore_short"]
    if old != gate.closed:
        until = snapshot["open"]["not_after"]
        require(time.time() + 45 < until <= min(window.order["business_until"], old_end - 60)
                and snapshot["policy"]["not_after"] == until, "original approved short admission still valid")
        cutoff = steps.until = min(cutoff, until)           # nothing below may outlive the old short opening
        if forward_short:
            steps.call("broker-leases", lambda: short_lease_receipts(
                prod,law,old_end,previous,batch,where,until,cutoff,rollback_from=proposed), replay=True)
    restore_plan(snapshot, proposed, proposed if forward_short else ready["common_not_after"]-60)
    gate = steps.call("rebind-native", lambda: NativeGate(prod, cutoff), replay=True)      # restore_plan rewrote live-policy.json, which a gate object pins
    if old != gate.closed:
        try:
            steps.call("native-reopen", lambda: reopen_native(gate, old), replay=True)
            in_time(cutoff)
        except ERRORS:
            NativeGate(prod, int(time.time())+30).close(where)      # late or unproven: shut again, the pause stays
            raise
    else:
        gate.verify()
    require(read_json(pause) == token, "only the failed batch pause may be cleared")
    pause.unlink()
    fsync_parent(pause)
    for name in ("activation.json", "a2-hot-cut-complete.json"):
        original = where / name
        if original.exists():
            original.rename(where / ("rolled-back-" + name))
            fsync_parent(original)
    put_json(where/"a2-hot-rollback-verified.json", {"generation":GENERATION,"batch":batch,
             "go":window.order["go"],"previous":previous,"previous_common_not_after":old_end,
             "prior_short_open":old!=gate.closed,
             "protected_job_ids":snapshot["job_ids"],"sites":settled,"native":auth,"at":int(time.time())})


def deliver_native(prod, batch, release, review, where):
    native = prod.native
    native["preflight_images"]()
    volume = PREFIX+"-"+batch+"-native"
    native["volume_metadata"]("mac",volume,"native-batch")
    for role in SITES:
        require(time.time() < prod.order["not_after"], "identity delivery exceeded the hot cut")
        prod.ep_mount(role,prod.order["ep_containers"][role])
        expected = review["result"]["sites"][role]["claims"]
        sent = native["deliver_reconciled"](release,volume,role,where,expected)
        require(sent["result"]["claims"] == review["result"]["sites"][role]["claims"],"native revision mismatch")
        checked = native["readback_reconciled"](release, role, where)
        require(checked["result"]["entries"] == ["session"], "same single native token path")
    proof = {"generation":GENERATION,"change_ref":CHANGE,"go":release["go"], "batch":batch,
             "volumes":native["TARGETS"],"result":review["result"]}
    if (where/"native-ready.json").exists():
        require(read_json(where/"native-ready.json") == proof, "same native ready receipt")
    else:
        put_json(where/"native-ready.json", proof)


class SupervisorStopped(ValueError):
    pass


def running_supervisor(window):
    """The binding of the supervisor that really runs, or its own words on why it does not."""
    try:
        found = window.cut["supervisor_binding"]()
    except ERRORS as error:
        raise SupervisorStopped("监督器已停或读回缺失："+type(error).__name__+" "+str(error)[:200]) from error
    if type(found.get("pid")) is int and found["pid"] > 1:
        return found
    try:
        note = projection(ADMIN/"STOP")
        why = "没有 STOP 记录" if note is None else \
            f"STOP 原因 {note['reason']}，{time.strftime('%F %T', time.gmtime(note['utc']))} UTC"
    except ERRORS as error:
        why = "STOP 记录读不出："+type(error).__name__
    raise SupervisorStopped("监督器已停：launchd 没有它的进程，"+why)


def cut(window, previous, old_end, batch):
    """False lets the 10-second loop ask again. Only before the attempt record, when nothing has changed yet, and only for a
    busy lock or a broken NODEB connection. Everything else ends this controller through its usual failure record."""
    settle_unfinished(window)
    try:
        return cut_once(window, previous, old_end, batch)
    except ERRORS as error:
        passing = isinstance(error, BlockingIOError) or (isinstance(error, RemoteFailure) and error.site == "nodeb"
                                                         and error.reason in ("ssh-exit-255", "client-timeout"))
        if not passing or (ROOT/batch/"a2-hot-attempt.json").exists() or time.time()+60 > old_end-LAST_START:
            raise
        return False


def cut_once(window, previous, old_end, batch):
    law = current_contract(window)
    where, release, review, pair, ready, digest = window.cut["staged"](batch)
    now = int(time.time())
    deadline = min(now+210,old_end-45,law["locator_until"]-45)
    if deadline-now < 135 or old_end-deadline < 170+75:
        require(not (where/"a2-hot-attempt.json").exists(), "too late to take the interrupted cut back")
        return False
    require(ready["previous_batch"] == previous,"active predecessor")
    bindings = running_supervisor(window)
    require(bindings["sha256"] == law["supervisor_sha256"], "current A2 and legacy proposal supervisor")
    prod = window.runtime(batch,where,release,{"go":window.order["go"],"not_after":deadline,
                            "ep_containers":window.order["ep_containers"],"supervisor_sha256":bindings["sha256"]})
    check_native_recovery(prod)
    if not os.path.lexists(where/"a2-hot-attempt.json"):
        outside = carry_hooks.check(prod.supervisor,law["locator_until"],where)
        if outside is None:
            return False
    req = request(law,deadline,batch=batch,previous=previous,pair=pair,issued_at=release["not_before"],
                  transport_end=ready["common_not_after"]-60)
    pause = ADMIN/"ROTATION-PAUSE"
    with single_operator("native"), single_operator("tls"), window.cut["queue_mutation_lock"](prod.lock_proof):
        open_window(release)
        if (where/"a2-hot-attempt.json").exists():
            saved = read_json(where/"a2-hot-attempt.json")
            require(saved["stage_sha256"] == digest and saved["go"] == window.order["go"]
                    and saved["batch"] == batch and not (where/"a2-hot-rollback-intent.json").exists(),
                    "same unsettled hot transaction")
            if published(where):
                shut_published(prod, where, saved, ValueError("interrupted after the plan was published"))
            return_to_previous(window, prod, law, previous, old_end, batch, ready, where,
                               ValueError("interrupted hot cut"))
            return "rolled-back"
        require(not pause.exists(), "foreign concurrent hot pause")
        initial = carry_hooks.check(prod.supervisor,law["locator_until"],where)
        if initial is None:
            return False
        law,before = carry_hooks.relay_context(sys.modules[__name__],window,prod,law,req,
                                                previous,old_end,where,deadline)
        gate = NativeGate(prod,deadline)
        old = managed_file(gate.path,4096,{0o444})
        require(old in (gate.closed,gate.entry["N"].OPEN),"expired or unknown mixed gate bytes")
        original = {"plan":projection(ADMIN/"plan.json"),"open":projection(ADMIN/"OPEN.json"),
                    "policy":projection(LEGACY/"live-policy.json"),
                    "job_ids":initial["ids"],"peers":initial.get("peers",{}),
                    "restore_short":old!=gate.closed and ready["common_not_after"]-600<=window.order["business_until"]}
        require(original["plan"] is not None and original["policy"] is not None
                and (old == gate.closed or original["open"] is not None),
                "original short gate and supervisor plan")
        preserve(where/"a2-schedd-before.conf",old,0o400)
        put_json(where/"a2-hot-rollback-inputs.json", original)
        token = {"generation":GENERATION,"batch":batch,"go":window.order["go"],"at":int(time.time()),
                 "stage_sha256":digest}
        put_json(where/"a2-hot-attempt.json", token)
        steps = Steps(deadline, lambda name, data: put_json(where/("a2-hot-" + name + ".json"), data))
        try:
            preserve(pause,(json.dumps(token,sort_keys=True)+"\n").encode(),0o400)
            carry_hooks.attach(prod.supervisor, deadline, where)
            gate.close(where)
            locators = {role:{"generation":GENERATION,"lanes":["C","S","E"],"port":19641,"unchanged_roles":True,
                              "gateway_pid":e["gateway_pid"],"tls_pid":e["loaded"]["pid"],
                              "locator_until":e["locator_end"],"observed_at":e["observed_at"]} for role,e in before.items()}
            carry_hooks.before(prod.supervisor,locators,batch,where,initial)
            for role in SITES:
                steps.call("prepare-"+role, lambda: site(role,"prepare",req), replay=True)
            prepared = steps.call("observe-overlap", lambda: await_contexts(req,previous,sorted([previous,batch])),
                                  replay=True)
            req["prepared"] = {}
            for role, observed in prepared.items():
                item = observed["loaded"]
                pair_hash = next(x["pair_sha256"] for x in observed["pointer"]["epochs"] if x["batch"] == batch)
                req["prepared"][role] = {"generation":GENERATION,"site":role,"old":previous,"next":batch,
                        "loaded_dual_overlap":True,"pair_sha256":pair_hash,"pointer_sha256":item["pointer_sha256"],
                        "pid":item["pid"],"at":item["at"]}
            require(len({item["pair_sha256"] for item in req["prepared"].values()}) == 1,"same approved dual pair")
            put_json(where/"a2-dual-prepared.json",req["prepared"])
            for role in SITES:
                steps.call("promote-"+role, lambda: site(role,"promote",req), replay=True)
            committed = steps.call("observe-promoted", lambda: await_contexts(req,batch,sorted([previous,batch])),
                                   replay=True)
            steps.call("native-delivery",lambda: deliver_native(prod,batch,release,review,where),
                       replay=True,reserve=50)
            put_json(where/"a2-native-authentication.json",
                     steps.call("native-permissions",lambda: native_permissions(prod),replay=True))
            after_rotate(previous,req["prepared"],{role:{"active":item["loaded"]["active"],
                "tls_pid":item["loaded"]["pid"],"gateway_pid":item["gateway_pid"]} for role,item in committed.items()},where)
            proposed = ready["common_not_after"] - 600
            restore_short = original["restore_short"] and time.time() < proposed
            if restore_short:
                steps.call("short-leases",lambda: short_lease_receipts(prod,law,ready["common_not_after"],
                           previous,batch,where,proposed,deadline),replay=True)
                require(prod.supervisor.inflight_open() and time.time()<deadline, "approved short gate still live")
            carry_hooks.after(prod.supervisor,where,batch)
            new_plan = update_supervisor_plan(prod,proposed if restore_short else ready["common_not_after"]-60,restore_short)
            if restore_short:
                steps.call("native-reopen",lambda: reopen_native(NativeGate(prod,deadline),old),replay=True)
            require(time.time() < deadline and read_json(pause) == token,"original admission pause replaced or expired")
            put_whole(where/"a2-hot-commit.json",{**token,"plan":new_plan})
            put(ADMIN/"plan.json",new_plan,replace=True)    # the commit point; the resident supervisor only accepts a longer lease
            put_json(where/"a2-hot-cut-complete.json",{**token,"sites":committed,"short_prior_open":old!=gate.closed})
            pause.unlink()
            fsync_parent(pause)
            put_json(where/"activation.json",{"generation":GENERATION,"change_ref":CHANGE,"go":window.order["go"],
                      "batch":batch,"common_not_after":ready["common_not_after"],"renew_at":ready["common_not_after"]-1200,
                      "transport_stop":req["transport_end"],"activated_at":int(time.time()),"hot":True})
            fsync_parent(where/"activation.json")
        except ERRORS as error:
            if published(where):
                shut_published(prod,where,token,error)
            return_to_previous(window,prod,law,previous,old_end,batch,ready,where,error)
            return "rolled-back"
    return True


def retain_failed(window, batch, cause):
    """Keep every existing role. Restore the known closed baseline for a crashed submit RPC."""
    if STATE.is_dir() and not (STATE/"STOP").exists():
        put(STATE/"STOP",{"reason":cause,"batch":batch,"at":int(time.time())})
    try:
        a,_=approved()
        path=STATE/a["run"]/"submit-intent.json"
        mark=json.loads(pinned(path))
    except (FileNotFoundError,ValueError,KeyError):
        return
    prod=window.runtime(batch,window.scope)
    with window.cut["queue_mutation_lock"](prod.lock_proof):
        g=NativeGate(prod,int(time.time())+30)
        raw=managed_file(g.path,4096,{0o444})
        if raw in (g.closed,g.entry["N"].OPEN):
            return
        require(sha256(raw).hexdigest() == mark["gate_sha256"],
                "foreign gate change requires operator recovery")
        preserve(window.scope/"a2-interrupted-gate.conf",raw,0o400)
        exchange(g.path,g.closed)
        g.reload(g.closed)
        g.settle(g.verify, 8, "interrupted gate closure not verified")

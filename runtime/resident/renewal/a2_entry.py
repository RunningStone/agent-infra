"""Exact A2 arm of the same resident entry, under the existing intake + queue lock."""
import base64
from dataclasses import asdict
from hashlib import sha256
import os
from pathlib import Path
import time

from a2_hold_policy import KEY as HOLD_KEY, verify_loaded
from coexist import GEN, GLOBAL, LONG, RETURN_SECONDS, need
from joint import ADMIN, LEGACY, STATE, approved, call_site, decode, directory, encoded, gate_bytes, pinned, put, syncdir
from joint import ticket as make_ticket

PROFILE = "@@LONG_WORKLOAD@@"
NATIVE_CFG = "/etc/condor/condor_config"


def atomic_config(path, data):
    temp = path.with_name("." + path.name + ".a2-" + str(os.getpid()))
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444), "wb") as stream:
        os.fchmod(stream.fileno(), 0o444)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)
    syncdir(path.parent)


def daemon(client, name, args):
    need(client.inspect() == client.binding, "resident topology changed")
    tool = "/usr/sbin/condor_reconfig" if name == "condor_reconfig" else "/usr/bin/condor_config_val"
    return client.command(["container", "exec", "--user", "0:0", "--env", "CONDOR_CONFIG="+NATIVE_CFG,
                           client.p["submit_id"], tool, *args])


def install_gate(client, address, raw):
    gate = client.folder / "gate" / "gate.conf"
    need(gate.parent.resolve(strict=True) == gate.parent and not gate.is_symlink(), "gate path")
    atomic_config(gate, raw)
    daemon(client, "condor_reconfig", ["-name", "submit@submit", "-daemon", "schedd"])
    keys = ["@@NAMESPACE_UPPER@@_ProductionAdmission", "SUBMIT_REQUIREMENT_NAMES",
            "SUBMIT_REQUIREMENT_ProductionRetry", "SUBMIT_REQUIREMENT_Capacity", "@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@"]
    expected = dict(row.split(" = ", 1) for row in raw.decode("ascii").splitlines())
    from schedd_gate import CAPACITY, effective
    expected.setdefault(keys[3], CAPACITY)
    tight = lambda x: "".join(x.split())
    end = time.monotonic() + 8
    while time.monotonic() < end:
        lines = daemon(client, "condor_config_val", ["-schedd", "-address", address, *keys]).decode("ascii").splitlines()
        if len(lines) == len(keys) and all(tight(v) == tight(effective(expected, k)) for k, v in zip(keys, lines)):
            return sha256(raw).hexdigest()
        time.sleep(.25)
    raise ValueError("joint resident gate readback did not converge")


class ResidentLong:
    def __init__(self, resident, program):
        self.resident = resident
        self.program = program

    def call(self, op, scope, **values):
        client = self.resident
        need(client.inspect() == client.binding, "resident topology changed")
        data = encoded({"action": "a2-" + op, "a2": scope,
                        "schedd_address_sha256": client.p["schedd_address_sha256"], **values})
        raw = client.command(["container", "exec", "-i", "--user", "1000:1000", client.p["submit_id"],
                              "/usr/bin/python3", "-IBS", "-c", self.program.decode("utf-8")], data)
        out = decode(raw)
        need(out.get("ok") is True, out.get("error", "long-resident-failed"))
        return out["value"]


def admission(client, a, scope):
    for path in (LEGACY/"STOP", ADMIN/"STOP", ADMIN/"ROTATION-PAUSE", STATE/"STOP"):
        need(not os.path.lexists(path), "new long admission closed")
    now = int(time.time())
    active = decode(pinned(STATE/"ready.json"))
    plan = decode(pinned(ADMIN/"plan.json", 32768))
    place = active["nodeb"]
    need(active["generation"] == plan["generation"] == GEN
         and active["run"] == a["run"] and active["contract_sha256"] == scope["contract_sha256"]
         and active["cold"] is True and 0 <= now-active["observed_at"] < 15
         and plan["submit_container_id"] == client.p["submit_id"] and plan["cm_container_id"] == client.p["cm_id"]
         and active["schedd"]["address"] == plan["schedd_address"] and active["schedd"]["daemon_start"] == plan["schedd_start"]
         and (place["state"], place["activity"], place["@@NAMESPACE@@longadmission"]) == ("Unclaimed", "Idle", False)
         and 0 <= now-place["lastheardfrom"] < 60 and a["opens"] <= now < a["opens"]+900
         and a["opens"] + RETURN_SECONDS <= a["locator_until"], "production named long admission time/topology")
    host_contract = decode(pinned(STATE/"assembly-ready.json"))
    siteproof = call_site("prepare", {"scope": scope, "approval": a}, timeout=14)
    need(host_contract["generation"] == GEN and host_contract["seal"] == a["release_seal"]
         and host_contract["fixed_routes"] == ["C", "S", "E"] and host_contract["locator_until"] == a["locator_until"]
         and host_contract["nodeb_daemon_start"] == place["daemonstarttime"]
         and host_contract["nodeb_startd_address"] == place["myaddress"]
         and siteproof["contract_sha256"] == scope["contract_sha256"] and siteproof["nodeb_ep"] == host_contract["nodeb_ep"]
         and siteproof["reservation_sha256"] == a["reservation_sha256"] and siteproof["staging_sha256"] == a["staging_sha256"]
         and siteproof["owner_boundary_sha256"] == host_contract["owner_boundary_sha256"]
         and siteproof["kernel"] == host_contract["nodeb_kernel"] and siteproof["abi"] >= 6,
         "actual staged role/physical reservation readback")
    address = plan["schedd_address"]
    hold = daemon(client, "condor_config_val", ["-schedd", "-address", address, HOLD_KEY])
    verify_loaded(hold, a["run"], scope["contract_sha256"], a["opens"])
    return address


def dispatch(args, resident, native_program):
    need(len(args) == 3 and args[1] == PROFILE and args[0] in {"health","submit","status","cancel","fetch"},
         "exact long profile and verb")
    action, _, run = args
    a, scope = approved(run)
    where = STATE/run
    caller = ResidentLong(resident, native_program)
    if action == "health":
        address = admission(resident, a, scope)
        return {"run_id": run, "resident": "submit@submit", "address": address}
    observed = caller.call("lookup", scope)["observation"]
    if action == "submit":
        if where.exists():
            directory(where)
            prior = decode(pinned(where/"submit-intent.json"))
            need(prior["scope"] == scope, "same-run intent changed")
            return {"phase": "reconcile", "observation": observed, "retry": False}
        need(observed is None, "same-run native job already exists")
        addr = admission(resident, a, scope)
        gate = resident.folder/"gate"/"gate.conf"
        short = pinned(gate, 4096, 0o444)
        need(short in (gate_bytes(True), gate_bytes(False)), "unknown common gate")
        short_open = short == gate_bytes(True)
        now = int(time.time())
        joint = gate_bytes(short_open, a, scope, now)
        where.mkdir(mode=0o700)
        syncdir(where.parent)
        put(where/"submit-intent.json", dict(scope=scope, at=now, gate_sha256=sha256(joint).hexdigest()))
        put(where/"old-gate.json", {"sha256": sha256(short).hexdigest()})
        try:
            pin = install_gate(resident, addr, joint)
            context = dict(address=addr, deadline=min(now+45, a["opens"]+900), gate_sha256=pin)
            staged = caller.call("stage", scope, **context)
            put(where/"stage.json", staged)
            put(where/"submit-rpc-intent.json", {"scope": scope, "at": int(time.time())})
            reply = caller.call("send", scope, **context, **staged)
            put(where/"submit-reply.json", reply)
        finally:
            try:
                install_gate(resident, addr, short)
            except Exception:
                if not (STATE/"STOP").exists():
                    put(STATE/"STOP", {"reason": "A2 gate restore uncertain", "at": int(time.time())})
                raise
        received = caller.call("lookup", scope)["observation"]
        need(received and received["source"] == "queue" and received["row"]["jobstatus"] == 5
             and received["row"]["numjobstarts"] == 0, "initial native job must be Held with zero starts")
        gid = received["row"]["globaljobid"]
        need(reply["job"] == str(received["row"]["clusterid"])+".0", "resident id mismatch")
        put(where/"native-held.json", {"ticket": asdict(make_ticket(a, scope, gid)), "observation": received})
        return {"phase": "held", "global_job_id": gid, "starts": 0, "retry": False}
    directory(where)
    need(decode(pinned(where/"submit-intent.json"))["scope"] == scope, "long intent changed")
    if action == "status":
        finished = where/"writer-finished.json"
        extra = {}
        for name in ("waiting", "usage", "site-terminal"):
            if (where/(name+".json")).exists():
                extra[name] = decode(pinned(where/(name+".json"), 65536))
        return {"run_id": run, "observation": observed, "retry": False,
                "writer": decode(pinned(finished)) if finished.exists() else None, **extra}
    need(observed is not None and GLOBAL.fullmatch(observed["row"]["globaljobid"]), "no exact native id")
    gid = observed["row"]["globaljobid"]
    if action == "cancel":
        need(not os.path.lexists(where/"release-intent.json") and not os.path.lexists(where/"cancel-intent.json"),
             "cannot cancel after actual release or a prior cancel attempt")
        put(where/"cancel-intent.json", {"global_job_id": gid})
        return caller.call("cancel", scope, global_job_id=gid)
    if observed["source"] != "history":
        mark = decode(pinned(where/"writer-finished.json"))
        need(mark["run_id"] == run and mark["global_job_id"] == gid,
             "wait for the original independently observed writer exit")
        remaining = min(a["opens"]+RETURN_SECONDS, a["locator_until"])-time.time()
        need(remaining > 5, "original result custody time expired")
        envelope = {"scope":scope,"global_job_id":gid}
        call_site("seal", envelope, timeout=remaining-3)
        call_site("result", envelope, timeout=min(8,remaining))
        # The sole native wrapper will return its protected terminal receipt through STDOUT.
        end = time.monotonic()+min(4, remaining)
        while time.monotonic() < end:
            actual = caller.call("lookup",scope)["observation"]
            if actual and actual["source"] == "history" and actual["row"]["globaljobid"] == gid:
                break
            time.sleep(.25)
        else:
            return {"global_job_id":gid,"phase":"native-transfer-in-progress","retry":False}
    result = caller.call("fetch", scope, global_job_id=gid)
    raw = base64.b64decode(result["result"], validate=True)
    manifest = decode(raw)
    need(0 < len(raw) == result["size"] <= 16384 and sha256(raw).hexdigest() == result["sha256"],
         "original native result checksum")
    terminal = call_site("result", {"scope": scope, "global_job_id": gid})
    need(terminal["terminal"] == manifest and terminal["manifest_sha256"] == manifest["result_sha256"],
         "NODEB original retained result and native receipt differ")
    if not (where/"result-receipt.json").exists():
        put(where/"result-receipt.json", {"global_job_id": gid, "native_sha256": result["sha256"], **terminal})
    return terminal

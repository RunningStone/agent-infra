"""Declared @@DEFAULT_TEAM@@ entry appended to the existing A2 resident Mac entry."""
import base64
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from a2_entry import install_gate
from authority import HOME_BASE, SYSTEM_HOME, permit
from joint import ADMIN, LEGACY, STATE as A2, SSH, a2_settled, gate_bytes, proof_for_short
from native_extension import eval_config_gate
from order_model import (GEN, GLOBAL, PROFILE, RUN, SLOT, START_GRACE, clearance, decode, digest, encode,
                         exact, matches, pins, reject, row_matches, shaped, wall)
from protected_io import directory, object_file, read, save, write

ROOT = Path.home() / HOME_BASE.removeprefix("/")
ACTIVATIONS = LEGACY.parent.parent.parent / "production-identity-20261228/prod-v1"
OLD_LOCK = ADMIN.with_name("supervisor")
REMOTE = "@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb-eval/code/site_runner.py"
CASE_ORDER = ("09", "10", "05", "02", "04", "06", "07", "08")


class Wait(ValueError):
    """The existing approved order is waiting for a full available interval."""


class Unready(ValueError):
    """A named order lacks its own inputs, grant or matching resources."""


def waiting(message):
    raise Wait(message)


def nonmutation():
    return [ROOT / "STOP", ADMIN / "STOP", ADMIN / "ROTATION-PAUSE",
            LEGACY / "STOP", LEGACY / "revoked.json"]


def activation(plan, now):
    """Find the exact unexpired identity activation covering this supervisor generation."""
    allowed = []
    for path in sorted(ACTIVATIONS.glob("b*/activation.json"))[-80:]:
        try:
            item = object_file(path, owner=os.getuid())
        except (OSError, ValueError, TypeError):
            continue
        if (matches(item, {"generation": GEN, "batch": path.parent.name})
                and type(item.get("activated_at")) is int and item["activated_at"] <= now
                and type(item.get("common_not_after")) is int and item["common_not_after"] > now
                and item.get("renew_at") == item["common_not_after"] - 1200
                and item["common_not_after"] - 1800 <= plan["sites"]["nodeb"]["lease_end"] <= item["common_not_after"]):
            allowed.append(item)
    if not allowed:
        waiting("fresh NODEB identity activation required")
    latest = max(allowed, key=lambda item: (item["activated_at"], item["common_not_after"]))
    return latest["renew_at"]


def slot_rows(resident):
    fields = "Name,Machine,MyAddress,DaemonStartTime,LastHeardFrom,State,Activity,@@NAMESPACE_UPPER@@Admission,@@NAMESPACE_UPPER@@EvalAdmission"
    proc = resident.command(["container", "exec", "--user", "0:0", resident.p["cm_id"], "/usr/bin/condor_status",
                             "-constraint", 'Machine =?= "@@REMOTE_MACHINE@@"', "-json", "-attributes", fields])
    expected = {SLOT, "slot2@@@REMOTE_MACHINE@@"}
    rows = decode(proc)
    reject(type(rows) is list, "NODEB slot inventory must be a list")
    rows = [row for row in rows if row.get("Name") in expected]
    reject(len(rows) == 2 and {row.get("Name") for row in rows} == expected,
           "same NODEB two-slot inventory")
    return {row["Name"]: row for row in rows}


def site(action, data):
    reject(action in ("check", "arm", "start", "close", "result", "stream"), "fixed host RPC")
    # The established managed SSH principal, with a separate short-lived socket
    # for @@DEFAULT_TEAM@@. A2 can keep using and accounting for its own sessions.
    opts = [item for item in SSH[:-1] if not item.startswith("-oControlPath=")]
    command = [*opts, "-oControlPath=" + str(ROOT / "mux"), SSH[-1], "/usr/bin/python3", "-IBS", REMOTE, action]
    result = subprocess.run(command, input=encode(data), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=40, check=False)
    if result.returncode != 0:
        raise Wait("site " + action + " unavailable: " + result.stderr.decode("utf-8", "replace").strip()[-160:])
    if action == "stream":
        reject(len(result.stdout) <= 4 * 2**20, "bounded NODEB file return")
        return result.stdout
    reject(0 < len(result.stdout) <= 65536, "bounded NODEB receipt")
    return decode(result.stdout)


def batch_policy():
    row = object_file(SYSTEM_HOME / "legacy-batch.json", owner=os.getuid(), mode=0o400)
    exact(row, ("schema", "approval", "kit_manifest_sha256", "not_before", "not_after", "orders"), "legacy batch authorization")
    reject(row["schema"] == "@@NAMESPACE@@.eval-legacy-batch/1" and shaped(row["approval"], re.compile(r"(?:e[0-9]+|msg_[0-9a-f]{12})"))
           and row["kit_manifest_sha256"] == "@@CFD_KIT_MANIFEST_SHA@@"
           and type(row["not_before"]) is int and type(row["not_after"]) is int
           and 0 < row["not_after"] - row["not_before"] <= 14 * 3600 and type(row["orders"]) is list
           and 1 <= len(row["orders"]) <= len(CASE_ORDER), "exact approved prefix of legacy batch")
    for idx, item in enumerate(row["orders"]):
        exact(item, ("key", "run"), "legacy batch Run")
        reject(shaped(item["run"], RUN) and shaped(item["key"], re.compile(r"@@LEGACY_BATCH_PREFIX@@[2-6]-legacy-" + CASE_ORDER[idx])),
               "original approved legacy order")
    reject(len({item["run"] for item in row["orders"]}) == len(row["orders"]), "distinct original legacy Runs")
    return row


def next_legacy(path, order, permit_record, now):
    if order["workflow"] == "@@SIMPLIFY_WORKFLOW@@":
        b = batch_policy()
        sibling = order["key"].replace("-simplify-", "-legacy-")
        prior = next((item for item in b["orders"] if item["key"] == sibling), None)
        if prior is None or not (path / prior["run"] / "finished.json").exists():
            waiting("same-case legacy predecessor has not returned")
        proof = object_file(path / prior["run"] / "finished.json", owner=os.getuid())
        if not matches(proof, {"key": sibling, "run": prior["run"], "state": "verified", "starts": 1}):
            waiting("same-case legacy predecessor has not verified")
        return
    if order["workflow"] != "@@LEGACY_WORKFLOW@@":
        return
    b = batch_policy()
    wanted = {"key": order["key"], "run": order["run"]}
    reject(wanted in b["orders"] and permit_record["business_ref"] == b["approval"]
           and b["not_before"] <= now and now + wall(order) < b["not_after"], "one permitted legacy batch Run")
    for prior in b["orders"][:b["orders"].index(wanted)]:
        proof = path / prior["run"] / "finished.json"
        if not proof.exists():
            pending = path / prior["run"] / "submit-intent.json"
            skipped = ROOT / "deferred" / (prior["run"] + ".json")
            if pending.exists() or not skipped.exists():
                waiting("prior legacy Run has not safely returned")
            row = object_file(skipped, owner=os.getuid(), mode=0o400)
            if (not matches(row, {"run": prior["run"], "key": prior["key"], "batch_approval": b["approval"],
                                  "state": "not-started-unready"})
                    or not 0 <= now - row["at"] < 120):
                waiting("prior legacy deferral no longer proves it is unready")
            continue
        report = object_file(proof, owner=os.getuid(), mode=0o400)
        if not matches(report, {"run": prior["run"], "key": prior["key"], "state": "verified", "starts": 1}):
            waiting("prior legacy Run stopped or is uncertain")


class Coordinator:
    def __init__(self, resident, program, live, run):
        self.resident, self.program, self.live, self.run = resident, program, live, run
        self.o, self.a, self.contract, self.env = permit(SYSTEM_HOME, run)
        self.scope = pins(self.o, self.contract, self.a)
        self.room = directory(ROOT / "runs", os.getuid())
        self.path = self.room / run

    def mac(self, action, **values):
        r = self.resident
        reject(r.inspect() == r.binding, "same resident native roles")
        request = {"action": "eval-" + action, "eval": self.scope, "a2_flight": proof_for_short("nodeb"),
                   "schedd_address_sha256": r.p["schedd_address_sha256"], **values}
        raw = r.command(["container", "exec", "-i", "--user", "1000:1000", r.p["submit_id"],
                         "/usr/bin/python3", "-IBS", "-c", self.program.decode("utf-8")], encode(request))
        reply = decode(raw)
        reject(reply.get("ok") is True, "same schedd refused: " + str(reply.get("error", "unknown")))
        return reply["value"]

    def lock(self):
        return self.live["lock"](OLD_LOCK, os.getuid())

    def timebox(self, now):
        if any(os.path.lexists(path) for path in nonmutation()):
            waiting("entry or credential rotation is fenced")
        freeze = object_file(SYSTEM_HOME / "window.json", owner=os.getuid(), mode=0o400)
        exact(freeze, ("schema", "maintenance", "a2_opens", "a2_authority_end", "a2_first"), "Home maintenance window")
        reject(freeze["schema"] == "@@NAMESPACE@@.eval-window/1" and type(freeze["a2_opens"]) is int
               and type(freeze["a2_authority_end"]) is int and type(freeze["maintenance"]) is list
               and type(freeze["a2_first"]) is bool,
               "Home maintenance window")
        bound = 2**40
        for start, end in freeze["maintenance"]:
            reject(type(start) is type(end) is int and start < end, "declared production maintenance")
            if start <= now < end:
                waiting("protected production maintenance")
            if now < start:
                bound = min(bound, start)
        active = proof_for_short("nodeb") is not None
        if not active and not a2_settled():
            if freeze["a2_first"] and now < freeze["a2_authority_end"]:
                waiting("A2 goes first; fresh owner proof is required before new short work")
            if freeze["a2_opens"] <= now < freeze["a2_authority_end"]:
                waiting("protect A2 first/retry during its named window until independently running")
            if now < freeze["a2_opens"]:
                bound = min(bound, freeze["a2_opens"])
        plan = object_file(ADMIN / "plan.json", owner=os.getuid(), mode=0o400)
        opened = object_file(ADMIN / "OPEN.json", owner=os.getuid(), mode=0o400)
        reject(plan["submit_container_id"] == self.resident.p["submit_id"]
               and plan["cm_container_id"] == self.resident.p["cm_id"]
               and opened["generation"] == plan["generation"] == GEN, "same supervisor and native roles")
        cut = activation(plan, now)
        stop = min(bound, cut - 30, opened["not_after"], plan["sites"]["nodeb"]["lease_end"])
        if not (self.a["not_before"] <= now and now + wall(self.o) < min(self.a["not_after"], stop)):
            waiting("the full Run and clear-out do not fit before the next protected change")
        return clearance(self.o, self.a, now, stop, bound), active, plan

    def observe(self):
        return self.mac("lookup")["observation"]

    def status(self):
        observed = self.observe()
        if observed is None:
            return {"run": self.run, "state": "uncertain" if (self.path / "submit-intent.json").exists()
                    else "not-submitted", "retry": False}
        row = observed["row"]
        return {"run": self.run, "key": self.o["key"], "native": row, "source": observed["source"],
                "state": {1: "idle", 2: "running", 3: "removed", 4: "completed", 5: "held",
                          6: "transferring", 7: "suspended"}[row["jobstatus"]], "retry": False}

    def submit(self):
        if self.path.exists():
            return self.status()
        now = int(time.time())
        next_legacy(self.room, self.o, self.a, now)
        end, active, _ = self.timebox(now)
        checked = site("check", {"run": self.run, "a2_active": active})
        if checked.get("reason"):
            raise Unready(checked["reason"])
        if checked["gaps"]:
            raise Unready(", ".join(checked["gaps"]))
        local = self.live["lock"](self.live["JOURNAL"], os.getuid(), "intake.lock")
        shared = None
        try:
            shared = self.lock()
            if self.path.exists():
                return self.status()
            now = int(time.time())
            next_legacy(self.room, self.o, self.a, now)
            end, current_a2, _ = self.timebox(now)
            if active != current_a2:
                waiting("A2 claim changed after the NODEB readiness check")
            if (self.observe() is not None):
                return self.status()
            old_proof = self.resident.admission(self.live["N"].profile("@@REMOTE_TEMPLATE@@"))
            gate = self.resident.folder / "gate" / "gate.conf"
            baseline = read(gate, 4096, os.getuid(), 0o444)
            reject(baseline == gate_bytes(True), "actual v4/A2 open submit gate")
            address = old_proof["address"]
            cutoff = min(end, now + 45)
            joint = eval_config_gate(baseline, self.scope, cutoff)
            self.path.mkdir(mode=0o700)
            save(self.path / "submit-intent.json", dict(scope=self.scope, at=now, until=cutoff,
                      gate_sha256=sha256(joint).hexdigest(), original=sha256(baseline).hexdigest()))
            try:
                pin = install_gate(self.resident, address, joint)
                context = dict(address=address, deadline=cutoff, gate_sha256=pin)
                stage = self.mac("stage", **context)
                save(self.path / "send-intent.json", context)
                sent = self.mac("send", **context, **stage)
                save(self.path / "send-reply.json", sent)
            finally:
                try:
                    install_gate(self.resident, address, baseline)
                except (OSError, ValueError, subprocess.SubprocessError):
                    if not (ROOT / "STOP").exists():
                        save(ROOT / "STOP", {"reason": "common submit gate restore uncertain", "run": self.run})
                    raise
            status = self.status()
            reject(status["source"] == "queue" and matches(status["native"], {"jobstatus": 5, "numjobstarts": 0,
                                                                              "holdreasoncode": 15}), "same Held receipt")
            save(self.path / "native-held.json", {"run": self.run, "scope": self.scope, "native": status["native"]})
            return status
        finally:
            if shared is not None:
                os.close(shared)
            os.close(local)

    def drive(self):
        view = self.status()
        if view.get("state") == "completed":
            return self.fetch()
        if view.get("state") in ("removed", "uncertain", "not-submitted", "suspended"):
            return view
        row = view["native"]
        job = row["globaljobid"]
        if view["state"] == "running":
            if (row.get("numjobstarts"), row.get("numshadowstarts"), row.get("remotehost")) != (1, 1, SLOT):
                return view
            reject((self.path / "release-intent.json").exists(), "uncommissioned native claim")
            if not (self.path / "payload-started.json").exists():
                proof = {k: row[k] for k in ("globaljobid", "remotehost", "jobstatus", "numjobstarts", "numshadowstarts")}
                reply = site("start", {"run": self.run, "job": job, "claim": proof})
                save(self.path / "payload-started.json", reply)
            return view
        if view["state"] == "idle" and row["numjobstarts"] == 0 and (self.path / "release-intent.json").exists():
            intent = object_file(self.path / "release-intent.json", owner=os.getuid())
            if time.time() >= intent["ticket"]["starts_by"]:
                result = self.cancel()
                site("close", {"run": self.run, "job": job})
                return result
        if view["state"] != "held" or (self.path / "release-intent.json").exists():
            return view
        lock = self.lock()
        try:
            end, active, plan = self.timebox(int(time.time()))
            next_legacy(self.room, self.o, self.a, int(time.time()))
            current = self.status()
            reject(current["source"] == "queue" and matches(current["native"], {"globaljobid": job,
                   "jobstatus": 5, "holdreasoncode": 15, "numjobstarts": 0}) and not current["native"].get("remotehost"),
                   "original named Held with zero starts")
            slot = slot_rows(self.resident)[SLOT]
            reject(matches(slot, {"State": "Unclaimed", "Activity": "Idle", "@@NAMESPACE_UPPER@@Admission": False,
                                  "@@NAMESPACE_UPPER@@EvalAdmission": False, "MyAddress": plan["sites"]["nodeb"]["address"]})
                   and 0 <= time.time() - slot["LastHeardFrom"] <= 30, "same fresh and cold short slot")
            armed = site("arm", {"run": self.run, "scope": self.scope, "job": job, "deadline": end, "a2_active": active})
            if not armed["armed"]:
                return {"run": self.run, "state": "waiting", "gaps": armed["gaps"], "retry": False}
            save(self.path / "release-intent.json", armed)
            reply = self.mac("release", global_job_id=job)
            save(self.path / "released.json", reply)
        finally:
            os.close(lock)
        return self.status()

    def cancel(self):
        shared = self.lock()
        try:
            view = self.status()
            if view.get("state") == "removed":
                return view
            reject(self.path.is_dir() and view["state"] in ("held", "idle") and view["native"]["numjobstarts"] == 0
                   and not os.path.lexists(self.path / "cancel-intent.json"), "same pending Run only")
            job = view["native"]["globaljobid"]
            save(self.path / "cancel-intent.json", {"job": job})
            return self.mac("cancel", global_job_id=job)
        finally:
            os.close(shared)

    def fetch(self):
        if (self.path / "finished.json").exists():
            return object_file(self.path / "finished.json", owner=os.getuid())
        view = self.status()
        reject(view["state"] == "completed" and view["native"]["numjobstarts"] == 1, "same terminal Run")
        job = view["native"]["globaljobid"]
        item = self.mac("fetch", global_job_id=job)
        raw = base64.b64decode(item["result"], validate=True)
        report = decode(raw)
        reject(digest(raw) == item["sha256"] and len(raw) == item["size"]
               and matches(report, {"schema": "@@NAMESPACE@@.eval-terminal/1", "run": self.run, "job": job,
                                    "contract": self.contract, "slot": SLOT})
               and report["outcome"] in ("ok", "failed") and (item["exit"] == 0) == (report["outcome"] == "ok")
               and report == site("result", {"run": self.run, "job": job}), "matching NODEB and native audited return")
        closed = site("close", {"run": self.run, "job": job})
        reject(matches(closed["slot"], {"State": "Unclaimed", "Activity": "Idle"}), "native short slot has not released")
        returned = self.receive(report) if report["outcome"] == "ok" else []
        status = {"run": self.run, "key": self.o["key"], "job": job, "starts": 1,
                  "state": "verified" if report["outcome"] == "ok" else "failed", "report": report,
                  "requested": self.o["limits"], "node": "NODEB", "native": view["native"], "returned": returned}
        save(self.path / "finished.json", status)
        return status

    def receive(self, report):
        from order_model import relative
        selected = [row for row in report["result"] if row["bytes"] <= 2**20
                    and row["path"].lower().endswith((".json", ".log"))]
        packet = site("stream", {"run": self.run, "job": report["job"]})
        reject(len(packet) == sum(row["bytes"] for row in selected), "Mac return byte count")
        root = self.path / "received"
        root.mkdir(mode=0o700, exist_ok=True)
        offset = 0
        for row in selected:
            data = packet[offset:offset + row["bytes"]]
            offset += row["bytes"]
            reject(digest(data) == row["sha256"], "Mac return digest")
            path = root / relative(row["path"])
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory(path.parent, os.getuid())
            if os.path.lexists(path):
                reject(read(path, 2**20, os.getuid(), 0o400) == data, "retained Mac result differs")
            else:
                write(path, data)
        return selected


def handle(args, resident, program, live):
    reject(len(args) == 3 and args[1] == PROFILE
           and args[0] in ("check", "submit", "status", "cancel", "fetch", "drive"), "declared @@DEFAULT_TEAM@@ entrant")
    verb, _, run = args
    controller = Coordinator(resident, program, live, run)
    try:
        if verb == "check":
            end, active, _ = controller.timebox(int(time.time()))
            return {"run": run, "reserved": False, "deadline": end, **site("check", {"run": run, "a2_active": active})}
        return getattr(controller, verb)()
    except Wait as why:
        return {"run": run, "state": "waiting", "reason": str(why), "retry": False}
    except Unready as why:
        return {"run": run, "state": "not-started-unready", "reason": str(why), "retry": False}

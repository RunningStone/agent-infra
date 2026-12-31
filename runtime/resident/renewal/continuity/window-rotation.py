#!/usr/bin/env python3
"""Revocable resident controller with bounded identity batches and independent business admission."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import signal
import subprocess
import sys
import time
import traceback

CANDIDATE = Path(__file__).resolve().parent
sys.path.extend([str(CANDIDATE), str(CANDIDATE.parent), '@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-identity-20261228/prod-v1'])

from contract import CHANGE, GENERATION, ISSUE_FOR, KEYS, MAX_TTL, PREFIX, ROOT, SITES, STOP_FILE
from contract import control_file, open_window, put_json, read_json, require, single_operator
from admission_fence import NativeGate, entry_stop, fsync_parent, managed_file, preserve
from cut_adapter import controller
from rebind_callback import Lifecycle, MANIFEST, callback_sources
import resident_hot
import carry_hooks
import renewal_clock
import stage_probe
from long_notices import notice

# Internal ceiling for shared bounded helpers. The resident order is revoked using STOP_FILE.
INFRASTRUCTURE_CEILING = 253402300799
LEGACY_BUSINESS_END = 1801126800
EPOCH = int("@@BATCH_EPOCH@@")     # 2026-12-28 00:00 UTC.
FIRST = "b021147"
BATCH = re.compile(r"b(?:[0-9]{6}|[0-9]{10})")
HEX = re.compile(r"[0-9a-f]{64}")
MSG = re.compile(r"msg_[0-9a-f]{12}")
REUSABLE = ("contract.py", "rotation_policy.py", "native-inside.py", "production-native.py",
            "tls-inside.py", "openssl-profile.cnf", "production-tls.py", "renewal-cut.py",
            "route-local.py")
CANDIDATE_CODE = ("window-rotation.py", "admission_fence.py", "cut_adapter.py", "gateway-ready.py",
                  "rebind_callback.py", "broker-rebind-host.py", "route-local.py", "lease-rebind/SHA256.json",
                  "recovery_steps.py")
OPERATION_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError,
                    subprocess.SubprocessError)
END_RUN = False


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def files():
    indexed = {str(path.relative_to(CANDIDATE.parent)): digest(path)
               for path in CANDIDATE.parent.rglob("*") if path.is_file() and CANDIDATE not in path.parents}
    indexed_digest = sha256(json.dumps(indexed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {**{name: digest(ROOT / name) for name in REUSABLE},
            **{"resident-continuity-@@CHECKPOINT_SERIES@@/" + name: digest(CANDIDATE / name) for name in CANDIDATE_CODE},
            "a2-assembly-v2-release-index.json": indexed_digest}


def stop(_signal, _frame):
    global END_RUN
    END_RUN = True


def policy(path):
    raw = control_file(path, "production rotation window")
    keys = {"generation", "change_ref", "go", "not_before", "anchor_batch",
            "anchor_activation_sha256", "mode", "business_until", "code_sha256", "ep_containers"}
    if raw.get("mode") == "resident-continuity-a2-hot":
        keys |= {"a2_release_sha256", "a2_hot_runtime_sha256"}
        require(all(HEX.fullmatch(raw.get(k, "")) for k in keys if k.startswith("a2_")),
                "new independently sealed hot assembly")
    begin = raw.get("not_before")
    require(set(raw) == keys and raw["generation"] == GENERATION and raw["change_ref"] == CHANGE
            and MSG.fullmatch(raw["go"]) and raw["go"] != CHANGE
            and type(begin) is int and begin >= EPOCH
            and raw["mode"] in ("resident-continuity", "resident-continuity-a2-hot")
            and type(raw["business_until"]) is int
            and 0 <= raw["business_until"] <= LEGACY_BUSINESS_END
            and BATCH.fullmatch(raw["anchor_batch"])
            and HEX.fullmatch(raw["anchor_activation_sha256"])
            and raw["code_sha256"] == files(), "sealed resident authorization")
    activation = ROOT / raw["anchor_batch"] / "activation.json"
    require(digest(activation) == raw["anchor_activation_sha256"], "original activation anchor changed")
    ids = raw["ep_containers"]
    require(type(ids) is dict and set(ids) == set(SITES)
            and all(isinstance(value, str) and HEX.fullmatch(value) for value in ids.values()),
            "one exact EP container per site")
    return {**raw, "not_after": INFRASTRUCTURE_CEILING}


def band(end, now, authority_end, due):
    effective = min(end, authority_end)
    if now >= effective:
        return "expired"
    if now >= effective - 300:
        return "drain"
    if now >= due and authority_end - now >= 315:
        return "stage"
    return "wait"


def batch_name(due):
    legacy = 400000 + due - EPOCH
    name = f"b{legacy:06d}" if legacy <= 999999 else f"b{due:010d}"
    require(BATCH.fullmatch(name) and name != FIRST, "new scoped automation batch")
    return name


def active(where, batch, limit):
    activation = read_json(where / "activation.json")
    native = read_json(where / "native-ready.json")
    tls = read_json(where / "tls-pair.json")
    for item in (activation, native, tls):
        require(item["generation"] == GENERATION and item["change_ref"] == CHANGE and item["batch"] == batch,
                "active receipt generation")
    require(native["go"] == tls["go"], "active native and TLS receipt mismatch")
    bounds = [native["result"]["sites"][site]["claims"] for site in SITES]
    end = min(tls["not_after"], *(item["expires_at"] for item in bounds))
    require(tls["not_after"] <= limit and all(0 < item["expires_at"] - item["issued_at"] <= MAX_TTL
                                            for item in bounds)
            and end == activation["common_not_after"] and activation["renew_at"] == end-1200,
            "active identity expiry")
    return end


def stage(where, order, previous, trigger):
    now = int(time.time())
    end = now + ISSUE_FOR
    business_until = order["business_until"]
    previous_end = active(ROOT / previous, previous, order["not_after"])
    if previous_end < business_until and now + 310 < business_until:
        end = min(end, business_until)
    require(trigger <= now < trigger + 300 and now + 310 < end and not END_RUN, "isolated staging window")
    where.mkdir(mode=0o700, exist_ok=True)
    require(where.resolve(strict=True) == where and where.stat().st_uid == int("@@MAC_OPERATOR_UID@@")
            and where.stat().st_mode & 0o777 == 0o700, "private staged batch directory")
    require(not os.path.lexists(where / "CANCEL-STAGE"), "stage cancelled")
    now = int(time.time())
    require(trigger <= now < trigger+300 and not END_RUN and not os.path.lexists(STOP_FILE)
            and not os.path.lexists(where / "stage-attempt.json"), "late, revoked or duplicate stage")
    put_json(where / "stage-attempt.json", {"authority": order["go"], "started": now, "pid": os.getpid(),
                                           "batch": where.name, "previous_batch": previous})
    fsync_parent(where / "stage-attempt.json")
    release = {"generation": GENERATION, "change_ref": CHANGE, "go": order["go"], "batch": where.name,
               "not_before": now, "not_after": end, "stop_actions": end - 120, "actions": ["tls-enroll"]}
    put_json(where / "stage-release.json", release)
    native = runpy.run_path(str(ROOT / "production-native.py"))
    with single_operator("native"):
        open_window(release)
        native["preflight_images"]()
        native["volume_metadata"]("mac", KEYS, "cm-signing")
        for site in SITES:
            native["volume_metadata"](site, native["TARGETS"][site], "ep-" + site)
        volume = PREFIX + "-" + where.name + "-native"
        native["new_volume"]("mac", volume, "native-batch")
        mount = native["mount"]
        keys = mount(KEYS, "/keys")
        native["run_helper"]("mac", "issue", release, (keys, mount(volume, "/batch", False)), where)
        review = native["run_helper"]("mac", "review", release, (keys, mount(volume, "/batch")), where)
    require(not END_RUN and not os.path.lexists(where / "CANCEL-STAGE"), "staging stopped before TLS")
    with single_operator("tls"):
        open_window(release)
        runpy.run_path(str(ROOT / "production-tls.py"))["tls"](release)
    require(not END_RUN and not os.path.lexists(where / "CANCEL-STAGE"), "staging stopped before ready")
    pair = read_json(where / "tls-pair.json")
    claims = review["result"]["sites"]
    earliest = min(pair["not_after"], *(claims[site]["claims"]["expires_at"] for site in SITES))
    require(pair["not_after"] <= end and all(claims[site]["claims"]["expires_at"] <= end for site in SITES),
            "new identity beyond approved expiry")
    names = ("stage-release.json", "issue.json", "review.json", "tls-pair.json", "tls-mac-review.json",
             "tls-nodeb-review.json")
    ready = {"generation": GENERATION, "change_ref": CHANGE, "authority": order["go"], "batch": where.name,
             "previous_batch": previous, "active": False, "reviewed_at": int(time.time()),
             "common_not_after": earliest, "artifacts": {name: digest(where / name) for name in names}}
    put_json(where / "stage-ready.json", ready)
    fsync_parent(where / "stage-ready.json")


class Window:
    def __init__(self, authority):
        self.order = authority
        self.scope = CANDIDATE / ("window-" + authority["go"])
        self.scope.mkdir(mode=0o700, exist_ok=True)
        require(self.scope.resolve(strict=True) == self.scope and self.scope.stat().st_uid == int("@@MAC_OPERATOR_UID@@")
                and self.scope.stat().st_mode & 0o777 == 0o700, "private controller state")
        self.cut = controller()
        self.error = self.login = None

    def record(self, dir_, name, data, once=True):
        target = dir_ / name
        if once and target.exists():
            return
        put_json(target, data)
        fsync_parent(target)

    def explain(self, error):
        """The full stack, for the operator. Whatever happens to it, the gate is still closed afterwards."""
        text = "".join(traceback.format_exception(type(error), error, error.__traceback__))
        try:
            print(text, file=sys.stderr, flush=True)
            preserve(self.scope / ("failure-stack-" + str(time.time_ns()) + ".txt"), text.encode()[-65536:], 0o400)
        except (OSError, ValueError):
            pass

    def pending(self):
        return (self.scope / "FAILED.json").exists()

    def check_anchor(self):
        if self.order["mode"] == "resident-continuity-a2-hot":
            return resident_hot.check_anchor(self,batch_name)
        anchor = self.order["anchor_batch"]
        end = active(ROOT / anchor, anchor, self.order["not_after"])
        require(int(time.time()) + 300 < end - 1200, "too close to scheduled rotation to take ownership")
        require(not (ROOT / batch_name(end - 1200)).exists(), "predecessor already began the next renewal")
        _, roles = self.cut["profile_state"](anchor)
        require(set(roles) == set(SITES) and all(value["batch"] == anchor for value in roles.values()),
                "live transport does not match the activation anchor")
        with self.cut["queue_mutation_lock"](self.cut["shared_lock"]()):
            production = self.runtime(anchor, self.scope)
            supervisor = production.supervisor
            require(not supervisor.queue() and supervisor.pending() is None,
                    "durable queue contains a claim, unresolved release, or transfer")
            for site, container in self.order["ep_containers"].items():
                production.ep_mount(site, container)
                slot = supervisor.station(site)
                require((slot["state"], slot["activity"], slot["admission_open"]) == ("Unclaimed", "Idle", False),
                        "execution slot not proved cold")
        return {"anchor_batch": anchor, "at": int(time.time()), "renew_at": end - 1200}

    def unstaged(self, where, previous, reason):
        """This batch was never handed to anything that runs. Its number is spent and the next attempt has another one."""
        self.record(where, "stage-failed.json", {"at": int(time.time()), "batch": where.name, "previous": previous, "reason": reason})

    def tell(self, now, batch, end, due, failed, staged=None):
        """For monitoring only. A write that fails must not stop a renewal."""
        spare = self.scope / ".status.json.next"
        try:
            spare.unlink(missing_ok=True)
            put_json(spare, {"at": now, "batch": batch, "common_not_after": end, "next_attempt": due, "staged": staged,
                             "login_ok": self.login, "failed": failed, "last_error": self.error})
            os.replace(spare, self.scope / "status.json")
        except (OSError, ValueError):
            pass

    def runtime(self, batch, where, release=None, request=None):
        return self.cut["Production"](request or {"go": self.order["go"], "not_after": 0},
                                      batch, release or {}, where)

    def freeze(self, batch, cause):
        # The entry-root sentinel affects new requests only. Existing native jobs keep their
        # supervisor's in-flight lease, and the native gate reload only rejects new submissions.
        ceiling = self.order["not_after"]
        require(int(time.time()) < ceiling, "closure authority ended")
        marker = entry_stop(self.order["go"], cause)
        production = self.runtime(batch, self.scope)
        with self.cut["queue_mutation_lock"](production.lock_proof):
            gate = NativeGate(production, ceiling).close(self.scope)
        self.record(self.scope, "intake-fence.json", {**gate, "entry_marker": marker, "reason": cause})
        return gate

    def fail(self, batch, reason):
        self.record(self.scope, "FAILED.json", {"generation": GENERATION, "go": self.order["go"],
                                                "batch": batch, "reason": reason, "at": int(time.time())})
        attempt = self.scope / "fence-attempt.json"
        if attempt.exists():
            return
        self.record(self.scope, attempt.name, {"batch": batch, "at": int(time.time())})
        if self.order["mode"] == "resident-continuity-a2-hot":
            resident_hot.retain_failed(self, batch, reason)
        self.freeze(batch, reason)

    def drained(self, production, where):
        sv = production.supervisor
        if sv.queue() or sv.pending() is not None:
            return False
        if set(sv.p["sites"]) != set(SITES):
            return False
        for site in SITES:
            slot = sv.station(site)
            if (slot["state"], slot["activity"], slot["admission_open"]) != ("Unclaimed", "Idle", False):
                return False
        # Existing jobs have drained. Retain the actual old admission file without rewriting it.
        gate = sv.root / "OPEN.json"
        if os.path.lexists(gate):
            before = gate.lstat()
            raw = managed_file(gate, 4096, {0o400})
            backup = where / "supervisor-open-before.json"
            if backup.exists():
                require(managed_file(backup, 4096, {0o400}) == raw, "supervisor admission snapshot changed")
            else:
                preserve(backup, raw, 0o400)
            require(os.path.samestat(before, gate.lstat()), "supervisor admission file changed")
            gate.unlink()
            fsync_parent(gate)
        checked = production.idle(True)
        require(set(checked["observed_idle_sites"]) == set(SITES), "two fresh closed slots required")
        return True

    def cut_closed(self, previous, old_end, batch):
        if self.order["mode"] == "resident-continuity-a2-hot":
            return resident_hot.cut(self, previous, old_end, batch)
        where = ROOT / batch
        if (where / "cut-attempt.json").exists() or (where / "restore-intent.json").exists():
            raise ValueError("cut interrupted or previously attempted")
        try:
            where, release, review, pair, ready, staged_hash = self.cut["staged"](batch)
            require(ready["previous_batch"] == previous and ready["common_not_after"] <= self.order["not_after"],
                    "cut must use current staged lineage")
            now = int(time.time())
            cut_end = min(now + 240, old_end - 45, self.order["not_after"] - 180)
            if cut_end - now < 220:
                return False
            current, services = self.cut["profile_state"](batch)
            require(all(value["batch"] == previous for value in services.values()), "old transport batch differs")
            binding = self.cut["supervisor_binding"]()
            request = {"generation": GENERATION, "change_ref": CHANGE, "go": self.order["go"], "batch": batch,
                       "stage_sha256": staged_hash, "old_profiles": current, "issued_at": now,
                       "not_after": cut_end, "ep_containers": self.order["ep_containers"],
                       "direct_ingress_closed": True, "supervisor_sha256": binding["sha256"]}
            production = self.runtime(batch, where, release, request)
            business_open = production.supervisor.admission_open()
            can_restore = ready["common_not_after"] - 600 <= self.order["business_until"]
            if business_open and not can_restore:
                # Give the already-authorized ticket window its natural end.
                return False
            restore = business_open and can_restore
            lifecycle = Lifecycle(production, where, ready, self.order, restore=restore)
            if restore and not lifecycle.close_if_originally_open():
                return False
            with single_operator("native"), single_operator("tls"), self.cut["queue_mutation_lock"](production.lock_proof):
                if production.supervisor.admission_open():
                    require(not restore, "approved intake did not close")
                    return False
                gate = NativeGate(production, cut_end)
                if not restore:
                    if not lifecycle.two_cold(production):
                        return False
                    proof = gate.close(where)
                else:
                    proof = gate.verify()
                if not self.drained(production, where):
                    require(not restore, "closed intake did not drain")
                    return False
                for site, exact in request["ep_containers"].items():
                    production.ep_mount(site, exact)
                # One standing window approval is projected into the bounded cut evidence.
                authorization = where / "cut-window-order.json"
                put_json(authorization, request)
                self.cut["order"](authorization, batch, staged_hash, current, old_end, binding["sha256"])
                production.note("attempt", {"stage_sha256": staged_hash, "authorization": self.order["go"],
                                            "retiring_services": services, "queue_lock": production.lock_proof,
                                            "supervisor": binding, "direct_native_gate": proof})
                fsync_parent(where / "cut-attempt.json")
                production.cut(review, pair, ready["common_not_after"])
            lifecycle.finish(self.cut)
            return True
        except OPERATION_ERRORS:
            if (where / "restore-intent.json").exists() or (where / "cut-attempt.json").exists():
                raise
            # An unproven precondition did not change a live gate. Continue staging without a STOP.
            self.record(where, "cut-deferred.json", {"at": int(time.time()), "reason": "preflight not proven"})
            return False

    def maintain(self):
        if not (self.scope / "resident-controller-started.json").is_file():
            self.record(self.scope, "resident-controller-started.json", self.check_anchor())
        previous = self.order["anchor_batch"]
        next_login = None
        while not END_RUN:
            now = int(time.time())
            try:
                if self.order["mode"] == "resident-continuity-a2-hot":
                    resident_hot.settle_unfinished(self)        # first of all: it can only close and stop
                require(not os.path.lexists(STOP_FILE), "production issuance revoked")
                if self.pending():
                    history = read_json(self.scope / "FAILED.json")
                    self.tell(now, previous, None, None, True)
                    self.fail(history["batch"], history["reason"])
                    return
                if not (ROOT / previous / "activation.json").is_file():
                    self.fail(previous, "anchor activation absent")
                    return
                old_end = active(ROOT / previous, previous, self.order["not_after"])
                due = carry_hooks.trigger(ROOT,self.order,previous,old_end,batch_name)
                early = carry_hooks.early(ROOT, previous, old_end, due)
                expected = batch_name(due)
                where = ROOT / expected
                phase = band(old_end, now, self.order["not_after"], due)
                self.tell(now, previous, old_end, due, False, expected if (where / "stage-ready.json").is_file() else None)
                if (where / "a2-hot-rollback-verified.json").is_file():
                    return
                if (where / "activation.json").is_file():
                    active(where, expected, self.order["not_after"])
                    proof = read_json(where / "stage-ready.json")
                    seal = read_json(where / "activation.json")
                    require(proof["previous_batch"] == previous and proof["authority"] == self.order["go"]
                            and seal["go"] == self.order["go"], "approved activation lineage")
                    if not any((where / filename).is_file()
                               for filename in ("reopen-verified.json", "resident-ready-closed.json", "a2-hot-cut-complete.json")):
                        self.fail(expected, "resident lifecycle completion is missing")
                        return
                    previous = expected
                    continue
                if (where / "stage-attempt.json").exists() and not (where / "stage-ready.json").is_file():
                    if early:               # stopped in the middle of an early signing: another batch is tried later
                        self.unstaged(where, previous, "the controller stopped while it was staging")
                        continue
                    self.fail(previous, "stage attempt incomplete; no replay")
                    return
                if phase == "wait" and not END_RUN and not os.path.lexists(where / "CANCEL-STAGE") and not (where / "stage-ready.json").exists():
                    next_login = stage_probe.early(self.scope, where, due, next_login)
                    if next_login and next_login[2] is not None:
                        self.login = next_login[2]
                if phase == "stage" and not (where / "stage-ready.json").exists():
                    try:
                        if not stage_probe.available(self.scope,where,due,self.order["not_after"],STOP_FILE,
                                                     lambda: END_RUN or self.pending()):
                            self.login = False
                            continue
                        self.login = True
                        stage(where, self.order, previous, due)
                    except OPERATION_ERRORS as error:
                        self.error = type(error).__name__ + ": " + str(error)[:200]
                        # An early attempt that did not work costs nothing: nothing live has been touched before the cut.
                        # A revocation, a cancelled stage and the last attempt end this controller as they always did.
                        if not early or self.pending() or os.path.lexists(STOP_FILE) or os.path.lexists(where / "CANCEL-STAGE"):
                            raise
                        if (where / "stage-attempt.json").exists():
                            self.unstaged(where, previous, self.error)
                        if END_RUN:
                            continue
                        notice(self.scope/("early-renewal-"+expected+".json"),"renewal-attempt-failed",batch=expected,failure=type(error).__name__)
                        time.sleep(10)
                    continue
                if phase == "expired":
                    notice(self.scope/"expired.json","renewal-expired",batch=previous)
                    self.fail(previous,"renewal expired before activation")
                    return
                candidate_cut_time = phase in ("drain", "stage")
                if candidate_cut_time and (where / "stage-ready.json").exists() and renewal_clock.may_cut(now, old_end):
                    result = self.cut_closed(previous, old_end, expected)
                    if result == "rolled-back":
                        return
                    if result:
                        previous = expected
                        continue
                elif phase == "drain" and now >= old_end - 300 and old_end < self.order["not_after"]:
                    self.fail(previous, "next stage unavailable at drain deadline")
                    return
                if phase == "stage" and now < old_end - renewal_clock.LAST:
                    time.sleep(20)          # signed, waiting for a moment without a short job; there are hours left
                wake = next_login[1] if phase == "wait" and next_login and next_login[0] == due and next_login[1] > now else None
                time.sleep(10 if wake is None else max(0, min(10, wake - time.time())))
            except OPERATION_ERRORS as error:
                self.explain(error)
                self.fail(previous, "rotation stopped: " + type(error).__name__ + ": " + str(error)[:300])
                return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preview", "check", "run"))
    parser.add_argument("--policy", type=Path)
    args = parser.parse_args()
    if args.action == "preview":
        print(json.dumps({"generation": GENERATION, "change_ref": CHANGE, "mode": "resident-continuity",
                          "native_ttl_cap": MAX_TTL, "legacy_business_cap": LEGACY_BUSINESS_END, "code_sha256": files(),
                          "lease_rebind_manifest": MANIFEST, "verified_callback_files": sorted(callback_sources())},
                         indent=2))
        return
    require(args.policy is not None and os.getuid() == os.geteuid() == int("@@MAC_OPERATOR_UID@@"),
            "authorized window and physical operator")
    authority = policy(args.policy)
    if int(time.time()) < authority["not_before"]:
        return
    if os.path.lexists(STOP_FILE) and not (args.action == "run" and authority["mode"] == "resident-continuity-a2-hot"
                                           and resident_hot.unfinished(argparse.Namespace(order=authority))):
        return
    if args.action == "check":
        print(json.dumps(Window(authority).check_anchor(), sort_keys=True))
        return
    with single_operator("rotation-window"):
        Window(authority).maintain()


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        main()
    except OPERATION_ERRORS as exc:
        print("@@NAMESPACE_UPPER@@ bounded rotation stopped (" + type(exc).__name__ + ")", file=sys.stderr)
        sys.exit(2)

"""Read-only evidence for the existing production watch's identity lease."""
from hashlib import sha256
import json
import os
import re
import stat

ANCHOR = "b021147"
BATCH = re.compile(r"b(?:[0-9]{6}|[0-9]{10})")
EPOCH = int("@@BATCH_EPOCH@@")
MAX_STEPS = 64
MAX_CUT = 180
LONG_CUT_FIRST = "b462918"
LONG_MAX_CUT = 240
CHANGE = "@@MSG_CHANGE@@"
GEN = "@@GENERATION@@"
SITES = ("mac", "nodeb")
PROFILES = {"@@LOCAL_TEMPLATE@@", "@@REMOTE_TEMPLATE@@"}
MSG = re.compile(r"msg_[0-9a-f]{12}")
HEX = re.compile(r"[a-f0-9]{64}")
LANES = {"C": ("@@POOL_CM@@", 9618), "S": ("@@POOL_SUBMIT@@", 19619), "E": ("@@POOL_NODEB_EP@@", 19620)}
UNITS = {"mac": "@@NAMESPACE@@-prod-mac-broker-v2.service", "nodeb": "@@NAMESPACE@@-prod-nodeb-broker-v1.service"}
SOCKETS = {"mac": "@@GUEST_HOME@@/@@GUEST_BROKER_DOTDIR@@/state/ep-bridge/request.sock",
           "nodeb": "@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb/ep-bridge/request.sock"}
BACKBONE = ("activation", "reopen-verified", "broker-rebind-mac", "broker-rebind-nodeb", "cut-fresh-verification")
RECOVERY_CORE = ("reopen-verified", "broker-rebind-mac", "broker-rebind-nodeb", "cut-window-order", "stage-ready")
RECOVERY_RECEIPTS = (*RECOVERY_CORE, "cut-service-recovery-fresh")
BROKER_RECOVERY_RECEIPTS = (*RECOVERY_CORE, "cut-fresh-verification", "cut-broker-recovery-preflight",
                            "cut-broker-recovery-verified")
CLOSED_GATE_SHA256 = '@@GATE_FIRST_CLOSED_SHA@@'
V4_CLOSED_GATE_SHA256 = '@@GATE_V4_CLOSED_SHA@@'
V4_OPEN_GATE_SHA256 = '@@GATE_V4_OPEN_SHA@@'
CHECKPOINT_CLOSED_GATE_SHA256 = '@@PIN_GATE_CLOSED@@'
CHECKPOINT_OPEN_GATE_SHA256 = '@@PIN_GATE_OPEN@@'
ORIGINAL_OPEN_GATE_SHA256 = '@@GATE_ORIGINAL_OPEN_SHA@@'
FAULT = "production-renewal-"


def need(condition):
    if not condition:
        raise ValueError("production lease evidence")


def digest(data):
    return sha256(data).hexdigest()


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def integer(value):
    return type(value) is int


def policy_digest(document):
    view = {key: value for key, value in document.items() if key != "not_after"}
    if view.get("gate_sha256") in (V4_OPEN_GATE_SHA256, CHECKPOINT_OPEN_GATE_SHA256):
        view["gate_sha256"] = ORIGINAL_OPEN_GATE_SHA256
    return digest(canon(view))


def binding_ok(config):
    if (type(config) is not dict or set(config)-{"recovery", "a2"} != {"anchor_sha256", "policy_sha256", "operator_until"}
            or not all(isinstance(config[k], str) and HEX.fullmatch(config[k]) for k in ("anchor_sha256", "policy_sha256"))
            or not integer(config["operator_until"]) or config["operator_until"] <= EPOCH):
        return False
    if "a2" in config:
        a2 = config["a2"]
        return ("recovery" not in config and type(a2) is dict and set(a2) == {"batch", "assembly_sha256"}
                and all(isinstance(v, str) for v in a2.values()) and bool(BATCH.fullmatch(a2["batch"]))
                and bool(HEX.fullmatch(a2["assembly_sha256"])))
    if "recovery" not in config:
        return True
    recovery = config["recovery"]
    if (type(recovery) is not dict or set(recovery) != {"batch", "previous_batch", "previous_common", "receipts"}
            or not all(isinstance(recovery[k], str) and BATCH.fullmatch(recovery[k]) for k in ("batch", "previous_batch"))
            or not integer(recovery["previous_common"]) or not EPOCH < recovery["previous_common"] < config["operator_until"]+600
            or recovery["batch"] != next_batch(recovery["previous_common"]) or recovery["batch"] == recovery["previous_batch"]):
        return False
    receipts = recovery["receipts"]
    return (type(receipts) is dict and set(receipts) in (set(RECOVERY_RECEIPTS), set(BROKER_RECOVERY_RECEIPTS))
            and all(isinstance(value, str) and HEX.fullmatch(value) for value in receipts.values()))


def recovery_batch(config):
    return config["a2"]["batch"] if "a2" in config else config["recovery"]["batch"] if "recovery" in config else ANCHOR


def anchor_token(config):
    if "a2" in config:
        return digest(canon([config["anchor_sha256"], config["a2"]]))
    if "recovery" not in config:
        return config["anchor_sha256"]
    return digest(canon([config["anchor_sha256"], config["recovery"]]))


def matching(document, batch):
    return type(document) is dict and document.get("generation") == GEN and document.get("batch") == batch


def check_directory(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and not info.st_mode & 0o022)


def evidence(reader, decode, path):
    raw = reader(path, 32768)
    data = decode(raw)
    need(type(data) is dict)
    return data, digest(raw)


def schedd_ok(schedd, b):
    return (schedd["name"] == "submit@submit" and schedd["daemon_start"] == b["schedd_start"]
            and digest(schedd["address"].encode()) == b["schedd_sinful_sha256"])


def checkpoint(batch, common, token):
    return dict(batch=batch, common=common, lease_end=common-60, operator_until=common-600, chain_sha256=token)


def next_batch(common):
    due = common - 1200
    legacy = 400000 + due - EPOCH
    return f"b{legacy:06d}" if legacy <= 999999 else f"b{due:010d}"


def broker_ok(broker, site, ep_id, common):
    return (broker["site"] == site and broker["ep_id"] == ep_id and broker["lease_end"] == common-60
            and broker["unit"] == UNITS[site] and broker["socket"] == SOCKETS[site]
            and all(integer(broker[k]) and broker[k] > 0 for k in ("pid", "old_pid"))
            and broker["pid"] != broker["old_pid"] and integer(broker["observed_at"])
            and all(HEX.fullmatch(broker[k]) for k in ("profile_sha256", "terminal_sha256")))


def fresh_ok(fresh, go, b):
    proof = fresh["result"]
    if (fresh["go"] != go or not integer(fresh["at"]) or proof["queue_count"] != 0
            or set(proof["observed_idle_sites"]) != set(SITES) or not schedd_ok(proof["schedd"], b)
            or set(proof["lanes"]) != set(LANES) or set(proof["permissions"]) != set(SITES)
            or not all(proof["lanes"][lane] == dict(target=ip, port=port, tcp_exit=0)
                       for lane, (ip, port) in LANES.items())):
        return False
    return all(set(permissions) == {"READ", "ADVERTISE_STARTD"}
               and all(probe["exit"] == 0 and HEX.fullmatch(probe["sha256"]) for probe in permissions.values())
               for permissions in proof["permissions"].values())


def cut_limit(batch):
    need(isinstance(batch, str) and BATCH.fullmatch(batch))
    return LONG_MAX_CUT if int(batch[1:]) >= int(LONG_CUT_FIRST[1:]) else MAX_CUT


def baseline(root, b, t, end, reader, decode, supervisor=None):
    config = b["renewal"]
    batch = recovery_batch(config)
    directory = root / batch
    check_directory(root)
    check_directory(directory)
    anchor, token = evidence(reader, decode, directory / "activation.json")
    need(token == config["anchor_sha256"] and matching(anchor, batch) and anchor["change_ref"] == CHANGE)
    common = anchor["common_not_after"]
    need(integer(common) and common < end and anchor["transport_stop"] == common-60
         and anchor["renew_at"] == common-1200 and config["operator_until"] == common-600
         and all(site["lease_end"] == common-60 for site in b["sites"].values()))
    if "a2" in config:
        return a2_baseline(b, batch, anchor, token, supervisor, reader, decode)
    recovery = config.get("recovery")
    if recovery is None:
        return checkpoint(batch, common, token)

    # An expressly rebound anchor consumes the late recovery records at their original times.
    receipts = {}
    for name in recovery["receipts"]:
        document, actual = evidence(reader, decode, directory / (name + ".json"))
        need(actual == recovery["receipts"][name] and matching(document, batch))
        receipts[name] = document
    order = receipts["cut-window-order"]
    stage = receipts["stage-ready"]
    reopen = receipts["reopen-verified"]
    go, activated, reopened = anchor["go"], anchor["activated_at"], reopen["observed_at"]
    old_common = recovery["previous_common"]
    ids = {site: b["sites"][site]["ep_id"] for site in SITES}
    need(isinstance(go, str) and MSG.fullmatch(go)
         and anchor["admission"] == "closed-awaiting-supervisor-readback-and-authorization"
         and order["change_ref"] == CHANGE and order["go"] == go and order["ep_containers"] == ids
         and order["stage_sha256"] == recovery["receipts"]["stage-ready"] and order["direct_ingress_closed"] is True
         and stage["change_ref"] == CHANGE and stage["authority"] == go and stage["active"] is False
         and stage["previous_batch"] == recovery["previous_batch"] and stage["common_not_after"] == common
         and all(integer(v) for v in (stage["reviewed_at"], order["issued_at"], order["not_after"], activated, reopened))
         and old_common-1200 <= stage["reviewed_at"] <= order["issued_at"] < order["not_after"]
         and order["not_after"]-order["issued_at"] <= cut_limit(batch) and order["not_after"] <= old_common-45
         and order["issued_at"] <= activated <= reopened <= min(t, common-600)
         and order["not_after"] < reopened and old_common < common <= stage["reviewed_at"]+3600
         and reopen["broker_and_supervisor_lease"] == common-60 and reopen["policy_not_after"] == common-600
         and set(reopen["profiles"]) == PROFILES and integer(reopen["supervisor_pid"]) and reopen["supervisor_pid"] > 0)
    if "cut-service-recovery-fresh" in receipts:
        fresh = receipts["cut-service-recovery-fresh"]
        need(order["not_after"] < activated and fresh_ok(fresh, go, b) and activated <= fresh["at"] <= reopened)
        rebind_after = fresh["at"]
    else:
        initial = receipts["cut-fresh-verification"]
        preflight = receipts["cut-broker-recovery-preflight"]
        verified = receipts["cut-broker-recovery-verified"]
        proof = preflight["result"]
        gate = proof["closed_gate"]
        recovery_until = proof["recovery_until"]
        need(fresh_ok(initial, go, b) and order["issued_at"] <= initial["at"] <= activated <= order["not_after"]
             and preflight["go"] == verified["go"] == go and integer(preflight["at"])
             and order["not_after"] < preflight["at"] <= reopened
             and verified["at"] == reopened and verified["result"] == reopen
             and integer(recovery_until) and reopened <= recovery_until <= common-600
             and fresh_ok(dict(go=go, at=preflight["at"], result=proof["fresh"]), go, b)
             and gate["schema"] == "@@NAMESPACE@@.production-native-gate/1" and gate["resident_submit"] == b["submit_id"]
             and gate["admission_open"] is False and gate["gate_sha256"] in (CLOSED_GATE_SHA256, V4_CLOSED_GATE_SHA256, CHECKPOINT_CLOSED_GATE_SHA256)
             and HEX.fullmatch(gate["daemon_output_sha256"]) and integer(gate["observed_at"])
             and order["not_after"] < gate["observed_at"] <= preflight["at"]
             and set(proof["route_health"]) == set(SITES))
        for site in SITES:
            route = proof["route_health"][site]
            need(matching(route, batch) and route["site"] == site and integer(route["observed_at"])
                 and order["not_after"] < route["observed_at"] <= preflight["at"]
                 and set(route["roles"]) == {"gateway", "tls"}
                 and all(role["deadline"] == common-60 and role["service"]["state"] == "active"
                         and role["service"]["loaded"] is True and integer(role["service"]["pid"])
                         and role["service"]["pid"] > 0 and HEX.fullmatch(role["sha256"])
                         for role in route["roles"].values()))
        rebind_after = preflight["at"]
    for site in SITES:
        broker = receipts["broker-rebind-" + site]
        need(broker_ok(broker, site, ids[site], common)
             and rebind_after <= broker["observed_at"] <= reopened)
    return checkpoint(batch, common, anchor_token(config))


HOT_CUT = 210
HOT_PROOFS = ("a2-hot-attempt", "a2-before-rotate", "a2-native-authentication", "a2-after-rotate",
              "a2-hot-cut-complete", "activation")


def hot_step(directory, batch, old, common, stage_hash, go, ids, t, read):
    """One overlap rotation of the A2 controller. The A2 job keeps running; both short gates close briefly."""
    present = {name: read(directory / (name + ".json")) for name in HOT_PROOFS
               if os.path.lexists(directory / (name + ".json"))}
    attempt = present["a2-hot-attempt"][0]
    started = attempt["at"]
    deadline = min(started+HOT_CUT, old["common"]-45)
    need(set(attempt) == {"generation", "batch", "go", "at", "stage_sha256"} and matching(attempt, batch)
         and attempt["go"] == go and attempt["stage_sha256"] == stage_hash and integer(started)
         and old["common"]-1200 <= started <= min(t, old["common"]-45))
    before = present.get("a2-before-rotate", ({},))[0]
    closed = bool(before)
    need(not closed or before["generation"] == GEN and before["rotation"] == batch and before["long_matcher_closed"] is True)
    recovered = directory / "a2-hot-rollback-verified.json"
    if os.path.lexists(recovered):
        last, _ = read(recovered)
        need(matching(last, batch) and last["go"] == go and last["previous"] == old["batch"]
             and last["previous_common_not_after"] == old["common"] and integer(last["at"])
             and started <= last["at"] <= min(t, old["common"]-60)
             and set(last["sites"]) == set(SITES)
             and all(last["sites"][site]["loaded"]["active"] == old["batch"]
                     and batch not in last["sites"][site]["loaded"]["accepted"] for site in SITES))
        return None, {"batch":batch,"deadline":last["at"],"rolled_back":True,"closure_verified":False}
    if not {"a2-hot-cut-complete", "activation"} <= set(present):
        return None, dict(batch=batch, lease_end=common-60, operator_until=common-600, started=started,
                          deadline=deadline, closure_verified=closed, hot=True)
    need(closed and set(present) == set(HOT_PROOFS))
    after, done, active = (present[name][0] for name in ("a2-after-rotate", "a2-hot-cut-complete", "activation"))
    need(after["generation"] == GEN and after["rotation"] == batch and after["same_processes"] is True
         and after["long_matcher_closed"] is True
         and matching(done, batch) and done["go"] == go and done["at"] == started and type(done["short_prior_open"]) is bool
         and set(done["sites"]) == set(SITES)
         and all(done["sites"][site]["loaded"]["active"] == batch for site in SITES)
         and matching(active, batch) and active["change_ref"] == CHANGE and active["go"] == go and active["hot"] is True
         and active["common_not_after"] == common and active["transport_stop"] == common-60
         and active["renew_at"] == common-1200 and integer(active["activated_at"])
         and started <= active["activated_at"] <= min(deadline, t))
    rights = present["a2-native-authentication"][0]
    need(set(rights) == set(SITES) and all(
        set(rights[site]) == {"READ", "ADVERTISE_STARTD"} and all(HEX.fullmatch(v) for v in rights[site].values())
        for site in SITES))
    proofs = [present[name][1] for name in HOT_PROOFS]
    path = directory / "a2-short-lease-ready.json"
    if os.path.lexists(path):
        lease, token = read(path)
        need(done["short_prior_open"] and lease["generation"] == GEN and lease["batch"] == batch
             and lease["previous"] == old["batch"] and lease["common_not_after"] == common
             and set(lease["brokers"]) == set(SITES)
             and all(row["site"] == site and row["ep_id"] == ids[site] and row["effective_until"] == common-600
                     and started <= row["observed_at"] <= active["activated_at"]
                     for site, row in lease["brokers"].items()))
        end, until = common-600, common-600
        proofs.append(token)
    else:                       # short intake was not reopened, so its previous deadline is unchanged
        end, until = common-60, old["operator_until"]
    return dict(batch=batch, common=common, lease_end=end, operator_until=until,
                chain_sha256=digest(canon([old["chain_sha256"], stage_hash, *proofs]))), None


def a2_baseline(b, batch, anchor, token, supervisor, reader, decode):
    """The cold cut keeps the live identity batch but replaces the NODEB EP; both facts are bound here."""
    config = b["renewal"]["a2"]
    ready, actual = evidence(reader, decode, supervisor / "a2/assembly-ready.json")
    nodeb = b["sites"]["nodeb"]
    need(actual == config["assembly_sha256"] and ready["generation"] == GEN and ready["nodeb_ep"] == nodeb["ep_id"]
         and ready["nodeb_daemon_start"] == nodeb["daemon_start"]
         and digest(ready["nodeb_startd_address"].encode()) == nodeb["sinful_sha256"])
    return checkpoint(batch, anchor["common_not_after"], anchor_token(b["renewal"]))


def lineage(root, b, t, end, reader, decode, supervisor=None):
    read = lambda path: evidence(reader, decode, path)
    config = b["renewal"]
    chain = [baseline(root, b, t, end, reader, decode, supervisor)]
    ids = {site: b["sites"][site]["ep_id"] for site in SITES}
    for _ in range(MAX_STEPS):
        old = chain[-1]
        batch = next_batch(old["common"])
        directory = root / batch
        if not os.path.lexists(directory):
            return chain, None
        check_directory(directory)
        rolled_back = directory / "rollback-verified.json"
        if os.path.lexists(rolled_back):
            report, _ = read(rolled_back)
            need(report["generation"] == GEN and report["batch"] == batch
                 and report["previous"] == old["batch"] and report["previous_common_not_after"] == old["common"]
                 and report["go"] == read(directory / "cut-recovery-order.json")[0]["go"]
                 and integer(report["at"]) and old["common"]-1200 <= report["at"] <= t)
            return chain, {"batch": batch, "deadline": report["at"], "rolled_back": True,
                           "closure_verified": False}
        intent_path = directory / "restore-intent.json"
        order_path = directory / "cut-window-order.json"
        files = {name: read(directory / (name + ".json")) for name in BACKBONE
                 if os.path.lexists(directory / (name + ".json"))}
        has_intent = os.path.lexists(intent_path)
        if "a2" in config and os.path.lexists(directory / "a2-hot-attempt.json"):
            need(not has_intent and not os.path.lexists(order_path))
            stage, stage_hash = read(directory / "stage-ready.json")
            common, go, reviewed = stage["common_not_after"], stage["authority"], stage["reviewed_at"]
            need(matching(stage, batch) and stage["change_ref"] == CHANGE
                 and stage["previous_batch"] == old["batch"] and stage["active"] is False
                 and isinstance(go, str) and MSG.fullmatch(go) and integer(common) and integer(reviewed)
                 and old["common"]-1200 <= reviewed <= t and old["common"] < common <= min(end, reviewed+3600))
            step, waiting = hot_step(directory, batch, old, common, stage_hash, go, ids, t, read)
            if step is None:
                return chain, waiting
            chain.append(step)
            continue
        if not has_intent:
            need(not files and not os.path.lexists(order_path))
            return chain, None
        stage, stage_hash = read(directory / "stage-ready.json")
        intent, intent_hash = read(intent_path)
        common, started, reviewed = stage["common_not_after"], intent["at"], stage["reviewed_at"]
        go = stage["authority"]
        need(matching(stage, batch) and stage["change_ref"] == CHANGE and stage["previous_batch"] == old["batch"]
             and stage["active"] is False and isinstance(go, str) and MSG.fullmatch(go)
             and all(integer(i) for i in (common, started, reviewed))
             and old["common"]-1200 <= reviewed <= started <= min(t, old["common"]-45)
             and old["common"] < common <= min(end, reviewed+3600)
             and intent["generation"] == GEN and intent["previously_open"] is True
             and intent["requested_not_after"] == common-600
             and set(intent["profiles"]) == PROFILES and isinstance(intent["live_policy_sha256"], str)
             and HEX.fullmatch(intent["live_policy_sha256"]))
        limit = cut_limit(batch)
        latest = min(started+limit, old["common"]-45, end-180)
        order_hash = None
        if os.path.lexists(order_path):
            order, order_hash = read(order_path)
            issued, expires = order["issued_at"], order["not_after"]
            need(matching(order, batch) and order["change_ref"] == CHANGE and order["go"] == go
                 and order["stage_sha256"] == stage_hash and order["ep_containers"] == ids
                 and order["direct_ingress_closed"] is True and integer(issued) and integer(expires)
                 and old["common"]-1200 <= issued <= started <= t
                 and started < expires <= min(issued+limit, latest))
            latest = expires
        need(all(matching(doc, batch) for doc, _ in files.values()))
        archive = directory / "submission-maintenance"
        if os.path.lexists(archive):
            check_directory(archive)
        closure_ok = False
        if os.path.lexists(archive / "closure.json"):
            closure, _ = read(archive / "closure.json")
            prior_open, _ = read(archive / "OPEN-before.json")
            need(prior_open == {"generation": GEN, "not_after": old["operator_until"]}
                 and closure["queue_empty"] is True and integer(closure["utc"])
                 and started <= closure["utc"] <= min(latest, t)
                 and closure["sha256"] in (CLOSED_GATE_SHA256, V4_CLOSED_GATE_SHA256, CHECKPOINT_CLOSED_GATE_SHA256))
            closure_ok = True
        if "activation" in files:
            active = files["activation"][0]
            need(active["change_ref"] == CHANGE and active["go"] == go and active["common_not_after"] == common
                 and active["transport_stop"] == common-60 and active["renew_at"] == common-1200
                 and active["admission"] == "closed-awaiting-supervisor-readback-and-authorization"
                 and integer(active["activated_at"]) and started <= active["activated_at"] <= min(latest, t))
        for site in SITES:
            key = "broker-rebind-" + site
            if key not in files:
                continue
            broker = files[key][0]
            need(broker_ok(broker, site, ids[site], common)
                 and started <= broker["observed_at"] <= min(latest, t))
        if "cut-fresh-verification" in files:
            fresh = files["cut-fresh-verification"][0]
            need(fresh_ok(fresh, go, b) and started <= fresh["at"] <= min(latest, t))
        if "reopen-verified" in files:
            reopen = files["reopen-verified"][0]
            old_policy, old_policy_hash = read(archive / "live-policy-before.json")
            need(len(files) == len(BACKBONE) and order_hash is not None and closure_ok
                 and old_policy_hash == intent["live_policy_sha256"] and old_policy["not_after"] == old["operator_until"]
                 and policy_digest(old_policy) == config["policy_sha256"]
                 and reopen["broker_and_supervisor_lease"] == common-60 and reopen["policy_not_after"] == common-600
                 and set(reopen["profiles"]) == PROFILES and integer(reopen["supervisor_pid"]) and reopen["supervisor_pid"] > 0
                 and integer(reopen["observed_at"]) and reopen["observed_at"] <= min(latest, t)
                 and fresh["at"] <= active["activated_at"]
                 and all(active["activated_at"] <= files["broker-rebind-" + site][0]["observed_at"] <= reopen["observed_at"]
                         for site in SITES))
            token = digest(canon([old["chain_sha256"], stage_hash, intent_hash, order_hash]
                                 + [files[name][1] for name in BACKBONE]))
            chain.append(checkpoint(batch, common, token))
        else:
            return chain, dict(batch=batch, lease_end=common-60, operator_until=common-600,
                               started=started, deadline=latest, closure_verified=closure_ok)
    raise ValueError("bounded production lease chain exceeded")


def live_documents(b, supervisor, policy_path, t, reader, decode):
    need(supervisor.name == b["supervisor"])
    check_directory(supervisor)
    plan, _ = evidence(reader, decode, supervisor / "plan.json")
    policy, _ = evidence(reader, decode, policy_path)
    need(plan["generation"] == policy["generation"] == GEN
         and plan["cm_container_id"] == policy["cm_id"] == b["cm_id"]
         and plan["submit_container_id"] == policy["submit_id"] == b["submit_id"]
         and plan["schedd_start"] == b["schedd_start"] and plan["schedd_subject"] == b["schedd_subject"]
         and digest(plan["schedd_address"].encode()) == b["schedd_sinful_sha256"]
         and policy_digest(policy) == b["renewal"]["policy_sha256"] and integer(policy["not_after"])
         and set(plan["sites"]) == set(SITES))
    for site, expected in b["sites"].items():
        item = plan["sites"][site]
        need(item["daemon_start"] == expected["daemon_start"] and item["enabled"] is expected["enabled"]
             and item["route_verified"] is expected["route_verified"]
             and digest(item["address"].encode()) == expected["sinful_sha256"] and integer(item["lease_end"]))
    active = None
    try:
        active, _ = evidence(reader, decode, supervisor / "active-readback.json")
    except (OSError, ValueError):
        pass
    if active is not None:
        need(active["schema"] == "@@NAMESPACE@@.production-active/1" and active["generation"] == GEN
             and integer(active["observed_at"]) and active["observed_at"] <= t+5)
    return plan, policy, active


def native_roles(s, b):
    native = s.get("native") or {}
    schedd = native.get("schedd") or {}
    ads = native.get("ads") or {}
    need(native.get("cm") is True and native.get("submit") is True
         and schedd.get("bound") is True and schedd.get("subject_ok") is True and schedd.get("count") == 1
         and integer(schedd.get("age_s")) and -5 <= schedd["age_s"] <= 180
         and ads.get("unknown_production_ads") == 0 and set(ads.get("sites", {})) == set(SITES))
    reserved = ads.get("long") or {}
    need(all(reserved.get(k) is True for k in ("identity_ok", "fresh", "quota_ok")) and reserved.get("duplicate") is False)
    for site, configured in b["sites"].items():
        slot = ads["sites"][site]
        host = (s.get("host_" + site) or {}).get("roles") or {}
        ep = host.get("ep") or {}
        need(slot.get("identity_ok") is True and slot.get("fresh") is True and slot.get("quota_ok") is True
             and slot.get("duplicate") is False and slot["started"] == configured["daemon_start"]
             and ep.get("bound") is True and ep.get("state") == "running" and not host.get("extra_eps"))
    return ads["sites"]


def two_idle(s, sites):
    queue = s["native"].get("queue") or {}
    return queue.get("total") == 0 and all(
        (slot["state"], slot["activity"], slot["stage"], slot["admission_ok"]) == ("Unclaimed", "Idle", "closed", True)
        for slot in sites.values())


def hot_quiet(s, sites):
    """An overlap cut may keep Held jobs and the one trusted A2 job, but no short job and no open gate."""
    queue, reserved = s["native"].get("queue") or {}, s["native"]["ads"]["long"]
    return (integer(queue.get("total")) and not any(queue[k] for k in (
                "outside", "duplicate", "wrong_contract", "wrong_host", "multiple_starts", "unexpected_held"))
            and not any(queue["busy"].values()) and queue["counts"]["idle"] == 0
            and (reserved["stage"], reserved["admission_ok"]) == ("closed", True)
            and all((slot["state"], slot["activity"], slot["stage"], slot["admission_ok"])
                    == ("Unclaimed", "Idle", "closed", True) for slot in sites.values()))


def prove_live(s, b, claimed, active):
    try:
        native_roles(s, b)
        need(active and s["native"].get("submit_gate") is True
             and s["native"].get("submit_gate_config") is True
             and (s["control"]["stop"], s["control"]["transport_stop"]) == (False, False)
             and s["control"]["operator_until"] == claimed["operator_until"]
             and s["at"] < claimed["operator_until"] and -5 <= s["at"]-active["observed_at"] <= b["ad_ttl_s"]
             and active["phase"] in ("ready", "idle", "held", "running", "settling")
             and schedd_ok(active["schedd"], b) and set(active["sites"]) == set(SITES))
        for site, configured in b["sites"].items():
            row = active["sites"][site]
            need(row["site"] == site and row["enabled"] is True and row["route_verified"] is True
                 and row["daemon_start"] == configured["daemon_start"] and digest(row["address"].encode()) == configured["sinful_sha256"]
                 and row["lease_end"] == claimed["lease_end"] and integer(row["last_heard"])
                 and -5 <= s["at"]-row["last_heard"] <= b["ad_ttl_s"])
        return True
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def observe(root, supervisor, policy_path, b, sample, previous, end, reader, decode):
    """Only the returned verified checkpoint can extend the watch's effective lease."""
    config, t = b["renewal"], sample["at"]
    flags = set()
    verified = None
    base = checkpoint(recovery_batch(config), config["operator_until"]+600, anchor_token(config))
    current = base
    prior_known = False
    pending = None
    status = "steady"
    try:
        chain, pending = lineage(root, b, t, end, reader, decode, supervisor)
        if previous is not None:
            need(previous in chain)
            current = previous
            prior_known = True
        tip = chain[-1]
        plan, policy, active = live_documents(b, supervisor, policy_path, t, reader, decode)
        control = sample.get("control") or {}
        gate = (sample.get("native") or {}).get("submit_gate")
        lease_values = {item["lease_end"] for item in plan["sites"].values()}
        opened_until = control.get("operator_until")
        policy_end = policy["not_after"]
        steady = lease_values == {tip["lease_end"]} and policy_end == tip["operator_until"]
        if pending and pending.get("rolled_back"):
            flags.add(FAULT + "previous-batch-restored")
        elif pending and t > pending["deadline"]:
            flags.add(FAULT + "cut-overdue")
        within_cut = (pending and pending["closure_verified"] and pending["started"] <= t <= pending["deadline"]
                      and t < tip["lease_end"] and not os.path.lexists(root / "REVOKED.json")
                      and not os.path.lexists(root / pending["batch"] / "CANCEL-STAGE"))
        within_values = within_cut and lease_values <= {tip["lease_end"], pending["lease_end"]} and policy_end in (
            tip["operator_until"], pending["operator_until"]) and opened_until in (None, tip["operator_until"], pending["operator_until"])
        planned = False
        if within_values and gate is False and sample["native"].get("submit_gate_config") is False:
            try:
                planned = (hot_quiet if pending.get("hot") else two_idle)(sample, native_roles(sample, b))
            except (AttributeError, KeyError, TypeError, ValueError):
                pass
        if planned:
            status = "planned-hot-cut" if pending.get("hot") else "planned-empty-cut"
        elif not steady or gate is True and opened_until != tip["operator_until"]:
            flags.add(FAULT + "live-lease-mismatch")
        elif tip != current:
            if prove_live(sample, b, tip, active):
                verified = tip
                status = "verified-rollover"
            else:
                flags.add(FAULT + "live-proof-missing")
        if gate is False and not planned and t < current["operator_until"]:
            flags.add(FAULT + "intake-closed")
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        flags.add(FAULT + "evidence-invalid")
    effective = verified or current
    if t >= effective["lease_end"] and t < end:
        flags.add(FAULT + "lease-expired")
    return dict(status=status, effective=effective, verified=verified, pending=pending,
                retained=current if prior_known else None, flags=sorted(flags))

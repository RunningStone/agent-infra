"""Shared Mac, schedd, NODEB and EP definitions for the declared @@DEFAULT_TEAM@@ lane."""
import hashlib
import json
from pathlib import PurePosixPath
import re

GEN = "@@GENERATION@@"
PROFILE = "eval-nodeb-declared-v1"
SLOT = "slot1@@@REMOTE_MACHINE@@"
MARKER = (PROFILE + "\n").encode("ascii")
MIB = 2**20
GIB = 2**30
MIN_MEMORY = 40 * GIB
MAX_RUNTIME = 1800
MAX_DISK_MIB = 16384
START_GRACE = 45
STOP_GRACE = 10
RETURN_GRACE = 105
HOUSEKEEP_DISK = 32 * MIB
HOUSEKEEP_MEMORY = 128 * MIB
RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}")
KEY = re.compile(r"[#A-Za-z0-9][A-Za-z0-9_.:/#-]{0,127}")
SHA = re.compile(r"[0-9a-f]{64}")
REF = re.compile(r"(?:msg_[0-9a-f]{12}|e[0-9]{3,12})")
GLOBAL = re.compile(r"submit@submit#([1-9][0-9]*)\.0#[1-9][0-9]*")
PERSON = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{1,79}")
PATH_PART = re.compile(r"[A-Za-z0-9_.+-]{1,100}")
RESOURCES = ("cpus", "memory_mib", "disk_mib", "seconds")
SUBMIT_RULE = "SUBMIT_REQUIREMENT_ProductionRetry"
NATIVE_FIELDS = {
    "CIWorkload": PROFILE, "@@NAMESPACE_UPPER@@Generation": GEN, "JobUniverse": 5,
    "Owner": "submituser", "User": "submituser@compute.internal",
    "Cmd": "/usr/bin/false", "RequestCpus": 1, "RequestMemory": 256,
    "RequestDisk": 32768, "RequestGpus": 0,
}
DECLARED_FIELDS = dict(zip(RESOURCES, ("@@NAMESPACE_UPPER@@EvalCpus", "@@NAMESPACE_UPPER@@EvalMemoryMiB",
                                     "@@NAMESPACE_UPPER@@EvalDiskMiB", "@@NAMESPACE_UPPER@@EvalSeconds")))
CFD_LEGACY = "@@LEGACY_WORKFLOW@@"
CFD_SIMPLIFY = "@@SIMPLIFY_WORKFLOW@@"
SHORT_SOLVER = "batchsolver-short"
WORKFLOWS = {CFD_LEGACY: "@@SOLVER_PACK_NAME@@", CFD_SIMPLIFY: "@@SOLVER_PACK_NAME@@",
             SHORT_SOLVER: "@@SOLVER_SHORT_ENV@@"}


def reject(condition, message):
    if not condition:
        raise ValueError(message)


def bounded(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def exact(obj, keys, label):
    reject(type(obj) is dict and set(obj) == set(keys), label)


def shaped(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        reject(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=_pairs,
                      parse_constant=lambda _: reject(False, "nonfinite JSON"))


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
            + "\n").encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def relative(value):
    reject(type(value) is str and len(value) <= 300, "relative path")
    path = PurePosixPath(value)
    reject(path.as_posix() == value and not path.is_absolute() and 1 <= len(path.parts) <= 12
           and all(part not in (".", "..") and shaped(part, PATH_PART) for part in path.parts), "relative path")
    return path


def limits(value):
    exact(value, RESOURCES, "resource fields")
    for field, low, high in (("cpus", 1, 4), ("memory_mib", 256, 40960),
                             ("disk_mib", 96, MAX_DISK_MIB), ("seconds", 1, MAX_RUNTIME)):
        reject(bounded(value[field], low, high), field + " outside short-profile range")
    return value


def retention(value):
    reject(type(value) is dict and value.get("policy") in ("protect", "on_pressure", "after_days", "disposable"),
           "retention policy")
    if value["policy"] == "after_days":
        exact(value, ("policy", "days", "starts_at"), "retention term")
        reject(bounded(value["days"], 1, 3650)
               and value["starts_at"] in ("terminal-and-last-write", "business-accepted"), "retention term")
    else:
        exact(value, ("policy",), "retention policy")


def request(value):
    exact(value, ("schema", "team", "requester", "key", "run", "workflow", "environment",
                  "limits", "input_sha256", "output_dir", "retention", "parameters"), "request fields")
    reject(value["schema"] == "@@NAMESPACE@@.eval-order/1" and value["team"] == "@@DEFAULT_TEAM@@", "@@DEFAULT_TEAM@@ order only")
    reject(shaped(value["requester"], PERSON) and shaped(value["key"], KEY)
           and shaped(value["run"], RUN) and shaped(value["input_sha256"], SHA), "order identity")
    relative(value["output_dir"])
    retention(value["retention"])
    demand = limits(value["limits"])
    workflow = value["workflow"]
    reject(shaped(workflow, re.compile(r"[a-z][a-z0-9-]{2,40}"))
           and shaped(value["environment"], re.compile(r"[a-z][a-z0-9-]{2,64}"))
           and (workflow not in WORKFLOWS or value["environment"] == WORKFLOWS[workflow]),
           "workflow environment")
    p = value["parameters"]
    if workflow in (CFD_LEGACY, CFD_SIMPLIFY):
        exact(p, ("case", "input_table"), "@@EXTERNAL_WORKLOAD@@ workflow parameters")
        reject(shaped(p["case"], re.compile(r"0[1-9]|10")) and demand["cpus"] == 1, "@@EXTERNAL_WORKLOAD@@ case or CPU")
        kind = "legacy" if workflow == CFD_LEGACY else "simplify"
        reject(shaped(value["key"], re.compile(r"@@LEGACY_BATCH_PREFIX@@[2-6]-" + kind + "-" + p["case"])), "original @@EXTERNAL_WORKLOAD@@ key")
        table = relative(p["input_table"])
        reject(len(table.parts) == 2 and table.parts[0] == "inputs" and table.suffix == ".json", "@@EXTERNAL_WORKLOAD@@ input table")
    elif workflow == SHORT_SOLVER:
        exact(p, ("preset",), "BatchSolver workflow parameters")
        reject(value["key"] in ("new-dual-fin-short", "@@CALIBRATION_SHORT_KEY@@")
               and p["preset"] == value["key"], "BatchSolver short preset")
    else:
        reject(type(p) is dict and len(encode(p)) <= 4096, "extension workflow parameters")
    return value


def approval(value, order, order_hash, identities):
    names = ("schema", "team", "requester", "authenticated_as", "request_ref", "business_ref", "key", "run",
             "order_sha256", "not_before", "not_after", "priority")
    exact(value, names, "approval fields")
    reject(value["schema"] == "@@NAMESPACE@@.eval-approval/1" and value["team"] == order["team"]
           and value["requester"] == value["authenticated_as"] == order["requester"]
           and value["requester"] in identities and value["key"] == order["key"] and value["run"] == order["run"]
           and value["order_sha256"] == order_hash and shaped(value["request_ref"], REF)
           and shaped(value["business_ref"], REF), "approved named @@DEFAULT_TEAM@@ request required")
    reject(bounded(value["not_before"], 1, 2**40) and bounded(value["not_after"], 1, 2**40)
           and 0 < value["not_after"] - value["not_before"] <= 86400
           and bounded(value["priority"], -100, 100), "approval window or priority")
    return value


def manifest(value, maximum_bytes):
    exact(value, ("schema", "files"), "staged input manifest")
    files = value["files"]
    reject(value["schema"] == "@@NAMESPACE@@.eval-input/1" and type(files) is list
           and 1 <= len(files) <= 4096, "staged inputs")
    names = set()
    total = 0
    for item in files:
        exact(item, ("path", "bytes", "sha256"), "input entry")
        name = relative(item["path"]).as_posix()
        reject(name not in names and bounded(item["bytes"], 0, maximum_bytes)
               and shaped(item["sha256"], SHA), "input path, size or checksum")
        names.add(name)
        total += item["bytes"]
    reject(total <= maximum_bytes, "too many input bytes")
    return names


def pins(order, scope_hash, a):
    return dict(run=order["run"], key=order["key"], contract=scope_hash,
                priority=a["priority"], limits=order["limits"])


def validated_pins(value):
    exact(value, ("run", "key", "contract", "priority", "limits"), "native scope fields")
    reject(shaped(value["run"], RUN) and shaped(value["key"], KEY) and shaped(value["contract"], SHA)
           and bounded(value["priority"], -100, 100), "native scope")
    limits(value["limits"])
    return value


def native_ad(scope):
    return {**NATIVE_FIELDS, "CIRunId": scope["run"], "@@NAMESPACE_UPPER@@BusinessKey": scope["key"],
            "@@NAMESPACE_UPPER@@ContractSHA256": scope["contract"], "JobPrio": scope["priority"],
            "AllowedExecuteDuration": scope["limits"]["seconds"] + START_GRACE + STOP_GRACE + RETURN_GRACE,
            **{attr: scope["limits"][name] for name, attr in DECLARED_FIELDS.items()}}


def matches(data, expected):
    return all(type(data.get(name)) is type(value) and data[name] == value for name, value in expected.items())


def row_matches(row, scope):
    return matches(row, {k.lower(): v for k, v in native_ad(scope).items()} | {"procid": 0})


def wall(order):
    return order["limits"]["seconds"] + START_GRACE + STOP_GRACE + RETURN_GRACE


def clearance(order, approval_record, now, renewal, a2_freeze):
    deadline = min(approval_record["not_after"], renewal, a2_freeze)
    reject(approval_record["not_before"] <= now and now + wall(order) < deadline,
           "waiting for an approved full interval before A2 or rotation")
    return deadline


def shortfalls(demand, facts, booked):
    new_memory = demand["memory_mib"] * MIB + HOUSEKEEP_MEMORY
    memory_after = facts["memory_available"] - new_memory - booked["unrealized_memory"]
    projected_root = facts["root_used"] + booked["unrealized_root"] + demand["disk_mib"] * MIB + HOUSEKEEP_DISK
    projected_data = facts["data_available"] - booked["unrealized_data"]
    gaps = []
    if memory_after < MIN_MEMORY:
        gaps.append("memory-floor-40GiB")
    if facts["swap_free"] <= 0:
        gaps.append("host-swap-exhausted")
    if 4 * projected_root >= 3 * (facts["root_used"] + facts["root_available"]):
        gaps.append("root-disk-75-percent")
    if facts["root_available"] - booked["unrealized_root"] - demand["disk_mib"] * MIB - HOUSEKEEP_DISK < 20 * GIB:
        gaps.append("root-free-20GiB")
    if projected_data < 4 * GIB:
        gaps.append("data-free-4GiB")
    if len(facts["idle_cores"]) < demand["cpus"] + booked["unrealized_cores"]:
        gaps.append("idle-physical-cores")
    if max(facts["root_io_pct"], facts["data_io_pct"]) >= booked["io_ceiling_pct"]:
        gaps.append("shared-io")
    return gaps, memory_after

"""Canonical v1 messages and r2 contract binding. No ambient authority."""
import hashlib
import json
import re
from pathlib import Path

from lf_fixed_cores import ALLOCATABLE as NODEB_ALLOCATABLE, CORES as NODEB_CORES, POOL as NODEB_POOL, allowed as nodeb_cores, threads as nodeb_threads

GEN = "@@GENERATION@@"
SLOTS = {"nodeb": "slot3@@@REMOTE_MACHINE@@"}
SHORT = "slot1@@@REMOTE_MACHINE@@"
LONG = "slot2@@@REMOTE_MACHINE@@"
SHA = re.compile("[0-9a-f]{64}")
ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
RUN = re.compile("[A-Za-z0-9][A-Za-z0-9_-]{7,79}")
GID = re.compile(r"submit@submit#([1-9][0-9]*)\.0#[1-9][0-9]*")
MIB = 1 << 20
GIB = 1 << 30

# The static slot advertises hardware threads. The joint ledger reserves physical cores.
# Which cores a seat may take is written in lf_fixed_cores only.
NODEB_SLOT = (8,16384)
NODEB_DISK = 30720
NODEB_TIERS = {2:(len(NODEB_CORES), NODEB_SLOT[1])}
NODEB_OPEN = frozenset(NODEB_TIERS)


def nodeb_limits(tier=2):
    need(type(tier) is int and tier in NODEB_OPEN, "unopened development tier")
    cpu,memory=NODEB_TIERS[tier]
    return dict(cpus=cpu,memory_mib=memory,disk_mib=NODEB_DISK,gpus=0,wall_s=18000)


class Refused(ValueError):
    """A definite mismatch. Never handled as a transient read error."""


class Wait(RuntimeError):
    """Admission unavailable, no permission to skip a check."""


def need(test, why):
    if not test:
        raise Refused(why)


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "duplicate member")
    return result


def invalid(value):
    raise Refused("invalid number")


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid, parse_float=invalid)


def encode(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("ascii")


def digest(value):
    return hashlib.sha256(value if isinstance(value, bytes) else encode(value)).hexdigest()


def same(a, b):
    return encode(a) == encode(b)


def exact(obj, keys):
    need(type(obj) is dict and set(obj) == set(keys.split()), "keys: " + keys)


def isint(x, lower=0, upper=2**63-1):
    return type(x) is int and lower <= x <= upper


def fields(row, subset):
    return type(row) is dict and all(k in row and same(row[k], v) for k, v in subset.items())


def valid(x, pattern=ID):
    return type(x) is str and pattern.fullmatch(x) is not None


def key(c):
    return {"allocation_id": c["allocation_id"], "contract_sha256": digest(c)}


def profile(c):
    return "@@DEV_WORKLOAD_PREFIX@@-" + c["site"] + "-dev-v1"


def native_ad(c):
    spec = c["limits"]
    if c["site"]=="nodeb":
        need(same(spec,nodeb_limits()),"unapproved ticket size")
    return {"CIWorkload": profile(c), "CIRunId": c["allocation_id"], "@@NAMESPACE_UPPER@@Generation": GEN,
            "@@NAMESPACE_UPPER@@ContractSHA256": digest(c), "@@NAMESPACE_UPPER@@BusinessKey": digest(c["offer"]),
            "JobPrio": c["priority"], "JobUniverse": 5, "Owner": "submituser", "User": "submituser@compute.internal",
            "Cmd": "/usr/bin/false", "TransferExecutable": False, "ShouldTransferFiles": "YES",
            "RequestCpus": spec["cpus"], "RequestGpus": 0, "RequestMemory": spec["memory_mib"],
            "RequestDisk": spec["disk_mib"] * 1024, "AllowedExecuteDuration": c["hard_until"]-c["opens"]}


def projection(row):
    return unique([(name.lower(), val) for name, val in row.items()])


def verify_native(c, row, job=None, held=False, release=None):
    raw = projection(row)
    gid = raw.get("globaljobid")
    need(valid(gid, GID) and (job is None or job == gid), "GlobalJobId")
    cluster = int(GID.fullmatch(gid)[1])
    expected = dict(native_ad(c), GlobalJobId=gid, ClusterId=cluster, ProcId=0)
    need(fields(raw, projection(expected)), "native signature")
    if held:
        need(fields(raw, dict(jobstatus=5, holdreasoncode=15)) and same(raw.get("numjobstarts", 0), 0)
             and not any(raw.get(k) for k in ("remotehost", "lastremotehost", "jobcurrentstartdate")), "not cold Held")
        return dict(expected, JobStatus=5, HoldReasonCode=15, NumJobStarts=0, RemoteHost=None,
                    JobCurrentStartDate=None)
    T = raw.get("jobcurrentstartdate")
    need(fields(raw, dict(jobstatus=2, numjobstarts=1, remotehost=c["slot"])) and isint(T)
         and isint(release) and c["opens"] <= release <= T < release+45 <= c["cutoff"], "not matching Running")
    return dict(expected, JobStatus=2, HoldReasonCode=None, NumJobStarts=1,
                RemoteHost=c["slot"], JobCurrentStartDate=T)


def check_lease(lease, T, now, hard):
    exact(lease, "lease_id fence instance_id claimed_at lease_until")
    need(valid(lease["lease_id"]) and valid(lease["instance_id"]) and isint(lease["fence"], 1)
         and isint(lease["claimed_at"], T, T+14) and lease["claimed_at"] <= now
         and isint(lease["lease_until"], now+1, min(now+120, hard)), "lease")


def check_contract(c, grant, reservation, cfg):
    site = c["site"]
    need(site in SLOTS, "site")
    exact(c, "allocation_id generation offer site runner_id route_epoch slot profile priority limits opens "
             "cutoff hard_until return_by locator_until reservation_sha256")
    exact(grant, "schema work_order_id run_id approval_ref approval_revision workflow_sha256 business_until "
                 "site requested profile_sha256 not_after")
    o = c["offer"]
    exact(o, "offer_id task_id run_id node_id action task_attempt node_attempt execution_generation workflow_sha256 "
             "input_sha256 provider eligible requested approval_sha256 not_after")
    need(valid(c["allocation_id"], RUN) and c["generation"] == GEN and c["slot"] == SLOTS[site]
         and c["profile"] == profile(c) and valid(c["runner_id"]) and isint(c["route_epoch"], 1)
         and isint(c["priority"], -2**31, 2**31-1), "contract identity")
    need(all(valid(o[k]) for k in ("offer_id", "task_id", "run_id", "provider"))
         and all(isint(o[k], 1) for k in ("task_attempt", "node_attempt", "execution_generation"))
         and all(valid(o[k], SHA) for k in ("workflow_sha256", "input_sha256", "approval_sha256")), "step")
    need((o["action"] == "step" and valid(o["node_id"])) or
         (o["action"] in ("prepare", "cleanup") and o["node_id"] == "$"+o["action"]), "action")
    elig = o["eligible"]
    need(type(elig) is list and len({encode(i) for i in elig}) == len(elig)
         and any(same(i, {k:c[k] for k in ("site","runner_id","route_epoch")}) for i in elig), "site not eligible")
    for e in elig:
        exact(e, "site runner_id route_epoch")
        need(e["site"] in SLOTS and valid(e["runner_id"]) and isint(e["route_epoch"], 1), "eligible")
    need(c["route_epoch"] == 1 and o["action"] == "step" and o["node_id"] == "seat"
         and o["provider"] == "@@NAMESPACE@@-seat" and len(elig) == 1
         and c["runner_id"] == "dev-seat-nodeb" and grant["work_order_id"] == "@@NAMESPACE@@-dev-seat",
         "not a seat contract")
    limits = cfg[site]["limits"]
    exact(limits, "cpus memory_mib disk_mib gpus wall_s")
    if site=="nodeb":
        need(same(limits,nodeb_limits()),"unapproved ticket size")
    need(all(same(limits, spec) for spec in (grant["requested"], o["requested"], c["limits"]))
         and cfg["schema"] == "@@NAMESPACE@@.lf-site-profiles/1", "profile mismatch")
    need(grant["schema"] == "@@NAMESPACE@@.lf-run-approval/1" and valid(grant["work_order_id"])
         and valid(grant["approval_ref"]) and isint(grant["approval_revision"], 1)
         and grant["profile_sha256"] == digest(cfg) and grant["site"] == site
         and all(same(o[k], grant[k]) for k in ("run_id", "workflow_sha256", "not_after"))
         and o["approval_sha256"] == digest(grant), "approval mismatch")
    need(all(isint(c[k], 1) for k in ("opens", "cutoff", "hard_until", "return_by", "locator_until"))
         and isint(o["not_after"], 1) and isint(grant["business_until"], o["not_after"])
         and c["cutoff"] == c["opens"]+90
         and c["hard_until"] == c["cutoff"]+limits["wall_s"]+60
         and c["return_by"] == c["hard_until"]+300 <= min(o["not_after"], c["locator_until"]), "deadlines")
    r = reservation
    exact(r, "schema allocation_id site slot limits offer_sha256 cores protected_threads root_mib disk_peak_mib "
             "swap until peer_clearance coexist runner_scope")
    need(r["schema"] == "@@NAMESPACE@@.lf-reservation/1" and fields(r, {k:c[k] for k in ("allocation_id","site","slot","limits")})
         and digest(r) == c["reservation_sha256"] and r["offer_sha256"] == digest(o) and r["swap"] is False
         and isint(r["until"], c["return_by"]) and isint(r["root_mib"], 1) and isint(r["disk_peak_mib"], 1, limits["disk_mib"])
         and r["runner_scope"]=="SEPARATE" and valid(r["peer_clearance"])
         and type(r["coexist"]) is list and all(valid(k, RUN) for k in r["coexist"])
         and len(set(r["coexist"])) == len(r["coexist"]), "reservation")
    for k in ("cores", "protected_threads"):
        need(type(r[k]) is list and all(isint(cpu, 0, 65535) for cpu in r[k])
             and len(set(r[k])) == len(r[k]), "CPU identities")
    need(nodeb_cores(r["cores"]) and sorted(r["cores"]+r["protected_threads"]) == nodeb_threads(r["cores"])
         and r["root_mib"] == 256 and r["disk_peak_mib"] == NODEB_DISK, "seat placement")
    return key(c)


def request(op, scope, body, event):
    packet = dict(v=1, op=op, key=scope, body=body, id="lf-"+digest([scope, op, event]))
    need(len(encode(packet)) <= 16384, "request size")
    return packet


def response(req, result):
    exact(result, "v op id key body code")
    need(len(encode(result)) <= 16384 and fields(result, {k:req[k] for k in ("v","op","id","key")})
         and type(result["body"]) is dict, "crossed response")
    return result["code"], result["body"]

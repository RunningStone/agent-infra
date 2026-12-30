"""Common immutable ticket. Installed with the authority on Mac/NODEB, no job-side issuer.
The request, the existing @@DEFAULT_TEAM@@ approval and the separate Home grant are protected files.
"""
from dataclasses import dataclass
from hashlib import sha256
import os
import re

from coexist import GEN, LONG, OWNER, USER, matches, need
from joint import directory, pinned
from order_model import (KEY, SHA, GLOBAL, REF, PERSON, RUN, approval, decode, encode, exact,
                         bounded, retention, shaped)

PROFILE = "eval-nodeb-long-v1"
SCHEMA = "@@NAMESPACE@@.eval-long/1"
WORK = re.compile(r"[a-z][a-z0-9-]{2,40}")
MSG = re.compile(r"msg_[a-f0-9]{12}")
# Max from signed opening to native hard stop, including dispatch and kill grace.
MAX_WALL = 24*3600
MAX_RETURN = MAX_WALL + 3600
LEASE = 2400
RESOURCES = {"cpus": 4, "memory_mib": 16384, "disk_mib": 16384, "seconds": MAX_WALL}


def digest(raw):
    return sha256(raw).hexdigest()


def checked(base, name, size=16384):
    return pinned(directory(base)/name, size)


def approved_window(value, req, order_hash, identities):
    """The old 24 h approval retains its original semantics. A long-only v2
    explicitly includes up to an hour for handback, never extra compute.
    """
    if value.get("schema") != "@@NAMESPACE@@.long-approval/2":
        return approval(value,req,order_hash,identities)
    exact(value, ("schema","team","requester","authenticated_as","request_ref","business_ref",
                  "key","run","order_sha256","not_before","not_after","priority"),"long approval")
    need(req["schema"]==SCHEMA and value["team"]==req["team"]=="@@DEFAULT_TEAM@@" and
         value["authenticated_as"]==value["requester"]==req["requester"] and
         value["requester"] in identities and matches(value,dict(key=req["key"],run=req["run"],
         order_sha256=order_hash)) and all(shaped(value[k],REF) for k in ("request_ref","business_ref"))
         and bounded(value["priority"],-100,100) and bounded(value["not_before"],1,2**40)
         and bounded(value["not_after"],1,2**40) and
         0<value["not_after"]-value["not_before"]<=MAX_RETURN,"separate signed long handback window")
    return value


def accepted(root, run):
    """Home-managed copies. Policy pins identities, workflow pair and authorized per-Run grant.
    No trust in a user-provided approval path or runtime job fields.
    """
    need(shaped(run, RUN) and not run.startswith("@@LONG_WORKLOAD@@-"), "wrong long Run")
    approvals = directory(directory(root)/"authority")
    pin = checked(root/"code", "long-policy.sha256", 80).decode("ascii").strip()
    raw = checked(approvals, "long-policy.json", 65536)
    need(digest(raw) == pin, "long policy changed")
    policy = decode(raw)
    exact(policy, ("schema", "eval_identities", "workflows", "grants"), "long policy")
    need(policy["schema"] == "@@NAMESPACE@@.long-policy/1" and type(policy["eval_identities"]) is list
         and 1 <= len(policy["eval_identities"]) <= 32 and all(shaped(p, PERSON) for p in policy["eval_identities"]),
         "unrecognized issuer policy")
    folder = directory(directory(approvals/"approvals")/run)
    order_raw = checked(folder, "request.json")
    approval_raw = checked(folder, "approval.json", 4096)
    grant_raw = checked(folder, "long-grant.json", 4096)
    req = decode(order_raw)
    # A Run is named in the policy, or its workflow is one whose every job is bounded by its own specification (jobs/spec.py).
    granted = policy["grants"].get(run, policy["grants"].get("workflow:" + str(req.get("workflow"))))
    need(granted in (digest(grant_raw), "by-specification"), "grant not in operator policy")
    exact(req, ("schema", "team", "requester", "key", "run", "workflow", "input_sha256",
                "limits", "retention", "parameters", "acceptance_sha256"), "signed long request")
    need(req["schema"] == SCHEMA and req["team"] == "@@DEFAULT_TEAM@@" and req["run"] == run
         and shaped(req["requester"], PERSON) and shaped(req["key"], KEY) and shaped(req["workflow"], WORK)
         and shaped(req["input_sha256"], SHA) and shaped(req["acceptance_sha256"], SHA)
         and type(req["parameters"]) is dict and len(encode(req["parameters"])) <= 4096, "long request")
    retention(req["retention"])
    limits = req["limits"]
    exact(limits, RESOURCES, "one long slot")
    need(all(bounded(limits[k], 1, v) for k, v in RESOURCES.items()), "long slot envelope")
    a = approved_window(decode(approval_raw), req, digest(order_raw), policy["eval_identities"])
    grant = decode(grant_raw)
    exact(grant, ("schema", "generation", "site", "slot", "run", "go", "approval_sha256", "carry",
                  "opens", "cutoff", "term", "hard_until", "return_by", "locator_until",
                  "launch_sha256", "verify_sha256", "environment_sha256", "reservation_sha256",
                  "prerequisite_sha256"), "long grant")
    need(matches(grant, {"schema": "@@NAMESPACE@@.long-grant/1", "generation": GEN, "site": "nodeb",
         "slot": LONG, "run": run, "approval_sha256": digest(approval_raw), "carry": True})
         and shaped(grant["go"], MSG) and all(shaped(value, SHA) for k, value in grant.items() if k.endswith("_sha256")),
         "no permission to cross renewals")
    flow = policy["workflows"][req["workflow"]]
    exact(flow, ("launch_sha256", "verify_sha256", "environment_sha256"), "workflow pair")
    need(matches(grant, flow), "unapproved workflow")
    for name, key in (("input.json","input_sha256"), ("acceptance.json","acceptance_sha256"),
                      ("reservation.json","reservation_sha256"), ("prerequisite.json","prerequisite_sha256")):
        need(digest(checked(folder, name, 1048576)) == (req if key in req else grant)[key], "changed "+name)
    times = [grant[k] for k in ("opens","cutoff","term","hard_until","return_by","locator_until")]
    need(all(type(n) is int for n in times), "time types")
    opens, last, term, hard, handback, route = times
    need(a["not_before"] <= opens < last <= opens+900 and last+limits["seconds"] <= term
         and term+15 <= hard < handback <= min(a["not_after"], route, opens+MAX_RETURN)
         and hard-opens <= MAX_WALL and handback-hard<=3600, "separate start, stop, transfer and authorization windows")
    # Route validity never extends the business approval.
    binding = digest(encode([digest(order_raw), digest(approval_raw), digest(grant_raw)]))
    return req, a, grant, binding


@dataclass(frozen=True)
class Ticket:
    run: str
    key: str
    binding_hash: str
    job: str
    priority: int
    opens: int
    cutoff: int
    hard_until: int
    return_by: int
    cpus: int
    memory_mib: int
    disk_mib: int

    def __post_init__(self):
        need(shaped(self.run, RUN) and shaped(self.key, KEY) and shaped(self.binding_hash, SHA)
             and shaped(self.job, GLOBAL) and bounded(self.priority, -100, 100)
             and all(bounded(getattr(self, k), 1, RESOURCES[k]) for k in ("cpus","memory_mib","disk_mib"))
             and all(type(v) is int for v in (self.opens,self.cutoff,self.hard_until,self.return_by))
             and 0 < self.opens < self.cutoff < self.hard_until < self.return_by <= self.opens+MAX_RETURN
             and self.cutoff-self.opens <= 900 and self.hard_until-self.opens <= MAX_WALL
             and self.return_by-self.hard_until<=3600,
             "bad bound ticket")

    @classmethod
    def from_order(cls, verified, job):
        req, a, g, binding = verified
        return cls(req["run"], req["key"], binding, job, a["priority"], g["opens"], g["cutoff"],
                   g["hard_until"], g["return_by"], *(req["limits"][k] for k in ("cpus","memory_mib","disk_mib")))

    @property
    def unit(self):
        return "@@NAMESPACE@@-eval-long-"+sha256(self.run.encode("ascii")).hexdigest()[:24]+".service"

    @property
    def cluster(self):
        return int(self.job.split("#")[1].split(".")[0])

    @property
    def signature(self):
        return {"ciworkload": PROFILE, "@@NAMESPACE@@generation": GEN, "@@NAMESPACE@@businesskey": self.key, "cirunid": self.run, "@@NAMESPACE@@contractsha256": self.binding_hash, "globaljobid": self.job, "clusterid": self.cluster, "procid": 0, "owner": OWNER, "user": USER, "jobuniverse": 5, "jobprio": self.priority, "cmd": "/usr/bin/false", "requestcpus": self.cpus, "requestmemory": self.memory_mib, "requestdisk": self.disk_mib*1024, "requestgpus": 0, "jobleaseduration": LEASE, "allowedexecuteduration": self.hard_until-self.opens}

    def admissible(self, now):
        return self.opens <= now < self.cutoff

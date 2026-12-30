"""Offline NODEB split-slot policy and guards for the existing queue and hot rotation."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE_SHA = "@@NODEB_EP_CONF_BASE_SHA@@"
GEN = "@@GENERATION@@"
SITE = "@@REMOTE_MACHINE@@"
SHORT = "slot1@" + SITE
LONG = "slot2@" + SITE
OWNER = "submituser"
USER = "submituser@compute.internal"
WORKLOAD = "@@LONG_WORKLOAD@@"
RUN = re.compile(WORKLOAD + r"-[0-9]{8}T[0-9]{6}Z")
GLOBAL = re.compile(r"submit@submit#[1-9][0-9]*\.0#[1-9][0-9]*")
SHA = re.compile(r"[a-f0-9]{64}")
GIB = 1024**3
DISK_KIB = 16 * GIB // 1024
TERM_SECONDS = 22500
KILL_SECONDS = TERM_SECONDS + 15
UNIT_SECONDS = 22680
RETURN_SECONDS = 26280
LEGACY_EXECUTE = "/var/lib/condor/execute"
A2_EXECUTE = "/var/lib/condor/a2-control"
A2_GATE = "/run/@@NAMESPACE@@/a2-admission/99-gate.conf"
COLD = ("Unclaimed", "Idle")
# Only these extra openings may be issued for the original never-submitted Run.
DEFERRED = {WORKLOAD + "-20261228T214000Z": (1798503900, 1798506300, 1798508400)}  # @@MSG_KLOAD_WINDOWS@@


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def matches(row, expected):
    return all(key in row and type(row[key]) is type(value) and row[key] == value
               for key, value in expected.items())


def opening(run, opens):
    """True for the time in the Run's own name, and for one of its explicitly named candidate openings."""
    own = datetime.strptime(run.rsplit("-", 1)[1], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    return type(opens) is int and opens in DEFERRED.get(run, (int(own.timestamp()),))


@dataclass(frozen=True)
class Ticket:
    run: str
    binding_hash: str
    job: str
    priority: int
    opens: int
    locator_until: int
    window_until: int

    def __post_init__(self):
        need(RUN.fullmatch(self.run) and SHA.fullmatch(self.binding_hash)
             and GLOBAL.fullmatch(self.job) and type(self.priority) is int,
             "exact protected allocation and original job identity required")
        need(opening(self.run, self.opens), "original Run suffix and opening disagree")
        need(all(type(value) is int for value in (self.opens, self.locator_until, self.window_until))
             and self.opens > 0 and self.opens + RETURN_SECONDS <= self.locator_until
             <= self.window_until <= self.opens + 86400, "original locator and live-window bounds")

    @property
    def cluster(self):
        return int(self.job.split("#")[1].split(".")[0])

    @property
    def signature(self):
        return {"ciworkload": WORKLOAD, "cirunid": self.run, "@@NAMESPACE@@generation": GEN, "@@NAMESPACE@@contractsha256": self.binding_hash, "globaljobid": self.job, "clusterid": self.cluster, "procid": 0, "owner": OWNER, "user": USER, "jobuniverse": 5, "jobprio": self.priority, "cmd": "/usr/bin/false", "requestcpus": 4, "requestmemory": 16384, "requestdisk": DISK_KIB, "requestgpus": 0, "allowedexecuteduration": UNIT_SECONDS}

    @property
    def cutoff(self):
        return self.opens + 900

    def admissible(self, now):
        return self.opens <= now < self.cutoff


CLOSED_LONG = """@@NAMESPACE_UPPER@@LongAdmission = FALSE
@@NAMESPACE_UPPER@@LongUntil = 0
@@NAMESPACE_UPPER@@LongRun = UNDEFINED
@@NAMESPACE_UPPER@@LongContract = UNDEFINED
@@NAMESPACE_UPPER@@LongGlobal = UNDEFINED
@@NAMESPACE_UPPER@@LongCluster = -1
@@NAMESPACE_UPPER@@LongPriority = UNDEFINED
"""

LONG_START = f"""(MY.Name =?= "{LONG}") && (@@NAMESPACE_UPPER@@LongAdmission =?= TRUE) &&
    (time() < @@NAMESPACE_UPPER@@LongUntil) &&
    (TARGET.CIWorkload =?= "{WORKLOAD}") && (TARGET.@@NAMESPACE_UPPER@@Generation =?= "{GEN}") &&
    (TARGET.CIRunId =?= @@NAMESPACE_UPPER@@LongRun) && (TARGET.@@NAMESPACE_UPPER@@ContractSha256 =?= @@NAMESPACE_UPPER@@LongContract) &&
    (TARGET.GlobalJobId =?= @@NAMESPACE_UPPER@@LongGlobal) && (TARGET.ClusterId =?= @@NAMESPACE_UPPER@@LongCluster) &&
    (TARGET.ProcId =?= 0) && (TARGET.JobPrio =?= @@NAMESPACE_UPPER@@LongPriority) &&
    (TARGET.Owner =?= "{OWNER}") && (TARGET.User =?= "{USER}") &&
    (TARGET.JobUniverse =?= 5) && (TARGET.Cmd =?= "/usr/bin/false") &&
    (TARGET.RequestCpus =?= 4) && (TARGET.RequestMemory =?= 16384) &&
    (TARGET.RequestDisk =?= {DISK_KIB}) && (TARGET.RequestGpus =?= 0) &&
    (TARGET.AllowedExecuteDuration =?= {UNIT_SECONDS})"""


def render_ep(baseline):
    need(sha256(baseline).hexdigest() == BASE_SHA, "NODEB legacy EP signature changed")
    lines = baseline.decode().splitlines()
    legacy = next(line.removeprefix("START = ") for line in lines if line.startswith("START = "))
    values = {
        "NUM_CPUS": "5",
        "NUM_SLOTS": "2",
        "SLOT_TYPE_1": "cpus=1, memory=256, disk=100%, swap=100%",
        "MEMORY": "16640",
        "START": f'((MY.Name =?= "{SHORT}") && ({legacy})) || ({" ".join(LONG_START.split())})',
    }
    for key, value in values.items():
        index = next(i for i, line in enumerate(lines) if line.startswith(key + " = "))
        lines[index] = f"{key} = {value}"
    attrs = next(i for i, line in enumerate(lines) if line.startswith("STARTD_ATTRS = "))
    lines[attrs] += " " + " ".join(line.split(" ", 1)[0] for line in CLOSED_LONG.splitlines())
    slot_index = lines.index("NUM_SLOTS_TYPE_1 = 1") + 1
    lines[slot_index:slot_index] = [
        "NUM_SLOTS_TYPE_2 = 1", "SLOT_TYPE_2_PARTITIONABLE = FALSE",
        "SLOT_TYPE_2 = cpus=4, memory=16384, disk=100%, swap=0%",
        f"SLOT1_EXECUTE = {LEGACY_EXECUTE}", f"SLOT2_EXECUTE = {A2_EXECUTE}",
    ]
    # The native long gate must be a separately managed, closed-by-default include.
    start_index = next(i for i, line in enumerate(lines) if line.startswith("START = "))
    lines[start_index:start_index] = ["", *CLOSED_LONG.rstrip().splitlines(),
                                     f"include : {A2_GATE}"]
    return ("\n".join(lines) + "\n").encode()


def opened_long_gate(ticket, now):
    need(ticket.admissible(now), "long grant outside the selected start window")
    values = {
        "@@NAMESPACE_UPPER@@LongAdmission": "TRUE", "@@NAMESPACE_UPPER@@LongUntil": ticket.cutoff,
        "@@NAMESPACE_UPPER@@LongRun": json.dumps(ticket.run), "@@NAMESPACE_UPPER@@LongContract": json.dumps(ticket.binding_hash),
        "@@NAMESPACE_UPPER@@LongGlobal": json.dumps(ticket.job), "@@NAMESPACE_UPPER@@LongCluster": ticket.cluster,
        "@@NAMESPACE_UPPER@@LongPriority": ticket.priority,
    }
    return "".join(f"{key} = {value}\n" for key, value in values.items())


def execution_window(ticket, actual_start, observed):
    need(type(actual_start) is int and type(observed) is int
         and ticket.admissible(actual_start) and actual_start <= observed,
         "actual claim outside original start limit or locator return coverage")
    return {"term": ticket.opens + TERM_SECONDS, "kill": ticket.opens + KILL_SECONDS,
            "hard_until": ticket.opens + UNIT_SECONDS, "return_by": ticket.opens + RETURN_SECONDS,
            "locator_needed_until": ticket.opens + RETURN_SECONDS}


def initial_held(ticket, row, now):
    need(ticket.admissible(now) and matches(row, ticket.signature) and matches(
        row, {"jobstatus": 5, "holdreasoncode": 15, "numjobstarts": 0}) and not row.get("remotehost"),
        "needs one policy-exact Held job with zero starts")
    return ticket.job


def active_long(ticket, row, owner):
    """Recognize an independently witnessed match; any partial record remains visible."""
    return (matches(row, ticket.signature)
            and type(row.get("jobstatus")) is int and row["jobstatus"] in (2, 6)
            and matches(row, {"numjobstarts": 1})
            and row.get("remotehost", row.get("lastremotehost")) == LONG
            and matches(owner, {"generation": GEN, "run_id": ticket.run, "global_job_id": ticket.job,
                                "starts": 1, "independent_owner": True})
            and type(owner.get("main_pid")) is int and owner["main_pid"] > 1
            and type(owner.get("main_start_ticks")) is int and owner["main_start_ticks"] > 0
            and isinstance(owner.get("invocation_id"), str)
            and bool(re.fullmatch("[a-f0-9]{32}", owner["invocation_id"]))
            and isinstance(owner.get("writer"), str) and owner["writer"].endswith("/" + ticket.run + "/case")
            and type(owner.get("hard_until")) is int and type(owner.get("return_by")) is int
            and owner["hard_until"] == ticket.opens + UNIT_SECONDS
            and owner["hard_until"] < owner["return_by"] <= ticket.locator_until)


def legacy_queue(rows, ticket, owner):
    """Preserve all unknown, held, idle, duplicate and foreign jobs in the legacy view."""
    owned = [row for row in rows if active_long(ticket, row, owner)]
    need(len(owned) <= 1, "duplicate resident A2 match")
    return [row for row in rows if not owned or row is not owned[0]]


def split_station(rows, baseline_disk):
    """Validate both actual slot ads before projecting the existing short station."""
    rows = [row for row in rows if row.get("name") in (SHORT, LONG)]
    need(len(rows) == 2 and {row.get("name") for row in rows} == {SHORT, LONG},
         "missing or duplicate NODEB @@DEFAULT_TEAM@@ slot")
    slots = {row["name"]: row for row in rows}
    short, long = slots[SHORT], slots[LONG]
    need(all(matches(row, {"machine": SITE, "authenticatedidentity": "@@REMOTE_EP_IDENTITY@@@compute.internal",
                          "@@NAMESPACE@@generation": GEN, "gpus": 0}) for row in slots.values())
         and isinstance(short.get("myaddress"), str) and short["myaddress"] == long.get("myaddress")
         and type(short.get("daemonstarttime")) is int and short["daemonstarttime"] == long.get("daemonstarttime")
         and matches(short, {"ciworkload": "@@REMOTE_TEMPLATE@@", "cpus": 1, "memory": 256})
         and type(short.get("disk")) is int and short["disk"] >= baseline_disk
         and matches(long, {"cpus": 4, "memory": 16384})
         and type(long.get("disk")) is int and long["disk"] >= DISK_KIB,
         "NODEB station misses identity, pre-existing short resources or reserved A2 resources")
    return short, long


def rotation_action(ticket, rows, owner, pointer, now):
    """Only a proven in-flight owner can use the claim-preserving branch."""
    use_hot = (len(rows) == 1 and active_long(ticket, rows[0], owner)
               and type(pointer.get("locator_until")) is int
               and now < owner["return_by"] <= pointer["locator_until"]
               and pointer["locator_until"] <= ticket.window_until
               and pointer.get("same_processes") is True and pointer.get("both_prepared") is True)
    return "promote-in-place" if use_hot else "close-new-preserve-existing"


def rollback_action(rows, slots, observed, previous_expiry, transfer_pending):
    """Never stop the role on queue ambiguity or while an existing transfer can reconnect."""
    cold = len(slots) == 2 and {row.get("name") for row in slots} == {SHORT, LONG}
    cold = cold and all((row.get("state"), row.get("activity")) == COLD for row in slots)
    if rows or not cold or transfer_pending is not False:
        return "keep-processes-close-long"
    if observed >= previous_expiry:
        return "keep-processes-close-long"
    return "eligible-for-authorized-baseline-restore"


if __name__ == "__main__":
    import sys

    need(sys.argv[1:] == ["render-nodeb"], "offline render-nodeb is the sole command")
    sys.stdout.buffer.write(render_ep((HERE / "nodeb-ep.baseline.conf").read_bytes()))

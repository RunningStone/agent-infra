"""Compose the exact A2 submit restriction with the old resident short and capacity rules."""
from dataclasses import dataclass
from hashlib import sha256
import json

from coexist import DISK_KIB, GEN, OWNER, RETURN_SECONDS, RUN, SHA, UNIT_SECONDS, USER, WORKLOAD, need, opening

BASES = {
    False: "@@PIN_GATE_CLOSED@@",
    True: "@@PIN_GATE_OPEN@@",
}
CAPACITY = "(RequestCpus == 1) && (RequestMemory > 0) && (RequestMemory <= 384) && (RequestDisk > 0) && (RequestDisk <= 131072)"
SUBMIT = "SUBMIT_REQUIREMENT_ProductionRetry"
LIMIT = "SUBMIT_REQUIREMENT_Capacity"
SWITCHES = ("@@NAMESPACE_UPPER@@_ProductionAdmission", "@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@")      # macros inside the live rule


def effective(rows, name):
    """One gate value as the daemon reports it, with both switches expanded."""
    value = rows[name]
    for switch in SWITCHES:
        value = value.replace("$("+switch+")", rows[switch])
    return value


@dataclass(frozen=True)
class Grant:
    run: str
    contract_hash: str
    priority: int
    opens: int
    locator_until: int
    window_until: int

    def validate(self, now):
        need(RUN.fullmatch(self.run) and SHA.fullmatch(self.contract_hash)
             and type(self.priority) is int, "proof for the original A2 allocation required")
        need(all(type(value) is int for value in (self.opens, self.locator_until, self.window_until, now))
             and opening(self.run, self.opens)
             and self.opens <= now < self.opens + 900
             and self.opens + RETURN_SECONDS <= self.locator_until <= self.window_until <= self.opens + 86400,
             "no complete A2 execution and collection window")
        return self.opens + 900


def compose(legacy, capacity_readback, legacy_open, grant=None, *, now=None):
    """A closed long lane restores exact baseline bytes. Active A2 work is unchanged."""
    need(sha256(legacy).hexdigest() == BASES[legacy_open] and capacity_readback == CAPACITY,
         "unchanged resident submission and capacity policy required")
    if grant is None:
        return legacy
    cutoff = min(grant.validate(now), now + 45)
    wanted = {
        "CIWorkload": WORKLOAD, "CIRunId": grant.run, "@@NAMESPACE_UPPER@@Generation": GEN,
        "@@NAMESPACE_UPPER@@ContractSha256": grant.contract_hash, "JobPrio": grant.priority,
        "JobUniverse": 5, "Owner": OWNER, "User": USER, "Cmd": "/usr/bin/false",
        "TransferExecutable": False, "ShouldTransferFiles": "YES", "RequestCpus": 4,
        "RequestGpus": 0, "RequestMemory": 16384, "RequestDisk": DISK_KIB,
        "AllowedExecuteDuration": UNIT_SECONDS, "JobStatus": 5, "HoldReasonCode": 15,
    }
    checks = [f"({key} =?= {json.dumps(value)})" for key, value in wanted.items()]
    checks += [f"(time() < {cutoff})",
               "((NumJobStarts =?= 0) || (NumJobStarts =?= UNDEFINED))"]
    exact = " && ".join(checks)
    rows = legacy.decode("ascii").splitlines()
    index = next(i for i, row in enumerate(rows) if row.startswith(SUBMIT + " = "))
    old = rows[index].split(" = ", 1)[1]
    rows[index] = f"{SUBMIT} = ({old}) || ({exact})"
    rows.append(f"{LIMIT} = ({CAPACITY}) || ({exact})")
    return ("\n".join(rows) + "\n").encode()

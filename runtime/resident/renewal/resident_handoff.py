"""Side-effect-free wiring contract for the resident supervisor's existing mutation lock."""
from dataclasses import dataclass

from coexist import LONG, active_long, execution_window, initial_held, matches, need


@dataclass(frozen=True)
class Release:
    global_job_id: str
    run_id: str
    slot: str


def plan_release(ticket, rows, long_ad, readiness, now):
    """Call under the original queue mutation lock, with authoritative ads and artifacts."""
    exact = [row for row in rows if row.get("globaljobid") == ticket.job]
    need(len(exact) == 1, "exact protected Held job missing or duplicated")
    need(all(row is exact[0] or row.get("cirunid") != ticket.run for row in rows),
         "duplicate business run cannot be released")
    need(matches(long_ad, {"name": LONG, "state": "Unclaimed", "activity": "Idle",
                           "cpus": 4, "memory": 16384, "gpus": 0}),
         "A2 execution slot is not cold and correctly reserved")
    need(matches(readiness, {"global_job_id": ticket.job, "run_id": ticket.run,
                             "contract_sha256": ticket.binding_hash, "gate_paused": False,
                             "same_submit_daemon": True, "hot_lanes_ready": True,
                             "runtime_boundary_ready": True, "real_reservation": True}),
         "production prerequisites unavailable")
    return Release(initial_held(ticket, exact[0], now), ticket.run, LONG)


def launch_disposition(ticket, job, recorded, seen_at):
    """A durable intent is consumed once; reconcile the old invocation after any ambiguity."""
    need(matches(job, ticket.signature)
         and matches(job, {"jobstatus": 2, "numjobstarts": 1, "remotehost": LONG}),
         "same native Running claim with one Start required")
    if recorded is not None:
        need(matches(recorded, {"global_job_id": ticket.job, "run_id": ticket.run}),
             "intent belongs to an unexpected execution")
        return "reconcile-original-invocation"
    execution_window(ticket, job.get("jobcurrentstartdate"), seen_at)
    return "record-exclusive-intent-then-call-original-native-owner"


def result_disposition(ticket, job, owner, retrieved):
    """Return-path authorization stays tied to the owner and exact native ID."""
    need(active_long(ticket, job, owner), "owner and native running/transfer claim must agree")
    need(matches(retrieved, {"global_job_id": ticket.job, "run_id": ticket.run,
                             "invocation_id": owner["invocation_id"], "starts": 1,
                             "source_writer": owner["writer"], "sealed_result": True}),
         "unexpected writer or result identity")
    return "release-after-native-transfer-and-original-recovery-readback"

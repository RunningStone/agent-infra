#!/usr/bin/env python3
"""Pure projection of the real A2 allocation; no submit or start entry point."""
import argparse
import json

ITEM = "@@LONG_BUSINESS_KEY@@"
KEY = "@@LONG_ALLOCATION_KEY@@"
GEN = "@@GENERATION@@"
BYTES = 1024 ** 3
CAP = 26280
DURATION = 22680
SOFT_DISK = 15 * BYTES
DISK = 16 * BYTES

# Absolute TERM derives from the approved opening, not from listener startup or a late unit launch.
def bound_window(open_at, observed_at, return_by, locator_deadlines):
    if not all(type(x) is int for x in (open_at, observed_at, return_by, *locator_deadlines)):
        raise ValueError("absolute UTC seconds are required")
    if len(locator_deadlines) != 2 or not open_at <= observed_at < open_at + 900:
        raise ValueError("outside A2 start window")
    if return_by != open_at + CAP:
        raise ValueError("result collection must end at the selected opening plus 26280 seconds")
    if min(locator_deadlines) < return_by:
        raise ValueError("a gateway or listener authority ends before bounded result return")
    return {"runtime_max_seconds": open_at + 22500 - observed_at,
            "term": open_at + 22500, "kill": open_at + 22515, "hard": open_at + DURATION,
            "return_by": return_by}

def projection():
    return {
        "generation": GEN, "business_key": ITEM, "migration_key": KEY,
        "host": "nodeb", "resource_window_cap_seconds": CAP, "job_hard_seconds": DURATION,
        "request": {"Cpus": 4, "MemoryMiB": 16384, "Gpus": 0,
                    "root_write_soft_bytes": SOFT_DISK, "root_write_budget_bytes": DISK},
        "unit_properties_after_verified_reservation": {
            "CPUQuota": "400%", "MemoryMax": str(16 * BYTES), "MemorySwapMax": "0",
            "RuntimeMaxSec": "absolute TERM minus actual unit start, max 22500s", "TimeoutStopSec": "15s", "KillMode": "control-group",
            "KillSignal": "SIGTERM", "SendSIGKILL": "yes", "Restart": "no",
        },
        "original_elapsed_boundaries": {"close_new_starts": 900, "TERM": 22500,
                                       "KILL_if_alive": 22515, "confirm_exit_by": 22680},
        "native_projection": {
            "RequestCpus": 4, "RequestMemory": 16384, "RequestGpus": 0,
            "AllowedExecuteDuration": DURATION,
            "RequirementsAdditional": '(MY.NumJobStarts is undefined || MY.NumJobStarts == 0)',
            "PeriodicRelease": "False",
            "PeriodicHoldAdditional": "(JobStatus == 1) && (NumJobStarts > 0)",
        },
        "must_bind_from_existing_authority": ["original_run", "approvals_and_priority", "native_slot_and_reservation",
            "immutable_input_and_tool_digests", "approved_local_MPI_closure", "trusted_runtime_uid_gid",
            "exclusive_write_root_and_monitor", "output_schema_and_retrieval",
            "exclusive_systemd_invocation_id", "authenticated_native_claim_and_continuity"],
        "production_enabled": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--show-contract", action="store_true", required=True)
    p.parse_args()
    print(json.dumps(projection(), sort_keys=True, indent=2))

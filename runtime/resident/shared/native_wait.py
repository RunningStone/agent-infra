"""Long-slot wait arm used only after the commissioned starter verifies native proc ancestry."""
import json
import os
import re
from pathlib import Path
import stat
import time

from coexist import RETURN_SECONDS, GEN, LONG, SHA, matches, need

MANAGED = Path("/run/@@NAMESPACE@@/a2-results")
MAX_RECEIPT = 16384


def read_sealed(parent, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o444 and 0 < info.st_size <= MAX_RECEIPT,
             "expected a bounded and trusted A2 receipt")
        data = stream.read(MAX_RECEIPT + 1)
    need(len(data) == info.st_size, "A2 receipt changed while reading")
    return json.loads(data), data


def wait_for_result(native_job, native_machine, stdout, expected_job, expected_slot, ticket):
    """Keep this native job attached to its existing STDOUT until its owner seals a result.

    Callers derive ads from the real starter scratch fd and verify its UID, parent and
    native output fd. The job supplies no paths, commands, or owner launch triggers.
    """
    need(matches(native_job, ticket.signature) and matches(
        native_machine, {"name": LONG, "@@NAMESPACE@@generation": GEN}),
        "native A2 claim, resources and owner do not match")
    need(expected_job == ticket.job and expected_slot == LONG, "one protected native result stream")
    need(ticket.admissible(int(time.time())), "native A2 worker entered after its allowed start")
    # ro managed directory deployment must be independently proved outside the EP.
    need(os.statvfs(MANAGED).f_flag & os.ST_RDONLY, "expected role's results mount read-only")
    root = os.open(MANAGED, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(root)
        need(info.st_uid == 0 and not info.st_mode & 0o022, "isolated result mount owner")
        while time.time() < ticket.opens + RETURN_SECONDS:
            try:
                outcome, _ = read_sealed(root, "terminal.json")
            except FileNotFoundError:
                time.sleep(.5)
                continue
            need(matches(outcome, {"run_id": ticket.run, "global_job_id": ticket.job,
                                   "slot": LONG, "starts": 1, "contract_sha256": ticket.binding_hash}),
                 "terminal result belongs to another run or native job")
            need(set(outcome) == {"schema", "run_id", "global_job_id", "slot", "starts",
                                  "contract_sha256", "invocation_id", "status", "result_sha256",
                                  "result_bytes"}
                 and outcome.get("schema") == "@@NAMESPACE@@.a2-native-result/1"
                 and outcome.get("status") in ("complete", "preserved-partial", "launch-failed")
                 and isinstance(outcome.get("result_sha256"), str)
                 and SHA.fullmatch(outcome["result_sha256"])
                 and isinstance(outcome.get("invocation_id"), str)
                 and re.fullmatch("[a-f0-9]{32}", outcome["invocation_id"])
                 and type(outcome.get("result_bytes")) is int and outcome["result_bytes"] >= 0,
                 "only the bounded same-run result receipt may reach native stdout")
            stdout.write(json.dumps(outcome, sort_keys=True).encode("ascii") + b"\n")
            stdout.flush()
            return 0 if outcome["status"] == "complete" else 65
        raise ValueError("managed same-run result absent at the original return deadline")
    finally:
        os.close(root)

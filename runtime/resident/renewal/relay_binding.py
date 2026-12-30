"""Change ONLY the four process references. The base hot contract remains immutable.
Invoked under the controller's native, transport and queue locks, before any cut intent.
"""
from hashlib import sha256
import os
import re
import time

from contract import MAX_TTL
from joint import ADMIN, GEN, decode, encoded, pinned
from coexist import matches, need
from protected_io import write

SITES = ("mac", "nodeb")
FIELDS = ("gateway_pids", "tls_pids")
HEX = re.compile("[0-9a-f]{64}")
BATCH = re.compile(r"b(?:[0-9]{6}|[0-9]{10})")


def ids(data):
    pair = {name: data[name] for name in FIELDS}
    for mapping in pair.values():
        need(set(mapping) == set(SITES) and all(type(pid) is int and pid > 1 for pid in mapping.values()),
             "incomplete pair")
    need(all(pair[FIELDS[0]][s] != pair[FIELDS[1]][s] for s in SITES), "two roles have the same PID")
    return pair


def prior(window, law):
    """No source of authority other than the sealed installation and current controller order."""
    path = window.scope/"relay-pids.json"
    if not os.path.lexists(path):
        return law, None
    receipt = decode(pinned(path))
    need(receipt["sha256"] == sha256(encoded(receipt["record"])).hexdigest(), "partial relay receipt")
    record = receipt["record"]
    need(matches(record, {"generation": GEN, "order": window.order["go"],
                          "runtime": window.order["a2_hot_runtime_sha256"]})
         and BATCH.fullmatch(record["batch"]) and HEX.fullmatch(record["pair"])
         and type(record["at"]) is int and 0 < record["at"] <= time.time(), "wrong PID receipt")
    return {**law, **ids(record["selected"])}, record


def candidate(notes, batch, law, now, end):
    need(set(notes) == set(SITES), "both sites required")
    selected, hashes = {k: {} for k in FIELDS}, set()
    for site, row in notes.items():
        loaded, pointer = row["loaded"], row["pointer"]
        need(matches(row, {"site": site, "generation": GEN, "locator_end": law["locator_until"]})
             and 0 <= now-row["observed_at"] < 30 and 0 <= now-loaded["at"] <= 70
             and loaded["active"] == pointer["active"] == batch and loaded["accepted"] == [batch]
             and row["pointer_hash"] == loaded["pointer_sha256"]
             and HEX.fullmatch(row["pointer_hash"]), "expected one active identity and no overlap")
        epochs = [item for item in pointer["epochs"] if item["transport_not_after"] > now]
        need(len(epochs) == 1 and matches(epochs[0], {"batch": batch})
             and type(epochs[0]["issued_at"]) is int and type(epochs[0]["expires_at"]) is int
             and epochs[0]["issued_at"] <= now < epochs[0]["transport_not_after"] == end-60
             and end <= epochs[0]["expires_at"] <= min(law["locator_until"],epochs[0]["issued_at"]+MAX_TTL)
             and HEX.fullmatch(epochs[0]["pair_sha256"]), "identity drift")
        hashes.add(epochs[0]["pair_sha256"])
        selected["gateway_pids"][site] = row["gateway_pid"]
        selected["tls_pids"][site] = loaded["pid"]
    need(len(hashes) == 1, "different pair on other site")
    return ids(selected), hashes.pop()


def refresh(window, prod, base, batch, end, where, deadline, inspect, guard):
    """No automatic unit restarts. One authorized adoption of existing replacements per batch.
    inspect() verifies manager, owner, exact argv, program seals, locator, pointer and loaded PID.
    guard() verifies no conflicting cut, job, transfer, gate or revocation under the existing locks.
    """
    from relay_pin import PERMIT
    law, previous = prior(window, base)
    need(PERMIT == (window.order["go"], window.order["a2_hot_runtime_sha256"], 1),
         "no operator authorization to adopt relays")
    need(BATCH.fullmatch(batch) and 0 < time.time() < deadline <= end, "stale window")
    def check():
        need(not any(os.path.lexists(p) for p in (ADMIN/"ROTATION-PAUSE", ADMIN/"STOP",
             where/"a2-hot-attempt.json", where/"activation.json", where/"a2-hot-rollback-intent.json",
             window.scope/"FAILED.json")), "pending or stopped")
        need(time.time()+15 < deadline and prod.supervisor.pending() is None and prod.supervisor.queue() == [],
             "must be cold for relay replacement")
        need(guard() is True, "requires empty transfer ledger, closed matchers and original current activation")
    check()
    first = candidate(inspect(), batch, law, time.time(), end)
    if ids(law) == first[0]:
        return law
    need(previous is None or previous["batch"] != batch, "one replacement already applied")
    check()
    second = candidate(inspect(), batch, law, time.time(), end)
    need(first == second, "unstable relay identity")
    check()
    need(prior(window, base)[1] == previous, "another binding won")
    record = dict(generation=GEN, order=window.order["go"], runtime=window.order["a2_hot_runtime_sha256"],
                  previous=ids(law), selected=second[0], pair=second[1], batch=batch,
                  at=int(time.time()))
    envelope = encoded({"record": record, "sha256": sha256(encoded(record)).hexdigest()})
    path = window.scope/"relay-pids.json"
    # The pointer is the only commit. Archive the prior committed map, never an uncommitted candidate.
    if previous is not None:
        archive = window.scope/("relay-pids-"+previous["batch"]+".json")
        content = pinned(path)
        if not os.path.lexists(archive):
            write(archive, content)
        need(pinned(archive) == content, "prior relay archive conflict")
    write(path, envelope, replace=True)
    rebound, committed = prior(window, base)
    need(committed == record and candidate(inspect(), batch, law, time.time(), end) == second,
         "relay changed after binding, no cut")
    return rebound

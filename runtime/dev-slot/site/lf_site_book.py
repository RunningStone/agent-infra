"""The shared ledger as the site service uses it, plus the one file @@DEFAULT_TEAM@@ reads: dev-occupancy.json.
Both change under the same eval-long/site.lock. @@DEFAULT_TEAM@@ never needs the ledger itself."""
import os
from contextlib import contextmanager
from pathlib import Path

from lf_booking_put import swap
from lf_protocol import GEN, encode
from lf_store import Booking

SCHEMA = "@@NAMESPACE@@.lf-dev-occupancy/1"


def seen_memory(row):
    """anon + shmem of the last sample, for people to read. @@DEFAULT_TEAM@@ does not subtract it. Never memory.current."""
    s = row.get("last_memory") or {}
    return s.get("anon", 0) + s.get("shmem", 0)


def occupancy(ledger, db, now):
    """Exactly the fields lf_eval_light reads. Phases other than ACTIVE cost @@DEFAULT_TEAM@@ the full peak."""
    jobs = []
    for e in ledger["entries"]:
        if e["kind"] == "lf_dev" and e["phase"] != "RETAINED":
            row = db["runs"].get(e["run"], {})
            jobs.append(dict(run=e["run"], contract_sha256=e["contract_sha256"], phase=e["phase"],
                             threads=sorted(set(e["protected_threads"]) | set(e["cores"])),
                             cpus=len(e["cores"]), memory_peak_bytes=e["memory_peak_bytes"],     # the ticket's size, not the slot's
                             memory_seen_bytes=seen_memory(row) if e["phase"] == "ACTIVE" else 0))
    return dict(schema=SCHEMA, generation=GEN, at=now, revision=ledger["revision"], jobs=jobs)


class SiteBook(Booking):
    """Order of writes: a new or changed step is in the file before the ledger commits, so before any start.
    A finished step leaves the file only once its release is already committed, at the next hold of the lock."""
    def __init__(self, state, occupancy_path, clock, alert=lambda exc: None):
        super().__init__(state)
        self.path, self.clock, self.alert, self.current, self.last = Path(occupancy_path), clock, alert, None, None

    def write(self, view):
        if self.last is None or view["jobs"] != self.last["jobs"] or view["at"]-self.last["at"] >= 5 or not self.path.exists():
            self.last = None
            swap(self.path, encode(view), 0o444)
            self.last = view

    @contextmanager
    def atomic(self, expected_revision=None, *, held=None):
        with super().atomic(expected_revision, held=held) as (ledger, db):
            self.current = db
            before = occupancy(ledger, db, self.clock())
            try:
                self.write(before)
            except OSError as exc:                              # the file goes stale: @@DEFAULT_TEAM@@ then charges the full share
                self.alert(exc)
            try:
                yield ledger, db
                after = occupancy(ledger, db, self.clock())
                kept = {j["run"] for j in after["jobs"]}
                gone = [j for j in before["jobs"] if j["run"] not in kept]
                if after["jobs"] != before["jobs"] and not (gone and not after["jobs"]):
                    self.write(dict(after, jobs=after["jobs"]+gone))    # a failure here aborts the transaction
            finally:
                self.current = None

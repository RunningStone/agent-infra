"""One shared peak budget. No gate may cache a positive check across reserve or start."""
import os
from copy import deepcopy
from collections import defaultdict
from lf_protocol import (MIB, GIB, isint, exact, need, digest, fields, same, valid, SHA, RUN,
                         LONG, SHORT, SLOTS, NODEB_ALLOCATABLE, Wait, decode, encode)
from lf_store import Booking

KINDS = {"eval_long": LONG, "eval_short": SHORT, "lf_dev": SLOTS["nodeb"]}
# The v1 installation papers and initial ledger keep this value for v2.2.12.
LEGACY_RUNNER_PEAK = 6*GIB


def host_guard(facts):
    for k in ("cpu", "memory", "gpu"):
        values = facts.get(k)
        need(type(values) is list and len(values) == 3 and all(isint(i, 0, 10000) for i in values),
             "Mac host sample missing: " + k)
        need(sum(values) < 8000, "Mac host threshold: " + k)


def mac_exit(c, receipt, unclaimed=False):
    evidence = receipt["mac_evidence"]
    exact(evidence, "mode runner_done tree_empty workspace_clean observed_at samples_sha256")
    mode = {"A":"sampled_no_hard_limit", "B":"colima_hard_limit"}[c["mac_tier"]]
    need(evidence["mode"] == mode and type(evidence["runner_done"]) is bool
         and valid(evidence["samples_sha256"], SHA) and isint(evidence["observed_at"], 1), "Mac mode")
    if not (evidence["tree_empty"] is True and evidence["workspace_clean"] is True
            and (evidence["runner_done"] or unclaimed)):
        raise Wait("Mac workspace or runner not released")
    return "采样值，没有硬上限" if c["mac_tier"] == "A" else "Colima 限额容器"


def available(ok, reason):
    if not ok:
        raise Wait(reason)


def memory_reservation(row, facts):
    if row["kind"] == "runner_base":
        if row["phase"] != "ACTIVE":
            return 0
        peak = facts.get("runner_memory_max_bytes")
        available(isint(peak, 1), "Runner memory.max sample missing or invalid")
        return peak
    return max(row["memory_peak_bytes"] - (row["memory_seen_bytes"] or 0), 0)


def assess(ledger, booking, facts, now, candidate=None, *, reserved_short=None, registered=False):
    """Require fresh attribution of memory and device bytes inside the caller's site lock.
    registered: this seat's cores were idle when they were written into the ledger, and stay its own. Other programs that touch
    them for a moment no longer count; one of our own jobs on them still does. Everything else is checked as before."""
    exact(ledger, "site revision observed_at booking_sha256 route_epoch runner_mode entries")
    exact(booking, "schema observed_at until unrealized_memory unrealized_root unrealized_data "
                   "unrealized_cores io_ceiling_pct peer_clearance")
    need(ledger["site"] == "nodeb" and booking["schema"] == "@@NAMESPACE@@.eval-bookings/1"
         and ledger["booking_sha256"] == digest(booking) and isint(booking["observed_at"], now-900, now)
         and isint(booking["until"], now+1, now+1800) and isint(booking["io_ceiling_pct"],1,100)
         and all(isint(booking["unrealized_"+s]) for s in ("memory","root","data","cores")), "STALE booking")
    need(isint(facts["observed_at"], now-3, now) and isint(facts["manager_cores"])
         and facts["peer_clear"] is True
         and facts["attribution_verified"] is True and facts["sources_disjoint"] is True,
         "unconfirmed sample/coordination")
    root, data = facts["root_device"], facts["data_device"]
    need(all(valid(d) for d in (root, data)) and all(isint(facts[k]) for k in
         ("memory_available", "swap_free", "root_used", "root_available", "data_available")), "host counters")
    if root == data:
        need(facts["root_available"] == facts["data_available"], "same filesystem counters differ")
    delta = defaultdict(int)
    delta[root] += booking["unrealized_root"]
    delta[data] += booking["unrealized_data"]
    ram = booking["unrealized_memory"]
    occupied, keys, slots = set(), set(), set()
    active = []
    for row in ledger["entries"]:
        exact(row, "kind run contract_sha256 slot phase cores protected_threads memory_peak_bytes "
                   "memory_seen_bytes devices until")
        kind, run = row["kind"], row["run"]
        need(kind in set(KINDS) | {"runner_base","runner_fixed","other"} and valid(run, RUN)
             and valid(row["contract_sha256"], SHA) and run not in keys, "unknown or duplicate booking")
        keys.add(run)
        need(row["phase"] in ("RESERVED", "ACTIVE", "EXITING", "RETAINED"), "phase")
        if row["phase"] != "RETAINED":
            available(isint(row["until"], now+1), "outstanding expired booking")
            if kind in KINDS:
                need(row["slot"] == KINDS[kind] and row["slot"] not in slots, "duplicate slot")
                slots.add(row["slot"])
                active.append(row)
                ram += 128*MIB
                delta[root] += 32*MIB
            if kind == "runner_fixed":
                need(ledger["runner_mode"] == "FIXED", "double charging fixed share")
        used = row["memory_seen_bytes"]
        need(isint(row["memory_peak_bytes"]) and (used is None or isint(used)), "memory attribution")
        ram += memory_reservation(row, facts)
        devs = set()
        for item in row["devices"]:
            exact(item, "device peak_bytes seen_bytes")
            d = item["device"]
            need(d in (root, data) and d not in devs and isint(item["peak_bytes"])
                 and (item["seen_bytes"] is None or isint(item["seen_bytes"])), "device attribution")
            devs.add(d)
            delta[d] += max(item["peak_bytes"]-(item["seen_bytes"] or 0), 0)
        cpu = set()
        for core in row["cores"]:
            need(isint(core,0,65535), "core")
            group = set(facts["siblings"][str(core)])
            need(core in group and not cpu & group and all(isint(x,0,65535) for x in group), "SMT collision")
            cpu.update(group)
        need(type(row["protected_threads"]) is list and
             all(isint(n,0,65535) for n in row["protected_threads"]), "invalid SMT protection")
        cpu.update(row["protected_threads"])
        available(not cpu & occupied, "physical core conflict")
        occupied.update(cpu)
    if reserved_short is not None:
        # The caller additionally rechecks immutable binding and the local permit
        # before it can advance this existing reservation.
        need(candidate in (None, reserved_short) and
             any(r["run"] == reserved_short and r["kind"] == "eval_short" and
                 r["phase"] == "RESERVED" for r in active), "unconfirmed short reservation")
    if candidate is not None:
        own = [r for r in active if r["run"] == candidate]
        need(len(own) == 1 and own[0]["phase"] == "RESERVED", "candidate not reserved")
        allowed = {n for n in facts["idle_cores"] if n in NODEB_ALLOCATABLE}
        if registered:
            need(own[0]["kind"] == "lf_dev" and "held_threads" in facts, "unconfirmed seat registration")
            available(facts["held_threads"] is not None, "cores of our other jobs not known")
            taken = set(own[0]["cores"])|set(own[0]["protected_threads"])
            available(not taken & set(facts["held_threads"]), "cores promised to another job")
        elif reserved_short is None:
            available(set(own[0]["cores"]) <= allowed, "cores not idle")
        free = set()
        for n in allowed:
            group = frozenset(facts["siblings"][str(n)])
            need(n in group, "topology")
            if not group & occupied:
                free.add(group)
        if reserved_short is None:
            available(len(free) >= booking["unrealized_cores"] + facts["manager_cores"], "other CPU reservations")
        peers = [r for r in active if r["run"] != candidate]
        available(all(r["phase"] == "ACTIVE" for r in peers), "other launch/retirement")
        need(facts["coexist_approved"] is True and facts["all_swap_disabled"] is True,
             "independent co-run approval/swap")
    memory = facts["memory_available"]-ram
    root_after = facts["root_available"]-delta[root]
    data_after = facts["data_available"]-delta[data]
    available(memory >= 40*GIB, "memory after reservations below 40 GiB")
    available(facts["swap_free"] > 0, "no free host swap")
    available(4*(facts["root_used"]+delta[root]) < 3*(facts["root_used"]+facts["root_available"]),
              "root disk would reach 75%")
    available(root_after >= 20*GIB, "root disk below 20 GiB free")
    available(data_after >= 4*GIB, "target disk below 4 GiB free")
    for k in ("root_io_pct","data_io_pct"):
        available(type(facts[k]) in (float,int) and 0 <= facts[k] < float("inf")
                  and (reserved_short is not None or facts[k] < booking["io_ceiling_pct"]), k)
    return dict(memory_after=memory, root_after=root_after, data_after=data_after, device_delta=dict(delta))


def lf_row(c, r, ledger, facts):
    need(ledger["runner_mode"] == "METERED" and same(ledger["route_epoch"], c["route_epoch"]), "route")
    base = [e for e in ledger["entries"] if e["kind"] == "runner_base" and e["phase"] == "ACTIVE"]
    need(len(base) == 1 and base[0]["memory_seen_bytes"] in (None, 0) and r["runner_scope"] == "SEPARATE",
         "independent Runner reservation")
    ram = c["limits"]["memory_mib"]*MIB
    need(ram > 0 and set(r["cores"]).isdisjoint(r["protected_threads"]), "base share or protected core")
    siblings = set()
    for n in r["cores"]:
        family = set(facts["siblings"][str(n)])
        need(family == {n, n+12} and n+12 in r["protected_threads"], "wrong seat topology")
        siblings.update(family-{n})
    devices = defaultdict(int)
    devices[facts["root_device"]] += r["root_mib"]*MIB
    devices[facts["root_device"]] += c["limits"]["disk_mib"]*MIB
    return dict(kind="lf_dev", run=c["allocation_id"], contract_sha256=digest(c), slot=c["slot"],
                phase="RESERVED", cores=r["cores"], protected_threads=sorted(siblings),
                memory_peak_bytes=ram, memory_seen_bytes=0, until=r["until"],
                devices=[dict(device=d,peak_bytes=n,seen_bytes=0) for d,n in sorted(devices.items())])


def reserve(ledger, c, reservation, sample, clock, existing=False, *, own_box=False):
    """sample is a trusted site reader, not a request field. Called under the same lock as @@DEFAULT_TEAM@@. own_box: the site has proved that the
    empty unit which is alive now was started for this very ticket. It is not booked yet, so the trial ceiling would count it a second time."""
    current = decode(encode(ledger))
    booking, facts = sample(current)
    now=clock()
    need(booking["peer_clearance"] == reservation["peer_clearance"], "other coordination")
    run = c["allocation_id"]
    # A check or quote cannot reserve room across transactions. Recheck
    # the trial ceiling at arm, permit and enter, excluding only this seat.
    try:
        import trial_budget
        reason = trial_budget.refusal(c["limits"]["cpus"], c["limits"]["memory_mib"],
                                      seat_run=run if existing else None,
                                      own_box=own_box is True and not any(row["kind"] == "lf_dev" and row["phase"] != "RETAINED"
                                                                          for row in current["entries"]))
    except Exception as exc:
        raise Wait("trial budget not readable: "+type(exc).__name__) from exc
    if reason is not None:
        raise Wait(reason)
    for row in current["entries"]:
        if row["kind"] in KINDS and row["phase"] != "RETAINED" and row["run"] != run:
            # @@DEFAULT_TEAM@@ that came after this seat was registered was admitted beside its whole peak, so the seat keeps its place.
            available(row["kind"] != "lf_dev" and (existing or row["run"] in reservation["coexist"]),
                      "new reservation since offer: "+row["run"])
    expected = lf_row(c, reservation, current, facts)
    if existing:
        stored, = [row for row in current["entries"] if row["run"] == run]
        need(same(stored, expected), "reservation changed")
    else:
        current["entries"].append(expected)
    current["entries"].sort(key=lambda r:(r["kind"],r["run"],r["contract_sha256"]))
    current["observed_at"] = now
    remaining = assess(current, booking, facts, now, run, registered=existing)
    ledger.update(current)
    return remaining


def phase(ledger, c, target):
    row, = [r for r in ledger["entries"] if r["run"] == c["allocation_id"]]
    need(row["contract_sha256"] == digest(c), "foreign booking")
    if row["phase"] == target:
        return
    need(target in {"RESERVED":{"ACTIVE","EXITING"}, "ACTIVE":{"EXITING"},
                    "EXITING":{"RETAINED"}}.get(row["phase"], set()), "booking direction")
    row["phase"] = target
    if target == "RETAINED":
        row.update(cores=[], protected_threads=[], memory_peak_bytes=0, memory_seen_bytes=0)
        for d in row["devices"]:
            # Future staging is separately retained before this transition.
            d["peak_bytes"] = d["seen_bytes"] or 0


def sample_parallel(long_resources, target):
    """Actual parallel r2 read-only Linux sampler. No remote client and no write path."""
    prior=long_resources.booked(False)
    view = long_resources.facts(target)
    def device(path):
        d = os.stat(path).st_dev
        return str(os.major(d))+":"+str(os.minor(d))
    view.update(root_device=device("/"),data_device=device(target))
    need(same(long_resources.booked(False),prior),"booking changed while sampling")
    return prior,view


class StationSampler:
    """Collect the parallel r2 sample inside site.lock. Permit/attribution comes from an independent local reader."""
    def __init__(self,resources,target,attributed,management_cores):
        need(isint(management_cores),"missing management cores")   # 0: management runs on 10 and 11, which nobody is given
        self.r,self.target,self.attributed,self.manager=resources,target,attributed,management_cores

    def __call__(self,ledger):
        booking,facts=sample_parallel(self.r,self.target)
        need(ledger["booking_sha256"]==digest(booking),"different site booking")
        # Also the ones that are busy this second: the cores picked for a seat a moment ago may be among them, and that is a wait, not an error.
        cores=set(facts["idle_cores"])|set(NODEB_ALLOCATABLE)
        for row in ledger["entries"]:
            cores.update(row["cores"])
        topology={}
        for n in cores:
            family=self.r.sibling_set(n)
            need(n in family and all(isint(cpu,0,65535) for cpu in family),"invalid CPU family")
            for s in family:
                need(s not in topology or topology[s]==family,"inconsistent topology")
                topology[s]=family
        facts.update(siblings={str(n):sorted(family) for n,family in topology.items()},manager_cores=self.manager)
        proof=self.attributed(deepcopy(ledger),deepcopy(booking),deepcopy(facts))
        exact(proof,"at sample_sha256 ledger_sha256 peer_clear attribution_verified sources_disjoint "
                    "coexist_approved all_swap_disabled measured")
        need(same(proof["at"],facts["observed_at"]) and proof["sample_sha256"]==digest(facts)
             and proof["ledger_sha256"]==digest(ledger) and type(proof["measured"]) is dict,
             "sample identity")
        for flag in ("peer_clear","attribution_verified","sources_disjoint","coexist_approved","all_swap_disabled"):
            facts[flag]=proof[flag]
        need(set(proof["measured"])<={r["run"] for r in ledger["entries"]},"unknown attribution")
        for row in ledger["entries"]:
            measured=proof["measured"].get(row["run"])
            if row["phase"]=="RETAINED":
                continue
            if measured is not None:
                exact(measured,"contract_sha256 memory_bytes devices")
                need(measured["contract_sha256"]==row["contract_sha256"] and
                     type(measured["devices"]) is dict and
                     set(measured["devices"])<={d["device"] for d in row["devices"]},"other reservation")
            if row["kind"] == "runner_base":
                continue                                         # preserve the legacy identity written at installation
            if row["phase"]=="RESERVED":
                row["memory_seen_bytes"]=0
                for d in row["devices"]:
                    d["seen_bytes"]=0
                continue
            row["memory_seen_bytes"]=None if measured is None else measured["memory_bytes"]
            for d in row["devices"]:
                d["seen_bytes"]=None if measured is None else measured["devices"].get(d["device"])
        return booking,facts


def eval_transition(book, action, expected_row, reader, clock, verify, expected_revision=None):
    """@@SEAT_ADAPTER@@ adapter called by both @@DEFAULT_TEAM@@ lanes on the exact same Booking. No direct write to site.json."""
    need(action in ("check","arm","start","exit","free") and expected_row["kind"] in
         ("eval_long","eval_short") and expected_row["phase"]=="RESERVED", "unknown @@DEFAULT_TEAM@@ operation")
    with book.atomic(expected_revision) as (ledger,db):
        work=decode(encode(ledger))
        need(verify(action,expected_row,work) is True, "@@DEFAULT_TEAM@@ signed peak or exit proof missing")
        rows=[row for row in work["entries"] if row["run"]==expected_row["run"]]
        if action in ("arm","check"):
            need(not rows,"already reserved")
            work["entries"].append(expected_row)
            work["entries"].sort(key=lambda r:(r["kind"],r["run"],r["contract_sha256"]))
        else:
            row,=rows
            need(fields(row,{k:expected_row[k] for k in ("run","kind","slot","contract_sha256","cores",
                 "memory_peak_bytes","until")}),"@@DEFAULT_TEAM@@ identity changed")
            need(row["phase"]=={"start":"RESERVED","exit":"ACTIVE","free":"EXITING"}[action],"@@DEFAULT_TEAM@@ transition")
        booking,facts=reader(work)
        now=clock()
        if action in ("check","arm","start"):
            available(work["runner_mode"] in ("METERED","FIXED"),"runner mode")
            if expected_row["kind"]=="eval_long":
                available(not any(e["kind"]=="eval_short" and e["phase"]!="RETAINED"
                                  for e in work["entries"]),"long after short")
            view=assess(work,booking,facts,now,expected_row["run"])
            if action=="start":
                row["phase"]="ACTIVE"
        else:
            row["phase"]="EXITING" if action=="exit" else "RETAINED"
            if action=="free":
                row.update(cores=[],protected_threads=[],memory_peak_bytes=0,memory_seen_bytes=0)
                for d in row["devices"]:
                    d["peak_bytes"]=d["seen_bytes"] or 0
            try:
                view=assess(work,booking,facts,now)
            except (Wait,ValueError) as exc:
                view=dict(eligible=False,reason=str(exc))
        work["observed_at"]=now
        if action!="check":
            ledger.update(work)
    return dict(revision=ledger["revision"],view=view)


def refresh_booking(book, expected_revision, expected_hash, approved, verify, now):
    """Replace the disjoint external projection without reopening a pending quota handoff."""
    with book.atomic(expected_revision) as (ledger,db):
        need(ledger["booking_sha256"]==expected_hash and digest(db["booking"])==expected_hash,
             "stale booking preimage")
        need(db["admission"]!="FROZEN" and verify(approved,ledger) is True, "booking not cleared")
        need(approved["schema"]=="@@NAMESPACE@@.eval-bookings/1" and isint(approved["observed_at"],now-900,now)
             and isint(approved["until"],now+1,now+1800),"expired booking")
        db["booking"]=approved
        ledger.update(booking_sha256=digest(approved),observed_at=now)
    return ledger["revision"]

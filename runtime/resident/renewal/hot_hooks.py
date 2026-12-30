"""A2 interface for the one existing renewal lifecycle; holds no lock of its own."""
import json
import os
import time

from coexist import GEN, LONG, SHORT, Ticket, active_long, need
from joint import ADMIN, STATE, approved, call_site, decode, pinned, put

MAC_SHORT = "slot1@@@LOCAL_MACHINE@@"
SLOTS = {MAC_SHORT, SHORT, LONG}


def get_held():
    try:
        a, scope = approved()
        record = decode(pinned(STATE/a["run"]/"native-held.json"))
    except FileNotFoundError:
        return None
    t = Ticket(**record["ticket"])
    need(t.binding_hash == scope["contract_sha256"], "same original A2 native receipt")
    return t, scope


def before_rotate(supervisor, site_locators, rotation, record_dir):
    """Existing controller calls while holding the original mutation lock with new intake paused."""
    rows = supervisor.queue()  # Never use the admission view for a cut.
    need(not supervisor.admission_open() and set(site_locators) == {"mac","nodeb"},
         "existing admission and dual route fence must be present")
    need(all(s["generation"] == GEN and s["lanes"] == ["C","S","E"]
             and s["port"] == 19641 and s["unchanged_roles"] is True and 0 <= time.time()-s["observed_at"] < 30
             for s in site_locators.values()), "fixed and current physical locators")
    claim = get_held()
    for row in rows:
        if row["jobstatus"] == 5 and row["numjobstarts"] == 0 and not row.get("remotehost"):
            continue
        need(claim is not None, "active short or foreign job; defer renewal mutation")
        t, scope = claim
        actual = decode(pinned(ADMIN/"runtime-owners"/(t.run+".json")))
        need(active_long(t,row,actual) and int(time.time()) < actual["return_by"]
             <= min(s["locator_until"] for s in site_locators.values()),
             "preserve the same independent owner or defer")
    if claim is not None:
        t, scope = claim
        closed = call_site("gate-close", {"scope":scope, "global_job_id":t.job}, timeout=14)
        need(closed == {"closed":True,"global_job_id":t.job}, "long matcher closure must read back")
    # No issue, profile activation, daemon stop or reopen is performed by this callback.
    put(record_dir/"a2-before-rotate.json", {"generation":GEN,"rotation":rotation,
        "full_queue_ids":[r["globaljobid"] for r in rows], "sites":site_locators, "long_matcher_closed":True})


def after_rotate(previous, prepared, committed, record_dir):
    """Leave long match closed; existing loop can release only freshly authorized Held."""
    context = decode(pinned(record_dir/"a2-before-rotate.json"))
    new = context["rotation"]
    need(set(prepared) == set(committed) == {"mac","nodeb"} and
         len({row["pair_sha256"] for row in prepared.values()}) == 1, "one approved overlap pair")
    for site in prepared:
        old = context["sites"][site]
        p, c = prepared[site], committed[site]
        need(p["old"] == previous and p["next"] == new and p["site"] == site
             and p["loaded_dual_overlap"] is True and p["pid"] == old["tls_pid"]
             and c["active"] == new and c["tls_pid"] == old["tls_pid"]
             and c["gateway_pid"] == old["gateway_pid"], "same physical runtime through promotion")
    put(record_dir/"a2-after-rotate.json", {"generation":GEN,"rotation":new,
        "long_matcher_closed":True,"same_processes":True})


def cold_rollback(supervisor, transfer_pending):
    """Strict read-only rollback eligibility, followed by caller's original runtime lease checks."""
    need(not supervisor.admission_open() and transfer_pending is False and supervisor.queue() == [],
         "full queue and transfers must be cold")
    constraint = 'Machine =?= "@@REMOTE_MACHINE@@" || Machine =?= "@@LOCAL_MACHINE@@"'
    ads = supervisor.rows("condor_status", ["-constraint", constraint],
        "Name State Activity LastHeardFrom @@NAMESPACE_UPPER@@Admission @@NAMESPACE_UPPER@@LongAdmission AuthenticatedIdentity")
    expected = {MAC_SHORT: "stock-ep-mac@compute.internal", SHORT:"@@REMOTE_EP_IDENTITY@@@compute.internal",
                LONG:"@@REMOTE_EP_IDENTITY@@@compute.internal"}
    need(len(ads) == 3 and {ad["name"] for ad in ads} == SLOTS, "must see both NODEB slots and Mac slot")
    now = int(time.time())
    for ad in ads:
        need((ad["state"],ad["activity"]) == ("Unclaimed","Idle")
             and ad["@@NAMESPACE@@admission"] is False
             and (ad.get("@@NAMESPACE@@longadmission") is False if ad["name"] == LONG
                  else ad.get("@@NAMESPACE@@longadmission", False) is False)
             and 0 <= now - ad["lastheardfrom"] <= 60
             and ad["authenticatedidentity"] == expected[ad["name"]], "exact cold-slot state")
    return {"schedd":supervisor.schedd(),"full_queue":0,"cold_slots":sorted(SLOTS),"protected_claims":0}

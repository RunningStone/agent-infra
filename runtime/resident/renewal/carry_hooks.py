"""Renewal wiring, intentionally independent of the old transport writer and its locks."""
import json
import os
import time
from hashlib import sha256
from pathlib import Path

import long_carry
from long_notices import notice
import relay_binding
import renewal_clock
from coexist import GEN, LONG, SHORT, matches, need
from joint import ADMIN, decode, pinned
from protected_io import save
from renewal_reads import Budget


def cut_record(path):
    """What the cut itself has written with contract.put_json, which leaves 0600. All other checks of pinned stay."""
    return decode(pinned(path,65536,0o600))


def attach(sup, deadline, where):
    # This supervisor instance is local to the cut, not the resident process.
    def note(value):
        save(where/("renewal-read-"+str(time.time_ns())+".json"),value)
    need(not getattr(sup,"renewal_reads",None),"double renewal wrapper")
    sup.renewal_reads=Budget(deadline,note)


def check(sup, until, where):
    try:
        return long_carry.inspect(sup,until)
    except (OSError,ValueError,TypeError,KeyError) as exc:
        # Only before the first write. Never treat an unreadable row as an empty queue.
        # Leave evidence once per original batch, not once per polling interval.
        path = where/"long-deferred.json"
        if not os.path.lexists(path):
            save(path,dict(at=int(time.time()),failure=type(exc).__name__))
        notice(path,"long-deferred",failure=type(exc).__name__)
        return None


def before(sup,locators,batch,where,initial):
    need(not sup.admission_open() and set(locators)=={"mac","nodeb"},"no protected pause")
    need(all(matches(e,dict(generation=GEN,lanes=["C","S","E"],port=19641,unchanged_roles=True))
             and 0<=time.time()-e["observed_at"]<30 for e in locators.values()), "unproved locator")
    limit=min(e["locator_until"] for e in locators.values())
    seed=cut_record(where/"a2-hot-rollback-inputs.json")
    need(initial["ids"]==seed["job_ids"] and initial.get("peers",{})==seed.get("peers",{}),
         "different lock-side inventory")
    # An unstarted ticket may be missing its local receipt. Keep it inert even
    # if that receipt is reconstructed after we reopen the submission path.
    import peers
    peers.pin_waiting(initial)
    result=_settled(sup,limit,initial,phase="before")
    need(set(result["ids"]) <= set(seed["job_ids"]), "queue grew during pause")
    save(where/"a2-before-rotate.json",dict(generation=GEN,rotation=batch,sites=locators,
         long_matcher_closed=True,full_queue_ids=result["ids"],carry=result,locator=limit))


def after(sup,where,batch):
    context=long_carry.file(where/"a2-before-rotate.json")
    need(matches(context,dict(generation=GEN,rotation=batch,long_matcher_closed=True))
         and not sup.admission_open(),"wrong cut")
    current=_settled(sup,context["locator"],context["carry"])
    save(where/"long-after-rotate.json",dict(rotation=batch,generation=GEN,carry=current))


def _settled(sup,locator,previous,**options):
    # One allowance for both sides, irrespective of how many peers are finishing.
    # Keep the native timeout credit and the existing cut deadline independent.
    import dev_hooks as dev
    budget=sup.renewal_reads
    start=time.monotonic()
    end=None
    while True:
        try:
            result=long_carry.inspect(sup,locator,previous=previous,**options)
        except (long_carry.Settling,dev.Settling):
            end=start+budget.settle_left
            if time.monotonic()+2>=end or budget.remaining()<=36:
                raise
            time.sleep(2)
            need(not sup.admission_open(),"lost the original admission pause")
            if time.monotonic()>=end or budget.remaining()<=36:
                raise
            continue
        if end is not None:
            budget.settle_left=end-time.monotonic()
            need(budget.settle_left>0 and budget.remaining()>36,"late settlement evidence")
        return result


def anchor_context(hot, window, prod, law, previous, end):
    # Never commit a binding from --check or during first start. The regular cut checks again.
    deadline=min(end-45,int(time.time())+120)
    req=hot.request(law,deadline)
    _,notes=relay_context(hot,window,prod,law,req,previous,end,window.scope,deadline,preview=True)
    return notes


def relay_context(hot, window, prod, law, req, previous, end, where, deadline, *, preview=False):
    """Normal path checks the original IDs. No discovery on network timeout or a failed mutation."""
    try:
        return law,hot.await_contexts(req,previous)
    except hot.RemoteFailure as exc:
        if exc.action!="inspect" or exc.reason!="hot-host-refused":
            raise
    need(not os.path.lexists(hot.ROOT/"REVOKED.json"), "revoked")
    def guard():
        active=hot.read_json(hot.ROOT/previous/"activation.json")
        need(matches(active,dict(generation=GEN,batch=previous,common_not_after=end,renew_at=end-1200))
             and active["activated_at"]<=time.time()<end and not window.pending()
             and not os.path.lexists(hot.ROOT/"REVOKED.json"),"changed activation")
        state=long_carry.inspect(prod.supervisor,law["locator_until"])
        need(state["phase"] in ("idle","retired") and state["ids"]==[], "possible transfer")
        for role in ("mac","nodeb"):
            ad=prod.supervisor.station(role)
            need(ad["admission_open"] is False and (ad["state"],ad["activity"])==("Unclaimed","Idle"),
                 "short matcher not closed")
        return True
    def query():
        notes={role:hot.site(role,"inspect",{**req,"discover":True}) for role in hot.SITES}
        pair=hot.read_json(hot.ROOT/previous/"tls-pair.json")
        need(pair["generation"]==GEN and pair["batch"]==previous and pair["not_after"]>=end and
             pair["not_after"]<=law["locator_until"],"different active TLS pair")
        expected=sha256((json.dumps(pair,sort_keys=True)+"\n").encode("ascii")).hexdigest()
        for role,row in notes.items():
            epoch,=[item for item in row["pointer"]["epochs"] if item["batch"]==previous]
            need(epoch["pair_sha256"]==expected and epoch["expires_at"]==pair["not_after"]
                 and epoch["transport_not_after"]==end-60, "unconfirmed epoch")
        return notes
    if preview:
        need(guard() and prod.supervisor.pending() is None, "anchor not idle")
        records=query()
        relay_binding.candidate(records, previous, law, time.time(), end)
        return law,records
    law=relay_binding.refresh(window,prod,law,previous,end,where,deadline,query,guard)
    req.update(relay_binding.ids(law))
    need(time.time()+100<deadline, "rebind consumed too much of the cut")
    return law,hot.await_contexts(req,previous)


def anchor(sup,until):
    state=long_carry.inspect(sup,until)
    need(sup.pending() is None and state["phase"] in
         ("idle","held","running","returning","detached","quarantined","unstarted","retired")
         and set(state["ids"]) <= ({p["job"] for p in state.get("peers",{}).values()} |
              ({state["binding"]["job"]} if state["binding"] else set())), "unexpected job at anchor")
    return state


def early(root,previous,end,due):
    """One of the attempts before the last. Another follows, so it may fail without closing anything. A replacement order has only the one it names."""
    began=json.loads((root/previous/"activation.json").read_bytes())["activated_at"]
    return due in renewal_clock.attempts(began,end)[:-1]


def trigger(root,order,previous,end,name):
    """A fresh explicit order may replace one fully verified rollback. Never replay a staging attempt."""
    began=json.loads((root/previous/"activation.json").read_bytes())["activated_at"]
    for due in renewal_clock.attempts(began,end):
        old=name(due); where=root/old
        proof=where/"a2-hot-rollback-verified.json"
        if os.path.lexists(proof):
            break
        if os.path.lexists(where/"stage-failed.json"):
            continue                    # its number is spent and nothing live has seen it
        if os.path.lexists(where/"stage-attempt.json") or not renewal_clock.missed(due,int(time.time()),began,end):
            return due
    row=cut_record(proof)
    need(matches(row,dict(generation=GEN,batch=old,previous=previous,previous_common_not_after=end))
         and type(row["at"]) is int and row["at"]>=due, "wrong rollback receipt")
    if row["go"]==order["go"]:
        return due
    new=order["not_before"]
    need(previous==order["anchor_batch"] and row["at"]<new<=end-600 and name(new)!=old
         and not os.path.lexists(root/old/"activation.json"),"unapproved replacement cut")
    return new


def anchor_time(root,order,previous,end,name):
    now=int(time.time())
    due=trigger(root,order,previous,end,name)
    began=json.loads((root/previous/"activation.json").read_bytes())["activated_at"]
    if due in renewal_clock.attempts(began,end):
        need(now+300<due,"hot anchor must be between renewal cuts")
    else:
        need(due<=now<due+240 and now+500<end and not os.path.lexists(root/name(due)),
             "replacement not cold, too late or already staged")

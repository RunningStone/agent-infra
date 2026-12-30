"""Atomic offer-to-allocation selection. The operator supplies the authorized launch window."""
import secrets
from lf_control_v1 import unclaimed
from lf_protocol import (GEN, SLOTS, need, valid, isint, key, digest, same, profile, fields,
                         check_contract, Wait, decode, encode)


class Allocator:
    def __init__(self, store, config, clock, approve_window, reservation_reader):
        self.store,self.cfg,self.now=store,config,clock
        self.window,self.reservation=approve_window,reservation_reader

    def freeze(self,o,g,candidate):
        need(o["approval_sha256"]==digest(g) and same(o["requested"],g["requested"])
             and candidate in o["eligible"] and g["run_id"]==o["run_id"]
             and candidate["site"]==g["site"],"candidate does not own approval")
        identity=digest([o["run_id"],o["node_id"],o["action"],o["node_attempt"],o["execution_generation"]])
        # A pending step remains unclaimed. Read its original allocation before creating another.
        with self.store.transaction() as db:
            plans=db.setdefault("plans",{})
            old=plans.get(identity)
            if old:
                previous=db["allocations"].get(old["allocation_id"])
                if previous is None and (old["offer_sha256"]!=digest(o) or
                        ("contract" in old and self.now()>old["contract"]["cutoff"]-45)):
                    # No allocation exists under this lock. Fence a delayed submit of the retired plan.
                    db.setdefault("retired_plans",{})[old["allocation_id"]]=old
                    old=None
                elif not previous or previous["state"] not in ("RELEASED","REJECTED"):
                    if old["offer_sha256"]!=digest(o) or old["candidate"]!=candidate:
                        return None
                    if "contract" in old:
                        return old["contract"]
                else:
                    empty=unclaimed(previous)
                    if (empty and previous["state"]=="RELEASED" and
                            previous["contract"]["offer"]["offer_id"]==o["offer_id"]):
                        if self.now()<previous["history"]["ended_at"]+30:
                            return None
                    if not empty and o["task_attempt"]<=previous["contract"]["offer"]["task_attempt"]:
                        return None
                    old=None
            if old is None:
                old=plans[identity]=dict(allocation_id="lf-"+g["site"]+"-"+secrets.token_hex(16),
                       candidate=candidate,offer_sha256=digest(o),created_at=self.now())
            aid=old["allocation_id"]
        win=self.window(o,g,candidate)
        if win is None:
            return None
        opens=win["opens"]
        need(isint(opens) and self.now()<=opens<=self.now()+30 and win["approved"] is True
             and win["generation"]==GEN and win["active_at"]+90<opens and opens+420<=win["renew_at"],
             "window not available")
        spec=g["requested"]
        hard=opens+150+spec["wall_s"]
        if hard+300>min(g["not_after"],win["locator_until"]):
            raise Wait("needs later approved return limit")
        c=dict(candidate,allocation_id=aid,generation=GEN,offer=o,slot=SLOTS[g["site"]],
               priority=win["priority"],limits=spec,opens=opens,cutoff=opens+90,
               hard_until=hard,return_by=hard+300,locator_until=win["locator_until"])
        c["profile"]=profile(c)
        reservation=self.reservation(c)
        if reservation is None:
            return None
        c["reservation_sha256"]=digest(reservation)
        check_contract(c,g,reservation,self.cfg)
        with self.store.transaction() as db:
            current=db["plans"][identity]
            need(current["allocation_id"]==aid and current["offer_sha256"]==digest(o), "raced selection")
            if "contract" in current:
                return current["contract"]
            current.update(contract=c,reservation=reservation,grant=g)
            db.setdefault("authority",{})[aid]=dict(grant=g,reservation=reservation,
                                                      contract_sha256=digest(c))
        return c

    def authority(self,c):
        record=self.store.snapshot()["authority"][c["allocation_id"]]
        need(record["contract_sha256"]==digest(c),"foreign contract")
        return record["grant"],record["reservation"]

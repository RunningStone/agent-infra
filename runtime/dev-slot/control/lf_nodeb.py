"""@@REMOTE_NODE@@ runner interlocks. Functions accept a bound local endpoint; no login or shell path."""
import os
import time
from pathlib import Path
from lf_protocol import (GEN, GID, SHA, SLOTS, need, fields, valid, isint, digest, encode, decode,
                         key, same, verify_native, Wait, Refused)
from lf_site_v1 import note_gate,supervise,dispatch
from lf_policy import ep_gate
from lf_booking_v1 import assess
from lf_memory import flush
from lf_limits import verify_limits


class Endpoint:
    """The implementation of io is deployment-owned, scoped to the signed EP and named 98 include."""
    def __init__(self,ctx,io):
        self.ctx,self.io=ctx,io

    def _pin(self,c):
        actual,_,_=self.ctx["authority"](c["allocation_id"])
        need(c["site"]=="nodeb" and same(actual,c),"site contract changed")
        need(self.io.verify_binding() is True,"unconfirmed endpoint")

    def revision(self,c):
        self._pin(c)
        with self.ctx["book"].transaction() as ledger:
            return ledger["revision"]

    def verify_all_gates(self,c,expected):
        self._pin(c)
        proof=self.io.gates()
        need(self.io.check_peers(proof) is True,"peer gates")
        return fields(proof,dict(site="nodeb",generation=GEN,slot=SLOTS["nodeb"],image=digest(expected),
                                 effective=digest(expected),peer_gates_intact=True))

    def change_matcher(self,c,held,F,cold,image):
        self._pin(c)
        need(self.verify_all_gates(c,cold) and image==ep_gate(c,held,F),"not cold")
        now=self.ctx["clock"]()
        need(F<=now<F+45,"matcher expired")
        note_gate(c,F,False,self.ctx)
        self.io.compare_and_reload(cold,image)
        need(self.verify_all_gates(c,image),"not effective")

    def seal_matcher(self,c,running,cold):
        self._pin(c)
        need(cold==ep_gate(),"bad closed image")
        row=self.ctx["book"].state.read()["runs"].get(c["allocation_id"])
        if row and not row.get("gate_closed") and "release" in row:
            # A cold on-disk image can still be awaiting a reload after a crash.
            prior=ep_gate(c,row["held"],row["release"])
            self.io.compare_and_reload(prior,cold)
            need(self.verify_all_gates(c,cold),"matcher still open")
            note_gate(c,row["release"],True,self.ctx,running)
        else:
            need(self.verify_all_gates(c,cold),"not our matcher")

    def owner_verified(self,c,running):
        self._pin(c)
        row=self.ctx["book"].state.read()["runs"][c["allocation_id"]]
        verify_native(c,running,row["held"]["GlobalJobId"],release=row["release"])
        return (self.verify_all_gates(c,ep_gate()) and row["gate_closed"] is True
                and row["T"]==running["JobCurrentStartDate"] and self.io.waiting(c,running) is True)

    def arm_status(self,c):
        self._pin(c)
        with self.ctx["book"].atomic() as (ledger,db):
            rec=db["runs"].get(c["allocation_id"])
            if rec:
                return dict(key=rec["key"],revision=ledger["revision"])
            # A later, delayed arm must not be able to resurrect the original intent.
            db.setdefault("tombstones",{})[c["allocation_id"]]=key(c)
            return dict(key=key(c),fenced=True,never_armed=True)

    def host_sample(self,c):
        raise Refused("Mac sampling requires its own site module")

    def tick(self):
        runs=self.ctx["book"].state.read()["runs"]
        for run,row in runs.items():
            if row["state"]=="FREED":
                continue
            try:
                # A stopped or disconnected approval service must not disable local enforcement.
                c=row["contract"]
                need(c["site"]=="nodeb" and c["allocation_id"]==run and same(row["key"],key(c)),
                     "watchdog authority changed")
                supervise(c,self.ctx)
            except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
                self.io.alert(run,type(exc).__name__)

    def evidence(self,c):
        """Internal managed read only. Never available through Runner or application messages."""
        self._pin(c)
        need(self.verify_all_gates(c,ep_gate()),"unconfirmed gate")
        with self.ctx["book"].atomic() as (ledger,db):
            run=c["allocation_id"]
            r=db["runs"][run]
            entry,=[e for e in ledger["entries"] if e["run"]==run]
            verify_limits(self.ctx["limits"](c),entry["cores"])
            sample=self.ctx["owner_sample"](c,r)
            now=self.ctx["clock"]()
            need(same(r["key"],key(c)) and development_active(entry,r,now),"no watchdog evidence")
            lease=r["lease"]
            owner=dict(key=r["key"],native_start=r["T"],handle=r["handle"],
                       lease={k:lease[k] for k in ("fence","instance_id","lease_id","claimed_at")})
            need(fields(sample,dict(owner=owner,job=r["held"]["GlobalJobId"],slot=c["slot"],
                         live=True,transfer_pending=False,permit_verified=True)) and
                 isint(sample["at"],now-2,now),"unconfirmed owner")
            return dict(owner,lease=lease,writer_sha256=digest(owner),job=sample["job"],slot=c["slot"],
                        observed_at=sample["at"],mode=None,limits_verified=True,permit_verified=True,
                        heartbeat_at=r["watchdog_tick"]["at"],heartbeat_independent=True,booking_active=True,
                        site_state=r["state"],latch=r["latch"],gate_closed=True,transfer_pending=False,
                        watch_until=r["watch_until"],term_at=r["term_at"])

    def deliver_usage(self):
        # Separate delivery loop. No receipt sink may stall the watchdog or hold site.lock.
        flush(self.ctx["book"],self.ctx["publish_usage"])

    def handle(self,raw,actor,instance):
        need(len(raw)<=16384 and actor in ("R","C"),"wire")
        packet=decode(raw)
        try:
            need(self.io.verify_binding() is True,"unconfirmed endpoint")
            result=dispatch(packet,dict(self.ctx,actor=actor,instance_id=instance))
        except (Refused,Wait) as exc:
            code="BUSY" if isinstance(exc,Wait) else {
                "STALE":"STALE","STALE booking":"STALE","other unapproved job":"BUSY",
                "other coordination":"BUSY","CONFLICT":"CONFLICT","closed":"CLOSED"}.get(str(exc),"DENIED")
            result=dict(packet,code=code,body=dict(state=None,retry_at=None))
        output=encode(result)
        need(len(output)<=16384,"response too large")
        return output


def development_active(entry,r,now):
    tick=r.get("watchdog_tick",{})
    return (fields(entry,dict(run=r["key"]["allocation_id"],kind="lf_dev",phase="ACTIVE",
                       contract_sha256=r["key"]["contract_sha256"],slot=SLOTS["nodeb"]))
            and fields(r,dict(state="CONSUMED",latch="OPEN",gate_closed=True))
            and not r.get("stop") and not r.get("receipt")
            and fields(tick,dict(handle=r["handle"],seq=r["seq"]))
            and isint(tick.get("at"),max(now-19,r["started_at"]),now)
            and isint(r["watch_until"],now+1,min(now+60,r["lease"]["lease_until"]-15,r["term_at"])))


class Deadline:
    """Worker watchdog bounds both wall time and elapsed time. Local state survives the driver."""
    def __init__(self,clock,mono):
        self.clock,self.mono,self.limits=clock,mono,{}

    def __call__(self,row):
        now,mono=self.clock(),self.mono()
        ident=row["handle"]
        if ident not in self.limits:
            self.limits[ident]=(row["watch_until"],mono+max(0,row["watch_until"]-now),
                                mono+max(0,row["term_at"]-now))
        last,until,hard=self.limits[ident]
        if mono>=min(until,hard):
            return True
        if row["watch_until"]!=last:
            # A refresh changes the inactivity deadline only.
            until=min(hard,mono+max(0,row["watch_until"]-now))
            self.limits[ident]=(row["watch_until"],until,hard)
        return now>=row["watch_until"] or mono>=min(until,hard)


def relabel_receipt(ledger,booking,post,now):
    """Resources below floor after release keep admissions closed, never erase a retained artifact."""
    try:
        view=assess(ledger,booking,post,now)
        return dict(eligible=True,view=view,at=now)
    except (Wait,Refused) as exc:
        return dict(eligible=False,reason=str(exc),at=now)

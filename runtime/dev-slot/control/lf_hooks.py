"""Management side of long-short r2 INTERFACE v1.1. No acquisition of the caller's queue lock."""
from contextvars import ContextVar
from contextlib import contextmanager
from lf_protocol import (fields, same, digest, need, isint, valid, exact, projection,
                         check_lease, verify_native, SHA, GID, SLOTS, Wait)
from lf_parallel import native_state, peer_record
from lf_resident import retired, settling

PHASES=frozenset(("observe","short","long","own","anchor","before","after"))
SIGNATURE=("clusterid procid globaljobid owner user ciworkload cirunid @@NAMESPACE@@generation @@NAMESPACE@@contractsha256 "
           "@@NAMESPACE@@businesskey jobprio jobuniverse cmd requestcpus requestmemory requestdisk requestgpus "
           "allowedexecuteduration").split()
SHADOW="@@CUSTOM_CONDOR_SHADOW@@"
_preflight=ContextVar("lf_long_preflight",default=None)


@contextmanager
def expected_long(ticket):
    """Only the ticket that passed r2 long_room @@DEV_SEAT_COMMENT@@."""
    held=None
    if ticket is not None:
        need(valid(ticket.job,GID) and valid(ticket.run),"bad long preflight")
        held=dict(globaljobid=ticket.job,cirunid=ticket.run,jobstatus=5,numjobstarts=0)
    prior=_preflight.set(held)
    try:
        yield
    finally:
        _preflight.reset(prior)


def install_control(hooks, provider):
    hooks.install_control(provider)
    hooks.require_control()
    return provider


def ref_scope(ref):
    return dict(site=ref.site,run=ref.run,job=ref.job,contract=ref.contract)


def record_identity(r):
    return dict(key=r["key"],held=r["held"],armed_revision=r["armed_revision"],
                send_intent=r["send_intent"],release_at=r["release_at"])


def same_writer(a,b):
    immutable=("contract","key","held","start","term_at","handle","armed_revision","send_intent",
               "release_at","state","cancel","exit","history","release","closed")
    return (all(same(a.get(k),b.get(k)) for k in immutable)
            and fields(b["lease"],{k:a["lease"][k] for k in
                      ("instance_id","lease_id","claimed_at","fence")})
            and all(isint(b[k],a[k]) for k in ("seq","last_owner","watch_until"))
            and isint(b["lease"]["lease_until"],a["lease"]["lease_until"]))


class ControlProvider:
    """Reader supplies authenticated, independent snapshots. No user paths or job-provided callbacks."""
    def __init__(self, control, journal, pool, hooks, evidence, clock):
        self.c,self.journal,self.pool,self.hooks,self.evidence,self.now=control,journal,pool,hooks,evidence,clock

    def ref(self,r):
        c=r["contract"]
        need(same(r["key"],self.c.verify(c)) and isint(r.get("armed_revision")) and
             isint(r.get("send_intent"),c["opens"],c["cutoff"]-1),"issue provenance")
        held=verify_native(c,r["held"],held=True)
        need(same(held,r["held"]) and isint(r["release_at"],r["send_intent"],c["cutoff"]-45),"held binding")
        sig=projection(held)
        return self.pool.Ref("development",c["allocation_id"],digest(c),held["GlobalJobId"],c["slot"],
                             {k:sig[k] for k in SIGNATURE},site=c["site"])

    def binding(self,r):
        c=r["contract"]
        return self.hooks.Binding(self.ref(r),c["opens"],c["cutoff"],c["hard_until"],c["limits"]["wall_s"])

    def bindings(self):
        image=self.journal.snapshot()
        need(image.get("hold_pending") is None,"unresolved policy change")
        rows=self.c.store.snapshot()["allocations"]
        active=image["hold_active"]
        need(type(active) is dict,"unreadable developer bindings")
        result=[]
        for run,identity in active.items():
            r=rows[run]
            need(run==r["key"]["allocation_id"] and same(identity,record_identity(r))
                 and r["state"] in ("MATCHING","RUNNING","CLAIMED","EXECUTING","DRAINING","RECONCILE"),
                 "changed held identity")
            if not retired(r):
                result.append(self.binding(r))
        need(all(run in active for run,r in rows.items() if r["state"] in ("RUNNING","CLAIMED","EXECUTING")),
             "missing developer exception")
        self.pool.index([v.ref for v in result])
        return tuple(sorted(result,key=lambda v:v.ref.site))

    def refs(self,sup,phase):
        need(phase in PHASES,"unknown peer phase")
        state=self.c.store.snapshot()
        refs=[]
        for run,r in state["allocations"].items():
            need(r["key"]["allocation_id"]==run and r["contract"]["site"] in SLOTS,"foreign allocation")
            if r["state"] in ("REJECTED","RELEASED"):
                continue
            if "send_intent" not in r or retired(r):
                continue
            if r["state"] in ("ARMED","HELD","MATCHING","RUNNING","CLAIMED","DRAINING"):
                raise settling("same developer ticket is opening or returning")
            need(r["state"]=="EXECUTING" and not r.get("cancel") and not r.get("exit")
                 and not r.get("history"),"developer issuance or retirement in progress")
            refs.append(self.ref(r))
        active=tuple(sorted(refs,key=lambda v:v.site))
        need(active==tuple(b.ref for b in self.bindings()),"different binding inventory")
        return active

    def released(self,prior):
        r=self.c.store.snapshot()["allocations"][prior["run"]]
        c=r["contract"]
        ref=self.ref(r)
        lease=r["lease"]
        owner=dict(key=r["key"],native_start=r["start"],handle=r["handle"],
                   lease={k:lease[k] for k in ("fence","instance_id","lease_id","claimed_at")})
        expected=dict(**ref_scope(ref),native_start=r["start"],starts=1,
                      receipt_sha256=digest(record_identity(r)),writer_sha256=digest(owner))
        need(fields(prior,expected) and retired(r) and r["history"]["starts"]==1 and
             r["history"]["job"]==ref.job and same(self.c.verify(c),r["key"]) and
             isint(r["history"]["ended_at"],r["start"],self.now()),"missing independent retirement")
        return dict(**ref_scope(ref),native_start=r["start"],starts=1,state="RELEASED",
                    writer_gone=True,transfer_pending=False,history_sha256=r["history"]["history_sha256"])

    def verify(self,sup,ref,row,phase):
        need(phase in PHASES and ref in self.refs(sup,phase),"missing peer")
        r=self.c.store.snapshot()["allocations"][ref.run]
        c=r["contract"]
        need(self.ref(r)==ref and r["state"]=="EXECUTING" and not r.get("cancel"),"changed allocation")
        try:
            native=peer_record(c,r["held"],row,r["release_at"],r["start"])
        except Wait as exc:
            raise settling("waiting for a stable developer row") from exc
        need(native["T"]==r["start"] and fields(native,ref_scope(ref)) and
             fields(projection(row),ref.signature),"peer identity")
        trusted=self.evidence(r)
        now=self.now()
        lease=trusted["lease"]
        check_lease(lease,r["start"],now,c["hard_until"])
        need(fields(lease,{k:r["lease"][k] for k in ("instance_id","lease_id","fence","claimed_at")})
             and lease["lease_until"]>=r["lease"]["lease_until"]>now+15,"changed fence or expiring lease")
        if "last_owner" not in r or "watch_until" not in r:
            need(now-r["start"]<=19 and fields(trusted,dict(key=r["key"],job=ref.job,handle=r["handle"],
                 native_start=r["start"],site_state="CONSUMED",gate_closed=True)),"first heartbeat or owner missing")
            raise settling("waiting for first heartbeat")
        need(fields(trusted,dict(key=r["key"],job=ref.job,slot=ref.slot,handle=r["handle"],native_start=r["start"],
             site_state="CONSUMED",latch="OPEN",gate_closed=True,transfer_pending=False,heartbeat_independent=True,
             permit_verified=True,booking_active=True,limits_verified=True,
             term_at=r["term_at"],mode=c.get("mac_tier"))) and
             isint(trusted["observed_at"],now-19,now) and isint(trusted["heartbeat_at"],now-19,now)
             and isint(r["last_owner"],now-19,now) and isint(r["watch_until"],now+1,min(now+60,
                 lease["lease_until"]-15,r["term_at"])) and isint(r["term_at"],now+1,c["hard_until"])
             and isint(trusted["watch_until"],r["watch_until"],min(now+60,lease["lease_until"]-15,r["term_at"]))
             and valid(trusted["writer_sha256"],SHA),"owner not independently proven")
        # Hash only the immutable writer identity, not the moving pulse/lease deadline.
        owner=dict(key=r["key"],native_start=r["start"],handle=r["handle"],
                   lease={k:lease[k] for k in ("fence","instance_id","lease_id","claimed_at")})
        current=self.c.store.snapshot()["allocations"][ref.run]
        if (current["key"]==r["key"] and current["held"]==r["held"] and
                current["state"] in ("DRAINING","RELEASED")):
            raise settling("developer reached local exit")
        need(trusted["writer_sha256"]==digest(owner) and same_writer(r,current),"writer changed")
        if (current["seq"]!=r["seq"] or not same(lease,r["lease"]) or
                trusted["watch_until"]!=r["watch_until"]):
            raise settling("same writer heartbeat advanced")
        return dict(**ref_scope(ref),writer_sha256=digest(owner),receipt_sha256=digest(record_identity(r)),
                    native_start=r["start"],observed_at=min(trusted["observed_at"],trusted["heartbeat_at"],r["last_owner"]),
                    lease_until=lease["lease_until"],watchdog_until=r["watch_until"],executing=True,consumed=True,
                    gate_closed=True,transfer_pending=False,heartbeat_independent=True)

    def shadows(self,sup,refs,view):
        expected=self.refs(sup,"long")
        need(tuple(sorted(refs,key=lambda v:v.site))==expected,"shadow peer set")
        jobs={r.job:r for r in expected}
        queue=[projection(row) for row in view["queue"]]
        held=_preflight.get()
        if held:
            mine,=[r for r in queue if r["globaljobid"]==held["globaljobid"]]
            need(fields(mine,held) and not mine.get("remotehost") and held["globaljobid"] not in jobs,
                 "changed long preflight during shadow mapping")
            queue=[r for r in queue if r is not mine]
        seen={r["globaljobid"] for r in queue}
        need(len(queue)==len(seen) and seen<=set(jobs),"unexpected queue at long issue")
        for r in queue:
            ref=jobs[r["globaljobid"]]
            need(fields(r,dict(cirunid=ref.run)),"other job in Shadow view")
            status,starts,_,host=native_state(r,ref.slot)
            if status in (1,4,5,6) or (status==2 and (starts==0 or not host)):
                raise settling("developer Shadow is changing")
            need(status==2,"unstable developer Shadow")
        if seen!=set(jobs):
            raise settling("waiting for developer queue and Shadow")
        seen=set()
        pids=set()
        for shadow in view["shadows"]:
            exact(shadow,"pid since program globaljobid")
            pid=shadow["pid"]
            job=shadow["globaljobid"]
            need(isint(pid,2) and isint(shadow["since"],1) and shadow["program"]==SHADOW and
                 pid not in pids and valid(job,GID) and job in jobs and job not in seen,"ambiguous Shadow")
            pids.add(pid)
            seen.add(job)
        if seen!=set(jobs):
            raise settling("waiting for mapped developer Shadow")
        return True

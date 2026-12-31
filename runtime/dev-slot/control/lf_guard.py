"""Intake only. No control or watchdog operation for an already executing step uses this fence."""
from contextlib import contextmanager
import os
import re

from lf_protocol import LONG,SHORT,RUN,NODEB_POOL,nodeb_cores,nodeb_threads,GEN,SLOTS,MIB,SHA,fields,same,digest,need,isint,valid,Wait,projection,key,native_ad
from lf_parallel import native_checked
from lf_resident import queue,retired
from lf_home_files import SITE,LIMITS


HELD=dict(jobstatus=5,holdreasoncode=15,numjobstarts=0)


def unstarted(row):
    return fields(row,HELD) and not any(row.get(k) for k in ("remotehost","lastremotehost","jobcurrentstartdate"))


def priority(rows,c=None,waits=lambda row:False):
    """(running, held) @@DEFAULT_TEAM@@ rows by slot. Read under the same mutation lock as the real send. Do not infer an empty queue
    from missing data. A Held row passes only when waits(row) proves that nobody is opening it: @@REMOTE_NODE@@ charges its share."""
    seen=False
    running,held={},{}
    slots={"eval-nodeb-long-v1":LONG,"eval-nodeb-declared-v1":SHORT}
    for item in rows:
        row=projection(item)
        if c and row.get("cirunid")==c["allocation_id"]:
            with native_checked(row):
                need(not seen and fields(row,dict(projection(native_ad(c)),jobstatus=5,holdreasoncode=15))
                     and same(row.get("numjobstarts",0),0) and not any(
                         row.get(k) for k in ("remotehost","lastremotehost","jobcurrentstartdate")),
                     "different native owner")
            seen=True
            continue
        slot=slots.get(row.get("ciworkload"))
        if slot and slot not in running and slot not in held and unstarted(row) and waits(row):
            held[slot]=row
            continue
        if (not slot or slot in running or slot in held or not fields(row,dict(jobstatus=2,numjobstarts=1,remotehost=slot))
                or not isint(row.get("jobcurrentstartdate"),1)
                or row.get("lastremotehost") not in (None,"",slot)):
            raise Wait("@@DEFAULT_TEAM@@ first: pending, unstable or unknown queue member")
        running[slot]=row
    return running,held


def papers(base):
    """Receipts are only ever replaced whole, so any change shows in a name, an inode or a time."""
    return sorted((e.name,e.inode(),e.stat(follow_symlinks=False).st_mtime_ns) for e in os.scandir(base))


def pinned_reservation(order,c,r):
    """The signed site order names the cores a seat may take; the site chose four of them. A different placement is never a retry."""
    cpus=r["cores"]
    need(same(order["fixed_cores"],list(NODEB_POOL)) and nodeb_cores(cpus) and same(c["limits"],LIMITS)
         and c["site"]==SITE and c["slot"]==SLOTS[SITE] and c["runner_id"]==order["runner_id"]
         and c["route_epoch"]==order["route_epoch"] and c["priority"]==order["priority"]
         and fields(r,dict(site=SITE,slot=c["slot"],limits=LIMITS,
                           runner_scope="SEPARATE",disk_peak_mib=LIMITS["disk_mib"],swap=False))
         and same(sorted(cpus+r["protected_threads"]),nodeb_threads(cpus)) and same(r["root_mib"],256),"unapproved placement")
    return r


def activation(sup):
    from joint import ADMIN,LEGACY,STATE
    from protected_io import object_file
    uid=os.getuid()
    pointer=object_file(ADMIN.parent/"transport/hot-epochs.json",owner=uid)["active"]
    need(type(pointer) is str and re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",pointer),"other generation")
    root=LEGACY.parent.parent.parent/"production-identity-20261228/prod-v1"
    v=object_file(root/pointer/"activation.json",owner=uid,mode=0o600)
    law=object_file(STATE/"hot-runtime.json",owner=uid)
    need(fields(v,dict(batch=pointer,generation=GEN)) and v["common_not_after"]==v["renew_at"]+1200
         and fields(law,dict(generation=GEN,fixed_routes=["C","S","E"])),"wrong renewal authority")
    # The independent driver outlives a lease. Load the current validated plan on each admission.
    fresh=type(sup)(ADMIN)
    need(same({k:val for k,val in fresh.p.items() if k!="sites"},
              {k:val for k,val in sup.p.items() if k!="sites"}),"different supervisor owner")
    leases=[row["lease_end"] for row in fresh.p["sites"].values() if row["enabled"] and row["route_verified"]]
    if len(leases)!=2 or not all(v["common_not_after"]-1800<=end<=v["common_not_after"] for end in leases):
        raise Wait("rotating station leases")
    sup.p=fresh.p
    return dict(activated_at=v["activated_at"],renew_at=v["renew_at"],lease_until=min(leases),
                locator_until=law["locator_until"])


class Admission:
    """Single owner of the mutation lock. Native.fence may re-enter from an already locked issue."""
    def __init__(self,installed,issue,supervisor_module,store,gates,clock):
        self.i,self.issue,self.module=installed,issue,supervisor_module
        need(same(installed.order["fixed_cores"],list(NODEB_POOL)) and installed.order["base"]["memory_peak_bytes"]==6144*(1<<20),"permanent Runner ceiling")
        self.sup,self.client=issue.sup,issue.client
        self.store,self.gates,self.now=store,gates,clock

    @contextmanager
    def lock(self,root):
        import long_resident as lr
        need(root==lr.ADMIN,"wrong queue lock")
        if self.module.QUEUE_MUTATION_HELD.get():
            raise Wait("queue lock already in use")
        fd=lr.lock(lr.JOURNAL,lr.UID,"intake.lock")
        try:
            with self.module.mutation_lock(root):
                yield
        finally:
            os.close(fd)

    def eval_first(self,c=None):
        need(self.module.QUEUE_MUTATION_HELD.get(),"priority read outside original queue lock")
        return priority(queue(self.sup),c,self.waits)

    def waits(self,row):
        """@@DEFAULT_TEAM@@'s own receipts on this Mac say: Held, never started, not being opened, not leaving. Whatever is missing,
        unreadable or changed while it was read is a no, and the seat waits as before."""
        import long_carry,peers
        try:
            if row["ciworkload"]=="eval-nodeb-long-v1":
                claim=long_carry.claim()
                ticket,base=claim
                seen=papers(base)
                fine=(fields(row,ticket.signature) and self.now()<ticket.cutoff
                      and not {"arm-intent.json","release-intent.json","start-intent.json","remove-intent.json","withdrawn.json",
                               "abandoned.json","retired.json","hold-retire-intent.json"}.intersection(n for n,*_ in seen)
                      and long_carry.claim()==claim)
            else:
                need(valid(row["cirunid"],RUN),"bad native Run")
                base=peers.SHORT/"runs"/row["cirunid"]
                seen=papers(base)
                names={n for n,*_ in seen}
                ref=peers.short_claim(row,peers.SHORT)
                # A refused opening leaves its note with answer False. Without an answer @@REMOTE_NODE@@ may still have opened.
                fine=(not {"release-intent.json","cancel-intent.json","payload-started.json"}&names and
                      ("arm-intent.json" not in names or
                       fields(peers.read(base/"arm-intent.json"),dict(job=ref.job,answer=False))))
            return fine and papers(base)==seen
        except (OSError,ValueError,KeyError,TypeError):
            return False

    def eval_peers(self,c):
        """Prove each live @@DEFAULT_TEAM@@ row under the intake lock. Never treat a job ad as a grant.
        (running refs, proofs of the running and of the held ones)"""
        import long_entry,long_carry,peer_lane,peers
        from pool import classify
        rows,idle=self.eval_first(c)
        active=long_carry.claim()
        refs,held=[],[]
        if active is None:
            long_entry.prior_settled()
        elif LONG in rows:
            ticket,base=active
            peer_lane.stable(ticket,base,rows[LONG],self.now())
            refs.append(peers.long_ref(ticket))
        elif LONG in idle and idle[LONG]["globaljobid"]==active[0].job:
            held.append(peers.long_ref(active[0]))
        else:
            raise Wait("@@DEFAULT_TEAM@@ first: long ticket not yet running")
        if (LONG in rows or LONG in idle)!=bool(active):
            raise Wait("long queue and authority differ")
        long_carry.station(self.sup,{("Claimed","Busy") if LONG in rows else ("Unclaimed","Idle")})
        if SHORT in rows:
            row=rows[SHORT]
            ref=peers.short_claim(row,peers.SHORT)
            path=peers.SHORT/"runs"/ref.run
            ticket=peers.read(path/"release-intent.json")["ticket"]
            started=peers.read(path/"payload-started.json")
            if (not fields(started,dict(run=ref.run,observing=True))
                    or not fields(row,{"numshadowstarts":1,"@@NAMESPACE@@shortgrant":peers.token(ref)})
                    or not row["jobcurrentstartdate"]<=ticket["starts_by"]
                    or self.now()>=ticket["return_by"]):
                raise Wait("@@DEFAULT_TEAM@@ first: short payload not stably running")
            # Gate 97 belongs to @@DEFAULT_TEAM@@. Do not touch it. Require it cold or the
            # original time-bounded matcher past its last possible start.
            attrs=("Name State Activity @@NAMESPACE_UPPER@@EvalAdmission @@NAMESPACE_UPPER@@EvalUntil @@NAMESPACE_UPPER@@EvalGlobal "
                   "@@NAMESPACE_UPPER@@EvalRun @@NAMESPACE_UPPER@@EvalContract LastHeardFrom AuthenticatedIdentity @@NAMESPACE_UPPER@@Generation")
            ads=self.sup.rows("condor_status",["-constraint",'Name =?= "'+SHORT+'"'],attrs)
            if len(ads)!=1:
                raise Wait("@@DEFAULT_TEAM@@ first: short slot not visible")
            ad=ads[0]
            if (not fields(ad,{"name":SHORT,"state":"Claimed","activity":"Busy","@@NAMESPACE@@generation":GEN,
                                  "authenticatedidentity":"@@REMOTE_EP_IDENTITY@@@compute.internal"})
                    or not isint(ad.get("lastheardfrom"),self.now()-59,self.now()+3)
                    or not (ad.get("@@NAMESPACE@@evaladmission") is False or
                        (fields(ad,{"@@NAMESPACE@@evaladmission":True,"@@NAMESPACE@@evaluntil":ticket["starts_by"],
                          "@@NAMESPACE@@evalglobal":ref.job,"@@NAMESPACE@@evalrun":ref.run,"@@NAMESPACE@@evalcontract":ref.contract})
                          and self.now()>ticket["starts_by"]+3))):
                raise Wait("@@DEFAULT_TEAM@@ first: short matcher not settled")
            refs.append(ref)
        elif SHORT in idle:
            held.append(peers.short_claim(idle[SHORT],peers.SHORT))
        slot=self.sup.station(SITE)
        expected=("Claimed","Busy") if SHORT in rows else ("Unclaimed","Idle")
        if slot["admission_open"] or (slot["state"],slot["activity"])!=expected:
            raise Wait("@@DEFAULT_TEAM@@ first: short slot is changing")
        classify([*rows.values(),*idle.values()],[*refs,*held])
        peers.prospective([*refs,*held],c["allocation_id"],digest(c),digest(c["offer"]))
        observed=self.now()
        proofs=[]
        for ref in refs:
            sig=dict(ref.signature,transferexecutable=False,shouldtransferfiles="YES")
            if ref.slot==SHORT:
                sig.update({"@@NAMESPACE@@shortgrant":peers.token(ref),"numshadowstarts":1})
            need(fields(rows[ref.slot],sig),"different @@DEFAULT_TEAM@@ submission")
            proofs.append(dict(job=ref.job,slot=ref.slot,signature=sig,T=rows[ref.slot]["jobcurrentstartdate"],
                               approved=True,gate_closed=True,identity_proven=True,transfer=False,
                               stable=True,phase="EXECUTING",observed_at=observed))
        for ref in held:
            row=idle[ref.slot]
            sig=dict(ref.signature,transferexecutable=False,shouldtransferfiles="YES")
            if ref.slot==SHORT:
                sig.update({"@@NAMESPACE@@shortgrant":row["@@NAMESPACE@@shortgrant"]})
            need(fields(row,sig),"different @@DEFAULT_TEAM@@ submission")
            proofs.append(dict(job=ref.job,slot=ref.slot,signature=sig,approved=True,phase="HELD",observed_at=observed))
        return refs,proofs

    def has_room(self):
        state=self.store.snapshot()
        if state["routes"].get(SITE)!=dict(mode="MANAGED",epoch=self.i.order["route_epoch"]):
            return False
        if any(r["state"] not in ("REJECTED","RELEASED") for r in state["allocations"].values()):
            return False
        if not self.i.open_for(self.now()+LIMITS["wall_s"]+450) or not self.sup.admission_open():
            return False
        try:
            with self.lock(self.sup.root):
                self.eval_first()
            return True
        except (Wait,BlockingIOError):
            return False

    def candidates(self):
        yield dict(site=SITE,runner_id=self.i.order["runner_id"],route_epoch=self.i.order["route_epoch"])

    def window(self,offer,grant,candidate):
        with self.lock(self.sup.root):
            self.eval_first()
            v=activation(self.sup)
            now=self.now()
            if (not self.i.open_for(now+LIMITS["wall_s"]+450) or not self.sup.admission_open()
                    or v["activated_at"]+90>=now or now+425>v["renew_at"] or v["lease_until"]<=now+95
                    or not self.i.allowed_source(grant)):
                return None
            return dict(generation=GEN,approved=True,opens=now+3,renew_at=v["renew_at"],
                        priority=self.i.order["priority"],active_at=v["activated_at"],locator_until=v["locator_until"])

    def verify_ad(self,site,row):
        a=projection(row)
        if site!=SITE or a["name"]!=SLOTS[SITE] or a.get("partitionableslot",False) is not False:
            return False
        if not isint(a.get("lastheardfrom"),self.now()-59,self.now()+3):
            return False
        if a.get("@@NAMESPACE@@devadmission") is False:
            return same(a.get("@@NAMESPACE@@devuntil"),0)
        if a.get("@@NAMESPACE@@devadmission") is not True:
            return False
        return any(r.get("release_at") and a["@@NAMESPACE@@devuntil"]==r["release_at"]+45
                   and r["state"] in ("MATCHING","RUNNING","CLAIMED","EXECUTING","DRAINING")
                   for r in self.store.snapshot()["allocations"].values())

    def read_authority(self,c):
        if not self.module.QUEUE_MUTATION_HELD.get():
            with self.lock(self.sup.root):
                return self._read(c)
        return self._read(c)

    def _read(self,c):
        import long_entry,long_carry,shadow_ready
        from joint import ADMIN,LEGACY
        from lf_protocol import Refused
        self.eval_first(c)
        state=self.store.snapshot()
        a=state["authority"][c["allocation_id"]]
        g=a["grant"]
        pinned_reservation(self.i.order,c,a["reservation"])
        need(a["contract_sha256"]==digest(c) and g["work_order_id"]=="@@NAMESPACE@@-dev-seat",
             "other approval or placement")
        if (not self.sup.admission_open() or not self.i.open_for(c["return_by"]) or
                not self.i.allowed_source(g) or
                not same(state["routes"][SITE],dict(mode="MANAGED",epoch=c["route_epoch"])) or
                any(k!=c["allocation_id"] and r["state"] not in ("RELEASED","REJECTED")
                    for k,r in state["allocations"].items())):
            raise Wait("not accepting new steps")
        v=activation(self.sup)
        journal=self.gates.snapshot()
        intent=journal.get("intake")
        if intent and not same(intent.get("key"),key(c)):
            raise Wait("another open submission gate")
        try:
            long_entry.admission_fence(self.client,self.sup,idle=False)
            if not long_carry.retired() or self.sup.pending() is not None:
                raise Wait("@@DEFAULT_TEAM@@ first")
            refs,_=self.eval_peers(c)
            shadow_ready.check(self.issue.shadow,self.issue.read,self.client.p["submit_id"],self.issue.pin["shadow"],
                               self.sup,refs)
            from lf_resident import station
            wanted=" ".join(dict.fromkeys(self.module.SLOT_FIELDS.split()+["@@NAMESPACE_UPPER@@DevAdmission","@@NAMESPACE_UPPER@@DevUntil","PartitionableSlot"]))
            ads=self.sup.rows("condor_status",["-constraint",'Machine =?= "@@REMOTE_MACHINE@@"'],wanted)
            _,dev=station(ads,SITE,self.i.profile,self.sup.p["sites"][SITE],lambda x:x)
            own=state["allocations"].get(c["allocation_id"],{})
            closed=dev["@@NAMESPACE@@devadmission"] is False
            opening=(own.get("state")=="MATCHING" and isint(own.get("release_at"))
                     and dev.get("@@NAMESPACE@@devuntil")==own["release_at"]+45)
            if (not self.verify_ad(SITE,dev) or not (closed or opening)
                    or (dev["state"],dev["activity"])!=("Unclaimed","Idle")):
                raise Wait("developer machine is not cold")
        except (Refused, Wait):
            raise
        except (OSError,ValueError,TypeError,KeyError,RuntimeError) as exc:
            raise Wait("not ready for new submission") from exc
        self.eval_first(c)
        return dict(v,at=self.now(),key=key(c),generation=GEN,stop=False,pause=False,transport_busy=False,
                    shadow_ready=True,retired_a2=True,station_ready=True,approved=True,
                    baseline_verified=True,no_pending_send=True)

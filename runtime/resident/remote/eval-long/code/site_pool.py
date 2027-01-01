"""NODEB side. No RPC for launching a peer. All identity and resource data come from the host."""
from contextlib import contextmanager
from dataclasses import asdict, replace
from copy import deepcopy
import threading
import dev_hooks as dev
from order_model import GLOBAL
import fcntl
import os
from pathlib import Path
import stat
import time
import subprocess

from coexist import LONG, matches, need
from joint import pinned, directory, decode, encoded
from long_resources import (ALLOCATABLE, BASE, WORK, GEN_ROOT, UID, SYSTEM_SITE, proof, booked, facts,
                            sibling_set, runtime)
from long_ticket import Ticket, accepted, digest
from order_model import (MIB, HOUSEKEEP_MEMORY, HOUSEKEEP_DISK, RUN, REF, SHA, bounded, shaped,
                         exact, wall)
from pool import Booking, pick, fit, InsufficientCores, reserved_start
from protected_io import object_file
from retire_site import READ_GATE

SHORT_ROOT=SYSTEM_SITE.parent
SHORT_GATE=GEN_ROOT/"nodeb/admission/97-eval-declared.conf"
SHORT_KEYS=("@@NAMESPACE_UPPER@@EvalAdmission","@@NAMESPACE_UPPER@@EvalUntil","@@NAMESPACE_UPPER@@EvalRun","@@NAMESPACE_UPPER@@EvalGlobal",
            "@@NAMESPACE_UPPER@@EvalCluster","@@NAMESPACE_UPPER@@EvalContract","@@NAMESPACE_UPPER@@EvalCpus","@@NAMESPACE_UPPER@@EvalMemoryMiB",
            "@@NAMESPACE_UPPER@@EvalDiskMiB","@@NAMESPACE_UPPER@@EvalSeconds")
COLD97=("FALSE","0","UNDEFINED","UNDEFINED","-1","UNDEFINED","0","0","0","0")


_lock=threading.local()


def assert_locked():
    try:
        pid,tid,fd,stat_at_lock=_lock.owner
        now=os.fstat(fd)
        need((pid,tid)==(os.getpid(),threading.get_ident()) and
             os.path.samestat(now,stat_at_lock) and os.path.samestat(now,(BASE/"site.lock").lstat())
             and now.st_nlink==1 and now.st_uid==UID and stat.S_IMODE(now.st_mode)==0o600,
             "not the original site.lock")
    except (AttributeError,OSError) as exc:
        raise ValueError("site.lock not held by this thread") from exc
    return True


@contextmanager
def transaction():
    need(not hasattr(_lock,"owner"),"nested site.lock transaction")
    # The existing site lock is also taken by long_site. Never retain it for a payload.
    fd=os.open(directory(BASE)/"site.lock",os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==UID and st.st_nlink==1 and
             stat.S_IMODE(st.st_mode)==0o600,"shared site lock")
        deadline=time.monotonic()+5
        while True:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                need(time.monotonic()<deadline,"site transaction still busy")
                time.sleep(.1)
        _lock.owner=(os.getpid(),threading.get_ident(),fd,st)
        try:
            assert_locked()
            yield
            assert_locked()
        finally:
            del _lock.owner
    finally:
        os.close(fd)


def other_gate(ep, cold=False):
    """Read 97 on disk and in the running startd. Never reload it from the long path."""
    import site_adapter as site
    raw=pinned(SHORT_GATE,4096,0o444)
    pairs=[line.split(" = ",1) for line in raw.decode("ascii").splitlines()]
    need(tuple(x[0] for x in pairs)==SHORT_KEYS,"unexpected short matcher fields")
    values=tuple(x[1] for x in pairs)
    need(not cold or values==COLD97,"short gate armed")
    effective=site.docker(ep,"container","exec","--user","64:64",ep["nodeb_ep"],
                          "/usr/bin/python3","-IBS","-c",READ_GATE,*SHORT_KEYS)
    need(tuple(effective.decode("ascii").splitlines())==values and
         raw==pinned(SHORT_GATE,4096,0o444),"short matcher changed")
    return raw


def change(ep,raw):
    """Do not overwrite gate 97 when closing gate 99 at the end of a long job."""
    import site_adapter as site
    old=pinned(SHORT_GATE,4096,0o444)
    site.change_gate(ep,raw)
    need(other_gate(ep)==old,"short gate drift during long reload")


def wait_mounted(read, expected):
    """Read the EP's mounted bytes twice before asking its startd to reload."""
    end=time.monotonic()+5
    same=0
    while time.monotonic()<end:
        try:
            same=same+1 if read()==expected else 0
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            same=0
        if same==2:
            return
        time.sleep(.1)
    raise ValueError("EP cannot see the new gate")


def long_gate(cid, cold=None):
    from long_site import endpoint,loaded,COLD
    ep=endpoint()
    need(ep["nodeb_ep"]==cid,"unexpected long EP")
    slot=loaded(ep,COLD)
    if cold is not None:
        want=("Unclaimed","Idle") if cold else ("Claimed","Busy")
        need((slot["State"],slot["Activity"])==want,"slot2 differs from resource list")
    return slot


def live(t,base,verified,reservation):
    # Never call active() from the short lane: its terminal branch can collect a unit.
    from long_owner import get,identity,state,ticks,BOOT
    owner=get(base/"owner.json")
    use=get(base/"consumed.json")
    row=state(t)
    pid=owner["main_pid"]
    need(get(base/"bound.json")==asdict(t) and get(base/"closed.json")==identity(t)
         and matches(use,{**identity(t),"cores":reservation["cores"],"unit":t.unit})
         and matches(owner,{**identity(t),"unit":t.unit,"slot":LONG,"starts":1,
                             "boot":BOOT.read_text().strip(),"swap_max":0})
         and time.time()<min(use["stop"],t.hard_until)
         and not any(os.path.lexists(base/name) for name in ("process.json","terminal.json","exit-evidence.json"))
         and owner["memory_max"]==t.memory_mib*MIB and owner["cpus"]==t.cpus
         and owner["hard_until"]==t.hard_until and owner["native_start"]==use["native_start"]
         and row["LoadState"]=="loaded" and "/sys/fs/cgroup"+row["ControlGroup"]==owner["resources"]["cgroup"]
         and matches(row,dict(InvocationID=owner["invocation_id"],MainPID=str(pid),Restart="no",
                              NRestarts="0",KillMode="control-group",ActiveState="active",SubState="running"))
         and ticks(pid)==owner["main_start_ticks"]
         and runtime(pid,t.unit,reservation["cores"],verified[0]["limits"])==owner["resources"]
         and ticks(pid)==owner["main_start_ticks"],"long owner not stably running")


def long_booking(peer, running, data_dev, development=False):
    exact(peer,("role","run","contract","job"),"peer identity")
    run=peer["run"]
    need(shaped(run,RUN) and peer["role"]=="long","no issuer for that role")
    verified=accepted(BASE,run)
    t=Ticket.from_order(verified,peer["job"])
    reserve=proof(verified)
    need(t.binding_hash==peer["contract"] and reserve.get("exclusive_scope")=="cores"
         and allows(reserve,{"short","development"} if development else {"short"}),"whole-node reservation or no sharing approval")
    base=directory(directory(BASE/"runs")/run)
    if running:
        need(not os.path.lexists(BASE/"STOP"),"long lane fenced")
        live(t,base,verified,reserve)
    location=directory(directory(WORK)/run)
    root=Path("/").stat().st_dev
    same=location.stat().st_dev==root
    need(same or location.stat().st_dev==data_dev,"unaccounted long filesystem")
    extra=reserve.get("root_mib",0 if same else None)
    need(bounded(extra,0 if same else 1,16384),"missing long staging budget")
    allocation=Booking("long",run,tuple(reserve["cores"]),t.memory_mib*MIB+HOUSEKEEP_MEMORY,
                       HOUSEKEEP_DISK+MIB*(extra+(t.disk_mib if same else 0)),
                       0 if same else t.disk_mib*MIB)
    need(len(allocation.cores)==t.cpus,"different CPU count")
    return allocation,reserve["protected_threads"]


def allows(reserve,roles):
    listed=reserve.get("coexist")
    return (reserve.get("exclusive_scope")=="cores" and listed in
            (["short"],["development"],["short","development"]) and roles<=set(listed))


def consent(scope,peers,booking,until,*,authority=None):
    """NODEB Home approval, separate from the request. Must name each shared Run."""
    raw=pinned((authority or SYSTEM_SITE)/"approvals"/scope["run"]/"share.json")
    x=decode(raw)
    if any(p["role"]=="development" for p in peers):
        exact(x,("schema","scope","peers","peer_clearance","earlier_heavy_finished","excludes_active_peaks",
                 "swap","authority","until","protected_threads","extra_root_mib","extra_data_mib"),"share fields")
    need(matches(x,dict(schema="@@NAMESPACE@@.share/1",scope=scope,peers=peers,
         peer_clearance=booking["peer_clearance"],earlier_heavy_finished=True,
         excludes_active_peaks=True,swap=False))
         and encoded(x["scope"])==encoded(scope) and encoded(x["peers"])==encoded(peers)
         and shaped(x["authority"],REF) and bounded(x["until"],until,2**40)
         and type(x["protected_threads"]) is list
         and all(bounded(i,0,65535) for i in x["protected_threads"])
         and bounded(x["extra_root_mib"],0,16384) and bounded(x["extra_data_mib"],0,16384),
         "missing concurrent authority, peer clearance, staging or coverage")
    return x,digest(raw)


def admission_gap(order):
    """Only called under the original lock, before a new arm or start."""
    assert_locked()
    # The seat is already charged by fit, UNKNOWN on every core it could have. Only trial_budget
    # knows which runs also share the trial ceiling. Named @@DEFAULT_TEAM@@ work is exempt from it.
    import trial_budget
    limits=order["limits"]
    return trial_budget.refusal(limits["cpus"],limits["memory_mib"],run=order["run"])


HEAVY=16384                     # MiB asked for; from here on the external @@EXTERNAL_WORKLOAD@@ line must have agreed in writing
SHARED_SHORT_MIB=24576


def short_exclusive(order):
    return order["limits"]["memory_mib"] > SHARED_SHORT_MIB


def other_runs(run, peers, seat):
    """Site reservations, including unstarted long tickets, and the original entrance."""
    from bookings import COMMITMENTS
    from given_back import cut_short, paper, standing
    from original_entrance import OriginalEntrance

    assert_locked()
    now=int(time.time())
    others={(p["role"],p["run"]) for p in peers}
    try:
        for role, base in (("short",SHORT_ROOT),("long",BASE)):
            if cut_short(base):
                return None
            for folder,_ in standing(base, before=True):
                if (role,folder.name)!=("short",run):
                    others.add((role,folder.name))
        # Signed long reservations already name resources. A merely signed short
        # order chooses its resources at arm time and has no reservation yet.
        for folder in directory(BASE/"authority/approvals").iterdir():
            if folder.name.startswith(".") and folder.name.endswith(".new"):
                continue
            grant=paper(folder/"long-grant.json","long reservation")[1]
            need(matches(grant,dict(schema="@@NAMESPACE@@.long-grant/1",run=folder.name))
                 and bounded(grant["cutoff"],1,2**40),"unreadable long reservation")
            if now < grant["cutoff"] and not os.path.lexists(BASE/"runs"/folder.name/"terminal.json"):
                others.add(("long",folder.name))
        if seat is not None:
            others.add(("development",seat.run))
        elif not light_provider().idle_for_exclusive():
            return None
        return len(others)+len(OriginalEntrance(COMMITMENTS).claims(now))
    except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError):
        return None


def exclusive_short_gap():
    """A short opening owns its exclusivity until the slot is handed back."""
    from given_back import missing, opened, paper

    try:
        for folder in directory(SHORT_ROOT/"runs").iterdir():
            if opened(folder):
                scope=paper(folder/"armed.json","short opening")[1]["scope"]
                if short_exclusive(scope) and missing(SHORT_ROOT,folder.name):
                    return "exclusive-short-in-use"
    except (OSError,ValueError,KeyError,TypeError):
        return "short-occupancy-unreadable"
    return None


def cfd_gap(order,until):
    """For a new start in either lane. The number in site.json is no such word: it stands
    for the lasting agreement, a letter for one time."""
    if order["limits"]["memory_mib"]<HEAVY:
        return None
    import external_cfd
    return external_cfd.gap(order["run"],until)


def measured(target,rows):
    """The node's sample, and the running jobs in it with the memory that is seen to be theirs. Only that part of a peak is not charged again."""
    from peer_usage import measure
    observed,seen=measure([(r.role,r.run,r.memory-HOUSEKEEP_MEMORY) for r in rows],lambda: facts(target))
    observed=dict(observed,idle_cores=[n for n in observed["idle_cores"] if min(sibling_set(n)) in ALLOCATABLE])
    return observed,[replace(r,reflected=(seen.get(r.run,0),0,0)) for r in rows]


def seat_wait(view,order,until,seat,observed,fits):
    """Says that a refused start lacks nothing but the development seat. It explains a refusal, the gaps stay as they are, and
    nothing is ever let in on it. fits: the same decision without the seat, on a sample that has its cores and its memory back."""
    assert_locked()
    if not view["gaps"] or seat is None or seat.run==UNKNOWN:
        return view
    sample=dict(observed,idle_cores=sorted(set(observed["idle_cores"]).union(seat.cores)),
                memory_available=observed["memory_available"]+seat.reflected[0])
    try:
        import trial_budget
        limits=order["limits"]
        if fits(sample) and cfd_gap(order,until) is None and trial_budget.refusal(
                limits["cpus"],limits["memory_mib"],run=order["run"],seat_run=seat.run) is None:
            view["seat_wait"]=seat.run
    except (ImportError,OSError,KeyError,TypeError,ValueError):
        pass                                # it cannot be said, so it is not said
    return view


NO_SEAT=dict(booking=None,protected_threads=[])


def preview(order,scope,peers,*,armed=None,probed=None,cid=None,phase="check",job=None,changes=None):
    if not hasattr(_lock,"owner"):
        need(phase=="check" and armed is None,"caller must hold site.lock")
        with transaction():
            return preview(order,scope,peers,cid=cid)
    need(isinstance(peers,list),"protected peer list required")
    # At first launch the short has already been released. An ending or disconnected
    # peer still costs its entire approved peak, but no longer has a liveness veto.
    starting=armed is not None
    roles=[p["role"] for p in peers]
    need(roles in ([],["long"]),"wrong peer sequence")
    need((phase=="start")==starting and phase in ("check","arm","start"),"bad short event")
    who=subject("short",order["run"],scope["contract"],armed["job"] if starting else job)
    state=ledger_view(phase,who)
    if not starting:
        long_gate(cid,cold="long" not in roles)
    opening=booked(False)
    target=Path("/data")
    data_dev=target.stat().st_dev
    root_dev=Path("/").stat().st_dev
    stage=directory(SHORT_ROOT/"runs")
    need(stage.stat().st_dev in (root_dev,data_dev),"unknown short stage device")
    end=armed["return_by"] if starting else int(time.time())+wall(order)
    grants={"extra_root_mib":0,"extra_data_mib":0,"protected_threads":[]}
    seal=None
    rows=[]
    excluded=set()
    if peers:
        grants,seal=consent(scope,peers,opening,end)
        excluded.update(grants["protected_threads"])
    for peer in peers:
        row,protected=long_booking(peer,not starting,data_dev)
        excluded.update(protected)
        rows.append(row)
    already=[cpu for row in rows for cpu in row.cores]
    if starting:
        already.extend(armed["cpus"])
    if state["booking"] is not None:
        rows.append(state["booking"])
    observed,rows=measured(target,rows)
    seat=next((r for r in rows if r.role=="development"),None)
    if short_exclusive(order) or order.get("workflow")=="@@EXTERNAL_SCORER_STEM@@":
        observed["other_runs"]=other_runs(order["run"],peers,seat)
    others=[r for r in rows if r is not seat]
    limits=order["limits"]
    opening["unrealized_data"]+=grants["extra_data_mib"]*MIB
    stage_root=stage.stat().st_dev==root_dev

    def decide(state,rows,observed):
        """(gaps, cores, charge) of this start beside these jobs."""
        if clash(state,[*already,*(probed or ()),*excluded]):
            return [SEAT_CORES],tuple(armed["cpus"] if starting else probed or ()),None
        off=excluded|set(state["protected_threads"])
        if probed is not None:
            # A lower numbered idle core does not invalidate a binding probe.
            need(not starting and phase=="arm","unexpected binding probe")
            cpus=tuple(probed)
        elif starting:
            cpus=tuple(armed["cpus"])
        else:
            try:
                cpus=short_cores(observed["idle_cores"],limits["cpus"],rows,off)
            except InsufficientCores:
                return ["idle-physical-cores"],(),None
        need(len(cpus)==limits["cpus"],"wrong short affinity")
        short=Booking("short",order["run"],cpus,limits["memory_mib"]*MIB+HOUSEKEEP_MEMORY,
            HOUSEKEEP_DISK+MIB*(grants["extra_root_mib"]+(limits["disk_mib"] if stage_root else 0)),
            MIB*(0 if stage_root else limits["disk_mib"]))
        outcome=fit([*rows,short],short,observed,opening,sibling_set,off,same_device=root_dev==data_dev)
        if starting:
            reserved_start(outcome,observed)
        return outcome["gaps"],cpus,outcome

    gaps,cpus,outcome=decide(state,rows,observed)
    if outcome is not None:
        gaps+=[gap for gap in (admission_gap(order),cfd_gap(order,end)) if gap is not None]
        check=booked(False)
        check["unrealized_data"]+=grants["extra_data_mib"]*MIB
        need(check==opening and time.time()<opening["until"] and
             (not peers or consent(scope,peers,check,end)[1]==seal),"booking changed")
    view=dict(gaps=gaps,memory_after=outcome and outcome["memory_after"],booked=opening,
              facts=observed,chosen=list(cpus),charge=outcome,peers=peers,share_sha256=seal)
    return seat_wait(view,order,end,seat,observed,lambda sample: not decide(NO_SEAT,others,sample)[0])


def subject(role,run,contract,job):
    return dict(role=role,run=run,contract=contract,job=job)


def identity(row,roles,checking=False):
    exact(row,("role","run","contract","job"),"ledger identity")
    need(row["role"] in roles and shaped(row["run"],RUN) and shaped(row["contract"],SHA)
         and ((checking and row["job"] is None) or shaped(row["job"],GLOBAL)),"ledger identity")


FIXED=(0,2,4,5)
POOL=FIXED+(6,7,8,9)
REST=[n+more for n in (6,7,8,9) for more in (0,12)]
REST.sort()
UNKNOWN="lf-dev-occupancy-unread"
SEAT_CORES="development-seat-cores"
SEAT_IN_USE="NODEB development seat in use"       # said only to a ticket that is signed for the whole node
# Short work uses up one group before it touches the next: cores no seat can take,
# those a seat takes last, those it takes first.
SHORT_ORDER=((1,3),POOL[4:],FIXED)


class _Fallback:
    fixed_cores=FIXED


def light_provider():
    # @@DEFAULT_TEAM@@ never invokes development admission or depends on registration.
    try:
        actor=dev.site()
        if actor.eval_light is True and actor.fixed_cores==FIXED:
            return actor
    except Exception:
        pass
    return _Fallback()


def light_view(provider,phase,who,pin):
    memory=16384*MIB+HOUSEKEEP_MEMORY
    root=(30720+256)*MIB+HOUSEKEEP_DISK
    try:
        v=deepcopy(provider.view_locked(phase,dict(who)))
        exact(v,("revision","booking_sha256","peer","booking","protected_threads"),"light view")
        need(v["peer"] is None and v["booking_sha256"]==pin
             and bounded(v["revision"],0,2**63-1),"unexpected light view")
        a=v["booking"]
        if a is not None:
            need(type(a) is Booking and a.role=="development" and a.reflected==(0,0,0)
                 and a.peaks==(memory,root,0) and len(a.cores)==len(FIXED)
                 and list(a.cores)==sorted(set(a.cores)&set(POOL))
                 and all(sibling_set(n)=={n,n+12} for n in a.cores)
                 and (a.run!=UNKNOWN or a.cores==FIXED),"unverified developer envelope")
        need(v["protected_threads"]==(REST if a is not None and a.run==UNKNOWN else []),
             "unverified developer cores")
        return v
    except Exception:
        return dict(revision=0,booking_sha256=pin,peer=None,protected_threads=list(REST),
                    booking=Booking("development",UNKNOWN,FIXED,memory,root,0))


def seat_threads(state):
    """Every thread the development seat is on or may be on: its cores, their siblings
    and, while its cores are not known, the rest of the pool."""
    seat=state["booking"]
    if seat is None:
        return set()
    return {t for n in seat.cores for t in sibling_set(n)}|set(state["protected_threads"])


def clash(state,cpus):
    """Is one of these CPUs, or its sibling, a core of the seat? The seat may be on any four
    cores of the pool, so an @@DEFAULT_TEAM@@ allocation no longer proves that the seat is not there."""
    held=seat_threads(state)
    return bool(held) and any(held&sibling_set(cpu) for cpu in cpus)


def short_cores(idle,count,rows,excluded):
    """Fill group after group. The rule for a single core stays the one in pick()."""
    chosen=[]
    for group in SHORT_ORDER:
        for cpu in sorted(n for n in set(idle) if min(sibling_set(n)) in group and min(sibling_set(n)) in ALLOCATABLE):
            if len(chosen)==count:
                break
            mine={t for n in chosen for t in sibling_set(n)}
            try:
                chosen.extend(pick((cpu,),1,rows,excluded|mine,sibling_set))
            except InsufficientCores:
                continue
    if len(chosen)<count:
        raise InsufficientCores("insufficient unreserved physical cores")
    return tuple(chosen)


def seat_now():
    """For writing a long reservation: what the seat holds at this hold of site.lock."""
    assert_locked()
    return seat_threads(light_view(light_provider(),"check",{},pinned_digest()))


def survey(target):
    """The same, with the node's sample and with that part of the seat's peak which the sample does not show yet."""
    assert_locked()
    state=light_view(light_provider(),"check",{},pinned_digest())
    observed,rows=measured(target,[state["booking"]] if state["booking"] is not None else [])
    return observed,seat_threads(state),sum(r.memory-r.reflected[0] for r in rows)


def ledger_view(phase,who):
    assert_locked()
    identity(who,("short","long"),phase=="check")
    need(phase in ("check","arm","start"),"unknown ledger action")
    pin=pinned_digest()
    result=light_view(light_provider(),phase,who,pin)
    assert_locked()
    need(pinned_digest()==pin,"site changed under lock")
    return result


def pinned_digest():
    return digest(pinned(SYSTEM_SITE/"site.json"))


def commit_locked(changes):
    assert_locked()
    need(not changes,"@@DEFAULT_TEAM@@ never writes the development ledger")


def settle_locked(phase,subject,evidence):
    assert_locked()
    need(phase in ("exit","free"),"unknown light phase")
    identity(subject,("long","short"))
    return True


def exiting(role,record):
    # Original terminal and release receipts are published by the @@DEFAULT_TEAM@@ owner.
    return None


def long_sample(verified,reserve,data,phase,job):
    """The node's sample, what the ledger says, and the seat with the memory that is seen to be its own."""
    state=ledger_view(phase,subject("long",verified[0]["run"],verified[-1],job))
    observed,rows=measured(data,[state["booking"]] if state["booking"] is not None else [])
    return observed,state,rows


def long_fit(verified,reserve,opening,observed,data,phase,job,changes,legacy,*,sample):
    assert_locked()
    o,_,g,contract=verified
    state,others=sample
    seat=others[0] if others else None
    peer=state["peer"]
    peers=[peer] if peer else []
    held=set(reserve["protected_threads"])
    total=dict(opening)
    charge={"extra_root_mib":0,"extra_data_mib":0}
    seal=None
    if peer:
        need(allows(reserve,{"development"}),"exclusive long or unsigned development sharing")
        scope=dict(run=o["run"],contract=contract)
        charge,seal=consent(scope,peers,opening,g["return_by"],authority=BASE/"authority")
        held.update(charge["protected_threads"])
    limits=o["limits"]
    root=Path("/").stat().st_dev
    on_root=data.stat().st_dev==root
    other=Path("/data").stat().st_dev if peer else data.stat().st_dev
    need(on_root or data.stat().st_dev==other,"unaccounted workload filesystem")
    if peer and on_root and root!=other:
        observed,others=measured(Path("/data"),others)
    local=limits["disk_mib"] if on_root else reserve["root_mib"]
    alloc=Booking("long",o["run"],tuple(reserve["cores"]),limits["memory_mib"]*MIB+HOUSEKEEP_MEMORY,
                   HOUSEKEEP_DISK+(local+charge["extra_root_mib"])*MIB,
                   0 if on_root else limits["disk_mib"]*MIB)
    total["unrealized_data"]+=charge["extra_data_mib"]*MIB
    # What the caller found short although the seat has no part in it. fit looks at the other three again.
    apart=set(legacy["gaps"])-{"memory-floor-40GiB","reserved-cores-busy","idle-physical-cores"}

    def room(state,rows,observed):
        return fit([*rows,alloc],alloc,observed,total,sibling_set,held|set(state["protected_threads"]),same_device=root==other)

    def explained():
        return seat_wait(legacy,o,g["return_by"],seat,observed,lambda sample: not apart and not room(NO_SEAT,[],sample)["gaps"])

    if clash(state,[*reserve["cores"],*reserve["protected_threads"]]):
        legacy["gaps"].append(SEAT_CORES)
        return explained()
    if seat is not None and reserve.get("exclusive_scope")!="cores":
        # Signed for the whole node: it waits for the seat, and the seat for it.
        legacy["gaps"].append(SEAT_IN_USE)
        return explained()
    result=room(state,others,observed)
    need(booked(False)==opening and time.time()<opening["until"] and (not peer or
         consent(scope,peers,opening,g["return_by"],authority=BASE/"authority")[1]==seal),"changed long clearance")
    if others or held!=set(reserve["protected_threads"]):
        legacy.update(observed=observed,memory_after=result["memory_after"],
                      gaps=sorted(set(legacy["gaps"]+result["gaps"])))
    if peer:
        legacy.update(peers=peers,share_sha256=seal)
    legacy["gaps"]+=[gap for gap in (admission_gap(o),cfd_gap(o,g["return_by"])) if gap is not None]
    if not legacy["gaps"]:
        gap=exclusive_short_gap()
        if gap:
            legacy["gaps"].append(gap)
            return legacy
    return explained()

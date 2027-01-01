"""Pure, typed checks over trusted records. Never construct a grant from a job ad."""
from dataclasses import dataclass
from order_model import (MIB,GIB,GEN,GLOBAL,KEY,RUN,SHA,bounded,shaped,matches,
                         reject, HOUSEKEEP_MEMORY,HOUSEKEEP_DISK)

# Capacity is a limit on business reservations, not the size advertised by a native stub.
# The development role has no grant provider here. A separate release must supply one.
LIMITS={"long":(4,16384,16384),"short":(4,40960,16384),"development":(4,16384,30720)}


@dataclass(frozen=True)
class Ref:
    role: str
    run: str
    contract: str
    job: str
    slot: str
    signature: dict
    site: str="nodeb"

    @property
    def key(self):
        return self.site,self.role

    def __post_init__(self):
        reject(self.site in ("mac","nodeb") and (self.role=="development" or self.site=="nodeb")
               and self.role in LIMITS and shaped(self.run,RUN) and shaped(self.contract,SHA)
               and shaped(self.job,GLOBAL) and type(self.slot) is str and self.slot
               and matches(self.signature,{"cirunid": self.run, "@@NAMESPACE@@contractsha256": self.contract, "globaljobid": self.job, "procid": 0, "clusterid": int(GLOBAL.fullmatch(self.job)[1]), "@@NAMESPACE@@generation": GEN}) and shaped(self.signature["@@NAMESPACE@@businesskey"],KEY),
               "missing trusted scope")


def index(claims):
    groups={}
    seen=set()
    for c in claims:
        reject(isinstance(c,Ref) and c.key not in groups,"duplicate or unavailable resource class")
        for field,x in [("job",c.job),("slot",c.slot),("run",c.run),("contract",c.contract),
                        ("key",c.signature["@@NAMESPACE@@businesskey"])]:
            reject((field,x) not in seen,"overlapping "+field)
            seen.add((field,x))
        groups[c.key]=c
        reject(len(groups)<=3,"fourth admission waits")
    return groups


def classify(rows, claims):
    """Total mapping against independently verified claims, without auto-discovery."""
    wanted=index(claims)
    by_id={c.job:c for c in wanted.values()}
    found={}
    for row in rows:
        c=by_id.get(row["globaljobid"])
        reject(c is not None and c.key not in found and matches(row,c.signature),
               "unknown, changed or duplicate native job")
        reject(all(not row.get(k) or row[k]==c.slot for k in ("remotehost","lastremotehost")),
               "another slot")
        found[c.key]=row
    reject(found.keys()==wanted.keys(),"missing queue member")
    return found


@dataclass(frozen=True)
class Booking:
    role: str
    run: str
    cores: tuple
    memory: int
    root: int
    data: int
    # Only bytes independently attributed to this allocation in the SAME snapshot.
    # Without a reliable delta use zero (i.e. reserve the entire peak).
    reflected: tuple=(0,0,0)

    def __post_init__(self):
        reject(self.role in LIMITS and shaped(self.run,RUN),"unknown allocation")
        n,m,d=LIMITS[self.role]
        reject(type(self.cores) is tuple and bounded(len(self.cores),1,n) and
               all(bounded(c,0,65535) for c in self.cores) and
               bounded(self.memory,1,m*MIB+HOUSEKEEP_MEMORY) and
               bounded(self.root,0,2**50) and bounded(self.data,0,d*MIB) and self.root+self.data>0
               and type(self.reflected) is tuple and len(self.reflected)==3 and
               all(bounded(actual,0,peak) for actual,peak in zip(self.reflected,self.peaks)),
               "bad CPU, memory or storage reservation")

    @property
    def peaks(self):
        return self.memory,self.root,self.data


def fit(allocations, request, facts, reserved, siblings, protected, *, same_device):
    """reserved contains only other unreflected obligations, excluding these runs."""
    reject(type(same_device) is bool and request in allocations and
           request.reflected==(0,0,0),"new work must be fully budgeted")
    used=set(protected)
    roles=set()
    runs=set()
    memory=reserved["unrealized_memory"]
    root=reserved["unrealized_root"]
    data=reserved["unrealized_data"]
    reject(all(bounded(x,0,2**50) for x in (memory,root,data,reserved["unrealized_cores"]))
           and bounded(reserved["io_ceiling_pct"],1,100),"invalid prior allocations")
    reject(all(bounded(facts[k],0,2**63-1) for k in ("memory_available","swap_free","root_used",
               "root_available","data_available")) and all(bounded(c,0,65535)
               for c in [*used,*facts["idle_cores"]]),"invalid resource measurement")
    def occupy(cpu):
        group=set(siblings(cpu))
        reject(cpu in group and not group.intersection(used),"occupied core or sibling")
        used.update(group)
    for a in allocations:
        reject(a.run not in runs and a.role not in roles,"duplicate booking")
        roles.add(a.role)
        runs.add(a.run)
        for cpu in a.cores:
            occupy(cpu)
        m,r,d=(p-q for p,q in zip(a.peaks,a.reflected))
        memory+=m
        root+=r
        data+=d
    gaps=[]
    if same_device:
        root+=data
        data=0
    left=facts["memory_available"]-memory
    root_free=facts["root_available"]-root
    data_free=root_free if same_device else facts["data_available"]-data
    if left<40*GIB: gaps.append("memory-floor-40GiB")
    if facts["swap_free"]<=0: gaps.append("host-swap-exhausted")
    if 4*(facts["root_used"]+root)>=3*(facts["root_used"]+facts["root_available"]):
        gaps.append("root-disk-75-percent")
    if request.role=="short" and request.data>4*GIB and not same_device:
        data_used=facts["data_used"]
        reject(bounded(data_used,0,2**63-1),"invalid target disk measurement")
        if 4*(data_used+data)>=3*(data_used+facts["data_available"]):
            gaps.append("data-disk-75-percent")
    if root_free<20*GIB: gaps.append("root-free-20GiB")
    if data_free<4*GIB: gaps.append("data-free-4GiB")
    for disk in ("root","data"):
        if not 0<=facts[disk+"_io_pct"]<reserved["io_ceiling_pct"]:
            gaps.append(disk+"-io")
    idle=set(facts["idle_cores"])
    free=set()
    for cpu in idle:
        group=frozenset(siblings(cpu))
        reject(cpu in group,"topology changed")
        if not group.intersection(used):
            free.add(group)
    if not set(request.cores)<=idle or len(free)<reserved["unrealized_cores"]:
        gaps.append("idle-physical-cores")
    return dict(gaps=gaps,memory_after=left,root_after=root_free,data_after=data_free,
                charged_roles=sorted(roles))


def reserved_start(outcome, facts):
    """Only for a released short with the original CPUs and a fresh full fit."""
    from math import isfinite
    for key in ("root_io_pct","data_io_pct"):
        value=facts[key]
        reject(type(value) in (int,float) and isfinite(value) and value>=0,"invalid disk I/O sample")
    notices=[k for k in outcome["gaps"] if k in ("idle-physical-cores","root-io","data-io")]
    if notices:
        outcome["start_notices"]=notices
        outcome["gaps"]=[k for k in outcome["gaps"] if k not in notices]
    return outcome


class InsufficientCores(ValueError):
    pass


def pick(available, count, peers, protected, siblings):
    """Idle siblings of active, sleeping or reserved jobs are not new cores."""
    used=set(protected)
    for peer in peers:
        for cpu in peer.cores:
            used.update(siblings(cpu))
    chosen=[]
    for cpu in sorted(set(available),key=lambda n:(n not in (1,2,3,4),n)):
        group=set(siblings(cpu))
        reject(cpu in group,"topology missing")
        if not used.intersection(group):
            chosen.append(cpu)
            used.update(group)
            if len(chosen)==count:
                return tuple(chosen)
    raise InsufficientCores("insufficient unreserved physical cores")

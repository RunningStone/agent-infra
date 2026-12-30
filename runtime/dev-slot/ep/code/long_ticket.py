from dataclasses import dataclass
from hashlib import sha256
import re
from coexist import GEN,LONG,OWNER,USER,need
from order_model import RUN,KEY,GLOBAL,SHA,shaped,bounded
PROFILE = "eval-nodeb-long-v1"
SCHEMA = "@@NAMESPACE@@.eval-long/1"
WORK = re.compile(r"[a-z][a-z0-9-]{2,40}")
MSG = re.compile(r"msg_[a-f0-9]{12}")
# Max from signed opening to native hard stop, including dispatch and kill grace.
MAX_WALL = 24*3600
MAX_RETURN = MAX_WALL + 3600
LEASE = 2400
RESOURCES = {"cpus": 4, "memory_mib": 16384, "disk_mib": 16384, "seconds": MAX_WALL}


@dataclass(frozen=True)
class Ticket:
    run: str
    key: str
    binding_hash: str
    job: str
    priority: int
    opens: int
    cutoff: int
    hard_until: int
    return_by: int
    cpus: int
    memory_mib: int
    disk_mib: int

    def __post_init__(self):
        need(shaped(self.run, RUN) and shaped(self.key, KEY) and shaped(self.binding_hash, SHA)
             and shaped(self.job, GLOBAL) and bounded(self.priority, -100, 100)
             and all(bounded(getattr(self, k), 1, RESOURCES[k]) for k in ("cpus","memory_mib","disk_mib"))
             and all(type(v) is int for v in (self.opens,self.cutoff,self.hard_until,self.return_by))
             and 0 < self.opens < self.cutoff < self.hard_until < self.return_by <= self.opens+MAX_RETURN
             and self.cutoff-self.opens <= 900 and self.hard_until-self.opens <= MAX_WALL
             and self.return_by-self.hard_until<=3600,
             "bad bound ticket")

    @classmethod
    def from_order(cls, verified, job):
        req, a, g, binding = verified
        return cls(req["run"], req["key"], binding, job, a["priority"], g["opens"], g["cutoff"],
                   g["hard_until"], g["return_by"], *(req["limits"][k] for k in ("cpus","memory_mib","disk_mib")))

    @property
    def unit(self):
        return "@@NAMESPACE@@-eval-long-"+sha256(self.run.encode("ascii")).hexdigest()[:24]+".service"

    @property
    def cluster(self):
        return int(self.job.split("#")[1].split(".")[0])

    @property
    def signature(self):
        return {"ciworkload": PROFILE, "@@NAMESPACE@@generation": GEN, "@@NAMESPACE@@businesskey": self.key, "cirunid": self.run, "@@NAMESPACE@@contractsha256": self.binding_hash, "globaljobid": self.job, "clusterid": self.cluster, "procid": 0, "owner": OWNER, "user": USER, "jobuniverse": 5, "jobprio": self.priority, "cmd": "/usr/bin/false", "requestcpus": self.cpus, "requestmemory": self.memory_mib, "requestdisk": self.disk_mib*1024, "requestgpus": 0, "jobleaseduration": LEASE, "allowedexecuteduration": self.hard_until-self.opens}

    def admissible(self, now):
        return self.opens <= now < self.cutoff

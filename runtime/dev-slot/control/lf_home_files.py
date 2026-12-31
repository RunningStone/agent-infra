"""@@REMOTE_NODE@@ only. Inputs are immutable installation approvals or protected management records."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import threading
import sys
import time

from lf_protocol import encode,NODEB_POOL,GEN, SHA, SLOTS, isint, valid, same, need, fields, exact, decode, digest
from lf_booking_v1 import LEGACY_RUNNER_PEAK
from lf_store import Store, safe_root, protected
from lf_local_events import SERVICE_END
from lf_local_events import ReporterBase

SITE = "nodeb"
ADMIN = Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@") / GEN / "supervisor-retry-02"
CODE = ADMIN/"a2-v2"
ROOT = ADMIN/"lf-dev"
DRIVER = "local.@@ACCOUNT@@.@@NAMESPACE@@.production-lf-nodeb"
from lf_protocol import nodeb_limits
LIMITS = nodeb_limits()
def now():
    return int(time.time())


def read_bytes(path,maximum=65536,mode=0o400):
    # Paths are selected here or sealed in the installation inventory. Never from Runner text.
    need(path.is_absolute() and path.resolve(strict=True)==path, "unexpected file path")
    st = protected(path,mode)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as f:
        before = os.fstat(f.fileno())
        need(os.path.samestat(before,st) and 0<before.st_size<=maximum,"unexpected size or inode")
        data=f.read(maximum+1)
        end=os.fstat(f.fileno())
    need(len(data)==before.st_size==end.st_size and before.st_mtime_ns==end.st_mtime_ns and
         os.path.samestat(end,protected(path,mode)),"changed file")
    return data


def state(name):
    need(name in ("control","gates","notices","management","health"),"unknown controller ledger")
    lane=ROOT/name
    return Store(lane,lane/"site.lock")


@contextmanager
def exclusive(name):
    need(name in ("driver.lock","manager.lock","mux.lock","admission.lock"),"unknown lock")
    path=ROOT/name
    st=protected(path,0o600)
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(os.path.samestat(st,os.fstat(fd)) and os.path.samestat(st,protected(path,0o600)),"lock identity")
        yield
    finally:
        os.close(fd)


def operator():
    need(sys.platform=="darwin" and os.geteuid()==os.getuid()==ROOT.stat().st_uid!=0 and __debug__
         and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"expected Mac management process")
    safe_root(ROOT)


def validate_order(o,profile):
    exact(o,"schema generation site site_set slot change_id rollback_go order_from order_until "
            "runner_id route_epoch service_until profile_sha256 baseline_sha256 package_sha256 "
            "submit_id cm_id schedd_address_sha256 schedd_start seat_order_sha256 base fixed_cores "
            "priority allow_cancel_cold")
    need(fields(o,dict(schema="@@NAMESPACE@@.lf-nodeb-install/1",generation=GEN,site=SITE,site_set=[SITE],
            slot=SLOTS[SITE],profile_sha256=digest(profile),service_until=SERVICE_END,
            runner_id="dev-seat-nodeb",route_epoch=1,fixed_cores=list(NODEB_POOL))) and
         o["submit_id"]!=o["cm_id"] and same(profile[SITE]["limits"],LIMITS),"wrong authority or specification")
    need(valid(o["change_id"]) and valid(o["rollback_go"])
         and isint(o["priority"],-10000,10000)
         and isint(o["order_from"],1,SERVICE_END) and isint(o["order_until"],o["order_from"]+1,SERVICE_END)
         and isint(o["schedd_start"],1) and all(valid(o[k],SHA) for k in (
            "baseline_sha256","package_sha256","seat_order_sha256","submit_id","cm_id","schedd_address_sha256"))
         and type(o["allow_cancel_cold"]) is bool
         and same(o["base"],dict(kind="runner_base",memory_peak_bytes=LEGACY_RUNNER_PEAK)),
         "incomplete installation order")
    return o


# The release installer verifies these files before sealing the machine-specific image.
# Do not traverse arbitrary sibling directories, especially the mutable @@DEFAULT_TEAM@@ journal.
DEPENDENCIES = (
    "a2_entry gate_exchange long_bind long_resident long_native long_entry long_pin long_remove "
    "long_ticket long_policy long_carry pool peer_lane dev_hooks peers native supervisor joint "
    "protected_io shadow_switch shadow_ready coexist long_short/cut long_short/short_policy "
    "lf_seat_ctl lf_seat_order lf_seat_desk lf_seat_pin "
    "lf_home lf_runtime lf_channel lf_link lf_local_events lf_store lf_custody lf_guard "
    "lf_policy lf_driver lf_plan lf_fixed_cores lf_protocol lf_bridge lf_transport lf_resident lf_site_client "
    "lf_control_v1 lf_home_files lf_hooks lf_wait_v1 lf_booking_v1 lf_parallel lf_deploy nodeb_login lf_eval_pin phase_switch"
).split()


def build_image():
    """Derive the immutable inputs again on restart. Never approve new code during a restart."""
    from joint import LEGACY
    rows=[]
    for name in [n+".py" for n in DEPENDENCIES]+["site-profiles.json","seat-order.json",
                                                  "schedd-gate.baseline-open.conf"]:
        path=CODE/name
        rows.append(dict(path=str(path),mode=0o400,sha256=digest(read_bytes(path,8<<20))))
    profile=decode(read_bytes(CODE/"site-profiles.json"))
    raw=read_bytes(CODE/"seat-order.json")
    seat=decode(raw)
    need(seat["schema"]=="@@NAMESPACE@@.lf-seat-order/1" and valid(seat["go"]),"seat order")
    plan=decode(read_bytes(ADMIN/"plan.json",32768))
    origin=decode(read_bytes(LEGACY/"live-policy.json",4096))
    need(plan["generation"]==GEN and plan["submit_container_id"]==origin["submit_id"] and
         plan["cm_container_id"]==origin["cm_id"],"resident identity mismatch")
    hashes=dict(profile_sha256=digest(profile),baseline_sha256=digest(rows[:20]),package_sha256=digest(rows))
    inventory=dict(files=rows,**hashes)
    order=dict(schema="@@NAMESPACE@@.lf-nodeb-install/1",generation=GEN,site=SITE,site_set=[SITE],
               slot=SLOTS[SITE],change_id=seat["go"],rollback_go=seat["rollback_go"],
               order_from=seat["order_from"],order_until=seat["order_until"],service_until=SERVICE_END,
               route_epoch=1,runner_id="dev-seat-nodeb",fixed_cores=list(NODEB_POOL),
               submit_id=origin["submit_id"],cm_id=origin["cm_id"],schedd_start=plan["schedd_start"],
               schedd_address_sha256=origin["schedd_address_sha256"],seat_order_sha256=digest(raw),
               base=dict(kind="runner_base",memory_peak_bytes=LEGACY_RUNNER_PEAK),
               priority=0,allow_cancel_cold=True,**hashes)
    return validate_order(order,profile),inventory


class Installed:
    def __init__(self):
        operator()
        order,inventory=build_image()
        stamp=dict(order_sha256=digest(order),inventory_sha256=digest(inventory))
        self.image=ROOT/"images"/digest(stamp)
        need(read_bytes(self.image/"sealed.json")==encode(stamp),"this release has not been activated")
        need(type(stamp) is dict and all(valid(stamp[k], SHA) for k in
             ("order_sha256", "inventory_sha256")), "unsealed control image")
        self.pin=dict(stamp)
        self.pid=os.getpid()
        self._local=threading.local()
        self._origin=Path(sys.argv[0])
        need(self._origin==Path(sys.modules["__main__"].__file__),"launcher identity")
        self._registered=None
        self.profile=decode(read_bytes(CODE/"site-profiles.json"))
        self.order=validate_order(decode(self.raw_order()),self.profile)
        need(same(self.order,order),"other approval")
        self.verified_at=None
        self.verify_image()

    def current(self):
        operator()
        need(self.pid == os.getpid() and self._origin == Path(sys.argv[0])
             and self._origin in self.paths and self._origin==Path(sys.modules["__main__"].__file__),
             "not the installed process")
        need(same(self.order,decode(self.raw_order())) and
             same(self.profile,decode(read_bytes(CODE/"site-profiles.json"))),
             "changed approval or profile")
        return True

    def raw_order(self):
        src=read_bytes(self.image/"order.json")
        need(digest(src)==self.pin["order_sha256"],"approval changed")
        return src

    def verify_image(self):
        raw=read_bytes(self.image/"inventory.json",2**20)
        need(digest(raw)==self.pin["inventory_sha256"],"authority inventory")
        spec=decode(raw)
        need(spec["package_sha256"]==self.order["package_sha256"] and
             spec["baseline_sha256"]==self.order["baseline_sha256"] and
             spec["profile_sha256"]==digest(self.profile) and spec["files"],"mixing releases")
        need(type(spec["files"]) is list and 1<=len(spec["files"])<=4096, "bad inventory")
        seen=set()
        for item in spec["files"]:
            exact(item,"path mode sha256")
            path=Path(item["path"])
            need(path not in seen and path.is_absolute() and
                 valid(item["sha256"],SHA) and isint(item["mode"],0,0o755) and not item["mode"]&0o022,
                 "bad inventory path")
            need(digest(read_bytes(path,8<<20,item["mode"]))==item["sha256"],"unexpected release member")
            seen.add(path)
        need({CODE/n for n in ("lf_home.py","lf_driver.py","lf_runtime.py","lf_home_files.py",
            "lf_seat_desk.py","lf_protocol.py","lf_control_v1.py","lf_resident.py",
            "gate_exchange.py","a2_entry.py","lf_local_events.py",
            "lf_seat_order.py","lf_store.py",
            "supervisor.py","long_bind.py","native.py","dev_hooks.py","pool.py")}<=seen,
            "missing runtime files")
        need(self._origin.suffix==".py" and self._origin in seen and self._origin.is_absolute()
             and self._origin.resolve(strict=True)==self._origin, "unlisted launcher")
        self.paths=seen
        self.verified_at=now()

    def verify(self,s):
        self.current()
        order=self.order
        need(s["site"]==SITE
             and set(s["site_set"])=={SITE} and s["order_sha256"]==self.pin["order_sha256"]
             and same(s["profiles"],self.profile) and s["generation"]==GEN,"wrong registration")
        identity=tuple(id(s[k]) for k in ("supervisor","client","pool","dev_hooks"))
        need(self._registered in (None,identity) and s["supervisor"].root == ADMIN,
             "different service objects")
        for name in ("lf_home_files","lf_local_events","lf_store","lf_seat_desk",
                     "pool","dev_hooks","lf_runtime","lf_protocol","lf_home","long_carry",
                     "long_resident","long_bind","long_native","joint","peer_lane"):
            path=Path(sys.modules[name].__file__)
            need(path.name==name+".py" and path in self.paths and path.resolve(strict=True)==path,
                 "other runtime module "+name)
        for name in ("dev_hooks","pool"):
            need(s[name] is sys.modules[name], "other hook identity")
        p=s["supervisor"].p
        need(fields(p,dict(generation=GEN,submit_container_id=order["submit_id"],
                           cm_container_id=order["cm_id"],schedd_start=order["schedd_start"]))
             and fields(s["client"].p,{k:order[k] for k in ("cm_id","submit_id","schedd_address_sha256")}),
             "unapproved Submit or CM")
        plan=decode(read_bytes(ADMIN/"plan.json",32768,0o400))
        need(fields(plan, {k:p[k] for k in ("generation","submit_container_id","cm_container_id",
                    "schedd_start","schedd_address")}),"registered plan drift")
        self._registered=identity
        return True

    def open_for(self,until):
        o=self.order
        return (self.current() and isint(until,1) and o["order_from"]<=now()<until<=o["order_until"] and
                not any(os.path.lexists(ROOT/name) for name in ("STOP","revoked.json","FREEZE")))

    def allowed_source(self,grant):
        from lf_seat_desk import allowed
        return (grant["site"]==SITE and grant["business_until"]>now() and
                self.open_for(now()+1) and allowed(grant) is True)


class Reporter(ReporterBase):
    def __init__(self,store,health):
        super().__init__(store,health,now)

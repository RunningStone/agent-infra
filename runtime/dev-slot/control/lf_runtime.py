"""Resident integration points. Site bindings are injected by the final reviewed installer."""
import time
import subprocess
from lf_protocol import need, GEN, fields, isint, SLOTS, valid, SHA, decode, projection
from lf_resident import station

_installed=None


def bind(runtime):
    global _installed
    need(_installed is None and runtime["generation"]==GEN and runtime["site_set"]=={"nodeb"}
         and valid(runtime["order_sha256"],SHA)
         and runtime["verify_order"](runtime) is True, "missing approved runtime bindings")
    _installed=runtime


def get():
    if _installed is None:
        # The reviewed launcher installs this module alongside lf_runtime. No fallback discovery.
        from lf_home import bootstrap
        return bootstrap()
    return _installed


def project_station(sup,site,rows):
    if site!="nodeb":
        return rows
    # @@DEFAULT_TEAM@@ verifies its own ads. A missing or stale developer ad only closes development.
    return [a for a in rows if projection(a).get("name")!=SLOTS["nodeb"]]


def short_slots(resident):
    """Keep both original @@DEFAULT_TEAM@@ ads, independent of development registration or its files."""
    wanted=("Name,Machine,MyAddress,DaemonStartTime,LastHeardFrom,State,Activity,@@NAMESPACE_UPPER@@Admission,"
            "@@NAMESPACE_UPPER@@EvalAdmission,AuthenticatedIdentity,@@NAMESPACE_UPPER@@Generation,Cpus,Memory,Disk,Gpus,"
            "PartitionableSlot,@@NAMESPACE_UPPER@@DevAdmission,@@NAMESPACE_UPPER@@DevUntil")
    raw=resident.command(["container","exec","--user","0:0",resident.p["cm_id"],"/usr/bin/condor_status",
                         "-constraint",'Machine =?= "@@REMOTE_MACHINE@@"',"-json","-attributes",wanted])
    actual=decode(raw)
    need(type(actual) is list,"invalid station inventory")
    retained=project_station(None,"nodeb",actual)
    from lf_protocol import SHORT,LONG
    now=int(time.time())
    need(len(retained)==2 and {projection(a)["name"] for a in retained}=={SHORT,LONG}
         and all(isint(projection(item)["lastheardfrom"],now-59,now+3) for item in retained),
         "missing or stale @@DEFAULT_TEAM@@ station")
    return {item["Name"]:item for item in retained}


def occupied(sup):
    """Only the native queue establishes occupation. Driver telemetry is advisory."""
    busy=any(projection(row).get("ciworkload")=="@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1" for row in sup.queue())
    runtime=_installed
    if runtime is not None:
        try:
            report=runtime["driver_readback"](sup)
            need(fields(report,dict(generation=GEN)) and type(report["occupied"]) is bool
                 and isint(report["at"],int(time.time())-30,int(time.time())), "stale developer driver")
        except Exception as exc:
            try:
                runtime["alert"]("driver-readback",type(exc).__name__)
            except Exception:
                pass
    return busy


def inspect_renewal(sup,locator,previous=None,*,phase=None):
    return get()["carry"].inspect(sup,locator,previous,phase=phase)


def drive_once(runtime,admit=True):
    """Generate candidates in existing priority order. Queued work never receives a premature lease."""
    monitor=runtime["monitor"]
    busy=monitor.poll()
    now=runtime["now"]()
    station=runtime.get("station_transport")
    if hasattr(station,"maintain"):
        station.maintain(monitor.c.a)
    runtime["application"].poll()
    runtime["publish"](dict(at=runtime["now"](),generation=GEN,occupied=busy,ready=True))
    if admit and not busy:
        for site in runtime["ordered_candidates"]():
            if site["site"]!=runtime["site"] or site["site"] not in runtime["site_set"]:
                continue
            deadline,service=runtime["authorization"](site)
            from lf_control_v1 import TierPending
            try:
                item=monitor.c.peek(site,deadline,service,runtime["verify_source"])
            except TierPending:
                continue
            if not item or not runtime["can_issue"]():
                continue
            offer,grant=item
            # Home freezes the allocation ID and reservation once per offer. A replay returns the original image.
            contract=runtime["freeze"](offer,grant,site)
            if contract is not None:
                monitor.c.submit(contract)
                break
    return busy


def construct(services):
    """Bind once in each authorized service process. The installer supplies verified objects, never a job config."""
    from lf_transport import Link
    from lf_plan import Allocator
    from lf_bridge import GateBridge, Monitor, eval_inspector
    from lf_resident import Native, Carry
    from lf_control_v1 import Control
    from lf_booking_v1 import host_guard
    from lf_hooks import install_control, ControlProvider

    s=services
    site=s["site"]
    need(site in s["site_set"] and s["verify_order"](s) is True,"unverified service bindings")
    clock=s["now"]
    allocation=Allocator(s["store"],s["profiles"],clock,s["window"],s["reservation"])
    wire=Link(s["store"],clock,s["station_transport"]) if site=="nodeb" else s["site_wire"]
    if site=="nodeb":
        need(s["bind_budget"](wire.reserve,wire.refund) is True,"unmetered transport")
    bridge=GateBridge(s["client"],s["supervisor"],s["queue_lock"],s["limits"],s["gate_store"],
                      s["site_control"],s["permit"],clock)
    native=Native(s["base"],s["client"],s["supervisor"],bridge,clock)
    control=Control(s["store"],clock,s["application"],wire,native,s["profiles"],allocation.authority,
                    s["current"],s["still"])
    bridge.provider=install_control(s["dev_hooks"],ControlProvider(control,s["gate_store"],s["pool"],
                                      s["dev_hooks"],s["owner_evidence"],clock))
    monitor=Monitor(control,None,site=site)
    carry=Carry(control,eval_inspector(s["eval_inspect"]),s["reader"],clock)
    return dict(s,monitor=monitor,carry=carry,freeze=allocation.freeze,provider=bridge.provider)


def serve_driver(runtime,stop,wait):
    """The service manager owns lifecycle. No automatic retries of irreversible RPCs on failure."""
    while not stop():
        start=time.monotonic()
        try:
            drive_once(runtime)
        except (ValueError,OSError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            runtime["alert"]("driver",type(exc).__name__)
        wait(max(0.01,1-(time.monotonic()-start)))

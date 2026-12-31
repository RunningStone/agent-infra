"""Authenticated @@REMOTE_NODE@@-only control bootstrap on Mac. No discovery or startup from job arguments."""
from pathlib import Path
import sys
from lf_protocol import GEN,need,digest,same,encode,Wait
from lf_home_files import ADMIN,CODE,ROOT,SITE,Installed,Reporter,state,now,exclusive,operator
from lf_policy import Parallel
from lf_guard import Admission,pinned_reservation
from lf_custody import Custody


class Live:
    """Only the two pure generation methods are shared with the offline renderer."""
    submit_gate=Parallel.submit_gate

    def program(self,c,peers=()):
        from lf_resident import readback_program
        return readback_program(Parallel.program(self,c,peers))

    def __init__(self,issue):
        import long_policy,long_native
        from joint import gate_bytes
        self.gate=gate_bytes(True)
        self.shared=CODE
        self.native,self.policy=long_native,long_policy
        self.pins={"reference/shared/native.py":issue.pin["native"]}
        need(digest(issue.source)==issue.pin["native"] and self.gate==(CODE/"schedd-gate.baseline-open.conf").read_bytes(),
             "unapproved generator")


def services(installed,issue,module,station,store,gates,reporter,clock):
    import dev_hooks,pool,long_carry
    guard=Admission(installed,issue,module,store,gates,clock)
    permit=Custody(guard,station,reporter)
    o=installed.order

    def reservation(c):
        if not guard.has_room():
            return None
        raw=station.reserve_fixed(c)
        if raw is None:
            return None
        return pinned_reservation(o,c,raw)

    import lf_seat_desk
    services=dict(site=SITE,site_set={SITE},generation=GEN,order_sha256=installed.pin["order_sha256"],
          verify_order=installed.verify,profiles=installed.profile,now=clock,store=store,gate_store=gates,
          base=Live(issue),client=issue.client,supervisor=issue.sup,queue_lock=guard.lock,limits=issue.limits,
          dev_hooks=dev_hooks,pool=pool,permit=permit,reader=permit.reader,eval_inspect=long_carry.inspect,
          owner_evidence=lambda r:station.evidence(r["contract"]),bind_budget=station.bind_budget,
          verify_ad=guard.verify_ad,site_control=station,station_transport=station,book=station,
          window=guard.window,reservation=reservation,ordered_candidates=guard.candidates,can_issue=guard.has_room,
          authorization=lambda site:(o["order_until"],o["service_until"]),verify_source=installed.allowed_source,
          alert=reporter.alert,publish=reporter.publish,driver_readback=reporter.readback,
          installed=installed,order=o)
    services["application"],services["current"]=lf_seat_desk.build(services)
    services["still"]=lf_seat_desk.still
    station.current=services["current"]
    return services


def bootstrap():
    import lf_runtime
    if lf_runtime._installed is not None:
        return lf_runtime.get()
    operator()
    if str(CODE) not in sys.path:
        sys.path.insert(0,str(CODE))
    from lf_channel import Station
    import long_bind,long_resident,peer_lane
    installed=Installed()
    main=sys.modules["__main__"]
    if Path(getattr(main,"__file__","")).resolve()==CODE/"supervisor.py":
        module=main
    else:
        import supervisor as module
    need(Path(module.__file__).resolve()==CODE/"supervisor.py" and
         long_resident.ADMIN==ADMIN and long_resident.ROOT==CODE,"wrong controller image")
    sup=module.Supervisor(ADMIN)
    issue=long_bind.issue_for(long_resident.Resident(),sup,long_resident.PROGRAM)
    reporter=Reporter(state("notices"),state("health"))
    store=state("control")
    station=Station(installed,store,state("management"),now)
    bound=services(installed,issue,module,station,store,state("gates"),reporter,now)
    lf_runtime.bind(lf_runtime.construct(bound))
    return lf_runtime.get()

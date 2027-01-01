"""Starts the @@REMOTE_NODE@@ site service.
  lf_site_launch.py run        resident service (lf-site.service)
  lf_site_launch.py check      verify order, files, units, container and originals; change nothing
  lf_site_launch.py init       once, at install: create the shared ledger from order.json and site.json
Every path is fixed here or in order.json. order.json is pinned by digest in lf_site_pin.py."""
import importlib
import os
import signal
import socket
import sys
import time
from pathlib import Path

GEN = "@@GENERATION@@"
ROOT = Path.home()/"@@RESIDENT_DOTDIR@@"/GEN
LANE = ROOT/"lf-site"
CODE = LANE/"code"
ORIGINAL = Path.home()/"@@REMOTE_COMMITMENTS_REL@@"      # the original entrance registers here
# Our files first, then the short lane's and the long lane's, in the order site_runner.py uses.
PATHS = [str(CODE), str(ROOT/"nodeb-eval/code"), str(ROOT/"eval-long/code")]


def clock():
    return int(time.time())


class Order:
    """order.json, 0400, digest pinned at build time. files: every program byte this service runs."""
    FIELDS = ("schema generation site service slot cores container docker docker_socket workspaces box_unit_sha256 site_unit_sha256 "
              "route_epoch runner_base files eval_peaks_excluded_from_booking eval_programs_disable_swap")

    def __init__(self):
        from lf_protocol import decode, digest, exact, fields, need, same
        from lf_fixed_cores import CORES
        from lf_protocol import SLOTS
        import lf_site_pin
        raw = (LANE/"authority/order.json").read_bytes()
        need(digest(raw) == lf_site_pin.ORDER, "installation order is not the approved one")
        self.row, self.sha256, self.digest = decode(raw), digest(raw), digest
        exact(self.row, self.FIELDS)
        need(fields(self.row, dict(schema="@@NAMESPACE@@.lf-site-order/1", generation=GEN, site="nodeb", slot=SLOTS["nodeb"]))
             and same(self.row["cores"], list(CORES)) and self.row["eval_peaks_excluded_from_booking"] is True
             and self.row["eval_programs_disable_swap"] is True, "order content")
        self.verify()

    def verify(self):
        from lf_protocol import need
        for name, sha in self.row["files"].items():
            path = ROOT/name
            need(path.resolve(strict=True) == path and self.digest(path.read_bytes()) == sha, "changed program: "+name)
        mine = {str(p.relative_to(ROOT)) for p in CODE.rglob("*") if p.is_file()}-{"lf-site/code/lf_site_pin.py"}
        need(mine <= set(self.row["files"]), "unlisted program file")
        return True

    def loaded(self):
        """The modules this process really imported come from the listed files."""
        from lf_protocol import need
        for module in list(sys.modules.values()):
            path = getattr(module, "__file__", None)
            if path and str(path).startswith(str(ROOT)):
                name = str(Path(path).relative_to(ROOT))
                need(name in self.row["files"] or name == "lf-site/code/lf_site_pin.py", "unlisted module: "+name)
        return True


def assemble():
    """Ledger, sampler, host and container, with real objects only."""
    sys.path[:0] = [p for p in PATHS if p not in sys.path]
    import authority, long_resources, long_ticket, site_pool
    from lf_booking_put import PatientStore, booking
    from lf_booking_v1 import StationSampler
    from lf_eval_facts import EvalFacts, SiteSampler
    from lf_protocol import digest, need
    from original_entrance import OriginalEntrance
    from lf_site_book import SiteBook
    from lf_site_host import EP, Host, leftover
    order = Order()
    o = order.row
    host = Host(LANE, o["workspaces"], o["box_unit_sha256"])
    ep = EP(o["docker"], o["docker_socket"], ROOT/"eval-long/authority/site-binding.json", dict(generation=GEN, container=o["container"]))
    said = {}

    def alert(where, why):
        if said.get(where) != why:
            said[where] = why
            sys.stderr.write("@@NAMESPACE_UPPER@@_LF_ALERT "+str(where)[:90]+" "+str(why)[:200]+"\n")
            sys.stderr.flush()
    book = SiteBook(PatientStore(LANE/"ledger", site_pool.BASE/"site.lock"), LANE/"ledger/dev-occupancy.json", clock,
                    lambda exc: alert("occupancy", type(exc).__name__))

    def device(path):
        d = os.stat(path).st_dev
        return "%d:%d" % (os.major(d), os.minor(d))
    need(device(o["workspaces"]) == device("/"), "the seat's workspaces are not on the root disk")
    facts = EvalFacts(ROOT/"nodeb-eval", ROOT/"eval-long", long_resources.WORK,
                      lambda run: authority.permit(authority.SYSTEM_SITE, run), lambda run: long_ticket.accepted(site_pool.BASE, run),
                      long_resources.proof, long_resources.sibling_set, lambda run: leftover(run, ep), device("/"), device)

    def attributed(ledger, booking, sample):
        # SiteSampler credits only live @@DEFAULT_TEAM@@ cgroups bracketing this sample, never a ledger estimate.
        return dict(at=sample["observed_at"], sample_sha256=digest(sample), ledger_sha256=digest(ledger), peer_clear=True,
                    attribution_verified=True, sources_disjoint=o["eval_peaks_excluded_from_booking"], coexist_approved=True,
                    all_swap_disabled=o["eval_programs_disable_swap"], measured={})
    site_json = long_resources.SYSTEM_SITE/"site.json"
    sample = SiteSampler(lambda resources: StationSampler(resources, Path("/data"), attributed, 0), long_resources,
                         lambda now: booking(site_json, now), facts, clock, OriginalEntrance(ORIGINAL))
    order.loaded()
    return dict(order=order, host=host, ep=ep, book=book, sample=sample, alert=alert, stage=LANE/"stage", gate=ROOT/"nodeb/lf-dev-admission", results=ROOT/"a2-ep-export")


def service():
    from lf_booking_put import PatientStore
    from lf_managed_io import ManagedIO
    from lf_policy import SHORT_KEYS
    from lf_protocol import decode, fields, need
    from lf_site_service import Private
    x = assemble()
    o, box = x["order"].row, {}
    module, name = o["service"]                                 # named in the pinned order
    Service = getattr(importlib.import_module(module), name)
    report = x["ep"]("inspect-dev")
    slot = report["dev_slot"]

    def contract(k):
        c, _, _ = box["service"].authority(k["allocation_id"])
        return c

    def peers(report):
        # The other two gates are only looked at; they belong to @@DEFAULT_TEAM@@ and are never compared with a wish of ours.
        return set(report["short_gate"]) == set(SHORT_KEYS) and type(report.get("a2_gate")) is dict and bool(report["a2_gate"])

    def waiting(c, running):
        now = x["ep"]("inspect-dev")["dev_slot"]
        return fields(now, dict(State="Claimed", Activity="Busy")) and (x["results"]/("lf-"+c["allocation_id"]+"-grant.json")).is_file()
    io = ManagedIO(x["book"], x["gate"], x["results"], dict(generation=GEN, site="nodeb", daemon_start=slot["DaemonStartTime"],
                   address=slot["MyAddress"], clock=clock, contract=contract), x["ep"].verify, peers, x["ep"], waiting, x["alert"])
    run = Path("/run/user/%d/@@NAMESPACE@@-lf" % os.getuid())
    box["service"] = Service(book=x["book"], private=Private(PatientStore(LANE/"service", LANE/"service.lock")),
                             profiles=decode((LANE/"authority/site-profiles.json").read_bytes()), sample=x["sample"], io=io, host=x["host"],
                             stage=x["stage"], workspaces=o["workspaces"],
                             admin_socket=run/"admin/admin.sock", box_socket=run/"box/box.sock", clock=clock)
    need(io.verify_binding() is True, "EP container or its mounts differ from the order")
    return box["service"]


def notify(text):
    path = os.environ.get("NOTIFY_SOCKET")
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0"+path[1:] if path[0] == "@" else path)
            s.sendall(text)


def initialize():
    from lf_booking_put import PatientStore, booking
    from lf_booking_v1 import LEGACY_RUNNER_PEAK
    from lf_protocol import digest, fields, need
    from lf_site_service import EMPTY
    order = Order().row
    row = order["runner_base"]                                  # keep the v1 identity for rollback
    need(fields(row, dict(kind="runner_base", phase="ACTIVE", memory_peak_bytes=LEGACY_RUNNER_PEAK)), "Runner row")
    ledger = dict(site="nodeb", revision=1, observed_at=clock(), booking_sha256=digest(booking(ROOT/"nodeb-eval/authority/site.json", clock())), route_epoch=order["route_epoch"],
                  runner_mode="METERED", entries=[row])
    with PatientStore(LANE/"ledger", ROOT/"eval-long/site.lock").transaction(initialize=dict(snapshot_v1=ledger, runs={}, admission="MANAGED")):
        pass
    with PatientStore(LANE/"service", LANE/"service.lock").transaction(initialize=EMPTY):
        pass


def main():
    if not (sys.platform == "linux" and os.getuid() == os.geteuid() == int("@@REMOTE_OPERATOR_UID@@") and sys.flags.isolated and sys.flags.no_site
            and sys.flags.dont_write_bytecode and Path(__file__).resolve().parent == CODE and len(sys.argv) == 2):
        raise SystemExit("@@REMOTE_NODE@@ site operator only")
    os.umask(0o077)
    sys.path[:0] = PATHS
    if sys.argv[1] == "init":
        return initialize()
    if sys.argv[1] == "check":
        s = service()
        with s.book.atomic() as (ledger, _):
            s.sample(dict(ledger, entries=list(ledger["entries"])))
        print("check passed; runner limits:", s.host.runner_limits())
        return
    if sys.argv[1] != "run":
        raise SystemExit(__doc__)
    s = service()
    signal.signal(signal.SIGTERM, lambda *_: s.stopping.set())  # stops this service only; an open seat stays with its unit
    s.run(ready=lambda: notify(b"READY=1"), watchdog=lambda: notify(b"WATCHDOG=1"))


if __name__ == "__main__":
    main()

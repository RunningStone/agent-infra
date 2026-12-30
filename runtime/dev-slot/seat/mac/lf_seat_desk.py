"""Mac side of the development seat. It answers the five application questions of lf_control_v1 from the local control
ledger, so one seat goes through the same single submit, release, renewal and retirement as any other ticket.

    application, current = lf_seat_desk.build(services)     # for lf_runtime.construct
    lf_seat_desk.allowed(grant)                             # for Installed.allowed_source
    application.poll()                                      # in the slot of the former approval watch

Ledger: control store, member "seat". The driver writes it; lf_seat_ctl.py changes only lane, the manual opening order and close.

Lane OFF (as installed): a seat opens only by hand, one opening per order. Lane SEAT: it opens whenever there is work and the
switch of this Mac (phase.json) says handed over. That is read here, at every offer and at every first entry, and the request, the
offer and the entry have to belong to the same hand-over (changed_at)."""
import json
import time

import lf_seat_order as law
import phase_switch
from lf_protocol import Refused, Wait, digest, need, nodeb_limits, same

SITE = "nodeb"
OPS = {"peek", "authorize", "lookup", "close", "settle"}
DONE = ("RELEASED", "REJECTED")
LOST = (Refused, Wait, OSError)  # no usable answer from @@REMOTE_NODE@@: ask again later
NEEDS_S = 19000                 # five hours, the start and the return
ORDER = None
SWITCH = None                   # phase.json; the tests set another one


def switch():
    if SWITCH is not None:
        return SWITCH
    from lf_home_files import ADMIN
    return ADMIN.parent/"phase.json"


def still():
    """For the release of a seat: inside it the switch does not turn between the last look and the intent."""
    return phase_switch.still(switch())


def handed_over():
    """The version of the switch while it says handed over, else 0: not there, not readable and not in its form mean the trial, as in integration/phase.py."""
    try:
        s = json.loads(switch().read_bytes())
        good = (set(s) == {"schema", "phase", "allow", "changed_at", "go"} and s["schema"] == "agent-infra.phase/1" and s["phase"] == "handed-over"
                and type(s["allow"]) is list and all(type(k) is str and k for k in s["allow"]) and type(s["changed_at"]) is int
                and type(s["go"]) is str and s["go"])
        return s["changed_at"] if good else 0
    except (OSError, ValueError, TypeError):
        return 0


def order():
    global ORDER
    if ORDER is None:
        from lf_home_files import CODE
        from lf_seat_pin import SEAT_ORDER
        ORDER = law.load(CODE/"seat-order.json", SEAT_ORDER)
    return ORDER


def seat(db):
    return db.setdefault("seat", dict(lane="OFF", n=0, offer=None, leases={}, closed=[], failed=0, not_before=0, hand=None, close=None))


def allowed(grant, now=None):
    o, now = order(), int(time.time()) if now is None else now
    return (grant["work_order_id"] == law.WORK and grant["approval_ref"] == o["go"] and grant["site"] == SITE
            and grant.get("runner_id", law.RUNNER) == law.RUNNER and o["order_from"] <= now < min(o["order_until"], grant["business_until"]))


def ordered(db, plan, now, idle=False):
    """Does an order still stand behind this plan? idle: lane SEAT, and @@REMOTE_NODE@@ says that no work is waiting."""
    s = db.get("seat") or {}
    offer, hand = s.get("offer"), s.get("hand")
    return bool(offer and digest(offer) == plan["offer_sha256"] and not s["close"] and
                (hand and hand["used"] == offer["run_id"] and now < hand["until"] or s["lane"] == "SEAT" and not idle))


def prepared(db, asked, now):
    """For status: a unit @@REMOTE_NODE@@ was asked to prepare that has no ticket. None when there is none."""
    if not asked or asked in db["allocations"]:
        return None
    plan = next((p for p in db.get("plans", {}).values() if p["allocation_id"] == asked), None)
    return dict(run=asked, since=(plan or db.get("retired_plans", {}).get(asked) or {}).get("created_at"),
                returning=plan is None or not ordered(db, plan, now))


class SeatDesk:
    def __init__(self, services, ask):
        self.store, self.now, self.profiles, self.ask = services["store"], services["now"], services["profiles"], ask
        self.seen, self.next = (0, None), 0

    # ---- what lf_control_v1 asks ----------------------------------------------------------------------------------
    def __call__(self, packet):
        op, body = packet["op"], packet["body"]
        need(op in OPS, "seat operation")
        code, out = self.peek(body) if op == "peek" else getattr(self, op)(packet["key"], body)
        return dict(packet, code=code, body=out)

    def current(self, grant):
        """Blocks a first entry when nobody allows it any more or a close is ordered. A running seat never asks this again."""
        db = self.store.snapshot()
        s = db.get("seat") or {}
        under = s and s.get("under") or {}
        return bool(s and not s["close"] and ((s["hand"] or {}).get("used") == grant["run_id"]
                                              or s["lane"] == "SEAT" and under.get("run") == grant["run_id"] and 0 < under["version"] == handed_over())
                    and allowed(grant, self.now()) and self.now() < grant["not_after"]
                    and any(same(g, grant) for g in db["grants"].values()))

    def wanted(self, s):
        """The version of the switch if there is work for a seat, asked for under this very version, else 0. Only for lane SEAT; @@REMOTE_NODE@@ is asked at most every ten seconds."""
        version = handed_over()
        if s["lane"] != "SEAT" or not version:
            return 0
        now = self.now()
        if now-self.seen[0] >= 10:
            try:
                self.seen = (now, self.ask("seat", verb="status"))
            except LOST:
                self.seen = (now, None)
        return version if self.seen[1] and self.seen[1]["wants"] and self.seen[1].get("wants_version") == version else 0

    def peek(self, candidate):
        s, now = self.store.snapshot().get("seat"), self.now()
        if not s or s["close"] or now < s["not_before"] or order()["order_until"]-now < NEEDS_S:
            return "NO_WORK", {}
        wanted = self.wanted(s)
        if not wanted and not s["hand"]:
            return "NO_WORK", {}
        with self.store.transaction() as db:
            s = seat(db)
            if s["close"] or any(r["state"] not in DONE for r in db["allocations"].values()):
                return "NO_WORK", {}
            if s["lane"] != "SEAT" or handed_over() != wanted:  # once more, for the way back may have begun meanwhile
                wanted = 0
            old, hand = s["offer"], s["hand"]
            if hand and now >= hand["until"]:                   # the order to open ran out before a seat could start
                hand = s["hand"] = None
            # an offer stands for the hand-over it was made in, or for an order by hand (0). Under another one it is not taken up again
            made = old and (s["under"]["version"] if (s.get("under") or {}).get("run") == old["run_id"] else 0)
            if old and (old["eligible"] != [candidate] or made != (0 if hand else wanted)
                        or any(r["contract"]["offer"]["offer_id"] == old["offer_id"] for r in db["allocations"].values())):
                if hand and hand["used"] == old["run_id"]:
                    hand["used"] = ""                           # that number never started anything: the order is still good
                if made:
                    s["under"] = None                           # and its approval is worth nothing any more
                old = s["offer"] = None                         # every opening is its own number, never a second try of one
            if not wanted and not hand:
                return "NO_WORK", {}
            if old is None:
                old = s["offer"] = self.offer(db, s, candidate)
            if hand:
                hand["used"] = old["run_id"]
            else:
                s["under"] = dict(run=old["run_id"], version=wanted)
            return "OK", dict(offer=old)

    def offer(self, db, s, candidate):
        o = order()
        s["n"] += 1
        name, until = "seat-%06d" % s["n"], o["order_until"]
        g = dict(schema="@@NAMESPACE@@.lf-run-approval/1", work_order_id=law.WORK, run_id=name, approval_ref=o["go"], approval_revision=1,
                 workflow_sha256=o["manifest_sha256"], business_until=until, site=SITE, requested=nodeb_limits(),
                 profile_sha256=digest(self.profiles), not_after=until)
        db["grants"][digest(g)] = g
        return dict(offer_id=name, task_id=name, run_id=name, node_id="seat", action="step", task_attempt=1, node_attempt=1,
                    execution_generation=1, workflow_sha256=o["manifest_sha256"], input_sha256=digest(o), provider=law.PROVIDER,
                    eligible=[candidate], requested=g["requested"], approval_sha256=digest(g), not_after=until)

    def lease(self, r, now, start=None):
        """Same lease, later end. The site stops the seat by itself when this is no longer renewed."""
        with self.store.transaction() as db:
            s, run = seat(db), r["key"]["allocation_id"]
            one = s["leases"].get(run)
            if one is None:
                if start is None or run in s["closed"] or not start <= now < start+14:
                    return None
                one = dict(lease_id="lease-"+run, fence=s["n"], instance_id="seat-"+digest(r["key"])[:32], claimed_at=now, lease_until=0)
            one["lease_until"] = max(one["lease_until"], min(now+110, r["contract"]["hard_until"]))
            s["leases"][run] = one
            return dict(one)

    def record(self, key):
        r = self.store.snapshot()["allocations"][key["allocation_id"]]
        need(same(r["key"], key), "another seat ticket")
        return r

    def view(self, r, lease):
        x = r.get("exit")
        if r.get("settled"):
            state = "SETTLED"
        elif lease is None:
            state = "CLOSED" if r["key"]["allocation_id"] in self.store.snapshot()["seat"]["closed"] else "WAIT_ALLOCATION"
        else:
            state = "RESULT_PENDING" if x and x["started_at"] is not None else "CLAIMED"
        return dict(claim_state=state, lease=lease, **(dict(result_sha256=x["manifest_sha256"]) if state == "RESULT_PENDING" else {}))

    def authorize(self, key, body):
        r, T = self.record(key), body["proof"]["native"]["JobCurrentStartDate"]
        if self.lease(r, self.now(), T) is None:
            return "CLOSED", self.view(r, None)
        return "OK", dict(claim_state="AUTHORIZED", claim_by=T+15, start_by=T+30)

    def lookup(self, key, body):
        r = self.record(key)
        have = self.store.snapshot()["seat"]["leases"].get(key["allocation_id"])
        if have and not r.get("exit") and self.now() < r["contract"]["hard_until"]:
            have = self.lease(r, self.now())
        return "OK", self.view(r, have)

    def close(self, key, body):
        r = self.record(key)
        with self.store.transaction() as db:
            s, run = seat(db), key["allocation_id"]
            have = s["leases"].get(run)
            if have is None and run not in s["closed"]:
                s["closed"].append(run)
        return "OK", self.view(r, have)

    def settle(self, key, body):
        """Books the end. A seat that keeps failing is opened again later and later, not every minute."""
        r = self.record(key)
        good = body["release"]["outcome"] in ("OK", "CANCELLED", "TIMED_OUT")
        with self.store.transaction() as db:
            s, run = seat(db), key["allocation_id"]
            if s.get("settled_last") != run:
                s["settled_last"], s["failed"] = run, 0 if good else s["failed"]+1
                s["not_before"] = self.now()+(0 if good else min(1800, 60*2**min(s["failed"]-1, 5)))
                s["leases"].pop(run, None)
                s["closed"] = [x for x in s["closed"] if x != run]
                if s["hand"] and s["hand"]["used"] == r["contract"]["offer"]["run_id"] and body["release"]["receipt"]["started_at"] is not None:
                    s["hand"] = None                            # one order, one seat
                if s["close"] and s["close"].get("run") in (None, run):
                    s["close"] = None
        return "OK", dict(claim_state="SETTLED")

    # ---- a prepared unit without a ticket ----------------------------------------------------------------------------
    def drop_plan(self, run):
        """Asked at the start of a driver round for a unit @@REMOTE_NODE@@ was asked to prepare. It is given up only when no ticket was booked
        and nobody orders this seat any more. While the order stands, a lost reply or a busy round just goes on with the same
        number. No answer about waiting work counts as work."""
        s = self.store.snapshot().get("seat") or {}
        idle = s.get("lane") == "SEAT" and not self.wanted(s) and self.seen[1] is not None
        with self.store.transaction() as db:
            identity = next((k for k, p in db.get("plans", {}).items() if p["allocation_id"] == run), None)
            if run in db["allocations"] or identity is None or ordered(db, db["plans"][identity], self.now(), idle):
                return False
            db.setdefault("retired_plans", {})[run] = db["plans"].pop(identity)     # a late submit of it is refused from here on
            return True

    # ---- every driver round ---------------------------------------------------------------------------------------
    def poll(self):
        """Passes an ordered close on until the seat is gone; the one of the way back lets running tasks end. Giving way is decided on @@REMOTE_NODE@@ itself."""
        now, db = self.now(), self.store.snapshot()
        s = db.get("seat")
        if now < self.next or not s or not s["close"]:
            return
        self.next = now+10
        r = db["allocations"].get(s["close"]["run"])
        if r and r["state"] in DONE:                            # rejected before anything was sent: nobody settles that, and no seat would open any more
            with self.store.transaction() as db:
                if same(seat(db)["close"], s["close"]):
                    seat(db)["close"] = None
        if r and r["state"] == "EXECUTING":
            try:
                self.ask("seat", verb="drain" if s["close"].get("back") else "close", run=s["close"]["run"])
            except LOST:
                pass


def build(services):
    desk = SeatDesk(services, services["station_transport"].ask)
    return desk, desk.current

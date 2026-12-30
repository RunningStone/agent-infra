"""Controller end of lf-site-v1. Ticket verbs and management verbs have independent budgets."""
from lf_protocol import (GEN, RUN, SHA, SLOTS, check_contract, digest, decode, encode, exact, fields, key,
                         isint, valid, same, need, Wait, Refused, nodeb_limits)
import lf_eval_pin
from lf_home_files import ADMIN,exclusive
from lf_link import Mux
from nodeb_login import LoginWait
from lf_policy import ep_gate
from lf_site_client import SiteClient
from lf_transport import MANAGEMENT,C_VERBS

CLI=("/usr/bin/python3","-IBS","~/@@RESIDENT_DOTDIR@@/"+GEN+"/lf-site/code/lf_site_cli.py")
ADMIN_OPS={"seat","approval","authority","offer","discard","health"}


class Station(Mux,SiteClient):
    def __init__(self,installed,store,management,now):
        Mux.__init__(self,installed,management,now)
        SiteClient.__init__(self,self._rpc)
        self.store=store
        self.current=None

    def _rpc(self,op,raw):
        packet=decode(raw)
        need(op==packet["op"] and len(raw)<=16384,"operation mismatch")
        if packet["key"] is None:
            need(op in ADMIN_OPS,"not an administrative operation")
            closing=op=="discard"
            return self.management((*CLI,op),raw,closing)
        need(op in MANAGEMENT,"unexpected direct verb")
        session,identity,debit=self.reserve(packet["key"],op,packet["id"])
        try:
            return self.exchange(session,identity,(*CLI,op),raw,8,debit)
        except LoginWait:
            self.refund(packet["key"],debit)
            raise

    def _original(self,c):
        authority=self.store.snapshot()["authority"][c["allocation_id"]]
        grant,res=authority["grant"],authority["reservation"]
        need(authority["contract_sha256"]==digest(c) and
             same(check_contract(c,grant,res,self.i.profile),key(c)),"unapproved station key")
        return grant,res

    def _approval(self,c,g):
        t=self.now()
        if not (self.current(g) is True and self.i.open_for(c["return_by"]) and self.i.allowed_source(g)):
            raise Wait("seat authority missing")
        ack=self.ask("approval",observed_at=t,current=[digest(g)])
        need(ack["accepted"] is True,"approval handoff")

    def _bind_authority(self,c):
        g,r=self._original(c)
        ack=self.ask("authority",contract=c,grant=g,reservation=r)
        need(fields(ack,dict(key=key(c),accepted=True)),"site order not pinned")
        return g

    def _prepare(self,c):
        self._approval(c,self._bind_authority(c))

    def seal_matcher(self,c,running,cold):
        # Close may precede the first check. Bind the same immutable identity without
        # requesting fresh permission to start or generating another reservation.
        self._bind_authority(c)
        return SiteClient.seal_matcher(self,c,running,cold)

    def revision(self,c):
        self._prepare(c)
        return SiteClient.revision(self,c)

    def arm_status(self,c):
        # Lost offer/authority ACK must not open a new reservation or allow a delayed arm.
        self._bind_authority(c)
        status=SiteClient.arm_status(self,c)
        if fields(status,dict(key=key(c),fenced=True,never_armed=True)):
            need(self.ask("discard",run=c["allocation_id"])["discarded"] is True,"prepared unit remains")
        return status

    def send(self,session,identity,op,raw,deadline_s,new_connection_number):
        packet=decode(raw)
        need(op in C_VERBS and op==packet["op"] and same(packet["key"],identity["key"])
             and isint(deadline_s,1,8),"incorrect channel")
        if op=="check":
            self._prepare(packet["body"]["contract"])
        if op in ("permit","free"):
            r=self.store.snapshot()["allocations"][packet["key"]["allocation_id"]]
            c=r["contract"]
            need(same(key(c),packet["key"]),"foreign ticket")
            if op=="permit":
                self._approval(c,self._original(c)[0])
            else:
                h=r["history"]
                need(same(h["key"],key(c)) and fields(h,packet["body"]) and h["idle"] is True
                     and h["transfer_done"] is True and r["exit"]["writer_gone"] is True,"not retired")
                need(self.retirement(c,h["history_sha256"],h["manifest_sha256"],h["job"])["accepted"] is True,
                     "retirement not delivered")
        return self.exchange(session,identity,(*CLI,op),raw,deadline_s,new_connection_number)

    def verify_all_gates(self,c,expected):
        if expected==ep_gate():
            return SiteClient.verify_all_gates(self,c,expected)
        r=self.store.snapshot()["allocations"][c["allocation_id"]]
        need(same(r["key"],key(c)) and expected==ep_gate(c,r["held"],r["release_at"]),"wrong matcher")
        return self.readback(c,r["held"],r["release_at"]) is True

    def host_sample(self,c):
        raise Refused("@@REMOTE_NODE@@ only")

    def reserve_fixed(self,c):
        from lf_guard import pinned_reservation
        need(same(c["limits"],nodeb_limits()) and c["site"]=="nodeb","unknown profile")
        o=self.i.order
        need(c["route_epoch"]==1,"wrong seat epoch")
        run=c["allocation_id"]
        late=lf_eval_pin.differing("mac",ADMIN.parent)
        if late:
            raise Wait("no seat: @@DEFAULT_TEAM@@ programs on this Mac are not of this release: "+", ".join(late))
        with self.log.transaction() as db:
            old=db.get("offer_intent")
            if old and old!=run:
                raise Wait("outstanding site offer")
            db["offer_intent"]=run
        request=self.ask("offer",run=run,limits=c["limits"])
        exact(request,"site slot cores protected_threads root_mib disk_peak_mib swap peer_clearance coexist runner_scope revision")
        need(isint(request.pop("revision")) and same(request["root_mib"],256),"reservation volume")
        r=dict(request,schema="@@NAMESPACE@@.lf-reservation/1",limits=c["limits"],allocation_id=run,
               until=c["return_by"],offer_sha256=digest(c["offer"]))
        return pinned_reservation(o,c,r)

    def maintain(self,app):
        t=self.now()
        view=self.store.snapshot()
        route=view["routes"]["nodeb"]
        meta=self.log.snapshot()
        offer=meta.get("offer_intent")
        if offer:
            allocated=view["allocations"].get(offer)
            if not allocated and offer not in view.get("retired_plans",{}) and app.drop_plan(offer):
                view=self.store.snapshot()
            if allocated or offer in view.get("retired_plans",{}) or route["mode"]!="MANAGED":
                if not allocated:
                    need(self.ask("discard",run=offer)["discarded"] is True,"old offer not free")
                with self.log.transaction() as db:
                    need(db["offer_intent"]==offer,"other offer")
                    db.pop("offer_intent")

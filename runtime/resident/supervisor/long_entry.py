"""Mac side. The normal entry owns both existing locks during submission.
No automatic resubmission, second release or creation of authority on this path.
"""
import base64
import os
from pathlib import Path
import time
from hashlib import sha256

import long_carry as carry
import long_native
import long_policy
import long_rpc
import shadow_ready
import peers
import dev_hooks as dev
from a2_entry import install_gate
from coexist import GEN, LONG, matches, need
from joint import ADMIN, LEGACY, STATE, directory, decode, encoded, gate_bytes, pinned
from long_ticket import accepted, PROFILE, Ticket, digest
from protected_io import save,sync

ROOT=carry.ROOT
STALE=180                       # seconds; the supervisor writes down a wait at least every minute while it goes round


def admission_fence(client, sup, *, idle):
    now=int(time.time())
    need(sup.admission_open() and now<client.p["not_after"] and
         not os.path.lexists(ADMIN/"ROTATION-PAUSE") and
         not any(os.path.lexists(folder/marker)
                 for folder in (ADMIN,ADMIN/"a2-v2",LEGACY,ROOT,ADMIN/"eval-declared")
                 for marker in ("STOP","revoked.json")), "admission stopped, revoked or expired")
    if idle:
        state=carry.file(ADMIN/"active-readback.json")
        phase="ready"
        if state.get("phase")=="closed":
            _,_,manifest=peers.development(sup,sup.queue(),"long")
            peers.development_heartbeat(state,manifest)
            phase="closed"
        need(matches(state,dict(schema="@@NAMESPACE@@.production-active/1",generation=GEN,phase=phase,
                                job=None,grant_sha256=None))
             and type(state["observed_at"]) is int and -3<=now-state["observed_at"]<15
             and state["schedd"]["address"]==sup.p["schedd_address"]
             and state["schedd"]["daemon_start"]==sup.p["schedd_start"]
             and set(state["sites"])=={"mac","nodeb"}, "no fresh idle supervisor readback")


def prior_settled():
    pending=ROOT/"issuing.json"
    if not os.path.lexists(pending):
        return
    intent=carry.file(pending)
    run=intent["run"]
    need(carry.shaped(run,carry.RUN),"bad prior Run")
    folder=directory(directory(ROOT/"runs")/run)
    need(carry.file(folder/"submit-intent.json")==intent and
         carry.file(folder/"gate-restored.json")["sha256"]==digest(gate_bytes(True)),"prior gate unconfirmed")
    if not os.path.lexists(folder/"send-intent.json"):
        return
    # An empty queue alone cannot prove that an earlier send never reached the Schedd.
    held=carry.file(folder/"native-held.json")
    t=Ticket.from_order(accepted(ROOT,run),held["job"])
    need(matches(intent,dict(run=run,generation=GEN,contract=t.binding_hash)) and
         held["intent"]==digest(encoded(intent)),"different prior ticket")
    carry.retirement(t,carry.file(folder/"retired.json"))


def guard(client, sup, verified, expected, shadow, pin, read):
    order, _, g, contract=verified
    now=int(time.time())
    admission_fence(client,sup,idle=expected is None)
    need(carry.retired() and client.inspect()==client.binding and sup.pending() is None,
         "outstanding work or changed topology")
    need(accepted(ROOT,order["run"])==verified and g["opens"]<=now<g["cutoff"],"different grant or start window")
    law=carry.file(STATE/"hot-runtime.json")
    need(sup.p["submit_container_id"]==client.p["submit_id"] and sup.p["cm_container_id"]==client.p["cm_id"]
         and g["return_by"]<=g["locator_until"]<=law["locator_until"]
         and law["generation"]==GEN and law["fixed_routes"]==["C","S","E"],"incomplete route coverage")
    leases=[s["lease_end"] for s in sup.p["sites"].values() if s["enabled"]]
    need(len(leases)==2 and min(leases)>now+90, "must be room to start on current leases")
    # Use the current transport pointer, not lexicographic sorting of bNNNNNN and bNNNNNNNNNN.
    activations=LEGACY.parent.parent.parent/"production-identity-20261228/prod-v1"
    import re
    from protected_io import object_file
    pointer=object_file(ADMIN.parent/"transport/hot-epochs.json",owner=os.getuid())["active"]
    need(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",pointer),"missing active batch")
    current=object_file(activations/pointer/"activation.json",owner=os.getuid())
    need(matches(current,dict(batch=pointer,generation=GEN)) and
         current["common_not_after"]==current["renew_at"]+1200 and
         current["activated_at"]+90<=now and current["renew_at"]>=g["cutoff"]+300 and
         all(current["common_not_after"]-1800<=end<=current["common_not_after"] for end in leases),
         "wait for a confirmed activation with room to start")
    sup.schedd()
    for site in ("nodeb","mac"):
        place=sup.station(site)
        need(not place["admission_open"] and (place["state"],place["activity"])==("Unclaimed","Idle"),
             "station not ready for serialized long work")
    carry.station(sup,{("Unclaimed","Idle")})
    refs,_,_=peers.long_room(sup,verified,expected)
    shadow_ready.check(shadow,read,client.p["submit_id"],pin,sup,refs)
    if expected is None:
        need(carry.claim() is None, "another ticket in flight")
    return sup.p["schedd_address"]


class Issue:
    def __init__(self, client, sup, source, pin, shadow, read, limits):
        self.client,self.sup,self.source,self.pin=client,sup,source,pin
        self.shadow,self.read,self.limits=shadow,read,limits

    def fence(self, *, idle=False):
        admission_fence(self.client,self.sup,idle=idle)

    def change_gate(self,address,raw):
        """All three writes use the installed a2_entry exchange and container readback."""
        closed=gate_bytes(False)
        if raw!=closed:
            self.fence()
        install_gate(self.client,address,raw)
        if raw!=closed:
            try:
                self.fence()
            except (ValueError,OSError,KeyError,TypeError):
                # As on the short path, never leave an admission open over a new fence.
                need(pinned(self.client.folder/"gate/gate.conf",4096,0o444) in (raw,closed),
                     "foreign intake gate during fence")
                install_gate(self.client,address,closed)
                raise

    def call(self, verified, op, **more):
        need(op in ("stage","send","lookup","fetch"),"fixed native operation")
        client=self.client
        need(client.inspect()==client.binding, "not the bound Submit")
        program=long_native.program(self.source,self.pin["native"],verified)
        data=encoded({"action":"long-"+op,"a2":long_policy.scope(verified),
                      "schedd_address_sha256":client.p["schedd_address_sha256"],**more})
        output=decode(client.command(["container","exec","-i","--user","1000:1000",client.p["submit_id"],
                                      "/usr/bin/python3","-IBS","-c",program.decode("utf8")],data))
        need(output.get("ok") is True,"uncertain native "+op)
        return output["value"]

    def preflight(self,verified,expected=None):
        address=guard(self.client,self.sup,verified,expected,self.shadow,self.pin["shadow"],self.read)
        proof=dict(generation=GEN,run=verified[0]["run"],contract=verified[-1])
        if verified[2]["hard_until"]-verified[2]["opens"]>22680:
            long_rpc.forecast(proof["run"],verified[2]["return_by"]-int(time.time()))
        host=long_rpc.request("check",proof)
        refs,_,self.roster=peers.long_room(self.sup,verified,expected)
        peers.same_site(host,refs)
        self.share=host.get("share_sha256")
        long_rpc.room(host)
        need(matches(host,{"confirmed":True,"gate_closed":True,"short_released":True,
                           "reservation":verified[2]["reservation_sha256"]})
             and -3<=time.time()-host["at"]<30 and not host["gaps"],"site not ready")
        return address

    def dispatch(self,verb,run):
        verified=accepted(ROOT,run)
        where=directory(ROOT/"runs")/run
        if verb=="submit" and os.path.lexists(where):
            return self.recover(verified,directory(where))
        observation=self.call(verified,"lookup")["observation"]
        if verb=="status" or verb=="submit" and (os.path.lexists(where) or observation):
            return dict(run=run,phase="inspect",observation=observation,retry=False,**self.waiting(where))
        if verb=="fetch":
            t=Ticket.from_order(verified,carry.file(directory(where)/"native-held.json")["job"])
            need(observation and observation["source"]=="history" and matches(observation["row"],t.signature),
                 "terminal job unknown")
            out=self.call(verified,"fetch",global_job_id=t.job)
            raw=base64.b64decode(out["result"],validate=True)
            result=decode(raw)
            final=carry.file(where/"retired.json")
            carry.retirement(t,final)
            need(len(raw)==out["size"] and digest(raw)==out["sha256"] and
                 matches(result,carry.identity(t)) and result==final["result"],
                 "return and independent custody disagree")
            return dict(result=result,returned_sha256=out["sha256"],technical_ok=final["technical_ok"])
        need(verb in ("check","submit") and not os.path.lexists(where) and observation is None,
             "unknown action or prior issue")
        prior_settled()
        try:
            addr=self.preflight(verified)
        except dev.Deferred as why:
            # Nothing of this Run has been written or sent, whether NODEB has no room (long_rpc.Waiting) or another job in the queue is just
            # changing: the same ticket may be handed in again until its cutoff.
            return dict(run=run,phase="waiting",submitted=False,ready=False,step="check",gaps=getattr(why,"gaps",None) or [str(why)],
                        cutoff=verified[2]["cutoff"],retry=False)
        self.limits.verify(None)
        if verb=="check":
            return dict(run=run,ready=True,reserved=False)
        self.fence()
        path=self.client.folder/"gate"/"gate.conf"
        old=gate_bytes(True)
        need(pinned(path,4096,0o444)==old,"unexpected original intake gate")
        now=int(time.time())
        gate,until=long_policy.submit_gate(old,long_policy.CAPACITY,verified,now)
        where.mkdir(mode=0o700)
        sync(where.parent)
        intent=dict(generation=GEN,run=run,contract=verified[-1],at=now,until=until,
                    gate_sha256=digest(gate),original=digest(old),go=verified[2]["go"])
        save(where/"submit-intent.json",intent)
        save(ROOT/"issuing.json",intent,replace=True)
        try:
            self.change_gate(addr,gate)
            context=dict(address=addr,deadline=until,gate_sha256=digest(gate))
            _,projection,manifest=peers.long_room(self.sup,verified)
            if hasattr(self,"roster"):
                peers.consistent(manifest,self.roster)
            staged=self.call(verified,"stage",peer_rows=projection,**context)
            save(where/"stage.json",staged)
            need(self.sup.admission_open() and int(time.time())<until
                 and accepted(ROOT,run)==verified, "changed before submit")
            self.fence(idle=True)
            _,projection,latest=peers.long_room(self.sup,verified)
            peers.consistent(latest,manifest)
            save(where/"send-intent.json",dict(**context,**staged))
            reply=self.call(verified,"send",peer_rows=projection,**context,**staged)
            save(where/"send-rpc.json",reply)
        finally:
            # Never reopen over a foreign fence.
            try:
                self.fence()
            except (ValueError,OSError,KeyError,TypeError):
                restore=gate_bytes(False)
            else:
                restore=old
            need(pinned(path,4096,0o444) in (gate,old,gate_bytes(False)), "foreign intake gate")
            if pinned(path,4096,0o444)==gate_bytes(False):
                restore=gate_bytes(False)
            self.change_gate(addr,restore)
            self.fence()
            if restore==old and pinned(path,4096,0o444)==old:
                save(where/"gate-restored.json",{"sha256":digest(old),"at":int(time.time())})
            else:
                raise ValueError("submit fenced; keep original Run for gate recovery")
        return self.recover(verified,where)

    @staticmethod
    def waiting(where):
        """What the supervisor's last round learned about a ticket that waits for NODEB. It takes the record away when the wait is over. If it has
        not been round for a while, its record is about the past, and is given as that."""
        try:
            row=carry.file(where/"waiting.json")
        except FileNotFoundError:
            return {}
        name="waiting" if time.time()-row["at"]<STALE else "waited"
        return {name:{k:row[k] for k in ("step","gaps","login","cutoff","since","at","earlier") if k in row}}

    def recover(self,verified,where):
        """No send here. Reconstruct an acknowledgement only from the one matching queue row."""
        run=verified[0]["run"]
        report=dict(run=run,phase="inspect",retry=False)
        current=carry.claim()
        if current or any(os.path.lexists(where/k) for k in
                          ("retired.json","release-intent.json","arm-intent.json","start-intent.json")):
            return {**report, "observation":self.call(verified,"lookup")["observation"]}
        intent=carry.file(where/"submit-intent.json")
        need(matches(intent,dict(generation=GEN,run=run,contract=verified[-1],go=verified[2]["go"]))
             and carry.file(ROOT/"issuing.json")==intent,"not the current submission intent")
        old=gate_bytes(True)
        gate,until=long_policy.submit_gate(old,long_policy.CAPACITY,verified,intent["at"])
        need(intent["until"]==until and intent["gate_sha256"]==digest(gate)
             and intent["original"]==digest(old),"intent does not match this ticket")
        path=self.client.folder/"gate"/"gate.conf"
        if not os.path.lexists(where/"gate-restored.json"):
            self.fence()
            need(pinned(path,4096,0o444) in (gate,old),"different gate or operator stop")
            self.change_gate(self.sup.p["schedd_address"],old)
            self.fence()
            need(pinned(path,4096,0o444)==old,"original gate did not reopen")
            save(where/"gate-restored.json",dict(sha256=digest(old),at=int(time.time())))
        need(carry.file(where/"gate-restored.json")["sha256"]==digest(old)
             and pinned(path,4096,0o444)==old,"no open baseline")
        if not os.path.lexists(where/"send-intent.json"):
            return report
        seen=self.call(verified,"lookup")["observation"]
        if not seen or seen["source"]!="queue":
            return {**report,"observation":seen}
        row=seen["row"]
        t=Ticket.from_order(verified,row["globaljobid"])
        carry.held_issue(t,where,row,verified)
        def same(name,value):
            if not os.path.lexists(where/name):
                save(where/name,value)
            need(carry.file(where/name)==value,"different " + name)
        if not os.path.lexists(where/"send-rpc.json"):
            # Never fabricate a successful send RPC.
            same("reconciled.json",dict(job=t.job,signature=digest(encoded(t.signature)),
                 send=digest(encoded(carry.file(where/"send-intent.json")))))
            reply=carry.file(where/"reconciled.json")
        else:
            reply=carry.file(where/"send-rpc.json")
            need(reply["job"]==str(t.cluster)+".0" and carry.shaped(reply["receipt_sha256"],carry.SHA),"wrong RPC id")
        same("send-reply.json",dict(job=t.job,rpc=digest(encoded(reply))))
        if os.path.lexists(where/"native-held.json"):
            row=carry.file(where/"native-held.json")["native"]
            carry.held_issue(t,where,row,verified)
        same("native-held.json",dict(**carry.identity(t),intent=digest(encoded(intent)),native=row))
        need(carry.claim() is None,"competing long ticket")
        save(ROOT/"active.json",dict(schema="@@NAMESPACE@@.long-active/1",generation=GEN,
             run=t.run,contract=t.binding_hash),replace=True)
        return dict(run=t.run,job=t.job,phase="held",retry=False)

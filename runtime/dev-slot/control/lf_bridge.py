"""Mutations use parallel r2's bound, audited transports. Never construct a new endpoint."""
from contextlib import contextmanager
import time
from lf_protocol import need, same, fields, valid, SHA, digest, key, encode, decode, isint, Wait
from lf_policy import ep_gate
from lf_resident import queue


class GateBridge:
    """The original Submit queue lock covers every method that changes effective policy."""
    def __init__(self, client, sup, mutation_lock, limits, journal, site, permit, clock):
        self.client,self.sup,self.lock,self.limits=client,sup,mutation_lock,limits
        self.journal,self.site,self.permit,self.clock=journal,site,permit,clock
        for name in ("read_authority","retention","approved_cancel","alert","reconciled","isolate",
                     "approved_peers","cold_cancel_approved","never_started_history","remove_cold_once",
                     "verify_history"):
            setattr(self,name,getattr(permit,name))
        for name in ("arm_status","revision","host_sample"):
            setattr(self,name,getattr(site,name))

    def queue_lock(self):
        return self.lock(self.sup.root)

    def _approved_gate(self):
        import a2_entry,gate_exchange
        from pathlib import Path
        from lf_home_files import CODE,ROOT,read_bytes
        ins=self.permit.guard.i
        raw=read_bytes(ins.image/"inventory.json",2**20)
        need(digest(raw)==ins.pin["inventory_sha256"],"changed gate inventory")
        members={m["path"]:m for m in decode(raw)["files"]}
        for mod in (a2_entry,gate_exchange):
            path=CODE/(mod.__name__+".py")
            entry=members[str(path)]
            need(Path(mod.__file__).resolve()==path and digest(read_bytes(path,8<<20,entry["mode"]))==entry["sha256"],
                 "unapproved install_gate origin")
        need(members[str(CODE/"gate_exchange.py")]["sha256"]==
             "sha256:0c82580d3dd3bf2b6475cdf3ac0ada931636603dd605d56ad25d2ebf38035263"[7:]
             and {"exchange","settled"}<=set(a2_entry.install_gate.__code__.co_names),"stale gate implementation")
        return a2_entry.install_gate

    def restore_intake(self,c,base,render):
        """Only the proven original owner under the existing queue lock can finish restoration."""
        install_gate=self._approved_gate()
        from joint import pinned,gate_bytes
        with self.queue_lock():
            intent=self.journal.read().get("intake")
            if intent is None:
                return
            need(same(intent["key"],key(c)) and digest(base)==intent["before"] and base==gate_bytes(True)
                 and self.client.inspect()==self.client.binding,"other intake owner or binding")
            temporary,until=render(c,intent["at"])
            need(digest(temporary)==intent["after"] and until==intent["until"],"other gate window")
            gate=self.client.folder/"gate"/"gate.conf"
            current=pinned(gate,4096,0o444)
            closed=gate_bytes(False)
            need(current in (base,temporary,closed),"foreign gate on recovery")
            after=base if current!=closed and self.sup.admission_open() else closed
            install_gate(self.client,self.sup.p["schedd_address"],after)
            need(pinned(gate,4096,0o444)==after,"gate still open after recovery")
            with self.journal.transaction() as db:
                need(same(db["intake"],intent),"another gate owner")
                db.update(last_intake=dict(intent,restored=digest(after)),intake=None)

    @contextmanager
    def temporary_gate(self,c,base,temporary,until,at):
        install_gate=self._approved_gate()
        from joint import pinned,gate_bytes
        gate=self.client.folder/"gate"/"gate.conf"
        address=self.sup.p["schedd_address"]
        need(self.sup.admission_open() and self.clock()<until and base==gate_bytes(True)
             and pinned(gate,4096,0o444)==base,"temporary gate preimage")
        need(isint(at,c["opens"],self.clock()) and until==min(at+45,c["cutoff"]),"gate deadline")
        intent=dict(key=key(c),before=digest(base),after=digest(temporary),until=until,at=at)
        with self.journal.transaction() as db:
            need(db.get("intake") is None,"prior submission gate unresolved")
            db["intake"]=intent
        try:
            install_gate(self.client,address,temporary)
            if self.clock()>=until or not self.sup.admission_open():
                raise Wait("closed during issue")
            yield
        finally:
            current=pinned(gate,4096,0o444)
            closed=gate_bytes(False)
            need(current in (base,temporary,closed),"foreign gate")
            after=base if current!=closed and self.sup.admission_open() else closed
            install_gate(self.client,address,after)
            need(pinned(gate,4096,0o444)==after,"gate not restored")
            with self.journal.transaction() as db:
                need(db["intake"]==intent,"another gate owner")
                db["last_intake"]=dict(intent,restored=digest(after))
                db["intake"]=None

    def hold_change(self,c,held,F,install):
        """Compose only through the upstream hook. Keep member and whole-policy digests separate."""
        from long_short import cut
        from lf_hooks import record_identity
        provider=self.provider
        hooks=provider.hooks
        hooks.require_control()
        t=self.permit.eval_ticket(c)
        component=self.limits.component(t)
        sha=digest(component)
        need(self.permit.verify_base(c,sha) is True,"unsigned @@DEFAULT_TEAM@@ component")
        run=c["allocation_id"]
        journal=self.journal.read()
        old=dict(journal["hold_active"])
        state=provider.c.store.read()["allocations"]
        r=state[run]
        need(same(r["key"],key(c)) and same(held,r.get("held")) and same(F,r.get("release_at")),
             "different development issuance")
        if not held or F is None:
            need(not install and run not in old and journal.get("hold_pending") is None,"unresolved binding")
            self.limits.verify(t)
            return
        ticket=record_identity(r)
        others={aid:value for aid,value in old.items() if aid!=run}
        need(old.get(run,ticket)==ticket and all(record_identity(state[a])==v for a,v in others.items()),
             "changed development member")
        def render(members):
            bindings=tuple(sorted((provider.binding(state[a]) for a in members),key=lambda v:v.ref.site))
            provider.pool.index([b.ref for b in bindings])
            return hooks.compose(component,bindings)
        full=dict(others,**{run:ticket})
        before,after=(others,full) if install else (full,others)
        src,dst=render(before),render(after)
        need(src!=dst,"unchanged exception")
        intent=dict(key=key(c),component=sha,before=digest(src),after=digest(dst),install=install)
        inverse=dict(key=key(c),component=sha,before=digest(dst),after=digest(src),install=True)
        call=self.limits.call
        def read():
            return call(["/bin/cat",cut.LOCAL])
        def verified(image):
            need(read()==image,"foreign HOLD")
            cut.verify_settings(self.limits.values,image,True)
            cut.verify_shadow(call)
        def finish():
            self.limits.verify(t)
            need(same(self.limits.parts(t),dict(eval_sha256=sha,effective_sha256=digest(dst))),
                 "wrong component or effective policy")
        current=read()
        pending=journal.get("hold_pending")
        if pending is None and old==after:
            need(current==dst and (not install or journal.get("last_hold")==intent),"unexplained exception")
            finish()
            return
        need(current in (src,dst) and
             ((pending is None and current==src and old==before) or
              (pending==intent and old==before) or (not install and pending==inverse and old==after) or
              (not install and pending==intent and old==after)), "foreign or stale HOLD")
        if pending is None:
            verified(src)
        with self.journal.transaction() as db:
            need(db.get("hold_pending")==pending and db["hold_active"]==old,"policy changed during check")
            db["hold_pending"]=intent
        self.permit.guard_policy(c,install)
        need(read() in (src,dst),"changed HOLD")
        if read()==src:
            call(["/usr/bin/python3","-IBS","-c",cut.SWAP,digest(src),digest(dst)],dst)
        need(read()==dst,"HOLD postimage")
        call(["/usr/sbin/condor_reconfig","-name",cut.ROLE,"-daemon","schedd"])
        until=time.monotonic()+6
        while True:
            try:
                verified(dst)
                break
            except (ValueError,RuntimeError):
                if time.monotonic()>=until:
                    raise
                time.sleep(.25)
        with self.journal.transaction() as db:
            need(db["hold_pending"]==intent and db["hold_active"]==old,"another HOLD")
            db.update(last_hold=intent,hold_pending=None,hold_active=after)
        finish()

    def matcher_image(self,c,held=None,F=None):
        if c["site"]=="mac":
            station=self.mac_modules.station_mac
            values=station.gate(c,held,F) if held is not None else station.gate()
            return station.gate_config(values).encode("ascii")
        need(c["site"]=="nodeb","unknown matcher")
        return ep_gate(c,held,F) if held is not None else ep_gate()

    def open_matcher(self,c,held,F,image):
        need(image==self.matcher_image(c,held,F),"wrong gate payload")
        self.site.change_matcher(c,held,F,self.matcher_image(c),image)

    def readback(self,c,held,F):
        return self.site.verify_all_gates(c,self.matcher_image(c,held,F))

    def close_matcher(self,c,running):
        cold=self.matcher_image(c)
        self.site.seal_matcher(c,running,cold)
        need(self.site.verify_all_gates(c,cold) is True,"gate close not confirmed")

    def owner_verified(self,c,running):
        if self.site.owner_verified(c,running) is True:
            return True
        need(self.site.verify_all_gates(c,self.matcher_image(c)) is True,"owner matcher changed")
        raise Wait("waiting for confirmed @@REMOTE_NODE@@ owner")


class QueueImage:
    """Original inventory including both sites and every role. One query per proof, no hidden rows."""
    def __init__(self,sup,rows):
        self.source,self.rows_kept=sup,rows

    def queue(self):
        return self.rows_kept

    def __getattr__(self,name):
        return getattr(self.source,name)


def eval_inspector(original):
    def check(sup,rows,locator,previous,*,phase=None):
        return original(QueueImage(sup,rows),locator,previous=previous,**({"phase":phase} if phase else {}))
    return check


class Monitor:
    """Independent callback for the resident event loop. Own state survives a controller restart."""
    def __init__(self, control, route, monotonic=time.monotonic, site=None):
        self.site=site
        self.c,self.route,self.mono=control,route,monotonic
        self.next={}

    def poll(self):
        snapshot=self.c.store.read()
        occupied=False
        for run,r in snapshot["allocations"].items():
            if r["state"] in ("RELEASED","REJECTED"):
                continue
            from lf_resident import retired
            occupied |= ("send_intent" in r and not retired(r))
            if self.site is not None and r["contract"]["site"]!=self.site:
                continue
            if self.next.get(run,0)>self.mono():
                continue
            started=self.mono()
            try:
                cur=self.c.tick(run)
                renewed=cur["state"]=="EXECUTING" and cur.get("last_owner")!=r.get("last_owner")
                interval=10 if renewed else 1
                if cur.get("site_release") and cur.get("alarm")=="late application delivery":
                    interval=30
                occupied |= ("send_intent" in cur and cur["state"] not in ("REJECTED","RELEASED")
                             and not retired(cur))
            except (OSError,RuntimeError,ValueError) as e:
                self.c.n.alert(run,"poll incomplete: "+type(e).__name__)
                interval=1
                occupied=True
            self.next[run]=started+interval
        return occupied

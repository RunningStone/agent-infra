"""Budget for the approved per-allocation @@REMOTE_NODE@@ transport. No process, login, or default network path."""
from lf_protocol import (GEN, RUN, SHA, exact, fields, valid, same, response, need, encode,
                         decode, digest, isint, Wait, Refused)
from nodeb_login import LoginWait

# C never receives the local enter verb. Observers can spend only the first 96 new connections.
C_VERBS=frozenset(("check","arm","bind","permit","refresh","stop","observe","free"))
MANAGEMENT=frozenset(("revision","arm_status","owner","readback","open_matcher","close_matcher",
                      "retirement","carry","instance","evidence"))
CLOSING=frozenset(("stop","observe","free","arm_status","readback","close_matcher","retirement"))
MAXIMUM=128
NORMAL=96


class Link:
    """send() must use only the named managed session. Borrowing and automatic redial are forbidden.
    The shared approved transport reserves capacity independently for all active lanes.
    """
    def __init__(self,store,clock,transport):
        self.store,self.clock,self.transport=store,clock,transport

    def __call__(self,packet):
        exact(packet,"v op id key body")
        scope=packet["key"]
        exact(scope,"allocation_id contract_sha256")
        op,run=packet["op"],scope["allocation_id"]
        raw=encode(packet)
        need(same(packet["v"],1) and op in C_VERBS and valid(packet["id"],RUN) and
             valid(run,RUN) and valid(scope["contract_sha256"],SHA) and 0<len(raw)<=16384,"unbound RPC")
        if "contract" in packet["body"]:
            c=packet["body"]["contract"]
            need(c["site"]=="nodeb" and c["allocation_id"]==run and digest(c)==scope["contract_sha256"],
                 "station mismatch")
        session,identity,debit=self.reserve(scope,op,packet["id"])
        # A lost master with debit=None must return failure, never silently establish a fresh connection.
        try:
            answer=self.transport.send(session,identity,op,raw,deadline_s=8,new_connection_number=debit)
        except LoginWait:
            self.refund(scope,debit)
            raise
        if type(answer) is not bytes or not answer:
            raise TimeoutError("station reply unconfirmed")
        need(len(answer)<=16384,"station reply too large")
        try:
            packet_back=decode(answer)
        except Refused:
            raise
        except (UnicodeError,ValueError) as exc:
            raise TimeoutError("station response truncated") from exc
        response(packet,packet_back)
        return packet_back

    def reserve(self,scope,op,event):
        """The same debit is compulsory for the private controller-to-site callbacks."""
        exact(scope,"allocation_id contract_sha256")
        run=scope["allocation_id"]
        need(op in C_VERBS|MANAGEMENT and valid(run,RUN) and valid(scope["contract_sha256"],SHA)
             and valid(event,RUN),"unknown transport action")
        identity=dict(site="nodeb",generation=GEN,key=scope)
        session="lf-"+digest(identity)
        snapshot=self.store.read()
        record=snapshot["allocations"].get(run)
        if record is None:
            need(op=="check" and run not in snapshot.get("retired_plans",{}) and
                 fields(snapshot.get("authority",{}).get(run),dict(contract_sha256=scope["contract_sha256"])),
                 "unknown check")
        else:
            need(same(scope,record["key"]) and record["contract"]["site"]=="nodeb","another allocation")
        closing=bool(record and record["state"]=="DRAINING" and op in CLOSING)
        master=self.transport.bound(session,identity)
        need(type(master) is bool,"cannot identify private transport")
        debit=None
        if not master:
            with self.store.transaction() as db:
                data=db.setdefault("connection_budget",{}).setdefault(run,dict(identity=identity,count=0))
                need(same(data["identity"],identity) and isint(data["count"],0,MAXIMUM),"connection ledger")
                if data["count"] >= (MAXIMUM if closing else NORMAL):
                    raise Wait("connection budget exhausted")
                data.update(count=data["count"]+1,at=self.clock(),last_op=op,request_id=event)
                debit=data["count"]
        return session,identity,debit

    def refund(self,scope,debit):
        """Only for a login that the owner has not approved yet. A later debit is never touched."""
        if debit is not None:
            with self.store.transaction() as db:
                data=db["connection_budget"][scope["allocation_id"]]
                if same(data["identity"]["key"],scope) and data["count"]==debit:
                    data["count"]=debit-1

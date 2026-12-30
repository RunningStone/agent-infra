"""@@REMOTE_NODE@@ fixed 98 include and read-only wait projections. No host discovery, shell, or login.
All directories, locks, and callbacks are supplied by the reviewed local service.
"""
import os
import stat
import tempfile
from pathlib import Path
from lf_protocol import (GEN, SHORT, LONG, SLOTS, RUN, SHA, valid, digest, need, fields, isint,
                         same, key, encode)
from lf_store import protected
from lf_policy import ep_gate, ep_values, SHORT_KEYS

DEV = SLOTS["nodeb"]


def directory(path):
    st=path.lstat()
    need(path.is_absolute() and path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode)
         and st.st_uid==os.geteuid() and not st.st_mode & 0o022,"station directory")
    return st


def read(path,limit):
    st=protected(path,0o444)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        data=stream.read(limit+1)
        need(os.path.samestat(st,os.fstat(stream.fileno())) and len(data)==st.st_size and 0<len(data)<=limit
             and os.path.samestat(st,protected(path,0o444)),"unstable station file")
        return data,st


def atomic(path,data,previous=None):
    """Creation never replaces a file. Replacement requires the same known 98 include and site lock."""
    parent=directory(path.parent)
    need(type(data) is bytes and 0<len(data)<=16384,"station data")
    fd,temp=tempfile.mkstemp(dir=path.parent,prefix=".lf-dev-")
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(),0o444)
            os.fsync(stream.fileno())
            own=os.fstat(stream.fileno())
        need(os.path.samestat(parent,directory(path.parent)) and os.path.samestat(own,protected(Path(temp),0o444)),
             "publication replaced")
        if previous is None:
            try:
                os.link(temp,path)
            except FileExistsError:
                need(read(path,16384)[0]==data,"other wait projection")
        else:
            old,identity=read(path,4096)
            need(path.name=="98-gate.conf" and len(data)<=4096 and old==previous[0]
                 and os.path.samestat(identity,previous[1]),"foreign EP update")
            os.replace(temp,path)
    finally:
        if os.path.lexists(temp) and "own" in locals() and os.path.samestat(own,os.lstat(temp)):
            os.unlink(temp)
    d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(d)
    finally:
        os.close(d)
    need(read(path,16384)[0]==data,"published bytes differ")


class ManagedIO:
    def __init__(self,book,gate_dir,results_dir,station,verify,peer_check,ep,waiting,alert):
        self.book=book
        self.gate=Path(gate_dir)/"98-gate.conf"
        self.results=Path(results_dir)
        self.parents={p:directory(p) for p in (self.gate.parent,self.results)}
        need(len(self.parents)==2 and station["generation"]==GEN and station["site"]=="nodeb"
             and isint(station["daemon_start"],1) and station["address"],"EP station")
        self.station,self.verify,self.peers,self.ep=station,verify,peer_check,ep
        self.waiting,self.alert=waiting,alert

    def verify_binding(self):
        return (self.verify(self.station,self.gate,self.results) is True and
                all(os.path.samestat(s,directory(p)) for p,s in self.parents.items()))

    def export(self,run,tag,value):
        """Called by the S journal under its existing lock, never by R or the HTCondor payload."""
        need(self.verify_binding() and valid(run,RUN) and tag in ("grant","consumed","terminal"),"wait path")
        if tag=="grant":
            need(value["schema"]=="@@NAMESPACE@@.lf-wait/1" and value["slot"]==DEV and
                 value["signature"]["cirunid"]==run,"other wait grant")
        else:
            need(value["run"]==run and value["slot"]==DEV and valid(value["contract"],SHA),"other wait marker")
        atomic(self.results/("lf-"+run+"-"+tag+".json"),encode(value))

    def _read(self,verb):
        need(verb in ("inspect-dev","reload-dev") and self.verify_binding(),"wrong EP operation")
        data=read(self.gate,4096)[0]
        report=self.ep(verb)
        need(fields(report,dict(site="nodeb",source="local-fs-direct-startd")),"EP readback")
        for name,slot in (("slot",SHORT),("a2_slot",LONG),("dev_slot",DEV)):
            ad=report[name]
            need(fields(ad,dict(Name=slot,Machine=DEV.split("@")[1],MyAddress=self.station["address"],
                                DaemonStartTime=self.station["daemon_start"],Gpus=0)), "EP identity")
        ad=report["dev_slot"]
        from lf_protocol import NODEB_SLOT,NODEB_DISK
        need(fields(ad,dict(Cpus=NODEB_SLOT[0],Memory=NODEB_SLOT[1]))
             and isint(ad["Disk"],NODEB_DISK*1024),"EP resources")
        need(set(report["short_gate"])==set(SHORT_KEYS) and
             all(type(v) is str for v in report["short_gate"].values()),"missing short 97 gate")
        gate=report["dev_gate"]
        need(set(gate)==set(ep_values()) and all(type(v) is str for v in gate.values()),"EP gate shape")
        active="".join(k+" = "+gate[k]+"\n" for k in ep_values()).encode("ascii")
        need(active==data==read(self.gate,4096)[0] and self.peers(report) is True,"gate/peer drift")
        return dict(site="nodeb",generation=GEN,slot=DEV,image=digest(data),effective=digest(active),
                    peer_gates_intact=True,report=report)

    def gates(self):
        return self._read("inspect-dev")

    def check_peers(self,proof):
        return self.peers(proof["report"]) is True

    def compare_and_reload(self,before,after):
        """Exactly one of the two images is the cold gate. Never install a gate from a wire request."""
        need((before==ep_gate()) != (after==ep_gate()),"not a single gate transition")
        with self.book.atomic() as (ledger,db):
            need(ledger["site"]=="nodeb" and self.verify_binding(),"other station")
            current=read(self.gate,4096)
            opening=before==ep_gate()
            need(current[0]==before or (not opening and current[0]==after),"gate preimage")
            wanted=after if opening else before
            owned=[row for row in db["runs"].values()
                   if "release" in row and not row.get("gate_closed") and row["state"]!="FREED"]
            row,=owned
            contract=self.station["contract"](row["key"])
            need(same(key(contract),row["key"]) and contract["slot"]==DEV and
                 wanted==ep_gate(contract,row["held"],row["release"]),"unbound matcher")
            if opening:
                now=self.station["clock"]()
                need(db["admission"]=="MANAGED" and row["state"]=="BOUND" and
                     contract["route_epoch"]==ledger["route_epoch"] and
                     row["release"]<=now<row["release"]+45,"expired matcher")
            if current[0]!=after:
                atomic(self.gate,after,current)
            need(self.ep.settled(after) is True,"98 gate not yet visible")
            receipt=self._read("reload-dev")
            need(receipt["effective"]==digest(after),"matcher not effective")
            return receipt

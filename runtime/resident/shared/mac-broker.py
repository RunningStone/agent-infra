#!/usr/bin/python3 -IBS
"""Colima guest broker for the first resident stock-count run."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import time

CODE = Path(__file__).resolve().parent
LOCK = json.loads((CODE/"stock-lock.json").read_bytes())
IMAGE = LOCK["execute_image"]
GENERATION = "@@GENERATION@@"
SITE = "mac"
TEMPLATE = "@@LOCAL_TEMPLATE@@"
MACHINE = "@@LOCAL_MACHINE@@"
SLOT = "slot1@@@LOCAL_MACHINE@@"
DOCKER = "/usr/bin/docker"
ENGINE = "/run/docker.sock"
REQUEST = b"@@LOCAL_TEMPLATE@@\n"
MAX_RESULT = 65536
STOP = False
ERR = (OSError,ValueError,TypeError,KeyError,IndexError,subprocess.SubprocessError)


def check(condition, why):
    if not condition:
        raise ValueError(why)


def stopped(*_):
    global STOP
    STOP = True


def valid_id(value):
    return isinstance(value,str) and re.fullmatch(r"[a-zA-Z0-9_-]{8,64}",value) is not None


def json_unique(raw):
    def pairs(entries):
        out = dict(entries)
        check(len(entries)==len(out), "duplicate JSON fields")
        return out
    return json.loads(raw,object_pairs_hook=pairs)


def encoded(obj):
    return (json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()


def owned_dir(path, mode):
    info=path.lstat()
    check(path.resolve(strict=True)==path and stat.S_ISDIR(info.st_mode) and info.st_uid==int("@@MAC_OPERATOR_UID@@")
          and stat.S_IMODE(info.st_mode)==mode, "private directory identity")


def private_json(path):
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        check(stat.S_ISREG(s.st_mode) and s.st_uid==int("@@MAC_OPERATOR_UID@@") and stat.S_IMODE(s.st_mode)==0o400
              and s.st_nlink==1 and 0<s.st_size<=4096, "protected control record")
        raw=f.read(4097)
    check(len(raw)==s.st_size,"control record size changed")
    return json_unique(raw),hashlib.sha256(raw).hexdigest()


def state_write(path, result):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,"wb") as f:
        f.write(encoded(result))
        f.flush()
        os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def inspect_one(raw):
    rows=json_unique(raw)
    check(type(rows) is list and len(rows)==1 and type(rows[0]) is dict, "engine readback cardinality")
    return rows[0]


def no_new_privileges(host):
    return any(value in ("no-new-privileges","no-new-privileges:true","no-new-privileges=true")
               for value in host["SecurityOpt"])


def proc_fields(path):
    return dict(line.split(":",1) for line in path.read_text().splitlines() if ":" in line)


def start_ticks(path):
    s=(path/"stat").read_bytes().rsplit(b")",1)[1].split()
    check(s[0] not in (b"Z",b"X") and s[19].isdigit(), "process start identity")
    return s[19].decode("ascii")


def bounded_command(args, env, timeout, guard):
    proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          env=env,close_fds=True)
    deadline=time.monotonic()+timeout
    out,err=bytearray(),bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout,selectors.EVENT_READ,out)
            selector.register(proc.stderr,selectors.EVENT_READ,err)
            while selector.get_map():
                guard()
                remaining=deadline-time.monotonic()
                check(remaining>0,"engine command deadline")
                for key,_ in selector.select(min(0.2,remaining)):
                    data=os.read(key.fd,16384)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    read=key.data
                    read.extend(data)
                    check(len(read)<=MAX_RESULT,"engine output bound")
        code=proc.wait(timeout=max(0.05,deadline-time.monotonic()))
        if code and "/opt/@@NAMESPACE@@/starter.py" in args and "attest" in args:
            detail=re.search(rb"([A-Za-z]+Error|TypeError|KeyError) at ([0-9]{1,5})",bytes(err))
            if detail:
                raise ValueError("native Starter attestation: "+detail.group(0).decode("ascii"))
        check(code==0,"engine command failed")
        return bytes(out)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        proc.stdout.close()
        proc.stderr.close()


class Broker:
    def __init__(self, profile):
        check(os.uname().sysname=="Linux" and os.uname().machine=="aarch64" and os.getuid()==os.geteuid()==int("@@MAC_OPERATOR_UID@@"),
              "trusted Colima guest account required")
        self.root=profile.parent
        owned_dir(self.root,0o700)
        owned_dir(CODE,0o700)
        self.bridge=self.root/"ep-bridge"
        self.config=self.root/"docker-empty"
        owned_dir(self.bridge,0o711)
        owned_dir(self.config,0o700)
        check(not any(self.config.iterdir()),"Docker CLI config must be empty")
        self.env={"PATH":"/usr/bin:/bin","HOME":str(self.config),"LANG":"C"}
        self._hot_profile_path = profile
        self.profile,self.profile_sha=private_json(profile)
        p=self.profile
        check(set(p)=={"generation","run_id","ep_id","lease_end","checkout_volume"}
              and p["generation"]==GENERATION and valid_id(p["run_id"])
              and re.fullmatch(r"[0-9a-f]{64}",p["ep_id"])
              and type(p["lease_end"]) is int and p["lease_end"]>0 and p["lease_end"]-time.time()<=86400
              and p["checkout_volume"]=="@@NAMESPACE@@-stock-checkout-"+p["run_id"], "one-run profile")
        self.run=p["run_id"]
        self.ep=p["ep_id"]
        self.lease=p["lease_end"]
        self.mono=time.monotonic()+p["lease_end"]-time.time()

    def engine(self, *args, timeout=5, guard=lambda:None):
        sock=os.stat(ENGINE)
        check(stat.S_ISSOCK(sock.st_mode) and sock.st_uid==0,"Colima Docker socket")
        return bounded_command([DOCKER,"--config",str(self.config),"--host","unix://"+ENGINE,*args],
                               self.env,timeout,guard)


    def _hot_lease_receipt(self, lease, digest):
        path = self._hot_profile_path.parent / "hot-lease-loaded.json"
        temp = path.with_name("." + path.name + "." + str(os.getpid()))
        view = {"pid":os.getpid(),"lease_end":lease,"profile_sha256":digest}
        with os.fdopen(os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400),"w") as stream:
            json.dump(view,stream,sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp,path)
        fd = os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _hot_refresh(self):
        new, digest = private_json(self._hot_profile_path)
        if new == self.profile:
            return
        static = lambda value: {k:v for k,v in value.items() if k!="lease_end"}
        now = time.time()
        end = new["lease_end"]
        check(static(new)==static(self.profile) and type(end) is int and 0<end-now<=86400,
              "bounded credential lifetime for the same short role")
        if end <= self.lease:
            marker, _ = private_json(self._hot_profile_path.parent/"hot-lease-rollback.json")
            check(marker["generation"] == GENERATION and marker["site"] == "mac" and marker["pid"] == os.getpid()
                  and marker["from_sha256"] == self.profile_sha and marker["to_sha256"] == digest
                  and now < marker["not_after"] <= min(now + 45, end),
                  "exact retained short lease rollback")
        self.profile,self.profile_sha = new,digest
        self.lease,self.mono = end,time.monotonic()+end-now
        self._hot_lease_receipt(end,digest)

    def guard(self):
        self._hot_refresh()
        check(not STOP and time.time()<self.lease and time.monotonic()<self.mono
              and not os.path.lexists(self.root/"STOP"), "one-run stop gate")

    def grant(self):
        grant,grant_sha=private_json(self.root/"grant.json")
        check(set(grant)=={"site","template","run_id","generation","global_job_id","cluster","proc","not_after"}
              and grant["site"]==SITE and grant["template"]==TEMPLATE
              and grant["generation"]==GENERATION and grant["run_id"]==self.run
              and type(grant["cluster"]) is int and grant["cluster"]>0
              and type(grant["proc"]) is int and grant["proc"]==0
              and re.fullmatch(r"submit@submit#"+str(grant["cluster"])+r"\.0#[1-9][0-9]{0,12}",grant["global_job_id"])
              and type(grant["not_after"]) is int and time.time()+8<grant["not_after"]<=self.lease,
              "one-job grant binding")
        return grant,grant_sha

    def attest(self, host_pid, grant, guard):
        ep=inspect_one(self.engine("container","inspect",self.ep,guard=guard))
        host=ep["HostConfig"]
        state=ep["State"]
        labels=ep["Config"]["Labels"]
        check(labels["local.@@ACCOUNT@@.generation"]==GENERATION and labels["local.@@ACCOUNT@@.@@NAMESPACE@@.role"]=="stock-ep"
              and labels["local.@@ACCOUNT@@.@@NAMESPACE@@.run"]==self.run, "exact EP generation and role")
        check(ep["Id"]==self.ep and ep["Image"]==IMAGE and ep["Config"]["Hostname"]==MACHINE
              and ep["Config"]["User"]=="64:64" and state["Running"] and ep["RestartCount"]==0
              and host["PidMode"]=="" and not host["Privileged"] and host["ReadonlyRootfs"]
              and host["NanoCpus"]==100000000 and host["Memory"]==host["MemorySwap"]==268435456
              and set(host["CapDrop"])=={"ALL"} and no_new_privileges(host), "EP identity and limits")
        binds=[m for m in ep["Mounts"] if m["Destination"]=="/run/@@NAMESPACE@@/bridge"]
        check(len(binds)==1 and not binds[0]["RW"] and binds[0]["Source"]==str(self.bridge),"EP control boundary")
        proc=Path("/proc")/str(host_pid)
        init=Path("/proc")/str(state["Pid"])
        tick=start_ticks(proc)
        peer_nspid=proc_fields(proc/"status")["NSpid"].split()
        init_nspid=proc_fields(init/"status")["NSpid"].split()
        cgroup=(init/"cgroup").read_bytes()
        check(len(peer_nspid)==len(init_nspid)>=2 and peer_nspid[0]==str(host_pid) and init_nspid[-1]=="1"
              and peer_nspid[-1].isdigit() and int(peer_nspid[-1])>1
              and cgroup.startswith(b"0::/") and cgroup!=b"0::/\n" and (proc/"cgroup").read_bytes()==cgroup,
              "peer outside bound EP domain")
        check(start_ticks(proc)==tick,"peer changed before attest")
        proof=self.engine("container","exec","--user","64:64",self.ep,"/usr/bin/python3","-IBS",
                          "/opt/@@NAMESPACE@@/starter.py","attest",peer_nspid[-1],tick,str(grant["cluster"]),
                          grant["global_job_id"],SLOT,self.run,GENERATION,str(grant["not_after"]),guard=guard)
        check(proof==b"ok\n" and start_ticks(proc)==tick,"starter proof or peer PID changed")

    def create(self, guard):
        image=inspect_one(self.engine("image","inspect",IMAGE,guard=guard))
        check(image["Id"]==IMAGE and image["Architecture"]=="arm64" and image["Os"]=="linux"
              and not image["Config"].get("Volumes"),"locked local worker image")
        for v in (LOCK["volume"],self.profile["checkout_volume"]):
            check(inspect_one(self.engine("volume","inspect",v,guard=guard))["Name"]==v,"expected prepositioned volume")
        stage=f"type=volume,src={LOCK['volume']}"
        source=f"type=volume,src={self.profile['checkout_volume']},dst=/source,readonly,volume-nocopy"
        check("," not in str(CODE),"public code mount path")
        args=["container","create","--pull","never","--platform","linux/arm64",
              "--name","@@NAMESPACE@@-stock-"+self.run,
              "--label","local.@@ACCOUNT@@.generation="+GENERATION,"--label","local.@@ACCOUNT@@.@@NAMESPACE@@.role=stock-runtime",
              "--label","local.@@ACCOUNT@@.@@NAMESPACE@@.run="+self.run,"--label","local.@@ACCOUNT@@.retention=protect",
              "--network","none","--read-only","--restart","no","--no-healthcheck",
              "--user","65532:65532","--cap-drop","ALL","--security-opt","no-new-privileges:true",
              "--cpus","0.45","--memory","512m","--memory-swap","512m","--pids-limit","96",
              "--log-driver","local","--log-opt","max-size=1m","--log-opt","max-file=2",
              "--tmpfs","/work:rw,nosuid,nodev,noexec,size=128m,mode=0700,uid=65532,gid=65532",
              "--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=8m,mode=0700,uid=65532,gid=65532",
              "--mount",stage+",dst=/stage,readonly,volume-nocopy",
              "--mount",stage+",dst=/stage/python/lib/python3.12/site-packages,volume-subpath=site-packages,readonly,volume-nocopy",
              "--mount",source]
        for filename in ("worker.py","stock-lock.json"):
            args.extend(("--mount",f"type=bind,src={CODE/filename},dst=/contract/{filename},readonly"))
        args.extend(("--entrypoint","/stage/python/bin/python3.12",IMAGE,"-I","-B","/contract/worker.py",self.run))
        raw=self.engine(*args,timeout=10,guard=guard).decode("ascii").strip()
        check(re.fullmatch(r"[0-9a-f]{64}",raw),"worker container id")
        return raw

    def worker(self,cid):
        obj=inspect_one(self.engine("container","inspect",cid))
        conf,host=obj["Config"],obj["HostConfig"]
        labels=conf["Labels"]
        check(obj["Id"]==cid and obj["Image"]==IMAGE and conf["User"]=="65532:65532"
              and labels["local.@@ACCOUNT@@.generation"]==GENERATION and labels["local.@@ACCOUNT@@.@@NAMESPACE@@.run"]==self.run
              and labels["local.@@ACCOUNT@@.@@NAMESPACE@@.role"]=="stock-runtime" and host["NetworkMode"]=="none"
              and host["ReadonlyRootfs"] and set(host["CapDrop"])=={"ALL"} and not host["Privileged"] and no_new_privileges(host)
              and host["PidsLimit"]==96 and host["NanoCpus"]==450000000 and host["Memory"]==host["MemorySwap"]==536870912,
              "job container identity and hard limits")
        allowed={m["Destination"] for m in obj["Mounts"]}
        check(allowed=={"/stage","/stage/python/lib/python3.12/site-packages","/source","/contract/worker.py","/contract/stock-lock.json"}
              and all(not m["RW"] for m in obj["Mounts"]), "job mounts must be limited and read-only")
        return obj["State"]

    def stop(self, cid):
        before = self.worker(cid)
        sent = False
        if before["Running"]:
            self.engine("container","kill","--signal","TERM",cid,timeout=4)
            sent = True
        until = time.monotonic() + 8
        after = self.worker(cid)
        while after["Running"] and time.monotonic() < until:
            time.sleep(0.2)
            after = self.worker(cid)
        return dict(container_id=cid, signal="TERM" if sent else None,
                    live=after["Running"], status=after["Status"], exit_code=after["ExitCode"])

    def result(self, raw):
        check(raw.endswith(b"\n") and raw.count(b"\n")==1,"one complete result")
        result=json_unique(raw)
        check(result["format"]=="@@NAMESPACE@@.stock-count/1" and result["status"]=="pass" and result["run_id"]==self.run
              and type(result["pytest_exit"]) is int and type(result["cli_exit"]) is int
              and result["pytest_exit"]==result["cli_exit"]==0, "worker execution receipt")
        data=result["evidence"]
        check(set(data)=={"data.bin","supplies.json","step-gates.json","trusted-closure.json","export.manifest.json"},
              "bounded artifact inventory")
        for item in data.values():
            value=base64.b64decode(item["base64"],validate=True)
            check(len(value)==item["bytes"] and hashlib.sha256(value).hexdigest()==item["sha256"], "artifact bytes")
        for name, key in (("data.bin","approved_input_sha256"),("supplies.json","expected_output_sha256")):
            check(data[name]["sha256"]==LOCK[key], "fixed contract artifact")
        return result

    def request(self, peer):
        peer.settimeout(4)
        pid,uid,gid=struct.unpack("3i",peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
        check(pid>1 and (uid,gid)==(64,64),"request peer")
        raw,_,flags,_=peer.recvmsg(len(REQUEST)+1)
        check(raw==REQUEST and not flags&socket.MSG_TRUNC,"fixed workload request")
        check(not os.path.lexists(self.root/"spent.json"),"spent request is frozen")
        grant,sha=self.grant()
        end=time.monotonic()+grant["not_after"]-time.time()
        poll=selectors.DefaultSelector()
        with poll:
            poll.register(peer,selectors.EVENT_READ)
            def guard():
                self.guard()
                check(time.monotonic()<end and time.time()<grant["not_after"] and not poll.select(0),"request ended or timed out")
            guard()
            self.attest(pid,grant,guard)
            guard()
            state_write(self.root/"spent.json",dict(run=self.run,global_job_id=grant["global_job_id"],grant_sha256=sha))
            cid=self.create(guard)
            state_write(self.root/"container.json",dict(run=self.run,container_id=cid,global_job_id=grant["global_job_id"]))
            try:
                check(not self.worker(cid)["Running"],"worker already started")
                out=self.engine("container","start","--attach",cid,timeout=min(100,end-time.monotonic()),guard=guard)
                exit_state=self.worker(cid)
                check(exit_state["Status"]=="exited" and exit_state["ExitCode"]==0,"worker exit")
                native=self.result(out)
                native.update(site=SITE,generation=GENERATION,global_job_id=grant["global_job_id"])
                receipt=encoded(native)
                check(len(receipt)<=MAX_RESULT,"bound native receipt size")
                guard()
                state_write(self.root/"result.json",native)
                check(peer.send(receipt)==len(receipt),"short native result")
            except ERR:
                try:
                    settlement=self.stop(cid)
                except ERR as problem:
                    settlement=dict(container_id=cid,live=None,status="unconfirmed",error=type(problem).__name__)
                state_write(self.root/"stop-readback.json",settlement)
                raise

    def serve(self):
        self.guard()
        signal.signal(signal.SIGINT,stopped)
        signal.signal(signal.SIGTERM,stopped)
        path=self.bridge/"request.sock"
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as server:
            server.bind(str(path))
            path.chmod(0o666)
            server.listen(1)
            server.settimeout(0.3)
            print(encoded(dict(role="mac-stock-broker",generation=GENERATION,run=self.run,profile_sha256=self.profile_sha)).decode(),end="",flush=True)
            while not STOP:
                self.guard()
                try:
                    peer,_=server.accept()
                except socket.timeout:
                    continue
                with peer:
                    self.request(peer)
                return


if __name__=="__main__":
    os.umask(0o077)
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("operation",choices=("serve","term-job"))
    cli.add_argument("profile",type=Path)
    args=cli.parse_args()
    try:
        broker=Broker(args.profile)
        if args.operation=="serve":
            broker.serve()
        else:
            kept,_=private_json(broker.root/"container.json")
            check(kept["run"]==broker.run and re.fullmatch(r"[a-f0-9]{64}",kept["container_id"]),"saved worker identity")
            receipt=broker.stop(kept["container_id"])
            print(encoded(receipt).decode(),end="")
            check(receipt["live"] is False,"worker has not exited")
    except ERR as error:
        cli.exit(1,"stock-count broker closed: "+str(error)+"\n")

"""Bounded read-only Colima guest and NODEB Docker/proc projection."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

GEN="@@GENERATION@@"
GIB=1024**3
SITES={
    "mac":dict(uid=int("@@MAC_OPERATOR_UID@@"), docker="/usr/bin/docker", socket="/run/docker.sock",
         state="@@GUEST_HOME@@/@@GUEST_STATE_DOTDIR@@/state", empty="docker-empty", stop="@@GUEST_HOME@@/@@GUEST_STATE_DOTDIR@@/state/STOP",
         ep="stock-ep", worker="stock-runtime", hostname="@@LOCAL_MACHINE@@",
         quota={"stock-ep":(100000000,256,96),"stock-runtime":(450000000,512,96)}),
    "nodeb":dict(uid=int("@@REMOTE_OPERATOR_UID@@"),docker="@@NODEB_HOME@@/@@REMOTE_ROOTLESS_DOCKER_REL@@",socket="/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock",
         state="@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb",empty="empty-docker-config",
         stop="@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb/STOP",
         ep="nodeb-ep",worker="nodeb-publication-runtime",hostname="@@REMOTE_MACHINE@@",
         quota={"nodeb-ep":(250000000,256,96),"nodeb-publication-runtime":(1000000000,256,16)}),
}
ERR=(ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError)
SCRATCH='''import json, os, re, stat
import sys
p = sys.argv[1]
assert p in ("/var/lib/condor/execute", "/var/lib/condor/a2-control")
s = os.lstat(p)
assert os.geteuid() == os.getegid() == 64 and stat.S_ISDIR(s.st_mode)
assert (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)) == (64,64,0o700)
assert os.path.realpath(p) == p
known,other,total=0,0,0
with os.scandir(p) as dirs:
    for item in dirs:
        total += 1
        assert total <= 256
        if re.fullmatch(r"dir_[1-9][0-9]*",item.name) and item.is_dir(follow_symlinks=False):
            known += 1
        else:
            other += 1
print(json.dumps({"directories":known,"unrecognized":other,"free_bytes":os.statvfs(p).f_bavail*os.statvfs(p).f_frsize}))
'''
FMT=('{{.Id}}|{{index .Config.Labels "local.@@ACCOUNT@@.generation"}}|'
     '{{index .Config.Labels "local.@@ACCOUNT@@.@@NAMESPACE@@.role"}}|{{.Config.Hostname}}|{{.State.Status}}|'
     '{{.HostConfig.NanoCpus}}|{{.HostConfig.Memory}}|{{.HostConfig.MemorySwap}}|'
     '{{.HostConfig.PidsLimit}}|{{.State.OOMKilled}}|{{.RestartCount}}')
HEX=re.compile("[0-9a-f]{64}")


def needed(ok):
    if not ok:
        raise ValueError("host observation refused")


def stop_state(path):
    p=Path(path)
    if not p.parent.is_dir() or p.parent.resolve(strict=True)!=p.parent:
        return None,None
    try:
        s=p.lstat()
    except FileNotFoundError:
        return False,None
    if stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and not s.st_mode&0o022:
        return True,int(s.st_mtime)
    return None,None


def transport_stop(root):
    flat=(root/"gateway.json",root/"tls.json")
    split=(root/"gateway/profile.json",root/"tls/profile.json")
    layouts=[profiles for profiles in (flat,split) if all(p.is_file() and not p.is_symlink() for p in profiles)]
    if len(layouts)!=1:
        return None,None
    stops=[stop_state(parent/"STOP") for parent in {p.parent for p in layouts[0]}]
    active=[at for flag,at in stops if flag is True]
    if active:
        return True,max(active)
    return (False,None) if all(flag is False for flag,_ in stops) else (None,None)


def ticks():
    return [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]


def resource(base):
    start=ticks()
    fs=os.statvfs(base)
    memory={}
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.split()[0] in ("MemTotal:","MemAvailable:"):
            memory[line.split()[0]]=int(line.split()[1])*1024
    time.sleep(0.35)
    end=ticks()
    delta=sum(end)-sum(start)
    needed(delta>0)
    return dict(at=int(time.time()),cpu_busy_pct=round(100*(1-(sum(end[3:5])-sum(start[3:5]))/delta),1),
                memory_total=memory["MemTotal:"],memory_available=memory["MemAvailable:"],
                disk_free=fs.f_bavail*fs.f_frsize,disk_total=fs.f_blocks*fs.f_frsize)


def docker_read(site, ep_id):
    conf=SITES[site]
    directory=Path(conf["state"])/conf["empty"]
    meta=directory.lstat()
    needed(directory.resolve(strict=True)==directory and meta.st_uid==conf["uid"]
           and stat.S_ISDIR(meta.st_mode) and stat.S_IMODE(meta.st_mode)==0o700 and not any(directory.iterdir()))
    argv=[conf["docker"],"--config",str(directory),"--host","unix://"+conf["socket"]]
    env={"PATH":"/usr/bin:/bin","HOME":str(directory),"LANG":"C"}
    def read(*args, limit=16384):
        raw=subprocess.check_output([*argv,*args],env=env,timeout=3,stderr=subprocess.DEVNULL)
        needed(len(raw)<=limit)
        return raw
    roles=[conf["ep"],conf["worker"]]
    live={}
    for role in roles:
        raw=read("ps","--all","--no-trunc","--filter","label=local.@@ACCOUNT@@.generation="+GEN,
                 "--filter","label=local.@@ACCOUNT@@.@@NAMESPACE@@.role="+role,"--format","{{.ID}}")
        ids=raw.decode("ascii").splitlines()
        needed(len(ids)<=32 and len(ids)==len(set(ids)) and all(HEX.fullmatch(i) for i in ids))
        for ident in ids:
            needed(ident not in live)
            live[ident]=role
    ep=None
    workers={"running":0,"exited":0,"other":0,"quota_bad":0,"oom":0}
    extra_eps=0
    if live:
        rows=read("container","inspect","--format",FMT,*live).decode("ascii").splitlines()
        needed(len(rows)==len(live))
        for row in rows:
            ident,gen,role,hostname,state,cpu,mem,swap,pids,oom,restart=row.split("|")
            needed(live.pop(ident)==role and gen==GEN and oom in ("true","false"))
            wanted=conf["quota"][role]
            quotas=(int(cpu),int(mem),int(swap),int(pids))==(wanted[0],wanted[1]*1024**2,wanted[1]*1024**2,wanted[2])
            if role==conf["ep"]:
                if ident==ep_id:
                    ep=dict(bound=hostname==conf["hostname"],state=state,quota_ok=quotas,oom=oom=="true",restarts=int(restart),
                            quota=dict(nanocpus=int(cpu),memory_bytes=int(mem),swap_total_bytes=int(swap),pids=int(pids)))
                elif state not in ("exited","dead"):
                    extra_eps+=1
            else:
                key=state if state in ("running","exited") else "other"
                workers[key]+=1
                workers["quota_bad"]+=int(not quotas and state not in ("exited","dead"))
                workers["oom"]+=int(oom=="true")
    scratch=dict.fromkeys(("/var/lib/condor/execute",)+(("/var/lib/condor/a2-control",) if site=="nodeb" else ()))
    if ep and ep["bound"] and ep["state"]=="running":
        for path in scratch:
            try:
                scratch[path]=json.loads(read("container","exec","--user","64:64",ep_id,"/usr/bin/python3",
                                              "-IBS","-c",SCRATCH,path,limit=2048))
            except ERR:
                pass
    worker_quota=conf["quota"][conf["worker"]]
    return dict(ep=ep,extra_eps=extra_eps,workers=workers,scratch=scratch["/var/lib/condor/execute"],
                long_scratch=scratch.get("/var/lib/condor/a2-control"),
                expected_worker_quota=dict(nanocpus=worker_quota[0],memory_bytes=worker_quota[1]*1024**2,
                                           pids=worker_quota[2]))


def main():
    needed(len(sys.argv)==3)
    site,ep_id=sys.argv[1:]
    conf=SITES[site]
    needed(os.getuid()==os.geteuid()==conf["uid"] and HEX.fullmatch(ep_id))
    stop,stop_at=stop_state(conf["stop"])
    result=dict(at=int(time.time()),stop=stop,stop_at=stop_at,roles=None)
    try:
        result["roles"]=docker_read(site,ep_id)
    except ERR:
        pass
    if site=="nodeb":
        route=Path(conf["state"]).parent/"transport"
        result["transport_stop"],result["transport_stop_at"]=transport_stop(route)
        try:
            result["resources"]=resource("@@NODEB_HOME@@")
        except ERR:
            result["resources"]=None
    print(json.dumps(result,sort_keys=True,separators=(",",":"),allow_nan=False))


if __name__=="__main__":
    try:
        main()
    except ERR:
        sys.exit(2)

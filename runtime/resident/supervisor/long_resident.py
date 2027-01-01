#!/usr/bin/python3 -IBS
"""Single fixed-profile resident intake. No release, job runner or background queue."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import types

ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from joint import proof_for_short
from a2_entry import dispatch as long_dispatch
EXPECTED = Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/supervisor-retry-02/a2-v2")
LEGACY = Path("@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-20261228/retry-02-@@CHECKPOINT_DIR@@/bundle")
NATIVE_SHA = "@@PIN_NATIVE@@"
PROGRAM = (ROOT/"native.py").read_bytes()
if hashlib.sha256(PROGRAM).hexdigest() != NATIVE_SHA:
    raise SystemExit("invalid native helper digest")
N = types.ModuleType("fixed_native")
exec(compile(PROGRAM,"native.py","exec"), N.__dict__)
need, sha, encode, decode, keep = N.need, N.sha, N.encode, N.decode, N.keep
GEN, CHANGE = N.GEN, N.CHANGE
ORIGINAL_ADMIN = Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@") / GEN / "supervisor"
ADMIN = ORIGINAL_ADMIN.with_name("supervisor-retry-02")
JOURNAL = LEGACY.parent.parent/"journal"
PREP = LEGACY.parent.parent.parent / "round-0110" / "resident-prep"
POOL = "@@POOL_NETWORK_MAC@@"
VOLUMES = {"/home/submituser":"@@COMPOSE_PROJECT@@_jobs",
           "/var/lib/condor":"@@COMPOSE_PROJECT@@_submit-state"}
OLD = {"@@OLD_CONTAINER_1@@",
       "@@OLD_CONTAINER_2@@"}
HEX = re.compile("[0-9a-f]{64}")
UID = int("@@MAC_OPERATOR_UID@@")
BATCH = "@@RESIDENT_BATCH_ID@@"
LOCK = "queue-mutation.lock"
POLICY_KEYS = set("generation change_ref cm_id submit_id schedd_address_sha256 cm_conf_sha256 "
                  "submit_conf_sha256 gate_sha256 profiles not_after".split())

def arguments(args):
    need(len(args)==3 and args[0] in N.VERBS, "usage: health|submit|status|cancel|fetch PROFILE RUN_ID")
    s = N.profile(args[1])
    need(args[2]==s["run_id"],"ticket")
    return args[0],s

def templates(s):
    directory = LEGACY/"templates"/("checkpoint" if s["template"] == N.CHECKPOINT else s["site"])
    result = []
    for name,pin in (("job.sub",s["submit"]),("request.txt",s["marker"])):
        data = N.checked_file(directory/name,4096,UID,0o400)
        need(sha(data)==pin, "template-drift")
        result.append(data.decode("ascii"))
    return result

def scope(raw):
    p = decode(raw)
    need(type(p) is dict and set(p)==POLICY_KEYS and p["generation"]==GEN and p["change_ref"]==CHANGE,
         "scope")
    for k in POLICY_KEYS - {"generation","change_ref","profiles","not_after"}:
        need(type(p[k]) is str and HEX.fullmatch(p[k]) and p[k]!="0"*64,"scope-digest")
    ids = {p["cm_id"],p["submit_id"]}
    need(len(ids)==2 and ids.isdisjoint(OLD) and p["gate_sha256"]==sha(N.OPEN),"scope-roles")
    need(type(p["profiles"]) is list and 1<=len(p["profiles"])<=2 and
         len(set(p["profiles"]))==len(p["profiles"]) and set(p["profiles"])<=set(N.SPECS)
         and type(p["not_after"]) is int and p["not_after"]>int("@@APPROVAL_EPOCH@@"),"scope-approval")
    return p

def ready_site(s, policy, active, now):
    admission_profile = "@@LOCAL_TEMPLATE@@" if s["template"] == N.CHECKPOINT else s["template"]
    need(admission_profile in policy["profiles"] and int("@@APPROVAL_EPOCH@@")<=now<policy["not_after"], "not-authorized")
    operator_until = policy["not_after"]
    if s["template"] == N.CHECKPOINT:
        grant = decode(N.checked_file(LEGACY/"checkpoint-authority.json", 4096, UID, 0o400))
        need(set(grant) == {"authority", "run_id", "business_key", "contract_sha256", "not_before", "not_after"}
             and re.fullmatch(r"msg_[a-f0-9]{12}", grant["authority"])
             and grant["run_id"] == s["run_id"] and grant["business_key"] == N.CHECKPOINT_KEY
             and grant["contract_sha256"] == N.CHECKPOINT_CONTRACT
             and type(grant["not_before"]) is type(grant["not_after"]) is int
             and grant["not_before"] <= now < grant["not_after"] <= grant["not_before"] + 3600,
             "independent checkpoint authorization missing or expired")
        operator_until = min(operator_until, grant["not_after"])
    need(active["schema"]=="@@NAMESPACE@@.production-active/1" and active["generation"]==GEN
         and type(active["observed_at"]) is int and -3<=now-active["observed_at"]<15
         and active["phase"]=="ready" and active["job"] is None and active["grant_sha256"] is None,
         "stale-or-busy")
    d = active["schedd"]
    need(d["name"]==N.SCHEDD and re.fullmatch(r"<@@POOL_SUBMIT_REGEX@@:19619(?:\?[^<>\s]{1,2048})?>",d["address"])
         and type(d["daemon_start"]) is int and 0<d["daemon_start"]<=now+3,"schedd-ad")
    sites = active["sites"]
    need(set(sites)<={"mac","nodeb"} and s["site"] in sites,"station-absent")
    t = sites[s["site"]]
    ip = "4" if s["site"]=="mac" else "5"
    need(t["site"]==s["site"] and t["slot"]==s["slot"] and t["machine"]==s["slot"].split("@")[1]
         and t["admission_open"] is False and t["subject"]==s["subject"] and t["enabled"] is True and t["route_verified"] is True
         and re.fullmatch(r"<@@POOL_IPV4_PREFIX_REGEX@@\."+ip+r":19620(?:\?[^<>\s]{1,2048})?>",t["address"])
         and (t["state"],t["activity"])==("Unclaimed","Idle")
         and type(t["daemon_start"]) is int and type(t["last_heard"]) is int
         and 0<t["daemon_start"]<=t["last_heard"]+3 and -3<=now-t["last_heard"]<60
         and type(t["lease_end"]) is int and t["lease_end"]>now,"station-not-ready")
    return min(operator_until,t["lease_end"],active["observed_at"]+15,t["last_heard"]+60)

def lock(directory, uid, name=LOCK):
    N.directory(directory,uid)
    p = directory/name
    fd = os.open(p,os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDWR,0o600)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==uid and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o600,"lock-mode")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(os.path.samestat(st,p.lstat()),"lock-replaced")
        return fd
    except BaseException:
        os.close(fd)
        raise

def inspect_record(p, role, raw):
    fields = raw.decode("utf-8").strip().split("|")
    need(len(fields)>=12 and fields[:8]==[p[role+"_id"],role,"running","@@COMPOSE_PROJECT@@",
         role+"-production","@@CONTAINER_MOUNT_REF@@",GEN,"1"] and fields[8]==POOL
         and fields[9]==("@@POOL_CM@@" if role=="cm" else "@@POOL_SUBMIT@@"),"role-binding")
    mounts = N.unique([x.split("=",1) for x in fields[10:] if x])
    src = mounts.get("/root/config/99-compute.conf","")
    need(src.endswith(":false"),"config-mount")
    config = Path(src[:-6])
    folder = config.parent
    need(folder.parent==PREP and re.fullmatch("ready-"+GEN+r"(?:-v[1-9][0-9]*)?",folder.name)
         and config.name==role+".conf" and sha(N.checked_file(config,65536,UID))==p[role+"_conf_sha256"],"config-binding")
    if role=="submit":
        need(mounts.get("/run/@@NAMESPACE@@-admission")==str(folder/"gate")+":false" and
             all(mounts.get(dest)==name+":true" for dest,name in VOLUMES.items()), "jobs-spool-binding")
    return folder, sha(encode([fields[:10],mounts]))

class Resident:
    def __init__(self):
        need(ROOT==EXPECTED and sys.platform=="darwin" and os.getuid()==os.geteuid()==UID
             and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,
             "operator-context")
        for d in (ROOT,JOURNAL,LEGACY/"templates",ADMIN.parent.parent,ADMIN.parent,ADMIN,ADMIN/"docker-empty"):
            N.directory(d,UID)
        self.raw = self.policy()
        self.p = scope(self.raw)
        self.identity = {k:self.p[k] for k in ("cm_id","submit_id","schedd_address_sha256")}
        self.docker = ["@@DOCKER_BIN@@","--config",str(ADMIN/"docker-empty"),
                       "--host","unix://@@MAC_HOME@@/.colima/default/docker.sock"]
        self.seal = sha(self.raw)
        self.binding = self.inspect()

    def policy(self):
        return N.checked_file(LEGACY/"live-policy.json",4096,UID,0o400)

    def command(self,args,data=None):
        need(not any((ADMIN/"docker-empty").iterdir()),"docker-config")
        return N.bounded(self.docker+args,dict(PATH="/usr/bin:/bin",LANG="C",HOME="/var/empty"),
                         30 if data else 4,196608,data)

    def inspect(self):
        need(self.policy()==self.raw,"scope-changed")
        fmt = ('{{.Id}}|{{.Config.Hostname}}|{{.State.Status}}|'
               '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|'
               '{{index .Config.Labels "local.@@ACCOUNT@@.production_authority"}}|{{index .Config.Labels "local.@@ACCOUNT@@.production_generation"}}|'
               '{{len .NetworkSettings.Networks}}|{{range .NetworkSettings.Networks}}{{.NetworkID}}|{{.IPAddress}}{{end}}|'
               '{{range .Mounts}}{{if or (eq .Destination "/run/@@NAMESPACE@@-admission") (eq .Destination "/root/config/99-compute.conf")}}'
               '{{.Destination}}={{.Source}}:{{.RW}}|{{end}}{{if or (eq .Destination "/home/submituser") (eq .Destination "/var/lib/condor")}}'
               '{{.Destination}}={{.Name}}:{{.RW}}|{{end}}{{end}}')
        pins = {}
        folders = set()
        for role in ("cm","submit"):
            data = self.command(["container","inspect","--format",fmt,self.p[role+"_id"]])
            folder,pins[role] = inspect_record(self.p,role,data)
            folders.add(folder)
        need(len(folders)==1,"different-releases")
        self.folder = folders.pop()
        for vol in VOLUMES.values():
            peers = self.command(["container","ls","--no-trunc","--quiet","--filter","volume="+vol])
            need(peers.decode("ascii").splitlines()==[self.p["submit_id"]],"nonexclusive-queue-volume")
        return pins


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
EXPECTED = Path("@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-20261228/retry-02/a2-assembly-v2/release")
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

    def admission(self,s):
        need(self.inspect()==self.binding,"role-change")
        for parent in (ROOT, LEGACY, ADMIN):
            need(not any(os.path.lexists(parent/n) for n in ("STOP","revoked.json")),"admission-stopped")
        gate = N.checked_file(self.folder/"gate/gate.conf",4096,UID)
        need(gate==N.OPEN and sha(gate)==self.p["gate_sha256"],"admission-closed")
        raw = N.checked_file(ADMIN/"active-readback.json",32768,UID,0o400)
        active = decode(raw)
        now = time.time()
        deadline = ready_site(s,self.p,active,now)
        plan = decode(N.checked_file(ADMIN/"plan.json",32768,UID,0o400))
        opened = decode(N.checked_file(ADMIN/"OPEN.json",4096,UID,0o400))
        station = active["sites"][s["site"]]
        target = plan["sites"][s["site"]]
        need(plan["generation"]==opened["generation"]==GEN and plan["submit_config"]==N.CONFIG
             and plan["submit_container_id"]==self.p["submit_id"] and plan["cm_container_id"]==self.p["cm_id"]
             and plan["schedd_address"]==active["schedd"]["address"] and plan["schedd_start"]==active["schedd"]["daemon_start"]
             and all(target[k]==station[k] for k in ("address","daemon_start","lease_end","enabled","route_verified"))
             and type(opened["not_after"]) is int and opened["not_after"]>now, "supervisor-binding")
        deadline = min(deadline,opened["not_after"])
        return dict(address=active["schedd"]["address"],deadline=deadline,readback_sha256=sha(raw),
                    schedd_start=active["schedd"]["daemon_start"],station_start=active["sites"][s["site"]]["daemon_start"])

    def invoke(self,s,action,**kwargs):
        need(self.policy()==self.raw,"scope-changed")
        req = dict(action=action,scope=N.key(s),profile=s["template"],a2_flight=proof_for_short(s["site"]),
                   schedd_address_sha256=self.p["schedd_address_sha256"],**kwargs)
        data = self.command(["container","exec","-i","--user","1000:1000",self.p["submit_id"],
                             "/usr/bin/python3","-IBS","-c",PROGRAM.decode("utf-8")],N.encode(req))
        reply = decode(data)
        if reply.get("ok") is not True:
            code = reply.get("error","")
            raise N.Refused("submit-side-"+code if re.fullmatch(r"[A-Za-z0-9_-]{1,64}",code) else "submit-side-failed")
        return reply["value"]

def result_check(s, identity, data):
    need(0<len(data)<=s["limit"] and data.count(b"\n")==1 and data.endswith(b"\n"), "result-size")
    x = decode(data)
    if s["template"] == N.CHECKPOINT:
        need(x == N.CHECKPOINT_RESULT and data == encode(N.CHECKPOINT_RESULT), "wrong-checkpoint-result")
    elif s["site"]=="mac":
        need(set(x)==set("format status run_id pytest_exit cli_exit elapsed_ms evidence site generation global_job_id".split())
             and x["format"]=="@@NAMESPACE@@.stock-count/1" and x["status"]=="pass"
             and x["site"]=="mac" and x["generation"]==GEN and x["run_id"]==s["run_id"]
             and x["global_job_id"]==identity["global_job_id"]
             and all(type(x[k]) is int and x[k]==0 for k in ("pytest_exit","cli_exit"))
             and type(x["elapsed_ms"]) is int and x["elapsed_ms"]>=0, "wrong-stock-result")
        evidence = x["evidence"]
        need(set(evidence)=={"data.bin","supplies.json","step-gates.json","trusted-closure.json","export.manifest.json"},
             "stock-inventory")
        for item in evidence.values():
            raw = base64.b64decode(item["base64"],validate=True)
            need(set(item)=={"bytes","sha256","base64"} and type(item["bytes"]) is int
                 and 0<len(raw)==item["bytes"]<=24000 and item["sha256"]==sha(raw),"stock-evidence")
        need(evidence["data.bin"]["sha256"]=="@@RENEWAL_DATA_SHA@@"
             and evidence["supplies.json"]["sha256"]=="@@RENEWAL_SUPPLIES_SHA@@",
             "stock-artifact")
    else:
        need(set(x)=={"format","items","status"} and x["format"]=="@@NAMESPACE@@.publication-digests/1"
             and type(x["items"]) is list and len(x["items"])==10, "wrong-publication-result")
        for number,item in enumerate(x["items"],1):
            need(set(item)=={"name","bytes","sha256","reason"}
                 and item["name"]==f"publication-cfd-{number:02d}/publication.json","publication-item")
            if item["reason"] is None:
                need(type(item["bytes"]) is int and 0<=item["bytes"]<=1048576
                     and HEX.fullmatch(item["sha256"]), "publication-digest")
            else:
                need(item["bytes"] is None and item["sha256"] is None and item["reason"] in
                     {"missing_directory","missing_file","unsafe_path","not_regular_file","unsafe_owner_or_mode",
                      "file_exceeds_1MiB","changed_during_read","read_error"}, "publication-reason")
        need(x["status"]==("incomplete" if any(i["reason"] for i in x["items"]) else "ok"),"publication-status")
    return x["status"]

def first_failed(s):
    """Revalidate the archived first attempt before creating any second intent."""
    prior = s["original"]
    path = JOURNAL / prior["old"]
    N.directory(path,UID)
    entries = {}
    for name,digest in prior["original"].items():
        raw = N.checked_file(path/name,32768,UID,0o400)
        need(sha(raw)==digest, "first-attempt-seal-changed")
        entries[name] = decode(raw)
    need(not any(os.path.lexists(path / name) for name in ("result.json","result-receipt.json")),
         "first-attempt-has-published-result")
    first = entries["intent.json"]["order"]
    terminal = entries["terminal.json"]["observation"]
    native = entries["native.json"]["identity"]
    old = dict(s,run_id=prior["old"],iwd=str(N.HOME/s["directory"]/prior["old"]))
    old.pop("business_key")
    expected = N.verify_job(old,terminal["row"])
    history = terminal["row"]
    if s["template"] == N.CHECKPOINT:
        same_work = (first["business_key"] == s["business_key"] and first["contract_sha256"] == prior["contract"]
                     and first["attempt"] == 1 and prior["run"] == s["run_id"])
    else:
        same_work = None
    semantic = dict(generation=first["generation"],batch=first["batch"],site=first["site"],
                    template=first["template"],request_sha256=first["request_sha256"],owner=first["owner"])
    need((sha(encode(semantic))==s["business_key"] if same_work is None else same_work) and first["change_ref"]==CHANGE
         and first["run_id"]==prior["old"] and native==entries["terminal.json"]["identity"]==expected
         and entries["native.json"]["job"]==prior["prior_job"] and native["global_job_id"]==prior["prior_gid"]
         and terminal["source"]=="history" and history["jobstatus"]==4 and history["numjobstarts"]==1
         and history.get("exitbysignal") is False and history.get("exitcode")==1
         and history.get("lastremotehost")==prior["prior_slot"],"first-attempt-evidence-drift")
    return dict(first_run=prior["old"],first_job=prior["prior_job"],first_global_job_id=prior["prior_gid"],
                first_terminal_sha256=prior["original"]["terminal.json"])


def brief(exc):
    return str(exc) if isinstance(exc,N.Refused) else type(exc).__name__

class Order:
    """One persistent intent per ticket. An uncertain submission is never replayed."""
    def __init__(self, root, client, spec):
        self.root, self.client, self.s = root, client, spec
        self.path = root/spec["run_id"]
        self.ref = dict(N.key(spec),batch=BATCH,change_ref=CHANGE,owner=N.OWNER,
                        user=N.USER,schedd=N.SCHEDD,resident=client.identity,
                        submit_sha256=spec["submit"],request_sha256=spec["marker"],business_key=spec["business_key"])
        if spec["template"] == N.CHECKPOINT:
            self.ref.update(attempt=2, contract_sha256=N.CHECKPOINT_CONTRACT, first_global_job_id=spec["original"]["prior_gid"])
        else:
            self.ref.update(attempt=2, first_global_job_id=spec["original"]["prior_gid"])

    def exists(self, name):
        return os.path.lexists(self.path/name)

    def read(self, name):
        return decode(N.checked_file(self.path/name,32768,os.getuid(),0o400))

    def record(self,name,**kw):
        keep(self.path/name,encode(dict(kw,utc_ns=time.time_ns())))

    def existing(self):
        if not os.path.lexists(self.path):
            return False
        N.directory(self.path,os.getuid())
        need(self.read("intent.json")["order"]==self.ref,"unsettled-intent-or-role-change")
        return True

    def lookup(self):
        observation = self.client.invoke(self.s,"lookup")["observation"]
        if observation is not None:
            need(observation["source"] in ("queue","history"),"origin")
            N.verify_job(self.s,observation["row"])
        return observation

    def reconcile(self):
        need(self.existing(),"no-intent")
        obs = self.lookup()
        if obs is None:
            return dict(N.key(self.s),batch=BATCH,phase="unknown",retry=False)
        need(self.exists("sending.json") and self.read("sending.json")["order"]==self.ref,"orphan-native-job")
        row = obs["row"]
        g = N.verify_job(self.s,row)
        jid = str(g["cluster"])+".0"
        if self.exists("sent.json"):
            need(self.read("sent.json")["reply"]["job"]==jid, "terse-mismatch")
        if not self.exists("native.json"):
            self.record("native.json",identity=g,job=jid,first=obs)
        need(self.read("native.json")["identity"]==g,"changed-global-job-id")
        if obs["source"]=="history":
            need(row["jobstatus"] in (3,4),"history-not-terminal")
            if not self.exists("terminal.json"):
                self.record("terminal.json",identity=g,observation=obs)
            prev = self.read("terminal.json")
            need(prev["identity"]==g and prev["observation"]==obs,"terminal-drift")
            phase = "removed" if row["jobstatus"]==3 else "completed"
        else:
            need(not self.exists("terminal.json"),"reappeared")
            phase = {1:"idle",2:"running",3:"removing",4:"finishing",5:"held-other",6:"transferring",7:"suspended"}[row["jobstatus"]]
            if row["jobstatus"]==5 and N.pending(row):
                phase = "held"
                if not self.exists("held.json"):
                    self.record("held.json",identity=g,observation=obs)
        return dict(N.key(self.s),batch=BATCH,identity=g,job=jid,phase=phase,source=obs["source"],
                    starts=row["numjobstarts"],status=row["jobstatus"],hold_code=row.get("holdreasoncode"),
                    exit_code=row.get("exitcode"),retry=False)

    def room(self):
        for other in N.SPECS:
            if other==self.s["template"]:
                continue
            previous = Order(self.root,self.client,N.profile(other))
            if previous.existing():
                if not previous.exists("terminal.json"):
                    previous.reconcile()
                need(previous.exists("terminal.json"),"other-active-or-unresolved")
                old = previous.read("terminal.json")
                prior = old["observation"]
                need(prior["source"]=="history" and prior["row"]["jobstatus"] in (3,4)
                     and old["identity"]==previous.read("native.json")["identity"]==N.verify_job(previous.s,prior["row"]),
                     "prior-terminal")

    def mutation(self,kind,**kwargs):
        # The intent is durable before the sole mutating RPC, including a process crash at this point.
        verb = "send" if kind=="submit" else "cancel"
        self.record("sending.json" if verb=="send" else "cancel-intent.json",
                    order=self.ref,scope_sha256=self.client.seal,request=kwargs)
        outcome = "sent.json" if verb=="send" else "cancel-sent.json"
        try:
            result = self.client.invoke(self.s,verb,**kwargs)
        except Exception as err:
            self.record(verb+"-uncertain.json",reason=brief(err))
        else:
            self.record(outcome,reply=result)
        # A return code or terse numeric id never substitutes for a fresh native lookup.
        view = self.reconcile()
        if verb=="send":
            need(view["phase"] in ("held","unknown"),"initial-job-not-explicit-held")
        else:
            end = time.monotonic()+3
            for _ in range(4):
                if view["phase"]=="removed" or time.monotonic()>=end:
                    break
                time.sleep(.15)
                view = self.reconcile()
            view["cancel_confirmed"] = view["phase"]=="removed" and view["starts"]==0
        return view

    def submit(self):
        if self.existing():
            return dict(self.reconcile(),replayed=False)
        lineage = first_failed(self.s)
        self.room()
        need(self.lookup() is None,"foreign-or-prior-ticket")
        files = templates(self.s)
        fresh = self.client.admission(self.s)
        check = self.client.invoke(self.s,"health",**fresh)
        known = check["prior"]["global_job_id"] == lineage["first_global_job_id"]
        need(check["queue_empty"] is True and known, "queue-occupied-or-prior-history-changed")
        self.path.mkdir(mode=0o700)
        N.syncdir(self.root)
        self.record("intent.json",order=self.ref,scope_sha256=self.client.seal,proof=fresh,lineage=lineage,policy="protect")
        try:
            stage = self.client.invoke(self.s,"stage",files=files,**fresh)
            self.record("staged.json",stage=stage)
            fresh = self.client.admission(self.s)
        except Exception as err:
            self.record("pre-send-stopped.json",reason=brief(err))
            raise
        return self.mutation("submit",dump_sha256=stage["dump_sha256"],**fresh)

    def cancel(self):
        view = self.reconcile()
        if self.exists("cancel-intent.json") or view["phase"]=="removed":
            view["cancel_confirmed"] = view["phase"]=="removed" and view["starts"]==0
            return view
        need(view["phase"] in ("held","idle") and view["starts"]==0, "not-pending")
        return self.mutation("cancel",identity=view["identity"])

    def fetch(self):
        need(self.existing(),"no-intent")
        if self.exists("result-receipt.json"):
            ref = self.read("result-receipt.json")
            need(ref["identity"]==self.read("native.json")["identity"]==self.read("terminal.json")["identity"],
                 "archive-id")
            raw = N.checked_file(self.path/"result.json",self.s["limit"],os.getuid(),0o400)
            need(sha(raw)==ref["sha256"] and len(raw)==ref["size"],"archive-digest")
            state = result_check(self.s,ref["identity"],raw)
            prior = self.read("terminal.json")["observation"]["row"]
            N.terminal(self.s,prior,ref["identity"])
            need(state==ref["status"] and prior["exitcode"]==(65 if state=="incomplete" else 0),"archive-exit-status")
            return raw
        view = self.reconcile()
        need(view["phase"]=="completed" and self.exists("held.json"),"result-not-ready")
        final = self.read("terminal.json")["observation"]["row"]
        N.terminal(self.s,final,view["identity"])
        g = view["identity"]
        need(g==self.read("held.json")["identity"],"held-id")
        result = self.client.invoke(self.s,"fetch",identity=g)
        raw = base64.b64decode(result["result"],validate=True)
        if self.s["template"] == N.CHECKPOINT:
            audit = ADMIN/"journal"/self.s["run_id"]
            witness = decode(N.checked_file(audit.with_suffix(".workload"),4096,UID,0o400))
            terminal = decode(N.checked_file(audit.with_suffix(".terminal"),8192,UID,0o400))["job"]
            release = decode(N.checked_file(audit.with_suffix(".release-intent"),4096,UID,0o400))["grant"]
            need(witness["global_job_id"]==release["global_job_id"]==g["global_job_id"]
                 and terminal["globaljobid"]==g["global_job_id"] and terminal["numjobstarts"]==1
                 and terminal["jobstatus"]==4 and terminal["exitcode"]==0 and terminal["lastremotehost"]==self.s["slot"]
                 and witness["result_sha256"]==sha(raw), "checkpoint independent terminal evidence")
        need(0<len(raw)==result["size"]<=self.s["limit"] and sha(raw)==result["sha256"],"result-wire")
        state = result_check(self.s,g,raw)
        need(final["exitcode"]==(65 if state=="incomplete" else 0),"result-exit-status")
        if self.exists("result.json"):
            need(N.checked_file(self.path/"result.json",self.s["limit"],os.getuid(),0o400)==raw,"partial-result")
        else:
            keep(self.path/"result.json",raw)
        self.record("result-receipt.json",identity=g,size=len(raw),sha256=sha(raw),status=state)
        return raw

    def run(self,action):
        if action=="health":
            proof = self.client.admission(self.s)
            info = self.client.invoke(self.s,"health",**proof)
            return dict(N.key(self.s),resident=info,policy_sha256=self.client.seal,checked=proof,
                        ticket_used=self.existing())
        if action=="submit":
            return self.submit()
        if action=="status":
            return self.reconcile()
        if action=="cancel":
            return self.cancel()
        if action=="fetch":
            return self.fetch()
        raise N.Refused("action")

def main(args):
    os.umask(0o077)
    if len(args) == 3 and args[1] == "eval-nodeb-declared-v1":
        from eval_entry import handle
        value = handle(args, Resident(), PROGRAM, globals())
        sys.stdout.buffer.write(encode(value))
        return 0
    if len(args) == 3 and args[1] == "@@LONG_WORKLOAD@@":
        resident = Resident()
        local = lock(JOURNAL,UID,"intake.lock")
        shared = None
        try:
            if args[0] in ("submit", "cancel"):
                shared = lock(ORIGINAL_ADMIN,UID)
            value = long_dispatch(args, resident, PROGRAM)
        finally:
            if shared is not None:
                os.close(shared)
            os.close(local)
        sys.stdout.buffer.write(encode(value))
        return 0
    action,s = arguments(args)
    resident = Resident()
    local = lock(JOURNAL,UID,"intake.lock")
    try:
        shared = lock(ORIGINAL_ADMIN,UID) if action in ("submit","cancel") else None
        try:
            value = Order(JOURNAL,resident,s).run(action)
        finally:
            if shared is not None:
                os.close(shared)
    finally:
        os.close(local)
    if action=="fetch":
        sys.stdout.buffer.write(value)
        return 65 if decode(value)["status"]=="incomplete" else 0
    sys.stdout.buffer.write(encode(value))
    if (value.get("phase")=="unknown" or value.get("cancel_confirmed") is False
            or action=="submit" and value.get("phase")!="held"):
        return 3
    return 0

if __name__=="__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        sys.stderr.buffer.write(encode(dict(error=brief(exc),retry=False)))
        sys.exit(2)

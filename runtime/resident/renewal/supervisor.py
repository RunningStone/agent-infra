#!/usr/bin/python3 -IBS
"""Supervise held jobs against a single native resident schedd and exact site grants."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
sys.path.insert(0, '@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-20261228/retry-02/a2-assembly-v2/release')
from coexist import Ticket, legacy_queue, split_station
from long_control import LongControl
import re
import selectors
import signal
import stat
import subprocess
import time

GEN = "@@GENERATION@@"
SCHEDD = "submit@submit"
OWNER = "submituser"
USER = "submituser@compute.internal"
ROOT = Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@") / GEN / "supervisor-retry-02"
MAC_CONTROL = "@@GUEST_HOME@@/@@GUEST_BROKER_DOTDIR@@/supervision/site-active.py"
NODEB_CONTROL = "@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb/code/site-control.py"
UID = int("@@MAC_OPERATOR_UID@@")
CHECKPOINT = '@@CHECKPOINT_PROFILE@@'
CP_RUN = '@@CHECKPOINT_RUN_ID@@'
CP_KEY = '@@CHECKPOINT_KEY@@'
CP_CONTRACT = '@@CHECKPOINT_CONTRACT@@'
CP_PRIOR = '@@CHECKPOINT_PRIOR_JOB_ID@@'
CP_CONTROL = '@@GUEST_HOME@@/@@GUEST_BROKER_DOTDIR@@/@@CHECKPOINT_DIR@@/code/site-active.py'
SITES = {
    "mac": ("@@LOCAL_TEMPLATE@@", "@@LOCAL_MACHINE@@", "stock-ep-mac@compute.internal", "AARCH64", 384, 131072, ".4"),
    "nodeb": ("@@REMOTE_TEMPLATE@@", "@@REMOTE_MACHINE@@", "@@REMOTE_EP_IDENTITY@@@compute.internal", "X86_64", 256, 32768, ".5"),
}
RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}")
HEX = re.compile(r"[0-9a-f]{64}")
SAFE = {"condor_status", "condor_q", "condor_history", "condor_release"}
JOB_FIELDS = ("ClusterId ProcId GlobalJobId Owner User CIWorkload CIRunId @@NAMESPACE_UPPER@@Generation JobStatus HoldReasonCode NumJobStarts NumShadowStarts JobCurrentStartDate "
              "Cmd RequestCpus RequestMemory RequestDisk RequestGpus JobUniverse JobPrio AllowedExecuteDuration RemoteHost LastRemoteHost ExitCode ExitBySignal @@NAMESPACE_UPPER@@BusinessKey @@NAMESPACE_UPPER@@ContractSHA256 @@NAMESPACE_UPPER@@PriorGlobalJobId")
SLOT_FIELDS = ("Name Machine MyAddress AuthenticatedIdentity DaemonStartTime LastHeardFrom State Activity "
               "Cpus Memory Disk Gpus Arch OpSys CIWorkload @@NAMESPACE_UPPER@@Generation @@NAMESPACE_UPPER@@Admission @@NAMESPACE_UPPER@@AdmissionUntil "
               "@@NAMESPACE_UPPER@@RunId @@NAMESPACE_UPPER@@Cluster @@NAMESPACE_UPPER@@CheckpointCapability @@NAMESPACE_UPPER@@CheckpointAdmission @@NAMESPACE_UPPER@@CheckpointUntil @@NAMESPACE_UPPER@@CheckpointEpoch")
STOP = False


class Reject(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Reject(reason)


def term(_sig, _frame):
    global STOP
    STOP = True


def here():
    return int(time.time())


def encode(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "repeated JSON key")
    return result


def directory(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "private supervisor directory")


def raw(path, limit=32768):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= limit, "sealed supervisor input")
        data = stream.read(limit + 1)
    need(len(data) == info.st_size, "supervisor input changed")
    return data


def obj(data):
    return json.loads(data, object_pairs_hook=unique)


def protect(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as stream:
        stream.write(encode(data))
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def snapshot(path, data):
    if os.path.lexists(path):
        raw(path)
    temporary = path.with_name("." + path.name + "." + str(os.getpid()))
    protect(temporary,data)
    os.replace(temporary,path)
    fd = os.open(path.parent,os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def mutation_lock(root):
    fd = os.open(root.parent/"supervisor"/"queue-mutation.lock",os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT,0o600)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600, "native queue lock permissions")
        deadline = time.monotonic()+4
        while True:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                need(not STOP and time.monotonic() < deadline, "native queue mutation lock remained busy")
                time.sleep(.075)
        yield
    finally:
        os.close(fd)


def job_view(g, site, status, starts):
    return dict(owner=OWNER,user=USER,template=g["template"],run_id=g["run_id"],cluster=g["cluster"],proc=0,
                global_job_id=g["global_job_id"],status=status,starts=starts)


def held_constraint(g):
    exact = {"GlobalJobId": g["global_job_id"], "ClusterId": g["cluster"], "ProcId": 0, "Owner": OWNER, "User": USER, "CIWorkload": g["template"], "CIRunId": g["run_id"], "@@NAMESPACE_UPPER@@Generation": GEN, "JobStatus": 5, "HoldReasonCode": 15, "NumJobStarts": 0}
    if g["template"] == CHECKPOINT:
        exact.update({"@@NAMESPACE_UPPER@@BusinessKey": CP_KEY, "@@NAMESPACE_UPPER@@ContractSHA256": CP_CONTRACT, "@@NAMESPACE_UPPER@@PriorGlobalJobId": CP_PRIOR})
    parts = [f"({key} =?= {json.dumps(value)})" for key, value in exact.items()]
    if g["template"] == CHECKPOINT:
        parts.extend(f'(({key} =?= UNDEFINED) || ({key} =?= ""))' for key in ("RemoteHost", "LastRemoteHost"))
    return " && ".join(parts)


def command(argv, data=None, seconds=4):
    env = {"PATH": "@@LOCAL_BIN_DIR@@:/usr/bin:/bin", "HOME": "@@MAC_HOME@@", "LANG": "C"}
    child = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
    result = bytearray()
    end = time.monotonic() + seconds
    try:
        if data is not None:
            need(len(data) <= 4096, "management request too large")
            child.stdin.write(data)
            child.stdin.close()
        with selectors.DefaultSelector() as poll:
            poll.register(child.stdout, selectors.EVENT_READ)
            while True:
                remaining = end - time.monotonic()
                need(remaining > 0 and poll.select(remaining), "native query timeout")
                chunk = os.read(child.stdout.fileno(), 8192)
                if not chunk:
                    break
                result.extend(chunk)
                need(len(result) <= 262144, "native projection limit")
        need(child.wait(timeout=max(.01, end - time.monotonic())) == 0, "native command failed")
        return bytes(result)
    finally:
        child.stdout.close()
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=.3)
            except subprocess.TimeoutExpired:
                pass


def clock_fresh(stamp, limit, now=None):
    now = here() if now is None else now
    return type(stamp) is int and -3 <= now - stamp <= limit


def same_ip(address, suffix, port):
    return (type(address) is str and "CCBID" not in address
            and re.fullmatch(r"<@@POOL_IPV4_PREFIX_REGEX@@" + re.escape(suffix) + f":{port}"
                             + r"(?:\?[A-Za-z0-9:.;_,%+?&=@/-]+)?>", address))


def job_id(row):
    return f"{row['clusterid']}.{row['procid']}"


def matching_job(row, site, grant):
    template, _, _, _, memory, disk, _ = SITES[site]
    if grant["template"] == CHECKPOINT:
        need(site == "mac" and grant["run_id"] == CP_RUN and row.get("@@NAMESPACE@@businesskey") == CP_KEY
             and row.get("@@NAMESPACE@@contractsha256") == CP_CONTRACT and row.get("@@NAMESPACE@@priorglobaljobid") == CP_PRIOR,
             "checkpoint business scope")
        template, memory, disk = CHECKPOINT, 128, 65536
    need(row["owner"] == OWNER and row["user"] == USER and row["ciworkload"] == template
         and row["cirunid"] == grant["run_id"] and row["@@NAMESPACE@@generation"] == GEN
         and row["globaljobid"] == grant["global_job_id"]
         and type(row["clusterid"]) is int and row["clusterid"] == grant["cluster"]
         and type(row["procid"]) is int and row["procid"] == 0 and row["cmd"] == "/usr/bin/false"
         and row["requestcpus"] == 1 and row["requestmemory"] == memory and row["requestdisk"] == disk
         and row["requestgpus"] == 0, "native job does not equal fixed grant")


def check_running(job, slot, g):
    need(job["jobstatus"] == 2 and job["numjobstarts"] in (0,1)
         and job.get("numshadowstarts") == 1
         and type(job.get("jobcurrentstartdate")) is int
         and 0 <= here()-job["jobcurrentstartdate"] < 120
         and (job["numjobstarts"] == 1 or job.get("remotehost") == slot["slot"])
         and slot["admission_epoch"] == g["cluster"] and slot["admission_run_id"] == g["run_id"]
         and slot["admission_until"] == g["not_after"] and (slot["state"], slot["activity"]) == ("Claimed","Busy"),
         "running job or native gate differs")
    if g["template"] == CHECKPOINT:
        need(job.get("remotehost") == slot["slot"], "checkpoint explicit RemoteHost required")
    if "remotehost" in job:
        need(job["remotehost"] == slot["slot"], "explicit native remote slot differs")
        return "RemoteHost"
    need(job.get("lastremotehost") == slot["slot"], "no exact historical host in running projection")
    return "LastRemoteHost+Claimed/Busy+same-gate"


def grant_valid(g, site):
    need(set(g) == {"site","template","run_id","generation","global_job_id","cluster","proc","not_after"}
         and g["site"] == site and g["generation"] == GEN
         and (g["template"] == SITES[site][0] or site == "mac" and g["template"] == CHECKPOINT and g["run_id"] == CP_RUN)
         and RUN.fullmatch(g["run_id"]) and type(g["cluster"]) is int and 0 < g["cluster"] <= 2147483647
         and type(g["proc"]) is int and g["proc"] == 0 and type(g["not_after"]) is int
         and 0 < g["not_after"] - here() <= 180
         and re.fullmatch(re.escape(SCHEDD) + "#" + str(g["cluster"]) + r"\.0#[1-9][0-9]{0,12}",g["global_job_id"]),
         "grant structure or expiration")
    return g


class Supervisor:
    def __init__(self, root):
        self.root = root
        need(root == ROOT and os.getuid() == os.geteuid() == UID, "supervisor host operator")
        for path in (root.parent.parent, root.parent, root, root/"ready", root/"journal", root/"docker-empty"):
            directory(path)
        need(not any((root/"docker-empty").iterdir()), "explicit empty Docker configuration")
        self.p = obj(raw(root / "plan.json"))
        p = self.p
        need(set(p) == {"generation","cm_container_id","submit_container_id","submit_config","schedd_address","schedd_start","schedd_subject","sites"}
             and p["generation"] == GEN and HEX.fullmatch(p["submit_container_id"]) and HEX.fullmatch(p["cm_container_id"])
             and p["cm_container_id"] != p["submit_container_id"]
             and (p["schedd_subject"] == "condor@password"
                  or re.fullmatch(r"[A-Za-z0-9_.-]+@compute\.internal",p["schedd_subject"]))
             and p["submit_config"] == "/etc/condor/condor_config"
             and same_ip(p["schedd_address"], ".3", 19619) and type(p["schedd_start"]) is int
             and 1 <= len(p["sites"]) <= 2 and set(p["sites"]) <= set(SITES), "resident supervisor plan")
        now = here()
        for site, expected in p["sites"].items():
            need(set(expected) == {"address","daemon_start","lease_end","route_verified","enabled"}
                 and type(expected["enabled"]) is bool and type(expected["route_verified"]) is bool
                 and type(expected["daemon_start"]) is int and type(expected["lease_end"]) is int
                 and (not expected["enabled"] or now < expected["lease_end"])
                 and same_ip(expected["address"], SITES[site][6], 19620), "approved station profile")
        self.docker = ["@@DOCKER_BIN@@", "--config", str(root/"docker-empty"),
                       "--host", "unix://@@MAC_HOME@@/.colima/default/docker.sock"]
        self.submit_exec = self.docker + [
            "container","exec","--user","1000:1000","--env","CONDOR_CONFIG="+p["submit_config"],
            "--env","HOME=/home/submituser","--env","USER=submituser","--env","LOGNAME=submituser","--env","LANG=C",
            p["submit_container_id"],
        ]
        self.cm_exec = self.docker + ["container","exec","--user","0:0",p["cm_container_id"]]
        self.current = None

    def admission_open(self):
        return not os.path.lexists(self.root / "ROTATION-PAUSE") and self.inflight_open()

    def inflight_open(self):
        if STOP or os.path.lexists(self.root/"STOP"):
            return False
        try:
            opened = obj(raw(self.root / "OPEN.json",4096))
        except FileNotFoundError:
            return False
        need(set(opened) == {"generation","not_after"} and opened["generation"] == GEN
             and type(opened["not_after"]) is int,"operator admission lease")
        return here() < opened["not_after"]

    def guard(self):
        need(self.admission_open(),"new admissions closed")

    def inflight_guard(self):
        need(self.inflight_open(),"existing execution permission ended")

    def native(self, tool, *args):
        need(tool in SAFE, "native verb denied")
        scope = self.cm_exec if tool == "condor_status" else self.submit_exec
        return command(scope + ["/usr/bin/" + tool, *args])

    def rows(self, tool, args, fields):
        result = self.native(tool, *args, "-json", "-attributes", fields.replace(" ", ","))
        rows = [] if tool == "condor_q" and not result.strip() else obj(result)
        need(type(rows) is list and len(rows) <= 1000, "native projection count")
        return [unique([(k.lower(), v) for k, v in row.items()]) for row in rows]

    def schedd(self):
        rows = self.rows("condor_status", ["-schedd"], "Name MyAddress DaemonStartTime AuthenticatedIdentity")
        need(len(rows) == 1 and rows[0]["name"] == SCHEDD and rows[0]["myaddress"] == self.p["schedd_address"]
             and rows[0]["daemonstarttime"] == self.p["schedd_start"]
             and rows[0]["authenticatedidentity"] == self.p["schedd_subject"], "resident schedd changed")
        return {"name": SCHEDD, "address": rows[0]["myaddress"], "daemon_start": rows[0]["daemonstarttime"]}

    def queue(self, exact=None):
        args = ["-allusers", "-nobatch"]
        if exact:
            args.append(exact)
        return self.rows("condor_q", args, JOB_FIELDS)

    def legacy_pending_queue(self):
        rows = self.queue()
        try:
            pinned = obj(raw(self.root / "a2-bound.json", 16384))
            need(set(pinned) == {"ticket", "owner", "observed_at", "job"}
                 and clock_fresh(pinned["observed_at"], 75), "exact fresh A2 owner receipt")
            return legacy_queue(rows, Ticket(**pinned["ticket"]), pinned["owner"])
        except (OSError, KeyError, TypeError, ValueError):
            return rows

    def station(self, site, g=None):
        template, machine, subject, arch, memory, disk, _ = SITES[site]
        slot = "slot1@" + machine
        rows = self.rows("condor_status", ["-constraint", 'Machine =?= "' + machine + '"'], SLOT_FIELDS)
        if site == "nodeb" and len(rows) != 1:
            row, _ = split_station(rows, disk)
        else:
            need(len(rows) == 1, "station must advertise one native slot")
            row = rows[0]
        want = self.p["sites"][site]
        need(row["name"] == slot and row["machine"] == machine and row["authenticatedidentity"] == subject
             and row["myaddress"] == want["address"] and row["daemonstarttime"] == want["daemon_start"]
             and row["arch"].upper() == arch and row["opsys"].upper() == "LINUX"
             and row["ciworkload"] == template and row["@@NAMESPACE@@generation"] == GEN
             and row["cpus"] == 1 and row["memory"] == memory and row["disk"] >= disk and row.get("gpus",0) == 0
             and clock_fresh(row["lastheardfrom"], 60) and want["enabled"] and want["route_verified"]
             and here() < want["lease_end"] and (g is None or g["not_after"] <= want["lease_end"]), "station route, identity, resources, or freshness differs")
        checkpoint = site == "mac" and g is not None and g["template"] == CHECKPOINT
        if checkpoint:
            need(row.get("@@NAMESPACE@@checkpointcapability") is True and row.get("@@NAMESPACE@@checkpointadmission") is True
                 and row.get("@@NAMESPACE@@checkpointepoch") == g["cluster"]
                 and row.get("@@NAMESPACE@@checkpointuntil") == g["not_after"] and row.get("@@NAMESPACE@@admission") is False,
                 "native Mac checkpoint gate not effective")
        elif g is not None:
            need(row.get("@@NAMESPACE@@admission") is True and row.get("@@NAMESPACE@@runid") == g["run_id"]
                 and row.get("@@NAMESPACE@@admissionuntil") == g["not_after"]
                 and (site == "mac" or row.get("@@NAMESPACE@@cluster") == g["cluster"]),
                 "native site has not read back this grant")
        return dict(site=site, slot=slot, machine=machine, subject=subject, address=row["myaddress"],
                    daemon_start=row["daemonstarttime"], last_heard=row["lastheardfrom"], state=row["state"],
                    activity=row["activity"], lease_end=want["lease_end"], route_verified=True, enabled=True,
                    admission_run_id=CP_RUN if checkpoint else row.get("@@NAMESPACE@@runid"),
                    admission_until=row.get("@@NAMESPACE@@checkpointuntil" if checkpoint else "@@NAMESPACE@@admissionuntil"),
                    admission_epoch=g["cluster"] if g else None,
                    admission_open=row.get("@@NAMESPACE@@admission") is True or row.get("@@NAMESPACE@@checkpointadmission") is True)

    def ready(self, request):
        need(RUN.fullmatch(request.stem), "invalid grant filename")
        record = obj(raw(request, 8192))
        need(set(record) == {"grant","grant_sha256"} and HEX.fullmatch(record["grant_sha256"]), "released site receipt")
        g = record["grant"]
        site = g["site"]
        need(site in self.p["sites"] and self.p["sites"][site]["enabled"], "site was not enabled")
        grant_valid(g, site)
        need(g["run_id"] == request.stem and hashlib.sha256(encode(g)).hexdigest() == record["grant_sha256"],
             "site grant SHA differs from canonical grant")
        if g["template"] == CHECKPOINT:
            authority = obj(raw(self.root/"checkpoint-release-authority.json",4096))
            need(re.fullmatch(r"msg_[a-f0-9]{12}",authority["authority"]) and authority["run_id"] == CP_RUN
                 and authority["global_job_id"] == g["global_job_id"] and authority["not_after"] == g["not_after"]
                 and authority["business_key"] == CP_KEY and authority["contract_sha256"] == CP_CONTRACT,
                 "separate fixed checkpoint release authority")
        return site, g, record["grant_sha256"]

    def pending(self):
        candidates = []
        for path in sorted((self.root / "ready").glob("*.json")):
            if (self.root / "journal" / (path.stem + ".terminal")).exists():
                continue
            intent = self.root / "journal" / (path.stem + ".release-intent")
            continued = self.root / "journal" / (path.stem + ".continuation")
            need(not intent.exists() or continued.exists(), "unsettled release intent")
            candidates.append(path)
            need(len(candidates) == 1, "more than one authorized native job")
        return candidates[0] if candidates else None

    def site_control(self, site, action, data):
        view = data.get("job") or {}
        checkpoint = site == "mac" and data.get("run_id", view.get("run_id")) == CP_RUN
        need(action in {"active","close","verify-grant","terminal"}
             and (checkpoint or action != "terminal") and (site == "nodeb" or checkpoint or action != "close"),
             "supervisor site verb")
        if site == "mac":
            entry = ["@@COLIMA_BIN@@","--profile","default","ssh","--","/usr/bin/python3","-IBS",
                     CP_CONTROL if checkpoint else MAC_CONTROL]
        else:
            need(site == "nodeb","bound production site")
            entry = ["/usr/bin/ssh","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oClearAllForwardings=yes",
                     "-oConnectTimeout=3","@@NODEB_SSH@@","/usr/bin/python3","-IBS",NODEB_CONTROL]
        return obj(command([*entry,action],data=encode(data),seconds=5))

    def readback(self, phase, schedd=None, sites=None, job=None, digest=None):
        record = dict(schema="@@NAMESPACE@@.production-active/1", generation=GEN, observed_at=here(), phase=phase,
                      schedd=schedd, sites=sites if sites is not None else {}, job=job, grant_sha256=digest)
        snapshot(self.root/"active-readback.json",record)
        return record

    def idle_readback(self):
        schedd = self.schedd()
        sites = {name:self.station(name) for name,expected in self.p["sites"].items() if expected["enabled"]}
        cold = {name:node for name,node in sites.items()
                if not node["admission_open"] and (node["state"],node["activity"]) == ("Unclaimed","Idle")}
        queue = self.legacy_pending_queue()
        phase = "ready" if cold and not queue and self.admission_open() else "closed"
        self.readback(phase,schedd,sites)

    def execute(self, path):
        self.guard()
        site, g, digest = self.ready(path)
        journal = self.root / "journal" / g["run_id"]
        self.current = site,g
        continuation = journal.with_suffix(".continuation")
        resumed = continuation.exists()
        with mutation_lock(self.root):
            schedd = self.schedd()
            current = self.legacy_pending_queue()
            need(len(current) == 1, "resident queue must contain exactly one authorized held job")
            held = current[0]
            matching_job(held, site, g)
            if g["template"] == CHECKPOINT:
                need(not resumed and not held.get("remotehost") and not held.get("lastremotehost"),
                     "one fresh checkpoint hold, without continuation")
            if resumed:
                prior = obj(raw(journal.with_suffix(".release-intent"),4096))
                ack = obj(raw(journal.with_suffix(".release-ack"),4096))
                proof = obj(raw(continuation,4096))
                need(set(proof) == {"grant","prior_grant_sha256"} and proof["grant"] == g
                     and proof["prior_grant_sha256"] == prior["grant_sha256"]
                     and {k:v for k,v in prior["grant"].items() if k != "not_after"} ==
                         {k:v for k,v in g.items() if k != "not_after"}
                     and prior["grant"]["not_after"] < here()
                     and ack["job"] == job_id(held) and held["jobstatus"] == 1
                     and held["numjobstarts"] == 0 and "remotehost" not in held,
                     "resume only the original unstarted release")
            else:
                need(held["jobstatus"] == 5 and held["holdreasoncode"] == 15 and held["numjobstarts"] == 0,
                     "explicit native Held with zero starts required")
            slot = self.station(site, g)
            need((slot["state"],slot["activity"]) == ("Unclaimed","Idle"), "native slot was not cold before release")
            receipt = self.site_control(site,"verify-grant",{"run_id":g["run_id"],"grant_sha256":digest})
            need(receipt == {"run_id":g["run_id"],"sha256":digest,"verified":True}, "site did not read back actual grant")
            self.guard()
            need(g["not_after"] - here() >= 65, "insufficient grant time for bounded job")
            exact = job_id(held)
            if resumed:
                self.readback("idle",schedd,{site:slot},job_view(g,site,1,0),digest)
                protect(journal.with_suffix(".continuation-start"),{"job":exact,"utc":here(),"grant_sha256":digest})
            else:
                self.readback("held",schedd,{site:slot},job_view(g,site,5,0),digest)
                protect(journal.with_suffix(".release-intent"), {"grant":g,"grant_sha256":digest,"utc":here()})
                # This call is never repeated, including an ambiguous transport timeout.
                self.native("condor_release","-constraint",held_constraint(g))
                protect(journal.with_suffix(".release-ack"),{"job":exact,"utc":here()})
        running_seen = False
        transferring = False
        settling_since = None
        while here() < g["not_after"]:
            self.inflight_guard()
            need(self.schedd() == schedd, "resident schedd restarted during job")
            jobs = self.queue(exact)
            if not jobs:
                hist = self.rows("condor_history", ["-limit", "2", exact], JOB_FIELDS)
                if not hist:
                    time.sleep(.25)
                    continue
                need(len(hist) == 1 and running_seen, "terminal row lacked exact prior running proof")
                final = hist[0]
                matching_job(final,site,g)
                need(final["jobstatus"] == 4 and final["numjobstarts"] == 1 and final["exitcode"] == 0
                     and final["exitbysignal"] is False and final.get("lastremotehost") == "slot1@" + SITES[site][1],
                     "job failed or changed station at terminal state")
                if g["template"] == CHECKPOINT:
                    evidence = self.site_control("mac", "terminal", {"run_id":CP_RUN, "global_job_id":g["global_job_id"]})
                    need(evidence.get("global_job_id") == g["global_job_id"] and HEX.fullmatch(evidence["result_sha256"]),
                         "checkpoint runtime receipt unavailable")
                    protect(journal.with_suffix(".workload"), evidence)
                    need(self.site_control("mac","close", {"run_id":CP_RUN}) == {"run_id":CP_RUN,"closed":True},
                         "checkpoint station did not close")
                if site == "nodeb":
                    close = self.site_control("nodeb","close", {"run_id":g["run_id"]})
                    need(close == {"run_id":g["run_id"],"closed":True}, "NODEB did not persist timely closure")
                protect(journal.with_suffix(".terminal"), {"job":final,"utc":here()})
                self.current = None
                return
            need(len(jobs) == 1, "ambiguous live probe")
            job = jobs[0]
            matching_job(job,site,g)
            if job["jobstatus"] == 2:
                need(not transferring,"native job returned to Running after terminal transfer")
                slot = self.station(site,g)
                need("remotehost" not in job or job["remotehost"] == slot["slot"],
                     "explicit native remote slot differs")
                # ClassAds may lag just after the native match. Do not publish before they agree.
                if (slot["state"],slot["activity"]) != ("Claimed","Busy") or not (
                        "remotehost" in job or g["template"] != CHECKPOINT and job.get("lastremotehost") == slot["slot"]):
                    if running_seen:
                        if settling_since is None:
                            settling_since = time.monotonic()
                        need(time.monotonic() - settling_since < 8, "running proof did not settle")
                    time.sleep(.25)
                    continue
                settling_since = None
                witness = check_running(job,slot,g)
                view = job_view(g,site,2,job["numjobstarts"])
                view["shadow_starts"] = job["numshadowstarts"]
                proof = self.readback("running",schedd,{site:slot},view,digest)
                receipt = self.site_control(site,"active",proof)
                need(receipt == {"run_id":g["run_id"],"observed_at":proof["observed_at"],"published":True},
                     "site native proof was not read back")
                if not running_seen:
                    protect(journal.with_suffix(".running"), dict(proof=proof,witness=witness))
                    running_seen = True
            elif job["jobstatus"] in (4,6):
                need(running_seen and job["numjobstarts"] == 1,"terminal transfer without same native Running proof")
                transferring = True
                self.readback("settling",schedd,job=job_view(g,site,job["jobstatus"],1),digest=digest)
            else:
                need(job["jobstatus"] == 1 and job["numjobstarts"] == 0 and not running_seen,
                     "native job lost approved state")
            time.sleep(.35)
        raise Reject("native grant deadline")

    def close(self, reason):
        try:
            protect(self.root / "STOP", {"reason":reason,"utc":here(),"generation":GEN})
        except FileExistsError:
            pass
        self.readback("closed")
        if self.current and (self.current[0] == "nodeb" or self.current[1]["template"] == CHECKPOINT):
            station, g = self.current
            try:
                receipt = self.site_control(station,"close",{"run_id":g["run_id"]})
                protect(self.root/"journal"/(g["run_id"]+".site-closure"),receipt)
            except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
                try:
                    protect(self.root/"journal"/(g["run_id"]+".closure-uncertain"),{"utc":here()})
                except FileExistsError:
                    pass


    def refresh_identity_plan(self):
        candidate = obj(raw(self.root/"plan.json"))
        old = self.p
        if old == candidate:
            return
        need(all(candidate[k] == old[k] for k in old if k != "sites")
             and set(candidate["sites"]) == set(old["sites"]),
             "role or durable queue changed in identity refresh")
        for site,new in candidate["sites"].items():
            before = old["sites"][site]
            need(set(new) == set(before) and all(new[k] == before[k] for k in before if k != "lease_end")
                 and type(new["lease_end"]) is int and 0 < new["lease_end"] - here() <= 86400
                 and new["lease_end"] > before["lease_end"], "same bounded station identity epoch")
        self.p = candidate

    def monitor(self):
        long = LongControl(self, mutation_lock)
        while True:
            if STOP or os.path.lexists(self.root/"STOP"):
                self.readback("closed")
                return
            self.refresh_identity_plan()
            long.run()
            request = self.pending() if self.admission_open() else None
            if request:
                self.execute(request)
            else:
                try:
                    self.idle_readback()
                except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
                    if self.admission_open():
                        raise
                    self.readback("closed")
                time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM,term)
    signal.signal(signal.SIGINT,term)
    directory(args.root)
    fd = os.open(args.root/"supervisor.lock",os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT,0o600)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600, "supervisor lock permissions")
        fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            supervisor = Supervisor(args.root)
        except (OSError,ValueError,TypeError,KeyError):
            need(args.root == ROOT and os.geteuid() == UID,"fixed supervisor stop root")
            try:
                protect(args.root/"STOP",{"reason":"production plan validation failed","utc":here(),"generation":GEN})
            except FileExistsError:
                pass
            raise
        try:
            supervisor.monitor()
        except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as error:
            supervisor.close(str(error) if isinstance(error, Reject) else type(error).__name__)
            if not STOP:
                raise
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()

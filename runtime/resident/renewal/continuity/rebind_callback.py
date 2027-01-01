"""Reuse the four custodian-sealed callbacks, never a user-supplied executable."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import time

from admission_fence import ENTRY, NativeGate, managed_directory, managed_file
from contract import GENERATION, ROOT, SSH, SITES, STOP_FILE, put_json, read_json, require

LEASE = Path(__file__).resolve().parent / "lease-rebind"
MANIFEST = "@@PIN_LEASE_REBIND@@"
NAMES = {"mac-broker-lease.py", "nodeb-broker-lease.py", "supervisor-lease.py", "native-admission.py"}
MAC_GUEST = ["@@COLIMA_BIN@@", "--profile", "default", "ssh", "--"]
MAC_GUEST_ENV = {"HOME": "@@MAC_HOME@@", "USER": "@@ACCOUNT@@", "LOGNAME": "@@ACCOUNT@@",
                 "PATH": "@@LOCAL_BIN_DIR@@:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
BROKER_HOST = Path(__file__).with_name("broker-rebind-host.py")
PROFILES = ["@@LOCAL_TEMPLATE@@", "@@REMOTE_TEMPLATE@@"]
OPEN_GATE_SHA = "@@PIN_GATE_OPEN@@"


def callback_sources():
    managed_directory(LEASE)
    seal = managed_file(LEASE / "SHA256.json", 4096, {0o400})
    require(hashlib.sha256(seal).hexdigest() == MANIFEST, "sealed lease callback manifest")
    expected = json.loads(seal)
    require(set(expected) == NAMES, "leased callback set")
    items = {name: managed_file(LEASE / name, 16384, {0o400}) for name in NAMES}
    require(all(hashlib.sha256(data).hexdigest() == expected[name] for name, data in items.items()),
            "leased callback byte digest")
    return items


def bounded(argv, timeout, data=None, env=None):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout, check=True, env=env)
    require(len(result.stdout) <= 16384, "bounded callback receipt")
    return result.stdout


def original(sources, name, *args):
    # Pass verified bytes rather than reopening the path after validating the manifest.
    return bounded([sys.executable, "-IBS", "-c", sources[name].decode(), *map(str,args)], 45)


class Lifecycle:
    def __init__(self, production, where, proposed, authority, *, restore):
        self.production, self.where = production, where
        self.sources = callback_sources()
        self.common = proposed["common_not_after"]
        self.deadline = min(authority["not_after"], self.common - 60)
        self.business_until = authority["business_until"]
        self.restore = restore
        self.gate = NativeGate(production, self.deadline)
        self.supervisor = production.supervisor
        self.apply = self.common-600
        self.lease = self.common-60
        self.roles = authority["ep_containers"]
        self.fixed_templates()
        if self.restore:
            require(self.apply <= self.business_until and time.time() + 60 < self.apply < self.deadline,
                    "existing authorization does not cover unchanged intake policy")
        self.base = [json.dumps(self.supervisor.docker), self.gate.resident.p["submit_id"],
                     ENTRY.parent.parent, self.supervisor.root, self.gate.resident.folder, where]

    def fixed_templates(self):
        opened = managed_file(ENTRY / "gate-open.conf", 4096, {0o400, 0o444})
        closed = managed_file(ENTRY / "gate-closed.conf", 4096, {0o400, 0o444})
        require(hashlib.sha256(opened).hexdigest() == OPEN_GATE_SHA
                and opened == self.gate.entry["N"].OPEN and closed == self.gate.closed,
                "approved original fixed-template gate files")

    def guard(self):
        relevant = (ROOT / "REVOKED.json", ENTRY / "STOP", ENTRY / "revoked.json", self.supervisor.root / "STOP",
                    self.supervisor.root / "revoked.json", self.where/"CANCEL-STAGE")
        require(int(time.time()) + 50 < self.deadline and not any(os.path.lexists(path) for path in relevant),
                "existing stop remains authoritative")

    def two_cold(self, p):
        if p.supervisor.queue() or p.supervisor.pending() is not None or set(p.supervisor.p["sites"]) != set(SITES):
            return False
        sites = [p.supervisor.station(site) for site in SITES]
        return all((site["state"],site["activity"],site["admission_open"]) == ("Unclaimed","Idle",False)
                   for site in sites)

    def close_if_originally_open(self):
        self.guard()
        if not self.supervisor.admission_open() or not self.two_cold(self.production):
            return False
        raw = managed_file(ENTRY/"live-policy.json",4096,{0o400})
        live = json.loads(raw)
        require(sorted(live["profiles"]) == sorted(PROFILES) and int(time.time()) < live["not_after"],
                "approved unchanged lightweight template set")
        self.fixed_templates()
        require(managed_file(self.gate.path,4096,{0o444}) == self.gate.entry["N"].OPEN,
                "original native production gate is not open")
        put_json(self.where/"restore-intent.json", {"generation":GENERATION,"previously_open":True,
                 "at":int(time.time()),"requested_not_after":self.apply,
                 "live_policy_sha256":hashlib.sha256(raw).hexdigest(), "profiles":live["profiles"]})
        # The sealed close callback takes the original queue lock itself and checks empty again.
        original(self.sources,"native-admission.py",*self.base,"close")
        self.gate.verify()
        self.old_policy = live
        return True

    def broker(self, site):
        self.guard()
        expected = self.roles[site]
        # stdin carries only the two public code bodies, avoiding a remote shell's quoting.
        ready = ("CALLBACK = bytes.fromhex(" + repr(self.sources[site+"-broker-lease.py"].hex())
                 + ")\n").encode() + BROKER_HOST.read_bytes()
        args = ["/usr/bin/python3","-IBS","-",site,self.where.name,str(self.lease),expected]
        argv = SSH + [shlex.join(args)] if site == "nodeb" else MAC_GUEST + args
        try:
            raw = bounded(argv,55,ready,env=MAC_GUEST_ENV if site == "mac" else None)
        except (OSError, subprocess.SubprocessError) as error:
            put_json(self.where/("broker-rebind-failure-"+site+".json"),
                     {"generation":GENERATION,"batch":self.where.name,"site":site,
                      "failure":type(error).__name__,"exit":getattr(error,"returncode",None),
                      "observed_at":int(time.time())})
            raise
        receipt = json.loads(raw)
        require(receipt["generation"] == GENERATION and receipt["batch"] == self.where.name
                and receipt["site"] == site and receipt["ep_id"] == expected
                and receipt["lease_end"] == self.lease and receipt["old_pid"] != receipt["pid"],
                "broker same-batch lease and new PID")
        put_json(self.where/("broker-rebind-"+site+".json"),receipt)

    def finish(self, cut):
        self.guard()
        require((self.where/"activation.json").is_file() and (self.where/"cut-fresh-verification.json").is_file(),
                "committed routing and fresh native authorization receipts")
        require(self.gate.verify()["admission_open"] is False and self.two_cold(self.production),
                "resident queue/slots before same-batch rebind")
        for site in ("mac","nodeb"):
            self.guard()
            require(not self.supervisor.queue(), "no work while refreshing brokers")
            self.broker(site)
        self.guard()
        old = cut["supervisor_binding"]()
        label = "gui/@@MAC_OPERATOR_UID@@/" + old["label"]
        if old["pid"]:
            bounded(["/bin/launchctl","kill","SIGTERM",label],6)
            stop = time.monotonic()+8
            while cut["supervisor_binding"]()["pid"] is not None and time.monotonic()<stop:
                time.sleep(.2)
        require(cut["supervisor_binding"]()["pid"] is None, "old supervisor did not exit")
        self.guard()
        original(self.sources,"supervisor-lease.py",self.supervisor.root,self.where,
                 json.dumps(self.supervisor.docker),self.supervisor.p["cm_container_id"])
        plan = read_json(self.supervisor.root/"plan.json")
        require(set(plan["sites"])==set(SITES)
                and all(value["lease_end"]==self.lease for value in plan["sites"].values()),
                "same-batch plan lease")
        ready_at = int(time.time())
        bounded(["/bin/launchctl","kickstart",label],6)
        stop = time.monotonic()+12
        while time.monotonic()<stop:
            self.guard()
            binding = cut["supervisor_binding"]()
            live = read_json(self.supervisor.root/"active-readback.json")
            sites = live["sites"]
            fresh = (live["observed_at"] >= ready_at and binding["pid"]
                     and binding["pid"] != old["pid"] and live["phase"]=="closed"
                     and live.get("job") is None and set(sites)==set(SITES)
                     and all(s["lease_end"]==self.lease and s["route_verified"]
                             and (s["state"],s["activity"],s["admission_open"])==("Unclaimed","Idle",False)
                             for s in sites.values()))
            if fresh:
                break
            time.sleep(.4)
        else:
            raise ValueError("same-batch supervisor closed readback unavailable")
        self.guard()
        resumed = cut["Production"](self.production.order, self.production.batch,
                                    self.production.release, self.where)
        fresh = resumed.verify()
        _, routes = cut["profile_state"](self.where.name)
        require(all(item["batch"] == self.where.name
                    and all(value["service"]["state"] == "active" for value in item["roles"].values())
                    for item in routes.values()), "renewed transport roles still healthy")
        require(fresh["queue_count"] == 0
                and set(fresh["observed_idle_sites"]) == set(SITES)
                and self.gate.verify()["admission_open"] is False,
                "native intake still closed before final restoration")
        if not self.restore:
            put_json(self.where / "resident-ready-closed.json", {
                "generation": GENERATION, "batch": self.where.name, "business_admission": False,
                "broker_and_supervisor_lease": self.lease, "supervisor_pid": binding["pid"],
                "observed_at": int(time.time()), "native": fresh,
            })
            return
        require(self.apply <= self.business_until, "existing business authorization ended")
        put_json(self.where/"pre-reopen-native.json",fresh)
        self.fixed_templates()
        original(self.sources,"native-admission.py",*self.base,"open")
        new_policy = read_json(ENTRY/"live-policy.json")
        require(new_policy == {**self.old_policy,"not_after":self.apply}
                and read_json(self.supervisor.root/"OPEN.json") == {"generation":GENERATION,"not_after":self.apply}
                and managed_file(self.gate.path,4096,{0o444})==self.gate.entry["N"].OPEN,
                "restored exactly the original native and supervisor intake")
        self.guard()
        put_json(self.where/"reopen-verified.json",{"generation":GENERATION,"batch":self.where.name,
                 "broker_and_supervisor_lease":self.lease,"policy_not_after":self.apply,"supervisor_pid":binding["pid"],
                 "profiles":new_policy["profiles"],"observed_at":int(time.time())})

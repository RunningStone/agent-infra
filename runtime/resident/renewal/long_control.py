"""A2 stage within the existing resident supervisor loop and original mutation lock."""
from dataclasses import asdict
import os
import json
from pathlib import Path
import subprocess
import time

from a2_hold_policy import KEY as HOLD_KEY, verify_loaded
from coexist import GEN, LONG, SHORT, Ticket, active_long, matches, need, split_station
from joint import ADMIN, STATE, approved, call_site, decode, directory, pinned, put
from resident_handoff import launch_disposition, plan_release

A2_ATTRS = "Name Machine MyAddress DaemonStartTime AuthenticatedIdentity State Activity Cpus Memory Disk Gpus CIWorkload @@NAMESPACE_UPPER@@Generation LastHeardFrom @@NAMESPACE_UPPER@@Admission @@NAMESPACE_UPPER@@LongAdmission"


class LongControl:
    def __init__(self, supervisor, lock_factory):
        self.sup = supervisor
        self.lock = lock_factory
        self.next_poll = 0.0

    def run(self):
        if time.monotonic() < self.next_poll or not (STATE/"approved.json").exists():
            return
        self.next_poll = time.monotonic()+2
        try:
            a, scope = approved()
            path = STATE/a["run"]
            source = self.sup.schedd()
            rows = self.sup.queue()
            if not (path/"native-held.json").exists():
                self.publish_ready(a,scope,source,rows)
                return
            if (path/"collected.json").exists():
                self.settle(a, scope, path, rows)
                return
            directory(path)
            seen = decode(pinned(path/"native-held.json"))
            t = Ticket(**seen["ticket"])
            need(t.binding_hash == scope["contract_sha256"], "protected Held identity changed")
            match = [row for row in rows if row.get("globaljobid") == t.job]
            need(len(match) <= 1, "ambiguous native A2 row")
            self.process(t, path, match[0] if match else None, scope, source)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as problem:
            if not (STATE/"STOP").exists():
                put(STATE/"STOP", {"phase": "a2-only-closed", "reason": type(problem).__name__, "at": int(time.time())})
            # Do not terminate or signal a native job or the independent owner.

    def admission_open(self):
        return all(not os.path.lexists(path) for path in (STATE/"STOP", self.sup.root/"STOP",
                       self.sup.root/"ROTATION-PAUSE"))

    def station(self):
        ads = self.sup.rows("condor_status", ["-constraint", 'Machine =?= "@@REMOTE_MACHINE@@"'], A2_ATTRS)
        short, long = split_station(ads, 32768)
        now = int(time.time())
        need(all(0 <= now-slot["lastheardfrom"] < 60 for slot in (short,long)),
             "fresh native NODEB slot witnesses")
        return short, long

    def publish_ready(self, a, scope, source, rows):
        if not self.admission_open() or rows or not a["opens"] <= int(time.time()) < a["opens"]+900:
            return
        short, long = self.station()
        if (short["state"],short["activity"],short["@@NAMESPACE@@admission"]) != ("Unclaimed","Idle",False):
            return
        if (long["state"],long["activity"],long["@@NAMESPACE@@longadmission"]) != ("Unclaimed","Idle",False):
            return
        put(STATE/"ready.json", {"generation":GEN,"run":a["run"],"contract_sha256":scope["contract_sha256"],
              "observed_at":int(time.time()),"schedd":source,"nodeb":long,"cold":True}, replace=True)

    def process(self, t, path, row, scope, source):
        payload = {"scope": scope, "global_job_id": t.job}
        if row is None:
            self.collect(t, path, payload)
            return
        if row.get("numjobstarts") == 0:
            if (path/"release-intent.json").exists():
                if int(time.time()) >= t.cutoff and not (path/"start-gate-closed.json").exists():
                    self.close(path, payload)
                return
            if row["jobstatus"] != 5 or not self.admission_open():
                return
            if not t.admissible(int(time.time())):
                put(STATE/"STOP", {"reason": "same-run original start ended", "at": int(time.time())})
                return
            # Read-only host measurement stays outside the shared mutation lock; a shortfall only waits.
            physical = call_site("confirm", payload, timeout=14)
            need(physical["global_job_id"] == t.job, "host confirmation for another job")
            if physical["confirmed"] is not True:
                put(path/"waiting.json", {**physical, "until": t.cutoff, "at": int(time.time())}, replace=True)
                self.next_poll = time.monotonic()+20
                return
            self.release(t, path, payload, source)
            return
        need(row.get("numjobstarts") == 1 and row.get("jobstatus") in (2,6) and
             row.get("remotehost",row.get("lastremotehost")) == LONG
             and os.path.lexists(path/"release-intent.json"), "unexpected native A2 claim")
        if not (path/"start-gate-closed.json").exists():
            with self.lock(self.sup.root):
                self.close(path, payload)
        if not (path/"owner-rpc-intent.json").exists():
            launch_disposition(t,row,None,int(time.time()))
            claim = {"run_id": t.run, "global_job_id": t.job, "site": "nodeb", "slot": LONG,
                     "state": "Running", "starts": 1, "started_at": row["jobcurrentstartdate"]}
            put(path/"owner-rpc-intent.json", claim)
            progress = call_site("start", {**payload, "claim": claim}, timeout=31)
        else:
            progress = call_site("observe", payload, timeout=12)
        if progress["phase"] == "launch-failed":
            if not (path/"site-terminal.json").exists():
                put(path/"site-terminal.json", progress["custody"])
            if not (STATE/"STOP").exists():
                put(STATE/"STOP", {"reason": "A2 launch failed; native slot released", "at": int(time.time())})
            return
        if progress["phase"] != "starting":
            self.observe(t, row, progress, path)
            if progress["phase"] == "running":
                self.next_poll = time.monotonic()+25  # each call logs on NODEB; owner proof stays valid for 75 s
            mark = path/"writer-finished.json"
            if progress["phase"] == "finished-awaiting-custody" and mark.exists() \
                    and time.time()-decode(pinned(mark))["observed_at"] > 120:
                # The host monitor normally seals. This covers a monitor that could not be restarted.
                call_site("seal", payload, timeout=45)

    def release(self, t, path, request, schedd):
        with self.lock(self.sup.root):
            need(self.admission_open(), "named long matcher is paused")
            need(self.sup.schedd() == schedd, "resident identity changed during A2 release")
            rows = self.sup.queue()
            need(len(rows) == 1 and rows[0]["globaljobid"] == t.job, "release must see no outstanding short work")
            short, long = self.station()
            need((short["state"],short["activity"],short["@@NAMESPACE@@admission"]) == ("Unclaimed","Idle",False)
                 and long["@@NAMESPACE@@longadmission"] is False, "both NODEB matching gates must initially be closed")
            need(short["myaddress"] == long["myaddress"] and short["daemonstarttime"] == long["daemonstarttime"],
                 "same native NODEB daemon")
            ready = decode(pinned(STATE/"assembly-ready.json"))
            need(ready["locator_until"] == t.locator_until and ready["nodeb_daemon_start"] == long["daemonstarttime"]
                 and ready["nodeb_startd_address"] == long["myaddress"] and ready["fixed_routes"] == ["C","S","E"],
                 "actual stable route or native Startd unconfirmed")
            hold = subprocess.run([*self.sup.docker, "container", "exec", "--user", "0:0",
                                   "--env", "CONDOR_CONFIG=" + self.sup.p["submit_config"],
                                   self.sup.p["submit_container_id"], "/usr/bin/condor_config_val",
                                   "-schedd", "-address", schedd["address"], HOLD_KEY],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=3, check=True).stdout
            verify_loaded(hold, t.run, t.binding_hash, t.opens)
            # site.arm checks exact confirmed physical allocation, protected native export, and loaded Startd gate.
            receipt = call_site("arm", request, timeout=16)
            if not matches(receipt, {"armed": True, "global_job_id": t.job, "slot": LONG}):
                self.close(path, request)
                raise ValueError("exact local A2 matcher did not arm")
            try:
                verified = plan_release(t, self.sup.queue(), long,
                    {"global_job_id": t.job, "run_id": t.run, "contract_sha256": t.binding_hash,
                     "gate_paused": not self.admission_open(), "same_submit_daemon": True,
                     "hot_lanes_ready": True,
                     "runtime_boundary_ready": receipt["owner_boundary_sha256"] == ready["owner_boundary_sha256"]
                                               and receipt["kernel"] == ready["nodeb_kernel"] and receipt["abi"] >= 6,
                     "real_reservation": True}, int(time.time()))
                put(path/"release-intent.json", {"run_id": verified.run_id,
                    "global_job_id": verified.global_job_id, "slot": verified.slot, "at": int(time.time())})
                constraint = ("(GlobalJobId =?= " + json.dumps(t.job) + ") && (NumJobStarts =?= 0)"
                              " && (JobStatus =?= 5) && (HoldReasonCode =?= 15)")
                raw = self.sup.native("condor_release", "-constraint", constraint)
                from hashlib import sha256
                put(path/"release-rpc.json", {"sha256": sha256(raw).hexdigest(), "sent_at": int(time.time())})
            except (OSError, ValueError, subprocess.SubprocessError):
                self.close(path,request)
                raise

    def close(self, path, request):
        response = call_site("gate-close", request, timeout=14)
        need(response["closed"] is True and response["global_job_id"] == request["global_job_id"],
             "long matcher closure unconfirmed")
        if not (path/"start-gate-closed.json").exists():
            put(path/"start-gate-closed.json", response)

    def memory(self, t, path, host):
        """NODEB free memory, about every 27 s. A2 keeps running. At "low" no new short work passes joint.proof_for_short,
        and the generic short class stops its own running NODEB job. The watch raises the alerts from this file."""
        level, now, since = host.get("level", "unread"), int(time.time()), None
        if (path/"host-memory.json").exists():
            seen = decode(pinned(path/"host-memory.json"))
            since = seen["since"] if seen["level"] == level else None
        put(path/"host-memory.json", {"run_id": t.run, "global_job_id": t.job, "level": level, "since": since or now,
                                      "mem_available": host.get("mem_available"), "at": now}, replace=True)

    def settle(self, a, scope, path, rows):
        """Once, after a complete result is back: read slot2 free. joint.a2_settled then lets the generic short class resume.
        A cancelled, failed or partial Run never gets this receipt."""
        if (path/"settled.json").exists() or any(row.get("cirunid") == a["run"] for row in rows):
            return
        done = decode(pinned(path/"collected.json", 65536))
        if done.get("cancelled") or done["native"]["exitcode"] != 0 or done["custody"]["terminal"]["status"] != "complete":
            return
        try:
            _, long = self.station()
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return
        if (long["state"], long["activity"], long["@@NAMESPACE@@longadmission"]) == ("Unclaimed", "Idle", False):
            put(path/"settled.json", {"run_id": a["run"], "contract_sha256": scope["contract_sha256"], "result": "complete",
                "global_job_id": done["native"]["globaljobid"], "slot": LONG, "slot_free": True, "at": int(time.time())})

    def observe(self, t, row, progress, path):
        if progress["phase"] == "running":
            self.memory(t, path, progress.get("host") or {})
        root = progress.get("root") or {}
        if root.get("host_logs_over_margin") and not (path/"host-logs-alert.json").exists():
            # Alert only. The host monitor stops the job when the growth brings the Run to 15 GiB.
            put(path/"host-logs-alert.json", {"run_id": t.run, "global_job_id": t.job, "root": root, "at": int(time.time())})
        need(0 <= int(time.time())-progress["observed_at"] <= 12
             and active_long(t,row,progress["owner"]), "native/owner synchronization")
        owners = directory(self.sup.root/"runtime-owners")
        evidence = owners/(t.run+".json")
        if evidence.exists():
            need(decode(pinned(evidence)) == progress["owner"], "original execution owner changed")
        else:
            put(evidence, progress["owner"])
        put(self.sup.root/"a2-bound.json", {"ticket":asdict(t), "owner":progress["owner"], "job":row,
                                           "observed_at":progress["observed_at"]}, replace=True)
        if progress["phase"] in ("finished-awaiting-custody", "terminal") and not (path/"writer-finished.json").exists():
            put(path/"writer-finished.json", {"phase":progress["phase"], "run_id":t.run,
                 "global_job_id":t.job,"invocation_id":progress["owner"]["invocation_id"],
                 "observed_at":progress["observed_at"]})
        if progress["phase"] == "terminal" and not (path/"site-terminal.json").exists():
            put(path/"site-terminal.json", progress["custody"])

    def collect(self, t, path, request):
        fields = "GlobalJobId,CIRunId,JobStatus,NumJobStarts,ExitCode,ExitBySignal,LastRemoteHost,CompletionDate"
        row = self.sup.rows("condor_history", ["-constraint", "GlobalJobId =?= "+json.dumps(t.job), "-limit", "2"], fields)
        if not row:
            return
        if len(row) == 1 and row[0].get("jobstatus") == 3 and not row[0].get("numjobstarts"):
            put(path/"collected.json", {"cancelled": True, "native":row[0], "at":int(time.time())})
            return
        need(len(row) == 1 and matches(row[0], {"globaljobid":t.job, "cirunid":t.run, "jobstatus":4,
              "numjobstarts":1, "exitbysignal":False, "lastremotehost":LONG}), "same native terminal history required")
        readback = call_site("result", request, timeout=12)
        if not (path/"site-terminal.json").exists():
            # The native job may leave the queue between two polls once the monitor seals its result.
            put(path/"site-terminal.json", readback)
        need(decode(pinned(path/"site-terminal.json")) == readback
             and row[0]["exitcode"] == (0 if readback["terminal"]["status"] == "complete" else 65),
             "expected same retained result disposition")
        if not (path/"usage.json").exists():
            usage = call_site("usage", request, timeout=12)
            if "usage.json" not in usage and time.time() < row[0]["completiondate"]+180:
                return
            put(path/"usage.json", {"site": usage, "native": row[0]})
        put(path/"collected.json", {"native":row[0], "custody":readback, "at":int(time.time())})

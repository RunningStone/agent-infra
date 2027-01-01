#!/usr/bin/env python3
"""Cut a reviewed production identity batch under a fresh attended order and idle guard."""
import argparse
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import stat
import subprocess
import sys
import time

from contract import CHANGE, GENERATION, PREFIX, ROOT, SITES, SSH, STOP_FILE
from contract import control_file, open_window, put_json, read_json, require, single_operator

PRODUCTION_ROOT = Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@") / GENERATION
SUPERVISOR_ROOT = PRODUCTION_ROOT / "supervisor-retry-02"
SUPERVISOR_PATH = SUPERVISOR_ROOT / "supervisor.py"
SUPERVISOR_LABEL = "local.@@ACCOUNT@@.@@NAMESPACE@@.production-supervisor-retry-02"
LEGACY_SUPERVISOR_LABEL = "local.@@ACCOUNT@@.@@NAMESPACE@@.production-supervisor"
QUEUE_MUTATION_LOCK = PRODUCTION_ROOT / "supervisor" / "queue-mutation.lock"
FIRST_RENEWAL_EP_IDS = {
    "mac": "@@FIRST_EP_CONTAINER_MAC@@",
    "nodeb": "@@FIRST_EP_CONTAINER_NODEB@@",
}
MACHINES = {"mac": "@@LOCAL_MACHINE@@", "nodeb": "@@REMOTE_MACHINE@@"}
IDENTITIES = {"mac": "stock-ep-mac@compute.internal", "nodeb": "@@REMOTE_EP_IDENTITY@@@compute.internal"}
HEXDIGEST = re.compile(r"[a-f0-9]{64}")
MESSAGE = re.compile(r"msg_[a-f0-9]{12}")
PORTS = {"C": ("@@POOL_CM@@", 9618), "S": ("@@POOL_SUBMIT@@", 19619), "E": ("@@POOL_NODEB_EP@@", 19620)}


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def supervisor_binding():
    require(SUPERVISOR_PATH.resolve(strict=True) == SUPERVISOR_PATH, "physical supervisor program path")
    for parent in (PRODUCTION_ROOT, SUPERVISOR_ROOT):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() == int("@@MAC_OPERATOR_UID@@")
                and stat.S_IMODE(info.st_mode) == 0o700, "active supervisor directory ownership")
    info = SUPERVISOR_PATH.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid() == int("@@MAC_OPERATOR_UID@@")
            and stat.S_IMODE(info.st_mode) == 0o400, "approved active supervisor file ownership")
    data = {"root": str(SUPERVISOR_ROOT), "label": SUPERVISOR_LABEL, "sha256": sha(SUPERVISOR_PATH)}
    service = subprocess.run(["/bin/launchctl", "print", "gui/@@MAC_OPERATOR_UID@@/" + SUPERVISOR_LABEL],
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=4)
    require(service.returncode == 0, "active supervisor LaunchAgent unavailable")
    text = service.stdout.decode()
    body = text.partition("arguments = {")[2].partition("}")[0]
    expected = ["/usr/bin/python3", "-IBS", str(SUPERVISOR_PATH), str(SUPERVISOR_ROOT)]
    require([line.strip() for line in body.splitlines() if line.strip()] == expected,
            "active supervisor LaunchAgent arguments")
    pids = [line.strip().split(" = ", 1)[1] for line in text.splitlines()
            if line.strip().startswith("pid = ")]
    require(len(pids) <= 1 and all(pid.isdecimal() for pid in pids), "active supervisor PID")
    data["pid"] = int(pids[0]) if pids else None
    old = subprocess.run(["/bin/launchctl", "print", "gui/@@MAC_OPERATOR_UID@@/" + LEGACY_SUPERVISOR_LABEL],
                         stdin=subprocess.DEVNULL, capture_output=True, timeout=4)
    require(old.returncode != 0 or not any(line.strip().startswith("pid = ")
                                          for line in old.stdout.decode().splitlines()),
            "legacy supervisor is still running")
    return data


def bound_supervisor(binding):
    data = SUPERVISOR_PATH.read_bytes()
    require(sha256(data).hexdigest() == binding["sha256"], "active supervisor changed during read")
    scope = {"__name__": "@@NAMESPACE@@_attended_supervisor", "__file__": str(SUPERVISOR_PATH)}
    exec(compile(data, str(SUPERVISOR_PATH), "exec"), scope)
    require(scope["ROOT"] == SUPERVISOR_ROOT, "active supervisor code root")
    return scope


def shared_lock():
    require(QUEUE_MUTATION_LOCK.resolve(strict=True) == QUEUE_MUTATION_LOCK, "original queue lock path")
    info = QUEUE_MUTATION_LOCK.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() == int("@@MAC_OPERATOR_UID@@")
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
            "existing shared queue lock ownership")
    return {"path": str(QUEUE_MUTATION_LOCK), "device": info.st_dev, "inode": info.st_ino,
            "owner_uid": info.st_uid, "mode": "0600"}


@contextmanager
def queue_mutation_lock(proof):
    fd = os.open(QUEUE_MUTATION_LOCK, os.O_RDWR | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == proof["owner_uid"] and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600
                and (info.st_dev, info.st_ino) == (proof["device"], proof["inode"]),
                "original shared queue lock inode")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(shared_lock() == proof, "shared queue mutation lock changed")
        yield
    finally:
        os.close(fd)


def invoke(site, batch, action, request=None):
    if site == "mac":
        argv = [sys.executable, "-B", str(ROOT / "route-local.py"), site, batch, action]
    else:
        code = (ROOT / "route-local.py").read_text()
        argv = SSH + [shlex.join(["/usr/bin/python3", "-IBS", "-c", code, site, batch, action])]
    timeout = {"retire": 58, "activate-tls": 88}.get(action, 30) if site == "nodeb" else 30
    out = subprocess.run(argv, input=json.dumps(request or {}).encode(), stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, timeout=timeout)
    require(out.returncode == 0 and 0 < len(out.stdout) < 32768,
            f"host operation closed on {site} ({action})")
    return json.loads(out.stdout)


def staged(batch):
    where = ROOT / batch
    path = where / "stage-ready.json"
    ready = read_json(path)
    require(ready["generation"] == GENERATION and ready["change_ref"] == CHANGE and ready["batch"] == batch
            and ready["active"] is False and not os.path.lexists(where/"CANCEL-STAGE"),
            "protected staged identity evidence")
    expected = {"stage-release.json", "issue.json", "review.json", "tls-pair.json",
                "tls-mac-review.json", "tls-nodeb-review.json"}
    require(set(ready["artifacts"]) == expected, "staged evidence files differ")
    require(all(sha(where / name) == expected for name, expected in ready["artifacts"].items()),
            "staged evidence hash changed")
    release = read_json(where / "stage-release.json")
    review = read_json(where / "review.json")
    pair = read_json(where / "tls-pair.json")
    for artifact in (release, review, pair):
        require(artifact["generation"] == GENERATION and artifact["change_ref"] == CHANGE
                and artifact["batch"] == batch and artifact["go"] == ready["authority"], "staged evidence binding")
    require(pair["port"] == 19641 and pair["lanes"] == ["C", "S", "E"]
            and set(pair["profiles"]) == set(SITES), "transport proof scope")
    require(ready["common_not_after"] == min(
        pair["not_after"], *(review["result"]["sites"][site]["claims"]["expires_at"] for site in SITES)),
        "earliest TLS/native expiry differs")
    require(int(time.time()) + 240 < ready["common_not_after"], "staged credential nearing expiry")
    return where, release, review, pair, ready, sha(path)


def profile_state(batch):
    records = {site: invoke(site, batch, "inspect") for site in SITES}
    return {site: {role: data["roles"][role]["sha256"] for role in ("gateway", "tls")}
            for site, data in records.items()}, records


def old_deadline(ready):
    where = ROOT / ready["previous_batch"]
    filename = "production-inputs.json" if ready["previous_batch"] == "b013200" else "activation.json"
    evidence = read_json(where / filename)
    require(evidence["generation"] == GENERATION and evidence["batch"] == ready["previous_batch"], "old batch evidence")
    return evidence["common_not_after"]


def order(path, batch, staged_hash, current, common_old, supervisor_hash):
    info = control_file(path, "attended cut order")
    keys = {"generation", "change_ref", "go", "batch", "stage_sha256", "old_profiles",
            "issued_at", "not_after", "ep_containers", "direct_ingress_closed", "supervisor_sha256"}
    require(set(info) == keys and info["generation"] == GENERATION and info["change_ref"] == CHANGE
            and info["batch"] == batch and info["stage_sha256"] == staged_hash and info["old_profiles"] == current
            and info["direct_ingress_closed"] is True and info["supervisor_sha256"] == supervisor_hash
            and isinstance(info["go"], str) and MESSAGE.fullmatch(info["go"]) and info["go"] != CHANGE,
            "live attended authorization absent or mismatched")
    now = int(time.time())
    issued, end = info["issued_at"], info["not_after"]
    require(type(issued) is int and type(end) is int and now - 120 <= issued <= now < end <= issued + 240
            and end <= common_old - 45, "attended window or old deadline")
    ids = info["ep_containers"]
    require(type(ids) is dict and set(ids) == set(SITES)
            and all(isinstance(value, str) and HEXDIGEST.fullmatch(value) for value in ids.values()),
            "full exact EP container IDs")
    if batch == "b021147":
        require(ids == FIRST_RENEWAL_EP_IDS, "approved b021147 EP container identities")
    return info


class Production:
    def __init__(self, approved, batch, release, where):
        self.order = approved
        self.batch = batch
        self.release = release
        self.where = where
        self.supervisor_proof = supervisor_binding()
        if "supervisor_sha256" in approved:
            require(approved["supervisor_sha256"] == self.supervisor_proof["sha256"],
                    "active supervisor differs from attended order")
        self.code = bound_supervisor(self.supervisor_proof)
        self.supervisor = self.code["Supervisor"](SUPERVISOR_ROOT)
        self.lock_proof = shared_lock()
        self.native = runpy.run_path(str(ROOT / "production-native.py"))
        self.base = {"go": approved["go"], "cut_until": approved["not_after"]}

    def note(self, name, data):
        put_json(self.where / ("cut-" + name + ".json"), {"generation": GENERATION, "batch": self.batch,
                                                             "go": self.order["go"], "at": int(time.time()),
                                                             "result": data})

    def idle(self, need_ads):
        require(not self.supervisor.admission_open(), "supervisor admission is open")
        require(self.supervisor.pending() is None, "supervisor has an unresolved or pending grant")
        schedd = self.supervisor.schedd()
        jobs = self.supervisor.queue()
        require(jobs == [], "resident queue is not empty")
        selector = " || ".join("Machine =?= " + json.dumps(machine) for machine in MACHINES.values())
        ads = self.supervisor.rows("condor_status", ["-constraint", selector],
                                   "Name Machine @@NAMESPACE_UPPER@@Admission State Activity LastHeardFrom AuthenticatedIdentity")
        found = set()
        now = int(time.time())
        for ad in ads:
            site = next((site for site in SITES if MACHINES[site] == ad["machine"]), None)
            require(site and site not in found and ad["name"] == "slot1@" + MACHINES[site]
                    and ad["authenticatedidentity"] == IDENTITIES[site] and ad["state"] == "Unclaimed"
                    and ad["activity"] == "Idle" and ad["@@NAMESPACE@@admission"] is False,
                    "EP advertised active, ambiguous, untrusted, or open")
            if need_ads:
                require(0 <= now - ad["lastheardfrom"] <= 65, "EP ad not fresh")
            found.add(site)
        if need_ads:
            require(set(self.supervisor.p["sites"]) <= found, "approved site ad missing")
        return {"schedd": schedd, "queue_count": 0, "observed_idle_sites": sorted(found)}

    def describe(self):
        opened = self.supervisor.admission_open()
        queue = self.supervisor.queue()
        data = {"admission_open": opened, "queue_count": len(queue), "ready_for_cut": False,
                "supervisor": self.supervisor_proof,
                "shared_queue_lock": self.lock_proof}
        if not opened and not queue:
            try:
                return {**data, **self.idle(True), "ready_for_cut": True}
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                blockers = {"unsettled release intent", "supervisor has an unresolved or pending grant",
                            "EP advertised active, ambiguous, untrusted, or open", "EP ad not fresh",
                            "approved site ad missing"}
                data["pending"] = (str(error) if str(error) in blockers
                                   else "closed site/slot/queue stability unverified")
        return data

    def guard(self, need_ads=False):
        require(int(time.time()) < self.order["not_after"] and not os.path.lexists(STOP_FILE)
                and not os.path.lexists(self.where / "CANCEL-STAGE"), "attended cut halted")
        require(shared_lock() == self.lock_proof, "shared queue mutation lock changed")
        require(sha(SUPERVISOR_PATH) == self.supervisor_proof["sha256"], "active supervisor code changed")
        return self.idle(need_ads)

    def ep_mount(self, site, ident):
        command = self.native["command"]
        fmt = '{{.Id}} {{.State.Running}} {{json .Mounts}}'
        got, live, mounts = command(site, "container", "inspect", "--format", fmt,
                                    ident).stdout.decode().strip().split(" ", 2)
        wanted = self.native["TARGETS"][site]
        matches = [entry for entry in json.loads(mounts) if entry["Destination"] == "/run/@@NAMESPACE@@/managed"]
        require(got == ident and live == "true" and len(matches) == 1 and matches[0].get("RW") is False,
                "pinned EP and read-only token mount")
        entry = matches[0]
        self.native["volume_metadata"](site, wanted, "ep-" + site)
        raw = command(site, "volume", "inspect", "--format", "{{.Mountpoint}}", wanted).stdout
        source = Path(raw.decode().strip())
        require(source.is_absolute() and source.parts[-2:] == (wanted, "_data")
                and entry.get("Source") == str(source), "EP named volume backing directory")
        named = entry.get("Type") == "volume" and entry.get("Name") == wanted and entry.get("Driver") == "local"
        backed_bind = site == "mac" and entry.get("Type") == "bind"
        require(named or backed_bind, "approved EP mount type")
        return {"container_id": ident, "volume": wanted, "source": str(source), "type": entry["Type"],
                "destination": "/run/@@NAMESPACE@@/managed", "read_only": True}

    def inspection(self):
        result = self.describe()
        if self.batch == "b021147":
            result["ep_mounts"] = {site: self.ep_mount(site, ident)
                                   for site, ident in FIRST_RENEWAL_EP_IDS.items()}
        return result

    def ep_exec(self, site, *args):
        ident = self.order["ep_containers"][site]
        self.ep_mount(site, ident)
        return self.native["command"](site, "container", "exec", "--user", "64:64", ident, *args)

    def deliver(self, review):
        self.native["preflight_images"]()
        batch_volume = PREFIX + "-" + self.batch + "-native"
        self.native["volume_metadata"]("mac", batch_volume, "native-batch")
        for site in SITES:
            self.guard()
            self.ep_exec(site, "/usr/bin/true")
            self.native["volume_metadata"](site, self.native["TARGETS"][site], "ep-" + site)
            old = PREFIX + "-" + self.batch + "-retained-" + site
            self.native["new_volume"](site, old, "retained-ep-" + site)
            delivered = self.native["pipeline"](self.release, batch_volume, site, True, self.where)
            require(delivered["result"]["claims"] == review["result"]["sites"][site]["claims"],
                    "delivered token differs from approved claims")
            reader = self.native["run_helper"](site, "readback", self.release,
                (self.native["mount"](self.native["TARGETS"][site], "/target"),), self.where, site)
            require(reader["result"]["entries"] == ["session"], "EP daemon token directory differs")

    def verify(self):
        recipe = "import socket,sys; socket.create_connection((sys.argv[1],int(sys.argv[2])),3).close()"
        lanes = {}
        self.guard()
        for lane, (address, port) in PORTS.items():
            fields = ("/usr/bin/python3", "-IBS", "-c", recipe, address, str(port))
            if lane in ("C", "S"):
                self.ep_exec("nodeb", *fields)
            else:
                self.native["command"]("mac", "container", "exec", "--user", "0:0",
                                       self.supervisor.p["cm_container_id"], *fields)
            lanes[lane] = {"target": address, "port": port, "tcp_exit": 0}
        permissions = {}
        for site in SITES:
            status = {}
            for action in ("READ", "ADVERTISE_STARTD"):
                ping = self.ep_exec(site, "/usr/bin/condor_ping", "-address", "<@@POOL_CM@@:9618>",
                                    "-type", "COLLECTOR", "-table", action)
                fields = ping.stdout.decode("ascii", errors="replace").split()
                require("IDTOKENS" in fields and "ALLOW" in fields and IDENTITIES[site] in fields,
                        "new source did not freshly authorize with expected identity")
                status[action] = {"exit": ping.returncode, "sha256": sha256(ping.stdout).hexdigest()}
            permissions[site] = status
        return {"lanes": lanes, "permissions": permissions, **self.guard()}

    def cut(self, review, pair, next_end):
        self.note("idle-preflight", self.guard(True))
        for site in SITES:
            self.ep_exec(site, "/usr/bin/true")
        for site in SITES:
            self.guard()
            request = {**self.base, "expected": self.order["old_profiles"][site], "tls": pair["profiles"][site],
                       "not_after": next_end - 60}
            self.note("prepare-" + site, invoke(site, self.batch, "prepare", request))
        self.guard()
        fenced = False
        operation = "fence"
        try:
            for site in SITES:
                self.guard()
                # Treat an SSH timeout after command dispatch as a potentially committed fence.
                fenced = True
                operation = "fence-" + site
                self.note("fence-" + site, invoke(site, self.batch, "fence", self.base))
            for site in SITES:
                self.guard()
                operation = "retire-" + site
                self.note("retire-" + site, invoke(site, self.batch, "retire", self.base))
            operation = "native-delivery"
            self.deliver(review)
            for site in SITES:
                self.guard()
                operation = "commit-" + site
                self.note("commit-" + site, invoke(site, self.batch, "commit", self.base))
            for site in reversed(SITES):
                self.guard()
                operation = "release-" + site
                self.note("release-" + site, invoke(site, self.batch, "release", self.base))
                for role in ("gateway", "tls"):
                    self.guard()
                    operation = "start-" + site + "-" + role
                    self.note("start-" + site + "-" + role,
                              invoke(site, self.batch, "activate-" + role, self.base))
            for site in SITES:
                operation = "health-" + site
                self.note("health-" + site, invoke(site, self.batch, "health", self.base))
            operation = "native-verification"
            self.note("fresh-verification", self.verify())
            put_json(self.where / "native-ready.json", {"generation": GENERATION, "change_ref": CHANGE,
                     "go": self.release["go"], "batch": self.batch, "volumes": self.native["TARGETS"],
                     "result": review["result"]})
            put_json(self.where / "activation.json", {"generation": GENERATION, "change_ref": CHANGE,
                     "go": self.order["go"], "batch": self.batch, "common_not_after": next_end,
                     "transport_stop": next_end - 60, "renew_at": next_end - 1200,
                     "admission": "closed-awaiting-supervisor-readback-and-authorization",
                     "activated_at": int(time.time())})
        except BaseException:
            if fenced:
                failures = []
                recovery = {**self.base, "cut_until": max(self.base["cut_until"], int(time.time()) + 70)}
                for site in SITES:
                    try:
                        self.note("close-after-error-" + site, invoke(site, self.batch, "fence-recovery", recovery))
                    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
                        failures.append(site)
                self.note("failure", {"operation": operation, "fences_pending_confirmation": failures})
            raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("inspect", "preflight", "cut"))
    p.add_argument("batch")
    p.add_argument("--cut-order", type=Path)
    cli = p.parse_args()
    require(re.fullmatch(r"b[0-9]{6}", cli.batch), "rotation batch")
    current, state = profile_state(cli.batch)
    where = ROOT / cli.batch
    if cli.action == "inspect" or (cli.action == "preflight" and not (where / "stage-ready.json").is_file()):
        idle = Production({"go": "inspect", "not_after": 0}, cli.batch, {}, where).inspection()
        print(json.dumps({"generation": GENERATION, "batch": cli.batch,
                          "stage_ready": (where / "stage-ready.json").is_file(),
                          "profiles": current, "services": state, "idle_preflight": idle}, indent=2))
        return
    where, release, review, pair, ready, staged_hash = staged(cli.batch)
    previous_end = old_deadline(ready)
    require(all(item["batch"] == ready["previous_batch"] for item in state.values()),
            "running TLS profiles do not belong to the retiring batch")
    if cli.action == "preflight":
        idle = Production({"go": "inspect", "not_after": 0}, cli.batch, {}, where).inspection()
        print(json.dumps({"generation": GENERATION, "batch": cli.batch, "stage_sha256": staged_hash,
                          "old_profiles": current, "services": state, "idle_preflight": idle,
                          "supervisor_sha256": idle["supervisor"]["sha256"],
                          "old_common_not_after": previous_end, "new_common_not_after": ready["common_not_after"],
                          "cut_latest_end": previous_end - 45}, indent=2))
        return
    require(cli.cut_order is not None, "attended cut order required")
    approved = order(cli.cut_order, cli.batch, staged_hash, current, previous_end, supervisor_binding()["sha256"])
    production = Production(approved, cli.batch, release, where)
    with single_operator("native"), single_operator("tls"), queue_mutation_lock(production.lock_proof):
        open_window(release)
        require(shared_lock() == production.lock_proof, "shared queue mutation lock changed")
        production.note("attempt", {"stage_sha256": staged_hash, "approval": approved["go"],
                                    "retiring_services": state, "queue_lock": production.lock_proof,
                                    "supervisor": production.supervisor_proof})
        production.cut(review, pair, ready["common_not_after"])


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        sys.exit("production rotation closed; inspect protected cut receipts")

#!/usr/bin/python3 -IBS
"""Resident EP host broker for the fixed NODEB read-only publication job."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

CODE = Path(__file__).resolve().parent
sys.path.insert(0, str(CODE))
from publication_source import payload

HOME = Path("@@NODEB_HOME@@")
GEN = "@@GENERATION@@"
ROOT = HOME / "@@RESIDENT_DOTDIR@@" / GEN / "nodeb"
UID, GID = int("@@REMOTE_OPERATOR_UID@@"), int("@@REMOTE_OPERATOR_GID@@")
TEMPLATE = "@@REMOTE_TEMPLATE@@"
MARKER = b"@@REMOTE_TEMPLATE@@\n"
MACHINE = "@@REMOTE_MACHINE@@"
SLOT = "slot1@" + MACHINE
SUBJECT = "@@REMOTE_EP_IDENTITY@@@compute.internal"
IMAGE = "sha256:dcbe5a91abc1d2991d267026eb83a1ac65c7fa081d1633759cacf4818ba9e2d9"
TAG = "htcondor/execute:26.0.3-el9-amd64-51f98f8d3e78"
DOCKER = HOME / "@@REMOTE_ROOTLESS_DOCKER_REL@@"
SOCKET = "/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock"
WORKER = "@@PIN_NODEB_WORKER@@"
RESULT_LIMIT = 16384
STOP = False
ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError)
HEX = re.compile(r"[0-9a-f]{64}")
RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}")


def need(ok, label):
    if not ok:
        raise ValueError(label)


def on_term(_signum, _frame):
    global STOP
    STOP = True


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def unique(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs), "duplicate metadata fields")
    return obj


def owned_dir(path, mode=0o700):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
         and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (UID, GID, mode), "private directory")


def read(path, limit=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (UID, GID, 0o400)
             and 0 < info.st_size <= limit, "protected broker input")
        raw = stream.read(limit + 1)
    need(len(raw) == info.st_size, "broker input changed")
    return raw


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def save(path, obj):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    with os.fdopen(fd, "wb") as stream:
        stream.write(encode(obj))
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def start_ticks(proc):
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    need(fields[0] not in ("Z", "X") and fields[19].isdigit(), "process is not live")
    return fields[19]


def pid_namespace(proc):
    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
    return fields["NSpid"].split()


def bounded(argv, env, *, data=None, seconds=4, limit=65536, guard=lambda: None):
    guard()
    child = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
    out, err = bytearray(), bytearray()
    end = time.monotonic() + seconds
    try:
        with selectors.DefaultSelector() as poll:
            poll.register(child.stdout, selectors.EVENT_READ, out)
            poll.register(child.stderr, selectors.EVENT_READ, err)
            if data is not None:
                tail = memoryview(data)
                os.set_blocking(child.stdin.fileno(), False)
                poll.register(child.stdin, selectors.EVENT_WRITE)
            while poll.get_map():
                guard()
                available = end - time.monotonic()
                need(available > 0, "container command deadline")
                for entry, mask in poll.select(min(.15, available)):
                    if mask == selectors.EVENT_WRITE:
                        count = os.write(entry.fd, tail)
                        tail = tail[count:]
                        if not len(tail):
                            poll.unregister(entry.fileobj)
                            child.stdin.close()
                        continue
                    block = os.read(entry.fd, 16384)
                    if not block:
                        poll.unregister(entry.fileobj)
                        continue
                    entry.data.extend(block)
                    need(len(entry.data) <= limit, "container command output bound")
        left = end - time.monotonic()
        need(left > 0 and child.wait(timeout=left) == 0, "container command failed")
        guard()
        return bytes(out)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()


class Broker:
    def __init__(self, path, *, closing=False):
        need(sys.platform == "linux" and os.uname().machine == "x86_64" and os.getuid() == os.geteuid() == UID
             and os.getgid() == os.getegid() == GID and pwd.getpwuid(UID).pw_dir == str(HOME), "bound NODEB account")
        need(path == ROOT / "profile.json" and CODE == ROOT / "code", "protected deployment paths")
        for folder in (ROOT.parent.parent, ROOT.parent, ROOT, CODE, ROOT / "runs", ROOT / "empty-docker-config"):
            owned_dir(folder)
        owned_dir(ROOT / "ep-bridge", 0o711)
        self.config = ROOT / "empty-docker-config"
        need(not any(self.config.iterdir()), "Docker CLI config must be empty")
        self.env = {"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": str(self.config)}
        self._hot_profile_path = path
        self.profile = decode(read(path, 4096))
        self._hot_profile_sha = hashlib.sha256(read(path,4096)).hexdigest()
        p = self.profile
        need(set(p) == {"generation", "site", "ep_id", "peer_uid", "peer_gid", "lease_end"}
             and p["generation"] == GEN and p["site"] == "nodeb" and HEX.fullmatch(p["ep_id"])
             and type(p["peer_uid"]) is int and type(p["peer_gid"]) is int and p["peer_uid"] > 0
             and p["peer_uid"] != UID and p["peer_gid"] > 0
             and type(p["lease_end"]) is int and (closing or 0 < p["lease_end"] - time.time() <= 86400),
             "open NODEB profile")
        self.ep = p["ep_id"]
        self.initial_lease = time.monotonic() + p["lease_end"] - time.time()
        self.code = read(CODE / "worker.py")
        need(hashlib.sha256(self.code).hexdigest() == WORKER, "worker code digest")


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
        data = read(self._hot_profile_path,4096)
        new = decode(data)
        if new == self.profile:
            return
        static = lambda value: {k:v for k,v in value.items() if k!="lease_end"}
        now = time.time()
        end = new["lease_end"]
        digest = hashlib.sha256(data).hexdigest()
        need(static(new)==static(self.profile) and type(end) is int and 0<end-now<=86400,
             "bounded credential lifetime for the same short role")
        if end <= self.profile["lease_end"]:
            marker = decode(read(self._hot_profile_path.parent/"hot-lease-rollback.json",4096))
            need(marker["generation"] == GEN and marker["site"] == "nodeb" and marker["pid"] == os.getpid()
                 and marker["from_sha256"] == self._hot_profile_sha and marker["to_sha256"] == digest
                 and now < marker["not_after"] <= min(now + 45, end),
                 "exact retained short lease rollback")
        self.profile = new
        self._hot_profile_sha = digest
        self.initial_lease = time.monotonic()+end-now
        self._hot_lease_receipt(end,digest)

    def guard(self):
        self._hot_refresh()
        need(not STOP and not os.path.lexists(ROOT / "STOP")
             and time.time() < self.profile["lease_end"] and time.monotonic() < self.initial_lease, "NODEB admission closed")

    def docker(self, *args, **kwargs):
        info = Path(SOCKET).stat()
        need(stat.S_ISSOCK(info.st_mode) and info.st_uid == UID, "rootless Docker socket")
        return bounded([str(DOCKER), "--config", str(self.config), "--host", "unix://" + SOCKET, *args],
                       self.env, **kwargs)

    def inspect(self, cid, **kwargs):
        result = decode(self.docker("container", "inspect", cid, **kwargs))
        need(type(result) is list and len(result) == 1 and result[0]["Id"] == cid, "specific container inspect")
        return result[0]

    def engine_ready(self):
        info = decode(self.docker("info", "--format", "{{json .}}"))
        need(info["OSType"] == "linux" and str(info["CgroupVersion"]) == "2"
             and all(info.get(k) is True for k in ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit"))
             and {"name=rootless", "name=seccomp,profile=builtin"} <= set(info["SecurityOptions"]),
             "rootless Docker enforcement")
        images = decode(self.docker("image", "inspect", TAG))
        need(len(images) == 1 and images[0]["Id"] == IMAGE and images[0]["Os"] == "linux"
             and images[0]["Architecture"] == "amd64" and not images[0]["Config"].get("Volumes"), "local image lock")

    def grant(self):
        raw = read(ROOT / "grant.json", 4096)
        g = decode(raw)
        self.validate_grant(g)
        return g, hashlib.sha256(raw).hexdigest()

    def validate_grant(self, g):
        need(set(g) == {"site", "template", "run_id", "generation", "global_job_id", "cluster", "proc", "not_after"}
             and g["site"] == "nodeb" and g["template"] == TEMPLATE and g["generation"] == GEN
             and RUN.fullmatch(g["run_id"]) and type(g["cluster"]) is int and 0 < g["cluster"] <= 2147483647
             and type(g["proc"]) is int and g["proc"] == 0 and type(g["not_after"]) is int
             and time.time() < g["not_after"] <= min(self.profile["lease_end"], time.time() + 180)
             and re.fullmatch(r"submit@submit#" + str(g["cluster"]) + r"\.0#[1-9][0-9]{0,12}", g["global_job_id"]),
             "unique native grant")
    def native_proof(self, g, digest):
        return self.check_native_proof(g, digest, decode(read(ROOT / "active-readback.json", 16384)))

    def check_native_proof(self, g, digest, data):
        now = time.time()
        need(data["schema"] == "@@NAMESPACE@@.production-active/1" and data["generation"] == GEN
             and data["phase"] == "running" and data["schedd"]["name"] == "submit@submit"
             and data["grant_sha256"] == digest and type(data["observed_at"]) is int
             and -2 <= now - data["observed_at"] < 15, "fresh resident running proof")
        job, node = data["job"], data["sites"]["nodeb"]
        need(job.get("starts") in (0,1) and job == {"owner": "submituser", "user": "submituser@compute.internal", "template": TEMPLATE,
                     "run_id": g["run_id"], "cluster": g["cluster"], "proc": 0,
                     "global_job_id": g["global_job_id"], "status": 2, "starts": job["starts"], "shadow_starts": 1}
             and node["slot"] == SLOT and node["machine"] == MACHINE and node["subject"] == SUBJECT
             and node["enabled"] is True and node["route_verified"] is True
             and node["state"] == "Claimed" and node["activity"] == "Busy"
             and node["admission_run_id"] == g["run_id"] and node["admission_until"] == g["not_after"]
             and node["admission_epoch"] == g["cluster"] and now < node["lease_end"]
             and -5 <= now-node["last_heard"] <= 60, "same job and approved site proof")
        return data["observed_at"]

    def attest(self, peer, g, guard):
        ep = self.inspect(self.ep, guard=guard)
        h, conf, state = ep["HostConfig"], ep["Config"], ep["State"]
        check_mount = [m for m in ep["Mounts"] if m["Destination"] == "/run/@@NAMESPACE@@/bridge"]
        need(ep["Image"] == IMAGE and conf["Hostname"] == MACHINE and conf["User"] == "64:64"
             and state["Running"] is True and ep["RestartCount"] == 0 and h["PidMode"] == "" and not h["Privileged"]
             and h["ReadonlyRootfs"] is True and set(h["CapDrop"]) == {"ALL"} and len(check_mount) == 1
             and check_mount[0]["RW"] is False and check_mount[0]["Source"] == str(ROOT / "ep-bridge"),
             "bound NODEB execution point")
        proc, init = Path("/proc") / str(peer), Path("/proc") / str(state["Pid"])
        tick = start_ticks(proc)
        ns, ep_ns = pid_namespace(proc), pid_namespace(init)
        cgroup = (init / "cgroup").read_bytes()
        need(len(ns) == len(ep_ns) >= 2 and ns[0] == str(peer) and ep_ns[-1] == "1"
             and ns[-1].isdigit() and int(ns[-1]) > 1 and cgroup.startswith(b"0::/")
             and cgroup != b"0::/\n" and (proc / "cgroup").read_bytes() == cgroup, "peer outside approved cgroup")
        result = self.docker("container", "exec", "--user", "64:64", self.ep, "/usr/bin/python3", "-IBS",
                             "/opt/@@NAMESPACE@@/starter.py", "attest", ns[-1], tick, str(g["cluster"]),
                             g["global_job_id"], SLOT, g["run_id"], GEN, str(g["not_after"]), limit=1024, guard=guard)
        need(result == b"ok\n" and start_ticks(proc) == tick, "same live native starter attestation")

    def worker(self, cid, labels, name, **kwargs):
        obj = self.inspect(cid, **kwargs)
        c, host = obj["Config"], obj["HostConfig"]
        need(obj["Image"] == IMAGE and obj["Name"] == "/" + name
             and all(c["Labels"].get(k) == v for k,v in labels.items())
             and c["User"] == "65534:65534" and c["OpenStdin"] is True and not c.get("Volumes")
             and not obj["Mounts"] and not host["Binds"] and not host["PortBindings"] and not host.get("Devices")
             and not host.get("DeviceRequests") and host["NetworkMode"] == "none" and host["IpcMode"] == "none"
             and host["PidMode"] == "" and not host["Privileged"] and host["ReadonlyRootfs"] is True
             and host["CapDrop"] == ["ALL"] and not host["CapAdd"]
             and host["SecurityOpt"] == ["no-new-privileges=true"] and host["PidsLimit"] == 16
             and host["NanoCpus"] == 1000000000 and host["Memory"] == host["MemorySwap"] == 268435456
             and host["RestartPolicy"]["Name"] == "no" and host["LogConfig"]["Type"] == "none",
             "worker exact isolation or identity")
        return obj["State"]

    def stop_worker(self, cid, labels, name, run):
        end = time.monotonic() + 6
        confirmed = False
        try:
            if self.worker(cid, labels, name, seconds=1.5)["Running"] is True:
                try:
                    self.docker("container", "kill", "--signal", "TERM", cid, seconds=2)
                except ERRORS:
                    pass
            while time.monotonic() < end:
                record = self.worker(cid, labels, name, seconds=max(.05, min(1.5, end-time.monotonic())))
                if record["Running"] is False and record["Status"] in ("created", "exited"):
                    confirmed = True
                    break
                time.sleep(.1)
        except ERRORS:
            pass
        save(run / ("stop-readback.json" if confirmed else "rollback-uncertain.json"),
             {"container_id": cid, "stopped": confirmed, "signal": "TERM"})

    def request(self, peer):
        peer.settimeout(4)
        pid, uid, gid = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        need(pid > 1 and (uid, gid) == (self.profile["peer_uid"], self.profile["peer_gid"]), "approved Unix peer")
        raw, _, flags, _ = peer.recvmsg(len(MARKER) + 1)
        need(raw == MARKER and not flags & socket.MSG_TRUNC, "fixed template marker")
        g, digest = self.grant()
        run = ROOT / "runs" / g["run_id"]
        run.mkdir(mode=0o700)
        finish = time.monotonic() + min(60, g["not_after"] - time.time())
        with selectors.DefaultSelector() as poll:
            poll.register(peer, selectors.EVENT_READ)

            def live():
                self.guard()
                need(not poll.select(0) and time.monotonic() < finish and time.time() < g["not_after"],
                     "peer lost or deadline")

            def guard():
                live()
                self.native_proof(g, digest)

            for _ in range(115):
                live()
                try:
                    self.native_proof(g, digest)
                    break
                except (OSError, ValueError, KeyError, TypeError):
                    time.sleep(.15)
            else:
                raise ValueError("no fresh same-job Running/first Shadow")
            self.attest(pid, g, guard)
            save(run / "spent.json", {"run_id": g["run_id"], "native_job": g["global_job_id"], "grant_sha256": digest})
            stdin = payload(guard=guard)
            need(len(stdin) <= 10 * 1048576 + 50, "total input cap")
            labels = {"local.@@ACCOUNT@@.generation": GEN, "local.@@ACCOUNT@@.@@NAMESPACE@@.role": "nodeb-publication-runtime",
                      "local.@@ACCOUNT@@.@@NAMESPACE@@.run": g["run_id"], "local.@@ACCOUNT@@.retention": "protect"}
            args = [part for k, value in labels.items() for part in ("--label", f"{k}={value}")]
            name = "@@NAMESPACE@@-publication-" + g["run_id"]
            cid = self.docker("container", "create", "--pull=never", "--interactive", "--platform", "linux/amd64",
                              "--name", name, *args, "--network", "none", "--ipc", "none", "--read-only",
                              "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
                              "--pids-limit", "16", "--cpus", "1", "--memory", "256m", "--memory-swap", "256m",
                              "--restart", "no", "--log-driver", "none", "--no-healthcheck",
                              "--entrypoint", "/usr/bin/python3", TAG, "-I", "-B", "-S", "-c", self.code.decode("ascii"),
                              seconds=6, limit=1024, guard=guard).decode("ascii").strip()
            need(HEX.fullmatch(cid), "specific worker id")
            save(run / "container.json", {"container_id": cid, "native_job": g["global_job_id"]})
            try:
                need(self.worker(cid, labels, name, guard=guard)["Status"] == "created", "no repeat start")
                output = self.docker("container", "start", "--attach", "--interactive", cid,
                                     seconds=max(.05, finish-time.monotonic()), limit=RESULT_LIMIT, data=stdin, guard=guard)
                state = self.worker(cid, labels, name, guard=guard)
                need(state["Status"] == "exited" and state["ExitCode"] == 0 and not state["OOMKilled"], "worker termination")
                report = validate_output(output)
                save(run / "result.json", report)
                guard()
                need(peer.send(output) == len(output), "native result handoff")
            except ERRORS:
                self.stop_worker(cid, labels, name, run)
                raise
        if report["status"] == "incomplete":
            self.close_admission("publication input incomplete")

    def close_admission(self, reason):
        if not os.path.lexists(ROOT / "STOP"):
            try:
                save(ROOT / "STOP", {"reason": reason, "utc": int(time.time())})
            except FileExistsError:
                pass

    def serve(self):
        self.guard()
        self.engine_ready()
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
            endpoint = ROOT / "ep-bridge/request.sock"
            server.bind(str(endpoint))
            endpoint.chmod(0o666)
            server.listen(1)
            server.settimeout(.4)
            print(encode({"site": "nodeb", "generation": GEN, "socket": str(endpoint), "pid": os.getpid()}).decode(),
                  flush=True, end="")
            while not STOP and not os.path.lexists(ROOT / "STOP"):
                self.guard()
                try:
                    peer, _ = server.accept()
                except TimeoutError:
                    continue
                with peer:
                    try:
                        self.request(peer)
                    except ERRORS:
                        self.close_admission("broker request or cleanup lost proof")
                        raise


def validate_output(raw):
    need(0 < len(raw) <= RESULT_LIMIT and raw.count(b"\n") == 1 and raw.endswith(b"\n"), "bounded result record")
    result = decode(raw)
    need(set(result) == {"format", "status", "items"} and result["format"] == "@@NAMESPACE@@.publication-digests/1"
         and type(result["items"]) is list and len(result["items"]) == 10, "result format")
    reasons = {"missing_directory", "missing_file", "unsafe_path", "not_regular_file", "unsafe_owner_or_mode",
               "file_exceeds_1MiB", "changed_during_read", "read_error"}
    for index, record in enumerate(result["items"], 1):
        need(set(record) == {"name", "bytes", "sha256", "reason"}
             and record["name"] == f"publication-cfd-{index:02d}/publication.json", "fixed item inventory")
        if record["reason"] is None:
            need(type(record["bytes"]) is int and 0 <= record["bytes"] <= 1048576
                 and type(record["sha256"]) is str and HEX.fullmatch(record["sha256"]), "bounded digest")
        else:
            need(record["reason"] in reasons and record["bytes"] is None and record["sha256"] is None,
                 "bounded missing reason")
    need(result["status"] == ("incomplete" if any(x["reason"] for x in result["items"]) else "ok"), "result consistency")
    return result


if __name__ == "__main__":
    try:
        need(len(sys.argv) == 3 and sys.argv[1] == "serve", "usage: broker.py serve PROFILE")
        os.umask(0o077)
        signal.signal(signal.SIGINT, on_term)
        signal.signal(signal.SIGTERM, on_term)
        Broker(Path(sys.argv[2])).serve()
    except ERRORS as error:
        sys.exit(f"@@NAMESPACE@@ NODEB broker: {error}")

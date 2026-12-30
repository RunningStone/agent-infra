#!/usr/bin/python3 -IBS
"""Publish only one exact native grant and its running proof on the NODEB host."""
import fcntl
import os
from pathlib import Path
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from broker import Broker, ERRORS, GEN, ROOT, RUN, decode, encode, need, owned_dir, read, save

CLOSED = b"@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n@@NAMESPACE_UPPER@@RunId = UNDEFINED\n@@NAMESPACE_UPPER@@JobGlobalId = UNDEFINED\n@@NAMESPACE_UPPER@@Cluster = -1\n"
GATE = ROOT / "admission" / "99-gate.conf"


def gate_bytes(grant):
    return (
        "@@NAMESPACE_UPPER@@Admission = TRUE\n"
        f"@@NAMESPACE_UPPER@@AdmissionUntil = {grant['not_after']}\n"
        f"@@NAMESPACE_UPPER@@RunId = {encode(grant['run_id']).decode().strip()}\n"
        f"@@NAMESPACE_UPPER@@JobGlobalId = {encode(grant['global_job_id']).decode().strip()}\n"
        f"@@NAMESPACE_UPPER@@Cluster = {grant['cluster']}\n"
    ).encode()


def atomic(path, raw, mode):
    if os.path.lexists(path):
        current = path.lstat()
        need(stat.S_ISREG(current.st_mode) and current.st_nlink == 1 and current.st_uid == os.getuid()
             and stat.S_IMODE(current.st_mode) == mode, "target is not a protected regular file")
    temp = path.with_name(f".{path.name}.{os.getpid()}")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def gate():
    fd = os.open(GATE, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o444 and 0 < info.st_size < 4096, "fixed admission gate")
        return stream.read(4096)


def run(broker, action, payload):
    if action == "close":
        need(set(payload) == {"run_id"} and RUN.fullmatch(payload["run_id"]), "close descriptor")
        g = decode(read(ROOT / "grant.json", 4096))
        need(g["run_id"] == payload["run_id"] and g["generation"] == GEN, "same grant required to close")
        current = gate()
        need(current in (CLOSED, gate_bytes(g)), "gate differs from grant")
        if current != CLOSED:
            atomic(GATE, CLOSED, 0o444)
        record = decode(broker.docker("container","exec","--user","64:64",broker.ep,
                                      "/usr/bin/python3","-IBS","/opt/@@NAMESPACE@@/ep-native.py","reload",
                                      seconds=6,limit=32768))
        need(record["gate"]["@@NAMESPACE_UPPER@@Admission"] == "FALSE"
             and record["gate"]["@@NAMESPACE_UPPER@@AdmissionUntil"] == "0","native NODEB gate closure")
        return {"run_id": g["run_id"], "closed": True}
    broker.guard()
    if action == "stage":
        need(gate() == CLOSED and RUN.fullmatch(payload.get("run_id", "")), "new approval requires a closed gate")
        try:
            initial = decode(read(ROOT / "grant.json", 4096))
        except FileNotFoundError:
            initial = None
        if initial is not None:
            need(initial["run_id"] != payload["run_id"], "grant already staged")
        broker.validate_grant(payload)
        serial = int(time.time())
        save(ROOT / "grants" / (payload["run_id"] + ".json"), payload)
        atomic(ROOT / "grant.json", encode(payload), 0o400)
        g, digest = broker.grant()
        return {"run_id": g["run_id"], "sha256": digest, "observed_at": serial}
    g, digest = broker.grant()
    if action == "verify-grant":
        need(payload == {"run_id":g["run_id"],"grant_sha256":digest} and gate() == gate_bytes(g),
             "NODEB grant or local gate differs")
        return {"run_id":g["run_id"],"sha256":digest,"verified":True}
    if action == "open":
        need(payload == {"grant_sha256": digest} and gate() == CLOSED, "open approval or prior closure differs")
        save(ROOT / "grants" / (g["run_id"] + ".open"), payload)
        broker.guard()
        atomic(GATE, gate_bytes(g), 0o444)
        return {"run_id": g["run_id"], "sha256": digest, "not_after": g["not_after"]}
    need(action == "active" and gate() == gate_bytes(g), "active proof requires matching native gate")
    previous = ROOT / "active-readback.json"
    if previous.exists():
        old = decode(read(previous, 16384))
        need(type(payload["observed_at"]) is int and payload["observed_at"] >= old["observed_at"],
             "native proof moved backward")
    broker.check_native_proof(g, digest, payload)
    atomic(previous, encode(payload), 0o400)
    return {"run_id": g["run_id"], "observed_at": payload["observed_at"], "published": True}


def main():
    need(len(sys.argv) == 2 and sys.argv[1] in {"stage", "open", "active", "close", "verify-grant"}, "fixed management command")
    raw = sys.stdin.buffer.read(16385)
    need(0 < len(raw) <= 16384, "request size")
    action, payload = sys.argv[1], decode(raw)
    owned_dir(ROOT / "admission", 0o755)
    owned_dir(ROOT / "grants")
    broker = Broker(ROOT / "profile.json", closing=(action == "close"))
    fd = os.open(ROOT / "site-control.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o600, "management lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sys.stdout.buffer.write(encode(run(broker, action, payload)))
    finally:
        os.close(fd)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except ERRORS:
        sys.exit("@@NAMESPACE@@ NODEB management refused")

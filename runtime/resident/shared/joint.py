"""Shared authoritative inputs for the replacement resident entry and existing supervisor."""
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from coexist import GEN, GLOBAL, RETURN_SECONDS, RUN, SHA, Ticket, active_long, matches, need, opening
from schedd_gate import CAPACITY, Grant, compose

HERE = Path(__file__).resolve().parent
ADMIN = Path("@@MAC_HOME@@/@@RESIDENT_DOTDIR@@") / GEN / "supervisor-retry-02"
STATE = ADMIN / "a2"
# The live short-job entry: its STOP marker, policy, templates and @@CHECKPOINT_AUTHORITY@@ authority all stay here.
LEGACY = Path("@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/"
              "production-20261228/retry-02-@@CHECKPOINT_DIR@@/bundle")
APPROVAL = STATE / "approved.json"
BENCH = "@@LONG_BUSINESS_KEY@@"
MIGRATION = "@@LONG_ALLOCATION_KEY@@"
MSG = re.compile("msg_[a-f0-9]{12}")
HOST = "@@NODEB_SSH@@"
# One reused login instead of one per poll: every new login adds lines to NODEB's shared host logs.
MUX = "-oControlPath=" + str(STATE / "mux")
SSH = ("/usr/bin/ssh", "-oBatchMode=yes", "-oClearAllForwardings=yes", "-oStrictHostKeyChecking=yes",
       "-oConnectTimeout=3", MUX, "-oControlMaster=auto", "-oControlPersist=75",
       "-oServerAliveInterval=15", "-oServerAliveCountMax=3", "-T", HOST)
LOGINS = 128                    # per Run; watching stops earlier so that collecting still fits
WATCH_LOGINS = 96
SITE = "@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/a2-owner-code/site.py"


def encoded(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def decode(data):
    def unique(entries):
        result = dict(entries)
        need(len(entries) == len(result), "duplicate JSON fields")
        return result
    return json.loads(data, object_pairs_hook=unique)


def pinned(path, maximum=16384, mode=0o400):
    need(path.is_absolute() and path.resolve(strict=True) == path, "immutable path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
             and stat.S_IMODE(st.st_mode) == mode and 0 < st.st_size <= maximum, "protected receipt")
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    need(len(data) == st.st_size and os.path.samestat(st, path.lstat())
         and after.st_mtime_ns == st.st_mtime_ns and after.st_size == st.st_size, "receipt changed")
    return data


def put(path, value, replace=False):
    need(len(encoded(value)) <= 1_048_576, "bounded receipt")
    destination = path
    if replace:
        destination = path.with_name("." + path.name + "." + str(os.getpid()))
    with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "wb") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())
    if replace:
        os.replace(destination, path)
    syncdir(path.parent)


def syncdir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def directory(path):
    st = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(st.st_mode)
         and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700, "private assembly state")
    return path


def approved(run=None):
    directory(STATE)
    raw = pinned(APPROVAL)
    a = decode(raw)
    need(set(a) == {"generation", "business_key", "allocation_key", "run", "priority", "opens",
                    "locator_until", "window_until", "approval", "staging_sha256", "reservation_sha256",
                    "result_contract_sha256", "release_seal"}
         and a["generation"] == GEN and a["business_key"] == BENCH and a["allocation_key"] == MIGRATION
         and RUN.fullmatch(a["run"]) and (run is None or run == a["run"])
         and MSG.fullmatch(a["approval"]) and all(SHA.fullmatch(a[field]) for field in
            ("staging_sha256", "reservation_sha256", "result_contract_sha256", "release_seal"))
         and type(a["priority"]) is int
         and all(type(a[f]) is int for f in ("opens", "locator_until", "window_until"))
         and opening(a["run"], a["opens"]) and a["opens"] + RETURN_SECONDS <= a["locator_until"] <= a["window_until"] <= a["opens"] + 86400,
         "original one-run approval unavailable")
    window = decode(pinned(STATE / "run-window.json"))
    need(set(window) == {"generation", "run", "approval", "not_before", "not_after", "release_seal"}
         and window["generation"] == GEN and window["run"] == a["run"] and window["approval"] == a["approval"]
         and window["release_seal"] == a["release_seal"] and type(window["not_before"]) is int
         and type(window["not_after"]) is int and window["not_before"] <= a["opens"]
         and window["not_after"] == a["window_until"], "no independent named execution window")
    digest = sha256(raw).hexdigest()
    scope = {"run": a["run"], "contract_sha256": digest, "priority": a["priority"]}
    return a, scope


def ticket(a, scope, gid):
    need(GLOBAL.fullmatch(gid), "resident global id")
    return Ticket(a["run"], scope["contract_sha256"], gid, a["priority"], a["opens"],
                  a["locator_until"], a["window_until"])


def proof_for_short(site):
    """This protected input is generated by the resident supervisor's owner readback."""
    try:
        a, scope = approved()
        proof = decode(pinned(ADMIN / "a2-bound.json"))
        claimed = Ticket(**proof["ticket"])
        need(0 <= time.time() - proof["observed_at"] < 75
             and asdict(ticket(a, scope, claimed.job)) == asdict(claimed)
             and active_long(claimed, proof["job"], proof["owner"]), "long active proof stale or changed")
        if site != "mac":
            memory = decode(pinned(STATE / claimed.run / "host-memory.json"))
            need(memory["level"] in ("ok", "warn") and 0 <= time.time() - memory["at"] < 90, "NODEB memory low or unread")
        return {"a2": scope, "global_job_id": claimed.job}
    except (FileNotFoundError, ValueError, KeyError, TypeError, OSError):
        return None


def a2_settled():
    """The approved Run ended complete, its result is back, and slot2 was read free. A later approval, such as a retry,
    names another Run without this receipt, so short work waits again."""
    try:
        a, scope = approved()
        return matches(decode(pinned(STATE / a["run"] / "settled.json")),
                       {"run_id": a["run"], "contract_sha256": scope["contract_sha256"], "result": "complete", "slot_free": True})
    except (FileNotFoundError, ValueError, KeyError, TypeError, OSError):
        return False


def login(run, watching=False):
    """Count each login that would be new, and refuse beyond a fixed number per Run."""
    if subprocess.run(["/usr/bin/ssh", MUX, "-O", "check", HOST], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL, timeout=3).returncode == 0:
        return
    need(RUN.fullmatch(run), "login belongs to one A2 Run")
    fd = os.open(STATE / ("logins-" + run), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        need(os.fstat(fd).st_size < (WATCH_LOGINS if watching else LOGINS), "NODEB login limit of this Run")
        os.write(fd, b".")
    finally:
        os.close(fd)


def call_site(action, data, timeout=8):
    need(action in {"prepare", "confirm", "arm", "gate-close", "start", "observe", "result", "seal", "usage"}, "site fixed operation")
    payload = encoded(data)
    need(len(payload) <= 16384, "site request size")
    login(data["scope"]["run"], action == "observe")
    result = subprocess.run([*SSH, "/usr/bin/python3", "-IBS", SITE, action],
                            input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=timeout, check=True)
    need(0 < len(result.stdout) <= 32768, "site output size")
    return decode(result.stdout)


def gate_bytes(opened, a=None, scope=None, now=None):
    baseline = HERE / ("schedd-gate.baseline-open.conf" if opened else "schedd-gate.baseline-closed.conf")
    g = None if a is None else Grant(a["run"], scope["contract_sha256"], a["priority"],
                                    a["opens"], a["locator_until"], a["window_until"])
    return compose(baseline.read_bytes(), CAPACITY, opened, g, now=now)

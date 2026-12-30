#!/usr/bin/python3 -IBS
"""What the installer does besides putting files in place. The same program on both machines. Every order may be given again.

setup.py policy | policy-check | policy-undo | policy-absent         let the entries know the generic workflow, or take it out again
setup.py selftest | selftest-check                                   NODEB: one 20-second command through the installed workflow, no ticket
setup.py worker | worker-check | worker-undo | worker-absent         Mac: the background program"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MAC = sys.platform == "darwin"
SHORT = ROOT / ("supervisor-retry-02/eval-declared" if MAC else "nodeb-eval")
LONG = ROOT / ("supervisor-retry-02/eval-long" if MAC else "eval-long")
NAME, SIGNER, GRANT = "declared-command", "agent-infra", "workflow:declared-command"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def swap(*pairs):
    """Every new file is whole on disk before the first takes its place, so a policy and its digest differ for no longer than two renames."""
    parts = []
    for path, raw in pairs:
        part = path.with_name(".%s.%d" % (path.name, os.getpid()))
        parts.append((part, path))
        with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    for part, path in parts:
        os.replace(part, path)


def files():
    return (SHORT / "authority/policy.json", SHORT / "code/policy.sha256"), (LONG / "authority/long-policy.json", LONG / "code/long-policy.sha256")


def wanted():
    pins = json.loads((HERE / "pins.json").read_bytes())
    return ({"environment": "declared-command-1", "backend": "host-systemd", "image_id": None, "module_sha256": pins["short_module"]},
            {"launch_sha256": pins["launch_sha256"], "verify_sha256": pins["verify_sha256"], "environment_sha256": pins["catalogue"]})


def with_ours(row, entry, long):
    row = json.loads(json.dumps(row))
    row["workflows"][NAME] = entry
    row["eval_identities"] = [*(x for x in row["eval_identities"] if x != SIGNER), SIGNER]
    if long:
        row["grants"][GRANT] = "by-specification"
    return row


def without_ours(row, long):
    row = json.loads(json.dumps(row))
    row["workflows"].pop(NAME, None)
    row["eval_identities"] = [x for x in row["eval_identities"] if x != SIGNER]
    if long:
        row["grants"].pop(GRANT, None)
    return row


def encoded(row):
    return (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()


def under_way():
    """Generic jobs that were handed to a lane and have not ended. Nothing they depend on is taken away."""
    found = []
    for job in (ROOT / "jobs/runs").glob("*/job.json" if MAC else "*/lane"):
        run, state = job.parent.name, job.parent / "state.json"
        if MAC:
            now = json.loads(state.read_bytes())["state"] if state.exists() else "waiting"
            begun = any((base / "runs" / run).exists() for base in (SHORT, LONG))
            if now not in ("returned", "failed", "cancelled", "withdrawn") and (begun or now != "waiting"):
                found.append(run)
        else:
            base = (LONG if job.read_text().strip() == "long" else SHORT) / "runs" / run
            if base.exists() and any(base.iterdir()) and not (base / "terminal.json").exists():
                found.append(run)
    return found


def idle():
    busy = under_way()
    if busy:
        raise SystemExit("generic jobs are under way, wait until they have ended: " + ", ".join(sorted(busy)))


def policy(add):
    """Change only our own entries. Whatever else was added to a policy in the meantime stays."""
    if not add:
        idle()
    for number, (path, pin) in enumerate(files()):
        raw, long = path.read_bytes(), number == 1
        row, before = json.loads(raw), path.with_name(path.name + ".before-generic")
        kept = pin.read_text().strip()
        if kept != sha(raw):                        # only our own change, broken off between its two renames, is finished here
            other = [sha(encoded(with_ours(row, wanted()[number], long)))] + ([sha(before.read_bytes())] if before.exists() else [])
            if kept not in other:
                raise SystemExit("policy and digest do not belong together, nothing was changed: " + str(path))
        if add:
            plain = without_ours(row, long)
            if plain == row:
                swap((before, raw))
            fresh = with_ours(row, wanted()[number], long)
        else:
            fresh = without_ours(row, long)
        if fresh != row:
            raw = encoded(fresh)
            if not add and before.exists() and json.loads(before.read_bytes()) == fresh:
                raw = before.read_bytes()
            swap((path, raw), (pin, (sha(raw) + "\n").encode()))
        elif kept != sha(raw):
            swap((pin, (sha(raw) + "\n").encode()))


def policy_state(add):
    for number, (path, pin) in enumerate(files()):
        raw = path.read_bytes()
        row, long = json.loads(raw), number == 1
        right = with_ours(row, wanted()[number], long) if add else without_ours(row, long)
        if row != right or pin.read_text().strip() != sha(raw):
            raise SystemExit("not in the expected state: " + str(path))


def label():
    found = [path for path in (Path.home() / "Library/LaunchAgents").glob("local.*.@@NAMESPACE@@.generic-jobs.plist")]
    return found[0] if len(found) == 1 else None


def loaded():
    """Exactly this program and nothing else by a similar name."""
    names = [line.split("\t")[-1] for line in subprocess.run(["/bin/launchctl", "list"], capture_output=True, text=True, check=True).stdout.splitlines()]
    return [name for name in names if name.startswith("local.") and name.endswith(".@@NAMESPACE@@.generic-jobs")]


def worker(on):
    """Stop, and for on start again, the background program; never while it is in the middle of a step."""
    if not on:
        idle()
    (ROOT / "jobs").mkdir(mode=0o700, exist_ok=True)
    lock, end = os.open(ROOT / "jobs/worker.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), time.monotonic() + 25
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= end:
                raise SystemExit("a job is being started right now, nothing was changed") from None
            time.sleep(.5)
    user = "gui/%d" % os.getuid()
    for name in loaded():
        subprocess.run(["/bin/launchctl", "bootout", user + "/" + name], check=False)
    end = time.monotonic() + 20
    while loaded() and time.monotonic() < end:
        time.sleep(.5)
    if on:
        os.close(lock)
        subprocess.run(["/bin/launchctl", "bootstrap", user, str(label())], check=True)


def main(words):
    if len(words) != 1:
        raise SystemExit(__doc__)
    verb, os_umask = words[0], os.umask(0o077)
    if verb in ("policy", "policy-undo"):
        policy(verb == "policy")
    elif verb in ("policy-check", "policy-absent"):
        policy_state(verb == "policy-check")
    elif verb == "selftest" and not MAC:
        subprocess.run([sys.executable, "-IBS", str(HERE / "receive.py"), "selftest"], input=b"{}\n", check=True, timeout=110)
    elif verb == "selftest-check" and not MAC:
        row = json.loads((ROOT / "jobs/selftest.json").read_bytes())
        if not row["passed"] or not 0 <= time.time() - row["at"] < 3600:
            raise SystemExit("no self-test passed within the last hour")
    elif verb in ("worker", "worker-undo") and MAC:
        worker(verb == "worker")
    elif verb in ("worker-check", "worker-absent") and MAC:
        if len(loaded()) != (verb == "worker-check"):
            raise SystemExit("background program: " + (", ".join(loaded()) or "not loaded"))
    else:
        raise SystemExit(__doc__)
    print(verb, "ok")


if __name__ == "__main__":
    main(sys.argv[1:])

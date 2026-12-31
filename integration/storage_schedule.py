"""Mac launch agent: storage previews and one approved remote cleanup per UTC day."""
import argparse
import datetime as dt
import fcntl
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from .storage import (AUTO_ITEMS, AUTO_RECEIPT, AUTO_SCHEMA, BASE, ERRORS, canonical, check, digest,
                      directory, explanation, owned, preview, read_control, require, site_config,
                      utc_now, utc_ns, verify_execution)
from .contracts import read_json
from .contracts.retention import safe
from . import storage_jobs as generic

REPORTS = BASE / "reports"


def remote_command(config):
    path = config.get("remote_storage_dir", "~/.agent-infra/resident/storage")
    require(isinstance(path, str) and path.startswith(("/", "~/")) and ".." not in path.split("/")
            and "@@" not in path, "远端存储目录无效")
    folder = '"$HOME"/' + shlex.quote(path[2:]) if path.startswith("~/") else shlex.quote(path)
    return "cd " + folder + " && nice -n 20 /usr/bin/python3 -B -m integration.storage "


def local_job_evidence(request, seconds):
    result = subprocess.run(["/usr/bin/python3", "-IBS", str(BASE.parent / "jobs/code/job.py"), "storage-evidence"],
                            input=canonical(request), capture_output=True, check=True, timeout=seconds)
    return read_json(result.stdout.decode())


def over_ssh(command):
    """Serve the remote process over its SSH session, with no listener or reverse login."""
    end = time.monotonic() + 180
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        reader = generic.Frames(process.stdout)
        try:
            while True:
                reply = reader.read(end, 64 << 20)
                if not isinstance(reply, dict) or set(reply) != {generic.REQUEST}:
                    return process.wait(timeout=max(0, end - time.monotonic())), reply
                try:
                    evidence = local_job_evidence(reply[generic.REQUEST], min(generic.MAC_SECONDS, max(0, end - time.monotonic())))
                except ERRORS as exc:
                    evidence = dict(ok=False, reason="无法读取最新保留条件或取回证据：" + explanation(exc))
                generic.write_frame(process.stdin, canonical(evidence) + b"\n", end)
        finally:
            if process.poll() is None:
                process.kill()


def query(config, node, trigger=None, *, jobs=False, attempt=None):
    if node == config["node"]:
        require(trigger != "auto-clean", "本机只做预览")
        return preview(config, trigger) if trigger else check(config)
    # Only fixed verbs and triggers go over SSH.
    require(node == config.get("peer_node") and trigger in (None, "daily", "pressure", "auto-clean", "auto-result"), "未知节点或触发")
    peer = config["peer"]
    require(isinstance(peer, str) and peer and not peer.startswith("-")
            and not any(c.isspace() for c in peer) and "@@" not in peer, "远端地址未填")
    automatic = trigger in ("auto-clean", "auto-result")
    cmd = "check"
    if trigger == "auto-result":
        require(attempt and generic.ATTEMPT.fullmatch(attempt), "自动清理回执名无效")
        cmd = "auto-result " + attempt
    elif automatic:
        cmd = "auto-clean"
        if attempt is not None:
            require(generic.ATTEMPT.fullmatch(attempt), "自动清理回执名无效")
            cmd += " --attempt " + attempt
    elif trigger:
        cmd = "preview --trigger " + trigger
    if jobs:
        require(trigger in ("daily", "pressure", "auto-clean"), "通用作业证据请求不符")
        cmd += " --mac-evidence"
    command = ["/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
               "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no",
               "-o", "ClearAllForwardings=yes", peer, remote_command(config) + cmd]
    if jobs:
        code, reply = over_ssh([*command[:-2], "-T", *command[-2:]])
    else:
        result = subprocess.run(command, capture_output=True, check=not automatic, timeout=180 if trigger else 15)
        code = result.returncode
        if automatic and code not in (0, 1):
            result.check_returncode()
        reply = read_json(result.stdout.decode())
    require(code in ((0, 1) if automatic else (0,)), "远端存储命令未完成")
    if automatic:
        require(reply.get("schema") == AUTO_SCHEMA and reply.get("node") == node
                and reply.get("ok") is (code == 0), "清理回执不符")
        if attempt is not None:
            require(reply.get("receipt") in (None, AUTO_RECEIPT + attempt), "清理回执不是这次运行的")
    return reply


def persist(path, value):
    with tempfile.NamedTemporaryFile(dir=REPORTS, delete=False) as f:
        f.write(json.dumps(value, ensure_ascii=True, indent=2).encode() + b"\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def read_state(state):
    try:
        return read_control(state)
    except (FileNotFoundError, ValueError):
        return {}


def record_cleanups(cleanup):
    rows = cleanup.get("job_cleanups", [])
    require(type(rows) is list and len(rows) <= AUTO_ITEMS, "通用作业清理回件无效")
    if not rows:
        return
    folder = REPORTS / "jobs"
    folder.mkdir(mode=0o700, exist_ok=True)
    with directory(str(folder)) as fd:
        info = os.fstat(fd)
        require(owned(info) and stat.S_IMODE(info.st_mode) == 0o700, "通用作业回件目录归属未核")
        for row in rows:
            run, lane, sha = row["run"], row["lane"], row["spec_sha256"]
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}", run) and lane in ("short", "long")
                    and re.fullmatch(r"[0-9a-f]{64}", sha) and safe(row["path"])
                    and type(row["size_bytes"]) is int and row["size_bytes"] >= 0 and utc_ns(row["utc"]) > 0,
                    "通用作业清理回件的作业或逐件证据不符")
            name = run + ".json"
            try:
                previous = read_control(name, fd)
            except FileNotFoundError:
                previous = dict(lane=lane, spec_sha256=sha, files=[])
            require((previous["lane"], previous["spec_sha256"]) == (lane, sha), "通用作业回件身份变化")
            files = {one["path"]: one for one in previous["files"]}
            files.setdefault(row["path"], {key: row[key] for key in ("path", "size_bytes", "utc")})
            persist(folder / name, dict(previous, files=list(files.values())))
        os.fsync(fd)


def finish_cleanup(state, result, cleanup, latest):
    persist(REPORTS / latest, cleanup)
    result.update(cleanup=dict(cleanup, latest=latest), ok=cleanup["ok"], checked_utc=utc_now())
    if cleanup["ok"]:
        result.pop("error", None)
    else:
        result["error"] = cleanup.get("error", "远端自动清理失败")
    persist(state, result)


def run_cleanup(config, state, result, jobs=False):
    day = result["day"]
    latest = f"{config['peer_node']}-cleanup-{day}.json"
    started = utc_now()
    # Record the daily attempt before SSH. An unknown remote outcome must not be retried here.
    cleanup = dict(day=day, ok=False, started_utc=started, error="未收到远端自动清理结果")
    if jobs:
        cleanup.update(attempt=uuid.uuid4().hex, sync_pending=True)
    persist(REPORTS / latest, cleanup)
    result.update(cleanup=dict(cleanup, latest=latest), ok=False, error=cleanup["error"])
    persist(state, result)
    try:
        if jobs:
            answer = query(config, config["peer_node"], "auto-clean", jobs=True, attempt=cleanup["attempt"])
            cleanup.update(answer)
            record_cleanups(cleanup)
            cleanup["sync_pending"] = False
            if cleanup["ok"]:
                cleanup.pop("error", None)
        else:
            cleanup = dict(query(config, config["peer_node"], "auto-clean"), day=day)
    except ERRORS as exc:
        cleanup.update(ok=False, error=explanation(exc), ended_utc=utc_now())
    finish_cleanup(state, result, cleanup, latest)


def recover_cleanup(config, state, previous):
    cleanup = previous.get("cleanup", {})
    if not cleanup.get("sync_pending"):
        return
    try:
        reply = query(config, config["peer_node"], "auto-result", attempt=cleanup["attempt"])
        record_cleanups(reply)
    except ERRORS:
        return
    recovered = dict(reply, attempt=cleanup["attempt"], day=cleanup["day"], sync_pending=False)
    finish_cleanup(state, previous, recovered, cleanup["latest"])


def inspect_node(config, node, write):
    sample = query(config, node)
    verify_execution(sample, node)
    if node == config["node"]:
        require(not sample["execute_enabled"] and "auto_cleanup_approval" not in sample
                and generic.APPROVAL_KEY not in sample, "本机只做预览")
    require(sample["ok"] is True and sample["disks"], "节点检查未核")
    if not write:
        return sample
    state = REPORTS / (node + "-state.json")
    previous = read_state(state)
    if node == config.get("peer_node"):
        recover_cleanup(config, state, previous)
    day = dt.datetime.now(dt.timezone.utc).date().isoformat()
    stressed = sorted({d["device"] for d in sample["disks"] if d["pressure"]})
    new_pressure = set(stressed) - set(previous.get("stressed", []))
    cleanup = previous.get("cleanup", {})
    cleanup_due = (node == config.get("peer_node") and sample["execute_enabled"] and cleanup.get("day") != day
                   and not cleanup.get("sync_pending"))
    daily = day != previous.get("day") or cleanup_due
    if node == config.get("peer_node") and daily:
        trigger = "daily"
    else:
        trigger = "pressure" if new_pressure else "daily" if daily else None
    latest = previous.get("latest")
    if trigger:
        jobs = generic.approved(sample)
        plan = query(config, node, trigger, jobs=True) if jobs else query(config, node, trigger)
        report = plan["report"]
        verify_execution(report, node)
        require(digest(report) == plan["digest"] and report["ok"] is True
                and report["delete_allowed"] is False and report["execute_enabled"] is sample["execute_enabled"]
                and report["trigger"] == trigger, "预览回执不符")
        latest = f"{node}-{trigger}-{day}-{plan['digest'][7:]}.json"
        persist(REPORTS / latest, plan)
    result = dict(day=day, stressed=stressed, latest=latest, checked_utc=utc_now(), ok=True,
                  uncovered=sample.get("uncovered", []))
    if cleanup:
        result["cleanup"] = cleanup
        if cleanup["ok"] is not True:
            result.update(ok=False, error=cleanup.get("error", "远端自动清理失败"))
    if trigger == "daily" and cleanup_due:
        run_cleanup(config, state, result, jobs=generic.approved(sample))
    if trigger or previous.get("stressed") != stressed:
        persist(state, result)
    return result


def both(write):
    config = site_config()
    peer = config["peer_node"]
    require(peer != config["node"] and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", peer), "对端节点配置无效")
    results = {}
    for node in (config["node"], peer):
        try:
            results[node] = inspect_node(config, node, write)
        except ERRORS as exc:
            results[node] = dict(ok=False, checked_utc=utc_now(), error=explanation(exc))
            if write and node == config.get("peer_node"):
                try:
                    cleanup = read_state(REPORTS / f"{peer}-state.json").get("cleanup")
                    if cleanup:
                        results[node]["cleanup"] = cleanup
                except ERRORS:
                    pass
    if write:
        persist(REPORTS / "health.json", results)
    print(json.dumps(results))
    return 0 if all(result["ok"] for result in results.values()) else 1


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "tick"])
    parser.add_argument("--site-dir")
    args = parser.parse_args()
    if args.site_dir:
        os.environ["AGENT_INFRA_SITE_DIR"] = args.site_dir
    if args.action == "check":
        return both(False)
    REPORTS.mkdir(mode=0o700, exist_ok=True)
    require(not REPORTS.is_symlink() and REPORTS.stat().st_uid == os.getuid()
            and REPORTS.stat().st_mode & 0o077 == 0, "报告目录不安全")
    with os.fdopen(os.open(REPORTS / "schedule.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return both(True)


if __name__ == "__main__":
    sys.exit(main())

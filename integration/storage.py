"""Node-local retention/v1, signed execution and approved automatic cleanup."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .contracts import read_json, retention as rules, text
from .storage_inventory import DIRECTORY, directory, excluded, inventory, space, storage_file, utc_now

BASE = Path(__file__).resolve().parents[1]
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
DAY = 86400 * 10**9
ERRORS = (ValueError, OSError, KeyError, TypeError, OverflowError, RecursionError,
          AttributeError, subprocess.SubprocessError)
IDENTITY = ("node", "project", "job_id", "root")
SOURCE = {"src", "source", "sources", "personal", "input", "inputs", "raw",
          "original", "documents", "data", "源码", "个人", "原始输入"}
KINDS = {"temporary", "cache", "log", "intermediate", "rebuildable"}
AUTO_APPROVAL = "auto_cleanup_approval"
AUTO_POLICIES = {"disposable", "after_days"}
AUTO_ITEMS = 20
AUTO_BYTES = 10 * (1 << 30)
AUTO_SECONDS = 150
AUTO_PREVIEW_SECONDS = 75
AUTO_FINISH_SECONDS = 5
AUTO_SCHEMA = "agent-infra.storage-cleanup/1"
AUTO_RECEIPT = "auto-receipt-"


class TimeBudgetReached(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def owned(s):
    return s.st_uid == os.getuid() and not s.st_mode & 0o022


def read_control(name, parent=None, limit=16 << 20):
    """Only control documents are read. No links, FIFOs, shared or writable-by-others files."""
    with os.fdopen(os.open(name, READ, dir_fd=parent), "rb") as f:
        s = os.fstat(f.fileno())
        require(owned(s) and s.st_nlink == 1 and stat.S_ISREG(s.st_mode), "控制文件归属未核")
        data = f.read(limit + 1)
        require(len(data) <= limit and snapshot(os.fstat(f.fileno())) == snapshot(s), "控制文件过大或变化")
        return read_json(data.decode("utf-8"))


def snapshot(s):
    return dict(device=s.st_dev, inode=s.st_ino, links=s.st_nlink, uid=s.st_uid,
                mode=s.st_mode, size_bytes=s.st_size, allocated_bytes=s.st_blocks * 512,
                mtime_ns=s.st_mtime_ns, ctime_ns=s.st_ctime_ns)


def site_file():
    return storage_file(os.environ.get("AGENT_INFRA_SITE_DIR", BASE), os.environ.get("AGENT_INFRA_NODE"))


def local_node():
    return os.environ.get("AGENT_INFRA_NODE") or read_control(site_file())["node"]


def site_config():
    config = read_control(site_file())
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", config["node"]) and config["node"] == local_node(), "配置与本机不符")
    expected = config.get("expected_hostname")
    if expected is not None:
        require(expected in (socket.gethostname(), socket.gethostname().split(".")[0]), "配置与本机主机名不符")
    terms = config.get("private_exclude_terms", [])
    require(isinstance(terms, list) and all(map(text, terms)), "受保护目录名无效")
    require(type(config["execute_enabled"]) is bool, "执行开关未核")
    require(isinstance(config["roots"], list) and config["roots"], "未配置受管范围")
    roots = [os.path.expanduser(p) for p in config["roots"]]
    require(all(p.startswith("/") and rules.safe(p[1:]) and "@@" not in p for p in roots),
            "受管范围不规范")
    config["roots"] = roots
    require(all(set(gap) == {"root", "reason"} and all(map(text, gap.values())) and gap["root"] not in roots
                for gap in config.setdefault("uncovered", [])), "未覆盖目录登记不完整")
    return config


def verify_execution(config, node):
    require(config["node"] == node and type(config["execute_enabled"]) is bool, "节点或执行开关未核")
    approval = config.get(AUTO_APPROVAL)
    if approval is None:
        require(not config["execute_enabled"] and AUTO_APPROVAL not in config, "预览节点必须关闭执行")
        return
    require(isinstance(approval, dict) and set(approval) == {"item", "date", "policies"}
            and type(approval["item"]) is int and approval["item"] > 0
            and isinstance(approval["date"], str) and dt.date.fromisoformat(approval["date"]).isoformat() == approval["date"]
            and isinstance(approval["policies"], list) and len(approval["policies"]) == len(AUTO_POLICIES)
            and all(map(text, approval["policies"])) and set(approval["policies"]) == AUTO_POLICIES,
            "自动清理批准不完整")


def remaining(deadline, reserve=0):
    if deadline is None:
        return 5
    seconds = deadline - time.monotonic() - reserve
    if seconds <= 0:
        raise TimeBudgetReached
    return min(seconds, 5)


def pressure(config, sample):
    free, used = sample["available_bytes"], sample["used_bytes"]
    threshold = config.get("used_percent", 100)
    minimum = config.get("free_min_bytes", 0)
    require(type(threshold) is int and 0 < threshold <= 100
            and type(minimum) is int and minimum >= 0, "压力线无效")
    return (free < minimum or used * 100 >= (free + used) * threshold)


def check(config):
    disks = []
    for root in config["roots"]:
        with directory(root) as fd:
            sample = space(fd)
            disks.append(dict(sample, root=root, pressure=pressure(config, sample)))
    # What is left out on purpose goes into every answer and report, so nobody takes it for inspected.
    report = dict(ok=True, node=config["node"], execute_enabled=config["execute_enabled"],
                  disks=disks, uncovered=config.get("uncovered", []), observed_utc=utc_now())
    if AUTO_APPROVAL in config:
        report[AUTO_APPROVAL] = config[AUTO_APPROVAL]
    return report


def registry(config, deadline=None):
    try:
        data = read_control(BASE / "registry.json")
    except FileNotFoundError:
        return {"version": 1, "projects": {}, "jobs": []}
    require(data["version"] == 1 and isinstance(data["jobs"], list), "登记格式无效")
    roots = []
    for job in data["jobs"]:
        remaining(deadline)
        root = job["root"]
        require(job["node"] == config["node"] and all(text(job[k]) for k in IDENTITY),
                "登记身份不符")
        require(any(root.startswith(r + "/") for r in config["roots"])
                and rules.safe(root[1:]) and not any(excluded(x, config.get("private_exclude_terms", ())) for x in root.split("/")[1:]),
                "登记越界或受保护")
        require(not any(rules.covers(root, r) or rules.covers(r, root) for r in roots),
                "受管根重叠")
        roots.append(root)
    return data


def utc_ns(value):
    require(isinstance(value, str) and "T" in value and value.endswith(("Z", "+00:00")),
            "缺 UTC 时间")
    stamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    delta = stamp - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10**9 + delta.microseconds * 1000


def job_time(job, now):
    require(set(job) <= set(IDENTITY) | {"terminal_utc", "milestone_utc", "state", "in_use",
                                         "dependencies", "complete", "root_verified", "worker",
                                         "fetched", "files", "dedicated_dirs", "directories", "rule"},
            "作业附加条件未核")
    require(isinstance(job.get("dedicated_dirs", []), list), "专属目录证据不明")
    require(job["state"] in ("completed", "failed", "cancelled", "canceled", "success")
            and job.get("in_use") is False and job.get("dependencies") == [],
            "未终态、在用或有依赖")
    require(job.get("complete") is True and job.get("root_verified") is True
            and text(job.get("worker")) and job.get("fetched") is True, "归属、交付或完整性未核")
    start = utc_ns(job["terminal_utc"])
    if "milestone_utc" in job:
        start = max(start, utc_ns(job["milestone_utc"]))
    require(0 < start <= now, "终态或里程碑未到")
    return start


def scan_job(fd, deadline=None, extra=()):
    """Inventory a registered job. Incomplete traversal invalidates directory evidence."""
    files, dirs, seen = {}, {}, set()
    device = os.fstat(fd).st_dev

    def visit(parent, prefix):
        require(prefix.count("/") <= 48, "目录过深")
        with os.scandir(parent) as children:
            for entry in children:
                remaining(deadline)
                path = prefix + entry.name
                if path == "retention.json":
                    continue
                folded = rules.same(path)
                require(len(seen) < 20000 and folded not in seen, "清单过大或存在同名别名")
                seen.add(folded)
                s = entry.stat(follow_symlinks=False)
                if not owned(s) or s.st_dev != device or excluded(entry.name, extra):
                    files[path] = {"size_bytes": s.st_size, "unsafe": True}
                elif stat.S_ISDIR(s.st_mode):
                    sub = os.open(entry.name, DIRECTORY, dir_fd=parent)
                    try:
                        require(os.path.samestat(s, os.fstat(sub)), "目录已变化")
                        dirs[path] = s.st_mtime_ns
                        visit(sub, path + "/")
                    finally:
                        os.close(sub)
                elif stat.S_ISREG(s.st_mode) and s.st_nlink == 1:
                    files[path] = snapshot(s)
                else:
                    files[path] = {"size_bytes": s.st_size, "unsafe": True}
    visit(fd, "")
    return files, dirs


def layered(project, job, manifest):
    """Project and job defaults constrain, but cannot label an unregistered file."""
    defaults = [(label, rule) for label, rule in (("project", project), ("job", job.get("rule")))
                if rule is not None]
    directories = job.get("directories", [])
    require(isinstance(directories, list), "目录规则不完整")
    entries = directories + manifest["items"]
    for item in entries:
        require(set(item) <= {"path", "policy", "days"}, "存在未核附加保留条件")
    for _, rule in defaults:
        require(set(rule) <= {"policy", "days"}, "缺省规则不明")
    validation = dict(manifest, items=entries + [dict(r, path="default") for _, r in defaults])
    require(not rules.broken(validation), "无效规则")
    return defaults, directories


def effective(row, defaults, directories, manifest, job, files, dirs, evidence):
    path = row["path"]
    policy, why = rules.policy_of(manifest, path)
    matched = [i for i in manifest["items"] if rules.covers(i["path"], path)]
    parent = [i for i in directories if rules.covers(i["path"], path)]
    layers = defaults + [("directory", i) for i in parent] + [("retention.json", i) for i in matched]
    row.update(policy=policy, rules=[dict(r, source=k) for k, r in layers])
    require(policy != "protect", why if why != "按标注" else "明确保护")
    require(rules.agree([r for _, r in layers]) and all(r["policy"] != "protect" for _, r in layers),
            "上层保护或规则冲突")
    require(all(p["path"] in dirs for p in parent), "目录标注不符")
    latest = files[path]["mtime_ns"]
    for item in matched:
        name = item["path"]
        if name == path:
            continue
        require(name in dirs and name in job.get("dedicated_dirs", []) and path.startswith(name + "/"),
                "未核同策略专属目录")
        descendants = [p for p in files if p.startswith(name + "/")]
        require(all(not files[p].get("unsafe") and p in evidence for p in descendants),
                "专属目录存在未知内容")
        latest = max(latest, dirs[name], *(files[p]["mtime_ns"] for p in descendants),
                     *(t for d, t in dirs.items() if d.startswith(name + "/")))
    return latest, matched[0].get("days")


@contextmanager
def target(root_fd, path):
    """Pin each component separately. Never traverse a replaced parent or follow links."""
    require(rules.safe(path), "越界")
    fd = os.dup(root_fd)
    try:
        *parts, name = path.split("/")
        for part in parts:
            child = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
            require(owned(os.fstat(fd)), "路径归属已变")
        yield fd, name
    finally:
        os.close(fd)


def idle(path, fd, deadline=None):
    # A successful probe must see our own descriptor and no other reference.
    tool = "/usr/sbin/lsof" if platform.system() == "Darwin" else "/usr/bin/lsof"
    # Suppress lsof warnings, including the fuse.portal warning on Linux.
    result = subprocess.run([tool, "-w", "-nP", "-Fpf", "--", path], timeout=remaining(deadline), capture_output=True)
    return (result.returncode == 0 and not result.stderr
            and result.stdout.decode().splitlines() == [f"p{os.getpid()}", f"f{fd}"])


@contextmanager
def verified(root_fd, row, exclusive=False, deadline=None):
    with target(root_fd, row["path"]) as (parent, name):
        fd = os.open(name, READ, dir_fd=parent)
        try:
            if exclusive:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(snapshot(os.fstat(fd)) == row["identity"], "文件已变化")
            require(idle(os.path.join(row["root"], row["path"]), fd, deadline), "在用或无法核实占用")
            require(snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False)) == row["identity"],
                    "复核期间路径已变化")
            yield parent, name, fd
        finally:
            os.close(fd)


def protected(path, meta, extra=()):
    known = {"kind", "path", "in_use", "referenced", "dependencies", "anchored",
             "other_retention_cleared", "requires_confirmation"}
    return (not set(meta) <= known or meta.get("kind") not in KINDS or meta.get("in_use") is not False
            or meta.get("referenced") is not False or meta.get("dependencies") != []
            or meta.get("anchored") is not False or meta.get("other_retention_cleared") is not True
            or meta.get("requires_confirmation", False) is not False
            or any(part in SOURCE or excluded(part, extra) for part in path.casefold().split("/"))
            or Path(path).suffix.casefold() in {".py", ".js", ".ts", ".sh", ".go", ".rs",
                                               ".h", ".c", ".cpp", ".java", ".swift", ".tex"})


def control_digest(config, project, job, manifest):
    # The owner may switch execution on after reviewing a preview. Bind all other settings.
    policy = {k: v for k, v in config.items() if k != "execute_enabled"}
    return digest([policy, project, job, manifest])


def inspect_job(config, data, job, root, only=None, deadline=None):
    s = os.fstat(root)
    require(owned(s) and not s.st_mode & 0o077, "受管根必须是作业私有目录")
    manifest = read_control("retention.json", root)
    require(not rules.broken(manifest) and all(manifest[k] == job[k] for k in IDENTITY),
            "清单格式、根或身份未核")
    require(set(manifest) == set(IDENTITY) | {"version", "items"}, "清单附加字段未核")
    project = data.get("projects", {}).get(job["project"])
    defaults, directories = layered(project, job, manifest)
    evidence = {item["path"]: item for item in job["files"]}
    require(len(evidence) == len(job["files"]) and all(rules.safe(p) for p in evidence), "逐件证据重复或越界")
    files, dirs = scan_job(root, deadline, config.get("private_exclude_terms", ()))
    now = time.time_ns()
    scope = {k: job[k] for k in IDENTITY}
    scope.update(control_digest=control_digest(config, project, job, manifest),
                 root_device=s.st_dev, root_inode=s.st_ino)
    for path in sorted(set(files) | set(evidence)):
        remaining(deadline)
        if only is not None and path != only:
            continue
        info = files.get(path, {})
        row = dict(scope, path=path, identity=info, size_bytes=info.get("size_bytes"),
                   decision="keep", policy="protect", estimated_releasable_bytes=0)
        try:
            require(info and not info.get("unsafe"), "缺件、链接、非普通文件或归属未核")
            latest, days = effective(row, defaults, directories, manifest, job, files, dirs, evidence)
            require(not protected(path, evidence.get(path, {}), config.get("private_exclude_terms", ())), "源码、资料、输入或使用和依赖未解除")
            start = job_time(job, now)
            require(0 < latest <= now, "最后写入未核")
            reason = "可丢弃，已终态，归属、依赖和占用已核"
            if row["policy"] == "after_days":
                row["eligible_ns"] = max(start, latest) + days * DAY
                require(now >= row["eligible_ns"], "保留期未满")
                reason = f"已满 {days} 个 24 小时"
            elif row["policy"] == "on_pressure":
                require(pressure(config, space(root)), "实测未达压力线")
                reason = "目标盘实测达到压力线"
            if only is None:
                with verified(root, row, deadline=deadline):
                    pass
            row.update(decision="candidate", reason=reason, estimated_releasable_bytes=info["allocated_bytes"])
        except ERRORS as exc:
            row["reason"] = str(exc) if type(exc) is ValueError else "现场证据未核"
        yield row


def preview(config, trigger="manual", deadline=None):
    report = dict(check(config), schema="agent-infra.storage/1", trigger=trigger,
                  delete_allowed=False, items=[], issues=[])
    data = registry(config, deadline)
    for job in data["jobs"]:
        try:
            remaining(deadline)
            with directory(job["root"]) as fd:
                report["items"].extend(inspect_job(config, data, job, fd, deadline=deadline))
        except TimeBudgetReached:
            report["issues"].append(dict(root=job["root"], job_id=job["job_id"], decision="keep",
                                         reason="预览达到时间上限，未核项目保留"))
            report["truncated"] = True
            break
        except ERRORS as exc:
            report["issues"].append(dict(root=job["root"], job_id=job["job_id"], decision="keep",
                                         reason=str(exc) if type(exc) is ValueError else "清单或现场证据未核"))
    if not data["jobs"]:
        report["issues"].append({"decision": "keep", "reason": "无受信登记，仅列元数据"})
    report["items"].sort(key=lambda row: row.get("size_bytes") or 0, reverse=True)
    report["estimated_releasable_bytes"] = sum(row["estimated_releasable_bytes"] for row in report["items"])
    # A separate bounded sample is informational, never a second list of candidates.
    if deadline is None:
        report["metadata"] = inventory(config["node"], config["roots"], budget=50000, seconds=3,
                                       extra=config.get("private_exclude_terms", ()))
    return {"report": report, "digest": digest(report)}


def authorize(config, plan, approved):
    require(config["execute_enabled"] is True, "执行关闭")
    report = plan["report"]
    require(plan["digest"] == approved == digest(report), "清单摘要不符")
    require(report["schema"] == "agent-infra.storage/1" and report["node"] == config["node"]
            and report["delete_allowed"] is False, "清单类型或节点不符")
    # The independent owner signs the canonical digest including node, paths and snapshots.
    # A digest provided by the person running this command alone is never sufficient.
    keyring = BASE / "owner.allowed_signers"
    signature = BASE / (approved[7:] + ".sig")
    for path in (keyring, signature):
        s = path.lstat()
        require(stat.S_ISREG(s.st_mode) and owned(s) and s.st_nlink == 1, "审批材料不可信")
    subprocess.run(["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(keyring), "-I", "owner",
                    "-n", "agent-infra-storage", "-s", str(signature)],
                   input=(approved + "\n").encode(), check=True, capture_output=True, timeout=5)
    return [r for r in report["items"] if r["decision"] == "candidate"]


def journal(file, **event):
    file.write(canonical(dict(event, utc=utc_now())) + b"\n")
    file.flush()
    os.fsync(file.fileno())


def verify_controls(config, data, job, root, row, deadline):
    require(config == site_config() and data == registry(config, deadline), "执行开关或登记变更")
    manifest = read_control("retention.json", root)
    project = data.get("projects", {}).get(job["project"])
    require(control_digest(config, project, job, manifest) == row["control_digest"], "清单变更")


def reclaim(config, row, stage, index, log, deadline=None):
    data = registry(config, deadline)
    job = next((j for j in data["jobs"] if j["root"] == row["root"]), None)
    require(job is not None, "登记已撤回")
    with directory(job["root"]) as root:
        current = list(inspect_job(config, data, job, root, only=row["path"], deadline=deadline))
        require(current == [row], "规则、归属、文件或状态已变化")
        before = space(root)
        require(before["device"] == os.fstat(stage).st_dev, "禁止跨盘移除")
        with verified(root, row, exclusive=True, deadline=deadline) as (parent, name, fd):
            # The private staging directory is new for this exact approval. A racing
            # replacement must never be unlinked, even if it landed after the last stat.
            key = str(index)
            journal(log, event="intent", key=key, root=job["root"], path=row["path"],
                    before=before, identity=row["identity"])
            verify_controls(config, data, job, root, row, deadline)
            require(row["policy"] != "on_pressure" or pressure(config, space(root)), "压力已解除")
            require(snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False)) == row["identity"],
                    "文件已变化")
            remaining(deadline, reserve=5)
            os.rename(name, key, src_dir_fd=parent, dst_dir_fd=stage)
            if deadline is not None:
                os.fsync(stage)
                os.fsync(parent)
            moved = os.stat(key, dir_fd=stage, follow_symlinks=False)
            expected = dict(row["identity"], ctime_ns=moved.st_ctime_ns)
            require(snapshot(moved) == expected and os.path.samestat(moved, os.fstat(fd)),
                    "改名时发生竞争，已保全隔离件")
            require(idle(str(Path(log.name).parent / key), fd, deadline), "隔离后占用未核，已保全")
            if deadline is not None:
                verify_controls(config, data, job, root, row, deadline)
            require(snapshot(os.stat(key, dir_fd=stage, follow_symlinks=False)) == expected,
                    "隔离件已变化，已保全")
            before = space(root)
            require(row["policy"] != "on_pressure" or pressure(config, before), "压力已解除，已保全")
            remaining(deadline)
            os.unlink(key, dir_fd=stage)
        try:
            delta = space(root)["available_bytes"] - before["available_bytes"]
        except ERRORS:
            delta = None
        # A concurrent writer, delayed free or snapshots can obscure the physical delta.
        actual = delta if delta is not None and 0 <= delta <= row["identity"]["allocated_bytes"] else None
        return dict(result="removed", actual_bytes=actual, observed_delta_bytes=delta)


@contextmanager
def execution_lock():
    with directory(str(BASE)) as base:
        s = os.fstat(base)
        require(owned(s) and not s.st_mode & 0o077, "程序目录权限未核")
        fd = os.open("reclaim.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=base)
        try:
            s = os.fstat(fd)
            require(stat.S_ISREG(s.st_mode) and owned(s) and s.st_nlink == 1, "回收锁不可信")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield base
        finally:
            os.close(fd)


def receipt_has(stage, key):
    try:
        os.stat(key, dir_fd=stage, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def explanation(exc):
    return str(exc) if type(exc) is ValueError else type(exc).__name__


def execute(config, plan, approved):
    rows = authorize(config, plan, approved)
    path = BASE / ("receipt-" + approved[7:])
    results = []
    with execution_lock():
        path.mkdir(mode=0o700)  # atomic single use; a crash requires manual reconciliation
        with directory(str(path)) as stage, (path / "journal.jsonl").open("xb") as log:
            journal(log, event="approved", digest=approved, count=len(rows))
            for i, row in enumerate(rows):
                try:
                    outcome = reclaim(config, row, stage, i, log)
                except ERRORS as exc:
                    status = "preserved-in-receipt" if receipt_has(stage, str(i)) else "skipped"
                    outcome = dict(result=status, actual_bytes=0, reason=explanation(exc))
                result = dict(outcome, key=str(i), root=row["root"], path=row["path"])
                journal(log, event="result", **result)
                results.append(result)
    return {"digest": approved, "items": results}


def unfinished_receipt(base, deadline):
    for name in sorted(os.listdir(base)):
        remaining(deadline)
        if name.startswith(AUTO_RECEIPT):
            with directory(str(BASE / name)) as stage:
                entries = set(os.listdir(stage))
                if "receipt.json" not in entries or entries - {"preview.json", "journal.jsonl", "receipt.json"}:
                    return name
                final = os.stat("receipt.json", dir_fd=stage, follow_symlinks=False)
                if not (stat.S_ISREG(final.st_mode) and owned(final) and final.st_nlink == 1 and final.st_size):
                    return name
    return None


def save_receipt(stage, path, value):
    part = path.with_name("." + path.name)
    with part.open("xb") as stream:
        stream.write(canonical(value) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(part, path)
    os.fsync(stage)


def automatic_items(config, report, stage, log, deadline, summary):
    results = []
    attempted = bytes_attempted = 0
    for row in report["items"]:
        item = {k: row[k] for k in (*IDENTITY, "path", "size_bytes", "policy")}
        if row["decision"] != "candidate":
            item.update(result="kept", reason=row["reason"])
        elif row["policy"] not in AUTO_POLICIES:
            item.update(result="kept", reason="未批准此策略自动清理")
        elif not summary["ok"]:
            item.update(result="deferred", reason="本轮清理已停止")
        else:
            weight = max(row["size_bytes"], row["identity"]["allocated_bytes"])
            if deadline - time.monotonic() <= 10:
                item.update(result="deferred", reason="本轮时间上限")
            elif attempted >= AUTO_ITEMS:
                item.update(result="deferred", reason="本轮件数上限")
            elif bytes_attempted + weight > AUTO_BYTES:
                item.update(result="deferred", reason="本轮字节上限")
            else:
                item["key"] = str(attempted)
                try:
                    item.update(reclaim(config, row, stage, attempted, log, deadline))
                except (TimeBudgetReached, *ERRORS) as exc:
                    if receipt_has(stage, item["key"]):
                        item.update(result="preserved-in-receipt", reason=explanation(exc))
                        summary.update(ok=False, error="清理未收完，已保留隔离件")
                    elif isinstance(exc, TimeBudgetReached):
                        item.update(result="deferred", reason="本轮时间上限")
                    else:
                        item.update(result="skipped", reason=explanation(exc))
                        if not isinstance(exc, (ValueError, FileNotFoundError, BlockingIOError)):
                            summary.update(ok=False, error=explanation(exc))
                journal(log, event="result", **item)
                attempted += 1
                bytes_attempted += weight
        results.append(item)
    return results


def automatic_receipt(config, base, deadline, summary):
    blocked = unfinished_receipt(base, deadline)
    if blocked:
        summary.update(ok=False, error="有未收完的回执，停止清理，等人工核对", blocked_receipt=blocked)
        return
    remaining(deadline)
    path = BASE / (AUTO_RECEIPT + uuid.uuid4().hex)
    path.mkdir(mode=0o700)
    os.fsync(base)
    summary["receipt"] = path.name
    results, issues = [], []
    with directory(str(path)) as stage, (path / "journal.jsonl").open("xb") as log:
        os.fsync(stage)
        try:
            plan = preview(config, "auto-clean", deadline=min(deadline, time.monotonic() + AUTO_PREVIEW_SECONDS))
        except TimeBudgetReached:
            summary.update(ok=False, error="未在时限内核完预览")
        except ERRORS as exc:
            summary.update(ok=False, error=explanation(exc))
        else:
            report = plan["report"]
            issues = report["issues"]
            summary.update(preview_issues=len(issues), preview_truncated=report.get("truncated", False))
            save_receipt(stage, path / "preview.json", plan)
            journal(log, event="automatic", digest=plan["digest"], approval=config[AUTO_APPROVAL])
            results = automatic_items(config, report, stage, log, deadline - AUTO_FINISH_SECONDS, summary)
        for row in results:
            summary["counts"][row["result"]] += 1
            if row["result"] == "removed":
                actual = row["actual_bytes"]
                summary["removed_size_bytes"] += row["size_bytes"]
                summary["measured_bytes"] += actual or 0
                summary["unmeasured_items"] += int(actual is None)
        summary["ended_utc"] = utc_now()
        save_receipt(stage, path / "receipt.json", dict(summary=summary, items=results, issues=issues))


def automatic_cleanup(config):
    node = config["node"]
    expected = config.get("expected_hostname", node.lower())
    require(local_node() == node and expected in (socket.gethostname(), socket.gethostname().split(".")[0]),
            f"仅限 {node} 本机")
    verify_execution(config, node)
    require(AUTO_APPROVAL in config and "peer" not in config, "本节点没有自动清理授权")
    require(config["execute_enabled"] is True, "执行关闭")
    deadline = time.monotonic() + AUTO_SECONDS
    summary = dict(schema=AUTO_SCHEMA, node=node, ok=True, started_utc=utc_now(), receipt=None,
                   counts=dict.fromkeys(("removed", "kept", "deferred", "skipped", "preserved-in-receipt"), 0),
                   removed_size_bytes=0, measured_bytes=0, unmeasured_items=0)
    try:
        with execution_lock() as base:
            require(config == site_config(), "执行开关或配置变更")
            automatic_receipt(config, base, deadline, summary)
    except BlockingIOError:
        summary.update(ok=False, error="已有回收在运行")
    except TimeBudgetReached:
        summary.update(ok=False, error="未在时限内核完旧回执")
    except ERRORS as exc:
        summary.update(ok=False, error=explanation(exc))
    summary.setdefault("ended_utc", utc_now())
    return summary


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    commands.add_parser("preview").add_argument("--trigger", choices=["daily", "pressure", "manual", "event"],
                                                default="manual")
    commands.add_parser("auto-clean")
    run = commands.add_parser("execute")
    run.add_argument("--plan", required=True)
    run.add_argument("--digest", required=True)
    for command in (parser, *commands.choices.values()):
        command.add_argument("--site-dir", default=argparse.SUPPRESS)
    args = parser.parse_args()
    if hasattr(args, "site_dir"):
        os.environ["AGENT_INFRA_SITE_DIR"] = args.site_dir
    try:
        config = site_config()
        if args.command == "check":
            result = check(config)
        elif args.command == "preview":
            result = preview(config, args.trigger)
        elif args.command == "auto-clean":
            result = automatic_cleanup(config)
        else:
            require(config["execute_enabled"] is True, "执行关闭")
            result = execute(config, read_control(args.plan, limit=64 << 20), args.digest)
    except ERRORS as exc:
        parser.exit(2, f"保留，未获完整证据或执行中断，核对回执。{type(exc).__name__}\n")
    print(json.dumps(result, ensure_ascii=True))
    return 1 if result.get("ok") is False else 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Node-local retention/v1, signed execution and approved automatic cleanup."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import platform
import re
import socket
import stat
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .contracts import read_json, retention as rules, text
from .storage_inventory import DIRECTORY, directory, excluded, inventory, space, storage_file, utc_now
from . import storage_jobs as generic

BASE = Path(__file__).resolve().parents[1]
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
DAY = 86400 * 10**9
ERRORS = (ValueError, OSError, KeyError, TypeError, OverflowError, RecursionError,
          AttributeError, EOFError, ImportError, subprocess.SubprocessError)
IDENTITY = ("node", "project", "job_id", "root")
SOURCE = {"src", "source", "sources", "personal", "input", "inputs", "raw",
          "original", "documents", "data", "源码", "个人", "原始输入"}
KINDS = {"temporary", "cache", "log", "intermediate", "rebuildable"}
AUTO_APPROVAL = "auto_cleanup_approval"
AUTO_ITEM = int(generic.setting("@@AUTO_CLEANUP_ITEM@@", "1001"))
AUTO_DATE = generic.setting("@@AUTO_CLEANUP_DATE@@", "2026-12-30")
AUTO_POLICIES = {"disposable", "after_days"}
AUTO_ITEMS = 20
AUTO_BYTES = 10 * (1 << 30)
AUTO_SECONDS = 150
AUTO_PREVIEW_SECONDS = 75
AUTO_FINISH_SECONDS = 5
STAGE_RESERVE = 5  # Leave time for the post-move lsof probe.
AUTO_SCHEMA = "agent-infra.storage-cleanup/1"
AUTO_RECEIPT = "auto-receipt-"


class TimeBudgetReached(Exception):
    pass


class RestoreFailed(ValueError):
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
        require(not config["execute_enabled"] and AUTO_APPROVAL not in config and generic.APPROVAL_KEY not in config,
                "预览节点必须关闭执行且没有自动清理批准")
        return
    require(isinstance(approval, dict) and set(approval) == {"item", "date", "policies"}
            and type(approval["item"]) is int and approval["item"] > 0
            and isinstance(approval["date"], str) and dt.date.fromisoformat(approval["date"]).isoformat() == approval["date"]
            and isinstance(approval["policies"], list) and len(approval["policies"]) == len(AUTO_POLICIES)
            and all(map(text, approval["policies"])) and set(approval["policies"]) == AUTO_POLICIES,
            "自动清理批准不符")


def remaining(deadline, reserve=0, limit=5):
    if deadline is None:
        return limit
    seconds = deadline - time.monotonic() - reserve
    if seconds <= 0:
        raise TimeBudgetReached
    return min(seconds, limit)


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
    for approval in (AUTO_APPROVAL, generic.APPROVAL_KEY):
        if approval in config:
            report[approval] = config[approval]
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


def scan_job(fd, deadline=None, extra=(), *, local_manifest=True):
    """Inventory a registered job. Incomplete traversal invalidates directory evidence."""
    files, dirs, seen = {}, {}, set()
    device = os.fstat(fd).st_dev

    def visit(parent, prefix):
        require(prefix.count("/") <= 48, "目录过深")
        with os.scandir(parent) as children:
            for entry in children:
                remaining(deadline)
                path = prefix + entry.name
                if local_manifest and path == "retention.json":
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


def verify_digest(fd, expected, deadline=None):
    before = os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and owned(before) and before.st_nlink == 1
            and before.st_size == expected["bytes"], "产物大小、链接或归属不符")
    sha = hashlib.sha256()
    size = 0
    while True:
        remaining(deadline)
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        size += len(chunk)
        require(size <= before.st_size, "核摘要时产物变化")
        sha.update(chunk)
    require(size == before.st_size and snapshot(os.fstat(fd)) == snapshot(before)
            and sha.hexdigest() == expected["sha256"], "产物摘要不符或核对时发生变化")
    return before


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


def inspect_job(config, data, job, root, only=None, deadline=None, prepared=None):
    s = os.fstat(root)
    require(owned(s) and not s.st_mode & 0o077, "受管根必须是作业私有目录")
    manifest = prepared["manifest"] if prepared is not None else read_control("retention.json", root)
    require(not rules.broken(manifest) and all(manifest[k] == job[k] for k in IDENTITY),
            "清单格式、根或身份未核")
    require(set(manifest) == set(IDENTITY) | {"version", "items"}, "清单附加字段未核")
    project = data.get("projects", {}).get(job["project"])
    defaults, directories = layered(project, job, manifest)
    evidence = {item["path"]: item for item in job["files"]}
    require(len(evidence) == len(job["files"]) and all(rules.safe(p) for p in evidence), "逐件证据重复或越界")
    files, dirs = prepared["scanned"] if prepared is not None else scan_job(root, deadline, config.get("private_exclude_terms", ()))
    now = time.time_ns()
    scope = {k: job[k] for k in IDENTITY}
    tags = {} if prepared is None else prepared["tags"]
    scope.update(tags, control_digest=control_digest(config, project, job, manifest),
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
            if prepared is not None:
                require(not generic.RECORDS.intersection(path.casefold().split("/")), "运行记录受保护")
                require(path in evidence, "没有列在提交件 outputs")
            latest, days = effective(row, defaults, directories, manifest, job, files, dirs, evidence)
            if prepared is not None:
                require(row["policy"] in AUTO_POLICIES, "通用作业未批准此保留策略")
                require(path not in prepared["kept"], prepared["kept"].get(path))
                if path in prepared["returned"]:
                    row["delivered"] = prepared["returned"][path]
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
                with verified(root, row, deadline=deadline) as (_, _, fd):
                    if "delivered" in row:
                        verify_digest(fd, row["delivered"], deadline)
            row.update(decision="candidate", reason=reason, estimated_releasable_bytes=info["allocated_bytes"])
        except ERRORS as exc:
            row["reason"] = str(exc) if type(exc) is ValueError else "现场证据未核"
        yield row


def overlaps_generic(path, jobs):
    return any(rules.covers(str(root), path) or rules.covers(path, str(root))
               for roots in jobs.scopes.values() for root in roots)


def generic_installed(config):
    # The shared long spool is reserved for per-output evidence once these jobs are installed.
    return config["node"] == generic.REMOTE and (generic.approved(config) or os.path.lexists(BASE.parent / "jobs/runs"))


def ask_mac(mac, request, deadline):
    require(mac is not None, "无法从 Mac 当场读取最新保留条件，整张单保留")
    try:
        answer = mac(request, deadline)
        require(type(answer) is dict and "ok" in answer, "Mac 保留证据格式不符")
    except ERRORS as exc:
        raise ValueError("无法从 Mac 当场读取最新保留条件，整张单保留") from exc
    require(answer["ok"] is True, "Mac " + str(answer.get("reason", "保留条件或交付未核")))
    return answer


def prepare_generic(config, jobs, run, lane, registration, mac, deadline, paths, *, permit=False):
    spec = registration["spec"]
    tags = dict(lane=lane, spec_sha256=registration["spec_sha256"], job=registration["job"],
                terminal_sha256=registration["terminal_sha256"], returned_sha256=registration["returned_sha256"])
    declared = {row["path"]: row for row in spec["outputs"]}
    listed = {row["path"]: row for row in registration["files"]}
    require(len(listed) == len(registration["files"]) and listed.keys() <= declared.keys(),
            "远端产物清单有重复或未申报的路径")
    root = jobs.root(run, lane)
    require(lane == "short" or any(root.startswith(parent + "/") for parent in config["roots"]),
            "长票产物不在已配置的受管根内")
    entries = {path for path in declared.keys() & paths if not generic.RECORDS.intersection(path.casefold().split("/"))}
    wanted = sorted(path for path in entries if declared[path]["return"] and path in listed)
    if entries:
        reply = ask_mac(mac, dict(run=run, lane=lane, spec_sha256=tags["spec_sha256"], job=tags["job"],
                                 paths=wanted, permit=permit), deadline)
    else:
        reply = dict(retention=dict(policy="protect"), verified={}, kept={})
    rule = jobs.receive.S.retention(reply["retention"])
    require(rule.get("starts_at") != "business-accepted", "没有可核对的业务验收时刻，保留")
    scope = dict(node=config["node"], project=generic.APPROVAL["workflow"], job_id=run, root=root)
    manifest = dict(scope, version=1, items=[dict(path=name, **{k: rule[k] for k in ("policy", "days") if k in rule})
                                            for name in declared])
    job = dict(scope, terminal_utc=registration["terminal_utc"], state="completed", in_use=False, dependencies=[],
               complete=True, root_verified=True, worker=generic.APPROVAL["workflow"], fetched=True,
               files=[dict(path=name, kind="rebuildable", in_use=False, referenced=False, anchored=False,
                           dependencies=[], other_retention_cleared=True) for name in declared])
    kept, returned = {}, {}
    verified_files, rejected = reply["verified"], reply["kept"]
    for name in entries:
        if not declared[name]["return"]:
            continue
        previous = listed.get(name)
        if not previous:
            kept[name] = "没有该产物的已核取回证据"
        elif name not in verified_files:
            kept[name] = rejected.get(name, "Mac 没有该产物的已核取回证据")
        else:
            proof = verified_files[name]
            if previous == {**proof, "path": name, "return": True}:
                returned[name] = proof
            else:
                kept[name] = "远端与 Mac 的产物摘要或大小不符"
    prepared = dict(manifest=manifest, tags=dict(generic=tags), kept=kept, returned=returned,
                    lease=reply.get("lease"), guard_seconds=reply.get("guard_seconds"))
    return job, prepared


def inspect_generic(config, jobs, run, lane, mac, root_fd, registration, deadline):
    scanned = scan_job(root_fd, deadline, config.get("private_exclude_terms", ()), local_manifest=False)
    paths = {p for p, info in scanned[0].items() if not info.get("unsafe")}
    job, prepared = prepare_generic(config, jobs, run, lane, registration, mac, deadline, paths)
    prepared["scanned"] = scanned
    rows = list(inspect_job(config, {}, job, root_fd, deadline=deadline, prepared=prepared))
    if any(row["decision"] == "candidate" for row in rows):
        job_idle(jobs, run, lane, deadline)
    return rows


def job_idle(jobs, run, lane, deadline):
    remaining(deadline, reserve=17)  # The existing site lock and two Docker probes allow 5 + 6 + 6 seconds.
    jobs.idle(run, lane)


def preview_generic(config, jobs, report, mac, deadline):
    seen = set()
    for lane, scopes in jobs.scopes.items():
        for scope in scopes:
            try:
                with directory(str(scope)) as fd, os.scandir(fd) as children:
                    for entry in children:
                        remaining(deadline)
                        run = entry.name
                        if (lane, run) in seen or not jobs.receive.S.text(run, jobs.receive.S.RUN):
                            continue
                        require(len(seen) < 20000, "通用作业清单达到件数上限，未核项目保留")
                        seen.add((lane, run))
                        try:
                            registration = jobs.registration(run, lane)
                            with directory(jobs.root(run, lane)) as root:
                                report["items"].extend(inspect_generic(config, jobs, run, lane, mac, root,
                                                                       registration, deadline))
                        except ERRORS as exc:
                            report["issues"].append(dict(job_id=run, lane=lane, decision="keep",
                                                         reason=str(exc) if isinstance(exc, ValueError)
                                                         else "通用作业的提交、终态或产物证据未核"))
            except ERRORS as exc:
                report["issues"].append(dict(root=str(scope), lane=lane, decision="keep", reason=explanation(exc)))


def preview(config, trigger="manual", deadline=None, mac=None):
    report = dict(check(config), schema="agent-infra.storage/1", trigger=trigger,
                  delete_allowed=False, items=[], issues=[])
    expanded = generic.approved(config)
    try:
        data = registry(config, deadline)
    except ERRORS as exc:
        if not expanded:
            raise
        data = {"jobs": []}
        report["issues"].append(dict(decision="keep", reason="原有作业登记读不出：" + explanation(exc)))
    jobs = None
    reserve = expanded or bool(data["jobs"]) and generic_installed(config)
    if reserve:
        try:
            jobs = generic.RemoteJobs(BASE.parent)
        except ERRORS as exc:
            report["issues"].append(dict(decision="keep", reason="无法核对通用作业的受管目录：" + explanation(exc)))
    for job in data["jobs"]:
        try:
            remaining(deadline)
            require(not reserve or jobs is not None and not overlaps_generic(job["root"], jobs),
                    "与通用作业范围重叠或未核，旧登记保留")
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
        report["issues"].append({"decision": "keep", "reason": "没有原有作业的受信登记" if expanded else "无受信登记，仅列元数据"})
    if config["node"] == generic.REMOTE:
        if not expanded:
            report["issues"].append(dict(decision="keep", reason="通用作业批准缺失或不符，通用作业保留"))
        elif jobs is not None and not report.get("truncated"):
            try:
                preview_generic(config, jobs, report, mac, deadline or time.monotonic() + AUTO_PREVIEW_SECONDS)
            except TimeBudgetReached:
                report["issues"].append(dict(decision="keep", reason="通用作业预览达到时间上限，未核项目保留"))
                report["truncated"] = True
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


def permit_generic(config, jobs, row, root, fd, mac, deadline):
    require(config == site_config() and generic.approved(config), "执行开关或通用作业批准已变更")
    run, lane, path = row["job_id"], row["generic"]["lane"], row["path"]
    scanned = scan_job(root, deadline, config.get("private_exclude_terms", ()), local_manifest=False)
    if "delivered" in row:
        verify_digest(fd, row["delivered"], deadline)
    registration = jobs.registration(run, lane)
    job_idle(jobs, run, lane, deadline)
    remaining(deadline, reserve=generic.MAC_SECONDS + STAGE_RESERVE)
    started = generic.lease_clock()
    job, prepared = prepare_generic(config, jobs, run, lane, registration, mac, deadline, {path}, permit=True)
    prepared["scanned"] = scanned
    current, = inspect_job(config, {}, job, root, only=path, deadline=deadline, prepared=prepared)
    require(current["decision"] == "candidate", current["reason"])
    require(current == row, "Mac 保留条件、产物摘要或现场证据已变更")
    require(prepared["lease"] is True and type(prepared["guard_seconds"]) is int
            and prepared["guard_seconds"] > generic.PERMIT_SECONDS, "Mac 清理许可或护栏未核")
    return started + generic.PERMIT_SECONDS


def verify_original_parent(root, row, parent):
    with directory(row["root"]) as current_root, target(current_root, row["path"]) as (current_parent, _):
        require(os.path.samestat(os.fstat(root), os.fstat(current_root))
                and os.path.samestat(os.fstat(parent), os.fstat(current_parent)), "原处目录已变")


def restore_staged(root, row, stage, key, parent, name, fd, expected):
    """Put back only the unchanged isolated inode, without replacing a new name."""
    require(expected is not None and snapshot(os.fstat(fd)) == expected
            and snapshot(os.stat(key, dir_fd=stage, follow_symlinks=False)) == expected, "隔离件身份或内容已变")
    verify_original_parent(root, row, parent)
    try:
        os.link(key, name, src_dir_fd=stage, dst_dir_fd=parent, follow_symlinks=False)
    except FileExistsError as exc:
        raise ValueError("原处已有同名文件") from exc
    saved = os.stat(name, dir_fd=parent, follow_symlinks=False)
    linked = dict(expected, ctime_ns=saved.st_ctime_ns, links=2)
    require(snapshot(saved) == snapshot(os.fstat(fd)) == linked, "放回时文件已变")
    os.fsync(parent)
    verify_original_parent(root, row, parent)
    require(snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False))
            == snapshot(os.stat(key, dir_fd=stage, follow_symlinks=False)) == linked, "放回时路径已变")
    os.unlink(key, dir_fd=stage)
    os.fsync(stage)


def reclaim(config, row, stage, index, log, deadline=None, mac=None):
    jobs = generic.RemoteJobs(BASE.parent) if generic_installed(config) else None
    is_generic = "generic" in row
    if is_generic:
        require(jobs is not None and generic.approved(config) and mac is not None and deadline is not None,
                "通用作业或 Mac 最新证据未核")
        run, lane = row["job_id"], row["generic"]["lane"]
        require(row["root"] == jobs.root(run, lane), "通用作业产物根已变更")
    else:
        data = registry(config, deadline)
        job = next((j for j in data["jobs"] if j["root"] == row["root"]), None)
        require(job is not None, "登记已撤回")
        require(jobs is None or not overlaps_generic(row["root"], jobs), "与通用作业范围重叠，旧登记保留")
    with directory(row["root"]) as root:
        if not is_generic:
            current = list(inspect_job(config, data, job, root, only=row["path"], deadline=deadline))
            require(current == [row], "规则、归属、文件或状态已变化")
        before = space(root)
        require(before["device"] == os.fstat(stage).st_dev, "禁止跨盘移除")
        with verified(root, row, exclusive=True, deadline=deadline) as (parent, name, fd):
            permit = permit_generic(config, jobs, row, root, fd, mac, deadline) if is_generic else None
            if is_generic:
                before = space(root)
            # The private staging directory is new for this exact approval. A racing
            # replacement must never be unlinked, even if it landed after the last stat.
            key = str(index)
            journal(log, event="intent", key=key, root=row["root"], path=row["path"],
                    before=before, identity=row["identity"])
            if is_generic:
                require(config == site_config(), "执行开关或通用作业批准已变更")
            else:
                verify_controls(config, data, job, root, row, deadline)
            require(row["policy"] != "on_pressure" or pressure(config, space(root)), "压力已解除")
            require(snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False)) == row["identity"],
                    "文件已变化")
            remaining(deadline, reserve=STAGE_RESERVE)
            if is_generic:
                require(generic.lease_clock() + STAGE_RESERVE < permit, "Mac 清理许可剩余时间不足")
            os.rename(name, key, src_dir_fd=parent, dst_dir_fd=stage)
            expected = None
            try:
                moved = os.stat(key, dir_fd=stage, follow_symlinks=False)
                expected = dict(row["identity"], ctime_ns=moved.st_ctime_ns)
                require(snapshot(moved) == expected and os.path.samestat(moved, os.fstat(fd)), "改名时发生竞争")
                if deadline is not None:
                    os.fsync(stage)
                    os.fsync(parent)
                require(idle(str(Path(log.name).parent / key), fd, deadline), "隔离后占用未核")
                if is_generic:
                    require(config == site_config(), "执行开关或通用作业批准已变更")
                else:
                    verify_controls(config, data, job, root, row, deadline)
                    before = space(root)
                    require(row["policy"] != "on_pressure" or pressure(config, before), "压力已解除")
                verify_original_parent(root, row, parent)
                require(not receipt_has(parent, name), "原处出现新的同名文件")
                require(snapshot(os.stat(key, dir_fd=stage, follow_symlinks=False)) == expected, "隔离件已变化")
                remaining(deadline)
                if is_generic:
                    require(generic.lease_clock() < permit, "Mac 清理许可已过期")
                os.unlink(key, dir_fd=stage)
            except (TimeBudgetReached, *ERRORS) as exc:
                reason = "本轮时间上限" if isinstance(exc, TimeBudgetReached) else explanation(exc)
                try:
                    restore_staged(root, row, stage, key, parent, name, fd, expected)
                except ERRORS as restore_error:
                    raise RestoreFailed(f"{reason}，放回失败（{explanation(restore_error)}）") from restore_error
                return dict(result="kept", actual_bytes=0, reason=reason + "，已放回原处")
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
    return str(exc) if isinstance(exc, ValueError) else type(exc).__name__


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
                    if isinstance(exc, RestoreFailed) and status == "skipped":
                        raise
                    outcome = dict(result=status, actual_bytes=0, reason=explanation(exc))
                result = dict(outcome, key=str(i), root=row["root"], path=row["path"])
                journal(log, event="result", **result)
                results.append(result)
                if result["result"] == "preserved-in-receipt":
                    break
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


def automatic_items(config, report, stage, log, deadline, summary, mac=None):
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
                    item.update(reclaim(config, row, stage, attempted, log, deadline, mac))
                    if item["result"] == "removed" and "generic" in row:
                        item.update(generic=row["generic"], removed_utc=utc_now())
                except (TimeBudgetReached, *ERRORS) as exc:
                    if receipt_has(stage, item["key"]):
                        item.update(result="preserved-in-receipt", reason=explanation(exc))
                        summary.update(ok=False, error="清理未收完，已保留隔离件")
                    elif isinstance(exc, RestoreFailed):
                        # Leave this receipt unfinished even if the isolated name disappeared.
                        item.update(result="skipped", reason=explanation(exc))
                        summary.update(ok=False, error=item["reason"], blocked_receipt=summary["receipt"])
                    elif isinstance(exc, TimeBudgetReached):
                        item.update(result="deferred", reason="本轮时间上限")
                    elif "generic" in row and isinstance(exc, ValueError):
                        item.update(result="kept", reason=explanation(exc))
                    else:
                        item.update(result="skipped", reason=explanation(exc))
                        if not isinstance(exc, (ValueError, FileNotFoundError, BlockingIOError)):
                            summary.update(ok=False, error=explanation(exc))
                journal(log, event="result", **item)
                attempted += 1
                bytes_attempted += weight
        results.append(item)
    return results


def job_cleanups(items):
    return [dict(run=row["job_id"], lane=row["generic"]["lane"], spec_sha256=row["generic"]["spec_sha256"],
                 path=row["path"], size_bytes=row["size_bytes"], utc=row["removed_utc"])
            for row in items if row.get("result") == "removed" and "generic" in row]


def automatic_receipt(config, base, deadline, summary, mac=None, attempt=None):
    blocked = unfinished_receipt(base, deadline)
    if blocked:
        summary.update(ok=False, error="有未收完的回执，停止清理，等人工核对", blocked_receipt=blocked)
        return
    remaining(deadline)
    path = BASE / (AUTO_RECEIPT + (attempt or uuid.uuid4().hex))
    path.mkdir(mode=0o700)
    os.fsync(base)
    summary["receipt"] = path.name
    results, issues = [], []
    with directory(str(path)) as stage, (path / "journal.jsonl").open("xb") as log:
        os.fsync(stage)
        try:
            plan = preview(config, "auto-clean", deadline=min(deadline, time.monotonic() + AUTO_PREVIEW_SECONDS), mac=mac)
        except TimeBudgetReached:
            summary.update(ok=False, error="未在时限内核完预览")
        except ERRORS as exc:
            summary.update(ok=False, error=explanation(exc))
        else:
            report = plan["report"]
            issues = report["issues"]
            summary.update(preview_issues=len(issues), preview_truncated=report.get("truncated", False))
            save_receipt(stage, path / "preview.json", plan)
            approval = {generic.APPROVAL_KEY: config[generic.APPROVAL_KEY]} if generic.approved(config) else {}
            journal(log, event="automatic", digest=plan["digest"], approval=config[AUTO_APPROVAL], **approval)
            results = automatic_items(config, report, stage, log, deadline - AUTO_FINISH_SECONDS, summary, mac)
        for row in results:
            summary["counts"][row["result"]] += 1
            if row["result"] == "removed":
                actual = row["actual_bytes"]
                summary["removed_size_bytes"] += row["size_bytes"]
                summary["measured_bytes"] += actual or 0
                summary["unmeasured_items"] += int(actual is None)
        summary["ended_utc"] = utc_now()
        if attempt is not None:
            summary["job_cleanups"] = job_cleanups(results)
        if "blocked_receipt" not in summary:
            save_receipt(stage, path / "receipt.json", dict(summary=summary, items=results, issues=issues))


def automatic_cleanup(config, mac=None, attempt=None):
    node = config["node"]
    expected = config.get("expected_hostname", node.lower())
    require(node == generic.REMOTE and local_node() == node and expected in (socket.gethostname(), socket.gethostname().split(".")[0]),
            f"仅限 {generic.REMOTE} 本机")
    approval = config.get(AUTO_APPROVAL)
    require(isinstance(approval, dict) and approval.get("item") == AUTO_ITEM and approval.get("date") == AUTO_DATE,
            "自动清理批准不符")
    verify_execution(config, node)
    require(AUTO_APPROVAL in config and "peer" not in config, "本节点没有自动清理授权")
    require(config["execute_enabled"] is True, "执行关闭")
    require(attempt is None or generic.ATTEMPT.fullmatch(attempt), "自动清理回执名无效")
    deadline = time.monotonic() + AUTO_SECONDS
    summary = dict(schema=AUTO_SCHEMA, node=node, ok=True, started_utc=utc_now(), receipt=None,
                   counts=dict.fromkeys(("removed", "kept", "deferred", "skipped", "preserved-in-receipt"), 0),
                   removed_size_bytes=0, measured_bytes=0, unmeasured_items=0)
    try:
        with execution_lock() as base:
            require(config == site_config(), "执行开关或配置变更")
            automatic_receipt(config, base, deadline, summary, mac, attempt)
    except BlockingIOError:
        summary.update(ok=False, error="已有回收在运行")
    except TimeBudgetReached:
        summary.update(ok=False, error="未在时限内核完旧回执")
    except ERRORS as exc:
        summary.update(ok=False, error=explanation(exc))
    summary.setdefault("ended_utc", utc_now())
    return summary


def automatic_result(attempt):
    """Recover only completed unlink records after a lost SSH reply. Never replay cleanup."""
    require(local_node() == generic.REMOTE and generic.ATTEMPT.fullmatch(attempt), "自动清理回执名无效")
    name = AUTO_RECEIPT + attempt
    try:
        with directory(str(BASE / name)) as stage:
            try:
                return read_control("receipt.json", stage, limit=64 << 20)["summary"]
            except FileNotFoundError:
                with os.fdopen(os.open("journal.jsonl", READ, dir_fd=stage), "rb") as stream:
                    s = os.fstat(stream.fileno())
                    require(owned(s) and stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "回收日志归属未核")
                    raw = stream.read((1 << 20) + 1)
                    require(len(raw) <= 1 << 20, "回收日志过大")
                    rows = [read_json(line.decode()) for line in raw.split(b"\n")[:-1]]
                    return dict(schema=AUTO_SCHEMA, node=generic.REMOTE, ok=False, receipt=name,
                                job_cleanups=job_cleanups(row for row in rows if row.get("event") == "result"),
                                error="有未收完的回执，停止清理，等人工核对")
    except FileNotFoundError:
        return dict(schema=AUTO_SCHEMA, node=generic.REMOTE, ok=False, receipt=None, job_cleanups=[],
                    error="远端没有这次清理的回执")


def stdio_mac():
    reader = generic.Frames(sys.stdin.buffer)
    channel_ok = True

    def exchange(request, deadline):
        nonlocal channel_ok
        require(channel_ok, "Mac 证据通道已经断开")
        end = time.monotonic() + remaining(deadline, limit=generic.MAC_SECONDS)
        try:
            generic.write_frame(sys.stdout.buffer, canonical({generic.REQUEST: request}) + b"\n", end)
            return reader.read(end, 1 << 20)
        except ERRORS:
            channel_ok = False
            raise

    return exchange


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    plan = commands.add_parser("preview")
    plan.add_argument("--trigger", choices=["daily", "pressure", "manual", "event"], default="manual")
    plan.add_argument("--mac-evidence", action="store_true")
    auto = commands.add_parser("auto-clean")
    auto.add_argument("--attempt")
    auto.add_argument("--mac-evidence", action="store_true")
    commands.add_parser("auto-result").add_argument("attempt")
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
            result = preview(config, args.trigger, mac=stdio_mac() if args.mac_evidence else None)
        elif args.command == "auto-clean":
            require(not args.mac_evidence or args.attempt, "自动清理需要 Mac 给出的回执名")
            result = automatic_cleanup(config, mac=stdio_mac() if args.mac_evidence else None, attempt=args.attempt)
        elif args.command == "auto-result":
            result = automatic_result(args.attempt)
        else:
            require(config["execute_enabled"] is True, "执行关闭")
            result = execute(config, read_control(args.plan, limit=64 << 20), args.digest)
    except ERRORS as exc:
        parser.exit(2, f"保留，未获完整证据或执行中断，核对回执。{type(exc).__name__}\n")
    print(json.dumps(result, ensure_ascii=True))
    return 1 if result.get("ok") is False else 0


if __name__ == "__main__":
    raise SystemExit(main())

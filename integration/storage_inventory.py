"""Read metadata only. This report can never authorize a removal."""
import argparse
import datetime as dt
import heapq
import json
import os
from pathlib import Path
import stat
import time
from contextlib import contextmanager

DIRECTORY = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
PRIVATE = ("login", "credential", "customer", "client-data",
           "secret", "cookie", "password", "客户", "登录", "auth.json")


def excluded(name, extra=()):
    return name.startswith(".") or any(part.casefold() in name.casefold() for part in (*PRIVATE, *extra))


def storage_file(site_dir, node=None):
    root = Path(site_dir).expanduser().resolve()
    if (root / "site.json").is_file() or not node:
        return root / "site.json"
    if Path(node).name != node or node in (".", ".."):
        raise ValueError("节点名称无效")
    return root / "storage" / (node.lower() + ".json")


@contextmanager
def directory(path):
    """Hold the directory open. Never follow a symlink, including in the prefix."""
    if (not path.startswith("/") or path.startswith("//") or path == "/"
            or os.path.normpath(path) != path):
        raise ValueError("noncanonical root")
    fd = os.open("/", DIRECTORY)
    try:
        for part in path[1:].split("/"):
            child = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        if os.fstat(fd).st_uid != os.getuid():
            raise ValueError("unowned root")
        yield fd
    finally:
        os.close(fd)


def space(fd):
    s = os.fstatvfs(fd)
    used = s.f_blocks - s.f_bfree
    total = used + s.f_bavail
    if total <= 0 or s.f_frsize <= 0 or min(used, s.f_bavail) < 0:
        raise ValueError("unmeasured capacity")
    return {"available_bytes": s.f_bavail * s.f_frsize, "used_bytes": used * s.f_frsize,
            "device": os.fstat(fd).st_dev}


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def inventory(node, roots, budget=200000, seconds=30, extra=()):
    """Bounded, low priority inventory. Limit per root so one tree cannot starve others."""
    top, scopes = [], []
    for root in roots:
        started = time.monotonic()
        info = {"root": root, "entries": 0, "files": 0, "excluded": 0, "errors": 0,
                "manifests_seen": 0, "truncated": False}
        scopes.append(info)

        def scan(fd, folder, depth):
            if depth > 48:
                info["errors"] += 1
                return
            with os.scandir(fd) as children:
                for child in children:
                    if info["entries"] >= budget or time.monotonic() - started >= seconds:
                        info["truncated"] = True
                        return
                    info["entries"] += 1
                    if excluded(child.name, extra):
                        info["excluded"] += 1
                        continue
                    path = os.path.join(folder, child.name)
                    try:
                        s = child.stat(follow_symlinks=False)
                        if s.st_uid != os.getuid() or s.st_dev != info["device"]:
                            info["excluded"] += 1
                            continue
                        if stat.S_ISDIR(s.st_mode):
                            sub = os.open(child.name, DIRECTORY, dir_fd=fd)
                            try:
                                if os.path.samestat(s, os.fstat(sub)):
                                    scan(sub, path, depth + 1)
                                else:
                                    info["errors"] += 1
                            finally:
                                os.close(sub)
                        elif stat.S_ISREG(s.st_mode):
                            info["files"] += 1
                            info["manifests_seen"] += int(child.name == "retention.json")
                            heapq.heappush(top, (s.st_size, path, s.st_mtime_ns))
                            if len(top) > 30:
                                heapq.heappop(top)
                        else:
                            info["excluded"] += 1
                    except OSError:
                        info["errors"] += 1
                    if info["truncated"]:
                        return

        try:
            with directory(root) as fd:
                info.update(space(fd))
                scan(fd, root, 0)
        except (OSError, ValueError):
            info["errors"] += 1
    rows = [{"path": p, "size_bytes": b, "mtime_ns": t, "decision": "keep",
             "rule": "metadata_only", "reason": "未读取登记，终态、依赖与使用状态未核",
             "estimated_releasable_bytes": 0} for b, p, t in sorted(top, reverse=True)]
    return {"mode": "metadata_only", "observed_utc": utc_now(), "node": node,
            "delete_allowed": False, "estimated_releasable_bytes": 0, "scopes": scopes,
            "items": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site-dir", default=os.environ.get("AGENT_INFRA_SITE_DIR"))
    parser.add_argument("node")
    parser.add_argument("roots", nargs="+")
    parser.add_argument("--budget", type=int, default=200000)
    parser.add_argument("--seconds", type=int, default=30)
    args = parser.parse_args()
    config = storage_file(args.site_dir or Path(__file__).resolve().parents[1], args.node)
    extra = json.loads(config.read_bytes()).get("private_exclude_terms", []) if config.exists() else ()
    print(json.dumps(inventory(args.node, args.roots, args.budget, args.seconds, extra), indent=2))

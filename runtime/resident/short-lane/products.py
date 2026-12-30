"""Runs on NODEB and only reads: what one stopped Run left in its own directory, listed and hashed where it lies.
The Mac lane sends these bytes through the login it already uses. Reading is confined to the cores that this Run had."""
import hashlib
import os
from pathlib import Path
import stat
import time

import site_runner as site
from order_model import digest, encode, reject
from protected_io import directory, object_file


def entry(path, name):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        return {"path": name, "link": os.readlink(path)}
    if not stat.S_ISREG(info.st_mode):
        return {"path": name, "special": stat.S_IFMT(info.st_mode)}
    taken = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as stream:
        before = os.fstat(stream.fileno())
        for chunk in iter(lambda: stream.read(2**20), b""):
            taken.update(chunk)
        after = os.fstat(stream.fileno())
    reject((before.st_size, before.st_mtime_ns, before.st_ino) == (after.st_size, after.st_mtime_ns, after.st_ino) and os.path.samestat(info, after),
           "a product changed while it was read: " + name)
    return {"path": name, "bytes": after.st_size, "mtime_ns": after.st_mtime_ns, "sha256": taken.hexdigest()}


def listing(run, contract, job):
    _, _, scope, _ = site.load(run)                         # refuses any other host or user
    base = directory(site.BASE/"runs"/run, site.UID)
    ticket = object_file(base/"armed.json", owner=site.UID)
    reject(scope["contract"] == contract and ticket["job"] == job, "NODEB holds another contract or job for this Run")
    unit = "@@NAMESPACE@@-eval-watch-" + digest(run.encode())[:20] + ".service"
    state = site.call(["/usr/bin/systemctl", "--user", "show", "--property=ActiveState", unit]).decode("ascii").strip()
    alive = site.engine("ps", "--quiet", "--filter", "label=@@NAMESPACE@@.eval=" + run).split()
    if state not in ("ActiveState=inactive", "ActiveState=failed") or alive:
        return {"run": run, "job": job, "settled": False, "monitor": state, "containers": len(alive), "until": ticket["return_by"]}
    if ticket.get("affinity"):
        os.sched_setaffinity(0, ticket["affinity"])
    files, unread = [], []

    def refused(problem):
        unread.append({"path": os.path.relpath(problem.filename, base), "why": type(problem).__name__})

    for folder, names, leaves in os.walk(base, onerror=refused):
        names.sort()
        links = [name for name in names if (Path(folder)/name).is_symlink()]
        for name in sorted([*leaves, *links]):
            path = Path(folder)/name
            try:
                files.append(entry(path, os.path.relpath(path, base)))
            except OSError as problem:
                unread.append({"path": os.path.relpath(path, base), "why": type(problem).__name__})
    return {"schema": "@@NAMESPACE@@.eval-products/1", "run": run, "job": job, "contract": contract, "settled": True, "root": str(base),
            "files": files, "unread": unread, "bytes": sum(row.get("bytes", 0) for row in files), "at": int(time.time())}

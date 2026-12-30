"""Single-host file transaction for integration.cutover. Same source on both hosts.
The release tree and the saved originals never share a writable inode.
"""
import base64
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import time


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def encode(record):
    return (json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def safe(path):
    require(path.is_absolute() and ".." not in path.parts and path.resolve(strict=False) == path,
            f"unsafe path {path}")
    for ancestor in path.parents:
        if ancestor.exists():
            info = ancestor.stat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid())
                    and not (info.st_mode & 2 and not info.st_mode & stat.S_ISVTX),
                    f"unprotected parent {ancestor}")


def state(path):
    safe(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and info.st_mode & 0o022 == 0, f"unmanaged file {path}")
        raw = stream.read()
        require(len(raw) == info.st_size and os.path.samestat(info, path.lstat()), f"changed {path}")
        return {"sha256":digest(raw), "mode":stat.S_IMODE(info.st_mode), "size":len(raw),
                "uid":info.st_uid, "gid":info.st_gid}


def private(path):
    safe(path)
    st = path.stat()
    require(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700
            and st.st_uid == os.getuid(), f"not a private directory {path}")
    return path


def write(path, raw, mode=0o400, *, previous=None, gid=None):
    safe(path)
    fd, name = tempfile.mkstemp(prefix=".cutover-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            if gid is not None and os.fstat(fd).st_gid != gid:
                os.fchown(fd, -1, gid)
            os.fchmod(fd, mode)
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        require(state(path) == previous, f"file drift {path}")
        if previous is None:
            os.link(name, path)
            os.unlink(name)
        else:
            os.replace(name, path)
        sync(path.parent)
    finally:
        if os.path.lexists(name):
            os.unlink(name)


def mode(value, default="0400"):
    value = int(value or default, 8)
    require(0 < value <= 0o755 and value & 0o022 == 0, "bad installation mode")
    return value


def stamp(path):
    row = state(path)
    require(row is not None and row["mode"]==0o400, f"missing sealed evidence {path}")
    return row["sha256"]


def evidence_index(records):
    result = []
    for number,r in enumerate(records):
        path = Path(r["path"])
        info = state(path)
        require(info and (not r["sha"] or r["sha"]==info["sha256"]),f"runtime preimage differs {path}")
        if r["pin"]:
            pin = Path(r["pin"])
            require(state(pin) and "sha256:"+pin.read_text().strip()==info["sha256"],f"policy pin {path}")
        result.append(dict(target=str(path),before=info,retain=r["retain"],
                           copy=None if r["reference"] else "runtime-"+str(number)))
    return result


def inspect(rows, root, records=(), protected=("runner.service",)):
    result, needed = [], {}
    for i,row in enumerate(rows):
        path = Path(row["target"])
        require(not any(name.casefold() in str(path).casefold() for name in protected), "protected Runner")
        before = state(path)
        expected = row["baseline"]
        require((before and before["sha256"]) == expected, f"baseline mismatch {path}")
        after = row.get("sha256")
        perms = mode(row.get("mode")) if after else None
        current = next(p for p in path.parents if p.is_dir())
        for folder, size in ((root.parent, before["size"] if before else 0),
                             (current, row.get("bytes", 0))):
            device = folder.stat().st_dev
            entry = needed.setdefault(device, [str(folder),0])
            entry[1] += size + 8192
        result.append(dict(target=str(path), before=before, after=after, mode=perms,
                           alternate=row.get("alternate"), monitor=row.get("monitor",False),
                           dir_mode=mode(row.get("dir_mode"), "0700"), copy=str(i)))
    evidence = evidence_index(records)
    if evidence:
        key = root.parent.stat().st_dev
        folder = needed.setdefault(key,[str(root.parent),0])
        folder[1] += sum(r["before"]["size"]+8192 for r in evidence if r["copy"])
    for folder,size in needed.values():
        require(shutil.disk_usage(folder).free >= size+16777216, f"backup space {folder}")
    return {"rows":result,"records":evidence,"space":list(needed.values()),"owner":os.getuid()}


def created_directory(root, part, permissions):
    part.mkdir(mode=0o700)
    info = part.lstat()
    try:
        # Persist ownership before the first child, even if placing that file later fails.
        record = dict(path=str(part), device=info.st_dev, inode=info.st_ino)
        write(root/("mkdir-"+digest(os.fsencode(part))[7:]), encode(record))
    except BaseException:
        if os.path.samestat(info, part.lstat()):
            part.rmdir()
        raise
    part.chmod(permissions)
    sync(part.parent)


def remove_created(root, rows):
    parents = {part for row in rows for part in Path(row["target"]).parents}
    kept = []
    for record in sorted(root.glob("mkdir-*"), key=lambda r: r.name):
        stamp(record)
        entry = json.loads(record.read_bytes())
        part = Path(entry["path"])
        require(part in parents and record.name=="mkdir-"+digest(os.fsencode(part))[7:],
                "unexpected directory receipt")
        kept.append((part,entry))
    leftovers = []
    for part,entry in sorted(kept,key=lambda pair:len(pair[0].parts),reverse=True):
        safe(part.parent)
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if not (stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid() and
                (info.st_dev,info.st_ino)==(entry["device"],entry["inode"])):
            leftovers.append(str(part))
            continue
        try:
            part.rmdir()
        except OSError as error:
            if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                raise
            leftovers.append(str(part))
        else:
            sync(part.parent)
    return leftovers


def index_lock(handle, until, start_by=None):
    import fcntl, os, time
    start=time.monotonic()
    while True:
        elapsed=time.monotonic()-start
        left=min(30-elapsed,until-time.time() if until else 30)
        if start_by is not None:
            remaining=start_by-time.time()
            if not remaining>0:
                raise ValueError("remote action start deadline passed")
            left=min(left,remaining)
        if left<=0:
            raise ValueError(f"timed out waiting for index.json after {elapsed:.3f}s")
        try:
            fcntl.flock(handle,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            time.sleep(min(.05,left))
            continue
        if not os.path.samestat(os.fstat(handle.fileno()),os.lstat(handle.name)):
            raise ValueError("index replaced while waiting")
        if start_by is not None and not time.time()<start_by:
            raise ValueError("remote action start deadline passed")
        return


def transaction(op, root, rows, seal=None, payload=None, until=None, compatible=False, local_only=False, records=(),
                protected=("runner.service",)):
    root = Path(root)
    private(root.parent)
    if op in ("inspect", "backup"):
        require(not os.path.lexists(root), "prior exists; do not repeat apply")
        snapshot = inspect(rows, root, records, protected)
        if op == "inspect":
            return snapshot
        root.mkdir(mode=0o700)
        sync(root.parent)
        for item in snapshot["rows"]+snapshot["records"]:
            old = item["before"]
            if old and item["copy"]:
                path = Path(item["target"])
                dest = root/item["copy"]
                write(dest, path.read_bytes())
                require(stamp(dest)==old["sha256"] and state(path)==old, f"backup mismatch {path}")
        again = inspect(rows,root,records,protected)
        require(all(again[k]==snapshot[k] for k in ("rows","records")),"baseline changed during backup")
        write(root/"index.json", encode(snapshot))
        return {"seal":stamp(root/"index.json"), "files":len(rows)}
    private(root)
    index = root/"index.json"
    require(stamp(index)==seal, "backup seal mismatch")
    snapshot = json.loads(index.read_bytes())
    require(len(rows)==len(snapshot["rows"]), "backup count")
    with index.open("rb") as lock:
        index_lock(lock,until)
        observed_changes = []
        for rec in snapshot["records"]:
            if rec["copy"]:
                require(stamp(root/rec["copy"])==rec["before"]["sha256"],"runtime backup damaged")
            if rec["retain"] and not local_only and op in {"place","verify-return"}:
                # These are evidence only. Other jobs may legitimately have updated their own records.
                try:
                    same = state(Path(rec["target"])) == rec["before"]
                except (OSError,ValueError):
                    same = False
                if not same:
                    require(op=="verify-return","protected original changed "+rec["target"])
                    observed_changes.append(rec["target"])
        changes = []
        for item,row in zip(snapshot["rows"],rows):
            old,after = item["before"],item["after"]
            path = Path(item["target"])
            require(str(path)==row["target"] and after==row.get("sha256")
                    and (old and old["sha256"])==row["baseline"] and item["alternate"]==row.get("alternate")
                    and item["monitor"]==row.get("monitor",False), "other inventory")
            if old:
                require(stamp(root/item["copy"])==old["sha256"], f"bad backup {path}")
            if op=="verify-backup" or (local_only and not item["monitor"]):
                continue
            current = state(path)
            new = current is None if after is None else bool(
                current and current["sha256"]==after and current["mode"]==item["mode"])
            alternate = item["alternate"] if compatible else None
            restored = current==old
            if alternate:
                restored = bool(current and current["sha256"]==alternate["sha256"]
                                and current["mode"]==mode(alternate["mode"]))
            require(current==old or new or restored, f"unknown bytes or mode {path}")
            if row.get("preserve") and op in ("place","verify-release"):
                require(current==old, "old controller changed during installation")
                continue
            if op=="verify-release":
                require(new, f"release differs {path}")
            elif op=="verify-return":
                require(restored, f"restoration differs {path}")
            elif op=="place":
                if not new:
                    require(current==old, f"changed before installation {path}")
                    data = base64.b64decode(payload[item["copy"]], validate=True) if after else None
                    require(data is None or digest(data)==after, "release payload mismatch")
                    changes.append((item, path, current, data, item["mode"]))
            elif op=="return":
                if restored:
                    continue
                if alternate:
                    data = base64.b64decode(payload[item["copy"]],validate=True)
                    require(digest(data)==alternate["sha256"],"bad compatible image")
                    changes.append((item,path,current,data,mode(alternate["mode"])))
                else:
                    changes.append((item,path,current,(root/item["copy"]).read_bytes() if old else None,
                                    old["mode"] if old else None))
            else:
                raise ValueError("unknown operation")
        for item,path,current,data,perms in changes:
            require(until and time.time()<until, "file change window ended")
            safe(path)
            if data is None:
                # Keep the removed version beside its backup, never delete an unknown file.
                require(state(path)==current and path.stat().st_dev==root.stat().st_dev,
                        f"cannot quarantine {path}")
                dest=root/(op+"-"+item["copy"])
                require(not os.path.lexists(dest), "already quarantined")
                os.rename(path,dest)
                sync(root)
                sync(path.parent)
            else:
                missing = []
                for part in path.parents:
                    if part.exists():
                        break
                    missing.append(part)
                for part in reversed(missing):
                    created_directory(root,part,item["dir_mode"])
                old=item["before"]
                write(path,data,perms,previous=current,gid=old["gid"] if old else None)
                require(state(path)["sha256"]==digest(data),f"postimage mismatch {path}")
        kept = remove_created(root,rows) if op=="return" and not local_only else []
    return {"checked":len(rows),"changed":len(changes),"record_changes":observed_changes,"kept_dirs":kept}

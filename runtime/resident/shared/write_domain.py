#!/usr/bin/env python3
"""Fixed-capacity ext4 write domain for one named A2 Run. Prepared only; NOT RUN.

Run by the NODEB machine operator, as root, only under the owner's per-Run authorization:

  write_domain.py plan    RUN                 read-only, no root needed
  write_domain.py create  RUN --go msg_x      new image, new loop device, mount on the empty Run directory
  write_domain.py prove   RUN --go msg_x      before use: fill the empty image once, record the refusal, empty it
  write_domain.py verify  RUN                 read-only, run as the ordinary NODEB user
  write_domain.py freeze  RUN --go msg_x      after the writer exits: same path, read-only
  write_domain.py reopen  RUN --go msg_x      after a reboot: same image and path, read-only
  write_domain.py inventory RUN --go msg_x    frozen image only: list every file for @@DEFAULT_TEAM@@'s retention decision
  write_domain.py preview RUN CLEARANCE.json  as root, changes nothing: every reason that still blocks reclaiming
  write_domain.py release RUN --go msg_x      after @@DEFAULT_TEAM@@ confirms retrieval: unmount, KEEP the image
  write_domain.py reclaim RUN CLEARANCE.json --go msg_x   released and cleared image only: delete it, record freed blocks
  write_domain.py discard RUN --go msg_x      never-used domain only: unmount and delete the empty image

Reclaiming is protective by default. A failed, stopped, incomplete or unaccepted result, an unlabelled or protected
file, a dependent, a holder, or an unexpired period each blocks it. The record, list and clearance are always kept.

It changes no fstab, systemd unit, udev rule, quota, sysctl, group, or permission of any existing path.
"""
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

GIB = 1024**3
TOTAL = 16 * GIB
RESERVE = 312 * 1024**2         # 32 MiB measured receipts, 256 MiB host log growth, 24 MiB EP container files
IMAGE = TOTAL - RESERVE         # apparent and allocated size of the image, ext4 metadata included
SOFT = 15 * GIB
MARGIN = 512 * 1024**2          # room that must exist above the soft stop
OWNER = (int("@@REMOTE_OPERATOR_UID@@"), int("@@REMOTE_OPERATOR_GID@@"))
RUN = re.compile(r"@@LONG_WORKLOAD@@-[0-9]{8}T[0-9]{6}Z")
STAGES = Path("@@NODEB_HOME@@/@@REMOTE_A2_WORK_REL@@/stages")
STORE = Path("/var/lib/@@NAMESPACE@@-a2")
CONTROL = Path("@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@")
PROC = Path("/proc")
MSG = re.compile("msg_[a-f0-9]{12}")
SHA = re.compile("[a-f0-9]{64}")
DAY = 86400
POLICIES = ("protect", "disposable", "on_pressure", "after_days")
OPTIONS = {"rw", "nosuid", "nodev"}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def command(*argv, timeout=60):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True, timeout=timeout, env=ENV).stdout.decode()


def names(run):
    need(RUN.fullmatch(run), "exact A2 Run")
    return STAGES/run, STORE/(run+".ext4"), STORE/(run+".json")


def mounts(path, text=None):
    """Every mount whose mount point is exactly this path."""
    rows = []
    for line in (text or Path("/proc/self/mountinfo").read_text()).splitlines():
        left, right = line.split(" - ", 1)
        fields, (kind, source, _) = left.split(), right.split(" ", 2)
        if fields[4] == str(path):
            rows.append({"device": fields[2], "root": fields[3], "options": sorted(fields[5].split(",")),
                         "kind": kind, "source": source})
    return rows


def loops(image):
    """Loop devices backed by this exact image, from world-readable sysfs."""
    found = []
    for entry in sorted(Path("/sys/block").glob("loop*")):
        backing = entry/"loop/backing_file"
        try:
            name = backing.read_text().strip()
        except OSError:
            continue
        if name == str(image):
            found.append({"loop": "/dev/"+entry.name, "bytes": int((entry/"size").read_text())*512,
                          "read_only": (entry/"ro").read_text().strip() == "1",
                          "direct_io": (entry/"loop/dio").read_text().strip() == "1"})
    return found


def plain_stage(stage):
    info = stage.lstat()
    need(stage.resolve(strict=True) == stage and stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) == OWNER
         and stat.S_IMODE(info.st_mode) == 0o700, "original private Run directory")
    return info


def plan(run):
    stage, image, record = names(run)
    plain_stage(stage)
    need(not any(stage.iterdir()) and not mounts(stage), "the Run directory must be empty and unmounted")
    need(stage.stat().st_dev == os.stat("/").st_dev == os.stat(STORE.parent).st_dev, "the original root disk")
    need(not os.path.lexists(image) and not os.path.lexists(record) and not loops(image), "no earlier domain for this Run")
    fs = os.statvfs("/")
    used = (fs.f_blocks-fs.f_bfree)*fs.f_frsize
    after = (used+TOTAL)/(used+fs.f_bavail*fs.f_frsize)
    need(after < 0.75, "root disk must stay below 75 percent")
    return {"run": run, "image": str(image), "image_bytes": IMAGE, "total_ceiling_bytes": TOTAL,
            "root_percent_after": round(after*100, 2)}


def save(path, value):
    temp = path.with_name("."+path.name+"."+str(os.getpid()))
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fchmod(stream.fileno(), 0o444)
        os.fsync(stream.fileno())
    os.replace(temp, path)


def note(run, step, go, facts=None):
    record = names(run)[2]
    history = json.loads(record.read_text()) if record.exists() else {"run": run, "steps": []}
    history["steps"].append({"step": step, "go": go, "at": int(time.time()),
                             "tool_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
                             **({"facts": facts} if facts else {})})
    save(record, history)


def store():
    if not os.path.lexists(STORE):
        STORE.mkdir(mode=0o711)
        STORE.chmod(0o711)
    info = STORE.lstat()
    need(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) == (0, 0)
         and stat.S_IMODE(info.st_mode) == 0o711, "root-owned image directory")


def attach(image, read_only):
    argv = ["/usr/sbin/losetup", "--find", "--show", "--nooverlap", "--direct-io=on"]
    device = command(*argv, *(["--read-only"] if read_only else []), str(image)).strip()
    need(re.fullmatch("/dev/loop[0-9]+", device), "one new loop device")
    return device


def create(run, go):
    stage, image, record = names(run)
    facts = plan(run)
    store()
    device = None
    descriptor = os.open(image, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        # Reserve every block first, so the image can neither grow nor find the root disk full mid-run.
        os.posix_fallocate(descriptor, 0, IMAGE)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        command("/usr/sbin/mkfs.ext4", "-q", "-F", "-b", "4096", "-m", "0", "-N", "65536", "-J", "size=64",
                "-O", "^resize_inode", "-L", "@@NAMESPACE@@-a2", "-E",
                "nodiscard,lazy_itable_init=0,lazy_journal_init=0,root_owner=%d:%d" % OWNER, str(image), timeout=180)
        device = attach(image, False)
        command("/usr/bin/mount", "-t", "ext4", "-o", "rw,nosuid,nodev,noatime,errors=remount-ro", device, str(stage))
        (stage/"lost+found").rmdir()
        os.chown(stage, *OWNER)
        os.chmod(stage, 0o700)
        os.sync()
        note(run, "create", go, identity(image))       # the registration that reclaim must find again
        return {**facts, **verify(run)}
    except BaseException:
        # Nothing was handed over yet: undo only what this call made.
        if descriptor is not None:
            os.close(descriptor)
        undo(stage, image, device)
        record.unlink(missing_ok=True)
        raise


def undo(stage, image, device):
    if device is not None:
        if any(row["source"] == device for row in mounts(stage)):
            command("/usr/bin/umount", str(stage))
        if any(row["loop"] == device for row in loops(image)):
            command("/usr/sbin/losetup", "--detach", device)
    need(not mounts(stage) and not loops(image), "partial domain still attached; keep it and report")
    image.unlink(missing_ok=True)


def verify(run, writable=True):
    """Read-only facts for the A2 admission. Works for the ordinary user."""
    stage, image, record = names(run)
    plain_stage(stage)
    rows, backing = mounts(stage), loops(image)
    need(len(rows) == 1 and len(backing) == 1, "one mount and one loop device for this Run")
    row, loop = rows[0], backing[0]
    need(row["kind"] == "ext4" and row["root"] == "/" and row["source"] == loop["loop"], "the image is the mounted disk")
    wanted = OPTIONS if writable else {"ro", "nosuid", "nodev"}
    need(wanted <= set(row["options"]), "mount options")
    info, fs = image.lstat(), os.statvfs(stage)
    need(stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid) == (0, 0) and stat.S_IMODE(info.st_mode) == 0o600
         and info.st_nlink == 1 and info.st_dev == os.stat("/").st_dev, "root-owned image on the root disk")
    need(info.st_size == loop["bytes"] == IMAGE and IMAGE <= info.st_blocks*512 <= IMAGE+16*1024**2,
         "fixed and fully reserved image size")
    capacity, free = fs.f_blocks*fs.f_frsize, fs.f_bavail*fs.f_frsize
    need(SOFT+MARGIN <= capacity < IMAGE, "net capacity above the soft stop and inside the image")
    return {"run": run, "stage": str(stage), "loop": loop["loop"], "direct_io": loop["direct_io"],
            "image_allocated_bytes": info.st_blocks*512, "capacity_bytes": capacity, "free_bytes": free,
            "used_bytes": (fs.f_blocks-fs.f_bfree)*fs.f_frsize, "writable": "rw" in row["options"], "at": int(time.time())}


def prove(run, go):
    """Readback of the limit itself, inside the already reserved image, so the root disk gains no blocks."""
    stage = names(run)[0]
    before = verify(run)
    need(not any(stage.iterdir()), "prove only before the Run owns any file")
    probe, size, refused = stage/"prove.tmp", 0, False
    descriptor = os.open(probe, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.unlink(probe)        # from here the blocks belong to a deleted but open file
        for step in (GIB, 64*1024**2, 1024**2, 4096):
            while size < TOTAL:
                try:
                    os.posix_fallocate(descriptor, size, step)
                except OSError as full:
                    need(full.errno == errno.ENOSPC, "only a full image may refuse")
                    refused = True
                    break
                size += step
        full = verify(run)
    finally:
        os.close(descriptor)
    os.sync()
    after = verify(run)
    need(refused and full["free_bytes"] < 1024**2, "a full image must refuse further blocks")
    need(full["used_bytes"]-before["used_bytes"] >= size, "deleted open blocks must stay counted")
    need(after["used_bytes"] <= before["used_bytes"]+1024**2, "the image must be empty again")
    facts = {"refused_errno": "ENOSPC", "deleted_open_bytes_counted": full["used_bytes"]-before["used_bytes"],
             "image_allocated_when_full": full["image_allocated_bytes"],
             "image_allocated_before": before["image_allocated_bytes"], "capacity_bytes": before["capacity_bytes"]}
    note(run, "prove", go, facts)
    return {**after, **facts}


def proven(run):
    last = json.loads(names(run)[2].read_text())["steps"][-1]
    need(last["step"] == "prove", "full-image readback of this Run")
    return last["facts"]


def freeze(run, go):
    stage = names(run)[0]
    verify(run)
    # The kernel refuses this while any file is still open for writing.
    command("/usr/bin/mount", "-o", "remount,ro", str(stage))
    note(run, "freeze", go)
    return verify(run, writable=False)


def reopen(run, go):
    stage, image, record = names(run)
    need(record.exists() and image.exists() and not mounts(stage) and not loops(image), "a detached retained domain")
    plain_stage(stage)
    need(not any(stage.iterdir()), "the underlying Run directory must still be empty")
    device = attach(image, False)       # ext4 may replay its journal once; the mount itself stays read-only
    try:
        command("/usr/bin/mount", "-t", "ext4", "-o", "ro,nosuid,nodev,noatime", device, str(stage))
    except BaseException:
        command("/usr/sbin/losetup", "--detach", device)
        raise
    note(run, "reopen", go)
    return verify(run, writable=False)


def detach(run):
    stage, image, _ = names(run)
    device = loops(image)[0]["loop"]
    command("/usr/bin/umount", str(stage))      # never lazy or forced: a busy path stops here
    if loops(image):
        command("/usr/sbin/losetup", "--detach", device)
    until = time.monotonic()+5
    while loops(image) and time.monotonic() < until:
        time.sleep(.2)
    need(not mounts(stage) and not loops(image), "domain still attached")


def identity(image):
    info = image.lstat()
    need(info.st_dev == os.stat("/").st_dev, "the original root disk")     # its number may change with a reboot
    return {"inode": info.st_ino, "bytes": info.st_size}


def steps(run):
    return json.loads(names(run)[2].read_text())["steps"]


def release(run, go):
    stage, image, _ = names(run)
    need(not verify(run, writable=False)["writable"], "freeze before release")
    detach(run)
    info = image.lstat()
    note(run, "release", go, {**identity(image), "allocated": info.st_blocks*512, "mtime_ns": info.st_mtime_ns})
    return {"run": run, "image_kept": str(image), "image_allocated_bytes": image.stat().st_blocks*512, "mounted": False}


def discard(run, go):
    stage, image, record = names(run)
    verify(run)
    need(not any(stage.iterdir()), "this domain holds data and must be kept")
    detach(run)
    freed = unlink_image(run)
    note(run, "discard", go, freed)
    # The evidence stays under its own name, so an unused Run can still be prepared again.
    record.rename(record.with_name(run+".discarded-"+str(int(time.time()))+".json"))
    return {"run": run, "image_deleted": str(image), "stage_kept_empty": str(stage), **freed}


def owned(path, maximum=1_048_576):
    """One receipt written by the A2 account: regular, private, single link."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == OWNER[0] and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= maximum, "protected A2 receipt")
        return stream.read(maximum+1), int(info.st_mtime)


def custody(run):
    """The sealed manifest and its receipt. Without both, the Run is not finished and nothing may go."""
    folder = CONTROL/"a2-runtime"/run
    raw, _ = owned(folder/"result-manifest.json")
    receipt, sealed_at = owned(folder/"result-custody.json")
    manifest, receipt = json.loads(raw), json.loads(receipt)
    need(sha256(raw).hexdigest() == receipt["manifest_sha256"] and manifest["run_id"] == receipt["run_id"] == run
         and manifest["global_job_id"] == receipt["global_job_id"] and manifest["complete"] is receipt["complete"],
         "one sealed result of this Run")
    return manifest, receipt, sealed_at


def resume_point(manifest):
    """Newest whole level in the returned set, with one digest over its files."""
    levels = manifest["levels"] or ([manifest["checkpoint"]] if (manifest["checkpoint"] or {}).get("time") else [])
    if not levels:
        return {"time": None, "files": 0, "bytes": 0, "sha256": None}
    level = max(levels, key=lambda row: float(row["time"]))
    prefixes = (level["time"]+"/",) if level["reconstructed"] else tuple(
        "processor%d/%s/" % (rank, level["time"]) for rank in range(4))
    rows = sorted((row["path"], row["sha256"], row["size"]) for row in manifest["files"] if row["path"].startswith(prefixes))
    return {"time": level["time"], "files": len(rows), "bytes": sum(row[2] for row in rows),
            "sha256": sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()}


def listing(stage):
    rows = []
    for folder, folders, files in os.walk(stage, followlinks=False):
        for name in sorted(files + [item for item in folders if os.path.islink(os.path.join(folder, item))]):
            path = Path(folder)/name
            info = path.lstat()
            rows.append({"path": str(path.relative_to(stage)), "size": info.st_size, "mtime": int(info.st_mtime),
                         "kind": "file" if stat.S_ISREG(info.st_mode) else "other"})
    return sorted(rows, key=lambda row: row["path"])


def inventory(run, go):
    """Everything the image holds, marked with what the sealed manifest already returned."""
    stage = names(run)[0]
    need(not verify(run, writable=False)["writable"], "freeze before listing")
    manifest, receipt, _ = custody(run)
    returned = {"case/"+row["path"]: row["size"] for row in manifest["files"]}
    rows = [{**row, "returned": returned.get(row["path"]) == row["size"]} for row in listing(stage)]
    need(sum(row["returned"] for row in rows) == len(returned), "a returned file is missing from the original image")
    target = names(run)[2].with_name(run+".inventory.json")
    need(not target.exists(), "this image is already listed")
    value = {"run": run, "manifest_sha256": receipt["manifest_sha256"], "files": rows}
    need(len(json.dumps(value)) <= 8*1024**2, "listing larger than its share of the receipt budget")
    save(target, value)
    facts = {"inventory_sha256": sha256(target.read_bytes()).hexdigest(), "files": len(rows),
             "bytes": sum(row["size"] for row in rows), "last_write": max((row["mtime"] for row in rows), default=0),
             "not_returned_files": sum(not row["returned"] for row in rows),
             "not_returned_bytes": sum(row["size"] for row in rows if not row["returned"]),
             "resume_point": resume_point(manifest), "complete": manifest["complete"]}
    note(run, "inventory", go, facts)
    return {"run": run, "list": str(target), **facts}


def labels(run, register, rows):
    """Apply the project's retention list to every file: the deepest matching entry wins."""
    need(register["version"] == 1 and register["job_id"] == run and register["node"] == "NODEB"
         and register["root"] == str(names(run)[0]), "retention list for this exact write domain")
    rules = {}
    for item in register["items"]:
        path = item["path"].rstrip("/")
        need(path and not path.startswith("/") and ".." not in path.split("/") and path not in rules
             and item["policy"] in POLICIES and set(item) == {"path", "policy"} | ({"days"} if item["policy"] == "after_days" else set()),
             "unambiguous retention entry: " + item["path"])
        need(item["policy"] != "after_days" or type(item["days"]) is int and item["days"] > 0, "whole retention days")
        rules[path] = item
    found = {}
    for row in rows:
        parts = row["path"].split("/")
        depth = next((n for n in range(len(parts), 0, -1) if "/".join(parts[:n]) in rules), None)
        rule = rules.get("/".join(parts[:depth])) if depth else None
        if row["kind"] != "file" and depth != len(parts):
            rule = None                 # links and special files need their own entry
        found[row["path"]] = rule
    return found


def holders(match):
    """Processes that keep a matching inode open, mapped, or as their directory. Needs root to see all of them."""
    found = set()
    for entry in PROC.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        links = [entry/name for name in ("cwd", "root", "exe")]
        for folder in ("fd", "map_files"):
            try:
                links += list((entry/folder).iterdir())
            except OSError:
                continue
        for link in links:
            try:
                if match(os.stat(link)):
                    found.add(int(entry.name))
                    break
            except OSError:
                continue
    return sorted(found)


def mentioned(run):
    """Processes inside this Run's units, and gates that still name it."""
    inside = []
    for entry in PROC.iterdir():
        try:
            if entry.name.isdigit() and run in (entry/"cgroup").read_text():
                inside.append(int(entry.name))
        except OSError:
            continue
    gate = CONTROL/"a2-ep-admission/99-gate.conf"
    return sorted(inside), gate.exists() and run in gate.read_text()


def assess(run, source, now=None):
    """Every reason that blocks reclaiming. Nothing here changes the host."""
    stage, image, record = names(run)
    now, blocks = int(time.time()) if now is None else now, []
    def check(ok, why):
        if not ok:
            blocks.append(why)
    clear = json.loads(Path(source).read_bytes())
    manifest, receipt, sealed_at = custody(run)
    history = steps(run)
    done = {row["step"]: row.get("facts") for row in history}
    need(done.get("create") and done.get("inventory"), "only a registered and listed image can be judged")
    raw = record.with_name(run+".inventory.json").read_bytes()
    listed = json.loads(raw)
    # 1. Result and checkpoint are held elsewhere, and @@DEFAULT_TEAM@@ has judged this exact list.
    decision, received = clear["decision"], clear["received"]
    check(clear["run"] == decision["run"] == run and clear["global_job_id"] == decision["global_job_id"]
          == receipt["global_job_id"], "clearance belongs to another Run or job")
    check(received["manifest_sha256"] == receipt["manifest_sha256"] and received["files"] == len(manifest["files"])
          and received["bytes"] == receipt["result_bytes"], "returned result was not re-hashed against the sealed manifest")
    check(received["resume_point"] == resume_point(manifest), "returned checkpoint digest differs")
    check(decision["inventory_sha256"] == sha256(raw).hexdigest() == done["inventory"]["inventory_sha256"]
          and listed["manifest_sha256"] == receipt["manifest_sha256"], "@@DEFAULT_TEAM@@ has not judged this exact file list")
    verdict = decision["acceptance"]
    judged = type(verdict["at"]) is int and 0 < verdict["at"] <= now
    check(MSG.fullmatch(decision["confirmation"] or "") is not None, "@@DEFAULT_TEAM@@ has not confirmed retrieval")
    accepted = verdict["state"] == "accepted" and judged and MSG.fullmatch(verdict["receipt"] or "") is not None
    check(manifest["complete"] and accepted or MSG.fullmatch(decision["owner_order"] or "") is not None,
          "protected by default: the result is incomplete, stopped or not accepted, and the owner has not decided")
    check(clear["native"]["jobstatus"] in (3, 4) and clear["native"]["numjobstarts"] <= 1, "original job is not terminal")
    # 2. Nobody needs or holds it.
    check(decision["dependents"] == [] and decision["resume"] in ("not-needed", "read-back-elsewhere"),
          "a later run or a checkpoint restart still depends on it")
    inside, gated = mentioned(run)
    check(not inside, "processes still run in this Run's units: " + str(inside))
    check(not gated, "the A2 gate still names this Run")
    mounted = bool(mounts(stage))
    if mounted:
        verify(run, writable=False)
        device = os.stat(stage).st_dev
        using = holders(lambda info: info.st_dev == device)
    else:
        check(not loops(image), "a loop device still uses the image")
        file = image.lstat()
        using = holders(lambda info: (info.st_dev, info.st_ino) == (file.st_dev, file.st_ino))
        check(done.get("release") is not None and {**identity(image), "allocated": image.lstat().st_blocks*512,
              "mtime_ns": image.lstat().st_mtime_ns} == done["release"], "the image changed after it was released")
    check(not using, "processes still hold it: " + str(using))
    check(identity(image) == done["create"] and image.lstat().st_nlink == 1, "not the image registered for this Run")
    # 3. Every file has a label that allows deletion, and its period is over.
    starts = [sealed_at, received["received_at"], done["inventory"]["last_write"]]
    starts += [verdict["at"]] if judged else []
    totals, due = {}, max(starts)
    for path, rule in labels(run, decision["retention"], listed["files"]).items():
        name = rule["policy"] if rule else "unlabelled"
        totals[name] = totals.get(name, 0)+1
        if name == "after_days":
            due = max(due, max(starts)+rule["days"]*DAY)
    for name in ("unlabelled", "protect", "on_pressure"):
        check(not totals.get(name), "%d files are %s" % (totals.get(name, 0), name))
    check(now >= due, "retention period runs until " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(due)))
    return {"run": run, "eligible": not blocks, "blocked_by": blocks, "mounted": mounted, "due": due, "labels": totals,
            "expected_freed_bytes": image.lstat().st_blocks*512, "clearance_sha256": sha256(Path(source).read_bytes()).hexdigest()}


def preview(run, source):
    need(os.geteuid() == 0, "only root sees every holder")
    return assess(run, source)


def root_free():
    os.sync()
    fs = os.statvfs(STORE)
    return fs.f_bfree*fs.f_frsize


def unlink_image(run):
    """Remove the one detached image and read back what the root disk regained."""
    image = names(run)[1]
    info, before = image.lstat(), root_free()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not loops(image), "one detached image file")
    image.unlink()
    held = info.st_blocks*512
    until = time.monotonic()+10
    after = root_free()
    while after-before < held*9//10 and time.monotonic() < until:
        time.sleep(.5)
        after = root_free()
    left = holders(lambda seen: (seen.st_dev, seen.st_ino) == (info.st_dev, info.st_ino))
    # The free-space change includes other users of the shared disk, so both numbers are kept.
    return {"image_blocks_freed": 0 if left else held, "root_free_before": before, "root_free_after": after,
            "root_free_change": after-before, "still_held_by": left, "image_exists": os.path.lexists(image)}


def reclaim(run, source, go):
    image, record = names(run)[1:]
    view = assess(run, source)
    need(view["eligible"] and not view["mounted"], "kept: " + "; ".join(view["blocked_by"] or ["release it first"]))
    kept = record.with_name(run+".clearance.json")
    need(not kept.exists(), "this clearance was already used")
    save(kept, json.loads(Path(source).read_bytes()))
    note(run, "reclaim-intent", go, {key: view[key] for key in ("due", "labels", "expected_freed_bytes", "clearance_sha256")})
    freed = unlink_image(run)
    note(run, "reclaimed", go, freed)
    return {"run": run, "image_deleted": str(image), "evidence": [str(record), str(kept), str(record.with_name(run+".inventory.json"))],
            **freed}


def main():
    actions = {"plan": plan, "verify": verify, "create": create, "prove": prove, "freeze": freeze, "reopen": reopen,
               "release": release, "discard": discard, "inventory": inventory, "preview": preview, "reclaim": reclaim}
    need(len(sys.argv) >= 3 and sys.argv[1] in actions, __doc__)
    action, run = sys.argv[1:3]
    if action in ("plan", "verify"):
        need(len(sys.argv) == 3, "read-only action takes only the Run")
        arguments = (run,)
    elif action == "preview":
        need(len(sys.argv) == 4, "preview takes the Run and the clearance")
        arguments = (run, sys.argv[3])
    elif action == "reclaim":
        need(len(sys.argv) == 6 and sys.argv[4] == "--go" and MSG.fullmatch(sys.argv[5]) and os.geteuid() == 0,
             "root, the clearance and the owner's per-Run authorization are required")
        arguments = (run, sys.argv[3], sys.argv[5])
    else:
        need(len(sys.argv) == 5 and sys.argv[3] == "--go" and re.fullmatch("msg_[a-f0-9]{12}", sys.argv[4])
             and os.geteuid() == 0, "root and the owner's per-Run authorization are required")
        arguments = (run, sys.argv[4])
    print(json.dumps({"action": action, **actions[action](*arguments)}, sort_keys=True))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        detail = getattr(problem, "stderr", None)
        sys.exit("declined: " + str(problem) + (" | " + detail.decode(errors="replace")[:400] if detail else ""))

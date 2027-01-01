"""Materialize a small shared kit once and expose per-Run immutable input views."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from authority import SITE_BASE as BASE
from cfd_pack_plan import COMMIT, HOST, REPO, TREE
from order_model import CFD_LEGACY, CFD_SIMPLIFY, GIB, decode, digest, encode, manifest, reject, relative
from protected_io import artifact, directory, object_file, read

UID, GID = int("@@REMOTE_OPERATOR_UID@@"), int("@@REMOTE_OPERATOR_GID@@")
ORIGINAL_KIT = Path(HOST) / "@@ORIGINAL_KIT_NAME@@"
ORIGINAL_DATA = Path("@@REMOTE_ORIGINAL_DATA@@")
TOOLCHAIN = Path("@@NODEB_HOME@@/@@REMOTE_TOOLCHAIN_REL@@")
ORIGINAL_CACHE = Path("@@NODEB_HOME@@/@@REMOTE_STAGE_CACHE_REL@@")
SOURCE_MANIFEST = "@@CFD_KIT_MANIFEST_SHA@@"


def kit_rows(kit):
    allowed = {"check_env.py", "check_inputs.py", "check_new.py"}
    allowed.update(f"expect/{kind}-{n}.json" for kind in ("legacy", "simplify")
                   for n in ("02", "04", "05", "06", "07", "08", "09", "10"))
    allowed.update(f"inputs/{name}.json" for name in ("02-09", "04-05", "06-10", "07", "08"))
    return [artifact(kit, name, 2**20) for name in sorted(allowed)]


def receipt_check(body, rows):
    reject(body["state"] == "received" and body["target"] == str(ORIGINAL_KIT)
           and body["count"] == "24/24" and len(rows) == 24, "one shared inbox receipt for the frozen target")
    actual = sorted(({k: row[k] for k in ("path", "bytes", "sha256")} for row in body["files"]),
                    key=lambda row: row["path"])
    reject(rows == actual and sum(row["bytes"] for row in rows) == 1964268, "shared inbox receipt bytes differ")
    return body["manifest_sha256"]


def stage_kit(receipt, target):
    src = directory(ORIGINAL_KIT, UID)
    rows = kit_rows(src)
    receipt_check(receipt, rows)
    # The source remains in its existing protected mode. Read-only runtime copies
    # are made once for all named jobs so subordinate container identities can read.
    target.mkdir(mode=0o750)
    for item in rows:
        rel = relative(item["path"])
        path = target / rel
        path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        data = read(src / rel, 2**20, UID, 0o600)
        reject(digest(data) == item["sha256"], "shared kit changed during local placement")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o440)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    reject(kit_rows(target) == rows, "shared runtime kit readback")
    return rows


def author_files(kit, case, table, legacy_only):
    rows = decode(read(kit / relative(table), 65536))
    output = []
    for item in rows:
        if item["case"] not in ("共用", case):
            continue
        source = Path(item["path"])
        if source.is_relative_to(ORIGINAL_DATA):
            leaf = ("data/" + source.relative_to(ORIGINAL_DATA).as_posix(), source)
        elif not legacy_only and item.get("copy") and source.is_relative_to(ORIGINAL_CACHE / case):
            leaf = ("cache/" + relative(item["copy"]).as_posix(), source)
        else:
            continue
        rel, original = leaf
        relative(rel)
        output.append(({"path": rel, "bytes": item["bytes"], "sha256": item["sha256"]}, original))
    reject(any(row["path"] == "data/download-verification.tsv" for row, _ in output) and len(output) >= 6,
           "author table is missing the original case")
    return output


def legacy_manifest(kit, case, table):
    common = [{"path": "kit/" + row["path"], "bytes": row["bytes"], "sha256": row["sha256"]}
              for row in kit_rows(kit)]
    return {"schema": "@@NAMESPACE@@.eval-input/1", "files": sorted(
        common + [row for row, _ in author_files(kit, case, table, True)], key=lambda item: item["path"])}


def safe_source(source, owner=None, container=True):
    info = source.lstat()
    reject(source.resolve(strict=True) == source and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
           and (owner is None or owner == info.st_uid) and (not container or bool(info.st_mode & stat.S_IROTH)
                 or (info.st_gid == GID and bool(info.st_mode & stat.S_IRGRP))), "read-only job UID cannot read " + source.name)
    return source


def input_mounts(order, descriptor, raw, container=True):
    rows = decode(raw)
    manifest(rows, 64 * GIB)
    by_name = {}
    if order["workflow"] in (CFD_LEGACY, CFD_SIMPLIFY):
        case = order["parameters"]["case"]
        is_legacy = order["workflow"] == CFD_LEGACY
        shared = directory(BASE / "shared/@@SHARED_KIT_NAME@@", UID)
        received = object_file(descriptor / "received.json", owner=UID)
        accepted = kit_rows(ORIGINAL_KIT)
        reject(kit_rows(shared) == accepted, "shared kit copy differs from original receipt")
        receipt_check(received, accepted)
        fixed = {row["path"]: row for row in legacy_manifest(shared, case, order["parameters"]["input_table"])["files"]}
        proposed = {row["path"]: row for row in rows["files"]}
        reject(all(proposed.get(name) == row for name, row in fixed.items()), "submission does not bind frozen author files and kit")
        if is_legacy:
            reject(proposed == fixed, "legacy input manifest includes an unapproved file")
        by_name.update((name, shared / name.removeprefix("kit/")) for name in fixed if name.startswith("kit/"))
        for row, source in author_files(shared, case, order["parameters"]["input_table"], is_legacy):
            reject(proposed.get(row["path"]) == row, "frozen case or cache declaration differs")
            if row["path"].startswith("data/"):
                by_name[row["path"]] = source
    src = descriptor / "files"
    return [(safe_source(by_name.get(row["path"], src / relative(row["path"])), container=container),
             "/@@NAMESPACE@@-in/" + row["path"]) for row in rows["files"]]


def cfd_toolchain_mounts():
    def readgit(*args):
        cmd = ["/usr/bin/git", "-C", REPO, *args]
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=8,
                              env={"PATH": "/usr/bin:/bin", "LANG": "C", "GIT_OPTIONAL_LOCKS": "0"}).stdout
    reject(readgit("rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines() == [COMMIT, TREE]
           and not readgit("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"),
           "unchanged frozen @@EXTERNAL_WORKLOAD@@ source checkout")
    venv = Path(HOST) / "@@SOLVER_VENV_NAME@@"
    receipt = object_file(BASE / "authority/cfd-venv.json", owner=UID, mode=0o400)
    projection = Path(receipt["path"])
    reject(receipt["source"] == str(venv)
           and re.fullmatch(r"/data/scratch/@@NAMESPACE@@-cfd-venv-[a-z0-9]{8}/@@SOLVER_VENV_NAME@@", str(projection))
           and receipt["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
           "bound private frozen @@EXTERNAL_WORKLOAD@@ venv projection")
    identity = directory(projection, UID).stat()
    reject((identity.st_dev, identity.st_ino) == (receipt["dev"], receipt["inode"])
           and stat.S_IMODE(identity.st_mode) == 0o550 and identity.st_gid == GID, "same read-only mapped venv")
    reject(digest(read(projection.parent / "byte-manifest.json", 4 * 2**20, UID, 0o400)) == receipt["byte_manifest_sha256"],
           "same frozen byte manifest")
    return [(directory(Path(REPO), UID), REPO), (projection, str(venv)), (directory(TOOLCHAIN, UID), str(TOOLCHAIN))]


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "legacy-manifest":
        sys.stdout.buffer.write(encode(legacy_manifest(Path(sys.argv[2]), sys.argv[3], sys.argv[4])))
    elif len(sys.argv) == 3 and sys.argv[1] == "stage-shared-kit":
        reject(os.getuid() == UID and os.getegid() == GID, "NODEB managed receiver only")
        os.umask(0o027)
        src = object_file(Path(sys.argv[2]), owner=UID)
        result = stage_kit(src, directory(BASE / "shared", UID) / "@@SHARED_KIT_NAME@@")
        sys.stdout.buffer.write(encode({"files": len(result), "source_manifest": SOURCE_MANIFEST}))
    else:
        raise SystemExit("legacy-manifest KIT CASE INPUT-TABLE or stage-shared-kit RECEIPT")

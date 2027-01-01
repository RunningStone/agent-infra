"""Authorize transfer only of the original result tree approved by its @@RESULT_POLICY_NAME@@ verifier."""
from contextlib import contextmanager
from hashlib import sha256
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import time

from coexist import RETURN_SECONDS, GEN, SHA, matches, need
from joint import decode, encoded, pinned, put

MAX_FILES = 6000
MAX_BYTES = 16*1024**3
PATH_PART = re.compile(r"[A-Za-z0-9_.+-]{1,128}")


class Incomplete(ValueError):
    """The writer exited, but the frozen completeness rule is not met."""


def expect(ok, why):
    if not ok:
        raise Incomplete(why)


def relative(name):
    p = PurePosixPath(name)
    need(not p.is_absolute() and 0 < len(p.parts) <= 24 and name == str(p)
         and all(part not in (".","..") and PATH_PART.fullmatch(part) for part in p.parts),
         "canonical safe original result relative path")
    return p.parts


@contextmanager
def artifact(root, name):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parts = relative(name)
    fds = []
    try:
        fd = os.open(root, flags)
        fds.append(fd)
        for part in parts[:-1]:
            fd = os.open(part, flags, dir_fd=fd)
            fds.append(fd)
        file = os.open(parts[-1], os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC, dir_fd=fd)
        with os.fdopen(file, "rb") as stream:
            before = os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_uid == int("@@REMOTE_OPERATOR_UID@@") and before.st_gid == int("@@REMOTE_OPERATOR_GID@@")
                 and before.st_nlink == 1 and not before.st_mode & 0o7022, "exclusive file custody")
            yield stream, before
            after = os.fstat(stream.fileno())
            need(os.path.samestat(before, after) and before.st_size == after.st_size and
                 before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns,
                 "retained file changed during transfer")
    finally:
        for fd in reversed(fds):
            os.close(fd)


LEVEL = re.compile(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


REGIONS = ("fluid", "solid")
RANKS = tuple(f"processor{number}" for number in range(4))
# What each controlDict function object is the only evidence for.
QUANTITIES = {"inletAverage": "fluid inlet area-average T and p", "outletAverage": "fluid outlet area-average T and p",
              "heaterAverage": "solid heater area-average T", "interfaceHeatFlux": "fluid_to_solid interface heat flux"}


def approved_path(rule, parts):
    """Approved paths below case/. Time levels and written fields are only known after the solve."""
    if any(parts[:len(prefix)] == prefix for prefix in map(relative, rule["allowed_prefixes"])):
        return True
    if parts[0] == "postProcessing":
        return any(name in parts[1:-1] for name in rule["return_extra"])
    level = parts[1:] if parts[0] in RANKS else parts
    return len(level) > 2 and LEVEL.fullmatch(level[0]) is not None and level[1] in (*REGIONS, "uniform")


def beneath(root, name):
    """Regular files below one directory of the case; links are never followed or returned."""
    found = []
    for folder, _, names in os.walk(root/name, followlinks=False):
        for item in names:
            path = Path(folder)/item
            if stat.S_ISREG(path.lstat().st_mode):
                found.append(path.relative_to(root).as_posix())
    return sorted(found)


def whole_file(root, name):
    """BatchSolver ends every object it finishes writing with its divider; a cut-off write has none."""
    with artifact(root, name) as (stream, info):
        head = stream.read(2048)
        stream.seek(max(0, info.st_size-256))
        return b"@@SOLVER_HEADER@@" in head and b"// ****" in stream.read(256)


def level_view(rule, root, time_name, prefixes):
    """Describe one native time level: a reconstructed one, or the same time on all four ranks."""
    files, regions, whole = [], {}, True
    for prefix in prefixes:
        part = beneath(root, prefix+time_name)
        files += part
        for region in REGIONS:
            base = prefix+time_name+"/"+region+"/"
            fields = sorted(name.removeprefix(base) for name in part
                            if name.startswith(base) and "/" not in name.removeprefix(base))
            whole = (whole and bool(fields) and regions.setdefault(region, fields) == fields
                     and all(whole_file(root, base+field) for field in fields))
    written = {region+"/"+field for region, fields in regions.items() for field in fields}
    return {"time": time_name, "reconstructed": prefixes == ("",), "regions": regions, "complete": whole,
            "reference_fields_absent": sorted(set(rule["fields_per_level"])-written)}, files


def levels_of(root, prefix):
    base = root/prefix if prefix else root
    names = [item.name for item in base.iterdir() if item.is_dir() and not item.is_symlink()
             and LEVEL.fullmatch(item.name)] if base.is_dir() else []
    return {name for name in names if float(name) > 0}


def last_checkpoint(rule, root):
    """Newest level that verifies whole. Rank data is reported as such, never as a reconstruction."""
    ranks = tuple(rank+"/" for rank in RANKS)
    shared = set.intersection(*(levels_of(root, prefix) for prefix in ranks))
    choices = [(float(name), True, name, ("",)) for name in levels_of(root, "")]
    choices += [(float(name), False, name, ranks) for name in shared]
    rejected = []
    for _, _, name, prefixes in sorted(choices, reverse=True):
        view, files = level_view(rule, root, name, prefixes)
        if view["complete"]:
            return {"state": "verified", "rejected": rejected, **view}, files
        rejected.append({"time": name, "reconstructed": view["reconstructed"]})
    return {"state": "none", "rejected": rejected}, []


def has_data(root, name):
    with artifact(root, name) as (stream, _):
        return any(line.strip() and not line.startswith(b"#") for line in iter(lambda: stream.readline(65536), b""))


def unverified(root, extras, checkpoint, clean):
    """Physical statements this delivery does not prove. Technical completeness never clears them."""
    rows = [{"item": name, "quantity": QUANTITIES.get(name, name), "why": "no-data" if found else "absent"}
            for name, found in extras.items() if not any(has_data(root, path) for path in found)]
    if checkpoint is not None and checkpoint["state"] == "verified":
        rows.append({"item": "checkpoint", "quantity": "restart from this level", "why": "needs-native-readback"})
    if clean:
        rows.append({"item": "levels", "quantity": "physics of the last three levels", "why": "needs-business-review"})
    return rows


def launch_output(stage, end):
    """Script output kept beside case/. Its digest is recorded; the file is not part of the returned tree."""
    try:
        with artifact(stage, "launch-output.log") as (stream, info):
            return {"path": "launch-output.log", "size": info.st_size, "sha256": sha256_file(stream, end)}
    except FileNotFoundError:
        return None


def stop_view(where, observation):
    """Exit evidence from systemd and the outside monitor, never from the business script."""
    signals = {}
    for name in ("term", "kill"):
        path = where/("root-stop-"+name+".json")
        if path.exists():
            row = decode(pinned(path, 32768))
            signals[name] = {"reason": row["reason"], "at": row["at"]}
    return {"exit_status": observation["native_exit"], "unit_result": observation["unit_result"],
            "finished_cleanly": observation["finished_cleanly"], "exited_at": observation["exited_at"],
            "writer_group_empty": True, "monitor_signals": signals}


def make_custody(where, ticket, observation, authoritative):
    contract = pinned(where/"result-contract.json", 1_048_576)
    need(sha256(contract).hexdigest() == authoritative["result_contract_sha256"],
         "original @@RESULT_POLICY_NAME@@ frozen result policy changed")
    rule = decode(contract)
    binding = {"generation":GEN,"run_id":ticket.run,"global_job_id":ticket.job,
               "invocation_id":observation["owner"]["invocation_id"]}
    need(matches(rule, {"generation":GEN,"run_id":ticket.run,"approval":authoritative["approval"],"return_by":ticket.opens + RETURN_SECONDS}),
         "independent result policy mismatch")
    accepted = where/"result-evaluation.json"
    if not accepted.exists():
        digest = sha256(contract).hexdigest()
        clean = observation["finished_cleanly"]
        try:
            evaluation = evaluate_outputs(rule, ticket, observation, binding, digest, clean)
        except (Incomplete, FileNotFoundError) as gap:
            need(clean, "partial result cannot be listed")
            evaluation = evaluate_outputs(rule, ticket, observation, binding, digest, False)
            evaluation["reason"] = "completeness: " + str(gap)[:200]
        evaluation["stop"] = stop_view(where, observation)
        put(accepted, evaluation)
    else:
        evaluation = decode(pinned(accepted, 1_048_576))
    need(matches(evaluation, binding) and evaluation["contract_sha256"] == sha256(contract).hexdigest()
         and type(evaluation["complete"]) is bool
         and (observation["finished_cleanly"] or not evaluation["complete"]), "independent result evaluation mismatch")
    entries = evaluation["files"]
    need(type(entries) is list and len(entries) <= MAX_FILES and (entries or not evaluation["complete"]),
         "bounded @@RESULT_POLICY_NAME@@ result listing")
    byname = {item["path"]: item for item in entries}
    required = set(rule["required_exact"]) | set(rule["required_partial"])
    need(len(byname) == len(entries) and required <= byname.keys() | set(evaluation["absent"])
         and not (evaluation["complete"] and evaluation["absent"]), "required original result files missing or duplicate")
    total = 0
    path = Path(observation["owner"]["writer"])
    for name, item in sorted(byname.items()):
        parts = relative(name)
        need(set(item) == {"path","size","sha256"} and SHA.fullmatch(item["sha256"])
             and type(item["size"]) is int and 0 <= item["size"] <= MAX_BYTES and
             approved_path(rule, parts), "file outside approved result contract")
        total += item["size"]
        need(total <= MAX_BYTES, "A2 result budget")
        with artifact(path, name) as (stream, info):
            need(info.st_size == item["size"] and sha256_file(stream, ticket.opens+RETURN_SECONDS) == item["sha256"], "original result digest")
    result = {**binding, "contract_sha256": sha256(contract).hexdigest(), "files": entries,
              "result_bytes": total, "complete": evaluation["complete"],
              **{name: evaluation[name] for name in ("case_present", "absent", "reason", "levels", "checkpoint", "extras",
                                                     "extras_absent", "unverified", "stop", "retained_in_place")}}
    custody = {**binding, "source_writer": str(path), "manifest_sha256": sha256(encoded(result)).hexdigest(),
               "result_bytes": total, "complete": evaluation["complete"]}
    # Kept apart from the technical receipt. Agent-Infra never records a business acceptance.
    business = {**binding, "manifest_sha256": custody["manifest_sha256"], "state": "not-assessed",
                "technical_complete": evaluation["complete"], "unverified": evaluation["unverified"]}
    for name, contents in (("result-manifest.json", result), ("business-acceptance.json", business),
                           ("result-custody.json", custody)):
        if (where/name).exists():
            need(pinned(where/name, 1_048_576) == encoded(contents), "preserved custody differs")
        else:
            put(where/name, contents)
    return custody


def bounded_text(root, name, cap):
    with artifact(root,name) as (stream,info):
        need(info.st_size <= cap, "result marker too large")
        return stream.read(cap+1).decode("utf-8", errors="strict")


def marker(root, name, prefix):
    with artifact(root,name) as (stream,_):
        return any(line.startswith(prefix) for line in iter(lambda:stream.readline(65536),b""))


def evaluate_outputs(rule, ticket, observation, binding, contract_hash, clean):
    """Host-owned acceptance of the original writer's case/ under the frozen @@RESULT_POLICY_NAME@@ contract.

    Normal exit needs every required file, the original completion marks, and three whole final levels.
    A stopped run returns what exists plus the newest whole checkpoint, or states that there is none.
    A run stopped before it made case/ returns an empty listing. Nothing is created in its place.
    Fields are recorded as written. fields_per_level is a comparison list and rejects nothing.
    """
    root = Path(observation["owner"]["writer"])
    stage, present = root.parent, os.path.lexists(root)
    need((root if present else stage).resolve(strict=True) == (root if present else stage),
         "original exclusive writer directory")
    if not present:
        # An unmounted image would look the same, so absence only counts on the mounted write domain.
        need(os.stat(stage).st_dev != os.stat("/").st_dev, "write domain is not mounted; absence of case is unknown")
        expect(not clean, "case directory was never created")
    end = ticket.opens+RETURN_SECONDS
    levels, checkpoint, paths = [], None, set()
    if clean:
        for name,prefix in (("log.@@SOLVER_CHECK_TOOL@@.fluid",b"Mesh OK"),("log.@@SOLVER_CHECK_TOOL@@.solid",b"Mesh OK"),
                            ("log.solver",b"End"),("log.@@SOLVER_MERGE_TOOL@@",b"End")):
            expect(marker(root,name,prefix), "completion marker absent in " + name)
        listed = {line.removeprefix("./") for line in bounded_text(root,"final-state-directories",65536).splitlines()}
        expect(listed == levels_of(root, ""), "final-state-directories differs from the native time levels")
        final = sorted(listed, key=float)[-3:]
        expect(len(final) == 3, "original final three native time levels missing")
        for name in final:
            view, files = level_view(rule, root, name, ("",))
            expect(view["complete"] and (not levels or view["regions"] == levels[0]["regions"]),
                   "native time level is incomplete: " + name)
            levels.append(view)
            paths.update(files)
    else:
        checkpoint, files = last_checkpoint(rule, root)
        paths.update(files)
    extras = {name: [path for path in beneath(root, "postProcessing") if name in path.split("/")[1:-1]]
              for name in rule["return_extra"]}
    for found in extras.values():
        paths.update(found)
    for prefix in rule["allowed_prefixes"]:
        paths.update(beneath(root, prefix) if (root/prefix).is_dir() else ())
    named = set(rule["required_exact"]) | set(rule["required_partial"])
    paths |= named
    need(len(paths) <= MAX_FILES, "bounded original result path count")
    files, absent, total = [], [], 0
    for name in sorted(paths):
        need(approved_path(rule, relative(name)), "result contract path not approved")
        try:
            with artifact(root,name) as (stream, info):
                total += info.st_size
                need(total <= MAX_BYTES, "A2 result budget")
                files.append({"path":name,"size":info.st_size,"sha256":sha256_file(stream,end)})
        except (FileNotFoundError, NotADirectoryError):
            expect(not clean, "contract file absent: " + name)
            absent.append(name)
    return {**binding,"contract_sha256":contract_hash,"complete":clean,"case_present":present,"files":files,"absent":absent,
            "levels":levels,"checkpoint":checkpoint,"extras":extras,
            "extras_absent":sorted(name for name, found in extras.items() if not found),
            "unverified":unverified(root, extras, checkpoint, clean),
            "retained_in_place":{"path":str(root if present else stage),"whole_case":present,
                                 "launch_output":launch_output(stage, end)},
            "reason":"" if clean else "writer did not exit cleanly" if present else "stopped before case was created"}


def sha256_file(stream, deadline):
    digest = sha256()
    for block in iter(lambda: stream.read(1024*1024), b""):
        need(time.time() < deadline, "original custody deadline")
        digest.update(block)
    return digest.hexdigest()


def stream_archive(where, receipt, output):
    manifest = pinned(where/"result-manifest.json", 1_048_576)
    need(sha256(manifest).hexdigest() == receipt["manifest_sha256"], "original retained manifest")
    body = decode(manifest)
    terminal = receipt["terminal"]
    need(body["global_job_id"] == terminal["global_job_id"] and body["result_bytes"] == terminal["result_bytes"]
         and body["invocation_id"] == terminal["invocation_id"], "same native archive receipt")
    with tarfile.open(fileobj=output, mode="w|", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        archive.addfile(info, io.BytesIO(manifest))
        for row in body["files"]:
            with artifact(Path(receipt["original_result"]), row["path"]) as (stream, st):
                need(st.st_size == row["size"], "follow only the original sealed result list")
                item = tarfile.TarInfo("result/" + row["path"])
                item.size = st.st_size
                archive.addfile(item, stream)

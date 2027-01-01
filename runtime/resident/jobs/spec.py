"""One job, written once: what to run, with what, where to, and until when. Both sites and every tool read the same JSON through this file.

Standard library, Python 3.9. No path, host or account of a site is in here; the limits and the environments come from catalog.json."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

SCHEMA = "agent-infra.job/1"


def _csv(raw):
    return tuple(x.strip() for x in raw.split(",") if x.strip() and not x.strip().startswith("@" * 2))


def _load_catalog_allowlist():
    candidates = []
    if os.environ.get("AGENT_INFRA_JOB_CATALOG"):
        candidates.append(Path(os.environ["AGENT_INFRA_JOB_CATALOG"]))
    here = globals().get("__file__")
    if here:
        resolved = Path(here).resolve()
        candidates.append(resolved.with_name("catalog.json"))
        if len(resolved.parents) >= 4:
            repo_root = resolved.parents[3]
            candidates.append(repo_root / "config/dual-host-example/resident/jobs/catalog.json")
            candidates.append(repo_root / "config/mac-nodeb/resident/jobs/catalog.json")
    for path in candidates:
        if path.is_file():
            try:
                cat = json.loads(path.read_text(encoding="utf-8"))
                teams = tuple(dict.fromkeys(t for lane in cat.get("lanes", ()) for t in lane.get("teams", ())))
                sites = tuple(dict.fromkeys(lane["site"] for lane in cat.get("lanes", ()) if "site" in lane))
                if teams and sites:
                    return teams, (*sites, "any"), sites
            except (OSError, ValueError, KeyError, TypeError):
                pass
    teams = _csv("@@ALLOWED_TEAMS@@") or ("team-alpha", "team-beta")
    nodes = _csv("@@ALLOWED_NODES@@") or ("Remote", "Mac", "any")
    sites = tuple(n for n in nodes if n != "any") or ("Remote", "Mac")
    if "any" not in nodes:
        nodes = (*nodes, "any")
    return teams, nodes, sites


TEAMS, NODES, SITES = _load_catalog_allowlist()
IN, OUT, TMP = "/job/in", "/job/out", "/job/tmp"        # the same three folders in every environment; the command starts in OUT
FIELDS = ("schema", "team", "requester", "key", "run", "authority", "priority", "command", "variables", "environment", "inputs", "outputs", "resources", "node", "retention", "finish_by", "not_submitted_elsewhere")
RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}")
KEY = re.compile(r"[#A-Za-z0-9][A-Za-z0-9_.:/#-]{0,127}")
PERSON = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{1,79}")         # the address the usage receipt goes to, for example orca_session_id:…
REF = re.compile(r"(?:msg_[0-9a-f]{12}|e[0-9]{3,12})")
SHA = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z][a-z0-9-]{2,64}")
VARIABLE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
PART = re.compile(r"[A-Za-z0-9_.+-]{1,100}")
MIB = 2 ** 20
# set by the runner; a job that names one of them is refused
RESERVED = {"PATH", "HOME", "TMPDIR", "LANG", "JOB_IN", "JOB_OUT", "JOB_CPUS", "JOB_STOP_AT", "JOB_HOST_PIDNS"}


class Refused(ValueError):
    """The specification itself is wrong. Nothing was written and nothing was sent."""


class Unsupported(ValueError):
    """The specification is right, but this cannot be run as it stands. Each gap is one plain sentence."""

    def __init__(self, gaps):
        super().__init__("not supported: " + "; ".join(gaps))
        self.gaps = list(gaps)


def need(ok, why):
    if not ok:
        raise Refused(why)
    return ok


def _once(pairs):
    row = {}
    for name, value in pairs:
        need(name not in row, "a field is given twice: " + name)
        row[name] = value
    return row


def decode(raw):
    return json.loads(raw, object_pairs_hook=_once, parse_constant=lambda word: need(False, "not a number: " + word))


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def whole(value, low, high):
    return type(value) is int and low <= value <= high


def text(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def fields(row, names, what):
    need(type(row) is dict and set(row) == set(names), f"{what}: exactly the fields {', '.join(names)}")


def relative(value, what):
    need(type(value) is str and len(value) <= 300, what + ": a relative path")
    path = PurePosixPath(value)
    need(path.as_posix() == value and not path.is_absolute() and 1 <= len(path.parts) <= 12
         and all(p not in (".", "..") and text(p, PART) for p in path.parts), what + ": a plain relative path, no '..'")
    return value


def apart(rows, what):
    """No two names that a disk without upper and lower case takes for one, and no file where another needs a folder."""
    names = sorted(PurePosixPath(row["path"].lower()).parts for row in rows)
    for one, two in zip(names, names[1:]):
        need(two[:len(one)] != one, f"{what} {'/'.join(two)}: two names that fall together")


def retention(k):
    need(type(k) is dict and k.get("policy") in ("protect", "on_pressure", "after_days", "disposable"), "retention: protect, on_pressure, after_days or disposable")
    if k["policy"] == "after_days":
        fields(k, ("policy", "days", "starts_at"), "retention")
        need(whole(k["days"], 1, 3650) and k["starts_at"] in ("terminal-and-last-write", "business-accepted"), "retention: days and starts_at")
    else:
        fields(k, ("policy",), "retention")
    return k


def parse(raw):
    """The checked specification. Raises Refused with the first thing that is wrong."""
    need(0 < len(raw) <= MIB, "the specification is empty or over 1 MiB")
    try:
        s = decode(raw)
    except ValueError as problem:
        raise Refused("not JSON: " + str(problem)) from None
    fields(s, FIELDS, "job")
    need(s["schema"] == SCHEMA and s["team"] in TEAMS and s["node"] in NODES, "schema, team or node")
    need(text(s["requester"], PERSON) and text(s["key"], KEY) and text(s["run"], RUN), "requester, key or run")
    a = s["authority"]
    fields(a, ("request_ref", "business_ref", "not_before", "not_after"), "authority")
    need(text(a["request_ref"], REF) and text(a["business_ref"], REF), "authority: request_ref and business_ref are msg_… or e…")
    need(whole(a["not_before"], 1, 2 ** 40) and whole(a["not_after"], 1, 2 ** 40) and a["not_before"] < a["not_after"], "authority: not_before < not_after, UTC seconds")
    need(whole(s["priority"], -100, 100), "priority: -100 to 100")
    need(type(s["command"]) is list and 1 <= len(s["command"]) <= 256 and all(type(w) is str and w and "\0" not in w for w in s["command"])
         and sum(map(len, s["command"])) <= 32768, "command: a list of arguments, not a shell line")
    need(type(s["variables"]) is dict and len(s["variables"]) <= 64 and all(text(k, VARIABLE) and k not in RESERVED and type(v) is str and "\0" not in v and len(v) <= 4096
         for k, v in s["variables"].items()), "variables: NAME to text, none that the runner sets")
    need(text(s["environment"], NAME), "environment: a name from the catalogue")
    seen = set()
    need(type(s["inputs"]) is list and len(s["inputs"]) <= 2000, "inputs: at most 2000 files")
    for row in s["inputs"]:
        fields(row, ("path", "bytes", "sha256", "at", "source"), "input")
        name = relative(row["path"], "input")
        need(name not in seen and whole(row["bytes"], 0, 2 ** 40) and text(row["sha256"], SHA) and row["at"] in SITES
             and type(row["source"]) is str and row["source"].startswith("/") and ".." not in PurePosixPath(row["source"]).parts, "input " + name + f": bytes, sha256, at ({' or '.join(SITES)}) and an absolute source")
        seen.add(name)
    apart(s["inputs"], "input")
    seen = set()
    need(type(s["outputs"]) is list and 1 <= len(s["outputs"]) <= 500, "outputs: 1 to 500 files")
    for row in s["outputs"]:
        fields(row, ("path", "required", "max_bytes", "return"), "output")
        name = relative(row["path"], "output")
        need(name not in seen and type(row["required"]) is bool and type(row["return"]) is bool and whole(row["max_bytes"], 1, 2 ** 40), "output " + name + ": required, max_bytes and return")
        seen.add(name)
    apart(s["outputs"], "output")
    r = s["resources"]
    unit = "seconds" if type(r) is dict and "seconds" in r else "minutes"      # one of the two is written; the returned job always has both
    fields(r, ("cpus", "memory_mib", "disk_mib", unit), "resources")
    need(whole(r["cpus"], 1, 1024) and whole(r["memory_mib"], 256, 2 ** 22) and whole(r["disk_mib"], 96, 2 ** 24)
         and whole(r[unit], 1, 30 * 24 * 60 * (60 if unit == "seconds" else 1)), "resources: whole numbers")
    r["seconds"], r["minutes"] = (r["seconds"], -(-r["seconds"] // 60)) if unit == "seconds" else (r["minutes"] * 60, r["minutes"])
    retention(s["retention"])
    need(whole(s["finish_by"], a["not_before"] + 1, a["not_after"]), "finish_by: UTC seconds inside the authority")
    need(s["not_submitted_elsewhere"] is True, "not_submitted_elsewhere: true, the team's word that this task was not and will not be given to another entry")
    return s


def place(s, catalogue, now):
    """(site, lane) that can take this job, the first that fits. Raises Unsupported with every gap of every place it may go to."""
    env = catalogue["environments"].get(s["environment"])
    if env is None:
        raise Unsupported([f"environment {s['environment']} is not in the catalogue"])
    if now >= s["authority"]["not_after"] or now < s["authority"]["not_before"]:
        raise Unsupported(["the authority is not valid now"])
    r, gaps = s["resources"], []
    for lane in catalogue["lanes"]:
        if s["node"] not in ("any", lane["site"]):
            continue
        name, limit, mine = f"{lane['site']} {lane['name']}", lane["limits"], []
        if s["environment"] not in lane["environments"]:
            mine.append(f"environment {s['environment']} is not installed there")
        if (lane["site"], lane["name"]) == ("NODEB", "short") and r["memory_mib"] > 24576:
            lock = env.get("NODEB", {}).get("lock")
            if s["environment"] != "@@SCORE_ENV@@" or not lock or lock.get("main") != "physical-score.lock":
                mine.append("over 24576 MiB requires the scoring environment and its main lock")
        if s["team"] not in lane["teams"]:
            mine.append(f"team {s['team']} is not admitted there")
        mine += [f"{field} {r[field]}, at most {limit[field]}" for field in ("cpus", "memory_mib", "disk_mib") if r[field] > limit[field]]
        longest = limit["seconds"] if "seconds" in limit else limit["minutes"] * 60
        if r["seconds"] > longest:
            mine.append(f"{r['seconds']} seconds, at most {longest}")
        if sum(row["bytes"] for row in s["inputs"]) > r["disk_mib"] * MIB:
            mine.append("the inputs alone are larger than disk_mib")
        if now + r["seconds"] + lane["overhead_seconds"] > s["finish_by"]:
            mine.append("it cannot finish by finish_by any more")
        if any(row["at"] != lane["site"] and not lane["receives"] for row in s["inputs"]):
            mine.append("inputs of the other site cannot be sent there")
        returned = [row["max_bytes"] for row in s["outputs"] if row["return"]]
        if returned and (max(returned) > lane["return_each_bytes"] or sum(returned) > lane["return_bytes"]):
            mine.append(f"returned files: at most {lane['return_each_bytes']} bytes each and {lane['return_bytes']} together; set return to false for larger ones, they stay on the site")
        if not mine:
            return lane["site"], lane["name"]
        gaps += [name + ": " + gap for gap in mine]
    raise Unsupported(gaps or [f"no lane on {s['node']}"])


def collect(s, root):
    """The declared outputs as they lie in root: plain files within their size, with their digests. Anything else that the job left is not listed."""
    root, rows = Path(root).resolve(strict=True), []
    for row in sorted(s["outputs"], key=lambda row: row["path"]):
        name, path = row["path"], root / row["path"]
        if not os.path.lexists(path):
            need(not row["required"], "required output is missing: " + name)
            continue
        info = path.lstat()
        need(path.parent.resolve(strict=True) == path.parent and stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "output is not a plain file: " + name)
        need(info.st_size <= row["max_bytes"], f"output {name} has {info.st_size} bytes, at most {row['max_bytes']} declared")
        rows.append({"path": name, "bytes": info.st_size, "sha256": file_digest(path), "return": row["return"]})
        after = path.lstat()
        need((after.st_size, after.st_mtime_ns, after.st_ino) == (info.st_size, info.st_mtime_ns, info.st_ino), "output changed while it was read: " + name)
    return rows


def file_digest(path):
    seen = hashlib.sha256()
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as stream:
        for chunk in iter(lambda: stream.read(MIB), b""):
            seen.update(chunk)
    return seen.hexdigest()

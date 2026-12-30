"""What a finished long job of declared-command left behind, read again outside its sandbox. It says that the declared files are there, within
their size and unchanged since the job ended. It says nothing about whether they are right; that is the team's own check."""
import importlib.util
import json
from pathlib import Path

from coexist import need
from joint import directory, pinned
from long_resources import BASE
from long_ticket import digest
from protected_io import artifact

HERE = Path(__file__).resolve().parent
SPEC = "@@PIN_JOB_SPEC@@"


def specification():
    raw = pinned(HERE / "spec.py", 131072)
    need(digest(raw) == SPEC, "installed file differs: spec.py")
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("@@NAMESPACE@@_job_spec", loader=None))
    exec(compile(raw, str(HERE / "spec.py"), "exec"), module.__dict__)
    return module


S = specification()


def check(verified):
    o = verified[0]
    folder = directory(BASE / "authority/approvals" / o["run"])
    s = S.parse(pinned(folder / "input.json", 2**20))
    raw = pinned(folder / "acceptance.json", 2**20)
    need(digest(raw) == o["acceptance_sha256"] and json.loads(raw) == {"schema": "agent-infra.accept/1", "run": o["run"], "outputs": s["outputs"]}, "another output list")
    return s


def verify(verified, case):
    s = check(verified)
    signed = artifact(directory(case), "manifest.json", 2**20)
    raw = (case / "manifest.json").read_bytes()
    need(digest(raw) == signed["sha256"], "changed output list")
    kept, reason = json.loads(raw), None
    try:
        files = S.collect(s, case / "out")
        if (kept["run"], kept["exit"], kept["files"]) != (s["run"], 0, files):
            reason = "the outputs are no longer those that the job left"
    except (OSError, ValueError) as problem:
        files, reason = [], str(problem)[:300]
    return dict(run=s["run"], accepted=reason is None, reason=reason, manifest_sha256=signed["sha256"], files=files,
                usage={name: kept[name] for name in ("started_at", "ended_at", "wall_seconds", "cpu_seconds")})

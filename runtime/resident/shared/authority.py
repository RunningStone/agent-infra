"""Home-issued policy and per-ticket issuer evidence. Both hosts read protected copies."""
import importlib.util
from pathlib import Path
import os
import sys

from order_model import (PERSON, RUN, SHA, approval, decode, digest, exact, reject, request, shaped)
from protected_io import directory, object_file, read

HOME_BASE = "/@@RESIDENT_DOTDIR@@/@@GENERATION@@/supervisor-retry-02/eval-declared"
SITE_BASE = Path("@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb-eval")
SYSTEM_HOME = Path.home() / HOME_BASE.removeprefix("/") / "authority"
SYSTEM_SITE = SITE_BASE / "authority"


def policy(base):
    uid = os.getuid()
    root = directory(base, uid)
    sealed = read(root / "policy.json", 32768, uid, 0o400)
    pin = read(directory(root.parent / "code", uid) / "policy.sha256", 80, uid, 0o400).decode("ascii").strip()
    reject(shaped(pin, SHA) and pin == digest(sealed), "Home-protected workflow policy digest")
    row = decode(sealed)
    exact(row, ("schema", "eval_identities", "workflows"), "Home policy")
    reject(row["schema"] == "@@NAMESPACE@@.eval-policy/1" and type(row["eval_identities"]) is list
           and 1 <= len(row["eval_identities"]) <= 32
           and all(shaped(v, PERSON) for v in row["eval_identities"]) and type(row["workflows"]) is dict,
           "protected Home policy")
    return row


def permit(base, run):
    reject(shaped(run, RUN), "original Run identifier")
    allowed = policy(base)
    uid = os.getuid()
    folder = directory(directory(base / "approvals", uid) / run, uid)
    raw = read(folder / "request.json", 16384, uid, 0o400)
    order = request(decode(raw))
    ticket = read(folder / "approval.json", 4096, uid, 0o400)
    a = approval(decode(ticket), order, digest(raw), allowed["eval_identities"])
    reject(order["run"] == run, "approval storage key")
    env = allowed["workflows"].get(order["workflow"])
    exact(env, ("environment", "backend", "image_id", "module_sha256"), "workflow disabled or manifest invalid")
    reject(order["environment"] == env["environment"] and shaped(env["module_sha256"], SHA)
           and ((env["backend"] == "container" and type(env["image_id"]) is str
                 and env["image_id"].startswith("sha256:") and shaped(env["image_id"][7:], SHA))
                or (env["backend"] == "host-systemd" and env["image_id"] is None)),
           "approved workflow backend, image and module required")
    return order, a, digest(raw + ticket), env


def load_workflow(root, order, env, owner):
    name = order["workflow"]
    module = directory(root / "workflows", owner) / (name + ".py")
    raw = read(module, 32768, owner)
    reject(digest(raw) == env["module_sha256"], "workflow module digest")
    # Compile the bytes already inspected. Imports are from the standard library
    # or files in the sealed, operator-owned execution package.
    spec = importlib.util.spec_from_loader("@@NAMESPACE@@_workflow_" + name.replace("-", "_"), loader=None)
    loaded = importlib.util.module_from_spec(spec)
    loaded.__file__ = str(module)
    sys.modules[spec.name] = loaded
    exec(compile(raw, str(module), "exec"), loaded.__dict__)
    loaded.validate(order)
    return loaded

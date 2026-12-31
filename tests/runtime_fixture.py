"""Expand the public site constants before importing or executing runtime scripts."""
import os
import shutil
import tempfile
from pathlib import Path

from integration.sites import runtime_source
from integration.render import PLACEHOLDER, ROOT, read_env

SITE = ROOT / "config/dual-host-example"
CONSTANTS = read_env(SITE / "site-vars.env")
if os.getuid():
    CONSTANTS["MAC_OPERATOR_UID"] = str(os.getuid())
_SANDBOX = tempfile.TemporaryDirectory(prefix="runtime-tests-")
RUNTIME = Path(_SANDBOX.name).resolve() / "runtime"


def expand(source, destination):
    text = runtime_source(Path(source).read_text(), CONSTANTS)
    content = PLACEHOLDER.sub(lambda match: CONSTANTS.get(match[1], match[0]), text)
    Path(destination).write_text(content)
    shutil.copymode(source, destination)


shutil.copytree(ROOT / "runtime", RUNTIME, copy_function=expand, ignore=shutil.ignore_patterns("__pycache__"))
shutil.copyfile(SITE / "resident/remote/long-lane/code/bookings.json", RUNTIME / "resident/remote/eval-long/code/bookings.json")
shutil.copyfile(SITE / "resident/remote/cfd_pack_plan.py", RUNTIME / "resident/remote/nodeb-eval/code/cfd_pack_plan.py")

shutil.copyfile(SITE / "resident/receipts/settings.json", RUNTIME / "resident/receipts/settings.json")
switch_values = {**CONSTANTS, **read_env(SITE / "fixture.private.env")}
for source in (SITE / "dev-slot/switch").iterdir():
    if source.is_file():
        target = RUNTIME / "dev-slot/switch" / source.name
        target.write_text(PLACEHOLDER.sub(lambda match: switch_values[match[1]], source.read_text()))
        shutil.copymode(source, target)

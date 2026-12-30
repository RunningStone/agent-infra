"""May a ticket of 16 GiB or more begin? The external peer heavy-workload line must have written, for this very time, that it starts nothing here,
and the heavy work before must be gone. Asked under site.lock by both lanes, when a ticket is looked at, when it is opened and again when it starts.

There is one answer for every way in which this is not so: the same name and the time that has to be covered. It is never an error, because the
ticket is good and only has to wait. How a letter is read is the scorer's own rule, run from its installed file and not written down here again.
When no external scorer workflow is configured for the site, the written-letter check is skipped.
A development seat is not looked at: no single command in it reaches this size."""
import importlib.util
import json
import os
import time

import bookings
import site_pool
from given_back import heavy, standing
from long_resources import BASE, UID
from order_model import MIB
from original_entrance import OriginalEntrance
from protected_io import directory, read


def _cfg(value, default):
    return default if value.startswith("@" * 2) and value.endswith("@" * 2) else value


NAME = _cfg("@@EXTERNAL_CLEARANCE_NAME@@", "external-peer-clearance")
SCORER_WORKFLOW = _cfg("@@EXTERNAL_SCORER_WORKFLOW@@", "none")
PEER_LABEL = _cfg("@@EXTERNAL_PEER_LABEL@@", "外部同伴重任务")
MODULE_NAME = _cfg("@@NAMESPACE@@", "agentinfra") + "_external_clearance"
BAD = "来信读不出或不合格"
DAY = 86400                                         # the longest that the tool which writes the letter accepts


def scorer():
    path = directory(site_pool.SHORT_ROOT / "code/workflows", UID) / SCORER_WORKFLOW
    read(path, 32768, UID)                          # a plain file of ours that nobody else can write
    spec = importlib.util.spec_from_file_location(MODULE_NAME, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def letter(now, until):
    """None, or what is wrong with the letter that is there. It is read once, and everything is asked of those bytes."""
    if not SCORER_WORKFLOW or SCORER_WORKFLOW == "none":
        return None
    try:
        rules = scorer()
        path = rules.STATE / "clearance.json"
        if not os.path.lexists(path):
            return "没有来信"
        raw = rules.protected(path, 4096)
        rules.protected = lambda *_: raw            # so its own rules see this letter too, whatever is put in its place meanwhile
        said = rules.clearance(now, until - now)
        if said is not None:
            return "没有来信" if said == NAME + "-missing" else "来信盖不到"
        row = json.loads(raw)
        return None if row["not_after"] - row["not_before"] <= DAY else "来信写的时段超过一天，不是当次的"
    except Exception:                               # whatever is wrong with it, it is no letter
        return BAD


def ahead(run, now):
    """The heavy work that is not shown to be gone: other tickets of ours, and what the original entrance still has standing."""
    found = [f"{folder.name}（{why}）" for base in (site_pool.SHORT_ROOT, BASE) for folder, why in standing(base) if folder.name != run and heavy(base, folder.name)]
    return found + OriginalEntrance(bookings.COMMITMENTS).heavy(now, site_pool.HEAVY * MIB)


def words(until, why):
    return "%s: 缺%s当次的书面空档，要从现在盖到 %s UTC（%s）" % (NAME, PEER_LABEL, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(until)), why)


def unread(until):
    """The same wait for a ticket whose own workflow fell over the letter. None if the letter is not the trouble."""
    return words(until, BAD) if letter(int(time.time()), until) == BAD else None


def gap(run, until):
    now = int(time.time())
    why = letter(now, until)
    if why is None:
        try:
            names = ahead(run, now)
            why = "前面的重任务还没退：" + "，".join(names)[:120] if names else None
        except (OSError, ValueError, KeyError, TypeError):
            why = "前面有没有重任务读不出"
    return why and words(until, why)

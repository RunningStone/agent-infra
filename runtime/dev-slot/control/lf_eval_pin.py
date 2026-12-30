"""The @@DEFAULT_TEAM@@ programs that keep off a seat wherever it is in the pool, and wait for it without using up a ticket. Each is named with the
place where @@DEFAULT_TEAM@@ runs it, below the generation folder, and with its digest in this release, worked out when the release is rendered.
While one of them is missing, elsewhere or of another version, the site gives out the first four cores only, which every version of
@@DEFAULT_TEAM@@'s programs keeps off, and the Mac opens no seat. This holds half way through an installation and half way back."""
import os
import stat
from hashlib import sha256

FILES = dict(
    nodeb={"eval-long/code/lf_eval_light.py": "@@PIN_EVAL_LIGHT@@",
          "eval-long/code/lf_fixed_cores.py": "@@PIN_EVAL_FIXED_CORES@@",
          "eval-long/code/site_pool.py": "@@PIN_EVAL_SITE_POOL@@",
          "eval-long/code/pool.py": "@@PIN_EVAL_POOL@@",
          "eval-long/code/peer_usage.py": "@@PIN_EVAL_PEER_USAGE@@",
          "eval-long/code/dev_hooks.py": "@@PIN_EVAL_DEV_HOOKS@@",
          "eval-long/code/trial_budget.py": "@@PIN_EVAL_TRIAL_BUDGET@@",
          "eval-long/code/long_resources.py": "@@PIN_EVAL_LONG_RESOURCES@@",
          "eval-long/code/long_site.py": "@@PIN_EVAL_LONG_SITE@@",
          "nodeb-eval/code/site_runner.py": "@@PIN_EVAL_SITE_RUNNER@@",
          "jobs/code/receive.py": "@@PIN_EVAL_RECEIVE@@"},
    mac={"supervisor-retry-02/a2-v2/long_supervisor.py": "@@PIN_EVAL_LONG_SUPERVISOR@@",
         "supervisor-retry-02/a2-v2/long_entry.py": "@@PIN_EVAL_LONG_ENTRY@@",
         "supervisor-retry-02/a2-v2/long_rpc.py": "@@PIN_EVAL_LONG_RPC@@",
         "supervisor-retry-02/a2-v2/long_bind.py": "@@PIN_EVAL_LONG_BIND@@",
         "supervisor-retry-02/eval-declared/code/lane.py": "@@PIN_EVAL_LANE@@",
         "supervisor-retry-02/eval-declared/code/drive.py": "@@PIN_EVAL_DRIVE@@"})


def differing(site, root):
    """Those that are not here as this release has them. Read anew each time: a file can go back while this program runs."""
    late = []
    for name, sha in FILES[site].items():
        try:
            with os.fdopen(os.open(root/name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
                same = stat.S_ISREG(os.fstat(f.fileno()).st_mode) and sha256(f.read()).hexdigest() == sha
        except OSError:
            same = False
        if not same:
            late.append(name)
    return late

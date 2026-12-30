"""Borrow the A2 starter ancestry/stdout proof, then wait for the exact NODEB result."""
import os
from pathlib import Path
import sys
import time

from native_wait import read_sealed
from order_model import GEN, GLOBAL, MARKER, RUN, SLOT, matches, native_ad, reject

MOUNT = Path("/run/@@NAMESPACE@@/admission")


def wrap(starter):
    starter.require(sys.argv == [starter.HERE, *starter.ARGUMENTS])
    starter.require(os.statvfs(MOUNT).f_flag & os.ST_RDONLY)
    with starter.opened(str(MOUNT), starter.DIRECTORY) as exported:
        info = os.fstat(exported)
        reject(info.st_uid == 0 and not info.st_mode & 0o022, "trusted NODEB read-only export")
        with starter.verified_io(os.getpid(), marker=MARKER) as (scratch, identities):
            tag = starter.projected_ad(scratch, ".job.ad", {"cirunid", "globaljobid"})
            run, job = tag["cirunid"], tag["globaljobid"]
            reject(RUN.fullmatch(run) and GLOBAL.fullmatch(job), "exact Run and native job")
            ticket, _ = read_sealed(exported, "eval-" + run + "-grant.json")
            expected = {key.lower(): value for key, value in native_ad(ticket["scope"]).items()}
            expected.update(globaljobid=job, procid=0)
            actual = starter.projected_ad(scratch, ".job.ad", expected.keys())
            machine = starter.projected_ad(scratch, ".machine.ad", {"name", "@@NAMESPACE@@generation"})
            starter.require(all(os.path.samestat(os.fstat(fd), item) for fd, item in enumerate(identities)))
            reject(matches(actual, expected) and matches(machine, {"name": SLOT, "@@NAMESPACE@@generation": GEN})
                   and ticket["job"] == job and ticket["scope"]["run"] == run
                   and time.time() < ticket["starts_by"] <= ticket["return_by"] <= ticket["deadline"],
                   "approved exact slot, inputs and host budget")
        while time.time() < ticket["return_by"]:
            try:
                result, raw = read_sealed(exported, "eval-" + run + "-terminal.json")
            except FileNotFoundError:
                time.sleep(.5)
                continue
            reject(matches(result, {"schema": "@@NAMESPACE@@.eval-terminal/1", "run": run, "job": job, "slot": SLOT,
                                    "contract": ticket["scope"]["contract"]}) and result["outcome"] in ("ok", "failed"),
                   "wrong job terminal receipt")
            starter.require(os.path.samestat(os.fstat(1), identities[1]))
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
            return 0 if result["outcome"] == "ok" else 65
    raise ValueError("no proved terminal result before return deadline")

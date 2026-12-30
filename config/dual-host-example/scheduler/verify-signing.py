"""Check production signing mount metadata and effective HTCondor paths without exporting secrets."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

KEYS = Path("/run/agent-infra-prod-signing")
POOL_SOURCE = Path("/etc/condor/passwords-orig.d")
POOL_COPY = Path("/etc/condor/passwords.d/POOL")
IDS = ("EP_NODE_A_PROD_V1", "EP_NODE_B_PROD_V1")


def need(valid, reason):
    if not valid:
        raise ValueError(reason)


def metadata(path, mode, directory=False):
    item = path.lstat()
    shape = stat.S_ISDIR if directory else stat.S_ISREG
    need(shape(item.st_mode) and item.st_uid == item.st_gid == 0 and stat.S_IMODE(item.st_mode) == mode
         and (directory or (item.st_nlink == 1 and 0 < item.st_size <= 4096)),
         "unexpected root credential metadata")
    return dict(uid=0, gid=0, mode=f"{mode:04o}", regular=not directory)


def read_only(path):
    rows = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    matches = [parts for parts in rows if len(parts) > 6 and parts[4] == str(path)]
    need(len(matches) == 1 and "ro" in matches[0][5].split(","), "credential mount is not independently read-only")


def config(subsystem, name):
    return subprocess.check_output(
        ["/usr/bin/condor_config_val", "-subsystem", subsystem, name],
        timeout=4, stderr=subprocess.DEVNULL, text=True).strip()


def collector_config(expected):
    for _ in range(6):
        try:
            result = subprocess.check_output(
                ["/usr/bin/condor_config_val", "-collector", "-address", "<@@CM_ADDRESS@@:9618>", *expected],
                timeout=2, stderr=subprocess.DEVNULL, text=True)
            need(result.splitlines() == list(expected.values()), "running Collector signing macros differ")
            return expected
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            time.sleep(0.3)
    raise ValueError("running Collector did not confirm its signing macros")


def verify(active):
    need(sys.platform == "linux" and os.geteuid() == os.getegid() == 0, "requires root inside the named CM image")
    read_only(KEYS)
    read_only(POOL_SOURCE)
    root = metadata(KEYS, 0o700, directory=True)
    need(sorted(item.name for item in KEYS.iterdir()) == list(IDS), "unexpected production signing entries")
    keys = {name: metadata(KEYS / name, 0o600) for name in IDS}
    need(sorted(item.name for item in POOL_SOURCE.iterdir()) == ["POOL"],
         "legacy source has additional entries that require an explicit preservation plan")
    source = metadata(POOL_SOURCE / "POOL", 0o600)
    row = dict(mode="active" if active else "stage", key_target=str(KEYS), key_root=root, key_files=keys,
               key_mount_read_only=True, legacy_source=str(POOL_SOURCE), legacy_source_meta=source,
               legacy_source_read_only=True)
    if active:
        legacy = metadata(POOL_COPY, 0o600)
        same = subprocess.run(["/usr/bin/cmp", "-s", "--", str(POOL_SOURCE / "POOL"), str(POOL_COPY)],
                              timeout=4, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        need(same.returncode == 0, "legacy POOL seed and effective file differ")
        expected = dict(SEC_PASSWORD_DIRECTORY=str(KEYS), SEC_PASSWORD_FILE=str(POOL_COPY),
                        SEC_TOKEN_POOL_SIGNING_KEY_FILE=str(POOL_COPY), TRUST_DOMAIN="compute.internal")
        need({p: config("COLLECTOR", p) for p in expected} == expected, "effective Collector key configuration differs")
        need(config("NEGOTIATOR", "SEC_PASSWORD_DIRECTORY") == str(POOL_COPY.parent),
             "named signing directory unexpectedly applies to another CM daemon")
        row.update(legacy_pool_path=str(POOL_COPY), legacy_pool_meta=legacy, legacy_pool_same=True,
                   collector=collector_config(expected))
    return row


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("stage", "active"))
    a = p.parse_args()
    try:
        print(json.dumps(verify(a.mode == "active"), sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        p.exit(1, f"CM credential boundary refused: {error}\n")

"""Replace the shared gate file so that the Submit container always reads complete old bytes or complete new bytes.

After os.replace() the old inode is gone while the guest's virtiofs still resolves the name to it: for up to one second every
open gives ENOENT, and every condor tool there exits 1 because its configuration includes this file. Swapping the two names
keeps the old inode alive until the container has been seen to read the new bytes. Call under the original queue lock.
"""
import ctypes
import os
from pathlib import Path
import subprocess
import time

SWAP = 2                                            # renameatx_np RENAME_SWAP, macOS
MOUNTED = os.environ.get("AGENT_INFRA_GATE_MOUNT", "/run/agent-infra-admission/gate.conf")
SHOW = ("import os,sys\nwith open(sys.argv[1],'rb') as f:\n"
        " sys.stdout.buffer.write(str(os.fstat(f.fileno()).st_mtime_ns).encode()+b'\\n'+f.read())")     # which file, not only which bytes
LEFT = ".gate.conf.swapped-"                        # beside gate/, so the container's directory never shows it


def exchange(path, data):
    """path = <resident folder>/gate/gate.conf. Returns with the new bytes under path and the old file kept beside gate/."""
    spare = path.parent.parent/(LEFT + str(time.time_ns()))
    with os.fdopen(os.open(spare, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444), "wb") as stream:
        os.fchmod(stream.fileno(), 0o444)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.renameatx_np
    call.argtypes, call.restype = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint], ctypes.c_int
    if call(-2, os.fsencode(spare), -2, os.fsencode(path), SWAP):       # -2 is AT_FDCWD
        code = ctypes.get_errno()
        spare.unlink()
        raise OSError(code, os.strerror(code), str(path))
    for folder in (path.parent, path.parent.parent):
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def gate_mount(site_dir=None):
    if os.environ.get("AGENT_INFRA_GATE_MOUNT"):
        return os.environ["AGENT_INFRA_GATE_MOUNT"]
    site_dir = site_dir or os.environ.get("AGENT_INFRA_SITE_DIR")
    if site_dir:
        for name in ("site-vars.env", "site.env"):
            config = Path(site_dir) / name
            if config.is_file():
                for line in config.read_text(encoding="utf-8").splitlines():
                    if line.startswith("GATE_MOUNT="):
                        return line.partition("=")[2]
    return MOUNTED


def settled(client, path, seconds=5, mounted=None, *, site_dir=None):
    """Before condor_reconfig: wait until the container reads the new bytes twice in a row, then drop the old files."""
    mounted = mounted or gate_mount(site_dir)
    written, end, same = str(path.stat().st_mtime_ns).encode() + b"\n" + path.read_bytes(), time.monotonic() + seconds, 0
    while True:
        try:
            seen = client.command(["container", "exec", "--user", "0:0", client.p["submit_id"], "/usr/bin/python3", "-IBS", "-c", SHOW, mounted])
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            seen = None
        same = same + 1 if seen == written else 0
        if same == 2:
            break
        if time.monotonic() >= end:
            raise ValueError("the submit container does not show the new gate file")
        if not same:
            time.sleep(.1)
    for old in path.parent.parent.glob(LEFT + "*"):
        old.unlink()

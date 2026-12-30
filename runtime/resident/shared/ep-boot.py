#!/usr/bin/python3 -IBS
"""Boot only the restricted native EP, with cold admission closed."""
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys

CLOSED = b"@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n@@NAMESPACE_UPPER@@RunId = UNDEFINED\n@@NAMESPACE_UPPER@@JobGlobalId = UNDEFINED\n@@NAMESPACE_UPPER@@Cluster = -1\n"


def locked(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        view = os.fstat(f.fileno())
        if not stat.S_ISREG(view.st_mode) or view.st_mode & 0o222 or view.st_size > 8192:
            raise ValueError("unsealed cold gate")
        return f.read(8193)


def main():
    if os.geteuid() != 64 or os.getegid() != 64 or os.uname().nodename != "@@REMOTE_MACHINE@@":
        raise ValueError("NODEB native EP identity")
    if locked("/run/@@NAMESPACE@@/admission/99-gate.conf") != CLOSED:
        raise ValueError("NODEB EP cold start requires closed gate")
    if locked("/run/@@NAMESPACE@@/a2-admission/99-gate.conf") != b'@@NAMESPACE_UPPER@@LongAdmission = FALSE\n@@NAMESPACE_UPPER@@LongUntil = 0\n@@NAMESPACE_UPPER@@LongRun = UNDEFINED\n@@NAMESPACE_UPPER@@LongContract = UNDEFINED\n@@NAMESPACE_UPPER@@LongGlobal = UNDEFINED\n@@NAMESPACE_UPPER@@LongCluster = -1\n@@NAMESPACE_UPPER@@LongPriority = UNDEFINED\n':
        raise ValueError("NODEB A2 cold start requires closed gate")
    for name in ("log", "spool", "lock", "run", "run/shared-port"):
        Path("/state", name).mkdir(mode=0o700, exist_ok=True)
    os.environ["CONDOR_CONFIG"] = "/etc/@@NAMESPACE@@/ep.conf"
    master = subprocess.Popen(["/usr/sbin/condor_master", "-f"], close_fds=True)
    signal.signal(signal.SIGTERM, lambda *args: master.terminate() if master.poll() is None else None)
    return master.wait()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError):
        sys.exit("@@NAMESPACE@@ NODEB EP refused closed bootstrap")

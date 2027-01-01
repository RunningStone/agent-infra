"""Switch the idle Submit daemon between the two reviewed short duration rules."""
from pathlib import Path
import subprocess
import sys
import time


EXPANDED = "sha256:74ccaee39ce8b2ecd1195033463d2a241e9efea6374c069dfbc92bf0cbbd0ee9"


def change(call, verify_idle, wanted):
    from cut import LOCAL, SWAP, digest, require, verify_settings, verify_shadow
    from short_policy import ROLE, current_short, short_only

    old, new = short_only(), current_short()
    require("sha256:" + digest(new) == EXPANDED, "unexpected new HOLD bytes")
    variants = {"old": old, "new": new}
    check_only = wanted.startswith("check-")
    target = variants[wanted.removeprefix("check-")]

    def verify():
        require(call(["/bin/cat", LOCAL]) == target, "HOLD file differs")
        def loaded(*names):
            raw = call(["/usr/bin/condor_config_val", "-schedd", "-name", ROLE, *names])
            return [line.strip() for line in raw.decode("ascii").splitlines()]

        verify_settings(loaded, target, True)
        verify_shadow(call)
        verify_idle()

    verify_idle()
    current = call(["/bin/cat", LOCAL])
    require(current in variants.values(), "unexpected Submit HOLD policy")
    if check_only:
        verify()
        return
    if current == target:
        try:
            verify()
            return
        except (OSError, ValueError, subprocess.SubprocessError):
            pass                                    # an earlier swap may have stopped before reconfig
    else:
        call(["/usr/bin/python3", "-IBS", "-c", SWAP, digest(current), digest(target)], target)
    call(["/usr/sbin/condor_reconfig", "-name", ROLE, "-daemon", "schedd"])
    until = time.monotonic() + 6
    while True:
        try:
            verify()
            return
        except (OSError, ValueError, subprocess.SubprocessError):
            if time.monotonic() >= until:
                raise
            time.sleep(.25)


def main(admin, wanted, site):
    source = site / "resident/eval-limit/src"
    sys.path[:0] = [str(source), str(admin / "a2-v2")]
    from supervisor import Supervisor

    supervisor = Supervisor(admin)
    root = supervisor.docker + ["container", "exec", "--user", "0:0", "--env", "CONDOR_CONFIG=" + supervisor.p["submit_config"]]

    def call(argv, data=None):
        prefix = root + (["-i"] if data is not None else []) + [supervisor.p["submit_container_id"]]
        return subprocess.run(prefix + argv, input=data, stdin=subprocess.DEVNULL if data is None else None,
                              stdout=subprocess.PIPE, check=True, timeout=15).stdout

    def idle():
        supervisor.schedd()
        if supervisor.queue() or supervisor.pending() is not None:
            raise ValueError("the original native queue must be empty")

    change(call, idle, wanted)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]))

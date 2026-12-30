"""A new SSH login to NODEB, tried on its own before anything is asked of NODEB.

Tailscale lets a login pass for 12 hours after the owner approves one. After that a new login hangs until the owner approves again, and says so
in the line ASKED. That line, with no PASSED after it, is the only proof taken for "waits for the owner". Everything else counts as a real
failure: no route, a refusal, a lost connection, a hang without that line, or a hang after PASSED. The link that comes with the line is
never opened, kept or shown."""
import subprocess
import tempfile

ASKED = b"# Tailscale SSH requires an additional check."
PASSED = b"# Authentication checked with Tailscale SSH."
SECONDS = 5                     # one login; it takes a fraction of a second when it passes
PAUSE = 30                      # between two logins while the owner has not approved


class LoginWait(TimeoutError):
    """The owner has not approved the login yet. The login did not pass, so NODEB was asked nothing."""

    def __init__(self):
        super().__init__("NODEB login waits for the owner's approval")


def asked(said):
    lines = [line.strip() for line in said.splitlines()]
    return ASKED in lines and PASSED not in lines


def dial(ssh, seconds=SECONDS):
    """Log in with this command line, which ends with the host, and run nothing but `true`. With ControlMaster=auto it leaves the
    shared connection behind for the real question."""
    with tempfile.TemporaryFile() as words:             # not a pipe: the connection left behind must not hold one open
        try:
            passed = subprocess.run([*ssh, "/usr/bin/true"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=words,
                                    timeout=seconds).returncode == 0
        except subprocess.TimeoutExpired:
            passed = False
        if passed:
            return
        words.seek(0)
        said = words.read(65536)
    if asked(said):
        raise LoginWait
    raise TimeoutError("NODEB login not confirmed")

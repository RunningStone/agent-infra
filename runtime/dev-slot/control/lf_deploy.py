"""Release action for one new, GUI-session driver. No Runner or site unit operations."""
from contextlib import ExitStack
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))

from lf_protocol import GEN, Wait, need, digest, encode, fields, isint
from lf_store import protected, safe_root
from lf_control_v1 import initial, TERMINAL
from lf_home_files import (ADMIN, CODE, ROOT, DRIVER, Installed, build_image, exclusive,
                           operator, read_bytes, state)


def mkdir(d):
    d.mkdir(mode=0o700, exist_ok=True)
    safe_root(d)


def create(path, mode, content=None):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    except FileExistsError:
        protected(path, mode)
        if content is not None:
            need(read_bytes(path, 1 << 20, mode) == content, "changed immutable input")
        return
    with os.fdopen(fd, "wb") as out:
        os.fchmod(out.fileno(), mode)
        if content is not None:
            out.write(content)
        out.flush()
        os.fsync(out.fileno())
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def initialize():
    mkdir(ROOT)
    operator()
    mkdir(ADMIN.parent / "lm")
    for name in ("driver", "manager", "mux", "admission"):
        create(ROOT / (name + ".lock"), 0o600)
    with exclusive("manager.lock"):
        marker = ROOT / "initialized.json"
        first = not os.path.lexists(marker)
        for name, data in (("control", initial()), ("gates", dict(intake=None, hold_pending=None,
                                                                  hold_active={})),
                           ("health", {}), ("management", {}), ("notices", {})):
            lane = ROOT / name
            if first:
                mkdir(lane)
                create(lane / "site.lock", 0o600)
            db = state(name)
            if first and not os.path.lexists(db.path):
                with db.transaction(initialize=data):
                    pass
            else:
                need(type(db.read()) is dict, "missing ledger")
        create(marker, 0o400, encode(dict(generation=GEN)))
        order, inventory = build_image()
        stamp = dict(order_sha256=digest(order), inventory_sha256=digest(inventory))
        mkdir(ROOT / "images")
        image = ROOT / "images" / digest(stamp)
        mkdir(image)
        for name, data in (("order", order), ("inventory", inventory), ("sealed", stamp)):
            create(image / (name + ".json"), 0o400, encode(data))
        Installed()


def idle(control, gates):
    need(all(row["state"] in TERMINAL for row in control["allocations"].values()),
         "development allocation not retired")
    need(gates["intake"] is None and gates["hold_pending"] is None and gates["hold_active"] == {},
         "outstanding development policy change")
    seat = control.get("seat", {})
    need(seat.get("lane", "OFF") == "OFF" and seat.get("hand") is None, "seat admission active")


def agent(*args):
    return subprocess.run(["/bin/launchctl", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=8, check=False)


def gui():
    return "gui/" + str(os.getuid())


def pid(label):
    result = agent("print", gui() + "/" + label)
    if result.returncode == 113 or (result.returncode and b"Could not find service" in result.stderr):
        return None
    result.check_returncode()
    expected = Path.home() / "Library/LaunchAgents" / (label + ".plist")
    lines = [line.strip() for line in result.stdout.decode().splitlines()]
    need("path = " + str(expected) in lines, "unexpected service owner")
    for line in lines:
        if re.fullmatch(r"pid = [1-9][0-9]*", line):
            return int(line.split()[-1])
    return 0   # Registered but not yet running.


def check(label):
    need(pid(label) is None, "driver already installed, drain before replacement")
    root = Path.home() / "@@RESIDENT_DOTDIR@@" / GEN / "supervisor-retry-02" / "lf-dev"
    if os.path.lexists(root / "initialized.json"):
        from lf_store import Store
        safe_root(root)
        idle(*(Store(root / k, root / k / "site.lock").read() for k in ("control", "gates")))


def start():
    check(DRIVER)
    plist = Path.home() / "Library/LaunchAgents" / (DRIVER + ".plist")
    config = plistlib.loads(read_bytes(plist, mode=0o600))
    need(fields(config, dict(Label=DRIVER, LimitLoadToSessionType="Aqua",
                             ProgramArguments=["/usr/bin/python3", "-IBS", str(CODE / "lf_driver.py")])),
         "wrong driver plist")
    initialize()
    with exclusive("admission.lock"):
        idle(state("control").read(), state("gates").read())
        agent("bootstrap", gui(), str(plist)).check_returncode()


def running():
    operator()
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        current = pid(DRIVER)
        beat = state("health").snapshot()
        now = int(time.time())
        if current and fields(beat, dict(generation=GEN, pid=current, ready=True)) and isint(
                beat["at"], now - 5, now):
            return
        time.sleep(1)
    raise RuntimeError("no verified driver heartbeat")


def unload(current):
    result = agent("bootout", gui() + "/" + DRIVER)
    if result.returncode != 36:
        result.check_returncode()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if pid(DRIVER) is None:
            if not current:
                return
            try:
                os.kill(current, 0)  # Existence check only. launchd can drop the label first.
            except ProcessLookupError:
                return
        time.sleep(min(.25, max(0, deadline - time.monotonic())))
    need(False, "driver still registered or running after 20s")


def stop():
    current = pid(DRIVER)
    if current is None:
        return
    operator()
    # Serialise with the full poll-and-send and with operator commands. Never remove a live claim.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with ExitStack() as locks:
            try:
                locks.enter_context(exclusive("admission.lock"))
                control = locks.enter_context(state("control").transaction())
                gates = locks.enter_context(state("gates").transaction())
            except (BlockingIOError, Wait):
                pass  # Drop any partial lock set before sleeping.
            else:
                idle(control, gates)
                unload(current)
                return
        time.sleep(min(.05, max(0, deadline - time.monotonic())))
    raise Wait("driver admission or site locks busy after 30s")


def main():
    need(sys.platform == "darwin" and os.getuid() == os.geteuid() != 0 and
         sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__,
         "wrong release invocation")
    if len(sys.argv) == 3 and sys.argv[1] == "check":
        need(sys.argv[2] == "local." + Path.home().name + ".@@NAMESPACE@@.production-lf-nodeb", "wrong label")
        check(sys.argv[2])
        return
    need(len(sys.argv) == 2 and Path(sys.argv[0]) == CODE / "lf_deploy.py", "wrong action source")
    if sys.argv[1] == "stopped":
        need(pid(DRIVER) is None, "driver is registered")
    else:
        {"start": start, "running": running, "stop": stop}[sys.argv[1]]()


if __name__ == "__main__":
    main()

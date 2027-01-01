"""Bound the existing Retry-02 entry and its resident schedd to admission-closed."""
from hashlib import sha256
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import time

from contract import GENERATION, ROOT, put_json, require
from gate_exchange import exchange, settled

ENTRY = ROOT.parent.parent / "production-20261228" / "retry-02-@@CHECKPOINT_DIR@@" / "bundle"
ENTRY_SHA = "@@ADMISSION_ENTRY_SHA@@"
CLOSED_SHA = "@@PIN_GATE_CLOSED@@"
SCHEM = "@@NAMESPACE@@.production-native-gate/1"
NATIVE_GATE = "/run/@@NAMESPACE@@-admission"


def fsync_parent(path):
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def managed_directory(path):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid() == int("@@MAC_OPERATOR_UID@@") and not info.st_mode & 0o022,
            "trusted native gate directory")


def managed_file(path, limit, modes):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == int("@@MAC_OPERATOR_UID@@") and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) in modes and 0 < info.st_size <= limit,
            "sealed admission file ownership")
    return path.read_bytes()


def preserve(path, data, mode):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, mode), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)     # the controller runs with umask 077
        os.fsync(stream.fileno())
    fsync_parent(path)


def entry_stop(go, cause):
    managed_directory(ENTRY)
    program = managed_file(ENTRY / "entry.py", 100000, {0o400, 0o500})
    require(sha256(program).hexdigest() == ENTRY_SHA, "production entry code changed")
    marker = ENTRY / "STOP"
    try:
        put_json(marker, {"generation": GENERATION, "authority": go, "closed_at": int(time.time()),
                          "reason": cause})
        fsync_parent(marker)
    except FileExistsError:
        existing = marker.lstat()
        require(stat.S_ISREG(existing.st_mode) and existing.st_uid == int("@@MAC_OPERATOR_UID@@") and existing.st_nlink == 1
                and stat.S_IMODE(existing.st_mode) in {0o400, 0o600} and existing.st_size <= 4096,
                "existing entry STOP marker")
    return str(marker)


class NativeGate:
    def __init__(self, production, deadline):
        self.production = production
        self.deadline = deadline
        self.within_window()
        self.entry = runpy.run_path(str(ENTRY / "entry.py"))
        plain = self.entry["N"].bounded             # the one function behind every Docker call of this gate

        def limited(command, env, seconds, *rest):
            self.within_window()
            result = plain(command, env, min(seconds, self.deadline - time.time()), *rest)
            self.within_window()
            return result
        self.entry["N"].bounded = limited
        self.resident = self.entry["Resident"]()
        supervisor = production.supervisor
        require(supervisor.p["submit_container_id"] == self.resident.p["submit_id"]
                and supervisor.p["cm_container_id"] == self.resident.p["cm_id"], "same live CM and Submit")
        # Resident.inspect pins the bind, exact running roles, network, config and original spool.
        require(self.resident.inspect() == self.resident.binding, "resident mount changed")
        self.path = self.resident.folder / "gate" / "gate.conf"
        managed_directory(self.path.parent)
        self.closed = managed_file(ENTRY / "gate-closed.conf", 4096, {0o400, 0o444})
        require(sha256(self.closed).hexdigest() == CLOSED_SHA, "existing closed rule digest")
        rule = [row.split(" = ", 1)[1] for row in self.closed.decode("ascii").splitlines()
                if row.startswith("SUBMIT_REQUIREMENT_ProductionRetry = ")]
        require(len(rule) == 1, "existing submit restriction rule")
        self.expanded_rule = rule[0].replace("$(@@NAMESPACE_UPPER@@_ProductionAdmission)", "FALSE").replace("$(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)", "FALSE")
        self.address = supervisor.schedd()["address"]

    def within_window(self):
        require(int(time.time()) < self.deadline, "native gate authority ended")

    def exact(self, executable, *args):
        self.within_window()
        require(self.resident.inspect() == self.resident.binding, "exact resident changed")
        directory = {"condor_reconfig": "/usr/sbin/", "cat": "/bin/"}.get(executable, "/usr/bin/")
        return self.resident.command(["container", "exec", "--user", "0:0", "--env",
                                      "CONDOR_CONFIG=/etc/condor/condor_config",
                                      self.resident.p["submit_id"], directory + executable, *args])

    def settle(self, check, seconds, message):
        """Repeat one read until it holds, for at most `seconds` and never past the gate deadline."""
        limit, last = time.monotonic() + seconds, None
        while time.monotonic() < limit:
            self.within_window()
            try:
                result = check()
                self.within_window()
                return result
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                last = error
                time.sleep(0.4)
        raise ValueError(message + " (" + type(last).__name__ + ": " + str(last)[:160] + ")") from last

    def reload(self, data):
        """One reconfig, sent only once the container itself reads the new gate bytes."""
        def visible():
            require(self.exact("cat", NATIVE_GATE + "/gate.conf") == data, "container gate bytes unavailable")

        self.settle(visible, 5, "container gate bytes unavailable")
        settled(self.resident, self.path)       # two reads in a row, then the replaced file is dropped
        self.exact("condor_reconfig", "-name", "submit@submit", "-daemon", "schedd")

    def verify(self):
        require(managed_file(self.path, 4096, {0o444}) == self.closed, "disk gate open")
        raw = self.exact("condor_config_val", "-schedd", "-address", self.address,
                         "@@NAMESPACE_UPPER@@_ProductionAdmission", "SUBMIT_REQUIREMENT_NAMES",
                         "SUBMIT_REQUIREMENT_ProductionRetry", "@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@")
        lines = raw.decode("ascii").splitlines()
        tight = lambda value: re.sub(r"\s+", "", value)
        require(len(lines) == 4 and lines[0].upper() == lines[3].upper() == "FALSE" and tight(lines[1]) == "ProductionRetry,Capacity"
                and tight(lines[2]) == tight(self.expanded_rule), "resident daemon gate has not closed")
        require(self.production.supervisor.schedd()["address"] == self.address, "resident schedd changed")
        return {"schema": SCHEM, "resident_submit": self.resident.p["submit_id"], "gate_sha256": CLOSED_SHA,
                "daemon_output_sha256": sha256(raw).hexdigest(), "admission_open": False,
                "observed_at": int(time.time())}

    def close(self, receipt_dir):
        self.within_window()
        current = managed_file(self.path, 4096, {0o444})
        if current != self.closed:
            require(current == self.entry["N"].OPEN, "resident gate has unknown content")
            backup = receipt_dir / "native-gate-before.conf"
            if os.path.lexists(backup):
                require(managed_file(backup, 4096, {0o400}) == current, "persisted gate snapshot differs")
            else:
                preserve(backup, current, 0o400)
            self.within_window()
            exchange(self.path, self.closed)
        try:
            return self.verify()
        except (ValueError, OSError, subprocess.SubprocessError):
            self.reload(self.closed)
        return self.settle(self.verify, 8, "native new submissions closure not verified")

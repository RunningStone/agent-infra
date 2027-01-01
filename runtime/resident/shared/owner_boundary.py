"""Offline systemd unit boundary for the existing A2 owner, preserving its real MainPID."""
import os
import resource
from pathlib import Path
import re
import socket
import stat

from coexist import GIB, RUN, TERM_SECONDS, need

HOME = Path("@@NODEB_HOME@@")
ROOT = HOME / "@@REMOTE_A2_WORK_REL@@"
CONTROL = HOME / "@@RESIDENT_DOTDIR@@/@@GENERATION@@"
RUNTIME = HOME / "@@REMOTE_SOLVER_RUNTIME_REL@@"
ALIAS = HOME / "@@REMOTE_SOLVER_ALIAS_REL@@"
ENTRY = ROOT / "ops/a2-public-entry-360"
SOURCE = ROOT / "inputs/rf7-source-remesh"
CANDIDATE = CONTROL / "a2-owner-code"
RECEIPT_PARENT = CONTROL / "a2-runtime"
NAMESPACE_PARENT = CONTROL / "a2-owner-mount-root"
SCRATCH = "rw,nodev,nosuid,mode=1777,size=256M"
REMOTE_FS = ("nfs", "nfs4", "cifs", "9p", "overlay", "btrfs", "zfs", "ceph")


def mount_pair(source, destination=None):
    source, destination = str(source), str(destination or source)
    return source + ":" + destination


def unit_boundary(run, opened, now):
    """Properties to add before StartTransientUnit; the receipt reader runs in this unit."""
    need(RUN.fullmatch(run) and type(opened) is int and type(now) is int and opened <= now < opened + 900,
         "exact A2 start window")
    return boundary(ROOT / "stages" / run, RECEIPT_PARENT / run, NAMESPACE_PARENT / run,
                    (opened + TERM_SECONDS - now) * 1_000_000)


def boundary(stage, receipt, namespace, runtime_usec):
    """One property set for the payload and for the cut's in-unit readback."""
    return {
        "PrivateUsers": True,
        "PrivateNetwork": True,
        "PrivateIPC": True,
        "PrivateDevices": True,
        "NoNewPrivileges": True,
        "ProtectSystem": "strict",
        "ProtectHome": "read-only",  # "strict" alone leaves /home and /root writable
        "ProtectControlGroups": True,
        "ProtectKernelTunables": True,
        "ProtectKernelModules": True,
        "RestrictNamespaces": 0,
        "CapabilityBoundingSet": 0,
        "AmbientCapabilities": 0,
        "RestrictSUIDSGID": True,
        "RestrictAddressFamilies": ("AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"),
        # Only allow the named input, toolchain, owner code and per-run receipt below the hidden home.
        # Private in-memory /tmp and /var/tmp: PrivateTmp would write to the root disk outside the budget.
        "TemporaryFileSystem": (str(HOME)+":ro", "/run:ro", "/tmp:"+SCRATCH, "/var/tmp:"+SCRATCH),
        "BindReadOnlyPaths": tuple(mount_pair(path) for path in (SOURCE, ENTRY, RUNTIME, CANDIDATE, receipt))
        + (mount_pair(RUNTIME, ALIAS), mount_pair(namespace, RECEIPT_PARENT)),
        "BindPaths": (mount_pair(stage),),
        "ReadWritePaths": (str(stage),),
        "WorkingDirectory": str(stage),
        "CPUQuotaPerSecUSec": 4_000_000,
        "MemoryMax": 16 * GIB,
        "MemorySwapMax": 0,
        "RuntimeMaxUSec": runtime_usec,
        "LimitFSIZE": 16 * GIB,
        "LimitCORE": 1,  # 0 still feeds a piped core handler; the kernel aborts the dump at exactly 1
        "TimeoutStopUSec": 15_000_000,
        "FileDescriptorStoreMax": 0,
        "Restart": "no",
        "RemainAfterExit": True,
        "KillMode": "control-group",
        "KillSignal": 15,
        "SendSIGKILL": True,
    }


def protected_environment(receipt, digest, invocation):
    """Do not inherit SSH_AUTH_SOCK, DBUS addresses, PYTHONPATH or any operator env."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(HOME),
        "LANG": "C.UTF-8",
        "INVOCATION_ID": invocation,
        "NODEB_RUNTIME_CHECK_JSON": str(receipt),
        "NODEB_RUNTIME_CHECK_SHA256": digest,
    }


def verify_before_exec(run, outside):
    """Live, in-unit checks before the original script may open its write path."""
    need(RUN.fullmatch(run), "exact A2 run")
    stage = ROOT / "stages" / run
    fs = os.statvfs(stage)
    need(os.stat(stage).st_dev != os.stat("/").st_dev and fs.f_blocks * fs.f_frsize < 16 * GIB,
         "the payload may only write to its fixed-capacity filesystem")
    verify_paths(stage, RECEIPT_PARENT / run, outside)


def visible_mount(path):
    """ID of the mount that a lookup of this path ends on, or None when this identity cannot reach the path."""
    try:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        return None
    try:
        with open("/proc/self/fdinfo/" + str(fd), encoding="ascii") as stream:
            return next(line.split()[1] for line in stream if line.startswith("mnt_id:"))
    finally:
        os.close(fd)


def masked(path, mount_lines, visible=visible_mount):
    """A tmpfs is on top. A user manager may not unmount what was there before, so older rows can remain below it."""
    top = visible(path)
    return any(line.split()[0] == top and line.split()[4] == path and " - tmpfs " in line for line in mount_lines)


def persistent_writes(mount_lines, visible=visible_mount):
    """Mount points where this unit could still write to storage that outlives it.
    Covered mounts stay listed, still marked rw, although no path leads to them any more."""
    found = []
    for line in mount_lines:
        left, right = line.split(" - ", 1)
        fields, (kind, _, options) = left.split(), right.split(" ", 2)
        persistent = not fields[2].startswith("0:") or kind in REMOTE_FS or kind.startswith("fuse")
        point = re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), fields[4])
        if persistent and "rw" in fields[5].split(",") and "rw" in options.split(",") and visible(point) == fields[0]:
            found.append(point)
    return found


def verify_paths(stage, receipt, outside):
    need(socket.gethostname().split(".", 1)[0] == "nodeb"
         and os.getuid() == os.geteuid() == int("@@REMOTE_OPERATOR_UID@@") and os.getgid() == os.getegid() == int("@@REMOTE_OPERATOR_GID@@"),
         "original host and DAC identity")
    with open("/proc/self/status", encoding="ascii") as stream:
        state = dict(line.split(":", 1) for line in stream if ":" in line)
    need(state["NoNewPrivs"].strip() == "1" and state["Seccomp"].strip() == "2"
         and all(int(state[name], 16) == 0 for name in ("CapPrm", "CapEff", "CapBnd", "CapAmb")),
         "privilege and seccomp restrictions did not take effect")
    info = outside["outer_namespaces"]
    for namespace in ("mnt", "ipc", "net", "user"):
        current = os.readlink("/proc/self/ns/" + namespace)
        need(isinstance(info[namespace], str) and current != info[namespace],
             "expected a distinct " + namespace + " namespace")
    need([name for _, name in socket.if_nameindex()] == ["lo"], "only local MPI loopback")
    with open("/proc/self/mountinfo", encoding="ascii") as stream:
        mount_lines = stream.read().splitlines()
    need(set(persistent_writes(mount_lines)) == {str(stage)}, "only the A2 stage may reach persistent storage")
    need(resource.getrlimit(resource.RLIMIT_FSIZE) == (16*GIB, 16*GIB)
         and resource.getrlimit(resource.RLIMIT_CORE) == (1, 1), "file size and core limits")
    for path in ("/run", str(HOME), "/tmp", "/var/tmp"):
        need(masked(path, mount_lines), "operator paths are not masked")
    for path in (SOURCE, ENTRY, RUNTIME, ALIAS, CANDIDATE, receipt):
        need(os.statvfs(path).f_flag & os.ST_RDONLY, "expected an immutable bind")
    stage_stat = os.lstat(stage)
    need(stat.S_ISDIR(stage_stat.st_mode) and stat.S_IMODE(stage_stat.st_mode) == 0o700
         and stage_stat.st_uid == int("@@REMOTE_OPERATOR_UID@@") and stage_stat.st_gid == int("@@REMOTE_OPERATOR_GID@@")
         and not os.statvfs(stage).f_flag & os.ST_RDONLY and not os.path.lexists(stage / "case"),
         "original exclusive write domain and clean case")
    for path in ("/run/user/@@REMOTE_OPERATOR_UID@@/bus", "/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock", CONTROL / "transport"):
        need(not os.path.lexists(path), "operator control plane visible inside the payload unit")


def dbus_values(run, opened, now):
    """Encode systemd 255 native properties for the previous owner's D-Bus call."""
    return encode_properties(unit_boundary(run, opened, now))


def encode_properties(properties):
    values = []
    for key, value in properties.items():
        if key in ("BindReadOnlyPaths", "BindPaths"):
            data = [entry.split(":", 1) for entry in value]
            # Non-recursive: revalidation covers the commissioned tool and input trees.
            values.append((key, "a(ssbt)", str(len(value)),
                           *(field for pair in data for field in (*pair, "false", "0"))))
        elif key == "TemporaryFileSystem":
            values.append((key, "a(ss)", str(len(value)),
                           *(part for entry in value for part in entry.split(":", 1))))
        elif key == "RestrictAddressFamilies":
            values.append((key, "(bas)", "true", str(len(value)), *value))
        elif isinstance(value, tuple):
            values.append((key, "as", str(len(value)), *value))
        elif type(value) is bool:
            values.append((key, "b", "true" if value else "false"))
        elif type(value) is int:
            signature = {"KillSignal": "i", "FileDescriptorStoreMax": "u"}.get(key, "t")
            values.append((key, signature, str(value)))
        else:
            values.append((key, "s", value))
    return values

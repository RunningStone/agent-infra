#!/usr/bin/python3 -IBS
"""Fixed production stock-count wrapper and same-EP attestation."""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys

HERE = "/opt/@@NAMESPACE@@/starter.py"
PYTHON = "/usr/bin/python3"
STARTER = "/usr/sbin/condor_starter"
EXECUTE = "/var/lib/condor/execute"
PROC = "/proc"
SOCKET = "/run/@@NAMESPACE@@/bridge/request.sock"
UID = GID = 64
ARGUMENTS = ["/usr/bin/false"]
INPUT = b"@@REMOTE_TEMPLATE@@\n"
MAX_OUTPUT = 16384
A2_MARKER = b"@@LONG_WORKLOAD@@\n"
INPUT_NAME = "request.txt"
OUTPUT_NAME = "_condor_stdout"
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC


def require(ok):
    if not ok:
        raise ValueError("starter or I/O identity rejected")


@contextmanager
def opened(name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def proc_bytes(proc, name, limit=65536):
    with opened(name, FILE, proc) as fd:
        with os.fdopen(fd, "rb", closefd=False) as data:
            raw = data.read(limit + 1)
    require(len(raw) <= limit)
    return raw


def proc_fields(proc, name="status"):
    return dict(line.split(":", 1) for line in proc_bytes(proc, name).decode("ascii").splitlines() if ":" in line)


def start_ticks(proc):
    fields = proc_bytes(proc, "stat").rsplit(b")", 1)[1].split()
    require(fields[0] not in (b"Z", b"X") and fields[19].isdigit())
    return int(fields[19])


def check_user(fields, pid):
    require(fields["Pid"].strip() == str(pid)
            and fields["Uid"].split() == [str(UID)] * 4
            and fields["Gid"].split() == [str(GID)] * 4)


def command_matches(peer, pid, parent, parent_pid):
    fields = proc_fields(peer)
    check_user(fields, pid)
    check_user(proc_fields(parent), parent_pid)
    require(int(fields["PPid"]) == parent_pid
            and fields["NoNewPrivs"].strip() == "1" and fields["Seccomp"].strip() == "2"
            and all(int(fields[name], 16) == 0 for name in ("CapPrm", "CapEff", "CapInh", "CapAmb")))
    require(os.path.samestat(os.stat("exe", dir_fd=peer), os.stat(PYTHON))
            and os.path.samestat(os.stat("exe", dir_fd=parent), os.stat(STARTER)))
    argv = [PYTHON, "-IBS", HERE, *ARGUMENTS]
    require(proc_bytes(peer, "cmdline", 4096) == b"\0".join(map(os.fsencode, argv)) + b"\0")


def projected_ad(scratch, name, wanted):
    with opened(name, FILE, scratch) as fd:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid in (0, UID)
                and not info.st_mode & 0o7022 and 0 < info.st_size <= 65536)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(65537)
    require(len(raw) == info.st_size)
    fields = {}
    for line in raw.decode("utf-8", errors="strict").splitlines():
        match = re.fullmatch(r"\s*([A-Za-z][\w]*)\s*=\s*(.*?)\s*", line)
        if match is None:
            continue
        key, value = match[1].lower(), match[2]
        if key in wanted:
            require(key not in fields)
            fields[key] = json.loads(value.lower() if value.lower() in ("true", "false") else value)
    require(set(fields) == wanted)
    return fields


def check_cwd(peer, expected, scratch):
    require(os.readlink("cwd", dir_fd=peer) == str(expected)
            and os.path.samestat(os.stat("cwd", dir_fd=peer), os.fstat(scratch)))


def check_stdio(scratch, expected, fd_info, marker=INPUT):
    sizes = (len(marker), 0)
    identities = []
    for number, name in enumerate((INPUT_NAME, OUTPUT_NAME)):
        entry = str(number)
        wanted_access = (os.O_RDONLY, os.O_WRONLY)[number]
        access_bit = (stat.S_IRUSR, stat.S_IWUSR)[number]
        info = os.stat(name, dir_fd=scratch, follow_symlinks=False)
        require(os.readlink(entry, dir_fd=fd_info[0]) == str(expected / name)
                and os.path.samestat(os.stat(entry, dir_fd=fd_info[0]), info)
                and stat.S_ISREG(info.st_mode) and info.st_uid == UID and info.st_gid == GID
                and info.st_nlink == 1 and info.st_size == sizes[number]
                and info.st_mode & access_bit and not info.st_mode & 0o7022)
        flags = proc_fields(fd_info[1], entry)
        file_flags = int(flags["flags"], 8)
        require(file_flags & os.O_ACCMODE == wanted_access and not file_flags & getattr(os, "O_PATH", 0o10000000)
                and int(flags["pos"]) == 0)
        identities.append(info)
    require(not os.path.samestat(*identities))
    with opened(INPUT_NAME, FILE, scratch) as source:
        require(os.path.samestat(os.fstat(source), identities[0])
                and os.pread(source, len(marker) + 1, 0) == marker)
    return identities


@contextmanager
def verified_io(pid, expected_ticks=None, *, execute_root=EXECUTE, marker=INPUT):
    with ExitStack() as fds:
        proc = fds.enter_context(opened(PROC, DIRECTORY))
        require(type(pid) is int and pid > 1)
        peer = fds.enter_context(opened(str(pid), DIRECTORY, proc))
        ticks = start_ticks(peer)
        require(expected_ticks is None or ticks == expected_ticks)
        parent_pid = int(proc_fields(peer)["PPid"])
        require(parent_pid > 1 and parent_pid != pid)
        parent = fds.enter_context(opened(str(parent_pid), DIRECTORY, proc))
        parent_ticks = start_ticks(parent)
        command_matches(peer, pid, parent, parent_pid)

        # Walk the native path by fd, including the execute root, with no symlinks.
        execute = Path(execute_root)
        expected = execute / f"dir_{parent_pid}" / "scratch"
        directory = fds.enter_context(opened("/", DIRECTORY))
        for component in execute.parts[1:]:
            directory = fds.enter_context(opened(component, DIRECTORY, directory))
        root = os.fstat(directory)
        require(root.st_uid == UID and root.st_gid == GID and stat.S_IMODE(root.st_mode) == 0o700)
        for component in expected.relative_to(execute).parts:
            directory = fds.enter_context(opened(component, DIRECTORY, directory))
            require(os.fstat(directory).st_dev == root.st_dev)
        info = os.fstat(directory)
        require(info.st_uid == UID and info.st_gid == GID and not info.st_mode & 0o7077)
        check_cwd(peer, expected, directory)
        descriptor = tuple(fds.enter_context(opened(name, DIRECTORY, peer)) for name in ("fd", "fdinfo"))
        identities = check_stdio(directory, expected, descriptor, marker)
        yield directory, identities
        check_cwd(peer, expected, directory)
        require(all(os.path.samestat(before, after)
                    for before, after in zip(identities, check_stdio(directory, expected, descriptor, marker))))
        require(start_ticks(peer) == ticks and start_ticks(parent) == parent_ticks)
        command_matches(peer, pid, parent, parent_pid)


def attest(pid, ticks, cluster, gid, slot, run_id, generation, until):
    with verified_io(pid, ticks) as (directory, _):
        job = {"clusterid": cluster, "procid": 0, "globaljobid": gid,
               "owner": "submituser", "user": "submituser@compute.internal",
               "ciworkload": "@@REMOTE_TEMPLATE@@", "cirunid": run_id, "@@NAMESPACE@@generation": generation}
        machine = {"name":slot, "ciworkload":"@@REMOTE_TEMPLATE@@", "@@NAMESPACE@@generation":generation,
                   "@@NAMESPACE@@admission":True,"@@NAMESPACE@@admissionuntil":until,"@@NAMESPACE@@runid":run_id,"@@NAMESPACE@@cluster":cluster}
        for filename, expected in ((".job.ad", job), (".machine.ad", machine)):
            actual = projected_ad(directory, filename, expected.keys())
            require(all(type(actual[key]) is type(value) and actual[key] == value for key, value in expected.items()))
    sys.stdout.buffer.write(b"ok\n")


def wrap_a2():
    sys.path.insert(0, str(Path(HERE).parent))
    from coexist import A2_EXECUTE, LONG, Ticket
    from native_wait import MANAGED, read_sealed, wait_for_result

    require(sys.argv == [HERE, *ARGUMENTS])
    require(os.statvfs(MANAGED).f_flag & os.ST_RDONLY)
    with opened(str(MANAGED), DIRECTORY) as grant_fd:
        mount = os.fstat(grant_fd)
        require(mount.st_uid == 0 and not mount.st_mode & 0o022)
        grant, _ = read_sealed(grant_fd, "grant.json")
    ticket = Ticket(**grant)
    with verified_io(os.getpid(), execute_root=A2_EXECUTE, marker=A2_MARKER) as (directory, ids):
        job = projected_ad(directory, ".job.ad", ticket.signature.keys())
        machine = projected_ad(directory, ".machine.ad", {"name", "@@NAMESPACE@@generation"})
        require(all(os.path.samestat(os.fstat(fd), item) for fd, item in enumerate(ids)))
    require(os.path.samestat(os.fstat(1), ids[1]))
    return wait_for_result(job, machine, sys.stdout.buffer, ticket.job, LONG, ticket)


def wrap():
    require(sys.argv == [HERE, *ARGUMENTS])
    with verified_io(os.getpid()) as (_, identities):
        require(all(os.path.samestat(os.fstat(fd), info) for fd, info in enumerate(identities))
                and os.pread(0, len(INPUT) + 1, 0) == INPUT)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as pipe:
        pipe.settimeout(80)
        pipe.connect(SOCKET)
        require(pipe.send(INPUT) == len(INPUT))
        data, _, flags, _ = pipe.recvmsg(MAX_OUTPUT + 1)
        require(not flags & socket.MSG_TRUNC and 0 < len(data) <= MAX_OUTPUT
                and data.endswith(b"\n") and data.count(b"\n") == 1)
        report = json.loads(data)
        require(report["format"] == "@@NAMESPACE@@.publication-digests/1" and report["status"] in ("ok", "incomplete"))
        require(pipe.recv(1) == b"")
    require(os.path.samestat(os.fstat(1), identities[1]))
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    return 0 if report["status"] == "ok" else 65


if __name__ == "__main__":
    try:
        require(os.getuid() == os.geteuid() == UID and os.getgid() == os.getegid() == GID
                and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
        if len(sys.argv) == 10 and sys.argv[1] == "attest":
            attest(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8], int(sys.argv[9]))
        else:
            root = Path(os.getcwd())
            if Path("/state/lf-dev-control") in root.parents:
                if os.pread(0,128,0) == b"@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1\n":
                    sys.path.insert(0,str(Path(HERE).parent))
                    from lf_wait_v1 import wrap as lf_wrap
                    sys.exit(lf_wrap(sys.modules["__main__"]))
                raise ValueError("wrong developer marker")
            if Path("/var/lib/condor/a2-control") in root.parents:
                if os.pread(0,128,0) == b"eval-nodeb-long-v1\n":
                    sys.path.insert(0,str(Path(HERE).parent))
                    from long_wait import wrap as long_wrap
                    sys.exit(long_wrap(sys.modules["__main__"]))
                sys.exit(wrap_a2())
            if os.pread(0, 128, 0) == b"eval-nodeb-declared-v1\n":
                sys.path.insert(0, str(Path(HERE).parent))
                from ep_wait import wrap as eval_wrap
                sys.exit(eval_wrap(sys.modules["__main__"]))
            sys.exit(wrap())
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        trace = error.__traceback__
        while trace.tb_next is not None:
            trace = trace.tb_next
        sys.exit("@@NAMESPACE@@ publication starter: fixed invocation rejected: " + type(error).__name__ + " at " + str(trace.tb_lineno))

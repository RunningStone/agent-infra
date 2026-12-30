"""Local framing, caller identity and descriptor passing. Standard library only; no login, no shell."""
import array
import ctypes
import ctypes.util
import json
import os
import socket
import struct
import sys

WIRE = 16384                    # contract limit for one message
STAGE = 1024 * 1024             # argv + environment of one step
LINUX = sys.platform == "linux"


class Closed(ConnectionError):
    pass


def pack(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def unpack(raw):
    def unique(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("duplicate member")
        return out
    return json.loads(raw, object_pairs_hook=unique)


def send(sock, value, fds=(), limit=STAGE):
    raw = pack(value)
    if len(raw) > limit:
        raise ValueError("message too large")
    head = struct.pack("!I", len(raw))
    if fds:
        sent = sock.sendmsg([head], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))])
        if sent != 4:
            raise Closed("short header")
        sock.sendall(raw)
    else:
        sock.sendall(head + raw)


def recv(sock, limit=STAGE, maxfds=0):
    """Returns (message, fds). Every received descriptor is close-on-exec. The caller owns them."""
    fds = array.array("i")
    head = b""
    try:
        while len(head) < 4:
            data, extra, flags, _ = sock.recvmsg(4 - len(head), socket.CMSG_SPACE(16 * fds.itemsize))
            for level, kind, blob in extra:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds.frombytes(blob[:len(blob) - len(blob) % fds.itemsize])
            if flags & socket.MSG_CTRUNC:
                raise ValueError("too many descriptors")
            if not data:
                raise Closed("peer closed")
            head += data
        for fd in fds:
            os.set_inheritable(fd, False)
        size, = struct.unpack("!I", head)
        if not 0 < size <= limit or len(fds) > maxfds:
            raise ValueError("message size or descriptors")
        raw = bytearray()
        while len(raw) < size:
            data = sock.recv(min(65536, size - len(raw)))
            if not data:
                raise Closed("peer closed")
            raw += data
        return unpack(bytes(raw)), list(fds)
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise


def connect(path, timeout):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(str(path))
        return sock
    except BaseException:
        sock.close()
        raise


def peer(sock):
    """(pid, uid) as the kernel recorded them at connect time."""
    if LINUX:
        pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return pid, uid
    pid, = struct.unpack("i", sock.getsockopt(0, 2, 4))         # LOCAL_PEERPID
    raw = sock.getsockopt(0, 1, 76)                             # LOCAL_PEERCRED: struct xucred
    return pid, struct.unpack_from("I", raw, 4)[0]


class _Bsd(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint32) for n in ("flags", "status", "xstatus", "pid", "ppid", "uid", "gid", "ruid",
                "rgid", "svuid", "svgid", "rfu")] + [("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32)] + [
                (n, ctypes.c_uint32) for n in ("nfiles", "pgid", "pjobc", "tdev", "tpgid")] + [
                ("nice", ctypes.c_int32), ("sec", ctypes.c_uint64), ("usec", ctypes.c_uint64)]


def process(pid):
    """dict(pid, ppid, uid, ticks) of a live, non-zombie process, or None. ticks identifies this very start."""
    if LINUX:
        try:
            uid = os.stat("/proc/%d" % pid).st_uid
            with open("/proc/%d/stat" % pid) as f:
                row = f.read().rsplit(")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            return None
        return None if row[0] in "ZX" else dict(pid=pid, ppid=int(row[1]), uid=uid, ticks=row[19])
    lib = ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib", use_errno=True)
    info = _Bsd()
    if lib.proc_pidinfo(pid, 3, ctypes.c_uint64(0), ctypes.byref(info), ctypes.sizeof(info)) != ctypes.sizeof(info):
        return None
    if info.status == 5:                                        # SZOMB
        return None
    return dict(pid=pid, ppid=info.ppid, uid=info.uid, ticks="%d.%06d" % (info.sec, info.usec))


def alive(identity):
    now = process(identity["pid"])
    return now is not None and now["ticks"] == identity["ticks"]

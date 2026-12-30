"""Apply the kernel's IPC scope before the original A2 payload execs on x86_64 Linux."""
import ctypes
import os
import platform

LANDLOCK_CREATE_RULESET = 444
LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
LANDLOCK_SCOPE_SIGNAL = 1 << 1
PR_SET_NO_NEW_PRIVS = 38


class Ruleset(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


def restrict_current_process():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("expected the commissioned NODEB kernel ABI")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    def checked(result):
        if result < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        return result

    abi = checked(libc.syscall(LANDLOCK_CREATE_RULESET, None, 0, LANDLOCK_CREATE_RULESET_VERSION))
    if abi < 6:
        raise RuntimeError("kernel lacks Landlock signal/abstract-IPC scopes")
    attributes = Ruleset(scoped=LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET)
    fd = checked(libc.syscall(LANDLOCK_CREATE_RULESET,
                              ctypes.byref(attributes), ctypes.sizeof(attributes), 0))
    try:
        checked(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        checked(libc.syscall(LANDLOCK_RESTRICT_SELF, fd, 0))
    finally:
        os.close(fd)

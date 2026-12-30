"""The whole Mac, read only: is there room for one more job without passing the protected share of CPU, memory and disk."""
import ctypes
import os
import time

_lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
_host = _lib.mach_host_self()
GIB, MIB = 2 ** 30, 2 ** 20


def _sysctl(name):
    value, size = ctypes.c_uint64(0), ctypes.c_size_t(8)
    if _lib.sysctlbyname(name.encode(), ctypes.byref(value), ctypes.byref(size), None, 0):
        raise OSError("sysctl " + name)
    return value.value & (0xFFFFFFFF if size.value == 4 else 2 ** 64 - 1)


def _ticks():
    out, n = (ctypes.c_uint32 * 4)(), ctypes.c_uint32(4)
    if _lib.host_statistics(_host, 3, out, ctypes.byref(n)):
        raise OSError("host CPU ticks")
    return list(out)                                        # user, system, idle, nice


class _VM(ctypes.Structure):                                # vm_statistics64
    _fields_ = [(n, ctypes.c_uint32) for n in ("free", "active", "inactive", "wire")] + \
               [(n, ctypes.c_uint64) for n in ("zero_fill", "reactivations", "pageins", "pageouts", "faults", "cow", "lookups", "hits", "purges")] + \
               [(n, ctypes.c_uint32) for n in ("purgeable", "speculative")] + \
               [(n, ctypes.c_uint64) for n in ("decompressions", "compressions", "swapins", "swapouts")] + \
               [(n, ctypes.c_uint32) for n in ("compressor", "throttled", "external", "internal")] + [("uncompressed", ctypes.c_uint64)] + \
               [("spare", ctypes.c_uint64 * 32)]


def reading(base, seconds=2):
    """CPU over the last `seconds`, memory as Activity Monitor counts it (apps, wired, compressed), pressure and free disk."""
    before = _ticks()
    time.sleep(seconds)
    spent = [(b - a) % 2 ** 32 for a, b in zip(before, _ticks())]
    v, n = _VM(), ctypes.c_uint32(ctypes.sizeof(_VM) // 4)
    if not sum(spent) or _lib.host_statistics64(_host, 4, ctypes.byref(v), ctypes.byref(n)):
        raise OSError("host CPU or memory")
    disk = os.statvfs(base)
    return {"cores": _sysctl("hw.logicalcpu"), "memory": _sysctl("hw.memsize"), "cpu_busy": 1 - spent[2] / sum(spent),
            "memory_used": (v.internal - v.purgeable + v.wire + v.compressor) * _sysctl("hw.pagesize"),
            "pressure": _sysctl("kern.memorystatus_vm_pressure_level"), "disk_free": disk.f_bavail * disk.f_frsize}


def over(seen, rules):
    """Where the Mac itself is over the protected share now, whoever uses it."""
    share, why = rules["protected_percent"] / 100, []
    if seen["cpu_busy"] > share:
        why.append("the Mac's CPU was over %d percent" % rules["protected_percent"])
    if seen["memory_used"] > share * seen["memory"]:
        why.append("the Mac's memory was over %d percent" % rules["protected_percent"])
    if seen["pressure"] >= 4:
        why.append("the Mac's memory pressure was critical")
    return why


def refusals(want, seen, rules):
    """Why nothing may be started now; empty if it may. The job counts with its full limits."""
    why, share = [], rules["protected_percent"] / 100
    if seen["cpu_busy"] * seen["cores"] + want["cpus"] > share * seen["cores"]:
        why.append("the Mac's CPU would pass %d percent" % rules["protected_percent"])
    if seen["memory_used"] + want["memory_mib"] * MIB > share * seen["memory"]:
        why.append("the Mac's memory would pass %d percent" % rules["protected_percent"])
    if seen["pressure"] >= 4:                               # 2 is a normal state of a Mac in use; 4 is critical
        why.append("the Mac's memory pressure is critical")
    if seen["disk_free"] - want["disk_mib"] * MIB < rules["disk_floor_gib"] * GIB:
        why.append("the Mac's disk would have less than %d GiB free" % rules["disk_floor_gib"])
    return why

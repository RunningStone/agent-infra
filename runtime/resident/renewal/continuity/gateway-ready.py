"""Run on the matching host to exercise the existing local gateway's G0 readiness."""
import asyncio
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import sys
import time

GEN = "@@GENERATION@@"
HOSTS = {"mac": (int("@@MAC_OPERATOR_UID@@"), "@@MAC_HOME@@"), "nodeb": (int("@@REMOTE_OPERATOR_UID@@"), "@@NODEB_HOME@@")}


async def ready(site, deadline):
    uid, home = HOSTS[site]
    if os.getuid() != uid or os.geteuid() != uid:
        raise ValueError("gateway owner")
    root = Path(home) / "@@RESIDENT_DOTDIR@@" / GEN / "transport"
    path = root / "relay-data-route.py"
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or info.st_mode & 0o022:
        raise ValueError("gateway code ownership")
    spec = importlib.util.spec_from_file_location("@@NAMESPACE@@_gateway_readiness", path)
    route = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(route)
    gateway = route.profile(root / "gateway.json", True)
    if gateway["script_sha256"] != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError("gateway code pin")
    expiry = min(time.monotonic() + 8, time.monotonic() + deadline - time.time())
    while time.monotonic() < expiry:
        writer = None
        try:
            async def probe():
                nonlocal writer
                reader, writer = await route.local({"site": site, "gateway_uid": uid}, b"G0")
                return await route.take_frame(reader, 128)
            actual = await asyncio.wait_for(probe(), min(1.0, max(0.05, expiry - time.monotonic())))
            if actual != (GEN + ":" + site).encode("ascii"):
                raise ValueError("generation or site response")
            return
        except (ValueError, OSError, TimeoutError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            await asyncio.sleep(0.15)
        finally:
            if writer is not None:
                writer.close()
    raise ValueError("G0 readiness unavailable")


if __name__ == "__main__":
    try:
        site, expiry = sys.argv[1:]
        asyncio.run(ready(site, int(expiry)))
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit(2)

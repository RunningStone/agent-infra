"""Bind the common cut to the two fixes verified in the live first renewal."""
from pathlib import Path
import json
import runpy
import shlex
import subprocess
import sys

from contract import ROOT, SSH, require

READY = Path(__file__).with_name("gateway-ready.py")
EP_CONFIG = {"mac": "/opt/@@NAMESPACE@@/mac-ep.conf", "nodeb": "/etc/@@NAMESPACE@@/ep.conf"}


def wait_gateway(site, until):
    if site == "mac":
        cmd = [sys.executable, "-IBS", str(READY), site, str(until)]
    else:
        cmd = SSH + [shlex.join(["/usr/bin/python3", "-IBS", "-c", READY.read_text(), site, str(until)])]
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=13)
    require(result.returncode == 0, "site G0 readiness before TLS start")


def controller():
    public = runpy.run_path(str(ROOT / "renewal-cut.py"))
    base = public["Production"]
    location = base.cut.__globals__
    route = Path(__file__).with_name("route-local.py")

    def invoke(site, batch, action, request=None):
        if action == "activate-tls":
            wait_gateway(site, request["cut_until"])
        if site == "mac":
            argv = [sys.executable, "-IBS", str(route), site, batch, action]
        else:
            argv = SSH + [shlex.join(["/usr/bin/python3", "-IBS", "-c", route.read_text(), site, batch, action])]
        timeout = {"retire": 110, "activate-tls": 88}.get(action, 30) if site == "nodeb" else 30
        result = subprocess.run(argv, input=json.dumps(request or {}).encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout)
        require(result.returncode == 0 and 0 < len(result.stdout) < 32768,
                f"resident host operation closed on {site} ({action})")
        return json.loads(result.stdout)

    class Production(base):
        def ep_exec(self, site, *args):
            ident = self.order["ep_containers"][site]
            self.ep_mount(site, ident)
            return self.native["command"](site, "container", "exec", "--user", "64:64", "--env",
                                           "CONDOR_CONFIG=" + EP_CONFIG[site], ident, *args)

    location["invoke"] = invoke
    location["SUPERVISOR_PATH"] = location["SUPERVISOR_ROOT"] / 'a2-v2/supervisor.py'
    public["Production"] = Production
    return public

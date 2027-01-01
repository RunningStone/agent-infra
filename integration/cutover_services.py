"""Small idempotent actions for the common services. Run from the checked tag on Mac."""
import argparse
import ast
import inspect
import json
import runpy
import tempfile
import textwrap
import os
from pathlib import Path
import plistlib
import re
import shlex
import subprocess
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from integration import sites


def command(argv, absent=False):
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=100)
    if absent and proc.returncode == 113 and b"Could not find service" in proc.stderr:
        return None
    if proc.returncode == 36 and argv[:2] == ["/bin/launchctl", "bootout"]:
        return  # Removal in progress. agent() still waits for the label and PID to disappear.
    if proc.returncode:
        raise RuntimeError(f"{Path(argv[0]).name} exit {proc.returncode}")
    return proc.stdout.decode()


def wait(read, end):
    while time.monotonic() < end:
        try:
            if read():
                return
        except (OSError, ValueError, RuntimeError):
            pass
        time.sleep(.5)
    raise RuntimeError("service did not settle")


def label_pid(label):
    raw = command(["/bin/launchctl", "print", label], absent=True)
    if raw is None:
        return None
    match = re.search(r"(?m)^\s*pid = (\d+)$", raw)
    return int(match[1]) if match else 0


def exited(pid):
    if not pid:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def agent(verb, name, domain, home):
    label = domain + "/" + name
    plist = home/"Library/LaunchAgents"/(name+".plist")
    pid = label_pid(label)
    if verb in ("on","up") or (verb=="off" and pid is not None):
        if plist.is_symlink() or plistlib.loads(plist.read_bytes())["Label"] != name:
            raise ValueError("launch registration differs")
    end = time.monotonic()+55
    if verb in ("off", "stopped"):
        if verb == "off" and pid is not None:
            command(["/bin/launchctl", "bootout", label])
        wait(lambda: label_pid(label) is None and exited(pid), end)
    elif verb in ("on", "up"):
        if verb == "on" and pid is None:
            command(["/bin/launchctl", "bootstrap", domain, str(plist)])
        wait(lambda: (label_pid(label) or 0) > 1, end)
    else:
        raise ValueError("agent action")


def tls_ready(end, host):
    """A loaded epoch is written before bind. Check the socket and the same PID twice."""
    def observe():
        state, pid = end.service("tls")
        info = end.loaded()
        if state != "active" or pid <= 1 or info.get("pid") != pid or not info.get("active"):
            return None
        addresses = end.route["UNDERLAY"]
        peer = f'{addresses[REMOTE]}:{end.route["HOST_PORT"]}'
        if host == REMOTE:
            output = ask("/usr/bin/ss","-H","-lntp","sport = :"+str(end.route["HOST_PORT"]))
            ok = any(len(line.split()) > 4 and line.split()[3] == peer and f"pid={pid}," in line
                     for line in output.splitlines())
        else:
            # Mac initiates the reverse lanes, it has no local listening TCP port.
            output = ask("/usr/sbin/lsof","-nP","-a","-p",str(pid),"-iTCP","-sTCP:ESTABLISHED","-Fn")
            pattern = "n"+re.escape(addresses[LOCAL])+":[0-9]+->"+re.escape(peer)
            ok = f"p{pid}" in output.splitlines() and any(re.fullmatch(pattern,x) for x in output.splitlines())
        return (pid,info["active"]) if ok else None

    first = observe()
    if not first:
        return False
    time.sleep(2)
    return observe() == first


def manage_tls(host,verb):
    """Runs at either end with recovery's unit checks and renewal's port probe."""
    from types import SimpleNamespace
    if host == REMOTE:
        os.environ["XDG_RUNTIME_DIR"] = "/run/user/" + str(os.getuid())
    end = End(host)
    label = UNIT % "tls"
    manager = ("/usr/bin/systemctl", "--user")
    stop = BASE/"STOP"
    need(not os.path.lexists(stop), "transport STOP")
    def stable():
        state,pid=end.service("tls")
        if state not in ("activating","deactivating"):
            return state,pid
    def settled():
        if host==LOCAL:
            return end.service("tls")
        return until(90,"TLS unit still changing state",stable,.5)
    state,pid=settled()
    if verb in ("off","restart"):
        if host==LOCAL and pid:
            ask("/bin/launchctl","kill","SIGTERM","gui/%d/%s"%(os.getuid(),agent("tls")))
        elif host==REMOTE and (pid or state=="failed"):
            ask(*manager,"stop",label,seconds=45)
        until(40,"original TLS process still present",
              lambda: not end.service("tls")[1] and exited(pid),.25)
        state,pid=settled()
    if not pid and verb != "read":
        need(state in ("inactive","failed"), "TLS service not stopped")
        if host==REMOTE and state=="failed" and verb not in ("stopped","free"):
            ask(*manager,"reset-failed",label)
    if verb in ("off","stopped","free"):
        need(not pid,"TLS still running")
        if verb != "free":
            return
    if host == REMOTE and not pid and verb in ("on","restart","free"):
        route = SimpleNamespace(UNDERLAY=end.route["UNDERLAY"], HOST_PORT=end.route["HOST_PORT"])
        globals()[LISTENER_METHOD](SimpleNamespace(route=route, stop=stop), time.time()+105,
                                   seconds=90, interval=1)
        need(not os.path.lexists(stop), "transport STOP")
        if verb == "free":
            return
        def load():
            return ask(*manager,"show",label,"-p","LoadState","--value").strip()
        # A transient unit can be collected between show and start.
        if load() != "loaded" or ask(*manager,"start",label,ok=False) is None:
            need(load()=="not-found","TLS start failed or unit not recognised")
            end.start("tls")
    elif host==LOCAL and not pid and verb in ("on","restart"):
        end.start("tls")
    until(60,"TLS not ready",lambda:tls_ready(end,host))


def tls_program():
    site = sites.current
    # Extract only the shared functions. Module initialization needs private home paths.
    path = site.program("resident/renewal/continuity/route-local.py")
    route = sites.runtime_source(path.read_text(), site.values)
    tree = ast.parse(route)
    host = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Host")
    method = next(node for node in host.body if isinstance(node, ast.FunctionDef)
                  and re.fullmatch("wait_.*_listener_address", node.name))
    parts = [site.text("recovery/reboot_host.py"), f"LOCAL={site.local!r}\nREMOTE={site.remote!r}"]
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    for node in (functions["check"], functions["command"], method):
        parts.append(textwrap.dedent(ast.get_source_segment(route, node, padded=True)))
    for fn in (exited, tls_ready, manage_tls):
        parts.append(textwrap.dedent(inspect.getsource(fn)))
    parts.append(f"LISTENER_METHOD = {method.name!r}")
    parts.append('if __name__ == "__main__": manage_tls(sys.argv[1],sys.argv[2])')
    return "\n".join(parts).encode()


def remote_lock(index,start_by):
    # The remote child owns the lock until exit, even if the SSH/Colima client goes away.
    # Inside Colima the broker profile stays on the same inode throughout the cut.
    lock=runpy.run_path(str(Path(__file__).with_name("cutover_files.py")))["index_lock"]
    return (inspect.getsource(lock)+"\nimport os\n"
            f"_journal=open(os.path.expanduser({str(index)!r}),'rb')\nindex_lock(_journal,None,{float(start_by)!r})\n")


def transport(verb, component, label, host, home, login, index=None, *, start_by=None):
    LOCAL, REMOTE = sites.current.hosts
    if start_by is None:
        start_by=time.time()+10
    if host not in (LOCAL,REMOTE) or verb not in ("read","restart","on","off","stopped","free","live"):
        raise ValueError("transport action")
    if host==REMOTE and (not index or not Path(index).is_absolute() or Path(index).name!="index.json"):
        raise ValueError("missing remote transaction index")
    if component=="broker":
        # Neither the renewal plist nor the directory it names is reliable mid-publication.
        lock=index if host==REMOTE else sites.current.data.get("broker_lock", "~/.agent-infra/guest/state/profile.json")
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("restart_broker.py", "broker_host.py"):
                (Path(tmp) / name).write_text(sites.current.text("identity/" + name))
            ask = runpy.run_path(str(Path(tmp) / "restart_broker.py"))["ask"]
            status = ask(host, look=verb not in ("off", "on", "restart"), stop=verb=="off", login=login,
                         ensure=verb=="on", prefix=remote_lock(lock, start_by))
        if verb in ("off","stopped"):
            if status["active"] or status["pid"]:
                raise RuntimeError("broker still running")
            return
        if not (status["active"] and status["pid"]>1 and (verb=="live" or status["ep_running"])):
            raise RuntimeError("broker not running")
        return
    if verb=="live" or component!="tls" or (verb=="free" and host!=REMOTE):
        raise ValueError("unknown component")
    args=["/usr/bin/python3","-IBS","-",host,verb]
    if host==REMOTE:
        args=["/usr/bin/ssh","-oBatchMode=yes","-oConnectTimeout=6","-oForwardAgent=no",
              "--",login,shlex.join(args)]
    prefix=remote_lock(index,start_by).encode() if host==REMOTE else b""
    try:
        subprocess.run(args,input=prefix+tls_program(),capture_output=True,check=True,timeout=330)
    except subprocess.CalledProcessError as error:
        if b"remote action start deadline passed" in (error.stderr or b""):
            raise ValueError("remote action start deadline passed") from error
        raise


def main(args):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    sites.arguments(parser)
    options, args = parser.parse_known_args(args)
    site = sites.select(options.site_dir)
    start_by=None
    if args[-2:-1]==["--start-by"]:
        args,start_by=args[:-2],float(args[-1])
    verb, service, account, host, folder, *extra = args
    home = Path(folder)
    domain = "gui/"+str(os.getuid())
    prefix = "local."+account+f".{site.namespace}.production-"
    if service in ("identity-window", "supervisor-retry-02"):
        agent(verb, prefix+service, domain, home)
    else:
        transport(verb, service, domain+"/"+prefix+"mac-tls", host, home, *extra,start_by=start_by)


if __name__ == "__main__":
    os.umask(0o077)
    main(sys.argv[1:])

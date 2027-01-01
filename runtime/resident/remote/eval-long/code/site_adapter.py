"""Approved site-side Docker and read-only device bindings, extracted from the reviewed owner."""
import os
from pathlib import Path
import stat
import subprocess
from coexist import LONG,need
from joint import decode,directory,pinned,syncdir
from long_resources import GEN_ROOT as CONTROL
EXPORT = CONTROL/"a2-ep-export"
EP_GATE = CONTROL/"a2-ep-admission"/"99-gate.conf"
UNIT = "/usr/bin/systemctl"
DOCKER = Path("@@NODEB_HOME@@/@@REMOTE_ROOTLESS_DOCKER_REL@@")
SOCKET = Path("/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock")


def command(args, timeout=6):
    done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=True,
                          env={"PATH":"/usr/bin:/bin", "HOME":"@@NODEB_HOME@@", "LANG":"C",
                               "XDG_RUNTIME_DIR":"/run/user/@@REMOTE_OPERATOR_UID@@",
                               "DBUS_SESSION_BUS_ADDRESS":"unix:path=/run/user/@@REMOTE_OPERATOR_UID@@/bus"})
    need(len(done.stdout) <= 32768, "bounded NODEB operator output")
    return done.stdout


def docker(ep, *args):
    sock = SOCKET.stat()
    config = directory(CONTROL/"nodeb/empty-docker-config")
    need(stat.S_ISSOCK(sock.st_mode) and sock.st_uid == int("@@REMOTE_OPERATOR_UID@@") and not any(config.iterdir()),
         "original rootless engine and empty client config")
    return command([str(DOCKER), "--config", str(config), "--host", "unix://"+str(SOCKET), *args])


def inspect_ep(binding):
    fmt = '{{.Id}}|{{.State.Running}}|{{.Config.Hostname}}|{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}|{{json .Mounts}}'
    raw = docker(binding, "container", "inspect", "--format", fmt, binding["nodeb_ep"]).decode().strip()
    cid, status, host, ip, mounts_raw = raw.split("|", 4)
    need((cid, status, host, ip) == (binding["nodeb_ep"], "true", "@@REMOTE_MACHINE@@", "@@POOL_NODEB_EP@@"),
         "exact A2 role")
    mounts = {mount["Destination"]: mount for mount in decode(mounts_raw)}
    for target, source in (("/run/@@NAMESPACE@@/a2-results", EXPORT), ("/run/@@NAMESPACE@@/a2-admission", EP_GATE.parent)):
        need(mounts[target]["Source"] == str(source) and mounts[target]["RW"] is False,
             "role A2 mount must remain read-only")


def export_directory(path):
    mode = {EXPORT: 0o755, EP_GATE.parent: 0o711}[path]
    st = path.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode) and st.st_uid==int("@@REMOTE_OPERATOR_UID@@")
         and stat.S_IMODE(st.st_mode)==mode, "exact dedicated A2 directory mode")


def change_gate(ep, raw):
    inspect_ep(ep)
    export_directory(EP_GATE.parent)
    pinned(EP_GATE, 4096, 0o444)
    draft = EP_GATE.with_name(".99-gate-" + str(os.getpid()))
    with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444), "wb") as stream:
        os.fchmod(stream.fileno(),0o444)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(draft, EP_GATE)
    syncdir(EP_GATE.parent)
    import site_pool
    site_pool.wait_mounted(lambda:docker(ep,"container","exec","--user","64:64",ep["nodeb_ep"],
        "/bin/cat","/run/@@NAMESPACE@@/a2-admission/99-gate.conf"),raw)
    answer = decode(docker(ep, "container", "exec", "--user", "64:64", ep["nodeb_ep"],
                           "/usr/bin/python3", "-IBS", "/opt/@@NAMESPACE@@/ep-native.py", "reload-a2"))
    want = dict(line.split(" = ", 1) for line in raw.decode().splitlines())
    need(answer["a2_gate"] == want and answer["a2_slot"]["Name"] == LONG, "local Startd A2 gate readback")
    return answer



"""Read-only installation invariant. Compare stdout byte for byte across cutover and rollback."""
import argparse
import inspect
import json
import os
import re
import subprocess
from pathlib import Path

from integration import sites
from integration.resident import site_values


def private_values(path):
    return site_values(sites.current.path, path)


def run(*args, input_text=None):
    return subprocess.run(args, check=True, capture_output=True, timeout=20, text=True,
                          input=input_text).stdout.strip()


def fingerprint(path):
    """Hash the exact installed bytes without parsing credentials, environment or task records."""
    import hashlib
    import os
    import stat

    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        first = os.fstat(stream.fileno())
        if not stat.S_ISREG(first.st_mode):
            raise ValueError("not an installed file")
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        last = os.stat(path, follow_symlinks=False)
        if not os.path.samestat(first, last) or first.st_ctime_ns != last.st_ctime_ns:
            raise ValueError("changed during inspection")
        return "sha256:" + h.hexdigest()


def linux(settings):
    """Also executed from stdin on the paired host. No Python or service installation."""
    import os
    import pwd
    import shlex
    import stat
    import subprocess
    from pathlib import Path

    def show(unit, fields):
        args = ["systemctl", "--user", "show", unit, "--no-pager"]
        for key in fields:
            args.extend(["-p", key])
        values = dict(line.split("=", 1) for line in run(*args).splitlines())
        if set(values) != set(fields) or any(not values[k] for k in fields if k != "DropInPaths"):
            raise ValueError("incomplete unit properties")
        return values

    unit = settings["runner_unit"]
    fields = ["MainPID", "InvocationID", "ExecMainStartTimestamp", "ExecMainStartTimestampMonotonic",
              "LoadState", "ActiveState", "SubState", "UnitFileState", "ControlGroup",
              "FragmentPath", "DropInPaths"]
    runner = show(unit, fields)
    cgroup = runner["ControlGroup"]
    if not cgroup.startswith("/") or ".." in cgroup.split("/") or not cgroup.endswith("/" + unit):
        raise ValueError("missing runner cgroup")
    cg = Path("/sys/fs/cgroup") / cgroup[1:]
    for name in ("memory.max", "cpu.max"):
        runner[name] = (cg / name).read_text().strip()
        if not runner[name]:
            raise ValueError("empty cgroup limit")
    runner["unit_sha256"] = fingerprint(runner["FragmentPath"])
    runner["drop_ins"] = {p: fingerprint(p) for p in shlex.split(runner["DropInPaths"])}
    if show(unit, fields) != {k: runner[k] for k in fields}:
        raise ValueError("runner changed during inspection")
    del runner["DropInPaths"]
    runner["local_claim_allowed"] = (runner["LoadState"] == "loaded" and runner["ActiveState"] == "active"
                                     and runner["SubState"] == "running" and int(runner["MainPID"]) > 0
                                     and runner["UnitFileState"] in ("enabled", "enabled-runtime"))
    runner["stop_marker"] = "not_configured"

    # Linux node operations confirmed that v3 admission and registration are a single CLI.
    # Commands spawned for individual tickets are deliberately outside this invariant.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    folder = home / settings["admission_dir"]
    tool = folder / settings["admission_tool"]
    if folder.resolve(strict=True) != folder:
        raise ValueError("unexpected admission root")

    def identity(path, expected):
        s = path.lstat()
        if not expected(s.st_mode):
            raise ValueError("unexpected registry file type")
        return dict(device=s.st_dev, inode=s.st_ino, uid=s.st_uid, gid=s.st_gid, mode=oct(stat.S_IMODE(s.st_mode)))

    sha = fingerprint(tool)
    units = subprocess.run(["systemctl", "--user", "list-unit-files", "--no-pager", "--no-legend",
                            *settings["admission_units"]],
                           text=True, capture_output=True, timeout=8)
    # systemctl returns 1 with no output for an empty match on this host.
    if units.returncode and not (units.returncode == 1 and not units.stdout.strip() and not units.stderr.strip()):
        raise ValueError("cannot inventory admission units")
    persistent = {}
    for line in units.stdout.splitlines():
        name, state, *_ = line.split()
        if state != "transient":
            persistent[name] = show(name, ["LoadState", "ActiveState", "SubState", "UnitFileState"])
    admission = dict(entry_sha256=sha, registration_sha256=sha, same_cli=True, units=persistent,
                     directory=identity(folder, stat.S_ISDIR), tool=identity(tool, stat.S_ISREG),
                     lock=identity(folder / ".admission.lock", stat.S_ISREG))
    return dict(runner=runner, eval=admission)


def remote_snapshot(peer):
    if not peer or peer.startswith("-") or any(ch.isspace() for ch in peer):
        raise ValueError("invalid SSH peer")
    program = "\n".join(inspect.getsource(f) for f in (run, fingerprint, linux))
    settings = {k: sites.current.data[k] for k in ("runner_unit", "admission_dir", "admission_tool", "admission_units")}
    program = "import subprocess, json\n" + program + f"\nprint(json.dumps(linux({settings!r})))\n"
    raw = run("/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
              "-o", "ConnectTimeout=6", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
              peer, "/usr/bin/python3 -I -B -", input_text=program)
    return json.loads(raw)


def mac_runner(home):
    label = sites.current.data.get("runner_label", "local.agent-infra.runner")
    plist = Path(home) / "Library/LaunchAgents" / (label + ".plist")
    domain = "gui/" + str(os.getuid())

    def field(key):
        return run("/usr/bin/plutil", "-extract", key, "raw", "-o", "-", str(plist))

    def pid():
        # launchctl print includes environment data. list only exposes pid, status and label.
        records = [line.split()[0] for line in run("/bin/launchctl", "list").splitlines()
                   if line.split() and line.split()[-1] == label]
        if len(records) != 1 or not records[0].isdecimal() or int(records[0]) <= 0:
            raise ValueError("existing runner is not loaded and running")
        return records[0]

    if field("Label") != label or field("KeepAlive") != "true":
        raise ValueError("unexpected launch registration")
    wrapper, binary = (field(f"ProgramArguments.{i}") for i in (0, 1))
    ident = pid()
    if run("/bin/ps", "-ww", "-p", ident, "-o", "comm=") != binary:
        raise ValueError("unexpected runner program")
    started = run("/bin/ps", "-ww", "-p", ident, "-o", "lstart=")
    flags = run("/bin/launchctl", "print-disabled", domain)
    match = re.search(r'^\s*"' + re.escape(label) + r'"\s*=>\s*(enabled|disabled|true|false)\s*$', flags, re.M)
    if not match or not started:
        raise ValueError("runner enablement unavailable")
    disabled = match[1] in ("disabled", "true")
    result = dict(loaded=True, disabled=disabled, local_claim_allowed=not disabled, stop_marker="not_configured",
                  pid=int(ident), started=started, registration_sha256=fingerprint(plist),
                  launcher_sha256=fingerprint(wrapper), program_sha256=fingerprint(binary))
    if pid() != ident:
        raise ValueError("runner changed during inspection")
    return result


def containers():
    names = sites.current.data.get("containers", {"platform": "example-platform", "database": "example-database"})
    properties = {"id": "Id", "started": "State.StartedAt", "running": "State.Running", "image": "Image"}
    for field in ("NanoCpus", "CpuPeriod", "CpuQuota", "CpuShares", "CpusetCpus", "CpusetMems",
                  "Memory", "MemoryReservation", "MemorySwap", "PidsLimit"):
        properties[field] = "HostConfig." + field
    template = "\t".join("{{json ." + field + "}}" for field in properties.values())
    lines = run("docker", "--context", "colima", "container", "inspect", "--format", template,
                *names.values()).splitlines()
    if len(lines) != len(names):
        raise ValueError("missing container")
    result = {}
    for key, line in zip(names, lines):
        values = line.split("\t")
        if len(values) != len(properties):
            raise ValueError("missing container properties")
        row = dict(zip(properties, map(json.loads, values)))
        if not row["id"] or not row["image"].startswith("sha256:") or not row["started"]:
            raise ValueError("missing identity")
        result[key] = row
    return result


def snapshot(values):
    site = sites.current
    if not site.data.get("containers") or not site.data.get("runner_label"):
        raise ValueError("missing protected services")
    return {"schema": "agent-infra.legacy/1", site.local: mac_runner(values[site.homes[site.local]]),
            site.remote: remote_snapshot(values[site.ssh_key]), "containers": containers(),
            "platform_claim": {site.local.capitalize(): "未核", site.remote.upper(): "未核"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private", type=Path, required=True)
    sites.arguments(parser)
    args = parser.parse_args()
    try:
        sites.select(args.site_dir)
        output = snapshot(private_values(args.private))
    except Exception as exc:
        # Neither private values nor command stderr belong in the installation transcript.
        parser.exit(1, f"legacy snapshot unavailable ({type(exc).__name__})\n")
    print(json.dumps(output, sort_keys=True, separators=(",", ":"), ensure_ascii=True))


if __name__ == "__main__":
    main()

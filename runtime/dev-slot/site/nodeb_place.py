"""@@REMOTE_NODE@@ side of the third slot: the one container swap, the units, the site service. Runs on @@REMOTE_NODE@@ only.
  nodeb_place.py VERB
  install   ep-old-check  ep-old-off  ep-old-off-verify     write down and stop the live execution container (two slots)
            ep-check  ep  ep-idle-verify                    create and start the new one (three slots), rewrite the three bindings
  undo      ep-new-off  ep-new-off-verify                   stop the new one, bindings back to the old number
            ep-old-on  ep-old-on-verify                     start the old one again
  site-check  site  site-verify  |  unsite  unsite-verify     ledger and lf-site.service
  site --allow-seat-reload                           hotfix of the idle seat's unit, while the manual user manager reload is pending
  runner                                             the resident Runner's process and limits, looked at only
  seat-limits                                        while a seat is open: the kernel's memory caps of both ways a command can go; 0 = below 16 GiB
  ep-verify                                          inventory the bound three-slot container, even after admission
  container                                          one JSON line: container, daemon_start, address, slots, running
Every verb can be repeated, looks before it changes anything and stops at a state it does not know.
The verbs named ep-old-* also run without any new file on @@REMOTE_NODE@@: python3 -IBS - VERB < nodeb_place.py. Both containers are kept.
It never deletes a container, a record or anything of another program.
It never reloads the user manager or uses a command that does so by itself. A unit that was never loaded is read from disk
at its first start."""
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

GEN = "@@GENERATION@@"
HOME = Path.home()
ROOT = HOME/"@@RESIDENT_DOTDIR@@"/GEN
LANE = ROOT/"lf-site"
CODE = LANE/"code"
LOG = ROOT/"lf-place"
UNITS = HOME/".config/systemd/user"
NEW = "@@DEVSLOT_EP_CONTAINER@@"
DOCKER = HOME/"@@REMOTE_ROOTLESS_DOCKER_REL@@"
SOCKET = "/run/user/%d/docker.sock" % os.getuid()
SEAT_WORK = HOME/"@@DEVSLOT_HOME_DIR@@/workspaces-takt-development"
RUNNER, SITE, SEAT = "@@REMOTE_RUNNER_SERVICE@@", "lf-site.service", "lf-dev-seat.service"
LIMIT_FILE = "90-@@NAMESPACE@@-lf-limits.conf"
# file below ROOT -> the member that names the execution container
BINDINGS = {"nodeb/profile.json": "ep_id", "a2-owner-code/site-binding.json": "nodeb_ep", "eval-long/authority/site-binding.json": "nodeb_ep"}
CG = Path(os.environ.get("PLACE_FAKE_CG", "/sys/fs/cgroup"))
ID = re.compile("[0-9a-f]{64}")


class Stop(SystemExit):
    pass


class Unread(Stop):
    """The container gave no usable answer about its slots. Not the same as an answer that says busy."""


def need(ok, why):
    if not ok:
        raise Stop("STOP: "+why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(x):
    return (json.dumps(x, sort_keys=True, separators=(",", ":"))+"\n").encode()


def run(*argv, timeout=60):
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(HOME), "XDG_RUNTIME_DIR": "/run/user/%d" % os.getuid(),
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/%d/bus" % os.getuid(), "DOCKER_CONFIG": str(ROOT/"nodeb/empty-docker-config"),
           **{k: v for k, v in os.environ.items() if k.startswith("PLACE_FAKE")}}
    p = subprocess.run([str(a) for a in argv], timeout=timeout, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    need(p.returncode == 0, " ".join(map(str, argv[-4:]))[:120]+" -> "+p.stderr.decode()[-300:])
    return p.stdout


def docker(*words, timeout=60):
    return run(DOCKER, "--host", "unix://"+SOCKET, *words, timeout=timeout)


def ctl(*words, timeout=60):
    return run(os.environ.get("PLACE_FAKE_CTL", "/usr/bin/systemctl"), "--user", *words, timeout=timeout).decode()


def show(unit, *keys):
    return dict(x.split("=", 1) for x in ctl("show", unit, "--property="+",".join(keys)).splitlines())


def put(path, data, mode, before=None):
    """A new file, or a replacement whose exact previous bytes the caller names."""
    if path.exists():
        have = path.read_bytes()
        if have == data:
            return False
        need(before is not None and have == before, "unexpected content in "+str(path))
    temp = path.with_name("."+path.name+".place")
    with open(temp, "wb") as f:
        os.fchmod(f.fileno(), mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)
    return True


def record(name, value=None):
    path = LOG/(name+".json")
    if value is None:
        return json.loads(path.read_bytes()) if path.exists() else None
    LOG.mkdir(mode=0o700, exist_ok=True)
    put(path, encode(value), 0o400)
    return value


def retire(*names):
    """A finished undo keeps its records under a number, so the next install starts from what it finds then."""
    for name in names:
        path = LOG/(name+".json")
        if path.exists():
            n = 1
            while (LOG/("%s.%d.json" % (name, n))).exists():
                n += 1
            os.rename(path, LOG/("%s.%d.json" % (name, n)))


# ---- execution container ------------------------------------------------------------------------------------------
def inspect(name):
    row, = json.loads(docker("inspect", "--type", "container", name))
    return row


def bound():
    """The container named by all three files."""
    ids = {name: json.loads((ROOT/name).read_bytes())[k] for name, k in BINDINGS.items()}
    need(len(set(ids.values())) == 1 and ID.fullmatch(next(iter(ids.values()))), "the three files name different containers: "+json.dumps(ids))
    return next(iter(ids.values()))


def ask(cid):
    """The startd's own answer from inside the container."""
    try:
        three = any(m["Destination"] == "/run/@@NAMESPACE@@/lf-dev-admission" for m in inspect(cid)["Mounts"])
        r = json.loads(docker("exec", "--user", "64:64", cid, "/usr/bin/python3", "-IBS", "/opt/@@NAMESPACE@@/ep-native.py", "inspect-dev" if three else "inspect-all", timeout=15))
        ads = [r["slot"], r["a2_slot"]]+([r["dev_slot"]] if three else [])
        gates = [r["gate"]["@@NAMESPACE_UPPER@@Admission"], r["a2_gate"]["@@NAMESPACE_UPPER@@LongAdmission"]]+([r["dev_gate"]["@@NAMESPACE_UPPER@@DevAdmission"]] if three else [])
        return [{k: ad[k] for k in ("Name", "State", "Activity", "DaemonStartTime", "MyAddress")} for ad in ads], gates
    except (Stop, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        raise Unread("STOP: the slots of container %s could not be read, nothing was changed: %s %s" % (cid[:12], type(exc).__name__, str(exc)[-300:])) from exc


def closed(gates):
    """A released ticket may not have reached its slot yet, so an open gate counts like a job. The third gate file lies on the host."""
    short = dict(x.split(" = ", 1) for x in (ROOT/"nodeb/admission/97-eval-declared.conf").read_text().splitlines())
    need({*gates, short["@@NAMESPACE_UPPER@@EvalAdmission"]} == {"FALSE"}, "a gate is open, a job may be about to start; nothing was changed")


def slots(cid, idle=True):
    ads, gates = ask(cid)
    if idle:
        closed(gates)
        for ad in ads:
            need((ad["State"], ad["Activity"]) == ("Unclaimed", "Idle"), ad["Name"]+" is not idle: a job is running, nothing was changed")
    return ads


BOOT = ["/usr/bin/python3", "-IBS", "/opt/@@NAMESPACE@@/ep-boot.py"]
DAEMONS = {"condor_master", "condor_procd", "condor_shared_port", "condor_startd"}


def only_daemons(cid):
    """For a container that runs but does not answer: twice, two seconds apart, nothing in it but its own daemons."""
    closed([])
    for look in range(2):
        time.sleep(2*look)
        rows = [x.split(None, 1) for x in docker("top", cid, "-o", "pid,args", timeout=15).decode().splitlines()[1:]]
        argv = [x[1].split() if len(x) == 2 else [""] for x in rows]
        other = [a[0] for a in argv if a != BOOT and os.path.basename(a[0]) not in DAEMONS]
        need(argv and not other, "the slots cannot be read and the container has other processes than its own daemons, nothing was changed: "+(", ".join(other)[:200] or "none seen"))


class SlotRefused(ValueError):
    """A known busy slot or an open gate."""


def slot_ready(state, activity, gate="FALSE"):
    """Only known startd transitions can settle. An open gate or a claim is definitive."""
    if gate not in ("FALSE", None, ""):
        raise SlotRefused(f"gate open, State={state} Activity={activity}")
    if state == "Owner" or (state == "Unclaimed" and activity == "Benchmarking"):
        return False
    if (state, activity) != ("Unclaimed", "Idle"):
        raise SlotRefused(f"slot busy, State={state} Activity={activity}")
    return gate == "FALSE"


def wait(cid, count, seconds=90, *, after=0):
    end = time.monotonic()+seconds
    while True:
        try:
            ads, gates = ask(cid)
            closed([])  # The host gate must already be closed.
            ready = [slot_ready(ad["State"], ad["Activity"], gate) for ad, gate in zip(ads, gates)]
            starts = {ad["DaemonStartTime"] for ad in ads}
            if len(ready) == count and all(ready) and len(starts) == 1 and next(iter(starts)) > after:
                return ads
            why = "slots still starting"
        except Unread as exc:
            why = str(exc)
        except ValueError as exc:
            raise Stop("STOP: "+str(exc)) from exc
        need(time.monotonic() < end, "the execution container did not come up with %d idle slots: %s" % (count, why))
        time.sleep(1)


@contextmanager
def still():
    """No @@DEFAULT_TEAM@@ site action runs meanwhile: the same two locks, in site_runner's order."""
    fds = []
    try:
        for name in ("nodeb-eval/gate.lock", "eval-long/site.lock"):
            fd = os.open(ROOT/name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            fds.append(fd)
            end = time.monotonic()+20
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    need(time.monotonic() < end, "an @@DEFAULT_TEAM@@ site action is running; nothing was changed")
                    time.sleep(.2)
        yield
    finally:
        for fd in reversed(fds):
            os.close(fd)


def named():
    return {json.loads((ROOT/name).read_bytes())[k] for name, k in BINDINGS.items()}


def rebind(old, new):
    """Only the 64 digits change. profile.json is rewritten by every renewal, so the current bytes are the base."""
    for name, k in BINDINGS.items():
        path = ROOT/name
        raw = path.read_bytes()
        x = json.loads(raw)
        if x[k] == new:
            continue
        need(x[k] == old and raw.count(old.encode()) == 1, "unexpected container in "+name)
        put(path, raw.replace(old.encode(), new.encode()), path.stat().st_mode & 0o777, before=raw)


def arguments(old):
    """docker create arguments for the new container, taken from the live one. Only the three named mounts differ."""
    c, h = old["Config"], old["HostConfig"]
    need(h["ReadonlyRootfs"] is True and h["Privileged"] is False and h["Memory"] == h["MemorySwap"] and not h.get("PortBindings"), "container isolation")
    (net, n), = old["NetworkSettings"]["Networks"].items()
    ip = (n.get("IPAMConfig") or {}).get("IPv4Address")
    need(ip, "the live container has no fixed address")
    a = ["--name", NEW, "--hostname", c["Hostname"], "--user", c["User"], "--read-only", "--network", net, "--ip", ip, "--pull=never",
         "--memory", str(h["Memory"]), "--memory-swap", str(h["MemorySwap"]), "--cpus", str(h["NanoCpus"]/1e9), "--pids-limit", str(h["PidsLimit"]),
         "--restart", h["RestartPolicy"]["Name"] or "no", "--log-driver", h["LogConfig"]["Type"]]
    for k, v in sorted(h["LogConfig"]["Config"].items()):
        a += ["--log-opt", k+"="+v]
    for flag, name in (("--cap-drop", "CapDrop"), ("--cap-add", "CapAdd"), ("--security-opt", "SecurityOpt")):
        for v in h.get(name) or []:
            a += [flag, v]
    for u in h.get("Ulimits") or []:
        a += ["--ulimit", "%s=%d:%d" % (u["Name"], u["Soft"], u["Hard"])]
    for k, v in sorted((h.get("Tmpfs") or {}).items()):
        a += ["--tmpfs", k+(":"+v if v else "")]
    if h.get("OomScoreAdj"):
        a += ["--oom-score-adj", str(h["OomScoreAdj"])]
    if h.get("CgroupParent"):
        a += ["--cgroup-parent", h["CgroupParent"]]
    if h.get("IpcMode") not in (None, "", "private", "shareable"):
        a += ["--ipc", h["IpcMode"]]
    for k, v in sorted((c.get("Labels") or {}).items()):
        if not k.startswith("com.docker.compose"):
            a += ["--label", k+"="+v]
    image, = json.loads(docker("inspect", "--type", "image", old["Image"]))
    own = {x.split("=", 1)[0] for x in c.get("Env") or []}-{x.split("=", 1)[0] for x in image["Config"].get("Env") or []}
    need(not own, "the live container has its own environment entries, look at them first: "+", ".join(sorted(own)))
    for m in old["Mounts"]:
        if m["Type"] == "tmpfs":
            continue
        src = m["Source"] if m["Type"] == "bind" else m["Name"]
        src = {str(ROOT/"a2-ep-public"/x): str(ROOT/"lf-ep-public"/x) for x in ("etc", "code")}.get(src, src)
        a += ["--mount", "type=%s,src=%s,dst=%s%s%s" % (m["Type"], src, m["Destination"], "" if m["RW"] else ",readonly", ",volume-nocopy" if m["Type"] == "volume" else "")]
    a += ["--mount", "type=bind,src=%s,dst=/run/@@NAMESPACE@@/lf-dev-admission,readonly" % (ROOT/"nodeb/lf-dev-admission")]
    entry = c.get("Entrypoint") or []
    if entry:
        a += ["--entrypoint", entry[0]]
    return a+[old["Image"], *entry[1:], *(c.get("Cmd") or [])]


def same_box(old, new):
    """The new container has the live one's image, limits and rights, and exactly the planned mounts."""
    def host(row):
        return {k: v for k, v in row["HostConfig"].items() if v and k not in ("Mounts", "Binds", "ConsoleSize")}

    def mounts(row):
        return {m["Destination"]: (m["Type"], m.get("Name") or m["Source"], m["RW"]) for m in row["Mounts"]}
    need(new["Image"] == old["Image"] and host(new) == host(old), "the new container has another image, other limits or rights")
    need([new["Config"].get(k) for k in ("User", "Hostname", "Entrypoint", "Cmd")] == [old["Config"].get(k) for k in ("User", "Hostname", "Entrypoint", "Cmd")], "the new container starts something else")
    need(mounts(new) == {**mounts(old), "/run/@@NAMESPACE@@/lf-dev-admission": ("bind", str(ROOT/"nodeb/lf-dev-admission"), False),
                         "/etc/@@NAMESPACE@@": ("bind", str(ROOT/"lf-ep-public/etc"), False), "/opt/@@NAMESPACE@@": ("bind", str(ROOT/"lf-ep-public/code"), False)}, "the new container has other mounts than planned")


EP_FILES = ("nodeb/lf-dev-admission/98-gate.conf", *("lf-ep-public/"+n for n in ("etc/ep.conf", "code/starter.py", "code/ep-native.py", "code/lf_wait_v1.py", "code/lf_protocol.py", "code/lf_fixed_cores.py", "code/long_wait.py", "code/long_ticket.py")))


def placed():
    """Inside the container another user reads these, so the last folder and the file have to be open to others."""
    for name in EP_FILES:
        path = ROOT/name
        need(path.is_file(), "not in place: "+name)
        need(path.parent.stat().st_mode & 0o005 == 0o005 and path.stat().st_mode & 0o004, "the container could not read "+name)


def up(cid):
    return inspect(cid)["State"]["Running"] is True


def ep_old_check():
    rec = record("ep")
    if rec and not up(rec["old"]):
        print("the old container %s is stopped already" % rec["old"][:12])
        return
    cid = bound()
    need(up(cid) and len(slots(cid)) == 2, "expected the two-slot container")
    print("container %s, two idle slots | Runner: %s" % (cid[:12], runner_state()))


def ep_old_off():
    """Writes down the number and the create arguments first, so a break at any point can go on or back."""
    rec = record("ep")
    if rec and not up(rec["old"]):
        print("the old container %s is stopped already" % rec["old"][:12])
        return
    t = time.monotonic()
    with still():
        old = bound()
        need(not rec or rec["old"] == old, "another container is bound")
        need(len(slots(old)) == 2, "expected the two-slot container")
        if record("runner") != dict(state=runner_state()):      # as it is before anything of ours changes
            retire("runner")
            record("runner", dict(state=runner_state()))
        if not rec:
            record("ep", dict(old=old, args=arguments(inspect(old))))
        docker("exec", "--user", "64:64", old, "/usr/bin/python3", "-IBS", "-c",
               "import os; p='/state/lf-dev-control'; os.path.isdir(p) or os.mkdir(p,0o700); s=os.lstat(p); assert (s.st_uid,s.st_mode&0o777)==(64,0o700)")
        docker("stop", "--time", "30", old, timeout=60)
    print("stopped after %.0f s, old container %s" % (time.monotonic()-t, old[:12]))


def stopped():
    """The record of the old container, which has to be stopped."""
    rec = record("ep")
    need(rec and not up(rec["old"]), "the old container is not stopped yet, run ep-old-off first")
    return rec


def ep_old_off_verify():
    print("old container %s is stopped, its number and arguments are kept" % stopped()["old"][:12])


def ep_check():
    placed()
    print("files in place, old container %s stopped | Runner: %s" % (stopped()["old"][:12], runner_state()))


def shared(running):
    """What the install does not bring itself is the live directory's file, also when an earlier install left another version here."""
    for folder in ("etc", "code"):
        for p in sorted((ROOT/"a2-ep-public"/folder).iterdir()):
            need(p.is_file(), "unexpected folder in the live container files")
            name = "lf-ep-public/%s/%s" % (folder, p.name)
            raw, have = p.read_bytes(), (ROOT/name).read_bytes() if (ROOT/name).exists() else None
            if name in EP_FILES or have == raw:
                continue
            need(not running, "%s is not the live version and the new container is running, run ep-new-off first" % name)
            put(ROOT/name, raw, p.stat().st_mode & 0o777, before=have)


def ep():
    placed()
    rec = stopped()
    old = rec["old"]
    names = docker("ps", "--all", "--no-trunc", "--filter", "name=^/"+NEW+"$", "--format", "{{.ID}}").decode().split()
    shared(running=bool(names) and up(names[0]))
    new = (record("ep-new") or {}).get("container")
    if record("ep-swapped") and up(new) and named() == {new} and len(slots(new, False)) == 3:
        print("container %s is in place already" % new[:12])    # a job may be running in it by now
        return
    new = names[0] if names else docker("create", *rec["args"]).decode().strip()
    need(ID.fullmatch(new), "container id")
    same_box(inspect(old), inspect(new))
    record("ep-new", dict(container=new))
    t = time.monotonic()
    with still():
        need(named() <= {old, new}, "another container is bound")
        if not up(new):
            retire("ep-swapped")
            docker("start", new)
        ads = wait(new, 3)
        rebind(old, new)
        record("ep-swapped", dict(done=True, daemon_start=ads[0]["DaemonStartTime"]))
    print("three idle slots after %.0f s, container %s" % (time.monotonic()-t, new[:12]))


def ep_idle_verify():
    ep_verify(starting=True)


def ep_verify(starting=False):
    new = (record("ep-new") or {}).get("container")
    need(new and bound() == new and up(new), "the three-slot container is not the bound one")
    if starting:
        wait(new, 3)
    else:  # Standalone inventory can run after admission has opened.
        need(len(slots(new, False)) == 3, "expected three slots")
    stopped()
    print("container %s, three slots" % new[:12])


def ep_new_off():
    """The old container stays stopped: ep-old-on starts it, once the encrypted way to the collector is the old one again."""
    rec = record("ep")
    if not rec:
        print("the container was never swapped")
        return
    need(not (UNITS/SITE).exists() or show(SITE, "ActiveState")["ActiveState"] in ("inactive", "failed"), "stop the site service first")
    old, new = rec["old"], (record("ep-new") or {}).get("container")
    if not new:
        print("no new container was made")
        return
    t = time.monotonic()
    with still():
        need(named() <= {old, new}, "another container is bound")
        if up(new):
            if record("ep-swapped") or new in named():          # it was in use: only stop it when no job can be in it
                try:
                    slots(new)
                except Unread:
                    only_daemons(new)
            docker("stop", "--time", "30", new, timeout=60)
        rebind(new, old)
        # Retain the startd epoch until the original EP is demonstrably newer.
    print("stopped after %.0f s, bindings name the old container %s" % (time.monotonic()-t, old[:12]))


def new_is_off():
    new = (record("ep-new") or {}).get("container")
    need(not new or not up(new), "the new container is still running, run ep-new-off first")


def ep_new_off_verify():
    rec, cid = record("ep"), bound()
    new_is_off()
    need(rec is None or cid == rec["old"], "the three files do not name the old container")
    print("new container stopped, bindings name %s" % cid[:12])


def ep_old_on():
    rec = record("ep")
    if not rec:
        ep_old_on_verify()
        return
    old, t = rec["old"], time.monotonic()
    with still():
        new_is_off()
        need(bound() == old, "the three files do not name the old container, run ep-new-off first")
        if not up(old):
            docker("start", old)
        wait(old, 2, after=(record("ep-swapped") or {}).get("daemon_start", 0))
    retire("ep-swapped", "ep-new", "ep")
    print("two idle slots after %.0f s, the original container %s is live" % (time.monotonic()-t, old[:12]))


def ep_old_on_verify():
    cid = bound()
    need(up(cid) and inspect(cid)["Name"] != "/"+NEW, "the original container is not live")
    wait(cid, 2)
    same_runner()
    print("container %s, two slots" % cid[:12])


def container():
    cid = bound()
    row = inspect(cid)
    ads = slots(cid, False)
    print(json.dumps(dict(container=cid, running=row["State"]["Running"], slots=len(ads), daemon_start=ads[0]["DaemonStartTime"], address=ads[0]["MyAddress"]), sort_keys=True))


# ---- the resident Runner, looked at only --------------------------------------------------------------------------
def runner_state():
    """Main process and limits as the kernel has them. Compared before and after: nothing here may change them."""
    r = show(RUNNER, "MainPID", "ControlGroup")
    if r["MainPID"] == "0":
        return "not running"
    g = CG/r["ControlGroup"][1:]
    return " ".join([r["MainPID"], *((g/k).read_text().strip() for k in ("memory.max", "memory.swap.max", "cpu.max"))])


def same_runner():
    was, now = (record("runner") or dict(state=runner_state()))["state"], runner_state()
    need(was == now, "tell Home now: the resident Runner is not as it was before the install: "+was+" -> "+now)


def runner():
    print("resident Runner:", runner_state())


# ---- site service -------------------------------------------------------------------------------------------------
def python(verb):
    return run(os.environ.get("PLACE_FAKE_PY", "/usr/bin/python3"), "-IBS", CODE/"lf_site_launch.py", verb).decode()


def seat_limits():
    """A command in the seat runs either as a trial, below work/jobs, or straight from the agent, in work/agents. Reads what the kernel holds
    each of the two to, and fails unless both are held below 16 GiB. Looks only."""
    r = show(SEAT, "ActiveState", "ControlGroup")
    need(r["ActiveState"] == "active" and r["ControlGroup"], "no seat is open, so there is nothing to read")
    unit, caps = CG/r["ControlGroup"][1:], {}
    try:
        for name in ("", "work", "work/jobs", "work/agents"):
            caps[name or "seat"] = (unit/name/"memory.max").read_text().strip()
        swap = (unit/"memory.swap.max").read_text().strip()
        trials = {p.parent.name: p.read_text().strip() for p in sorted(unit.glob("work/jobs/*/memory.max"))}
    except OSError as exc:
        raise Stop("STOP: the seat has not made its branches yet, or it is ending: "+str(exc)) from exc
    print(json.dumps(dict(unit=str(unit), memory_max=caps, swap_max=swap, trials=trials, below=16 << 30), sort_keys=True))
    loose = [n for n in ("work/jobs", "work/agents") if not caps[n].isdigit() or int(caps[n]) >= 16 << 30]
    need(not loose and swap == "0", "a command could reach 16 GiB here: "+", ".join(loose or ["swap"]))


def seat_cores():
    """The cores a seat takes first, from the installed program that says so."""
    path = CODE/"lf_fixed_cores.py"
    space = {}
    exec(compile(path.read_bytes(), str(path), "exec"), space)
    return list(space["CORES"])


def order():
    """Written from what is installed right now. From here on the service refuses any other byte."""
    files = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(CODE.rglob("*")) if p.is_file() and p.name != "lf_site_pin.py"}
    for folder in ("eval-long/code", "nodeb-eval/code"):
        files.update({str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted((ROOT/folder).glob("*.py"))})
    # Keep the v1 row and digest for rollback. Admission uses the live cgroup.
    base = dict(kind="runner_base", run="@@DEV_WORKLOAD_PREFIX@@-runner-nodeb", contract_sha256=sha(b"resident Runner, 6 GiB"), slot="runner", phase="ACTIVE", cores=[], protected_threads=[],
                memory_peak_bytes=6442450944, memory_seen_bytes=0, devices=[], until=4102444800)
    return encode(dict(schema="@@NAMESPACE@@.lf-site-order/1", generation=GEN, site="nodeb", service=["lf_seat_site", "SeatService"], slot="slot3@@@REMOTE_MACHINE@@", cores=seat_cores(),
                       container=bound(), docker=str(DOCKER), docker_socket=SOCKET, workspaces=str(SEAT_WORK), box_unit_sha256=sha((UNITS/SEAT).read_bytes()),
                       site_unit_sha256=sha((UNITS/SITE).read_bytes()), route_epoch=1, runner_base=base, files=files,
                       eval_peaks_excluded_from_booking=True, eval_programs_disable_swap=True))


def loaded():
    """What the user manager and the kernel took over from the seat's limit file is checked by the site before every start."""
    r = show(SITE, "FragmentPath", "DropInPaths", "MemoryMax", "CPUQuotaPerSecUSec", "NeedDaemonReload")
    g = CG/show(SITE, "ControlGroup")["ControlGroup"][1:]
    need((r["FragmentPath"], r["DropInPaths"], r["MemoryMax"], r["CPUQuotaPerSecUSec"], r["NeedDaemonReload"]) == (str(UNITS/SITE), "", "268435456", "500ms", "no")
         and (g/"memory.max").read_text().strip() == "268435456", "the site service runs without its own limits")


def open_seats():
    path = LANE/"ledger/state.json"
    return [r for r, x in json.loads(path.read_bytes())["runs"].items() if x["state"] != "FREED"] if path.exists() else []


MADE = ("box-tmp", "seat", "seat/view", "seat/io", "seat/log")   # below lf-site, made by "site"


def seat_paths():
    """The folders of others the seat's unit binds. One missing folder and the unit would not start."""
    mine = {str(SEAT_WORK), *(str(LANE/x) for x in MADE)}
    found = []
    for line in (UNITS/SEAT).read_text().splitlines():
        key, _, value = line.partition("=")
        if key in ("BindPaths", "BindReadOnlyPaths"):
            found += [x.split(":")[0].replace("%h", str(HOME)) for x in value.split() if not x.startswith(("-", "%t"))]
    return [x for x in found if x not in mine]


def site_check(allow_seat_reload=False):
    for name in ("lf_site_launch.py", "lf_seat_site.py", "lf_protocol.py", "lf_fixed_cores.py", "lf_eval_pin.py"):
        need((CODE/name).is_file(), "missing program: "+name)
    for name in ("trial_budget.py", "lf_eval_light.py", "original_entrance.py", "given_back.py", "peer_usage.py"):       # without them the service waits for ever instead of offering a seat
        need((ROOT/"eval-long/code"/name).is_file(), "missing program: eval-long/code/"+name)
    for name in ("site-profiles.json", "seat-order.json"):
        need((LANE/"authority"/name).is_file(), "missing authority file: "+name)
    for name in (SITE, SEAT, SEAT+".d/"+LIMIT_FILE):
        need((UNITS/name).is_file(), "missing unit file: "+name)
    gone = [x for x in seat_paths() if not Path(x).is_dir()]
    need(not gone, "folders the seat's unit needs are missing: "+", ".join(gone))
    for unit in (SITE, SEAT):
        r = show(unit, "LoadState", "NeedDaemonReload", "ActiveState")
        pending = unit == SEAT and allow_seat_reload and r["NeedDaemonReload"] == "yes"
        need(r["LoadState"] == "loaded" and (r["NeedDaemonReload"] == "no" or pending), unit+" needs a reload to be read, which is not allowed here")
        if pending:
            need(r["ActiveState"] in ("inactive", "failed") and not open_seats(), "a development seat is still open, end it first")
    late = eval_behind()
    print("open seats:", open_seats(), "| Runner:", runner_state(), "| cores for a seat:",
          "none (waiting until aligned), because these @@DEFAULT_TEAM@@ programs do not follow the pool or are not of this release: "+", ".join(late) if late else "any four of the eight")


def eval_behind():
    sys.path.insert(0, str(CODE))
    try:
        import lf_eval_pin
        light = "eval-long/code/lf_eval_light.py"               # a release may hold the older programs of @@DEFAULT_TEAM@@, which keep off four cores only
        return lf_eval_pin.differing("nodeb", ROOT) or ([] if b"\nFOLLOWS_POOL = True" in (ROOT/light).read_bytes() else [light])
    finally:
        sys.path.remove(str(CODE))


def site(allow_seat_reload=False):
    site_check(allow_seat_reload)
    before = runner_state()
    wait(bound(), 3)
    if show(SITE, "ActiveState")["ActiveState"] == "active" and (LANE/"authority/order.json").exists() and (LANE/"authority/order.json").read_bytes() == order():
        print("already active with these files")
        return
    ctl("stop", SITE)                                           # an open seat lives in its own unit and is picked up again
    for name in ("authority", "ledger", "service", "stage", *MADE):
        (LANE/name).mkdir(mode=0o700, exist_ok=True)
    SEAT_WORK.mkdir(mode=0o700, exist_ok=True)
    (LANE/"service.lock").touch(mode=0o600)
    raw = order()
    for path, data in ((LANE/"authority/order.json", raw), (CODE/"lf_site_pin.py", ('ORDER = "%s"\n' % sha(raw)).encode())):
        put(path, data, 0o400, before=path.read_bytes() if path.exists() else None)
    if not (LANE/"ledger/state.json").exists():
        python("init")
    print(python("check").strip())
    ctl("start", SITE)
    try:
        site_verify(starting=True)
    except Stop:
        ctl("stop", SITE)                                       # never repaired by a reload; look at it, then a new unit name
        raise
    after = runner_state()
    need(after == before, "tell Home now: the resident Runner changed meanwhile: "+before+" -> "+after)


FRESH = 20                                                      # seconds; @@DEFAULT_TEAM@@ believes the occupancy file for as long


def unsettled(starting):
    """What still speaks against the running site, or "". The service writes the occupancy file only while it works on the
    ledger, so without a development job the file rightly grows old, also over a restart. Then the watchdog shows that the
    service is at work: it is fed only after a whole round that read the ledger under the shared lock."""
    r = show(SITE, "ActiveState", "MainPID", "ActiveEnterTimestampMonotonic", "WatchdogTimestampMonotonic")
    need(r["ActiveState"] == "active" and r["MainPID"] != "0", "site service is not active")
    path = LANE/"ledger/dev-occupancy.json"
    if not path.exists():
        return "there is no occupancy file"
    file, book = json.loads(path.read_bytes()), json.loads((LANE/"ledger/state.json").read_bytes())
    stale = time.time()-file["at"] >= FRESH
    if starting:                                                # "site" has just had the file written by "check"
        return "the occupancy file is not being refreshed" if stale else ""
    began, fed = (int(r[k])/1e6 for k in ("ActiveEnterTimestampMonotonic", "WatchdogTimestampMonotonic"))
    if time.monotonic()-fed > 10 or fed-began < .5:             # systemd sets the time once by itself at the start; the first round ends a second later
        return "the site service does not feed its watchdog"
    ledger = book["snapshot_v1"]
    returned = {run for run, x in book["runs"].items() if x["state"] == "FREED"}
    if set(book["runs"]) > returned or any(e["kind"] == "lf_dev" and e["phase"] != "RETAINED" for e in ledger["entries"]):
        return "a development job is open and the occupancy file is not being refreshed" if stale else ""
    # Written before the ledger, so it may be behind. A returned job leaves the file only at the next write, which may be the next job's.
    if not {j["run"] for j in file["jobs"]} <= returned or file["revision"] > ledger["revision"]:
        return "the occupancy file does not agree with the ledger"
    return ""


def site_verify(starting=False):
    """Looks only. The recovery after a reboot runs this verb too, right after it has restarted the service: 0 is good, 15 seconds at most."""
    need(show(SITE, "ActiveState")["ActiveState"] == "active", "site service is not active")
    loaded()
    end = time.monotonic()+15
    while True:
        why = unsettled(starting)
        if not why:
            break
        need(time.monotonic() < end, why)
        time.sleep(1)
    print("site service active, occupancy file", "fresh" if starting else "in order, watchdog fed")


def unsite():
    """Refuses while a seat is open. Ledger and records stay."""
    still_open = open_seats()
    need(not still_open, "a development seat is still open, end it first: "+", ".join(still_open))
    if (UNITS/SITE).exists() and show(SITE, "LoadState")["LoadState"] == "loaded":
        ctl("stop", SITE)
    unsite_verify()


def unsite_verify():
    for unit in (SITE, SEAT):
        need(show(unit, "ActiveState")["ActiveState"] in ("inactive", "failed"), unit+" is still running")
    print("site service stopped, no open seat")


VERBS = {f.__name__.replace("_", "-"): f for f in (ep_old_check, ep_old_off, ep_old_off_verify, ep_check, ep, ep_verify, ep_idle_verify,
                                                    ep_new_off, ep_new_off_verify, ep_old_on, ep_old_on_verify, container, runner, seat_limits,
                                                    site_check, site, site_verify, unsite, unsite_verify)}

if __name__ == "__main__":
    verb, *args = sys.argv[1:] or [""]
    if verb not in VERBS or args and (verb != "site" or args != ["--allow-seat-reload"]) or not sys.flags.isolated:
        raise SystemExit(__doc__)
    if "PLACE_FAKE_CTL" not in os.environ and (sys.platform != "linux" or os.getuid() != int("@@REMOTE_OPERATOR_UID@@")):
        raise SystemExit("@@REMOTE_NODE@@ operator only")
    os.umask(0o022)
    VERBS[verb](**({"allow_seat_reload": True} if args else {}))

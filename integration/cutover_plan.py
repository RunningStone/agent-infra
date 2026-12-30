"""Validate all inputs before touching a service. Installed files always come from resident.render."""
import base64
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from . import resident, sites, cutover_files as files
from .cutover_files import index_lock, digest, encode, private, require, state
from .render import ROOT, fill

STEPS = sites.current.path / "install-steps.json"
REQUIRED = ["item%02d" % i for i in range(1, 10)]
PHASES = ("stop", "switch", "start")
HOSTS = sites.current.hosts
ACTIONS = ("before", "apply", "verify", "undo", "restored")
DENY = {"daemon-reload", "daemon-reexec", "enable", "disable", "mask", "unmask", "edit",
        "set-property", "revert", "reenable", "preset", "preset-all", "link", "add-wants"}


def allowed(argv):
    require(isinstance(argv, list) and argv and all(isinstance(x, str) and x and
            not any(c in x for c in ("\0", "\n", "@@")) for x in argv), "expected resolved argv")
    require(not any(Path(a).name in {"rm","rmtree","--recursive","-rf","-fr"} for a in argv),
            "removal forbidden in install actions")
    words = set(argv)
    require(not any(any(unit.casefold() in x.casefold() for unit in sites.current.protected) or "daemon-reload" in x for x in argv),
            "protected Runner or reload")
    require(not any(Path(a).name in {"sh", "bash", "zsh", "dash", "eval"} for a in argv)
            and "-c" not in words, "no shell or inline action")
    if any(Path(a).name == "systemctl" for a in argv):
        require(not words.intersection(DENY), "unsafe user manager change")


def schedule(document, places, rows, values):
    require(document.get("schema") == "agent-infra.cutover/1" and
            document.get("required") == REQUIRED, "expected item01 through item09, smoke separate")
    steps, covered = {}, set()
    local = sites.current.local
    readonly = {k for k,v in places.items() if isinstance(v,dict) and v.get("install") is False}
    places = set(places)-readonly
    rows = [x for x in rows if x["place"] not in readonly]
    for row in document["steps"]:
        name, phase, uses = row["id"], row["phase"], row["places"]
        require(name not in steps and (name == f"{sites.current.remote}-ep" or
                re.fullmatch(r"item0[1-9]-[a-z0-9][a-z0-9_-]*", name)), "bad or duplicate id "+name)
        require(isinstance(uses, list) and uses and len(uses) == len(set(uses)), "places "+name)
        covered.update(uses)
        if phase == "files":
            require(set(row) == {"id", "places", "phase"}, "files cannot run commands "+name)
        else:
            require(phase in PHASES and row["host"] in sites.current.hosts and
                    type(row["order"]) is int and 0 <= row["order"] <= 999 and
                    type(row["timeout"]) is int and 0 < row["timeout"] <= 600, "step "+name)
            row = dict(row)
            for action in ACTIONS:
                require(isinstance(row[action], list), "need command array "+name)
                row[action] = [sites.current.command_path(fill(x, values, name)) for x in row[action]]
                allowed(row[action])
                if row["host"] == sites.current.remote:
                    require(row[action][0].startswith("/"), "remote executable must be absolute")
        steps[name] = row
    present = {r["place"] for r in rows}
    missing = [x for x in REQUIRED if not any(s.startswith(x+"-") for s in steps)]
    unknown = (covered | present) - set(places)
    uncovered = (present | set(places)) - covered
    empty = set(places) - present
    require(not (missing or unknown or uncovered or empty),
            f"missing {missing}, unknown {sorted(unknown)}, uncovered {sorted(uncovered)}, empty {sorted(empty)}")
    ep = steps.get(f"{sites.current.remote}-ep", {})
    require(ep.get("phase") == "switch" and ep.get("host") == sites.current.remote and ep["order"] == 30,
            "one remote EP switch between TLS and brokers required")
    for phase,names in (("stop",["item03-ep-pause",f"item02-broker-{sites.current.remote}-return",f"item02-broker-{local}-return",
                                 f"item02-tls-{local}-return",f"item02-tls-{sites.current.remote}-return"]),
                        ("switch",[f"item02-tls-{sites.current.remote}-refresh",f"item02-tls-{local}-refresh",f"{sites.current.remote}-ep",
                                   f"item02-broker-{sites.current.remote}-refresh",f"item02-broker-{local}-refresh"])):
        indexes=[steps[name]["order"] for name in names if name in steps and steps[name]["phase"]==phase]
        require(len(indexes)==len(names) and indexes==sorted(set(indexes)), "transport dependency "+phase)
    for name, phase, order in (("item01-bind", "switch", 90), ("item01-rebind-on-return", "stop", 30),
                               ("item02-window-pause","stop",10), ("item02-supervisor-pause","stop",20),
                               ("item02-supervisor-resume","start",30), ("item02-window-resume","start",40)):
        require(name in steps and (steps[name]["phase"], steps[name]["order"]) == (phase, order),
                "binding dependency "+name)
    result = sorted((s for s in steps.values() if s["phase"] != "files"),
                    key=lambda s: (PHASES.index(s["phase"]), s["order"], s["id"]))
    ids = [s["id"] for s in result]
    if "item03-mac-seat" in ids:
        require("item05-mac-ready" in ids and ids.index("item05-mac-ready") < ids.index("item03-mac-seat"),
                "Mac ledger must be ready before Mac seat")
    return result


class RebindClosed(ValueError):
    """The rebind read window closed without writing any registration."""


class SSHUnavailable(ValueError):
    """No reliable SSH reply. Only read-only probes may be repeated."""


def invoke(argv, seconds, body=b"", what="probe"):
    require(seconds > 0, "out of time for "+what)
    p = subprocess.run(argv, cwd=ROOT, input=body, capture_output=True, timeout=seconds)
    if what=="item01-rebind-on-return.undo" and p.returncode==4:
        raise RebindClosed("too close to renewal for again")
    if p.returncode and b"remote action start deadline passed" in (p.stderr or b""):
        raise ValueError(what+" remote action start deadline passed")
    if p.returncode == 255 and argv[0] == "/usr/bin/ssh":
        raise SSHUnavailable(f"{what} exit 255")
    require(p.returncode == 0, f"{what} exit {p.returncode}")
    return p.stdout


def ssh(values, argv):
    login = values[sites.current.ssh_key]
    require(login and not login.startswith("-") and not any(c.isspace() for c in login), "remote SSH")
    return ["/usr/bin/ssh", "-oBatchMode=yes", "-oConnectTimeout=6", "-oConnectionAttempts=1",
            "-oControlPath=none", "-oForwardAgent=no", "--", login, shlex.join(argv)]


def remote(values, source, args, timeout, why):
    suffix = "\nprint(json.dumps(main(**json.loads(" + repr(encode(args)) + "))))\n"
    data = invoke(ssh(values, ["/usr/bin/python3","-IBS","-"]), timeout,
                  source.encode()+suffix.encode(), why)
    return json.loads(data)


def wait_pending(plan):
    """An SSH client can be gone while its command is still waiting for the lock."""
    pending=plan.homes[sites.current.local]/"remote-pending.json"
    if not os.path.lexists(pending):
        return
    stamp=files.stamp(pending)
    ready=json.loads(pending.read_bytes())["start_by"]+2
    left=ready-time.time()
    require(left<=32,"check clocks before resuming remote action")
    if left>0:
        time.sleep(left)
    require(time.time()>=ready and files.stamp(pending)==stamp,"remote action still pending")
    pending.unlink()
    files.sync(pending.parent)


class Plan:
    def __init__(self, args):
        self.args = args
        require(Path.cwd() == ROOT, "run at repository root")
        for folder in (args.private, args.out):
            require(folder.is_absolute() and ROOT not in folder.parents and folder != ROOT, "external absolute path")
            files.safe(folder)
        require(state(args.private)["mode"] == 0o600, "private input must be 0600")
        self.commit, self.tag = resident.version()
        require(self.tag and self.tag == args.tag and self.commit == args.commit and
                resident.git("rev-parse","--verify","refs/tags/"+args.tag+"^{commit}").stdout.strip()
                == self.commit, "clean immutable tag and approved commit required")
        self.source = resident.Plan(args.private, {"renewal":str(args.renewal)})
        self.values = dict(self.source.values, GO=args.go)
        self.admin = Path(self.source.target["supervisor"]).parent
        self.original = Path(self.source.original["renewal"])
        self.destination = Path(self.source.target["renewal"])
        require(self.destination.name == "release" and self.destination.parent != self.original.parent
                and self.destination.parent.parent == self.original.parent.parent
                and re.fullmatch(r"a2-controller-r[0-9]+", self.destination.parent.name), "new release directory")
        self.batches = Path(self.source.original["renewal-base"])
        self.roots = {host: Path(self.values[sites.current.homes[host]]) / sites.current.relative
                      for host in sites.current.hosts}
        self.homes = {h:p/(".cutover-"+args.go) for h,p in self.roots.items()}
        self.deadline = None

    def remaining(self, timeout):
        return timeout if self.deadline is None else min(timeout, self.deadline-time.time())

    def resident(self, action):
        mode = "render" if action == "render" else "check"
        cmd = [sys.executable, "-B", "-m", "integration.resident", mode, "--private", str(self.args.private)]
        if mode == "render":
            cmd += ["--out", str(self.args.out)]
        else:
            cmd += ["--against", action, "--host", "all", "--json"]
        if action != "baseline":
            cmd += ["--place", "renewal="+str(self.destination)]
        process = subprocess.run(cmd, cwd=ROOT, stdin=subprocess.DEVNULL, timeout=self.remaining(135))
        require(process.returncode == 0, f"resident {action} exit {process.returncode}")

    def load(self):
        out = private(self.args.out)
        manifest = out/"INSTALL.json"
        raw = manifest.read_bytes()
        data = json.loads(raw)
        require(all(data.get(k) == v for k, v in self.source.metadata.items()), "different ops release")
        require(data["schema"] == "agent-infra.resident/1" and data["commit"] == self.commit and
                data["tag"] == self.tag and data["files"] == self.source.rows and data.get("removed",[]) ==
                [r for r in self.source.removed if r["place"] != "renewal"], "not the tagged INSTALL.json")
        self.rows = {h:[] for h in sites.current.hosts}
        self.payload = {h:{} for h in sites.current.hosts}
        entries = data["files"] + data.get("removed", [])
        self.steps = schedule(json.loads((sites.current.path / "install-steps.json").read_bytes()), self.source.places, entries, self.values)
        targets = set()
        for row in entries:
            host = row["host"]
            key = (host, row["target"])
            require(key not in targets and Path(key[1]).is_absolute() and ".." not in Path(key[1]).parts,
                    "duplicate or invalid target")
            targets.add(key)
            item = dict(row)
            if item["place"] == "renewal":
                item["baseline"] = None  # Old directory remains untouched.
            if "sha256" in item:
                path = out/item["place"]/item["path"]
                info = state(path)
                content = path.read_bytes()
                require(out in path.parents and info["mode"] == int(item["mode"], 8) and
                        digest(content) == item["sha256"], "rendered bytes changed "+str(path))
                item["bytes"] = len(content)
                self.payload[host][str(len(self.rows[host]))] = base64.b64encode(content).decode()
            self.rows[host].append(item)
        self.fallback = self.args.out.with_name(self.args.out.name+"-compatible")
        self.alternates = {h:{} for h in sites.current.hosts}
        self.monitor = set()
        self.add_return_rows()
        self.seal = digest(encode(dict(manifest=digest(raw), actions=digest((sites.current.path / "install-steps.json").read_bytes()),
                                       tag=self.tag, commit=self.commit, target=str(self.destination),
                                       private=state(self.args.private)["sha256"], second=state(self.fallback/"INSTALL.json")["sha256"])))
        return self

    def way(self, operation):
        cmd = ["/usr/bin/python3","-IBS",str(sites.current.path / "identity/way_back.py"),operation]
        if operation == "make":
            cmd += ["--private",str(self.args.private)]
        if operation != "which":
            cmd += ["--out",str(self.args.out.with_name(self.args.out.name+"-compatible"))]
        return invoke(cmd,self.remaining(80),what="compatible "+operation)

    def add_return_rows(self):
        private(self.fallback)
        self.way("check")
        manifest = json.loads((self.fallback/"INSTALL.json").read_bytes())
        table = json.loads((sites.current.path / "identity/way-back.json").read_bytes())["files"]
        # Include the old release directory even though forward placement is into a fresh one.
        for key, sha in self.source.baseline.items():
            if key.startswith("renewal/"):
                path = key.split("/",1)[1]
                self.rows[sites.current.local].append(dict(place="renewal",path=path,host=sites.current.local,target=str(self.original/path),
                                             baseline=sha,sha256=sha,mode="0400",preserve=True))
        targets = {(h,row["target"]):(i,row) for h in sites.current.hosts for i,row in enumerate(self.rows[h])}
        require(len(targets)==sum(map(len,self.rows.values())), "duplicate rollback target")
        seen = set()
        for alt in manifest["files"]:
            host = alt["host"]
            key = alt["place"]+"/"+alt["path"]
            require(key not in seen and table[key] == dict(original=alt["baseline"],second=alt["sha256"],
                    host=host,mode=alt["mode"]) and host == self.source.places[alt["place"]]["host"]
                    and alt["target"] == self.source.original[alt["place"]]+"/"+alt["path"],
                    "different rollback destination "+key)
            seen.add(key)
            pair = (host,alt["target"])
            if pair not in targets:
                require(alt["place"]=="renewal" and alt["baseline"] is None, "missing original "+key)
                targets[pair]=(len(self.rows[host]),dict(host=host,target=alt["target"],place="renewal",
                                                        path=alt["path"],baseline=None,preserve=True))
                self.rows[host].append(targets[pair][1])
            index,row=targets[pair]
            require(row["baseline"]==alt["baseline"],"wrong rollback preimage "+key)
            data=(self.fallback/key).read_bytes()
            require(digest(data)==alt["sha256"], "wrong second image")
            self.alternates[host][str(index)] = base64.b64encode(data).decode()
            row["alternate"] = dict(mode=alt["mode"], sha256=alt["sha256"])
        require(seen==set(table) and seen, "incomplete second image")
        names = {"monitor07/prometheus.yml","monitor07/rules.yml","monitor07/overview.json","proxy07/proxy.conf",
                 "health/mac_guest.py","health/resident_metrics.py","health/resident_notice.py"}
        names.update(f"health/{sites.current.remote}_{suffix}" for suffix in ("login.py","ops.py","probe.py","watch.json"))
        for suffix in ("metrics","notice"):
            names.add("launchd/local."+self.values["ACCOUNT"]+f".{sites.current.namespace}.resident-"+suffix+".plist")
        for row in self.rows[sites.current.local]:
            key = row["place"]+"/"+row["path"]
            if key in names:
                row["monitor"] = True
                self.monitor.add(key)
        require(self.monitor==names,"missing item07 files "+str(names-self.monitor))

    def files(self, host, op, seal=None, *, compatible=False, local_only=False):
        params = dict(op=op, root=str(self.homes[host]), rows=self.rows[host], seal=seal, until=self.deadline)
        params.update(protected=sites.current.protected, compatible=compatible,local_only=local_only)
        if op in ("inspect","backup"):
            if op=="backup" or hasattr(self,"records"):
                params["records"] = self.records[host]
        if op == "return" and compatible:
            params["payload"] = self.alternates[host]
        if op == "place":
            params["payload"] = self.payload[host]
        if host == sites.current.local:
            return files.transaction(**params)
        code = Path(files.__file__).read_text()+"\nmain = transaction\n"
        return remote(self.values, code, params, self.remaining(140), "remote "+op)

    def action(self, row, verb):
        cmd = row[verb]
        name = row["id"]+"."+verb
        print(name, flush=True)
        transport=row["id"].startswith((f"item02-tls-{sites.current.remote}-","item02-broker-"))
        if row["host"]!=sites.current.remote and not transport:
            invoke(cmd,self.remaining(row["timeout"]),what=name)
            return
        mutate=verb in ("apply","undo")
        pending=self.homes[sites.current.local]/"remote-pending.json"
        if mutate:
            wait_pending(self)
        returning=verb in ("undo","restored") or getattr(self,"returning",False)
        start_by=time.time()+(30 if returning else 10)
        if self.deadline is not None:
            start_by=min(start_by,self.deadline)
        if mutate:
            files.write(pending,encode(dict(action=name,start_by=start_by)))
        result=self.remote_action(row,verb,name,cmd,start_by)
        if mutate:
            pending.unlink()
            files.sync(pending.parent)
        return result

    def remote_action(self,row,verb,name,cmd,start_by):
        if row["host"] == sites.current.remote:
            # A lost SSH reply cannot be mistaken for permission to undo a running action.
            import inspect
            source = None
            seconds = row["timeout"]
            if row["id"] in ("item03-ep-pause",f"{sites.current.remote}-ep"):
                if verb in ("before","verify","restored"):
                    seconds = 120 if cmd[-1] in ("ep-idle-verify","ep-old-on-verify") else 60
                if row["id"]=="item03-ep-pause" or verb in ("undo","restored"):
                    require(cmd[:3]==["/usr/bin/python3","-IBS","-"] and cmd[-1].startswith(("ep-old-","ep-new-off")),
                            "expected a tagged EP action")
                    source=sites.current.place_source(self.values)
            code="import json\n"+inspect.getsource(index_lock)+inspect.getsource(locked_command)+"\nmain=locked_command"
            reply = remote(self.values,code,dict(index=str(self.homes[sites.current.remote]/"index.json"),
                           argv=cmd,program=source,until=self.deadline,start_by=start_by),self.remaining(seconds+10),name)
            require(reply["rc"] == 0, f"{name} exit {reply['rc']}")
            return reply["warning"]
        else:
            invoke([*cmd,"--start-by",str(start_by)],self.remaining(row["timeout"]),what=name)


def locked_command(index, argv, program=None, until=None, start_by=None):
    import fcntl, os, subprocess
    os.environ["XDG_RUNTIME_DIR"] = "/run/user/"+str(os.getuid())
    with open(index,"rb") as source:
        index_lock(source,until,start_by)
        result = subprocess.run(argv, input=(program or "").encode(), stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, pass_fds=(source.fileno(),))
        return {"rc":result.returncode,"warning":bool(result.stderr)}

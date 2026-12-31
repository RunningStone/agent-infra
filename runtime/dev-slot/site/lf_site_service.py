"""Resident @@REMOTE_NODE@@ site for the development seat. One process, one tick a second, two local sockets.
All state is on disk: a restart re-attaches to the original run by pid + start time + control group."""
import hashlib
import os
import socket
import stat
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import lf_eval_pin
import lf_ipc as ipc
from lf_fixed_cores import ALLOCATABLE, CORES, POOL, allowed, choose, threads, tier
from lf_booking_v1 import KINDS, assess, lf_row
from lf_policy import ep_gate
from lf_protocol import (GEN, MIB, RUN, SHA, SLOTS, Refused, Wait, check_contract, decode, digest, encode, exact,
                         fields, isint, key, need, same, valid)
from lf_site_host import runner_memory_limit

ROOT = Path(__file__).resolve().parents[2]                      # the generation folder
SCOPE = "SEPARATE"
RESULT = 64 * MIB
APPROVAL_AGE = 120
WIRE = {"check", "arm", "bind", "permit", "refresh", "observe", "stop", "free"}


def seat_mismatch():
    """@@DEFAULT_TEAM@@ programs on NODEB that are missing, out of release, or do not follow the pool."""
    late = lf_eval_pin.differing("nodeb", ROOT)
    if late:
        return list(late)
    try:
        import lf_eval_light
        if getattr(lf_eval_light, "FOLLOWS_POOL", None) is True:
            return []
    except ImportError:
        pass
    return ["eval-long/code/lf_eval_light.py"]


def seat_pool():
    """The whole pool only when @@DEFAULT_TEAM@@'s programs here follow the cores a seat really has and match this release.
    Wait without opening a seat until both sides match."""
    return () if seat_mismatch() else POOL


class Private:
    """The service's own records. Separate file and lock; always taken after site.lock, never before it."""
    def __init__(self, store):
        self.store, self.lock = store, threading.RLock()

    def read(self):
        with self.lock:
            return self.store.read()

    @contextmanager
    def change(self):
        with self.lock, self.store.transaction() as data:
            yield data


EMPTY = dict(schema="@@NAMESPACE@@.lf-site-service/1", approvals=None, offers={}, authority={},
             steps={}, retirement={}, box=None, alerts={})


class Service:
    def __init__(self, *, book, private, profiles, sample, io, host, stage, workspaces, admin_socket, box_socket,
                 clock=lambda: int(time.time()), mono=time.monotonic, publish_usage=None):
        from lf_nodeb import Deadline, Endpoint
        self.book, self.private, self.profiles, self.sample = book, private, profiles, sample
        self.io, self.host, self.stage, self.workspaces = io, host, Path(stage), Path(workspaces).resolve(strict=True)
        self.clock, self.mono = clock, mono
        self.paths = dict(admin=Path(admin_socket), box=Path(box_socket))
        self.local = threading.local()
        self.box_sock, self.box_lock, self.box_view = None, threading.RLock(), None
        self.offering = threading.RLock()                      # one offer or discard at a time
        self.disk, self.seen_dead = {}, {}
        self.stopping = threading.Event()
        ctx = dict(book=book, clock=clock, profiles=profiles, opening_sample=self.opening_sample, authority=self.authority,
                   admission=self.admission, own_box=self.own_box, current_approval=self.current_approval, limits=self.limits, unit_limits=self.unit_limits,
                   authenticate_process=self.authenticate_process, process_ready=self.process_ready,
                   export=io.export, wake_once=self.wake_once, monotonic_expired=Deadline(clock, mono),
                   stop_exact_tree=self.stop_exact_tree, memory_sample=self.memory_sample,
                   inspect_exit=self.inspect_exit, verify_retirement=self.verify_retirement,
                   owner_sample=self.owner_sample, publish_usage=publish_usage or self.keep_usage)
        self.endpoint = Endpoint(ctx, io)

    # ---- facts the wire dispatcher asks for -------------------------------------------------------------------
    def opening_sample(self, ledger):
        booking, facts = self.sample(ledger)
        try:
            facts["runner_memory_max_bytes"] = runner_memory_limit(self.host.runner_limits())
        except Wait as exc:
            self.alert("runner-admission", exc)
            raise
        return booking, facts

    def authority(self, run):
        row = self.private.read()["authority"].get(run)
        need(row, "no managed authority for this run")
        return row["contract"], row["grant"], row["reservation"]

    def admission(self, c, now):
        p = self.private.read()
        need(self.host.fenced() is False, "site fenced by STOP")
        need(p["box"] and p["box"].get("run") == c["allocation_id"], "execution box not prepared")

    def own_box(self, c):
        """Is the unit that is alive now the empty box prepared for this very ticket? Whatever cannot be seen is a no."""
        try:
            p, run = self.private.read(), c["allocation_id"]
            box = p["box"]
            return bool(box and box["run"] == run and run in p["offers"] and run not in p["steps"] and ipc.alive(box["identity"])
                        and fields(self.host.box_main(), {k: box["identity"][k] for k in ("pid", "ticks")}))
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            return False

    def current_approval(self, grant):
        a = self.private.read()["approvals"]
        now = self.clock()
        return bool(a and isint(a["observed_at"], now-APPROVAL_AGE, now) and digest(grant) in a["current"]
                    and now < grant["not_after"])

    def limits(self, c):
        box = self.private.read()["box"]
        need(box and box["run"] == c["allocation_id"], "execution box belongs to another step")
        return self.host.box_view(box["identity"], box["cores"])

    def unit_limits(self, c):
        """Before the seat runs (check, arm): only what is already fixed. The live control group is checked at enter."""
        have, (_, _, r) = self.limits(c), self.authority(c["allocation_id"])
        need(tier(c["limits"]) and allowed(r["cores"], seat_pool()) and r["cores"] == self.private.read()["box"]["cores"] and have["affinity"] == threads(r["cores"]), "cores differ from the reservation")
        return {k: have[k] for k in ("persistent_sha256", "source_matches", "affinity", "disk_ok")}

    def authenticate_process(self, body, c):
        """There is no Runner request here: the site itself enters, in enter() below."""
        need(getattr(self.local, "entering", None) == c["allocation_id"], "only the site itself enters")

    def process_ready(self, c, lease):
        p = self.private.read()
        step = p["steps"].get(c["allocation_id"])
        need(step and step["state"] == "STAGED", "nothing is waiting in the box yet")
        view = self.box("status")
        return view["state"] == "STAGED" and view["run"] == c["allocation_id"] and ipc.alive(p["box"]["identity"])

    def put_in_box(self, run, argv, env, cwd, fds, extra=()):
        """Put the program into the prepared box. It does not start: only enter() starts it, once. fds: stdin, stdout, stderr, extra."""
        self.authority(run)
        row = self.book.state.read()["runs"].get(run)
        need(row and row["state"] in ("ARMED", "BOUND", "PERMITTED") and not row.get("stop"), "ticket is not waiting for a start")
        need(Path(cwd).is_absolute(), "working directory")      # what the program may write is set by the unit, not here
        with self.private.change() as q:
            need(run not in q["steps"], "this ticket already had a start")
            q["steps"][run] = dict(state="STAGING", cwd=str(cwd), exit_code=None)
        self.box("stage", fds, run=run, argv=list(argv), env=env, cwd=str(cwd), extra=list(extra))
        with self.private.change() as q:
            q["steps"][run]["state"] = "STAGED"

    def enter(self, run):
        """The site's own start request, with the lease the controller put into the permit. Repeating it never starts twice."""
        c, _, _ = self.authority(run)
        lease = self.book.state.read()["runs"][run]["lease"]
        packet = dict(v=1, op="enter", key=key(c), body={k: lease[k] for k in ("lease_id", "fence", "instance_id")},
                      id="lf-"+digest([key(c), "enter", lease["lease_id"]]))
        self.local.run = self.local.entering = run              # wake_once reads the row that dispatch just wrote
        try:
            return decode(self.endpoint.handle(encode(packet), "R", lease["instance_id"]))
        finally:
            self.local.run = self.local.entering = None

    @property
    def book_row(self):
        return self.book.current["runs"][self.local.run]

    def wake_once(self, c, lease, handle):
        run = c["allocation_id"]
        with self.private.change() as p:
            step = p["steps"][run]
            need(step["state"] == "STAGED", "already woken")
            step.update(state="WOKEN", handle=handle)           # recorded first: no path can wake twice
        row = self.book_row
        view = self.box("wake", run=run, handle=handle, seconds=max(1, min(900, row["watch_until"]-self.clock()+15)))
        need(view["state"] in ("RUNNING", "EXITED") and view["handle"] == handle, "box did not start the step")
        with self.private.change() as p:
            p["steps"][run].update(state="RUNNING", child=view["child"])

    def stop_exact_tree(self, c, row, name):
        p = self.private.read()
        if not p["box"] or p["box"]["run"] != c["allocation_id"] or not ipc.alive(p["box"]["identity"]):
            return
        if name == "TERM":
            try:
                self.box("signal", name="TERM")
            except (Refused, OSError):
                pass
            self.host.signal_tree(p["box"]["identity"], "TERM")
        else:
            self.host.signal_tree(p["box"]["identity"], "KILL")

    def memory_sample(self, c, row):
        p = self.private.read()
        if row["state"] != "CONSUMED" or not p["box"] or not ipc.alive(p["box"]["identity"]):
            return None
        s = self.host.memory(p["box"]["identity"], dict(key=key(c), handle=row["handle"], started_at=row["started_at"]), self.clock)
        row["last_memory"] = dict(anon=s["anon"], shmem=s["shmem"], at=s["at"])
        return s

    def inspect_exit(self, c, row):
        run, p = c["allocation_id"], self.private.read()
        step, box = p["steps"].get(run), p["box"]
        mine = bool(box and box["run"] == run)
        if row["state"] == "SEALED":
            if mine:
                self.close_box(run)
            if step and step["state"] not in ("DENIED",):
                with self.private.change() as q:
                    q["steps"][run]["state"] = "DENIED"
            return dict(key=key(c), never_consumed=True, tree_empty=True, workspace_clean=True, transfer_done=True,
                        no_open_writers=True, usage={})
        need(step, "consumed without a recorded step")
        code = step.get("exit_code")
        if code is None:
            if mine and ipc.alive(box["identity"]):
                view = self.box("status")
                if view["state"] != "EXITED":
                    return None
                code = view["exit_code"]
            else:
                code = 255                                      # box gone with the step: its own code is lost
        if step.get("exit_code") is None:
            if mine and ipc.alive(box["identity"]):
                left = self.host.members(box["identity"])
                if left:                                        # nothing the step left behind may outlive it
                    self.host.signal_tree(box["identity"], "KILL" if step.get("sweep") else "TERM")
                    with self.private.change() as q:
                        q["steps"][run]["sweep"] = True
                    return None
                usage = self.host.usage(box["identity"], step)
                self.close_box(run)
            else:
                if not self.host.box_empty(box["identity"] if mine else None, step.get("child")):
                    return None                                 # the unit is gone but not yet its whole control group
                self.close_box(run)
                usage = {}
            with self.private.change() as q:
                usage["disk_peak_bytes"] = self.disk.get(run, step.get("disk"))
                q["steps"][run].update(state="EXITED", exit_code=code, usage=usage, ended=self.clock())
            step = self.private.read()["steps"][run]
        done = self.staged_result(run) or self.collect(c, row, step)
        if done["exit_code"] != code:
            raise Refused("result names another exit code")
        now = self.clock()
        return dict(run=run, contract=digest(c), lease_id=row["lease"]["lease_id"], fence=row["lease"]["fence"],
                    instance_id=row["lease"]["instance_id"], observed_at=now,
                    process_snapshot_sha256=digest(dict(box=step["box"], child=step.get("child"), members=[], at=now)),
                    tree_empty=True, workspace_clean=True, no_open_writers=True, transfer_done=True, retention_booked=True,
                    runner_done=True, exit_code=code, manifest=done["manifest"], content=done["content"],
                    files=done["files"], complete=done["complete"], usage=step["usage"])

    def collect(self, c, row, step):
        """The seat has ended and its control group is empty. A subclass stores what the seat handed in; nothing means failed."""
        return self.abandoned(c, row, step, "no result handed in")

    def verify_retirement(self, c, row, body):
        p = self.private.read()
        told = p["retirement"].get(c["allocation_id"])
        need(told and same(told["key"], key(c)) and told["history_sha256"] == body["history_sha256"]
             and told["manifest_sha256"] == body["manifest_sha256"], "retirement not delivered")
        slot = self.io.gates()["report"]["dev_slot"]
        gone = not (p["box"] and p["box"]["run"] == c["allocation_id"])
        return dict(idle=fields(slot, dict(State="Unclaimed", Activity="Idle")), gone=gone, transfer_done=True,
                    history_sha256=body["history_sha256"], key=key(c), observed_at=self.clock())

    def owner_sample(self, c, row):
        run, p = c["allocation_id"], self.private.read()
        view, slot = self.box("status"), self.io.gates()["report"]["dev_slot"]
        need(fields(slot, dict(State="Claimed", Activity="Busy")), "slot3 not owned")
        lease = row["lease"]
        live = (view["state"] == "RUNNING" and view["run"] == run and view["handle"] == row["handle"]
                and ipc.alive(p["box"]["identity"]))
        return dict(owner=dict(key=row["key"], native_start=row["T"], handle=row["handle"],
                    lease={k: lease[k] for k in ("fence", "instance_id", "lease_id", "claimed_at")}),
                    job=row["held"]["GlobalJobId"], slot=c["slot"], live=live, transfer_pending=False,
                    permit_verified=row["latch"] == "OPEN", at=self.clock())

    # ---- execution box ----------------------------------------------------------------------------------------
    def box(self, op, fds=(), **more):
        with self.box_lock:
            need(self.box_sock is not None, "execution box not connected")
            try:
                self.box_sock.settimeout(3)
                ipc.send(self.box_sock, dict(more, op=op), fds)
                reply = ipc.recv(self.box_sock, ipc.WIRE)[0]
            except (OSError, ValueError):
                self.box_sock.close()
                self.box_sock = None
                raise
            need(reply.pop("ok") is True, "box refused " + op + ": " + str(reply.get("why")))
            self.box_view = reply
            return reply

    def attach_box(self, sock, who):
        """Called for each box connection. Only the unit's own main process is accepted."""
        main = self.host.box_main()
        if not main or main["pid"] != who["pid"] or main["ticks"] != who["ticks"]:
            raise Refused("not the execution unit's main process")
        sock.settimeout(3)
        hello = ipc.recv(sock, ipc.WIRE)[0]
        need(hello.get("hello") == "lf-box/1", "box greeting")
        with self.box_lock:
            if self.box_sock is not None:
                self.box_sock.close()
            self.box_sock, self.box_view = sock, hello

    def open_box(self, run, cores):
        need(self.private.read()["box"] is None, "execution box in use")
        need(self.host.box_main() is None, "unrecorded execution unit is running")
        with self.box_lock:
            if self.box_sock is not None:
                self.box_sock.close()
            self.box_sock = None
        identity = self.host.box_start()
        with self.private.change() as q:
            q["box"] = dict(run=run, cores=cores, identity=identity, boot=self.host.boot())
        try:
            end = self.mono()+10
            while self.box_sock is None:
                need(self.mono() < end, "execution box did not report")
                time.sleep(.05)
            both = threads(cores)
            view = self.box("configure", cores=both, count=len(both))
            need(view.get("state") == "READY" and view.get("cores") == both, "execution box did not bind to the ticket's CPUs")
        except Exception:
            self.close_box(run)                                 # no offer or authority exists yet
            raise

    def close_box(self, run):
        p = self.private.read()
        if not p["box"] or p["box"]["run"] != run:
            return
        if ipc.alive(p["box"]["identity"]):
            try:
                self.box("quit")
            except (Refused, OSError, ValueError):
                pass
            self.host.box_stop(p["box"]["identity"])
        need(self.host.box_main() is None and not ipc.alive(p["box"]["identity"]), "execution box still there")
        with self.private.change() as q:
            if q["steps"].get(run) is not None:
                q["steps"][run]["box"] = p["box"]
            q["box"] = None

    # ---- end and results ------------------------------------------------------------------------------------------
    def local_stop(self, run, reason):
        from lf_site_v1 import dispatch
        c, _, _ = self.authority(run)
        packet = dict(v=1, op="stop", key=key(c), body=dict(reason=reason), id="lf-"+digest([key(c), "local-stop"]))
        dispatch(packet, dict(self.endpoint.ctx, actor="C", instance_id=None))

    @staticmethod
    def artifact(root, name):
        """Hash a plain file below the step's directory; every folder is opened without following links."""
        parts = name.split("/")
        need(name and not set(parts) & {"", ".", ".."}, "artifact path")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(root, flags | os.O_DIRECTORY)
        try:
            for folder in parts[:-1]:
                new = os.open(folder, flags | os.O_DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = new
            leaf = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=fd)
        except OSError as exc:
            raise Refused("artifact missing or not a plain file: "+name) from exc
        finally:
            os.close(fd)
        with os.fdopen(leaf, "rb") as f:
            a = os.fstat(f.fileno())
            need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1, "artifact is not a plain file: "+name)
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(MIB), b""):
                h.update(chunk)
            b = os.fstat(f.fileno())
            need((a.st_size, a.st_mtime_ns) == (b.st_size, b.st_mtime_ns), "artifact changed while hashing")
        return [a.st_size, h.hexdigest()]

    def store_result(self, run, raw, body, files, mark):
        folder = self.stage/run
        if not folder.exists():
            folder.mkdir(mode=0o700)
        done = encode(dict(mark, manifest_sha256=digest(raw), body_sha256=digest(body), files=files))
        for name, data in (("manifest.json", raw), ("body", body), ("done.json", done)):
            path = folder/name
            if path.exists():
                need(path.read_bytes() == data, "CONFLICT")
                continue
            temp = folder/("."+name+".new")
            with open(temp, "wb") as f:
                os.fchmod(f.fileno(), 0o400)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.rename(temp, path)

    def staged_result(self, run):
        folder = self.stage/run
        if not (folder/"done.json").exists():
            return None
        done = decode((folder/"done.json").read_bytes())
        raw, body = (folder/"manifest.json").read_bytes(), (folder/"body").read_bytes()
        need(digest(raw) == done["manifest_sha256"] and digest(body) == done["body_sha256"], "stored result changed")
        return dict(manifest=raw, content=body, files={k: tuple(v) for k, v in done["files"].items()},
                    complete=done["complete"], exit_code=done["exit_code"])

    def abandoned(self, c, row, step, why):
        """No result came. Close the ticket with an empty, explicitly failed result; a later one is a CONFLICT."""
        o, lease = c["offer"], row["lease"]
        manifest = dict(schema="@@NAMESPACE@@.lf-result-manifest/1", key=key(c), exit_code=step["exit_code"], body_bytes=0,
                        body_sha256=digest(b""), artifacts=[], **{k: lease[k] for k in ("lease_id", "fence", "instance_id")},
                        **{k: o[k] for k in ("task_id", "run_id", "node_id", "action", "task_attempt", "node_attempt", "execution_generation")})
        self.store_result(c["allocation_id"], encode(manifest), b"", {}, dict(complete=False, exit_code=step["exit_code"]))
        self.io.alert(c["allocation_id"], why)
        return self.staged_result(c["allocation_id"])

    # ---- controller side: lf-site-v1 ------------------------------------------------------------------------------
    def from_admin(self, sock, who):
        need(self.host.is_operator(who["pid"]), "only the managed login may use this entry")
        sock.settimeout(5)
        packet = ipc.recv(sock, ipc.WIRE + 16)[0]
        ipc.send(sock, self.manage(packet))

    def manage(self, packet):
        exact(packet, "v op id key body")
        op = packet["op"]
        if op in WIRE:
            return decode(self.endpoint.handle(encode(packet), "C", None))
        try:
            need(packet["v"] == 1 and valid(packet["id"], RUN) and type(packet["body"]) is dict and op in self.OPS, "request")
            c = None
            if packet["key"] is not None:
                c, _, _ = self.authority(packet["key"]["allocation_id"])
                need(same(packet["key"], key(c)), "another contract")
            body = getattr(self, "c_"+op)(c, packet["body"])
            code = "OK"
        except (Refused, Wait, KeyError, TypeError, OSError, RuntimeError, ValueError) as exc:
            text = str(exc) if isinstance(exc, (Refused, Wait)) else type(exc).__name__
            code = "BUSY" if isinstance(exc, Wait) else {"STALE": "STALE", "CONFLICT": "CONFLICT"}.get(text, "DENIED")
            body = dict(why=text)
        return dict(packet, code=code, body=body)

    OPS = ("offer", "authority", "approval", "revision", "arm_status", "readback", "open_matcher", "close_matcher",
           "owner", "evidence", "retirement", "discard", "health", "seat")

    def c_offer(self, _, b):
        """Choose cores and start an empty box. Nothing is booked: check and arm still decide."""
        with self.offering:                                     # a discard waits for an offer whose caller has given up
            return self.offer(b)

    def offer(self, b):
        exact(b, "run limits")
        run = b["run"]
        need(valid(run, RUN), "run")
        try:
            tier(b["limits"])
        except ValueError as exc:
            raise Refused(str(exc)) from exc
        old = self.private.read()["offers"].get(run)
        if old:
            p = self.private.read()["box"]
            need(p and p["run"] == run, "this offer is spent")
            return old
        need(self.private.read()["box"] is None, "another step is prepared")
        with self.book.atomic() as (ledger, db):
            need(db["admission"] == "MANAGED" and run not in db["runs"], "route closed or known run")
            # In the same site.lock transaction as the fresh resource sample.
            # Existing offers, heartbeats and returns never consult this budget.
            try:
                import trial_budget
                reason = trial_budget.refusal(b["limits"]["cpus"], b["limits"]["memory_mib"])
            except Exception as why:                            # missing or broken: that is a wait, not a free seat and not a dropped line
                reason = "trial budget not readable: "+type(why).__name__
            if reason is not None:
                raise Wait(reason)
            work = decode(encode(ledger))
            booking, facts = self.opening_sample(work)
            used, peers = set(), []
            for e in work["entries"]:
                if e["phase"] == "RETAINED":
                    continue
                used.update(e["protected_threads"])
                for n in e["cores"]:
                    used.update(facts["siblings"][str(n)])
                if e["kind"] == "lf_dev":
                    raise Wait("development seat already reserved")
                if e["kind"] in KINDS:
                    if e["phase"] != "ACTIVE":
                        raise Wait("@@DEFAULT_TEAM@@ has priority: "+e["run"])
                    peers.append(e["run"])
            among = seat_pool()
            if not among:
                late = seat_mismatch()
                raise Wait("waiting for @@DEFAULT_TEAM@@ programs of this release before opening a seat: "
                           + (", ".join(late) if late else "eval-long/code/lf_eval_light.py"))
            free = {n for n in facts["idle_cores"] if n in ALLOCATABLE and not set(facts["siblings"].get(str(n), [n])) & used}
            cores = choose(free, among)                         # whole cores of the pool, for this ticket's whole life; never others: wait instead
            if cores is None:
                raise Wait(getattr(self.sample, "why", None) or "not enough free cores for a seat; in use: "+", ".join(str(n) for n in among if n not in free))
            answer = dict(site="nodeb", slot=SLOTS["nodeb"], cores=cores, protected_threads=sorted(set(threads(cores))-set(cores)), root_mib=256,
                          disk_peak_mib=b["limits"]["disk_mib"], swap=False, peer_clearance=booking["peer_clearance"],
                          coexist=sorted(peers), runner_scope=SCOPE, revision=ledger["revision"])
            # Apply the same floors before starting even the empty holder. This
            # preview is private: only arm publishes a real reservation.
            now = self.clock()
            candidate = dict(allocation_id=run, limits=b["limits"], slot=answer["slot"], route_epoch=work["route_epoch"])
            work["entries"].append(lf_row(candidate, dict(answer, until=now+1), work, facts))
            assess(work, booking, facts, now, run)
        self.open_box(run, cores)
        with self.private.change() as p:
            p["offers"][run] = answer
        return answer

    def c_authority(self, _, b):
        exact(b, "contract grant reservation")
        c, run = b["contract"], b["contract"]["allocation_id"]
        need(c["site"] == "nodeb", "wrong site")
        check_contract(c, b["grant"], b["reservation"], self.profiles)
        with self.private.change() as p:
            offer, r = p["offers"].get(run), b["reservation"]
            need(offer and fields(r, {k: offer[k] for k in ("cores", "protected_threads", "root_mib", "peer_clearance",
                 "coexist", "runner_scope", "swap")}), "reservation differs from the site's offer")
            have = p["authority"].setdefault(run, b)
            need(same(have, b), "CONFLICT")
        return dict(accepted=True, key=key(c))

    def c_approval(self, _, b):
        exact(b, "observed_at current")
        now = self.clock()
        need(isint(b["observed_at"], now-5, now) and type(b["current"]) is list and all(valid(x, SHA) for x in b["current"]), "approval snapshot")
        with self.private.change() as p:
            need(not p["approvals"] or b["observed_at"] >= p["approvals"]["observed_at"], "STALE")
            p["approvals"] = b
        return dict(accepted=True)

    def c_seat(self, _, b):
        """Orders to the open seat (stop accepting, status). lf_seat_site.SeatService answers them."""
        raise Refused("no seat program on this site")

    def c_revision(self, c, b):
        return dict(revision=self.endpoint.revision(c))

    def c_arm_status(self, c, b):
        return self.endpoint.arm_status(c)

    def c_readback(self, c, b):
        """expected: 'closed', or {held, release} for this ticket's own opening."""
        x = b["expected"]
        image = ep_gate() if x == "closed" else ep_gate(c, x["held"], x["release"])
        return dict(confirmed=self.endpoint.verify_all_gates(c, image))

    def c_open_matcher(self, c, b):
        exact(b, "held release")
        self.endpoint.change_matcher(c, b["held"], b["release"], ep_gate(), ep_gate(c, b["held"], b["release"]))
        return dict(opened=True, release=b["release"])

    def c_close_matcher(self, c, b):
        exact(b, "running")
        self.endpoint.seal_matcher(c, b["running"], ep_gate())
        return dict(closed=True)

    def c_owner(self, c, b):
        exact(b, "running")
        return dict(confirmed=self.endpoint.owner_verified(c, b["running"]))

    def c_evidence(self, c, b):
        return self.endpoint.evidence(c)

    def c_retirement(self, c, b):
        exact(b, "history_sha256 manifest_sha256 job")
        run = c["allocation_id"]
        row = self.book.state.read()["runs"][run]
        need(valid(b["history_sha256"], SHA) and row.get("receipt") and row["receipt"]["manifest_sha256"] == b["manifest_sha256"]
             and (not row.get("held") or row["held"]["GlobalJobId"] == b["job"]), "not this finished job")
        with self.private.change() as p:
            have = p["retirement"].setdefault(run, dict(b, key=key(c)))
            need(same(have, dict(b, key=key(c))), "CONFLICT")
        return dict(accepted=True)

    def c_discard(self, _, b):
        """An offer that never became a booking: remove its empty box."""
        exact(b, "run")
        with self.offering:
            need(b["run"] not in self.book.state.read()["runs"], "already booked, use stop")
            self.close_box(b["run"])
            with self.private.change() as p:
                p["offers"].setdefault(b["run"], dict(discarded=True))      # an offer still on its way finds this number spent
        return dict(discarded=True)

    def c_health(self, _, b):
        state, p = self.book.state.read(), self.private.read()
        return dict(at=self.clock(), admission=state["admission"], route_epoch=state["snapshot_v1"]["route_epoch"],
                    revision=state["snapshot_v1"]["revision"], last_tick=self.last_tick, fenced=self.host.fenced(),
                    box=p["box"] and dict(run=p["box"]["run"], alive=ipc.alive(p["box"]["identity"]), connected=self.box_sock is not None),
                    runs={r: x["state"] for r, x in state["runs"].items() if x["state"] != "FREED"},
                    runner_limits=self.host.runner_limits(), alerts=p["alerts"])

    # ---- resident loop --------------------------------------------------------------------------------------------
    last_tick = 0

    def tick(self):
        """Works from local records only. Neither the controller nor @@DEVSLOT_OWNER@@ has to be reachable."""
        p = self.private.read()
        state = self.book.state.read()
        for run, step in p["steps"].items():
            row = state["runs"].get(run, {})
            if row.get("stop") or row.get("state") not in ("ARMED", "BOUND", "PERMITTED", "CONSUMED"):
                continue
            over = self.disk.get(run, 0) > p["authority"][run]["contract"]["limits"]["disk_mib"]*MIB
            if over:
                self.local_stop(run, "FAILED")
        self.endpoint.tick()
        box = p["box"]
        if box and ipc.alive(box["identity"]):
            self.host.confine(box["identity"], box["cores"])
            row = self.book.state.read()["runs"].get(box["run"])
            if row and row["state"] == "CONSUMED" and not row.get("stop") and self.box_sock and self.clock() < row["watch_until"]:
                self.box("beat", seconds=max(1, min(900, row["watch_until"]-self.clock()+15)))
            elif row and row["state"] in ("ARMED", "BOUND", "PERMITTED") and self.box_sock:
                self.box("beat", seconds=300)
        elif box and box["run"] not in state["runs"]:
            with self.private.change() as q:                    # unused box ended by its own dead-man's switch
                q["box"] = None
        self.last_tick = self.clock()

    def refresh_occupancy(self):
        # An offer can start its empty holder after releasing site.lock.
        if self.offering.acquire(blocking=False):
            try:
                self.book.refresh_returned()
            finally:
                self.offering.release()

    def measure_disk(self):
        p = self.private.read()
        for run, step in p["steps"].items():
            if step["state"] == "RUNNING":
                now = self.host.occupancy([self.workspaces])
                was = step.get("disk_before", now)              # what earlier seats left there is not this ticket's use
                self.disk[run] = max(self.disk.get(run, 0), step.get("disk") or 0, now-was)
                with self.private.change() as q:
                    q["steps"][run].update(disk=self.disk[run], disk_before=was)

    def keep_usage(self, event, report):
        path = self.stage/("usage-"+event+".json")
        if not path.exists():
            temp = path.with_suffix(".new")
            temp.write_bytes(encode(report))
            os.rename(temp, path)
        return path.read_bytes() == encode(report)

    def alert(self, where, exc):
        text = type(exc).__name__ + ": " + str(exc)[:200]
        if self.seen_dead.get(where) != text:                   # one line per change, not one per second
            self.seen_dead[where] = text
            self.io.alert(where, text)

    def every(self, seconds, name, call):
        while not self.stopping.wait(seconds):
            try:
                call()
                self.seen_dead.pop(name, None)
            except Exception as exc:                            # the loop must survive any single failure
                self.alert(name, exc)

    def listen(self, name, handler):
        path = self.paths[name]
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists() or path.is_symlink():
            need(stat.S_ISSOCK(path.lstat().st_mode), "socket path taken")
            path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        os.chmod(path, 0o600)
        server.listen(16)
        server.settimeout(.5)
        gate = threading.BoundedSemaphore(16)

        def serve(sock):
            keep = False
            try:
                pid, uid = ipc.peer(sock)
                who = ipc.process(pid)
                need(uid == os.getuid() and who and who["uid"] == uid, "caller")
                handler(sock, who)
                keep = name == "box"
            except (Refused, Wait, OSError, ValueError, KeyError, TypeError) as exc:
                self.alert("socket-"+name, exc)
                try:
                    ipc.send(sock, dict(event="denied", code="DENIED", why=str(exc) if isinstance(exc, (Refused, Wait)) else "input form", body={}))
                except (OSError, ValueError):
                    pass
            finally:
                if not keep:
                    sock.close()
                gate.release()

        def accept():
            while not self.stopping.is_set():
                try:
                    sock, _ = server.accept()
                except OSError:
                    continue
                sock.setblocking(True)
                gate.acquire()
                threading.Thread(target=serve, args=(sock,), daemon=True).start()
            server.close()
        threading.Thread(target=accept, daemon=True, name=name).start()

    def reconcile(self):
        """First thing after any start. Uncertain wake-ups become stops; nothing is started again."""
        with self.private.change() as p:
            if p["box"] and p["box"]["boot"] != self.host.boot():
                p["box"] = None                                 # the machine rebooted: the whole tree is gone
            for step in p["steps"].values():
                if step["state"] == "STAGING":
                    step["state"] = "DENIED"
        main, p = self.host.box_main(), self.private.read()
        if main and not (p["box"] and same(p["box"]["identity"], main)):
            raise Refused("an unrecorded execution unit is running; a person has to look")

    def run(self, ready=lambda: None, watchdog=lambda: None):
        self.reconcile()
        self.listen("box", self.attach_box)
        for _ in range(40):                                     # let a live box reconnect before the first verdict
            if self.box_sock or not self.private.read()["box"]:
                break
            time.sleep(.1)
        self.listen("admin", self.from_admin)
        for seconds, name, call in ((15, "disk", self.measure_disk), (5, "usage", self.endpoint.deliver_usage),
                                   (1, "occupancy-refresh", self.refresh_occupancy)):
            threading.Thread(target=self.every, args=(seconds, name, call), daemon=True, name=name).start()
        self.tick()
        ready()

        def beat():
            self.tick()
            watchdog()
        self.every(1, "tick", beat)

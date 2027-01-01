"""The site service for the development seat. Ledger, one-time start, watch, exit proof, result store and release are
lf_site_service unchanged. New here: the site starts the switch script itself, decides when to stop taking tasks, and
builds the result from what the script leaves behind.

Giving way is decided from the measured memory of @@REMOTE_NODE@@, not from tickets: heavy work of others uses its own entrance.

A planned stop always goes: seat.json says DRAINING, up to ten minutes (55 at the five-hour end), then TERM, then KILL
after 15 s. On the way back to the trial it lasts as long as running tasks need, up to the seat's own last moment. Only a
lost controller, a full disk or a lost holder skip the waiting."""
import json
import os
import stat
import time
from pathlib import Path

import lf_ipc as ipc
import lf_seat_order as law
from lf_booking_put import swap
from lf_fixed_cores import threads
from lf_protocol import ID, MIB, RUN, Refused, Wait, digest, encode, exact, isint, key, need, valid
from lf_site_host import CG, Host, show, systemctl
from lf_site_service import Service

WATCH = "devslot-watch.service"
REASONS = {"IDLE": law.CLOSE_S, "MEMORY": law.CLOSE_S, "OWNER": law.CLOSE_S, "TERM": law.LAST_S-law.ACCEPT_S, "BACK": law.LAST_S}
VIEW = dict(schema="@@NAMESPACE@@.lf-seat/1", seat=None, state="CLOSED", reason=None, cores=[], threads=[], memory_mib=0, slots=3,
            opened_at=0, accept_until=0, stop_at=0)


class SeatHost(Host):
    """The unit holds two sub-groups: owner (holder and relay) and work (the script and all tasks)."""
    @classmethod
    def adopt(cls, host):
        new = cls.__new__(cls)
        new.__dict__.update(host.__dict__)
        return new

    def box_start(self):
        need(systemctl("show", self.box, "--property=Delegate", "--value").strip() == "yes", "unit may not divide its control group")
        return super().box_start()

    def members(self, identity):
        return sorted(self.pids(self.group(identity)/"work"))

    def signal_tree(self, identity, name):
        """Only /work, so the holder stays and can report the exit code. The kernel ends the whole tree at once, new children
        included. TERM never comes this way: it goes to the script alone, through the holder."""
        (self.group(identity)/"work/cgroup.kill").write_text("1")

    def box_empty(self, identity, child):
        """Returned only when the unit is inactive without a main process and its whole control group is empty or gone."""
        row = show(self.box)
        if row["ActiveState"] not in ("inactive", "failed") or int(row["MainPID"]):
            return False
        uid = os.getuid()
        group = CG/(row["ControlGroup"] or "/user.slice/user-%d.slice/user@%d.service/app.slice/%s" % (uid, uid, self.box))[1:]
        if not group.exists():
            return True
        try:
            return all("populated 0" in f.read_text() for f in (group/"cgroup.events", *group.rglob("cgroup.events")))
        except FileNotFoundError:
            return False                                        # going away right now: look again next second

    def box_stop(self, identity):
        super().box_stop(identity)
        need(self.box_empty(identity, None), "execution unit is not empty yet")

    def watcher(self):
        return self.main(WATCH)[0]


def small(path, limit=MIB):
    """A plain file the script wrote, parsed; None when missing or not usable."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or not 0 < st.st_size <= limit:
                return None
            value = json.loads(f.read(limit+1))
            return (value, st.st_mtime) if type(value) is dict else None
    except (OSError, ValueError, RecursionError):
        return None


def count(x):
    return len(x) if type(x) in (list, dict) else x if type(x) is int and x >= 0 else 1      # not understood is not idle


class SeatService(Service):
    def __init__(self, **k):
        host = k["host"]
        super().__init__(**dict(k, host=SeatHost.adopt(host) if type(host) is Host else host))
        self.seat = self.stage.parent/"seat"
        self.paths["seat"] = self.paths["box"].parent.parent/"seat"/"seat.sock"
        self.order = self.read_order()
        self.copy = self.stage.parent.parent/"phase-copy.json"      # what the Mac told this machine about the switch
        self.wants, self.termed, self.shown, self.low = {}, None, (None, 0), {}

    def read_order(self):
        from lf_seat_pin import SEAT_ORDER
        return law.load(self.stage.parent/"authority/seat-order.json", SEAT_ORDER)

    # ---- facts asked by the shared code ---------------------------------------------------------------------------
    def admission(self, c, now):
        super().admission(c, now)
        need(self.order["order_from"] <= now and now+c["limits"]["wall_s"] <= self.order["order_until"], "seat order is over")
        need(not self.closing(self.private.read(), c["allocation_id"]), "seat already closing")

    def box(self, op, fds=(), **more):
        if op == "stage":
            more["net"] = dict(mode=self.order["network"], allow=self.order["allow"])
        return super().box(op, fds, **more)

    def stop_exact_tree(self, c, row, name):
        p = self.private.read()
        if not p["box"] or p["box"]["run"] != c["allocation_id"] or not ipc.alive(p["box"]["identity"]):
            return
        if name == "KILL":
            self.host.signal_tree(p["box"]["identity"], "KILL")
        elif row.get("stopping_at") != self.termed:               # TERM once: the script counts it as "stop right now"
            self.termed = row.get("stopping_at")
            self.box("signal", name="TERM")

    def manage(self, packet):
        """While the seat is stopping the controller hears "not now" to a renewal, not a refusal, which would halt its ticket."""
        if packet.get("op") == "refresh" and valid((packet.get("key") or {}).get("allocation_id"), RUN):
            row = self.book.state.read()["runs"].get(packet["key"]["allocation_id"])
            if row and row["state"] == "CONSUMED" and row.get("stop"):
                return dict(packet, code="BUSY", body=dict(state=None, retry_at=None))
        return super().manage(packet)

    def open_box(self, run, cores):
        if not self.private.read()["box"]:
            for p in (self.seat/"io").iterdir():                # what the last seat left; its result is already stored
                if p.is_file() or p.is_symlink():
                    p.unlink()
            with self.private.change() as q:
                q["seat"] = dict(run=run, close=None, idle_since=None, seen=None)
        super().open_box(run, cores)

    # ---- start: once, by the site itself -----------------------------------------------------------------------------
    def prepare(self, run):
        """Hand the script to the holder. Nothing runs yet; after a crash in between the ticket is never started."""
        script, home, logs = law.sealed(self.order), self.order["home"], self.seat/"log"
        fds = [os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)]
        try:
            fds += [os.open(logs/(run+"."+n), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600) for n in ("out", "err")]
            self.put_in_box(run, ["/usr/bin/python3", "-IBS", script, "run", "--seat", run], self.order["env"], home, fds)
        finally:
            for fd in fds:
                os.close(fd)

    def begin(self, run):
        out = self.enter(run)                                   # BUSY means a core is not quiet this second: asked again next tick
        if out["code"] not in ("OK", "BUSY"):
            self.alert("seat-start", Refused(str(out["body"].get("why", out["code"]))))

    def wake_once(self, c, lease, handle):
        self.show(self.book_row)                  # the script reads OPEN and its times in its first second
        super().wake_once(c, lease, handle)

    # ---- while it is open ----------------------------------------------------------------------------------------------
    @staticmethod
    def closing(p, run):
        s = p.get("seat")
        return s["close"] if s and s["run"] == run else None

    def close_seat(self, run, reason, started=None, room=None):
        now = self.clock()
        with self.private.change() as q:
            s = q.get("seat")
            need(s and s["run"] == run and q["box"] and q["box"]["run"] == run, "not the open seat")
            end = now+(REASONS[reason] if room is None else room)
            if started is not None:
                end = min(end, started+law.LAST_S)
            if s["close"] is None:
                s["close"] = dict(reason=reason, at=now, stop_at=end)
            elif end < s["close"]["stop_at"]:                   # another reason may shorten a slower close, never prolong
                s["close"].update(reason=reason, stop_at=end)
            return s["close"]

    def activity(self):
        """(busy, fresh). Missing, old or odd status counts as busy, so it can only delay the return, never hasten it."""
        got = small(self.seat/"io/status.json")
        if not got or not -5 <= time.time()-got[1] <= law.STALE_S:
            return True, False
        return any(count(got[0].get(k)) for k in ("running_commands", "queued_commands", "running_steps")), True

    @staticmethod
    def available_mib():
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])//1024
        raise ValueError("no MemAvailable")

    def crowded(self, now):
        """How long the seat may still take to close, None when there is no shortage. The whole machine as measured: work that
        never came through this entrance counts just the same. Each floor has its own unbroken minute."""
        free = self.available_mib()
        for floor in (law.FLOOR_MIB, law.HARD_FLOOR_MIB):
            if free >= floor:
                self.low.pop(floor, None)
            elif now < self.low.setdefault(floor, now):
                self.low[floor] = now
        over = [f for f, since in self.low.items() if now-since >= law.LOW_S]
        return None if not over else 0 if law.HARD_FLOOR_MIB in over else law.CLOSE_S

    def asked(self):
        """(requests that count, version of the switch). Forgotten here: what has run out, and everything that was not asked for under the version that the
        copy of the switch says is handed over now. So the way back clears them, and an old one never counts for the next hand-over."""
        copy = small(self.copy) if self.wants else None
        version = copy[0].get("version") if copy and copy[0].get("phase") == "handed-over" else None
        self.wants = {k: v for k, v in self.wants.items() if v[0] > self.clock() and v[1] == version}
        return len(self.wants), version

    def rule(self, run, row):
        now, started = self.clock(), row["started_at"]
        p = self.private.read()
        s = p["seat"]
        busy, fresh = self.activity()
        quiet = not busy and not self.asked()[0]
        if quiet != (s["idle_since"] is not None):
            with self.private.change() as q:
                q["seat"]["idle_since"] = now if quiet else None
            s = self.private.read()["seat"]
        if not fresh and now-started > 2*law.STALE_S:
            self.alert("seat-status", Refused("no fresh status.json"))
        room = self.crowded(now)
        if room is not None and (s["close"] is None or now+room < s["close"]["stop_at"]):
            self.close_seat(run, "MEMORY", started, room)       # with no room left the next second sends TERM, KILL comes 15 s later
            self.alert("seat-gives-way", Refused("@@REMOTE_NODE@@ memory below the floor for a minute"))
        elif s["close"] is None:
            if now >= started+law.ACCEPT_S:
                self.close_seat(run, "TERM", started)
            elif quiet and now-s["idle_since"] >= law.IDLE_S:
                self.close_seat(run, "IDLE", started)
        elif now >= s["close"]["stop_at"] and not row.get("stop"):
            self.local_stop(run, "TIMED_OUT" if s["close"]["reason"] in ("TERM", "BACK") else "CANCELLED")

    def show(self, row=None):
        """seat.json: the only file the switch script needs to read. The start passes its row, because the ledger is locked then."""
        p, now, v = self.private.read(), self.clock(), dict(VIEW)
        box = p["box"]
        if box:
            row = row or self.book.state.read()["runs"].get(box["run"], {})
            close, started = self.closing(p, box["run"]), row.get("started_at") or 0
            step = p["steps"].get(box["run"], {})
            v.update(seat=box["run"], state="OPENING", cores=list(box["cores"]), threads=threads(box["cores"]), memory_mib=16384)
            if started:
                v.update(state="OPEN", opened_at=started, accept_until=started+law.ACCEPT_S, stop_at=started+law.LAST_S)
            if close:
                v.update(state="DRAINING", reason=close["reason"], accept_until=0, stop_at=close["stop_at"])
            if row.get("stop") or row.get("state") in ("EXITED", "SEALED", "FREED") or step.get("state") in ("EXITED", "DENIED"):
                v.update(state="STOPPING", reason=v["reason"] or row.get("stop"), accept_until=0)
        if v != self.shown[0] or now-self.shown[1] >= 5 or now < self.shown[1]:
            swap(self.seat/"view/seat.json", encode(dict(v, at=now)), 0o444)
            self.shown = (v, now)
        return dict(v, at=now)

    def tick(self):
        self.asked()
        p = self.private.read()
        run = p["box"] and p["box"]["run"]
        row = self.book.state.read()["runs"].get(run) if run else None
        if row and row["state"] in ("ARMED", "BOUND", "PERMITTED") and not row.get("stop") and self.box_sock:
            try:
                if run not in p["steps"]:
                    self.prepare(run)
                elif row["state"] == "PERMITTED" and p["steps"][run]["state"] == "STAGED":
                    self.begin(run)
            except Exception as exc:                            # whatever it is, the watch below must go on
                self.alert("seat-start", exc)                   # the ticket expires by itself
        elif row and row["state"] == "CONSUMED" and row.get("latch") == "OPEN" and not row.get("stop"):
            try:
                self.rule(run, row)
            except Exception as exc:
                self.alert("seat-rule", exc)
        try:
            super().tick()
        finally:
            self.show()

    # ---- end ------------------------------------------------------------------------------------------------------------
    def record_test_audit(self, run, receipt, summary=None, event_at=None):
        """Record safe numeric test-route summary for NODEB monitoring without ever blocking seat return."""
        try:
            when = event_at if type(event_at) in (int, float) else (
                receipt.get("finished_at") if type(receipt) is dict and type(receipt.get("finished_at")) in (int, float)
                else self.clock()
            )
            when = max(0, int(when))
            prev_bypass = 0
            now_clock = int(self.clock())
            got_prev = small(self.seat / "last-test-audit.json", 4096)
            if got_prev is not None:
                prev = got_prev[0]
                if (prev.get("schema") == "@@NAMESPACE@@.lf-seat-test-audit/2"
                        and type(prev.get("last_bypass_at")) is int
                        and 0 <= prev["last_bypass_at"] <= now_clock + 60):
                    prev_bypass = prev["last_bypass_at"]
            valid_receipt = (type(receipt) is dict and receipt.get("schema") == "devslot.drain/1"
                             and receipt.get("seat") == run)
            bypass = 0
            routed = missed = submitted = 0
            verdict = "invalid"
            if valid_receipt:
                if all(type(receipt.get(k)) is int and receipt[k] >= 0
                       for k in ("hook_routed", "hook_missed", "takt_submitted")):
                    routed, missed, submitted = receipt["hook_routed"], receipt["hook_missed"], receipt["takt_submitted"]
                    bypass = int((routed > 0 or missed > 0) and submitted == 0)
                    verdict = "bypassed" if bypass else "clean"
                else:
                    verdict = "legacy"
            audit = dict(
                schema="@@NAMESPACE@@.lf-seat-test-audit/2",
                last_bypass_at=when if bypass else prev_bypass,
                last_close_at=when,
                last_close_verdict=verdict,
                routed=routed,
                missed=missed,
                takt_submitted=submitted,
            )
            if bypass:
                self.alert("seat-takt-bypass", Refused(f"开发位有测试命令但 takt 提交为 0：{run} routed={routed} missed={missed}"))
            if self.seat.is_dir():
                swap(self.seat / "last-test-audit.json", encode(audit), 0o600)
        except Exception as exc:
            try:
                self.alert("seat-test-audit", exc)
            except Exception:
                pass

    def collect(self, c, row, step):
        """Everything has ended. What the script handed in becomes the result; without its receipt the seat is still returned."""
        run, code = c["allocation_id"], step["exit_code"]
        got = {n: (small(self.seat/"io"/(n+".json"), 4*MIB + (1024 if n in ("drain-receipt", "summary") else 0)) or (None,))[0]
               for n in ("drain-receipt", "summary", "status")}
        receipt = got["drain-receipt"]
        if receipt is None or receipt.get("seat") != run or receipt.get("schema") != "devslot.drain/1":
            receipt = None
            self.alert("seat-receipt", Refused("已退净但回执缺失 "+run))      # the return itself does not wait for it
        body = json.dumps(dict(schema="@@NAMESPACE@@.lf-seat-result/1", seat=run, exit_code=code, close=self.closing(self.private.read(), run),
                               receipt=receipt, receipt_missing=receipt is None, summary=got["summary"], last_status=got["status"]),
                          ensure_ascii=True, sort_keys=True).encode()+b"\n"
        o, lease = c["offer"], row["lease"]
        manifest = dict(schema="@@NAMESPACE@@.lf-result-manifest/1", key=key(c), exit_code=code, body_bytes=len(body), body_sha256=digest(body),
                        artifacts=[], **{k: lease[k] for k in ("lease_id", "fence", "instance_id")},
                        **{k: o[k] for k in ("task_id", "run_id", "node_id", "action", "task_attempt", "node_attempt", "execution_generation")})
        self.store_result(run, encode(manifest), body, {}, dict(complete=code == 0 and receipt is not None, exit_code=code))
        self.record_test_audit(run, receipt, got["summary"], step.get("ended"))
        return self.staged_result(run)

    # ---- the watcher on @@REMOTE_NODE@@, the driver on the Mac ----------------------------------------------------------------------
    def from_watch(self, sock, who):
        main = self.host.watcher()
        need(main and who["ppid"] == main["pid"], "caller is not a child of "+WATCH)
        sock.settimeout(5)
        m = ipc.recv(sock, 4096)[0]
        if m["op"] == "want":
            need(valid(m["task"], ID) and isint(m["ttl_s"], 1, law.WANT_S) and isint(m.get("version"), 1) and len(self.wants) < 64, "want form")
            self.wants[m["task"]] = self.clock()+m["ttl_s"], m["version"]
        elif m["op"] == "done":
            self.wants.pop(m["task"], None)
        else:
            need(m["op"] == "status", "seat operation")
        ipc.send(sock, self.show())

    def c_seat(self, _, b):
        verb = b["verb"]
        if verb == "status":
            p, (wants, version) = self.private.read(), self.asked()
            return dict(self.show(), wants=wants, wants_version=version, idle_since=(p.get("seat") or {}).get("idle_since"), fresh=self.activity()[1])
        exact(b, "verb run")
        need(verb in ("close", "drain") and valid(b["run"], RUN), "seat verb")
        return self.close_seat(b["run"], "OWNER" if verb == "close" else "BACK", self.book.state.read()["runs"].get(b["run"], {}).get("started_at"))

    def reconcile(self):
        super().reconcile()
        self.show()
        self.listen("seat", self.from_watch)

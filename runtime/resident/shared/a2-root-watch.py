#!/usr/bin/env python3
"""Per-run root budget monitor, stop backstop, usage recorder and automatic result sealer.

Started by a2-native-owner.py as <run>-rootwatch.service before the payload unit exists.
It never submits, releases, or starts a payload.
"""
from contextlib import suppress
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from coexist import KILL_SECONDS, RETURN_SECONDS, RUN, TERM_SECONDS, need
from joint import decode, encoded, pinned, put
from owner_boundary import ROOT, RECEIPT_PARENT
import root_budget as budget

INTERVAL = 2.0


def operator():
    spec = importlib.util.spec_from_file_location("@@NAMESPACE@@_a2_site", HERE/"site.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class Watch:
    def __init__(self, run):
        need(RUN.fullmatch(run) and os.getuid() == int("@@REMOTE_OPERATOR_UID@@"), "exact A2 monitor identity")
        self.run, self.unit = run, run + ".service"
        self.where, self.stage = RECEIPT_PARENT/run, ROOT/"stages"/run
        self.grant = decode(pinned(self.where/"admission.json", 65536))
        self.opened = self.grant["open_at"]
        self.job = decode(pinned(self.where/"native-running.json"))["global_job_id"]
        self.site = operator()
        self.scope = decode(pinned(HERE/"site-binding.json"))["scope"]
        need(self.scope["run"] == run, "monitor bound to the managed run")
        self.first_term = None
        self.peak = {"occupied": 0, "root_total": 0, "receipts_measured": 0, "inodes": 0, "memory_peak": 0, "cpu_usage_usec": 0, "pids": 0, "swap_peak": 0,
                     "host_log_growth": 0, "host_log_unread": 0, "host_logs_over_margin": False,
                     "host_mem_available_min": None, "host_root_available_min": None}
        self.resume()

    def resume(self):
        with suppress(FileNotFoundError, ValueError, KeyError):
            old = decode(pinned(self.where/"root-watch.json", 32768))
            if old["run_id"] == self.run and old["global_job_id"] == self.job:
                self.peak, self.first_term = old["peak"], old["first_term"]

    def note(self, action, reason, row):
        path = self.where/("root-stop-" + action.lower() + ".json")
        if not path.exists():
            put(path, {"run_id": self.run, "global_job_id": self.job, "signal": action, "reason": reason,
                       "root": row, "at": int(time.time())})

    def sample(self):
        row = budget.occupancy(self.run)
        view = budget.unit_view(self.unit)
        group = budget.group_of(self.unit, view)
        usage = budget.group_usage(group)
        host = budget.host_view()
        top = self.peak
        for name in ("occupied", "root_total", "receipts_measured", "inodes"):
            top[name] = max(top[name], row[name])
        top["host_log_growth"] = max(top["host_log_growth"], row["host_log_growth"] or 0)
        top["host_log_unread"] += row["host_log_growth"] is None
        top["host_logs_over_margin"] |= row["host_logs_over_margin"]
        top["memory_peak"] = max(top["memory_peak"], usage.get("memory_peak", 0), usage.get("memory_current", 0))
        top["cpu_usage_usec"] = max(top["cpu_usage_usec"], usage.get("cpu_usage_usec", 0))
        top["swap_peak"] = max(top["swap_peak"], usage.get("swap_peak", 0))
        top["pids"] = max(top["pids"], usage.get("pids_current", 0))
        for key, name in (("host_mem_available_min", "mem_available"), ("host_root_available_min", "root_available")):
            top[key] = host[name] if top[key] is None else min(top[key], host[name])
        return row, view, group, usage, host

    def publish(self, phase, row, usage, host):
        put(self.where/"root-watch.json", {"run_id": self.run, "global_job_id": self.job, "phase": phase,
            "root": row, "soft": budget.SOFT, "hard": budget.HARD, "usage": usage, "host": host,
            "peak": self.peak, "first_term": self.first_term, "pid": os.getpid(), "at": int(time.time()),
            "not_measured": ["gpu-unused", "tailscaled-buffer-estimated-8MiB", "host-logs-observed-not-attributed", "ep-files-bounded"]}, replace=True)

    def step(self):
        """Returns True once the payload can no longer write."""
        row, view, group, usage, host = self.sample()
        launch = None
        with suppress(FileNotFoundError):
            launch = decode(pinned(self.where/"unit-launch.json"))
        alive = budget.populated(group)
        if launch is not None:
            need(view["InvocationID"] == launch["invocation_id"], "A2 invocation changed")
            exited = view["MainPID"] == "0"
            now = int(time.time())
            choice = budget.decide(row, exited, alive, self.first_term, now, self.opened + KILL_SECONDS)
            if choice is None and alive and self.first_term is None and now >= self.opened + TERM_SECONDS:
                choice = ("TERM", "approved-a2-term-boundary")
            if choice is not None:
                action, reason = choice
                self.note(action, reason, row)
                if action == "TERM":
                    self.first_term = now
                budget.signal_unit(self.unit, launch["invocation_id"], action)
            self.publish("running" if alive else "writer-exited", row, usage, host)
            return exited and not alive
        self.publish("before-launch", row, usage, host)
        return self.site.abandoned(self.where, self.run, self.job) is not None

    def settle(self):
        """Seal and publish without waiting for a business fetch, inside the native execute limit."""
        request = {"scope": self.scope, "global_job_id": self.job}
        while time.time() < self.opened + RETURN_SECONDS:
            try:
                self.site.dispatch("seal", request)
                receipt = self.site.dispatch("result", request)
                break
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as problem:
                put(self.where/"seal-waiting.json", {"reason": type(problem).__name__, "detail": str(problem)[:200],
                                                     "at": int(time.time())}, replace=True)
                time.sleep(15)
        else:
            raise SystemExit(0)
        final = self.where/"usage.json"
        if not final.exists():
            started = {}
            with suppress(FileNotFoundError):
                check = decode(pinned(self.where/"runtime-check.json", 65536))
                started = {name: check[name] for name in ("boot_id", "invocation_id", "sample_utc_ns")}
            put(final, {"run_id": self.run, "global_job_id": self.job, "peak": self.peak, "started": started,
                        "requested": {"cpus": 4, "memory_bytes": 17179869184, "gpus": 0,
                                      "root_write_budget_bytes": budget.HARD, "minutes": 300},
                        "result_status": receipt["terminal"]["status"],
                        "result_bytes": receipt["terminal"]["result_bytes"],
                        "root_at_end": budget.occupancy(self.run), "reclaimed_bytes": 0,
                        "not_measured": ["gpu-unused", "tailscaled-buffer-estimated-8MiB", "host-logs-observed-not-attributed", "ep-files-bounded"], "at": int(time.time())})


def main():
    need(len(sys.argv) == 2, "usage: a2-root-watch.py RUN")
    os.umask(0o077)
    watch = Watch(sys.argv[1])
    while True:
        begin = time.monotonic()
        if watch.step():
            break
        need(time.time() < watch.opened + RETURN_SECONDS, "original A2 return window closed")
        spent = time.monotonic() - begin
        time.sleep(max(INTERVAL - spent, 3 * spent, .2))
    watch.settle()


if __name__ == "__main__":
    try:
        main()
    except Exception as problem:
        # Output is not sent to the host journal; one replaceable receipt keeps the last reason.
        with suppress(OSError, ValueError):
            put(RECEIPT_PARENT/sys.argv[1]/"monitor-error.json", {"reason": type(problem).__name__,
                "detail": str(problem)[:300], "at": int(time.time())}, replace=True)
        sys.exit(1)

"""One protected, read-only site inspection for the old A2 during cold handover.
Call from the local NODEB site module. Never invoke 'reload-a2' to inspect a gate.
"""
from hashlib import sha256
import time
from pathlib import Path
import re

from coexist import CLOSED_LONG, LONG, need, matches
from joint import decode, pinned

RUN = "@@LONG_NAMED_RUN@@"
JOB = "@@RETIRED_JOB_ID@@"
CONTRACT = "@@RETIRE_CONTRACT@@"
READ_GATE = r"""
from pathlib import Path
import os,re,subprocess,sys
addr=Path('/state/run/.startd_address').read_text('ascii').splitlines()[0]
if not re.fullmatch(r'<@@POOL_NODEB_EP_REGEX@@:19620\?[A-Za-z0-9:.;_,%+?&=@/-]+>',addr) or 'sock=startd' not in addr or 'CCBID' in addr:
    raise ValueError('startd')
answer=subprocess.run(['/usr/bin/condor_config_val','-address',addr,*sys.argv[1:]],
   env={'CONDOR_CONFIG':'/etc/@@NAMESPACE@@/ep.conf','LANG':'C','PATH':'/usr/bin:/usr/sbin'},
   check=True,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,timeout=4)
sys.stdout.buffer.write(answer.stdout)
"""


def inspect(site, scope, transfers):
    need(scope["run"] == RUN and scope["contract_sha256"] == CONTRACT, "only old A2")
    a, ep, where = site.exact_site(scope)
    site.inspect_ep(ep)
    need(pinned(site.EP_GATE, 4096, 0o444) == CLOSED_LONG.encode(), "long gate still configured")
    values = dict(line.split(" = ", 1) for line in CLOSED_LONG.splitlines())
    def query(*args):
        return site.docker(ep, "container", "exec", "--user", "64:64", ep["nodeb_ep"], *args)
    answer = decode(query("/usr/bin/python3", "-IBS", "/opt/@@NAMESPACE@@/ep-native.py", "inspect-all"))
    need(answer["a2_gate"] == values and matches(answer["a2_slot"], {
        "Name": LONG, "State": "Unclaimed", "Activity": "Idle"}), "long slot not closed")
    live = query("/usr/bin/python3", "-IBS", "-c", READ_GATE, *values)
    need(live.decode("ascii").splitlines() == list(values.values()), "startd has not loaded closed gate")
    history = decode(pinned(where/"unit-launch.json"))
    observed = decode(pinned(where/"runtime-check.json"))
    keys = ("unit","job_id","global_job_id","invocation_id","main_pid","main_start_ticks")
    need(all(observed[key] == history[key] for key in keys) and history["unit"] == RUN+".service"
         and history["global_job_id"] == JOB and re.fullmatch("[0-9a-f]{32}",history["invocation_id"])
         and history["invocation_id"] != "0"*32 and type(history["main_pid"]) is int
         and history["main_pid"]>1 and type(history["main_start_ticks"]) is int and history["main_start_ticks"]>0,
         "no original NODEB invocation to retire")
    stopped(site,history,observed["control_group"],transfers)
    need(pinned(site.EP_GATE,4096,0o444)==CLOSED_LONG.encode() and
         query("/usr/bin/python3","-IBS","-c",READ_GATE,*values)==live,"matcher changed")
    return dict(job=JOB, run=RUN, writer_gone=True, transfer_pending=False,
                gate_file=sha256(CLOSED_LONG.encode()).hexdigest(), loaded_closed=True, at=int(time.time()))

def stopped(site, history, cgroup, transfers):
    """A collected transient unit is normal. Never turn a failed manager query into an empty result."""
    name=RUN+".service"
    need(cgroup.endswith("/"+name) and cgroup.startswith("/user.slice/user-@@REMOTE_OPERATOR_UID@@.slice/@@NODEB_USER_SERVICE@@/")
         and ".." not in Path(cgroup).parts and str(Path(cgroup))==cgroup, "wrong prior cgroup")
    def view():
        row=site.command([site.UNIT,"--user","list-units","--all","--plain","--no-pager",
                          "--no-legend","--",name]).decode("ascii").strip()
        if not row:
            return None
        need(len(row.splitlines())==1 and row.split()[0]==name,"unit list ambiguous")
        raw=site.command([site.UNIT,"--user","show","-p","Id,MainPID,ActiveState,SubState,ControlGroup,InvocationID",
                          "--",name]).decode("ascii")
        state=dict(line.split("=",1) for line in raw.splitlines())
        need(state["Id"]==name and state["MainPID"]=="0" and
             (state["ActiveState"],state["SubState"]) in (("inactive","dead"),("failed","failed"),("active","exited"))
             and state["InvocationID"] in ("", history["invocation_id"], "0"*32)
             and state.get("ControlGroup","") in ("",cgroup), "other invocation or active owner")
        return state
    before=view()
    need(transfers(JOB) is False, "transfer pending or unknown")
    empty_group(cgroup, before is None)
    need(view()==before,"unit changed while proving retirement")


def empty_group(cgroup, collected):
    group=Path("/sys/fs/cgroup"+cgroup)
    need(group.resolve()==group,"unexpected group path")
    try:
        events=(group/"cgroup.events").read_text()
    except FileNotFoundError:
        Path("/sys/fs/cgroup/cgroup.controllers").stat()
        try:
            group.lstat()
        except FileNotFoundError:
            return
        raise ValueError("missing population evidence")
    need(not collected and dict(row.split() for row in events.splitlines())["populated"]=="0",
         "retained cgroup or writers remain")

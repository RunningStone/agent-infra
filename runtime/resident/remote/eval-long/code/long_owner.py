"""NODEB only. A user unit owns one approved workload and never restarts it."""
from dataclasses import asdict
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
if __name__=="__main__":
    sys.path.insert(0,str(HERE))
from coexist import need, matches, GEN, LONG
from joint import directory, decode, encoded, pinned
from long_ticket import accepted, Ticket, digest, WORK as FLOW
from long_resources import BASE, WORK, UID, runtime
from order_model import MIB, RUN, SHA, shaped
from protected_io import save
from site_adapter import command

SYSTEM="/usr/bin/systemctl"
FIELDS=("Description,LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup,ExecMainCode,"
        "ExecMainStatus,Restart,KillMode,NRestarts,Result")
BOOT=Path("/proc/sys/kernel/random/boot_id")


def get(path):
    return decode(pinned(path,65536))


def identity(t):
    return dict(generation=GEN,run=t.run,job=t.job,contract=t.binding_hash)


def unit(t):
    return t.unit


def state(t):
    raw=command([SYSTEM,"--user","show","--property="+FIELDS,"--",unit(t)])
    return dict(line.split("=",1) for line in raw.decode("ascii").splitlines())


def ticks(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()[19])


def flow(verified,name):
    """Only locally sealed, pre-reviewed adapter code. No provider path or code in payload."""
    o,_,g,_=verified
    need(name in ("launch","verify") and shaped(o["workflow"],FLOW),"unsupported workflow")
    folder=directory(directory(BASE/"workflows")/o["workflow"])
    src=pinned(folder/(name+".py"),131072)
    need(digest(src)==g[name+"_sha256"],"different workflow code")
    env={"__name__":"approved_"+name,"__file__":str(folder/(name+".py"))}
    exec(compile(src,env["__file__"],"exec"),env)
    return env


def measure(root,cap):
    total,count=0,0
    pending=[root]
    while pending:
        folder=pending.pop()
        for entry in os.scandir(folder):
            info=entry.stat(follow_symlinks=False)
            count+=1
            need(count<=100000,"too many entries in case")
            if stat.S_ISDIR(info.st_mode):
                pending.append(Path(entry.path))
            else:
                need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,"case is not a regular tree")
            total+=max(info.st_blocks*512,info.st_size)
            need(total<=cap,"signed disk limit")
    return total


def start(t,base,view,request,verified):
    need(t.admissible(int(time.time())) and matches(request,dict(**identity(t),starts=1,slot=LONG))
         and type(request["started_at"]) is int and t.admissible(request["started_at"])
         and request["started_at"]<=time.time()+3, "invalid native start")
    # A missing unit may make 'show' return nonzero. Only a successful empty list admits the exclusive create.
    present=command([SYSTEM,"--user","list-units","--all","--plain","--no-pager","--no-legend","--",unit(t)])
    need(not present.strip(),"unit name occupied or unknown")
    now=int(time.time())
    stop=min(verified[2]["term"],now+verified[0]["limits"]["seconds"])
    need(now<t.cutoff and stop+15<=t.hard_until and stop-now>30,"insufficient execution time")
    record=dict(**identity(t),native_start=request["started_at"],cores=view["cores"],unit=unit(t),at=now,stop=stop)
    props=dict(Slice="app.slice",CPUAffinity=" ".join(map(str,view["cores"])),CPUQuota=str(t.cpus*100)+"%",
               MemoryMax=str(t.memory_mib*MIB),MemorySwapMax="0",LimitCORE="0",TasksMax="128",
               LimitFSIZE=str(t.disk_mib*MIB),RuntimeMaxSec=str(stop-now),TimeoutStartSec="8",
               TimeoutStopSec="5",KillMode="control-group",SendSIGKILL="yes",Restart="no",
               NoNewPrivileges="yes",RemainAfterExit="yes",StandardOutput="null",StandardError="null",UMask="0077")
    argv=["/usr/bin/systemd-run","--user","--quiet","--unit",unit(t),"--description=@@NAMESPACE@@-managed-"+t.binding_hash,"--service-type=exec"]
    argv.extend("--property="+k+"="+v for k,v in props.items())
    argv.extend(["/usr/bin/python3","-IBS",str(HERE/"long_owner.py"),"enter",t.run])
    # Consumed even if systemd-run times out. Observe this same unit; never relaunch it.
    save(base/"consumed.json",record)
    need(t.admissible(int(time.time())),"cutoff")
    command(argv,timeout=10)
    return {**identity(t),"at":int(time.time()),"requested":True}


def spent(t,base,inv,cgroup,out,began,peak,reason):
    """What the job used, read once after it ended and before this unit leaves. The cgroup counts the whole unit and
    its page cache. Unread is null, and nothing here may change the exit or hold up the return."""
    def read(get_value):
        try:
            return get_value()
        except Exception:
            return None
    group=Path(cgroup)
    cpu=read(lambda: int(dict(x.split() for x in (group/"cpu.stat").read_text().splitlines())["usage_usec"]))
    row=dict(**identity(t),invocation_id=inv,reason=reason,ended_at=int(time.time()),
             wall_seconds=round(time.monotonic()-began,3),
             cpu_seconds=None if cpu is None else round(cpu/10**6,3),
             memory_peak_bytes=read(lambda: int((group/"memory.peak").read_text())),
             disk_peak_bytes=read(lambda: max(peak,measure(out,t.disk_mib*MIB))))
    try:
        save(base/"usage.json",row)
    except Exception:
        pass


def run(run_id):
    order=accepted(BASE,run_id)
    base=directory(directory(BASE/"runs")/run_id)
    t=Ticket.from_order(order,get(base/"bound.json")["job"])
    record=get(base/"consumed.json")
    need(matches(record,{**identity(t),"unit":unit(t)}) and ordered(record,t,order),"different launch")
    out=directory(directory(directory(WORK)/t.run)/"case")
    need(not any(out.iterdir()),"not an empty dedicated output")
    pid=os.getpid()
    view=state(t)
    inv=os.environ["INVOCATION_ID"]
    need(re.fullmatch("[a-f0-9]{32}",inv) and inv!="0"*32 and
         matches(view,dict(InvocationID=inv,MainPID=str(pid),Restart="no",KillMode="control-group",NRestarts="0")),
         "not the admitted payload unit")
    observed=runtime(pid,unit(t),record["cores"],order[0]["limits"])
    need(observed["cgroup"]=="/sys/fs/cgroup"+view["ControlGroup"],"unit control group drift")
    stamp=int(time.time())
    need(t.admissible(stamp),"start too late")
    owner=dict(**identity(t),slot=LONG,starts=1,started_at=stamp,independent_owner=True,
       writer=str(out),unit=unit(t),main_pid=pid,main_start_ticks=ticks(pid),invocation_id=inv,
       cpus=t.cpus,memory_max=t.memory_mib*MIB,swap_max=0,disk_mib=t.disk_mib,hard_until=t.hard_until,
       return_by=t.return_by,boot=BOOT.read_text().strip(),resources=observed,native_start=record["native_start"])
    save(base/"owner.json",owner)
    # The launcher must validate frozen inputs and construct an isolated argv, never spawn a job.
    argv=flow(order,"launch")["plan"](order,out,record["stop"])
    need(argv[0]=="/usr/bin/bwrap" and "--unshare-all" in argv and "--clearenv" in argv and
         "--share-net" not in argv and t.admissible(int(time.time())) and
         record["stop"]>time.time()+5 and not os.path.lexists(BASE/"STOP"),"late or unisolated launch")
    save(base/"payload-intent.json",{**identity(t),"at":int(time.time()),"argv_sha256":digest(encoded(argv))})
    peak=0
    reason="complete"
    wall=record["stop"]
    began=time.monotonic()
    end=began+max(0,wall-time.time())
    broken=None
    child=subprocess.Popen(argv,cwd="/",env={"PATH":"/usr/bin:/bin","LANG":"C"},
         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True)
    try:
        while child.poll() is None:
            remaining=min(wall-time.time(),end-time.monotonic())
            if remaining<=0:
                reason="deadline"
                break
            fs=os.statvfs("/")
            need(4*(fs.f_blocks-fs.f_bfree)<3*fs.f_blocks,"root pressure")
            peak=max(peak,measure(out,t.disk_mib*MIB))
            try:
                child.wait(timeout=min(2,remaining))
            except subprocess.TimeoutExpired:
                pass
    except (OSError,ValueError) as why:
        broken=str(why)[:200] if isinstance(why,ValueError) else type(why).__name__
        raise
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=1)
        spent(t,base,inv,observed["cgroup"],out,began,peak,
              broken or (reason if reason!="complete" or child.returncode==0 else "payload exit "+str(child.returncode)))
    peak=max(peak,measure(out,t.disk_mib*MIB))
    from protected_io import artifact
    inventory=artifact(out,"manifest.json",MIB) if reason=="complete" and child.returncode==0 else None
    save(base/"process.json",dict(**identity(t),invocation_id=inv,reason=reason,rc=child.returncode,inventory=inventory,
                                  peak_disk_sample=peak,at=int(time.time())))
    return 0 if child.returncode==0 and reason=="complete" else 65


def ordered(rec,t,v):
    return (type(rec["at"]) is int and rec["native_start"]<=rec["at"]+3 and rec["at"]<=time.time() and
            t.admissible(rec["native_start"]) and t.admissible(rec["at"]) and
            rec["stop"]==min(v[2]["term"],rec["at"]+v[0]["limits"]["seconds"]))


def active(t,owner,verified):
    need(matches(owner,identity(t)) and owner["unit"]==unit(t) and BOOT.read_text().strip()==owner["boot"],
         "unrecognized owner or reboot")
    prior=BASE/"runs"/t.run/"exit-evidence.json"
    if os.path.lexists(prior):
        row=get(prior)
        need(matches(row,{**identity(t),"invocation_id":owner["invocation_id"]})
             and type(row["ok"]) is bool,"wrong exit")
        collect(t,owner["invocation_id"])
        return False,row["ok"]
    state_now=state(t)
    pid=owner["main_pid"]
    cg=Path(owner["resources"]["cgroup"])
    need(str(cg).startswith("/sys/fs/cgroup/user.slice/user-@@REMOTE_OPERATOR_UID@@.slice/@@NODEB_USER_SERVICE@@/") and
         cg.name==unit(t) and cg.resolve()==cg,"invalid writer group")
    if state_now["MainPID"]!="0":
        need(matches(state_now,dict(InvocationID=owner["invocation_id"],MainPID=str(pid),Restart="no",
             NRestarts="0",KillMode="control-group",ActiveState="active",SubState="running"))
             and ticks(pid)==owner["main_start_ticks"] and
             runtime(pid,unit(t),owner["resources"]["affinity"],verified[0]["limits"])==owner["resources"]
             and ticks(pid)==owner["main_start_ticks"],"different process")
        return True,False
    need(state_now.get("InvocationID","") in (owner["invocation_id"],"","0"*32)
         and state_now["SubState"] in ("exited","dead","failed")
         and state_now["ActiveState"] in ("active","inactive","failed"),"unconfirmed exit")
    try:
        events=(cg/"cgroup.events").read_text()
    except FileNotFoundError:
        Path("/sys/fs/cgroup/cgroup.controllers").stat()
        need(not os.path.lexists(cg),"unknown population")
    else:
        need(dict(line.split() for line in events.splitlines())["populated"]=="0","writers remain")
    need(state(t)==state_now,"state changed on inspection")
    ok=matches(state_now,dict(InvocationID=owner["invocation_id"],Result="success",NRestarts="0",
        ExecMainCode="1",ExecMainStatus="0",SubState="exited"))
    save(prior,dict(**identity(t),invocation_id=owner["invocation_id"],ok=ok))
    collect(t,owner["invocation_id"])
    return False,ok


def collect(t,inv=None):
    """Only release an already dead transient unit. Never stop a writer or a changed incarnation."""
    name=unit(t)
    root=Path("/sys/fs/cgroup/user.slice/user-@@REMOTE_OPERATOR_UID@@.slice/@@NODEB_USER_SERVICE@@")
    group=root/"app.slice"/name
    def view():
        return command([SYSTEM,"--user","list-units","--all","--plain","--no-pager","--no-legend","--",name]).strip()
    def vacant():
        (root/"cgroup.controllers").stat()
        need(group.resolve()==group,"indirect cgroup")
        try:
            raw=(group/"cgroup.events").read_text()
        except FileNotFoundError:
            try:
                group.lstat()
            except FileNotFoundError:
                return True
            raise
        need(dict(line.split() for line in raw.splitlines())["populated"]=="0","cgroup still populated")
        return False
    seen=view()
    if seen:
        need(len(seen.splitlines())==1 and seen.split()[0].decode()==name,"unit listing")
        row=state(t)
        actual=row["InvocationID"]
        need(row["Description"]=="@@NAMESPACE@@-managed-"+t.binding_hash and row["MainPID"]=="0" and row["Restart"]=="no" and row["NRestarts"]=="0"
             and (row["ActiveState"],row["SubState"]) in (("active","exited"),("inactive","dead"),("failed","failed"))
             and row["ControlGroup"] in ("",str(group)[len("/sys/fs/cgroup"):])
             and (actual in ("","0"*32,inv) or inv is None and re.fullmatch(r"[0-9a-f]{32}",actual)),
             "unit active or different")
        vacant()
        need(state(t)==row,"unit changed")
        if row["ActiveState"]!="inactive":
            verb="reset-failed" if row["ActiveState"]=="failed" else "stop"
            command([SYSTEM,"--user",verb,"--",name])
    need(not view() and vacant() and not view(),"unit or cgroup not yet gone")


if __name__=="__main__":
    need(len(sys.argv)==3 and sys.argv[1]=="enter" and shaped(sys.argv[2],RUN)
         and os.geteuid()==os.getuid()==UID and os.getegid()==int("@@REMOTE_OPERATOR_GID@@") and sys.flags.isolated
         and sys.flags.no_site and sys.flags.dont_write_bytecode and HERE==BASE/"code", "user unit only")
    sys.exit(run(sys.argv[2]))

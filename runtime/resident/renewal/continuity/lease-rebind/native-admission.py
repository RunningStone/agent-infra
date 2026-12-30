from pathlib import Path
import fcntl,hashlib,json,os,subprocess,sys,time
d,ap,root,supervisor,config,stage,verb=sys.argv[1:]
d=json.loads(d); root,supervisor,config,stage=map(Path,(root,supervisor,config,stage))
lock=supervisor.parent/"supervisor"/"queue-mutation.lock"
gate=config/"gate/gate.conf"
b=root/"retry-02-@@CHECKPOINT_DIR@@/bundle"
archive=stage/"submission-maintenance"; archive.mkdir(mode=0o700,exist_ok=True)
def exec(*command,user="0:0"):
    return subprocess.check_output([*d,"exec","--user",user,ap,*command],stderr=subprocess.DEVNULL,timeout=6)
def update(data,mode):
    path=gate.with_name(".production-identity-gate")
    with path.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
    path.chmod(0o444);os.replace(path,gate)
    for _ in range(25):
        try:
            if exec("/bin/cat","/run/@@NAMESPACE@@-admission/gate.conf")==data:break
        except subprocess.CalledProcessError:pass
        time.sleep(.2)
    else:raise ValueError("container gate bytes unavailable")
    fd = os.open(gate.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    exec("/usr/sbin/condor_reconfig","-name","submit@submit","-daemon","schedd")
    rule = next(line.partition(" = ")[2] for line in data.decode().splitlines()
                if line.startswith("SUBMIT_REQUIREMENT_ProductionRetry = "))
    expected = rule.replace("$(@@NAMESPACE_UPPER@@_ProductionAdmission)", mode).replace("$(@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@)", mode)
    tight = lambda word: "".join(word.split())
    for _ in range(25):
        try:
            s=exec("/usr/bin/condor_config_val","-name","submit@submit","-schedd","@@NAMESPACE_UPPER@@_ProductionAdmission","SUBMIT_REQUIREMENT_NAMES","@@NAMESPACE_UPPER@@_@@CHECKPOINT_GATE@@","SUBMIT_REQUIREMENT_ProductionRetry").decode().splitlines()
        except subprocess.CalledProcessError: s=[]
        if len(s)==4 and s[0]==s[2]==mode and tight(s[1])=="ProductionRetry,Capacity" and tight(s[3])==tight(expected):return
        time.sleep(.2)
    raise ValueError("actual gate did not read back")
def put(path,doc):
    tmp=path.with_name("."+path.name+".next")
    f=os.open(tmp,os.O_EXCL|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o400)
    with os.fdopen(f,"w") as f:json.dump(doc,f,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
with lock.open("r+") as f:
    fcntl.flock(f,fcntl.LOCK_EX)
    assert not exec("/usr/bin/condor_q","-allusers","-af","GlobalJobId",user="1000:1000").strip()
    active=supervisor/"OPEN.json"
    if verb=="close":
        assert active.is_file() and gate.read_bytes()==(b/"gate-open.conf").read_bytes()
        os.rename(active,archive/"OPEN-before.json")
        update((b/"gate-closed.conf").read_bytes(),"FALSE")
        put(archive/"closure.json",dict(utc=int(time.time()),queue_empty=True,sha256=hashlib.sha256(gate.read_bytes()).hexdigest()))
    elif verb=="open":
        assert not active.exists() and not (supervisor/"STOP").exists()
        data=json.loads((stage/"activation.json").read_bytes());deadline=data["common_not_after"]
        assert deadline>time.time()+600
        s=json.loads((supervisor/"active-readback.json").read_bytes())
        assert int(time.time())-s["observed_at"]<15 and s["phase"]=="closed"
        assert len(s["sites"])==2 and all(x["lease_end"]==deadline-60 and x["route_verified"] and x["state"]=="Unclaimed" and not x["admission_open"] for x in s["sites"].values())
        p=b/"live-policy.json"; old=json.loads(p.read_bytes())
        if not (archive/"live-policy-before.json").exists():
            (archive/"live-policy-before.json").write_bytes(p.read_bytes()); (archive/"live-policy-before.json").chmod(0o400)
        old["not_after"]=deadline-600
        put(p,old)
        update((b/"gate-open.conf").read_bytes(),"TRUE")
        put(active,dict(generation=old["generation"],not_after=old["not_after"]))
        put(archive/"reopen.json",dict(utc=int(time.time()),not_after=old["not_after"],queue_empty=True,sha256=hashlib.sha256(gate.read_bytes()).hexdigest()))
    else: raise ValueError("lifecycle verb")
print("same schedd production admission "+verb)


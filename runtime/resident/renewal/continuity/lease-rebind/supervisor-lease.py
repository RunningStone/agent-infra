from pathlib import Path
import json,os,sys,time,subprocess
p=Path(sys.argv[1]);old=p/"plan.json"; ad=Path(sys.argv[2]); d=json.loads(sys.argv[3]);cid=sys.argv[4]
roll=json.loads((ad/"activation.json").read_bytes()); until=roll["common_not_after"]-60
assert roll["generation"]=="@@GENERATION@@" and 0<until-time.time()<86400
plan=json.loads(old.read_bytes())
raw=subprocess.check_output([*d,"exec","--user","0:0",cid,"/usr/bin/condor_status","-json","-attributes","Name,Machine,State,Activity,@@NAMESPACE_UPPER@@Admission,AuthenticatedIdentity,LastHeardFrom,DaemonStartTime,MyAddress"])
sites=json.loads(raw)
for site,mach,principal,ip in (("mac","@@LOCAL_MACHINE@@","stock-ep-mac@compute.internal",".4"),("nodeb","@@REMOTE_MACHINE@@","@@REMOTE_EP_IDENTITY@@@compute.internal",".5")):
    x,=[x for x in sites if x["Machine"]==mach]
    assert x["AuthenticatedIdentity"]==principal and x["Name"]=="slot1@"+mach and x["MyAddress"].startswith("<@@POOL_IPV4_PREFIX@@"+ip+":19620?")
    assert (x["State"],x["Activity"],x["@@NAMESPACE_UPPER@@Admission"])==("Unclaimed","Idle",False) and time.time()-x["LastHeardFrom"]<18
    plan["sites"][site].update(lease_end=until,daemon_start=x["DaemonStartTime"],address=x["MyAddress"])
os.umask(0o077)
with (ad/"plan-before.json").open("xb") as f:f.write(old.read_bytes())
tmp=p/".plan-renew"
with tmp.open("x") as f:json.dump(plan,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
tmp.chmod(0o400);os.replace(tmp,old)
with (ad/"site-lease-readback.json").open("xb") as f:f.write(raw)
print(until)


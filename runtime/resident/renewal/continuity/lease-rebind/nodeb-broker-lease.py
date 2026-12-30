from pathlib import Path
import json,os,re,sys,time
p=Path(sys.argv[1]); bound=int(sys.argv[2]); stamp=sys.argv[3]
assert re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",stamp) and 0<bound-time.time()<=86400
assert not (p/"STOP").exists() and (p/"runs/@@REMOTE_PRIOR_RUN@@/result.json").is_file()
os.umask(0o077)
a=p/"grants"/("rotation-"+stamp); a.mkdir()
target=p/"profile.json"; raw=target.read_bytes()
(a/"profile-before.json").write_bytes(raw)
d=json.loads(raw);d["lease_end"]=bound
t=p/".profile-new"
fd=os.open(t,os.O_EXCL|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o400)
with os.fdopen(fd,"w") as f:json.dump(d,f,separators=(",",":"),sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
os.replace(t,target)
sock=p/"ep-bridge/request.sock"
if sock.exists(): os.rename(sock,a/"old-request.sock")
print("NODEB broker bound new deadline")


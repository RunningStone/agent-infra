from pathlib import Path
import hashlib,json,os,re,sys,time
p=Path(sys.argv[1]); bound=int(sys.argv[2]); stamp=sys.argv[3]
assert re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",stamp) and 0<bound-time.time()<=86400
state=p/"state";old=state/"profile.json"; broker=p/"broker-code/broker.py"; side=p/"supervision/site-active.py"
released=state/"spent.json"
assert released.is_file() and (state/"result.json").is_file()
assert json.loads(released.read_bytes())["global_job_id"]=="@@BROKER_RELEASE_JOB_ID@@"
assert (p/"admission/99-gate.conf").read_bytes()==b"@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n"
os.umask(0o077)
review=state/("rotation-"+stamp);review.mkdir()
def put(path,raw):
    t=path.with_name("."+path.name+".rotate")
    fd=os.open(t,os.O_EXCL|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,"wb") as f: f.write(raw); f.flush(); os.fsync(f.fileno())
    os.replace(t,path)
if 'spent request is frozen' not in broker.read_text():
    text=broker.read_text()
    start='''        check(not os.path.lexists(self.root/"spent.json"),"run already spent")
'''
    pre='''        check(raw==REQUEST and not flags&socket.MSG_TRUNC,"fixed workload request")
'''
    assert text.count(start)==text.count(pre)==1
    text=text.replace(start,"")
    text=text.replace(pre,pre+'''        check(not os.path.lexists(self.root/"spent.json"),"spent request is frozen")
''')
    compile(text,str(broker),"exec")
    orig=broker.read_bytes(); companion=side.read_text()
    h=hashlib.sha256(orig).hexdigest()
    assert companion.count(h)==1
    (review/"broker.py.original").write_bytes(orig)
    (review/"site-active.py.original").write_text(companion)
    put(broker,text.encode())
    new=hashlib.sha256(broker.read_bytes()).hexdigest()
    put(side,companion.replace(h,new).encode())
oldbytes=old.read_bytes(); new=json.loads(oldbytes)
(review/"profile-before.json").write_bytes(oldbytes)
new["lease_end"]=bound
put(old,(json.dumps(new,sort_keys=True,separators=(",",":"))+"\n").encode())
sock=state/"ep-bridge/request.sock"
if sock.exists(): os.rename(sock,review/"old-request.sock")
print("Mac broker bound new deadline; spent proof remains")


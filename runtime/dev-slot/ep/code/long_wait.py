"""EP only. No launch capability, user paths or connections."""
import os
import sys
import time
from coexist import GEN, LONG, A2_EXECUTE, matches, need
from native_wait import MANAGED, read_sealed
from order_model import RUN, SHA, shaped
from long_ticket import PROFILE, Ticket


def wrap(starter):
    marker=(PROFILE+"\n").encode("ascii")
    need(sys.argv == [starter.HERE,*starter.ARGUMENTS] and os.statvfs(MANAGED).f_flag & os.ST_RDONLY,
         "expected read-only managed export")
    with starter.opened(str(MANAGED),starter.DIRECTORY) as root:
        mount=os.fstat(root)
        need(mount.st_uid==0 and not mount.st_mode & 0o022,"managed export owner")
        with starter.verified_io(os.getpid(),execute_root=A2_EXECUTE,marker=marker) as (scratch,files):
            run=starter.projected_ad(scratch,".job.ad",{"cirunid"})["cirunid"]
            need(shaped(run,RUN),"bad native run")
            receipt,_=read_sealed(root,"long-"+run+"-grant.json")
            t=Ticket(**receipt)
            job=starter.projected_ad(scratch,".job.ad",t.signature.keys())
            machine=starter.projected_ad(scratch,".machine.ad",{"name","@@NAMESPACE@@generation"})
            need(run==t.run and t.admissible(int(time.time())) and matches(job,t.signature)
                 and matches(machine,{"name":LONG,"@@NAMESPACE@@generation":GEN})
                 and all(os.path.samestat(os.fstat(fd),old) for fd,old in enumerate(files)),
                 "wrong claim")
        end=time.monotonic()+max(0,t.hard_until-time.time())
        while time.time()<t.hard_until and time.monotonic()<end:
            try:
                result,raw=read_sealed(root,"long-"+run+"-terminal.json")
            except FileNotFoundError:
                time.sleep(.5)
                continue
            expected=dict(schema="@@NAMESPACE@@.long-result/1",generation=GEN,run=t.run,job=t.job,
                          contract=t.binding_hash,slot=LONG,starts=1)
            need(set(result)==set(expected)|{"outcome","manifest_sha256"} and matches(result,expected)
                 and shaped(result["manifest_sha256"],SHA) and result["outcome"] in ("ok","failed")
                 and os.path.samestat(os.fstat(1),files[1]),"wrong terminal")
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
            return 0 if result["outcome"]=="ok" else 65
    raise ValueError("no managed result within the authorized native window")

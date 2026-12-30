"""Signed synthetic probe only. No mesh, solver, scoring input or application network."""
import os
from pathlib import Path
import time
from coexist import need
from joint import decode,directory,pinned
from long_resources import BASE,WORK
from long_ticket import digest


PROGRAM=r"""
import hashlib,json,os,sys,time
run=sys.argv[1]
start=time.monotonic()
chain=hashlib.sha256(run.encode('ascii')).digest()
with open('samples','xb',buffering=0) as f:
    for i in range(420):
        when=start+10*i
        time.sleep(max(0,when-time.monotonic()))
        dt=round((time.monotonic()-start)*1000)
        if abs(dt-i*10000)>2000:
            raise RuntimeError('sample late')
        msg=('%d %d'%(i,dt)).encode()
        chain=hashlib.sha256(chain+msg).digest()
        line=msg+b' '+chain.hex().encode()+b'\n'
        if f.write(line)!=len(line):
            raise OSError('short write')
        os.fsync(f.fileno())
with open('manifest.json','x') as f:
    json.dump(dict(run=run,count=420,chain=chain.hex()),f,sort_keys=True)
    f.flush()
    os.fsync(f.fileno())
"""


def check(verified):
    o,_,g,_=verified
    mode=o["parameters"]["mode"]
    duration=4260 if mode=="cross" else 4200
    need(mode in ("no-release","cross") and o["parameters"]==dict(mode=mode)
         and o["workflow"]=="infra-long-probe" and o["key"]=="infra-long-probe-"+mode
         and o["limits"]==dict(cpus=2,memory_mib=512,disk_mib=256,seconds=duration)
         and g["cutoff"]==g["opens"]+420 and g["term"]==g["cutoff"]+duration
         and g["hard_until"]==g["term"]+60 and g["return_by"]==g["hard_until"]+900,
         "not a reviewed synthetic profile")
    folder=directory(BASE/"authority/approvals"/o["run"])
    env=pinned(folder/"environment.json",4096)
    need(digest(env)==g["environment_sha256"] and
         decode(env)==dict(schema="@@NAMESPACE@@.probe-tools/1",python=digest(Path("/usr/bin/python3").read_bytes()),
                           bwrap=digest(Path("/usr/bin/bwrap").read_bytes()))
         and decode(pinned(folder/"input.json",4096))==dict(run=o["run"],synthetic=True),
         "probe environment or input")
    return mode


def plan(verified,out,stop):
    run=verified[0]["run"]
    need(check(verified)=="cross" and directory(out)==WORK/run/"case" and not any(out.iterdir())
         and time.time()+4192<stop,"probe cannot start in this window")
    return ["/usr/bin/bwrap","--unshare-all","--new-session","--die-with-parent","--clearenv",
            "--cap-drop","ALL","--ro-bind","/usr","/usr","--symlink","usr/lib","/lib",
            "--symlink","usr/lib64","/lib64","--dev","/dev","--remount-ro","/dev",
            "--bind",str(out),"/out","--chdir","/out","/usr/bin/python3","-IBS","-c",PROGRAM,run]

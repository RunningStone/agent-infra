"""Recompute all 420 entries. This alone makes no claim about the native reconnect."""
from hashlib import sha256
from coexist import need
from joint import decode,directory,pinned
from long_resources import BASE
from long_ticket import digest
from protected_io import artifact


def check(verified):
    o=verified[0]
    cfg=pinned(directory(BASE/"authority/approvals"/o["run"])/"acceptance.json",4096)
    need(o["workflow"]=="infra-long-probe" and digest(cfg)==o["acceptance_sha256"]
         and decode(cfg)==dict(run=o["run"],mode=o["parameters"]["mode"],step_ms=10000,count=420),
         "wrong probe acceptance")


def validate(run,raw,manifest):
    chain=sha256(run.encode("ascii")).digest()
    lines=raw.splitlines(keepends=True)
    need(len(lines)==420,"missing sample")
    for i,line in enumerate(lines):
        n,elapsed,_=line.split()
        offset=int(elapsed)
        need(int(n)==i and abs(offset-10000*i)<=2000,"bad sample or elapsed time")
        msg=("%d %d"%(i,offset)).encode()
        chain=sha256(chain+msg).digest()
        need(line==msg+b" "+chain.hex().encode()+b"\n","sample digest mismatch")
    need(decode(manifest)==dict(run=run,count=420,chain=chain.hex()),"manifest mismatch")
    return dict(run=run,accepted=True,manifest_sha256=digest(manifest),chain=chain.hex(),count=420)


def verify(verified,case):
    check(verified)
    need(verified[0]["parameters"]=={"mode":"cross"} and
         {v.name for v in directory(case).iterdir()}=={"samples","manifest.json"},"not a probe result")
    def read(name):
        signed=artifact(case,name,65536)
        data=(case/name).read_bytes()
        need(digest(data)==signed["sha256"],"changed probe file")
        return data
    return validate(verified[0]["run"],read("samples"),read("manifest.json"))

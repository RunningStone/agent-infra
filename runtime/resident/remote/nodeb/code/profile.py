#!/usr/bin/python3 -IBS
"""Derive the broker profile from a locally running, verified cold NODEB EP."""
import os
from pathlib import Path
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from broker import Broker, CODE, ERRORS, GEN, GID, HEX, HOME, IMAGE, MACHINE, ROOT, UID, decode, encode, need, owned_dir


def map_id(raw, identity):
    matches = [outside+identity-first for first,outside,length in
               (tuple(map(int,line.split())) for line in raw.splitlines()) if first <= identity < first+length]
    need(len(matches)==1 and matches[0]>0,"single rootless namespace identity")
    return matches[0]


def main(ep_id, expires):
    need(sys.platform == "linux" and os.getuid() == os.geteuid() == UID and os.getgid() == os.getegid() == GID
         and HEX.fullmatch(ep_id) and 0 < expires-time.time() <= 86400 and CODE == ROOT/"code",
         "site, complete EP ID and approved lease")
    local = Broker.__new__(Broker)
    local.config = ROOT/"empty-docker-config"
    owned_dir(local.config)
    need(not any(local.config.iterdir()),"empty Docker client")
    local.env = {"PATH":"/usr/bin:/bin","HOME":str(local.config),"LANG":"C"}
    local.engine_ready()
    ep = local.inspect(ep_id)
    c,h,state = ep["Config"],ep["HostConfig"],ep["State"]
    network = ep["NetworkSettings"]["Networks"]["@@NAMESPACE@@-prod-nodeb-mirror"]
    need(ep["Image"] == IMAGE and c["Hostname"] == MACHINE and c["User"] == "64:64"
         and c["Labels"]["local.@@ACCOUNT@@.generation"] == GEN and c["Labels"]["local.@@ACCOUNT@@.@@NAMESPACE@@.role"] == "nodeb-ep"
         and state["Running"] and ep["RestartCount"] == 0 and h["NanoCpus"] == 250000000
         and h["Memory"] == h["MemorySwap"] == 268435456 and h["ReadonlyRootfs"] and not h["Privileged"]
         and h["CapDrop"] == ["ALL"] and not h.get("PortBindings") and not h.get("DeviceRequests")
         and set(ep["NetworkSettings"]["Networks"]) == {"@@NAMESPACE@@-prod-nodeb-mirror"}
         and network["NetworkID"] == "@@POOL_NETWORK_NODEB@@"
         and network["IPAddress"] == "@@POOL_NODEB_EP@@", "native EP resource and fixed route")
    cold = decode(local.docker("container","exec","--user","64:64",ep_id,"/usr/bin/python3","-IBS",
                               "/opt/@@NAMESPACE@@/ep-native.py","probe",seconds=7,limit=32768))
    slot = cold["slot"]
    need(cold["site"] == "nodeb" and cold["source"] == "local-fs-direct-startd"
         and cold["gate"]["@@NAMESPACE_UPPER@@Admission"].lower() == "false" and cold["gate"]["@@NAMESPACE_UPPER@@AdmissionUntil"] == "0"
         and slot["Name"] == "slot1@@@REMOTE_MACHINE@@" and (slot["State"],slot["Activity"]) == ("Unclaimed","Idle")
         and slot["Cpus"] == 1 and slot["Memory"] == 256 and slot["Disk"] >= 32768 and slot.get("Gpus",0) == 0,
         "real NODEB slot remains cold")
    proc = Path("/proc")/str(state["Pid"])
    fields = dict(line.split(":",1) for line in (proc/"status").read_text().splitlines() if ":" in line)
    mapped_uid = map_id((proc/"uid_map").read_text(),64)
    mapped_gid = map_id((proc/"gid_map").read_text(),64)
    need(fields["NSpid"].split()[-1] == "1"
         and set(fields["Uid"].split()) == {str(mapped_uid)}
         and set(fields["Gid"].split()) == {str(mapped_gid)} and mapped_uid != UID,
         "mapped endpoint principal read back")
    sys.stdout.buffer.write(encode(dict(generation=GEN,site="nodeb",ep_id=ep_id,
                                        peer_uid=mapped_uid,peer_gid=mapped_gid,lease_end=expires)))


if __name__ == "__main__":
    try:
        need(len(sys.argv)==3,"EP profile arguments")
        main(sys.argv[1],int(sys.argv[2]))
    except ERRORS:
        sys.exit("@@NAMESPACE@@ NODEB profile only derives from the actual cold endpoint")

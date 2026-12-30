"""Supplementary records. Never restore these over current bindings or copy key material."""
import ast
from pathlib import Path

from .cutover_files import digest, require
from . import sites


def station_gates():
    # The station operator's cold-start checker owns the exact closed spellings.
    module = ast.parse(sites.current.text("recovery/cold_renewal.py"))
    assignment, = [node for node in module.body if isinstance(node,ast.Assign)
                   and any(isinstance(t,ast.Name) and t.id=="GATES" for t in node.targets)]
    return ast.literal_eval(assignment.value)


def inventory(plan, host, epoch, unsent):
    root = plan.roots[host]
    site = sites.current
    evidence = site.data.get("evidence", {})
    require(all(evidence.get(key) for key in ("short_sha256", "gate_path", "rollback_batch", "rollback_sha256")),
            "missing cutover-site.json evidence")
    mac = host == site.local
    owner = plan.admin if mac else root
    short = owner/("eval-declared" if mac else f"{site.remote}-eval")
    long = owner/"eval-long"
    entries = []

    def add(path, *, sha=None, pin=None, retain=False, reference=False):
        entries.append(dict(path=str(path),sha=sha,pin=str(pin) if pin else None,
                            retain=retain,reference=reference))

    for folder,name in ((short,"policy"),(long,"long-policy")):
        pin = folder/("code/"+name+".sha256")
        add(folder/("authority/"+name+".json"),sha=evidence["short_sha256"] if name=="policy" else None,pin=pin,retain=True)
        add(pin,retain=True)
    add(root/"transport/hot-epochs.json",reference=True)
    if mac:
        add(owner/"a2/hot-runtime.json")
        add(owner/"plan.json")
        add(owner/"OPEN.json",reference=True)
        add(plan.original/"relay_pin.py")
        original_authority = plan.original/"continuity/authority.json"
        add(original_authority)
        from .cutover_checks import GATE, batch_proof
        base = plan.batches.parent.parent
        add(base/evidence["gate_path"],sha=GATE,retain=True)
        for name in ("activation.json","native-ready.json","tls-pair.json"):
            add(plan.batches/epoch/name,reference=True)
        proof = batch_proof(plan, epoch)
        if proof != original_authority:
            add(proof,reference=True)
        # Existing production evidence stays protected under the original batch.
        for suffix in ("inputs","intent","verified"):
            add(plan.batches/evidence["rollback_batch"]/("a2-hot-rollback-"+suffix+".json"),
                sha=evidence["rollback_sha256"] if suffix=="verified" else None,retain=True,reference=True)
        for run in unsent:
            for filename in ("submit-intent.json","gate-restored.json","stage.json"):
                path=long/"runs"/run/filename
                if filename!="stage.json" or path.exists():
                    add(path,retain=True)
        if unsent:
            add(long/"issuing.json",retain=True)
    else:
        add(root/site.remote / "profile.json",reference=True)
        add(root/"a2-owner-code/site-binding.json")
        add(long/"authority/site-binding.json")
        for name,raw in station_gates()[site.remote].items():
            path = root/name[3:] if name.startswith("../") else root/site.remote/name
            add(path,sha=digest(raw.encode("ascii")),retain=True)
    require(len({r["path"] for r in entries})==len(entries),"duplicate preimage")
    return entries

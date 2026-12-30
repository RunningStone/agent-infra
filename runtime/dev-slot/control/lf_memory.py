"""Per-execution evidence appendix. Never treat a long-lived Runner's lifetime peak as a job peak."""
from pathlib import Path
import os
from lf_protocol import need, same, isint, key, digest


def read_sample(group,identity,verify,now):
    """Caller pins the dedicated subtree and verifies cgroup generation and writer under site.lock."""
    path=Path(group)
    need(path.is_absolute() and path.resolve(strict=True)==path and verify(path,identity) is True,
         "unbound memory sample")
    start=path.stat()
    lines=(path/"memory.stat").read_text().splitlines()
    rows=[s.split() for s in lines]
    need(all(len(pair)==2 and pair[1].isdigit() for pair in rows),"memory counters")
    counters={k:int(value) for k,value in rows}
    need(len(counters)==len(rows) and {"anon","file","shmem"}<=counters.keys() and
         counters["shmem"]<=counters["file"],"incomplete memory.stat")
    current=int((path/"memory.current").read_text().strip())
    try:
        peak=int((path/"memory.peak").read_text().strip())
    except FileNotFoundError:
        peak=None
    need(os.path.samestat(start,path.stat()) and verify(path,identity) is True,
         "execution subtree changed")
    return dict(identity=identity,at=now(),current=current,peak=peak,anon=counters["anon"],
                file=counters["file"],shmem=counters["shmem"])


def record(c,row,sample,now):
    identity=dict(key=key(c),handle=row["handle"],started_at=row["started_at"])
    need(same(sample["identity"],identity) and isint(sample["at"],max(row["started_at"],now-3),now)
         and all(isint(sample[k]) for k in ("current","anon","file","shmem"))
         and sample["shmem"]<=sample["file"] and (sample["peak"] is None or
         isint(sample["peak"],sample["current"])),"foreign sample or non-monotone counters")
    values=row.setdefault("memory_samples",dict(identity=identity,count=0,max_gap_s=0,last=row["started_at"],
                        peak=None,current=0,anon=0,file=0,shmem=0,file_without_shmem=0))
    need(same(values["identity"],identity) and sample["at"]>=values["last"],"unrelated writer")
    values["max_gap_s"]=max(values["max_gap_s"],sample["at"]-values["last"])
    if sample["peak"] is not None:
        need(sample["peak"]>=(values["peak"] or 0),"cgroup peak was reset")
        values["peak"]=sample["peak"]
    for k in ("current","file","anon","shmem"):
        values[k]=max(values[k],sample[k])
    values["file_without_shmem"]=max(values["file_without_shmem"],sample["file"]-sample["shmem"])
    values.update(count=values["count"]+1,last=sample["at"])


def appendix(c,row):
    """Original release.usage stays fixed. This separately retained report is joined by the full run key."""
    receipt=row["receipt"]
    data=row.get("memory_samples")
    need(row["state"] in ("EXITED","FREED") and same(row["key"],key(c)) and receipt["writer_gone"] is True
         and receipt["started_at"] is not None,"no executed job")
    total=receipt["usage"]["memory_peak_bytes"]
    if data:
        need(same(data["identity"],dict(key=key(c),handle=row["handle"],started_at=receipt["started_at"])),
             "other memory owner")
        need(total is None or (isint(total,data["current"]) and total>=(data["peak"] or 0)),
             "final peak below a prior observation")
    def val(k):
        return data[k] if data else None
    return dict(key=key(c),receipt_sha256=digest(receipt),memory_peak_bytes=total,
                sampled_anon_bytes=val("anon"),sampled_file_bytes=val("file"),
                sampled_shmem_bytes=val("shmem"),sampled_file_excluding_shmem_bytes=val("file_without_shmem"),
                sampled_current_bytes=val("current"),sample_count=val("count") or 0,
                missing_samples=row.get("memory_missing",0),max_gap_s=val("max_gap_s"),
                complete=bool(data and total is not None and not row.get("memory_missing")
                              and data["max_gap_s"]<=3 and 0<=receipt["ended_at"]-data["last"]<=3))


def enqueue(db,c,row):
    """Run under the existing exit transaction. Measurement gaps never forge or block an exit."""
    if row.get("started_at") is None:
        return
    try:
        result=appendix(c,row)
    except (ValueError,KeyError,TypeError):
        result=dict(key=key(c),receipt_sha256=digest(row["receipt"]),complete=False,
                    error="conflicting memory evidence")
    identity=digest([row["key"],result["receipt_sha256"]])
    outbox=db.setdefault("usage_annex",{})
    item=outbox.setdefault(identity,dict(run=c["allocation_id"],report=result,delivered=False))
    need(same(item["report"],result),"changed evidence appendix")


def flush(book,publish):
    """Callback is outside the lock. A lost acknowledgment reuses the immutable report ID."""
    pending=book.state.read().get("usage_annex",{})
    for event,item in pending.items():
        if item["delivered"]:
            continue
        if publish(event,item["report"]) is not True:
            raise RuntimeError("memory receipt not acknowledged")
        with book.atomic() as (_,db):
            entry=db["usage_annex"][event]
            need(same(entry["report"],item["report"]),"different report")
            entry["delivered"]=True

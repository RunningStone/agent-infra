"""@@REMOTE_NODE@@ fixed verbs. The state image and booking share one transaction and lock."""
from lf_protocol import (check_contract, check_lease, key, digest, same, valid, fields, isint,
                         RUN, SHA, exact, need, encode, decode, verify_native, Wait, Refused)
from lf_booking_v1 import reserve, phase, available
from lf_limits import verify_limits, verify_unit, release_proof
from lf_wait_v1 import stamp, public_grant
from lf_memory import record as record_memory, enqueue

C_OPS = {"check","arm","bind","permit","refresh","observe","stop","free"}
BODY = dict(check="contract", arm="contract expected_revision", bind="native revision",
            permit="proof lease start_by", enter="lease_id fence instance_id",
            refresh="proof lease term_at", observe="",stop="reason",free="history_sha256 manifest_sha256")


def answer(req, body, code="OK"):
    return dict(req,body=body,code=code)


def usage(values):
    names=("cpu_ms","memory_peak_bytes","disk_peak_bytes","reclaimed_bytes","gpu_ms","vram_peak_bytes")
    need(type(values) is dict and set(values)<=set(names) and
         all(v is None or isint(v) for v in values.values()),"usage shape")
    return {k:values.get(k) for k in names}


def verify_manifest(c, lease, raw, content, files, exit_code):
    """content and file bytes are obtained independently from the authorized staged data path."""
    m = decode(raw)
    exact(m, "schema key lease_id fence instance_id task_id run_id node_id action task_attempt node_attempt "
             "execution_generation exit_code body_bytes body_sha256 artifacts")
    need(encode(m)==raw and fields(m,dict(schema="@@NAMESPACE@@.lf-result-manifest/1",key=key(c),
         exit_code=exit_code, body_bytes=len(content), body_sha256=digest(content))) and
         fields(m,{k:lease[k] for k in ("lease_id","fence","instance_id")}) and fields(m,{k:c["offer"][k]
            for k in ("task_id","run_id","node_id","action","task_attempt","node_attempt","execution_generation")}),
         "other staged result")
    expected = []
    for path, (length, checksum) in sorted(files.items()):
        need(type(path) is str and path.isascii() and path.isprintable() and "\\" not in path and
             not set(path.split("/")) & {"", ".", ".."} and isint(length) and valid(checksum,SHA), "artifact")
        expected.append(dict(path=path,bytes=length,sha256=checksum))
    need(same(expected,m["artifacts"]),"different artifact set")
    return digest(raw)


def verify_proof(row, c, body, now, first):
    p, lease = body["proof"], body["lease"]
    exact(p, "native seq observed_at valid_until")
    need(isint(p["seq"],row.get("seq",0)+1) and isint(p["observed_at"],now-9,now)
         and isint(p["valid_until"],p["observed_at"]+1,p["observed_at"]+10), "proof age or sequence")
    available(now<p["valid_until"],"expired proof in transit")
    native = verify_native(c,p["native"],row["held"]["GlobalJobId"],release=row["release"])
    T = native["JobCurrentStartDate"]
    need(T <= p["observed_at"] and T == row.get("T",T) and now < c["hard_until"], "time")
    check_lease(lease,T,now,c["hard_until"])
    if "lease" in row:
        need(fields(lease,{k:row["lease"][k] for k in ("lease_id","fence","instance_id","claimed_at")})
             and lease["lease_until"] >= row["lease"]["lease_until"], "lease changed")
    if first:
        need(now < T+30 == body["start_by"] and p["valid_until"] <= T+30, "start window")
    else:
        need(body["term_at"] == row["term_at"] and now < row["watch_until"], "late refresh")
    row.update(lease=lease,seq=p["seq"],T=T)


def watch(row, now):
    return min(row["lease"]["lease_until"]-15,now+60,row["term_at"])


def dispatch(req, context):
    exact(req,"v op id key body")
    need(same(req["v"],1) and valid(req["id"],RUN) and len(encode(req))<=16384, "request")
    op, body = req["op"],req["body"]
    need((op in C_OPS and context["actor"]=="C") or (op=="enter" and context["actor"]=="R"
         and context["instance_id"]==body["instance_id"]), "caller not allowed")
    exact(body,BODY[op])
    run = req["key"]["allocation_id"]
    need(valid(run,RUN),"run")
    c, grant, res = context["authority"](run)
    need(c["site"]=="nodeb" and same(req["key"],check_contract(c,grant,res,context["profiles"])), "wrong site")
    if "contract" in body:
        need(same(c,body["contract"]),"another contract")
    if op=="enter":
        context["authenticate_process"](body,c)
    book, clock = context["book"],context["clock"]
    with book.atomic() as (ledger, db):
        now = clock()
        need(isint(now,1), "local time")
        row = db["runs"].get(run)
        if row is not None:
            need(row["key"]==key(c),"foreign run")
            cached = row["requests"].get(req["id"])
            if cached:
                need(digest(req)==cached["sha256"], "CONFLICT")
                # A historical receipt never conveys a second entry capability.
                if op in ("permit","refresh") and (row["state"] not in ("PERMITTED","CONSUMED") or
                        now >= cached["body"].get("permit_until",cached["body"].get("watch_until",0))):
                    raise Refused("expired reply")
                return answer(req,cached["body"])
        if op in ("check","arm","bind","permit","enter"):
            need(run not in db.get("tombstones",{}),"closed")
            if db["admission"]=="FROZEN":
                raise Wait("transition frozen")
            need(now<c["hard_until"] and db["admission"]=="MANAGED" and
                 ledger["route_epoch"]==c["route_epoch"], "closed")
            context["admission"](c,now)
            need(context["current_approval"](grant) is True,"approval changed")
        if op in ("check","arm"):
            need(row is None and c["opens"] <= now < c["cutoff"], "duplicate or closed")
            if op=="arm":
                need(same(body["expected_revision"],ledger["revision"]), "STALE")
            preview = decode(encode(ledger))
            # offer started the empty box before anything was booked. Only the site can say whose it is.
            reserve(preview,c,res,context["opening_sample"],clock,own_box="own_box" in context and context["own_box"](c))
            verify_unit((context.get("unit_limits") or context["limits"])(c),res["cores"])
            need(clock()<c["cutoff"],"closed during check")
            if op=="check":
                return answer(req,dict(snapshot_sha256=digest(preview),available=True))
            ledger.update(preview)
            row = db["runs"][run] = dict(key=key(c),contract=c,state="ARMED",requests={},seq=0,
                                        armed_revision=ledger["revision"]+1)
            rev = ledger["revision"]+1
            output = dict(site_state="ARMED",revision=rev,snapshot_sha256=digest(dict(ledger,revision=rev)))
        elif row is None:
            raise Refused("unknown allocation")
        elif op=="bind":
            reserved,=[e for e in ledger["entries"] if e["run"]==run]
            need(row["state"]=="ARMED" and same(row["armed_revision"],body["revision"])
                 and row["armed_revision"]<=ledger["revision"] and fields(reserved,
                 dict(kind="lf_dev",phase="RESERVED",contract_sha256=digest(c),cores=res["cores"])),"arm version")
            held = verify_native(c,body["native"],held=True)
            row.update(state="BOUND",held=held)
            output = dict(site_state="BOUND")
        elif op=="permit":
            need(row["state"] in ("BOUND","PERMITTED") and "release" in row and row.get("gate_closed") is True,
                 "gate or latch")
            verify_proof(row,c,body,now,True)
            reserve(ledger,c,res,context["opening_sample"],clock,True)
            sampled=clock()
            until=min(sampled+10,row["T"]+30,row["lease"]["lease_until"]-15,c["hard_until"])
            available(now<=sampled<until,"expired while sampling")
            row.update(state="PERMITTED",permit_until=until)
            output = dict(site_state="PERMITTED",permit_until=row["permit_until"])
        elif op=="enter":
            need(row.get("lease") and fields(row["lease"],body),"foreign process lease")
            if row.get("handle"):
                return answer(req,{**{k:row[k] for k in ("handle","started_at","term_at")},"site_state":row["state"]})
            need(row["state"]=="PERMITTED","not permitted")
            reserve(ledger,c,res,context["opening_sample"],clock,True)
            verify_limits(context["limits"](c),res["cores"])
            now = clock()
            need(now < min(row["T"]+30,row["permit_until"],row["lease"]["lease_until"]-15)
                 and context["process_ready"](c,row["lease"]) is True,"entry fence")
            phase(ledger,c,"ACTIVE")
            row.update(state="CONSUMED",handle="lf-"+digest(req),started_at=now,
                       term_at=now+c["limits"]["wall_s"],latch="PENDING")
            row["watch_until"] = watch(row,now)
            output = dict(site_state="CONSUMED",handle=row["handle"],started_at=now,term_at=row["term_at"])
        elif op=="refresh":
            need(row["state"]=="CONSUMED" and row.get("latch")=="OPEN" and not row.get("stop"),
                 "refresh without live owner")
            verify_proof(row,c,body,now,False)
            row["watch_until"] = watch(row,now)
            output = dict(site_state="CONSUMED",watch_until=row["watch_until"])
        elif op=="observe":
            return answer(req,dict(site_state=row["state"],**{k:row.get(k) for k in
                               ("handle","started_at","term_at","watch_until","receipt")}))
        elif op=="stop":
            need(body["reason"] in ("EMPTY","CLAIMED_NO_START","CANCELLED","EXPIRED","FAILED","REJECTED",
                                    "TIMED_OUT","DISCONNECTED"),"reason")
            if row["state"] not in ("FREED","SEALED","EXITED"):
                if row["state"] != "CONSUMED":
                    row["state"]="SEALED"
                row.setdefault("stop",body["reason"])
                phase(ledger,c,"EXITING")
            output = dict(site_state=row["state"])
        else:
            need(op=="free" and row["state"] in ("SEALED","EXITED") and row["receipt"]["writer_gone"] is True
                 and row["receipt"]["transfer_done"] is True and valid(body["history_sha256"],SHA)
                 and body["manifest_sha256"]==row["receipt"]["manifest_sha256"], "release proof missing")
            proof = context["verify_retirement"](c,row,body)
            need(proof["idle"] is True and proof["gone"] is True and proof["transfer_done"] is True
                 and proof["history_sha256"]==body["history_sha256"] and proof["key"]==key(c)
                 and isint(proof["observed_at"],clock()-3,clock()), "history or site not free")
            phase(ledger,c,"RETAINED")
            from lf_nodeb import relabel_receipt
            try:
                booking,post=context["opening_sample"](ledger)
                db["last_free_check"]=relabel_receipt(ledger,booking,post,clock())
            except (OSError,ValueError,RuntimeError,TypeError,KeyError,Wait,Refused) as exc:
                # An admission estimate cannot invalidate the proven end of a writer.
                reason = str(exc) if isinstance(exc,(Wait,Refused)) else type(exc).__name__
                db["last_free_check"]=dict(eligible=False,reason=reason,at=clock())
            row.update(state="FREED",retired=proof)
            output=dict(site_state="FREED",revision=ledger["revision"]+1,release_sha256=digest(proof))
        if op!="refresh":
            row["requests"][req["id"]]=dict(sha256=digest(req),body=output)
        else:
            # Only the latest heartbeat is live. Earlier sequence numbers cannot extend it.
            if "last_refresh" in row:
                row["requests"].pop(row["last_refresh"],None)
            row["last_refresh"]=req["id"]
            row["requests"][req["id"]]=dict(sha256=digest(req),body=output)
    if op=="enter":
        handoff(c,context,grant)
    return answer(req,output)


def handoff(c,ctx,grant):
    """Durable consume precedes wakeup. Only a live local caller can wake its suspended child."""
    run = c["allocation_id"]
    failure=None
    with ctx["book"].atomic() as (_, db):
        r=db["runs"][run]
        now=ctx["clock"]()
        need(r["state"]=="CONSUMED" and r.get("latch")=="PENDING" and not r.get("stop")
             and now < min(r["permit_until"],r["T"]+30,r["watch_until"]), "stale enter")
        tag=dict(stamp(public_grant(c,r["held"],r["release"]),r["T"]),started_at=r["started_at"])
        ctx["export"](run,"consumed",tag)
        # No replay routine calls handoff. The launch authority also verifies the one-use handle.
        need(ctx["current_approval"](grant) is True and
             ctx["clock"]()<min(r["permit_until"],r["T"]+30),"expired before wakeup")
        try:
            ctx["wake_once"](c,r["lease"],r["handle"])
        except Exception as exc:
            # Persist uncertainty before reporting the failure. Never call wake again.
            r["latch"]="UNCERTAIN"
            failure=exc
        else:
            r["latch"]="OPEN"
    if failure is not None:
        raise failure


def note_gate(c,release,closed,ctx,running=None):
    """Only the controller's protected gate adapter calls this, never a Runner request."""
    with ctx["book"].atomic() as (_, db):
        r=db["runs"][c["allocation_id"]]
        need((r["state"]=="BOUND" or (closed and r["state"] in ("SEALED","EXITED"))) and
             r.get("release",release)==release and r["key"]==key(c), "bound identity")
        if closed:
            need("release" in r, "unknown release")
            if running is not None:
                T=verify_native(c,running,r["held"]["GlobalJobId"],release=release)["JobCurrentStartDate"]
                need(T==r.get("T",T),"changed start")
                r["T"]=T
            r["gate_closed"]=True
        else:
            need("release" not in r, "already opened")
            ctx["export"](c["allocation_id"],"grant",public_grant(c,r["held"],release))
            r["release"]=release


def supervise(c,ctx):
    """One local tick even without C or A. Timer process calls this independently of RPC."""
    run=c["allocation_id"]
    with ctx["book"].atomic() as (ledger,db):
        row=db["runs"][run]
        now=ctx["clock"]()
        if row["state"] in ("BOUND","ARMED","PERMITTED"):
            end = row["T"]+30 if "T" in row else c["cutoff"]+30
            if now >= end:
                row.update(state="SEALED",stop="EXPIRED")
                phase(ledger,c,"EXITING")
        if row["state"]=="CONSUMED":
            expired=now>=row["watch_until"] or ctx["monotonic_expired"](row)
            # The watchdog may acquire site.lock after durable consumption and before
            # the original handoff. It may neither abort a valid handoff nor repeat it.
            if (row["latch"]=="PENDING" and not row.get("stop") and not expired
                    and now<min(row["permit_until"],row["T"]+30)):
                return "CONSUMED"
            if row.get("stop") or expired or row["latch"]!="OPEN":
                row.setdefault("stop","TIMED_OUT" if now>=row["term_at"] else "DISCONNECTED")
                row.setdefault("stopping_at",now)
                phase(ledger,c,"EXITING")
                ctx["stop_exact_tree"](c,row,"KILL" if now>=min(row["stopping_at"]+15,c["hard_until"]-15) else "TERM")
            if ctx.get("memory_sample") is not None:
                try:
                    sample=ctx["memory_sample"](c,row)
                    if sample is not None:
                        record_memory(c,row,sample,ctx["clock"]())
                    else:
                        row["memory_missing"]=row.get("memory_missing",0)+1
                except (OSError,ValueError,KeyError,TypeError,RuntimeError):
                    row["memory_missing"]=row.get("memory_missing",0)+1
        if row.get("receipt"):
            if row["state"] in ("SEALED","EXITED") and row.get("T") is not None:
                publish_row(c,row,ctx)
            return row["state"]
        if row["state"] not in ("CONSUMED","SEALED"):
            return row["state"]
        evidence=ctx["inspect_exit"](c,row)
        if not evidence:
            if row["state"]=="CONSUMED" and row["latch"]=="OPEN" and not row.get("stop"):
                row["watchdog_tick"]=dict(at=now,handle=row["handle"],seq=row["seq"])
            return row["state"]
        live=row["state"]=="CONSUMED"
        if live:
            now=ctx["clock"]()
            release_proof(c,row["lease"],evidence,now)
            exit_code=evidence["exit_code"]
            need(isint(exit_code,0,255),"exit code")
            manifest=verify_manifest(c,row["lease"],evidence["manifest"],evidence["content"],
                                     evidence["files"],exit_code)
            reason=row.get("stop") or ("OK" if exit_code==0 and evidence.get("complete") is True else "FAILED")
            row["state"]="EXITED"
        else:
            need(fields(evidence,dict(key=key(c),never_consumed=True,tree_empty=True,workspace_clean=True,
                 transfer_done=True,no_open_writers=True)), "no empty proof")
            reason=row["stop"]
            manifest,exit_code=digest([]),None
        phase(ledger,c,"EXITING")
        row["receipt"]=dict(started_at=row.get("started_at"),ended_at=now if live else None,
                  writer_gone=True,transfer_done=True,exit_code=exit_code,reason=reason,
                  manifest_sha256=manifest,usage=usage(evidence["usage"]))
        if live:
            enqueue(db,c,row)
    return publish_terminal(c,ctx)


def publish_terminal(c,ctx):
    """Export after durable exit. A repeated export must compare equal bytes at the receiver."""
    row=ctx["book"].state.read()["runs"][c["allocation_id"]]
    return publish_row(c,row,ctx)


def publish_row(c,row,ctx):
    r=row["receipt"]
    if row.get("T") is not None:
        grant=public_grant(c,row["held"],row["release"])
        data=dict(stamp(grant,row["T"]),outcome={"OK":"ok","EMPTY":"empty"}.get(r["reason"],"failed"),
                  manifest_sha256=r["manifest_sha256"])
        ctx["export"](c["allocation_id"],"terminal",data)
    return row["state"]

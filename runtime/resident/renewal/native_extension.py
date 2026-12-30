"""Native exact-job arm in the existing A2 loader. A renderer inlines this after A2."""
from order_model import (GLOBAL, MARKER, SLOT, SUBMIT_RULE, bounded as integer_between, matches, native_ad, reject,
                         row_matches, validated_pins)
import json

EVAL_PHASE_FIELDS = ("NumShadowStarts", "JobCurrentStartDate", "EnteredCurrentStatus")


def eval_lookup(scope):
    fields = sorted({*FIELDS.split(","), *native_ad(scope), *EVAL_PHASE_FIELDS})
    expr = "CIRunId =?= " + json.dumps(scope["run"])
    observed = []
    for tool, args, source in (("condor_q", ("-allusers", "-nobatch"), "queue"),
                               ("condor_history", (), "history")):
        raw = native(tool, *args, "-constraint", expr, "-limit", "2",
                     "-json", "-attributes", ",".join(fields))
        rows = decode(raw) if raw else []
        need(type(rows) is list and len(rows) <= 1, "eval-ambiguous-native-id")
        for source_row in rows:
            row = unique((key.lower(), value) for key, value in source_row.items())
            actual = GLOBAL.fullmatch(row["globaljobid"])
            need(actual is not None and int(actual[1]) == row["clusterid"]
                 and row_matches(row, scope) and row["iwd"] == str(eval_folder(scope)), "eval-native-drift")
            observed.append(dict(source=source, row=row))
    need(len(observed) <= 1, "eval-native-transition-uncertain")
    return observed[0] if observed else None


def eval_folder(scope):
    return HOME / "@@NAMESPACE@@-eval-declared" / scope["run"]


def eval_no_replay(scope):
    expr = "@@NAMESPACE_UPPER@@BusinessKey =?= " + json.dumps(scope["key"])
    for tool, args in (("condor_q", ("-allusers", "-nobatch")), ("condor_history", ())):
        need(native(tool, *args, "-constraint", expr, "-limit", "1",
                    "-autoformat:t", "ClusterId") == b"", "eval-business-key-already-present")


def eval_submit_file(scope):
    values = native_ad(scope)
    custom = [f"+{name} = {json.dumps(value)}" for name, value in values.items() if name.startswith("CI")]
    req = ('requirements = (TARGET.Name =?= "' + SLOT + '") && (TARGET.@@NAMESPACE_UPPER@@EvalAdmission =?= TRUE)'
           ' && (TARGET.@@NAMESPACE_UPPER@@EvalRun =?= MY.CIRunId)'
           ' && ((MY.NumJobStarts =?= UNDEFINED) || (MY.NumJobStarts =?= 0))')
    return ("\n".join([
        "universe = vanilla", "executable = /usr/bin/false", "transfer_executable = False", "getenv = False",
        "input = request.txt", "output = result.json", "error = native.err", "log = native.log",
        "should_transfer_files = YES", "when_to_transfer_output = ON_EXIT",
        "max_transfer_input_mb = 1", "max_transfer_output_mb = 1",
        "request_cpus = 1", "request_memory = 256", "request_disk = 32768", "request_gpus = 0",
        f"priority = {scope['priority']}", f"allowed_execute_duration = {values['AllowedExecuteDuration']}",
        "hold = True", "periodic_release = False",
        "periodic_hold = (JobStatus =?= 1) && (NumJobStarts > 0)",
        "max_retries = 0", "notification = Never", req, *custom, "queue 1",
    ]) + "\n").encode("ascii")


def eval_config_gate(raw, scope, now):
    rules = raw.decode("ascii").splitlines()
    indexes = [i for i, line in enumerate(rules) if line.startswith(SUBMIT_RULE + " = ")]
    reject(len(indexes) == 1 and integer_between(now, 1, 2**40), "exact original submit gate")
    index = indexes[0]
    prior = rules[index].split(" = ", 1)[1]
    wanted = native_ad(scope) | {
        "TransferExecutable": False, "ShouldTransferFiles": "YES", "JobStatus": 5, "HoldReasonCode": 15,
    }
    exact = " && ".join(f"({name} =?= {json.dumps(value)})" for name, value in wanted.items())
    rules[index] = (f"{SUBMIT_RULE} = ({prior}) || ((time() < {now}) && {exact}"
                    " && ((NumJobStarts =?= 0) || (NumJobStarts =?= UNDEFINED)))")
    return ("\n".join(rules) + "\n").encode("ascii")


def perform_eval(req):
    addr = where(req)
    scope = validated_pins(req["eval"])
    act = req["action"]
    observed = eval_lookup(scope)
    if act == "eval-lookup":
        return dict(observation=observed)
    if act in ("eval-stage", "eval-send"):
        effective_gate(req, addr)
        need(observed is None and short_empty(req), "eval-queue-not-clear")
        eval_no_replay(scope)
        folder = eval_folder(scope)
        if act == "eval-stage":
            folder.parent.mkdir(mode=0o700, exist_ok=True)
            directory(folder.parent, 1000)
            folder.mkdir(mode=0o700)
            syncdir(folder.parent)
            keep(folder / "job.sub", eval_submit_file(scope))
            keep(folder / "request.txt", MARKER)
            native("condor_submit", "-dump", "review.ads", "job.sub", cwd=folder)
            dump = checked_file(folder / "review.ads", 131072, 1000)
            audited = {k: v for k, v in native_ad(scope).items() if k.startswith(("CI", "Request", "Allowed"))}
            for name, value in (("JobStatus", 5), ("HoldReasonCode", 15), *audited.items()):
                literal = json.dumps(value).encode("ascii")
                expr = rb"(?mi)^\s*" + name.encode("ascii") + rb"\s*=\s*" + re.escape(literal) + rb"\s*$"
                need(re.search(expr, dump), "eval-dump-projection")
            return {"dump_sha256": sha(dump)}
        directory(folder, 1000)
        need(checked_file(folder / "job.sub", 8192, 1000, 0o400) == eval_submit_file(scope)
             and checked_file(folder / "request.txt", 4096, 1000, 0o400) == MARKER
             and sha(checked_file(folder / "review.ads", 131072, 1000)) == req["dump_sha256"], "eval-dump-drift")
        out = native("condor_submit", "-single-cluster", "-maxjobs", "1", "-terse", "job.sub", cwd=folder)
        match = re.fullmatch(r"([1-9][0-9]*\.0)(?:\s*-\s*\1)?", out.decode("ascii").strip())
        need(match is not None, "eval-send-uncertain")
        return {"job": match[1], "receipt_sha256": sha(out)}
    need(observed is not None and observed["row"]["globaljobid"] == req["global_job_id"], "eval-native-order-id")
    row = observed["row"]
    if act in ("eval-release", "eval-cancel"):
        need(observed["source"] == "queue" and row["numjobstarts"] == 0 and not row.get("remotehost"),
             "eval-native-only-pending")
        filters = ["GlobalJobId =?= " + json.dumps(row["globaljobid"]), "NumJobStarts =?= 0"]
        if act == "eval-release":
            need(row["jobstatus"] == 5 and row["holdreasoncode"] == 15, "eval-exact-held")
            filters.extend(("JobStatus =?= 5", "HoldReasonCode =?= 15"))
        else:
            need(row["jobstatus"] in (1, 5), "eval-cancel-only-pending")
            filters.append("(JobStatus =?= 1 || JobStatus =?= 5)")
        tool = "condor_release" if act == "eval-release" else "condor_rm"
        env = dict(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C", USER=OWNER, LOGNAME=OWNER,
                   HOME=str(HOME), CONDOR_CONFIG=CONFIG)
        raw = bounded(["/usr/bin/" + tool, "-constraint", " && ".join(f"({item})" for item in filters)], env, 8, 8192)
        return {"receipt_sha256": sha(raw)}
    need(act == "eval-fetch" and observed["source"] == "history"
         and matches(row, {"jobstatus": 4, "numjobstarts": 1, "lastremotehost": SLOT, "exitbysignal": False})
         and row["exitcode"] in (0, 65), "eval-terminal-native-proof")
    raw = checked_file(eval_folder(scope) / "result.json", 16384, 1000)
    return {"result": base64.b64encode(raw).decode("ascii"), "sha256": sha(raw),
            "size": len(raw), "exit": row["exitcode"]}

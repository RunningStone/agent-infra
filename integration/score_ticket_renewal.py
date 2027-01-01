"""Read the active renewal, anchored in the running controller's authority."""
import json
import os
from pathlib import Path
import re
import subprocess
import time

from integration import hotfix
from integration.hotfix_files import need
from integration.score_ticket_site import NAMESPACE, REMOTE, BATCH, BOTH, GEN, available, decode, live_epoch, loaded_epoch, read, sha

FAILED = ("CANCEL-STAGE", "stage-failed.json", "cut-deferred.json", "long-deferred.json",
          "a2-hot-rollback-intent.json", "a2-hot-rollback-verified.json")
HOT_CUT = ("a2-hot-attempt.json", "a2-hot-commit.json", "a2-hot-cut-complete.json", "a2-hot-rollback-inputs.json")
ARTIFACTS = {"stage-release.json", "issue.json", "review.json", "tls-pair.json", "tls-mac-review.json", f"tls-{REMOTE}-review.json"}


def record(path):
    return decode(read(path, (0o400, 0o600), limit=MAX_RECORD))


MAX_RECORD = 1 << 20


def cut_proof(where, active, previous, *, cold=False):
    raw = read(where/"stage-ready.json", (0o400, 0o600))
    stage = decode(raw)
    batch, go, end = active["batch"], active["go"], active["common_not_after"]
    need(stage["generation"] == GEN and stage["batch"] == batch and stage["authority"] == go
         and stage["active"] is False and stage["change_ref"] == active["change_ref"]
         and stage["common_not_after"] == end and BATCH.fullmatch(stage["previous_batch"])
         and (previous is None or stage["previous_batch"] == previous)
         and type(stage["reviewed_at"]) is int and stage["reviewed_at"] <= active["activated_at"]
         and set(stage["artifacts"]) == ARTIFACTS, f"{batch} 不是续期程序的阶段原件")
    need(all(sha(read(where/name, (0o400, 0o600))) == pin for name, pin in stage["artifacts"].items()),
         f"{batch} 阶段原件所列的材料有差")
    if cold:
        return

    attempt, done = (record(where/name) for name in ("a2-hot-attempt.json", "a2-hot-cut-complete.json"))
    token = dict(generation=GEN, batch=batch, go=go, at=attempt["at"], stage_sha256=sha(raw))
    need(attempt == token and {key: done[key] for key in token} == token
         and set(done) == {*token, "sites", "short_prior_open"} and type(done["short_prior_open"]) is bool
         and type(token["at"]) is int and stage["reviewed_at"] <= token["at"] <= active["activated_at"],
         f"{batch} 切换回执没有绑定续期程序真正使用的 stage-ready.json")
    need(set(done["sites"]) == set(BOTH), f"{batch} 缺一端切换回执")
    for site, item in done["sites"].items():
        pointer, loaded, at = (item[k] for k in ("pointer", "loaded", "observed_at"))
        pointer_sha = sha((json.dumps(pointer, sort_keys=True)+"\n").encode("ascii"))
        need(item["generation"] == GEN and item["site"] == site and type(item["gateway_pid"]) is int
             and item["gateway_pid"] > 0 and type(at) is int and token["at"]-2 <= at <= active["activated_at"]+2
             and -2 <= at-loaded["at"] <= 70 and loaded["active"] == batch, f"{batch} {site} 切换读回无效")
        epoch = loaded_epoch(pointer, loaded, pointer_sha, site, at, historical=True)
        need(epoch["transport_not_after"] == active["transport_stop"], f"{batch} {site} 传输期限不同")


def succession(folder, order, batch):
    """Ask the installed controller which signed activations lead to this batch."""
    program = """
import json, runpy, sys
from pathlib import Path
entry, target = Path(sys.argv[1]), sys.argv[2]
w = runpy.run_path(str(entry))
order = w["policy"](Path(sys.argv[3]))
root = w["ROOT"]
name, rows = order["anchor_batch"], []
for _ in range(400):
    where = root/name
    end = w["active"](where, name, order["not_after"])
    since = w["read_json"](where/"activation.json")["activated_at"]
    due = w["carry_hooks"].trigger(root, order, name, end, w["batch_name"])
    times = w["renewal_clock"].attempts(since, end)
    rows.append(dict(batch=name, end=end, first=min(times[0], due), due=due, next=w["batch_name"](due)))
    if name == target:
        break
    name = w["batch_name"](due)
print(json.dumps(dict(root=str(root), order=order, chain=rows)))
"""
    result = subprocess.run(["/usr/bin/python3", "-IBS", "-c", program, str(folder/"window-rotation.py"), batch, str(order)],
                            stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=15)
    return decode(result.stdout)


def chain_state(plan, home, proof, entry, leases, now):
    order, chain = proof["order"], proof["chain"]
    anchor, go = order["anchor_batch"], order["go"]
    scope = home/("window-"+go)
    need(proof["root"] == str(plan.batches) and order["generation"] == GEN
         and order["mode"] == "resident-continuity-a2-hot" and re.fullmatch(r"msg_[0-9a-f]{12}", go)
         and chain and chain[0]["batch"] == anchor and chain[-1]["batch"] == entry["batch"],
         "续期程序和入口没有指向同一批")
    need(not os.path.lexists(scope/"FAILED.json") and not os.path.lexists(plan.batches/"REVOKED.json"),
         "续期程序失败或已撤销")
    started = record(scope/"resident-controller-started.json")
    need(started["anchor_batch"] == anchor and type(started["at"]) is int and started["at"] <= now,
         "续期程序启动回执无效")
    previous, expected, due = None, anchor, None
    for row in chain:
        batch = row["batch"]
        need(BATCH.fullmatch(batch) and batch == expected, "续期链次序不符")
        where = plan.batches/batch
        need(not any(os.path.lexists(where/name) for name in FAILED), f"{batch} 有续期推迟、失败或回退记录")
        raw = read(where/"activation.json", (0o400, 0o600))
        active = decode(raw)
        since, renew, end, transport = (active[k] for k in ("activated_at", "renew_at", "common_not_after", "transport_stop"))
        need(active["generation"] == GEN and active["batch"] == batch and active["hot"] is True
             and type(since) is type(renew) is type(end) is type(transport) is int
             and since <= now and since < renew == end-1200 and transport == end-60 and end == row["end"],
             f"{batch} 启用回执无效")
        cold = previous is None and active["go"] == go and not any(os.path.lexists(where/name) for name in HOT_CUT)
        if previous is None:
            need(sha(raw) == order["anchor_activation_sha256"] and started["renew_at"] == renew,
                 "续期锚点被改过")
        else:
            need(active["go"] == go and since >= due, f"{batch} 不是按时签出的后继批")
        cut_proof(where, active, previous, cold=cold)
        previous, expected, due = batch, row["next"], row["due"]

    ahead = [path for path in plan.batches.iterdir() if BATCH.fullmatch(path.name)
             and (len(path.name), path.name) > (len(batch), batch)]
    need(not ahead and not os.path.lexists(plan.batches/expected), "有后继批次在续期、推迟或失败")
    need(active == entry and set(leases) == set(BOTH)
         and type(leases["mac"]) is int and leases["mac"] == leases[REMOTE]
         and now < leases["mac"] <= end and end-1800 <= leases["mac"],
         "两端入口租期或活动批记录不同")
    need(since+300 < now < row["first"]-300, "离续期太近或早次续期已经到时")
    return dict(batch=batch, activated=since, renewal=row["first"], transport_end=transport,
                lease_end=leases["mac"])


def active_window(plan):
    available(plan.roots["mac"], "mac")
    where = hotfix.running_renewal(plan.values)/"continuity"
    entry, law = where/"window-rotation.py", where/"authority.json"
    label = f"gui/{os.getuid()}/local.{plan.values['ACCOUNT']}.{NAMESPACE}.{hotfix.RENEWAL}"
    proc = subprocess.run(["/bin/launchctl", "print", label], stdin=subprocess.DEVNULL,
                          capture_output=True, check=True, timeout=8).stdout.decode()
    argv = proc.partition("arguments = {")[2].partition("}")[0].splitlines()
    need(str(entry) in [line.strip() for line in argv] and str(law) in [line.strip() for line in argv]
         and re.search(r"(?m)^\s*state = running$", proc) and re.search(r"(?m)^\s*pid = [1-9][0-9]*$", proc),
         "启动项和正在跑的续期程序不同")
    look = """
import json, sys, time
sys.path.insert(0,sys.argv[1])
import look
print(json.dumps(look.renewal(int(time.time()))))
"""
    observed = subprocess.run(["/usr/bin/python3", "-IBS", "-c", look, str(plan.roots["mac"]/"code")],
                              stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=15)
    active, leases = decode(observed.stdout)
    proof = succession(where, law, active["batch"])
    window = chain_state(plan, where, proof, active, leases, time.time())
    epoch = live_epoch(plan.roots["mac"], "mac")
    need(epoch["batch"] == window["batch"] and epoch["transport_not_after"] == window["transport_end"],
         "Mac 中继与入口的活动批不符")
    available(plan.roots["mac"], "mac")
    return {**window, "pair": epoch["pair_sha256"]}

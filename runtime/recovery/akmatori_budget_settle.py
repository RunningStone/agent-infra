#!/usr/bin/python3 -IBS
"""核销 Akmatori 每日额度账（node-allocation.json）的容器实例断点。

    akmatori_budget_settle.py look                                只读：看账上有没有未核销 alert、六个组件实例和额度变化
    akmatori_budget_settle.py settle --go msg_<12位> --reason "..." 校验通过后走现成 refresh() 的 recovery 路径核销
    akmatori_budget_settle.py auto                                重启恢复后按更严条件自动核销（用 authority.json 的 go）

只读加载部署目录下的 mac_node_budget.py 与 akmatori_budget_renewal.py（先核对 SHA-256 摘要，不改线上代码）。
若账上尚无 alert 但实例已变，先调一次不带 recovery 的 refresh() 让现成规则自己记下 alert，再调一次带 recovery 的 refresh() 核销；
当天未到下一期续账时刻（due 为空）时同样可以当场核销，无需等到第二天。
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import plistlib
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

MAC_BUDGET_SHA256 = "sha256:3eaecfc31c3352aac829068a563c97ada323ae22e392e0f446a3ef497ce8080b"
RENEWAL_SHA256 = "sha256:eaaac92109c67bb9349d35aa1e761727c5da23a1f40494f683a1a83568ec0962"
GO_RE = re.compile(r"msg_[0-9a-f]{12}")
INSTANCE_RE = re.compile(r"^([0-9a-f]{64})@(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$")
SETTLEABLE_REASONS = ("counter discontinuity: ", "instance or cap drift: ")
AUTO_LOCK_WAIT = 90.0
AUTO_LOCK_POLL = 0.2
AUTO_SETTLED_FILE = "auto-settled.json"


class Refuse(Exception):
    """输入、摘要、账本或容器状态不符合核销条件。"""


def file_sha256(path):
    info = path.lstat()
    if not path.is_file() or path.is_symlink():
        raise Refuse(f"不是普通文件：{path}")
    if info.st_size <= 0:
        raise Refuse(f"文件为空：{path}")
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def discover_budget_dir():
    agents = Path.home() / "Library/LaunchAgents"
    if agents.is_dir():
        plists = sorted(p for p in agents.glob("*.@@NAMESPACE@@.akmatori-budget-daily.plist") if not p.name.startswith("."))
        if len(plists) == 1:
            cfg = plistlib.loads(plists[0].read_bytes())
            args = cfg.get("ProgramArguments") or []
            for item in args:
                if str(item).endswith("/SRC/core/mac_node_budget.py"):
                    return Path(item).parents[2]
    found = sorted((Path.home() / "Library/Application Support").glob("*/releases/akmatori-budget-v1"))
    if len(found) != 1:
        raise Refuse(f"找不到唯一的 akmatori-budget-v1 目录（找到 {len(found)} 个），请用 --budget-dir 指定")
    return found[0]


def load_budget_modules(budget_dir):
    core = budget_dir / "SRC/core"
    renewal_path = core / "akmatori_budget_renewal.py"
    mac_path = core / "mac_node_budget.py"
    for path, wanted, label in (
        (renewal_path, RENEWAL_SHA256, "akmatori_budget_renewal.py"),
        (mac_path, MAC_BUDGET_SHA256, "mac_node_budget.py"),
    ):
        if not path.exists():
            raise Refuse(f"缺少线上程序：{path}")
        actual = file_sha256(path)
        if actual != wanted:
            raise Refuse(f"{label} 摘要不符：现为 {actual}，预期 {wanted}")

    old_bytecode = sys.dont_write_bytecode
    old_path = list(sys.path)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(core))
    try:
        spec_r = importlib.util.spec_from_file_location("akmatori_budget_renewal", renewal_path)
        renewal = importlib.util.module_from_spec(spec_r)
        sys.modules["akmatori_budget_renewal"] = renewal
        spec_r.loader.exec_module(renewal)

        spec_m = importlib.util.spec_from_file_location("mac_node_budget", mac_path)
        mac_mod = importlib.util.module_from_spec(spec_m)
        spec_m.loader.exec_module(mac_mod)
    finally:
        sys.path[:] = old_path
        sys.dont_write_bytecode = old_bytecode
    return renewal, mac_mod


def parse_instance(text):
    match = INSTANCE_RE.fullmatch(text or "")
    if not match:
        raise Refuse(f"实例格式认不出：{text}")
    cid = match.group(1)
    parts = [int(match.group(i)) for i in range(2, 8)]
    frac = (match.group(8) or "").ljust(9, "0")[:9]
    epoch = int(datetime(*parts, tzinfo=timezone.utc).timestamp())
    return cid, (epoch, int(frac))


def read_account(account_path, budget):
    try:
        raw = account_path.read_bytes()
    except OSError as error:
        raise Refuse(f"读不到账本 {account_path}：{error}")
    try:
        info = account_path.lstat()
        if not account_path.is_file() or account_path.is_symlink():
            raise Refuse("账本不是普通文件")
        if info.st_uid != os.getuid() or (info.st_mode & 0o777) != 0o600 or info.st_nlink != 1:
            raise Refuse("账本权限或属主不对，应为本人 0600")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=budget.unique)
    except Refuse:
        raise
    except Exception as error:
        raise Refuse(f"账本内容解析失败：{error}")
    return raw, doc


def open_alert_of(doc):
    alerts = doc["akmatori"]["alerts"]
    if alerts and "recovery" not in alerts[-1]:
        return alerts[-1]
    return None


def load_and_validate_account(budget, account_path):
    orig_raw, doc = read_account(account_path, budget)
    try:
        anchor = budget.validate_account(doc, budget.contract())
        previous = budget.validate_book(doc["akmatori"], budget.contract(), anchor)
    except Exception as error:
        raise Refuse(f"账本校验失败：{error}")
    if previous is None:
        raise Refuse("账本还没有已确认的首期读数，不能核销")
    return orig_raw, doc, anchor, previous


def evaluate_state(budget, orig_raw, doc, anchor, previous, cap, reading, *, auto_boot_at=None, settled_for_boot=False):
    """检查账本、额度配额与当前六个组件快照。"""
    policy = budget.contract()
    issues = []
    if doc["capacity"] != cap:
        issues.append(f"节点容量变了：账上 {doc['capacity']}，现为 {cap}")

    if auto_boot_at is not None:
        if "included_in_resident" in policy and doc.get("resident") != policy["included_in_resident"]:
            issues.append(f"节点 resident 基准变了：账上 {doc.get('resident')}，策略 {policy['included_in_resident']}")
        remaining = doc.get("remaining") or []
        resident = doc.get("resident") or []
        other = doc.get("other_and_protected") or []
        if len(remaining) != 2 or any(type(v) is not int or v < 0 for v in remaining) or any(
            p + o > c for c, p, o in zip(doc["capacity"], resident, other)
        ):
            issues.append(f"节点额度超卖：capacity={doc['capacity']}，resident={resident}，other={other}，remaining={remaining}")
        if len(resident) == 2:
            total_cpu = sum(item["limit"][0] for item in reading["components"].values())
            total_mem = sum(item["limit"][1] for item in reading["components"].values())
            if total_cpu > resident[0] or total_mem > resident[1]:
                issues.append(f"组件限额总和超过 resident 额度：{[total_cpu, total_mem]} > {resident}")
        if set(reading["components"]) != set(policy["components"]) or set(previous["components"]) != set(policy["components"]):
            issues.append("组件清单与策略不一致")

    open_alert = open_alert_of(doc)
    if open_alert:
        if not str(open_alert.get("reason", "")).startswith(SETTLEABLE_REASONS):
            issues.append(f"未核销 alert 不是实例或状态断点类型：{open_alert.get('reason')}")
        elif auto_boot_at is not None:
            detected_at = open_alert.get("detected_at")
            if type(detected_at) is not int or detected_at < auto_boot_at:
                issues.append(f"未核销 alert 发生在这次开机之前（detected_at={detected_at} < boot_at={auto_boot_at}）")

    changed = []
    details = {}
    prev_obs = previous["observed_at"]
    for name, limit in policy["components"].items():
        if name not in reading["components"] or name not in previous["components"]:
            issues.append(f"{name}：缺少组件记录")
            continue
        item = reading["components"][name]
        old = previous["components"][name]
        comp_issues = []
        if item["healthy"] is not True:
            comp_issues.append("不健康")
        if item["limit"] != limit or old["limit"] != limit:
            comp_issues.append(f"限额不一致（现 {item['limit']}，账 {old['limit']}，策略 {limit}）")
        if item["logging"] != policy["logging"] or old["logging"] != policy["logging"]:
            comp_issues.append(f"日志上限不一致（现 {item['logging']}，账 {old['logging']}）")
        if item["extra_swap_mib"] != policy["extra_swap_mib"] or old["extra_swap_mib"] != policy["extra_swap_mib"]:
            comp_issues.append("swap 上限不一致")

        old_cid, old_ts = parse_instance(old["instance"])
        new_cid, new_ts = parse_instance(item["instance"])
        inst_changed = item["instance"] != old["instance"]
        if auto_boot_at is not None:
            if new_cid != old_cid:
                comp_issues.append(f"容器编号变了（{old_cid[:12]} -> {new_cid[:12]}），不是单纯重启")
            if new_ts <= (auto_boot_at, 0):
                comp_issues.append(f"容器启动时刻未晚于这次开机（{new_ts[0]} <= {auto_boot_at}）")
            if not settled_for_boot and not inst_changed:
                comp_issues.append("容器实例未随这次开机更新")
        if inst_changed:
            changed.append(name)
            if new_ts <= (prev_obs, 0):
                comp_issues.append(f"容器启动时刻未晚于账上最后读数（{new_ts[0]} <= {prev_obs}）")
            elif new_ts <= old_ts:
                comp_issues.append("容器启动时刻未晚于原实例")
            elif new_ts[0] > reading["observed_at"] + 3:
                comp_issues.append("容器启动时刻晚于当前采样")
        elif item["cpu_usec"] < old["cpu_usec"]:
            comp_issues.append("实例未变但 CPU 计数回退")

        issues.extend(f"{name}：{reason}" for reason in comp_issues)
        details[name] = {
            "changed": inst_changed,
            "healthy": item["healthy"],
            "limit": item["limit"],
            "logging": item["logging"],
            "old": f"{old_cid[:12]}@{old_ts[0]}",
            "new": f"{new_cid[:12]}@{new_ts[0]}",
            "issues": comp_issues,
        }

    if open_alert and not changed:
        issues.append("账上有未核销 alert，但当前六个组件实例与账本相同")
    if auto_boot_at is not None and settled_for_boot and (open_alert or changed):
        issues.append("当前开机已自动核销过一次，现又有新的未核销告警或实例变化")

    return {
        "policy": policy,
        "anchor": anchor,
        "orig_raw": orig_raw,
        "doc": doc,
        "previous": previous,
        "cap": cap,
        "reading": reading,
        "open_alert": open_alert,
        "changed": changed,
        "details": details,
        "issues": issues,
    }


def assess(budget, mac_mod, account_path):
    """只读检查账本与当前六个组件快照。"""
    orig_raw, doc, anchor, previous = load_and_validate_account(budget, account_path)
    policy = budget.contract()
    try:
        cap, reading, _, _ = mac_mod.snapshot(policy)
    except Exception as error:
        raise Refuse(f"读取当前容器快照失败：{error}")
    return evaluate_state(budget, orig_raw, doc, anchor, previous, cap, reading)


def write_backup(node_dir, go, observed_at, orig_raw):
    folder = node_dir / "recovery-backups"
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    backup_path = folder / f"node-allocation.before-{go}-{observed_at}.json"
    if backup_path.exists():
        raise Refuse(f"备份已存在（放行号可能重复）：{backup_path}")
    fd = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(orig_raw)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        backup_path.unlink(missing_ok=True)
        raise
    os.chmod(backup_path, 0o600)
    if backup_path.read_bytes() != orig_raw:
        backup_path.unlink(missing_ok=True)
        raise Refuse("备份写后读回不一致")
    return backup_path


def cmd_look(budget, mac_mod, account_path):
    state = assess(budget, mac_mod, account_path)
    doc, alert, changed = state["doc"], state["open_alert"], state["changed"]
    print(f"账本校验：通过（容量 {doc['capacity']}，现读 {state['cap']}，剩余 {doc['remaining']}）")
    if alert:
        print(f"未核销 alert：有（reason={alert['reason']}，detected_at={alert['detected_at']}，due={alert['due']}）")
    else:
        print("未核销 alert：无")
    print("六个组件：")
    for name, info in state["details"].items():
        mark = "变化" if info["changed"] else "未变"
        health = "健康" if info["healthy"] else "不健康"
        tail = f"（{'；'.join(info['issues'])}）" if info["issues"] else ""
        print(f"  {name:15s} {mark}  {health}  limit={info['limit']}  {info['old']} -> {info['new']}{tail}")
    if state["issues"]:
        print("不能核销：" + "；".join(state["issues"]))
        return 1
    if not alert and not changed:
        print("结论：没有要核销的")
    else:
        print("结论：可核销（变化组件：" + ("、".join(changed) if changed else "无") + "）")
    return 0


def read_json_file(path, label):
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise Refuse(f"缺少{label}：{path}")
    except OSError as error:
        raise Refuse(f"读不到{label} {path}：{error}")
    if not path.is_file() or path.is_symlink():
        raise Refuse(f"{label}不是普通文件：{path}")
    try:
        data = json.loads(path.read_bytes().decode("utf-8"))
    except Exception as error:
        raise Refuse(f"{label}解析失败：{error}")
    if not isinstance(data, dict):
        raise Refuse(f"{label}格式不对")
    return data


def _valid_boot_entry(guest, label):
    if not isinstance(guest, dict):
        raise Refuse(f"{label}缺少虚拟机开机记录")
    boot_id = guest.get("id")
    boot_at = guest.get("at")
    if not isinstance(boot_id, str) or not boot_id.strip():
        raise Refuse(f"{label}虚拟机开机编号为空")
    if type(boot_at) is not int or boot_at <= 0:
        raise Refuse(f"{label}虚拟机开机时刻无效：{boot_at}")
    return boot_id, boot_at


def verify_reboot_record(reboot_dir):
    if not reboot_dir.exists() or reboot_dir.is_symlink() or not reboot_dir.is_dir():
        raise Refuse(f"看护状态目录不存在或不是目录：{reboot_dir}")
    order = read_json_file(reboot_dir / "authority.json", "看护授权 authority.json")
    go = order.get("go")
    if order.get("mode") != "recover" or not isinstance(go, str) or not GO_RE.fullmatch(go):
        raise Refuse("authority.json 不是有效的 recover 放行单")
    if type(order.get("not_after")) is not int or order["not_after"] <= 0:
        raise Refuse("authority.json 缺少有效的 not_after")

    good = read_json_file(reboot_dir / "last-good.json", "看护正常记录 last-good.json")
    boots = good.get("boots")
    if not isinstance(boots, dict) or not isinstance(boots.get("guest"), str) or not boots["guest"].strip():
        raise Refuse("last-good.json 缺少虚拟机开机编号")
    prev_good_guest = boots["guest"]

    state = read_json_file(reboot_dir / "state.json", "看护状态 state.json")
    active = state.get("case")
    if active is not None:
        if not isinstance(active, dict):
            raise Refuse("state.json 里的 case 格式不对")
        recovered = active.get("recovered")
        if active.get("state") != "done" or not isinstance(recovered, dict) or recovered.get("go") != go:
            raise Refuse("看护这次重启恢复还没有成功完成")
        boot_id, boot_at = _valid_boot_entry((active.get("what") or {}).get("guest"), "恢复记录")
        if boot_id == prev_good_guest:
            raise Refuse("看护记录里虚拟机开机编号没有变化")
        return {"go": go, "boot_id": boot_id, "boot_at": boot_at}

    log_path = reboot_dir / "cases.log"
    try:
        info = log_path.lstat()
    except FileNotFoundError:
        raise Refuse("看护状态和 cases.log 里都没有这次恢复成功的记录")
    if not log_path.is_file() or log_path.is_symlink():
        raise Refuse("cases.log 不是普通文件")
    lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        raise Refuse("cases.log 为空，没有恢复成功的记录")
    try:
        last_case = json.loads(lines[-1])
    except Exception as error:
        raise Refuse(f"cases.log 最后一条解析失败：{error}")
    if not isinstance(last_case, dict):
        raise Refuse("cases.log 最后一条格式不对")
    recovered = last_case.get("recovered")
    if (
        last_case.get("state") != "done"
        or not isinstance(recovered, dict)
        or recovered.get("go") != go
        or str(last_case.get("over", "")).startswith(("一切正常", "已由人"))
    ):
        raise Refuse("看护最近一次恢复未成功或不是自动恢复记录")
    boot_id, boot_at = _valid_boot_entry((last_case.get("what") or {}).get("guest"), "cases.log")
    if prev_good_guest != boot_id or recovered.get("guest_before") == boot_id:
        raise Refuse("cases.log 与当前 last-good.json 的虚拟机开机编号对不上，或开机编号未换")
    return {"go": go, "boot_id": boot_id, "boot_at": boot_at}


def acquire_lock(fd, wait_seconds, poll_interval):
    deadline = time.monotonic() + max(0.0, wait_seconds)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Refuse(f"等了 {wait_seconds:g} 秒，账本目录仍被另一个续账进程占用")
            time.sleep(min(poll_interval, remaining))


def auto_settled_path(node_dir):
    return node_dir / "recovery-backups" / AUTO_SETTLED_FILE


def is_auto_settled(node_dir, boot_id):
    path = auto_settled_path(node_dir)
    if not os.path.lexists(path):
        return False
    info = path.lstat()
    if not path.is_file() or path.is_symlink() or (info.st_mode & 0o777) != 0o600:
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    return isinstance(data, dict) and boot_id in (data.get("boot_ids") or {})


def record_auto_settled(node_dir, boot_id, boot_at, go, observed_at):
    folder = node_dir / "recovery-backups"
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    path = auto_settled_path(node_dir)
    existing = {}
    if path.is_file() and not path.is_symlink():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("boot_ids"), dict):
                existing = loaded["boot_ids"]
        except Exception:
            existing = {}
    existing[boot_id] = {"at": observed_at, "boot_at": boot_at, "go": go}
    keys = list(existing)[-20:]
    payload = json.dumps(
        {"last_boot_id": boot_id, "boot_ids": {k: existing[k] for k in keys}},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    with os.fdopen(os.open(path.with_name(f".{AUTO_SETTLED_FILE}.tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path.with_name(f".{AUTO_SETTLED_FILE}.tmp"), 0o600)
    os.replace(path.with_name(f".{AUTO_SETTLED_FILE}.tmp"), path)


def apply_reconciliation(budget, node_dir, account_path, fd, state, go, differences, backup_tag):
    policy = state["policy"]
    reading = state["reading"]
    now = reading["observed_at"]
    orig_raw = state["orig_raw"]
    doc = state["doc"]
    anchor = state["anchor"]
    open_alert = state["open_alert"]
    step = policy["period_seconds"]
    start = anchor + (now - anchor) // step * step
    due = range(anchor + len(doc["akmatori"]["receipts"]) * step, start + 1, step)

    if open_alert and now < open_alert["detected_at"]:
        raise Refuse(f"采样时刻早于未核销 alert（{now} < {open_alert['detected_at']}）")

    backup_path = write_backup(node_dir, backup_tag, now, orig_raw)
    try:
        # 现成 refresh() 只在已有 open alert 且 len(due) == len(alert["due"]) 时走 recovery；
        # 若还没有 alert（或跨了新周期），先不传 recovery 让它自己记下 alert / 补齐 due。
        if open_alert is None or len(due) != len(open_alert["due"]):
            first = budget.refresh(node_dir, now, reading, lock_fd=fd)
            if first.get("ok") is not False:
                raise Refuse("预期先记录断点 alert，但 refresh 未拒绝")
            _, updated_doc = read_account(account_path, budget)
            open_alert = open_alert_of(updated_doc)
            if not open_alert or len(open_alert["due"]) != len(due):
                raise Refuse("未能记下与当前周期一致的断点 alert")

        recovery = {
            "by": "Agent-Infra Custodian",
            "ref": go,
            "differences": differences,
            "through": start,
            "detected_at": open_alert["detected_at"],
        }
        result = budget.refresh(node_dir, now, reading, recovery=recovery, lock_fd=fd)
        if not result.get("ok"):
            why = (result.get("alert") or {}).get("reason") or "未知原因"
            raise Refuse(f"核销失败：{why}")

        _, final_doc = read_account(account_path, budget)
        final_anchor = budget.validate_account(final_doc, policy)
        final_prev = budget.validate_book(final_doc["akmatori"], policy, final_anchor)
        if open_alert_of(final_doc) is not None:
            raise Refuse("读回发现仍有未核销 alert")
        for name in policy["components"]:
            if final_prev["components"][name]["instance"] != reading["components"][name]["instance"]:
                raise Refuse(f"读回发现 {name} 实例未更新")
    except Exception:
        if account_path.read_bytes() != orig_raw:
            budget.commit(account_path, orig_raw)
            os.fsync(fd)
        raise
    return backup_path, result


def cmd_settle(budget, mac_mod, node_dir, account_path, go, reason):
    node_dir.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(node_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refuse("账本目录正在被另一个续账进程占用，稍后再试")

        state = assess(budget, mac_mod, account_path)
        if state["issues"]:
            raise Refuse("条件不满足，什么都不写：" + "；".join(state["issues"]))

        open_alert, changed = state["open_alert"], state["changed"]
        if not open_alert and not changed:
            print("没有要核销的")
            return 0

        backup_path, result = apply_reconciliation(
            budget, node_dir, account_path, fd, state, go, f"{reason}（{', '.join(changed)}）", go
        )
    finally:
        os.close(fd)

    print(
        f"已核销（放行号 {go}，组件：{'、'.join(changed)}）；"
        f"备份在 {backup_path}，下期起点 {result['next']['start']}"
    )
    return 0


def cmd_auto(budget, mac_mod, node_dir, account_path, reboot_dir, lock_wait, poll_interval):
    info = verify_reboot_record(reboot_dir)
    go, boot_id, boot_at = info["go"], info["boot_id"], info["boot_at"]
    pre_raw, _, _, _ = load_and_validate_account(budget, account_path)
    policy = budget.contract()
    try:
        cap, reading, _, _ = mac_mod.snapshot(policy)
    except Exception as error:
        raise Refuse(f"读取当前容器快照失败：{error}")

    node_dir.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(node_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        acquire_lock(fd, lock_wait, poll_interval)
        orig_raw, doc, anchor, previous = load_and_validate_account(budget, account_path)
        if orig_raw != pre_raw:
            try:
                cap, reading, _, _ = mac_mod.snapshot(policy)
            except Exception as error:
                raise Refuse(f"刷新当前容器快照失败：{error}")

        settled_before = is_auto_settled(node_dir, boot_id)
        state = evaluate_state(
            budget, orig_raw, doc, anchor, previous, cap, reading,
            auto_boot_at=boot_at, settled_for_boot=settled_before,
        )
        if state["issues"]:
            raise Refuse("自动核销条件不满足，什么都不写：" + "；".join(state["issues"]))

        open_alert, changed = state["open_alert"], state["changed"]
        if not open_alert and not changed:
            return 0

        differences = f"重启恢复后自动核销（开机编号 {boot_id}，启动时刻 {boot_at}）：{', '.join(changed)}"
        backup_path, _ = apply_reconciliation(
            budget, node_dir, account_path, fd, state, go, differences, f"auto-{go}"
        )
        record_auto_settled(node_dir, boot_id, boot_at, go, reading["observed_at"])
    finally:
        os.close(fd)

    print(
        f"已自动核销（放行号 {go}，开机编号 {boot_id}，组件：{'、'.join(changed)}）；"
        f"备份在 {backup_path}"
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--budget-dir", type=Path, help="akmatori-budget-v1 目录，默认自动查找")
    shared.add_argument("--node-dir", type=Path, help="mac-colima 状态目录，默认从部署目录推算")

    verbs = parser.add_subparsers(dest="verb", required=True)
    verbs.add_parser("look", parents=[shared], help="只读查看 alert、六个组件实例和额度")
    settle_p = verbs.add_parser("settle", parents=[shared], help="核对全部条件后走 recovery 核销")
    settle_p.add_argument("--go", required=True, help="放行号，写成 msg_ 加 12 位十六进制")
    settle_p.add_argument("--reason", required=True, help="核销原因说明")
    auto_p = verbs.add_parser("auto", parents=[shared], help="重启恢复后按更严条件自动核销")
    auto_p.add_argument("--reboot-dir", type=Path, help="看护状态目录，默认 ~/@@RESIDENT_DOTDIR@@/@@GENERATION@@/reboot")
    auto_p.add_argument("--lock-wait", type=float, default=AUTO_LOCK_WAIT, help="撞锁时最多等待秒数，默认 90")
    auto_p.add_argument("--poll-interval", type=float, default=AUTO_LOCK_POLL, help="等锁重试间隔秒数，默认 0.2")

    options = parser.parse_args(argv)
    if options.verb == "settle":
        if not GO_RE.fullmatch(options.go):
            parser.error("--go 要写成 msg_ 加 12 位十六进制")
        if not options.reason.strip() or "\n" in options.reason:
            parser.error("--reason 要是一行非空说明")
    elif options.verb == "auto":
        if options.lock_wait < 0 or options.poll_interval <= 0:
            parser.error("--lock-wait 不能小于 0，--poll-interval 要大于 0")

    os.umask(0o077)
    try:
        budget_dir = (options.budget_dir or discover_budget_dir()).resolve()
        node_dir = (options.node_dir or (budget_dir.parents[1] / "state/nodes/mac-colima")).resolve()
        account_path = node_dir / "node-allocation.json"
        budget, mac_mod = load_budget_modules(budget_dir)
        if options.verb == "look":
            return cmd_look(budget, mac_mod, account_path)
        if options.verb == "auto":
            reboot_dir = (
                options.reboot_dir or (Path.home() / "@@RESIDENT_DOTDIR@@/@@GENERATION@@/reboot")
            ).resolve()
            return cmd_auto(
                budget, mac_mod, node_dir, account_path, reboot_dir, options.lock_wait, options.poll_interval
            )
        return cmd_settle(budget, mac_mod, node_dir, account_path, options.go, options.reason.strip())
    except Refuse as error:
        print(f"拒绝：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

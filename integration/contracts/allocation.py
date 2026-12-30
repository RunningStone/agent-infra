"""分配账：一台机器有多少，谁占了多少，还剩多少。

认两种文件，看 schema：
  agent-infra-node-allocation/v1    一台机器的总账
  agent-infra-pending-workload/v1   一份申请，从登记到释放

总账里每个数量都是 [CPU 毫核, 内存 MiB]，非负整数。1000 毫核是 1 核。各份回执里 CPU 的字段名和单位不一，
入总账前都换成毫核和 MiB。

  capacity             机器总量
  resident             常驻服务的上限合计
  commitments          其他承诺，每项 {limit, source, sha256}。sha256 是这一项自己的回执的摘要。
                       一份批准可以对应几项承诺，但每项要有自己的名称、上限和回执
  other_and_protected  commitments 的合计
  remaining            capacity − resident − other_and_protected，不能小于 0
  akmatori             Akmatori 的每日续期。它已经算在 resident 里，所以每次续期的 delta 都是 [0, 0]

akmatori.receipts 里每次续期还有：

  volume_quota_bytes   卷的独立上限。null 是没有配置，这时各卷的实际用量看 reading.volume_bytes
  tokens               used 为 null 是没有计量，authorized 为 null 是没有签下额度，new_calls 为 false 是不授权新调用
  cpu_usec             容器启动以来累计用掉的 CPU 微秒，不是上限。区间用量是同一个 instance 相邻两次的差

空值和零不同：null 是没有测到，0 是测到了、就是零。

申请的 state 见 STATES。生产方没有定义完整取值，见到别的就报“未知状态”，按仍占着资源算。
"""
import re
import sys

from . import run, text, whole

VERSION = "allocation/v1"
SHA256 = re.compile(r"[0-9a-f]{64}")
KINDS = ("initial", "renewed", "recovered", "gap")
# 真账和备份里见过的状态: 占不占资源
STATES = {"registered_pending_allocation": False, "allocated_exclusive_pending_entry": True, "running": True,
          "released_round_ended": False}


def occupies(state):
    """不认识的状态按占着算，不能当成已经释放。"""
    return STATES.get(state, True)


def tokens_left(tokens):
    """剩余额度。没有计量，或没有签下额度，就是 None，不是 0。"""
    if tokens["used"] is None or tokens["authorized"] is None:
        return None
    return tokens["authorized"] - tokens["used"]


def cpu_used(before, after):
    """两次读数之间用掉的 CPU 微秒。不是同一个实例，或者读数变小了，就算不出来。"""
    if before["instance"] != after["instance"] or after["cpu_usec"] < before["cpu_usec"]:
        return None
    return after["cpu_usec"] - before["cpu_usec"]


def check(document):
    schema = document.get("schema") if isinstance(document, dict) else None
    known = {"agent-infra-node-allocation/v1": node, "agent-infra-pending-workload/v1": pending}
    if isinstance(schema, str):
        # 旧版按站点使用带三位编号的 CI 命名空间，后缀和版本仍须严格匹配。
        schema = re.sub(r"^ci[0-9]{3}-", "agent-infra-", schema)
    if not isinstance(schema, str) or schema not in known:
        return [f"schema 不认识：{schema!r}"]
    return known[schema](document)


def amounts(value, name, problems):
    """[毫核, MiB]。没测到和写错分开说。"""
    if value is None or isinstance(value, list) and None in value:
        problems.append(f"{name} 没有测到。不能当成 0")
    elif not isinstance(value, list) or len(value) != 2 or not all(map(whole, value)):
        problems.append(f"{name} 应该是 [毫核, MiB] 两个非负整数")
    else:
        return value
    return None


def node(document):
    problems = []
    for name in ("host", "generation"):
        if not text(document.get(name)):
            problems.append(f"缺 {name}")
    total = {name: amounts(document.get(name), name, problems)
             for name in ("capacity", "resident", "other_and_protected", "remaining")}

    commitments, limits, receipts, approvals = document.get("commitments"), [], {}, {}
    if not isinstance(commitments, dict):
        return problems + ["缺 commitments"]
    for name, entry in commitments.items():
        if not isinstance(entry, dict) or not text(entry.get("source")):
            problems.append(f"承诺 {name} 没有写来源")
            continue
        limit = amounts(entry.get("limit"), f"承诺 {name} 的 limit", problems)
        if limit:
            limits.append(limit)
        sha = entry.get("sha256")
        approvals.setdefault(entry["source"], []).append((name, sha))
        if sha is None:
            continue
        if not isinstance(sha, str) or not SHA256.fullmatch(sha):
            problems.append(f"承诺 {name} 的 sha256 格式不对")
        elif sha in receipts:
            problems.append(f"承诺 {name} 和 {receipts[sha]} 是同一份回执，重复扣了")
        else:
            receipts[sha] = name
    for shared in approvals.values():
        problems += [f"承诺 {name} 和别项共用一份批准，却没有自己的回执" for name, sha in shared
                     if len(shared) > 1 and sha is None]
    if "akmatori" in commitments and "akmatori" in document:
        problems.append("akmatori 已经算在 resident 里，又作为承诺扣了一次")

    if len(limits) == len(commitments) and total["other_and_protected"] is not None:
        added = [sum(limit[i] for limit in limits) for i in range(2)]
        if added != total["other_and_protected"]:
            problems.append(f"other_and_protected 应该是各项承诺的合计 {added}")
    if None not in total.values():
        left = [total["capacity"][i] - total["resident"][i] - total["other_and_protected"][i] for i in range(2)]
        if min(left) < 0:
            problems.append("承诺出去的比机器有的多")
        elif left != total["remaining"]:
            problems.append(f"remaining 应该是 {left}")
    if "akmatori" in document:
        problems += renewals(document["akmatori"], document, total["resident"])
    return problems


def renewals(book, document, resident):
    """每日续期。一次只能续一段，段和段首尾相接，不重复扣上级的额度。"""
    problems = []
    if (book.get("approval") or {}).get("included_in") != document.get("generation"):
        problems.append("akmatori 没有说明包含在哪一代常驻服务里")
    seen, end, previous = set(), None, {}
    for number, row in enumerate(book.get("receipts") or [], 1):
        name = f"第 {number} 次续期"
        key = tuple(row.get("key") or ())
        if key in seen:
            problems.append(f"{name}和前面某次是同一段，重复了")
        seen.add(key)
        if row.get("kind") not in KINDS:
            problems.append(f"{name}的 kind 不认识")
        if row.get("delta") != [0, 0]:
            problems.append(f"{name}的 delta 不是 [0, 0]，等于重复扣")
        if end is not None and row.get("start") != end:
            problems.append(f"{name}和上一段没有接上")
        end = row.get("end")
        included = amounts(row.get("included"), f"{name}的 included", problems)
        if included and resident and any(mine > all_ for mine, all_ in zip(included, resident)):
            problems.append(f"{name}的 included 比 resident 还大")
        problems += [f"{name}的 {problem}" for problem in usage(row)]
        reading = row.get("reading")
        if reading is None:
            if row.get("kind") != "gap":
                problems.append(f"{name}没有读数，应该标成 gap")
            continue
        components = reading.get("components") or {}
        parts = [amounts(part.get("limit"), f"{name}里 {key} 的 limit", problems) for key, part in components.items()]
        if included and all(parts):
            added = [sum(part[i] for part in parts) for i in range(2)]
            if added != included:
                problems.append(f"{name}的 included 应该是各容器上限的合计 {added}")
        for key, part in components.items():
            old, previous[key] = previous.get(key), part
            if not whole(part.get("cpu_usec")) or not text(part.get("instance")):
                problems.append(f"{name}里 {key} 要有 instance，cpu_usec 要是累计的微秒数")
                previous.pop(key)
            elif old and old["instance"] == part["instance"] and cpu_used(old, part) is None:
                problems.append(f"{name}里 {key} 是同一个实例，累计的 cpu_usec 却变小了")
    upcoming = book.get("next")
    if upcoming and end is not None and upcoming.get("start") != end:
        problems.append("预备的下一段和最后一段没有接上")
    return problems


def usage(row):
    """卷上限和 token。没有就写 null，不能省略，也不能写 0。"""
    problems = []
    tokens, quota = row.get("tokens"), row.get("volume_quota_bytes", "")
    if quota is not None and not whole(quota):
        problems.append("volume_quota_bytes 应该是字节数，没有配置就写 null")
    if quota is None and row.get("reading") and not row["reading"].get("volume_bytes"):
        problems.append("volume_quota_bytes 是 null，就要在 reading.volume_bytes 里写各卷的实际用量")
    if not isinstance(tokens, dict):
        return problems + ["tokens 没有写"]
    problems += [f"tokens.{key} 应该是非负整数，没有计量或没有额度就写 null" for key in ("used", "authorized", "unsettled")
                 if tokens.get(key, "") is not None and not whole(tokens.get(key, ""))]
    if type(tokens.get("new_calls")) is not bool:
        problems.append("tokens.new_calls 应该是 true 或 false")
    return problems


def pending(document):
    problems = [f"缺 {name}" for name in ("allocation_request_id", "site", "kind", "state", "recorded_at")
                if not text(document.get(name))]
    if text(document.get("state")) and document["state"] not in STATES:
        problems.append(f"未知状态 {document['state']}，按仍占着资源算")
    limits = document.get("requested_limits")
    if not isinstance(limits, dict):
        return problems + ["缺 requested_limits"]
    for name in ("logical_cpus", "memory_mib"):
        value = limits.get(name)
        if value is None:
            problems.append(f"requested_limits.{name} 没有填。不能当成 0")
        elif isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            problems.append(f"requested_limits.{name} 应该是正数")
    if "native_job_id" not in document:
        problems.append("缺 native_job_id。还没有作业号时写 null")
    elif document["native_job_id"] is not None and not text(document["native_job_id"]):
        problems.append("native_job_id 应该是作业号或 null")
    return problems


if __name__ == "__main__":
    from ..sites import contract_arguments
    contract_arguments()
    sys.exit(run(VERSION, check))

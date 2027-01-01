"""节点与指标：提交端每 20 秒写一次的 /pool，Prometheus 从 proxy 抓。

读不到就没有那一项，不会写 0 代替。ci_queue_ok 为 0 时，这一次不能带任何队列数字；磁盘也一样。
"""
import math
import re
import sys

from . import run
from .. import sites

if __name__ == "__main__":
    sites.contract_arguments()

VERSION = "metrics/v1"
STALE_SECONDS = 90
QUEUE, DISK, SITE = "队列", "磁盘", "机器"

# 名称: (分组, 单位, 含义)
METRICS = {
    "ci_sample_seconds": (None, "Unix 秒", "这次采样的时刻"),
    "ci_queue_ok": (None, "0 或 1", "这次有没有读到队列"),
    "ci_storage_probe_ok": (None, "0 或 1", "这次有没有读到磁盘"),
    "ci_jobs_idle": (QUEUE, "个", "排队的作业"),
    "ci_jobs_running": (QUEUE, "个", "在跑的作业"),
    "ci_jobs_removing": (QUEUE, "个", "正在取消的作业"),
    "ci_jobs_completed": (QUEUE, "个", "跑完、还没离开队列的作业"),
    "ci_jobs_held": (QUEUE, "个", "被挂起的作业"),
    "ci_jobs_transferring": (QUEUE, "个", "正在传回输出的作业"),
    "ci_jobs_suspended": (QUEUE, "个", "暂停的作业"),
    "ci_oldest_idle_seconds": (QUEUE, "秒", "排得最久的作业等了多久，没有排队的作业时是 0"),
    "ci_available_cpus": (QUEUE, "核", "空闲执行槽的核数"),
    "ci_slots": (QUEUE, "个", "执行槽，包括在用的"),
    "ci_guest_free_bytes": (DISK, "字节", "调度所在磁盘的可用空间"),
    "ci_guest_total_bytes": (DISK, "字节", "调度所在磁盘的总空间"),
    "ci_spool_bytes": (DISK, "字节", "作业暂存"),
    "ci_logs_bytes": (DISK, "字节", "调度日志"),
    # 双节点现场使用，site 是节点名
    "ci_production_slot_fresh": (SITE, "0 或 1", "这台机器的执行端 60 秒内有没有报到"),
    "ci_production_slot_last_heard_seconds": (SITE, "Unix 秒", "最后一次报到的时刻。0 表示没有查到，不是 1970 年"),
}
# 老规则和老看板还在引用，但已经没有程序在写
ORPHANS = {"ci_scratch_count", "ci_executor_sample_seconds"}

# 由 Mac 用户代理单独原子发布至 /resident，不属于 /pool 的调度采集器。
RESIDENT = {
    "ci_admission_closed",
    "ci_budget_resolution_failed",
    "ci_delivery_healthy",
    "ci_delivery_timestamp_seconds",
    "ci_inspection_healthy",
    "ci_inspection_timestamp_seconds",
    "ci_lf_management_blocked",
    "ci_remote_bookings_closing_since_seconds",
    "ci_remote_cpu_percent",
    "ci_remote_devslot_test_bypass_seconds",
    "ci_remote_disk_available_bytes",
    "ci_remote_disk_mounted",
    "ci_remote_disk_percent",
    "ci_remote_disk_total_bytes",
    "ci_remote_disk_used_bytes",
    "ci_remote_container_up",
    "ci_remote_detail_sample_seconds",
    "ci_remote_detail_seen_seconds",
    "ci_remote_directory_owner_ok",
    "ci_remote_directory_present",
    "ci_remote_docker_ok",
    "ci_remote_gpu_ok",
    "ci_remote_gpu_percent",
    "ci_remote_login_expiry_seconds",
    "ci_remote_login_ok",
    "ci_remote_load",
    "ci_remote_memory_available_bytes",
    "ci_remote_memory_total_bytes",
    "ci_remote_ok",
    "ci_remote_process_count",
    "ci_remote_process_rss_bytes",
    "ci_remote_process_zombies",
    "ci_remote_sample_seconds",
    "ci_remote_service_up",
    "ci_remote_swap_free_bytes",
    "ci_remote_swap_pages_total",
    "ci_remote_swap_total_bytes",
    "ci_remote_uptime_seconds",
    "ci_remote_vram_total_bytes",
    "ci_remote_vram_used_bytes",
    "ci_renewal_critical_seconds",
    "ci_renewal_deferred",
    "ci_renewal_expiry_seconds",
    "ci_renewal_failed",
    "ci_renewal_healthy",
    "ci_renewal_latest_start_seconds",
    "ci_renewal_login_wait",
    "ci_renewal_next_seconds",
    "ci_renewal_retries",
    "ci_renewal_warning_seconds",
    "ci_resident_sample_seconds",
}
REMOTE_PREFIX = sites.Profile(sites.site_path()).metric
RESIDENT.update({name.replace("ci_remote_", REMOTE_PREFIX, 1)
                 for name in RESIDENT if name.startswith("ci_remote_")})
LABEL = r'[a-zA-Z_]\w*="(?:[^"\\\n]|\\["\\n])*"'
LINE = re.compile(r"([a-z_][a-z0-9_]*)(?:\{(%s(?:,%s)*)\})? (\S+)" % (LABEL, LABEL))


def parse(text):
    """返回 [(名称, 标签, 数值)]。"""
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = LINE.fullmatch(line)
        if not match:
            raise ValueError(f"第 {number} 行看不懂")
        pairs = [pair.split("=", 1) for pair in re.findall(LABEL, match.group(2) or "")]
        labels = {name: value[1:-1] for name, value in pairs}
        if len(labels) != len(pairs):
            raise ValueError(f"第 {number} 行的标签重复")
        rows.append((match.group(1), labels, float(match.group(3))))
    return rows


def canonical(name):
    """旧版远端采集器以节点型号代替 remote。"""
    alias = ("ci_remote_" + name[len(REMOTE_PREFIX):] if name.startswith(REMOTE_PREFIX)
             else re.sub(r"^ci_[a-z][0-9]{3}_", "ci_remote_", name))
    return alias if alias in RESIDENT else name


def check(rows, now=None):
    problems, values = [], {}
    for name, labels, value in rows:
        name = canonical(name)
        if name in RESIDENT:
            key = (name, tuple(sorted(labels.items())))
            if key in values:
                problems.append(f"{name} 出现了两次")
            if not math.isfinite(value) or value < 0:
                problems.append(f"{name} 应该是非负的数")
            values[key] = value
            continue
        if name not in METRICS:
            problems.append(f"契约里没有 {name}")
            continue
        group, unit, _ = METRICS[name]
        key = (name, labels.get("site"))
        if key in values:
            problems.append(f"{name} 出现了两次")
        values[key] = value
        if set(labels) != ({"site"} if group == SITE else set()):
            problems.append(f"{name} 的标签不对")
        if not math.isfinite(value) or value < 0:
            problems.append(f"{name} 应该是非负的数")
        elif unit == "0 或 1" and value not in (0, 1):
            problems.append(f"{name} 只能是 0 或 1")
    if values and all(key[0] in RESIDENT for key in values):
        return problems
    for name in ("ci_sample_seconds", "ci_queue_ok", "ci_storage_probe_ok"):
        if (name, None) not in values:
            problems.append(f"缺 {name}")
    for flag, group in (("ci_queue_ok", QUEUE), ("ci_storage_probe_ok", DISK)):
        read = values.get((flag, None)) == 1
        problems += [f"说读到了{group}，却缺 {name}" if read else f"没读到{group}，却带着 {name}"
                     for name, row in METRICS.items() if row[0] == group and ((name, None) in values) != read]
    sampled = values.get(("ci_sample_seconds", None))
    if now is not None and sampled is not None and now - sampled > STALE_SECONDS:
        problems.append(f"样本是 {int(now - sampled)} 秒前的，已经过时")
    return problems


def referenced(source):
    """一段规则或看板里用到的 ci_ 指标。"""
    return set(re.findall(r"\bci_[a-z0-9_]+\b", source))


if __name__ == "__main__":
    sys.exit(run(VERSION, check, parse))

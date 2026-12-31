"""每单结束后自动出一份使用回执：一份 JSON，一段给人看的文字，送到提交方的对话。

    usage_receipt.py record          通用提交在归还时调。标准输入是一行 JSON。只落盘，不联网
    usage_receipt.py notice          同一条队列，标准输入一行 JSON，提醒业务方作业快到截止时刻。不等合并，同一个 Run 只发一次
    usage_receipt.py alert           严重告警和它的解除走同一条队列，标准输入一行 JSON，只收固定字段，转发时直接念给运维管家
    usage_receipt.py sweep           定时任务每分钟跑一次。收现役短入口和长入口已归还的作业，按收件方排队，超时没送达就报警。它不发信
    usage_receipt.py pending         有没有等着转发的。有就退出 0，没有退出 1
    usage_receipt.py forward         运维管家的自动任务在自己的对话里跑。告警打印出来给管家看，回执和提醒转发给提交方，回写已送达
    usage_receipt.py show RUN        打印一份回执的文字
    usage_receipt.py init            记下启用时刻。这之前结束的作业只用来估算下次申请，不发信
    usage_receipt.py check           装之前的只读预检：要用的程序和作业记录都在
    usage_receipt.py service start|running|stop|stopped     定时任务的装、核、停

只读作业记录，不碰 HTCondor 队列里的作业、不改任何入口的文件、不删东西。没测到的量是 null，文字里写「未知」，从不写成 0。

发信只用运维管家自己的身份：forward 不写发信人，Orca 按它所在的对话认。别处跑它发不出去，单子留在队里。

同一单只送一次：发之前先落一份发送意图，标题里带批号。没收到明确回答时，先到 Orca 的信箱里按批号查，查到就算送达，
查不到才重发，查不了就等下一次。排队超过 20 分钟没送达，或者有记录读不懂，就向 Alertmanager 报警，恢复后自动撤警。

目录（本文件在 code/ 里）：records/ 回执，notices/ 提醒，alerts/ 告警，sent/ 已送达的凭据，batches/ 排队和每次发信，last.json 最近一次的结果。
"""
import contextlib
import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import plistlib
import pwd
import re
import subprocess
import sys
import time
from xml.parsers.expat import ExpatError

GENERIC = "declared-command"
CODE = Path(__file__).resolve().parent
RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}")
WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MIB = 2 ** 20
NOTICES = {"ending-soon": "作业快到截止时刻"}
ALERTS = {"firing": "严重告警", "resolved": "告警解除"}
LOGIN = ("NODEBLoginExpiring", "NODEBLoginRequired")              # 不是告警，是要主人做的事
MEANS = {"ComputeMacGuestStopped": "Mac 的虚拟机停了，队列、监控和 @@DEV_SLOT_OWNER@@ 平台都在里面。重启看护会自动拉起，一天最多两次；用 bootout 停的它不拉",
         "ComputeMacGuestNotRestarted": "虚拟机停了 15 分钟还没起来，要人处理，见 docs/REBOOT.md",
         "ComputeAlertDeliveryUnavailable": "读不到 Alertmanager，但没有查到虚拟机停了。这段时间别的告警送不出来",
         "ComputeAkmatoriInvestigationFailing": "Akmatori 最近两次调查都失败，或有调查运行超过 30 分钟；请检查转发、模型或凭证",
         "NODEBLoginExpiring": "请告诉主人：NODEB 登录快到期了，这是推算的。到期后要在 Tailscale 再点一次批准",
         "NODEBLoginRequired": "请告诉主人：NODEB 登录在等批准，现在到 Tailscale 点一次。点之前 NODEB 的新作业先等着"}
STATES = {"returned": "跑完了", "failed": "没跑完", "cancelled": "撤销了", "withdrawn": "被撤回了"}
# 执行端的原因是代码或英文。给人看的第一行用中文说，原文放在后面。按顺序取第一个对上的。
REASONS = [(re.compile(pattern), words) for pattern, words in (
    ("host-swapping-out", "NODEB 当时在换出内存，被保护规则停下"),
    ("host-swap-exhausted|swap-free-below", "NODEB 的交换空间快用完，被保护规则停下"),
    ("memory-floor|MemAvailable below", "NODEB 可用内存低于 40 GiB，被保护规则停下"),
    ("root pressure|root-disk", "NODEB 系统盘用得太满，被保护规则停下"),
    ("declared-disk-exceeded|sampled disk exceeds|signed disk limit", "写的数据超过申请的存储"),
    ("@@EXTERNAL_CLEARANCE_NAME@@", "和外部 @@EXTERNAL_WORKLOAD@@ 的错峰约定没覆盖这段时间"),
    ("authorised-window-ends|entry-no-longer-valid|owner-approval-missing", "授权没有覆盖这段时间"),
    ("declared wall time|wall time expired|^deadline", "用满了申请的时长"),
    (r"\boom\b|oom-kill", "内存超过申请上限"),
    ("may still be alive", "停下以后没能确认进程都已退出，现场已保留"),
    ("left processes behind|foreign process", "命令结束后还有进程没退出"),
    ("^not started|before its barrier|did not reach its barrier", "没能启动"),
    ("idle cores|^cpu-binding", "没能固定在分到的核上"),
    ("^it never started|could not start in time", "没等到能开工的空位，没有启动"),
    ("^the command ended with exit", "程序自己报错退出"),
    ("^interrupted", "执行中断，没留下结束记录"),
    ("^payload exit|^unit result", "程序自己报错退出"))]
ORCA = "@@ORCA_BIN@@"
DOCKER = ["@@DOCKER_BIN@@", "--context", "colima"]


class Conflict(ValueError):
    """同一个 Run 已有另一份不同的记录。"""


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def load(path):
    return json.loads(Path(path).read_bytes())


def keep(path, raw, replace=False):
    """整份写好再出现。不许覆盖时，已经有了就返回 False。"""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fresh = path.with_name(f".{path.name}.{os.getpid()}")
    with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        if replace:
            os.replace(fresh, path)
            return True
        os.link(fresh, path)
        return True
    except FileExistsError:
        return False
    finally:
        if os.path.lexists(fresh):
            os.unlink(fresh)


def number(value):
    """测到的非负数，否则 None。"""
    good = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0
    return value if good else None


def headline(r):
    """给人看的一句话：先说结果和原因，代码放在后面。"""
    if r["state"] != "failed":
        reason = "起跑前撤销，没有启动过" if r["reason"] == "cancelled before it started" else r["reason"]
        return STATES[r["state"]] + (f"：{reason}" if reason else "，已归还")
    code = r["reason"]
    if not code:
        return "没跑完：执行端没有留下原因"
    if re.search("[\u4e00-\u9fff]", code):
        return "没跑完：" + code
    words = next((words for pattern, words in REASONS if pattern.search(code)), "原因见代码")
    return f"没跑完：{words}（代码：{code}）"


def between(first, last):
    first, last = number(first), number(last)
    return None if first is None or last is None or last < first else last - first


def total(rows):
    """文件清单的总字节数。清单是空的就是没测到。"""
    sizes = [number(row.get("bytes")) for row in rows or []]
    return sum(sizes) if sizes and None not in sizes else None


def kind_of(family, key):
    """同类：同一个工作流或环境，业务键去掉编号后相同。"""
    return f"{family}|" + re.sub(r"(?<![A-Za-z])[0-9a-f]*\d[0-9a-f]*(?![A-Za-z])|\d+", "*", key)


# 三种来源都换成同一份事实

def from_generic(row):
    spec, usage, asked = row["spec"], row.get("usage") or {}, row["requested"]
    if row["state"] not in STATES:
        raise ValueError("state 不认识")
    return {"run": spec["run"], "key": spec["key"], "team": spec["team"], "requester": spec["requester"], "job": row.get("job"),
            "node": row["site"], "lane": row["lane"], "kind": kind_of(spec["environment"], spec["key"]), "state": row["state"],
            "exit_code": row.get("exit_code"), "reason": row.get("reason"),
            "queued_at": row.get("queued_at"), "started_at": row.get("started_at"), "ended_at": row.get("ended_at"),
            "asked": {"cpus": asked["cpus"], "memory_mib": asked["memory_mib"], "disk_mib": asked["disk_mib"],
                      "seconds": asked["minutes"] * 60, "gpus": asked.get("gpus", 0), "gpu_memory_mib": asked.get("gpu_memory_mib")},
            "used": {**{name: number(usage.get(name)) for name in
                        ("wall_seconds", "cpu_seconds", "memory_peak_bytes", "disk_peak_bytes", "reclaimed_bytes",
                         "gpu_average_percent", "gpu_memory_peak_bytes")}, "kept_bytes": total(row.get("returned"))},
            "retention": spec["retention"]}


def from_short(folder, order):
    """finished.json 只在 NODEB 的门关好、机位空出、结果取回并核过之后才写。"""
    done = load(folder/"finished.json")
    native, report, limits = done["native"], done.get("report") or {}, done["requested"]
    usage = report.get("usage") or {}
    return {"run": done["run"], "key": done["key"], "team": order["team"], "requester": order["requester"], "job": done["job"],
            "node": done["node"], "lane": "short", "kind": kind_of(order["workflow"], done["key"]),
            "state": "returned" if done["state"] == "verified" else "failed",
            "exit_code": native.get("exitcode"), "reason": report.get("reason") or (done.get("removed") or {}).get("reason"),
            "queued_at": native.get("qdate"), "started_at": native.get("jobcurrentstartdate"),
            "ended_at": native.get("completiondate") or report.get("finished_at"),
            "asked": {**{name: limits[name] for name in ("cpus", "memory_mib", "disk_mib", "seconds")}, "gpus": 0, "gpu_memory_mib": None},
            # released_bytes 是执行端写死的 0，不是测出来的，所以 0 按没测到算
            "used": {**{name: number(usage.get(name)) for name in ("wall_seconds", "cpu_seconds", "memory_peak_bytes", "disk_peak_bytes")},
                     "reclaimed_bytes": number(usage.get("released_bytes")) or None, "kept_bytes": total(report.get("result")),
                     "gpu_average_percent": None, "gpu_memory_peak_bytes": None},
            "retention": order["retention"]}


def from_cancelled(folder, order, history):
    """没起跑就撤掉的。只有历史里写着已移除、从没启动，才算归还。"""
    job = load(folder/"cancel-intent.json")["job"]
    row = history(job)
    if row is None or row.get("JobStatus") != 3 or row.get("NumJobStarts", 0) != 0:
        return None
    limits = order["limits"]
    return {"run": folder.name, "key": order["key"], "team": order["team"], "requester": order["requester"], "job": job, "node": "NODEB",
            "lane": "short", "kind": kind_of(order["workflow"], order["key"]), "state": "cancelled", "exit_code": None,
            "reason": "起跑前撤销，没有启动过", "queued_at": row.get("QDate"), "started_at": None, "ended_at": row.get("EnteredCurrentStatus"),
            "asked": {**{name: limits[name] for name in ("cpus", "memory_mib", "disk_mib", "seconds")}, "gpus": 0, "gpu_memory_mib": None},
            "used": {}, "retention": order["retention"]}


def from_long(folder, order):
    """retired.json 只在写端退出、传输结束、机位空出之后才写。usage 是执行端退出前读的，没有就都是未知。"""
    done = load(folder/"retired.json")
    native, owner, never = done["native"], done.get("owner") or {}, done["native"]["numjobstarts"] == 0
    held = load(folder/"native-held.json")["native"] if (folder/"native-held.json").exists() else {}
    limits, usage = order["limits"], done.get("usage") or {}
    return {"run": folder.name, "key": order["key"], "team": order["team"], "requester": order["requester"], "job": done["job"],
            "node": "NODEB", "lane": "long", "kind": kind_of(order["workflow"], order["key"]),
            "state": "returned" if done["technical_ok"] else "failed", "exit_code": native.get("exitcode"),
            "reason": "过了截止时间没有启动，由系统收回" if never else None if done["technical_ok"] else usage.get("reason") or "执行没有正常结束",
            "queued_at": held.get("qdate"), "started_at": owner.get("started_at"), "ended_at": None if never else number(usage.get("ended_at")) or done.get("at"),
            "asked": {**{name: limits[name] for name in ("cpus", "memory_mib", "disk_mib", "seconds")}, "gpus": 0, "gpu_memory_mib": None},
            "used": {name: number(usage.get(name)) for name in ("wall_seconds", "cpu_seconds", "memory_peak_bytes", "disk_peak_bytes")},
            "retention": order["retention"]}


# 回执

def up(value, step):
    return int(math.ceil(value / step) * step)


def advise(fact, earlier):
    """下次申请多少：同类里正常完成的单，取最大实测，再留余量。没有实测的量不猜。"""
    good = [row for row in earlier if row["kind"] == fact["kind"] and row["state"] == "returned" and row["run"] != fact["run"]]
    good += [fact] if fact["state"] == "returned" else []

    def top(pick):
        seen = [value for value in map(pick, good) if value is not None]
        return max(seen, default=None), len(seen)

    def cores(row):
        wall, cpu = row["used"].get("wall_seconds"), row["used"].get("cpu_seconds")
        return cpu / wall if wall and cpu is not None else None

    cpu, cpu_n = top(cores)
    memory, memory_n = top(lambda row: row["used"].get("memory_peak_bytes"))
    disk, disk_n = top(lambda row: row["used"].get("disk_peak_bytes"))
    wall, wall_n = top(lambda row: row["used"].get("wall_seconds"))
    return {"cpus": cpu and max(1, math.ceil(cpu - .05)), "memory_mib": memory and up(memory * 1.25 / MIB, 256),
            "disk_mib": disk and up(disk * 1.25 / MIB, 64), "seconds": wall and max(60, up(wall * 1.5, 30)),
            "from_runs": {"cpus": cpu_n, "memory_mib": memory_n, "disk_mib": disk_n, "seconds": wall_n}}


def build(fact, earlier):
    used = {name: fact["used"].get(name) for name in ("wall_seconds", "cpu_seconds", "memory_peak_bytes", "disk_peak_bytes",
                                                      "reclaimed_bytes", "kept_bytes", "gpu_average_percent", "gpu_memory_peak_bytes")}
    if used["wall_seconds"] is None:
        used["wall_seconds"] = between(fact["started_at"], fact["ended_at"])
    fact = {**fact, "used": used}
    wall, cpu = used["wall_seconds"], used["cpu_seconds"]
    return {"schema": "agent-infra.usage-receipt/1", **fact, "waited_seconds": between(fact["queued_at"], fact["started_at"]),
            "cpu_average_cores": round(cpu / wall, 2) if wall and cpu is not None else None, "advice": advise(fact, earlier)}


def describe(r):
    asked, used, advice, unknown = r["asked"], r["used"], r["advice"], []
    never = r["started_at"] is None and r["state"] != "returned"

    def say(name, value, words):
        if value is None:
            unknown.append(name)
            return "未知"
        return words(value)

    def seconds(value):
        return f"{value:.0f} 秒" if value < 600 else f"{value / 60:.1f} 分钟"

    def mib(value):
        return f"{value / MIB:.0f} MiB" if value >= MIB else f"{value / 1024:.0f} KiB"

    rule = r["retention"]
    kept = {"protect": "一直保留", "on_pressure": "空间紧张时可删", "disposable": "随时可删"}.get(rule["policy"]) \
        or f"保留 {rule['days']} 天，从{'业务验收' if rule['starts_at'] == 'business-accepted' else '结束并停止写入'}起算"
    lines = [f"{r['key']} {headline(r)}",
             f"Run {r['run']}，作业号 {r['job'] or '未知'}，节点 {r['node']}，退出码 "
             + ("无，没有启动" if never else say("退出码", r["exit_code"], str))]
    if never:
        lines += [f"申请过：{asked['cpus']} 核，内存 {asked['memory_mib']} MiB，存储 {asked['disk_mib']} MiB，{seconds(asked['seconds'])}。没有启动，没有占用计算资源。",
                  f"保留规则：{kept}"]
        return "\n".join(lines)
    lines += [f"时长：申请 {seconds(asked['seconds'])}，实际 {say('实际时长', used['wall_seconds'], seconds)}；排队 {say('排队时间', r['waited_seconds'], seconds)}",
              f"CPU：申请 {asked['cpus']} 核，平均 {say('CPU 平均', r['cpu_average_cores'], lambda v: f'{v:.2f} 核')}",
              f"内存：申请 {asked['memory_mib']} MiB，峰值 {say('内存峰值', used['memory_peak_bytes'], mib)}",
              "GPU 和显存：不适用" if not asked["gpus"] else
              f"GPU：申请 {asked['gpus']} 张，平均 {say('GPU 平均', used['gpu_average_percent'], lambda v: f'{v:.0f}%')}；"
              f"显存申请 {say('显存申请', asked['gpu_memory_mib'], lambda v: f'{v} MiB')}，峰值 {say('显存峰值', used['gpu_memory_peak_bytes'], mib)}",
              f"存储：申请 {asked['disk_mib']} MiB，峰值 {say('存储峰值', used['disk_peak_bytes'], mib)}；"
              f"实际回收 {say('实际回收', used['reclaimed_bytes'], mib)}；登记产物 {say('保留量', used['kept_bytes'], mib)}，{kept}"]
    parts = [(advice["cpus"], "{} 核", "cpus"), (advice["memory_mib"], "内存 {} MiB", "memory_mib"),
             (advice["disk_mib"], "存储 {} MiB", "disk_mib"), (advice["seconds"], "时长 {} 秒", "seconds")]
    known = [words.format(value) for value, words, _ in parts if value is not None]
    missing = [{"cpus": "CPU", "memory_mib": "内存", "disk_mib": "存储", "seconds": "时长"}[name] for value, _, name in parts if value is None]
    if known:
        lines.append(f"同类下次建议申请：{'，'.join(known)}（按同类 {max(advice['from_runs'].values())} 单里的最大实测加余量）"
                     + (f"；{'、'.join(missing)}没有实测，先照这次申请" if missing else ""))
    else:
        lines.append("同类下次建议申请：还没有正常完成的实测，先照这次申请")
    if unknown:
        lines.append("没测到：" + "、".join(unknown))
    return "\n".join(lines)


class Desk:
    def __init__(self, base=CODE.parent, settings=None, now=time.time, run=subprocess.run):
        self.base, self.now, self.run_command = Path(base), now, run
        self.settings = settings or load(CODE/"settings.json")
        self.problems = []

    def record_of(self, run):
        return self.base/"records"/(run + ".json")

    def records(self):
        return [load(path) for path in sorted((self.base/"records").glob("*.json"))]

    def baseline(self):
        path = self.base/"baseline.json"
        keep(path, encode({"at": int(self.now())}))
        return load(path)["at"]

    def file(self, fact, historical, source=None):
        """存一份回执。同一个 Run 只有第一份。"""
        if not RUN.fullmatch(fact["run"]):
            raise ValueError("Run 的格式不对")
        path = self.record_of(fact["run"])
        if not path.exists():
            receipt = {**build(fact, self.records()), "historical": historical, "source": source, "recorded_at": int(self.now())}
            describe(receipt)               # 说不出来的记录不存
            if keep(path, encode(receipt)):
                return receipt
        first = load(path)
        if first["job"] != fact["job"] or source and first["source"] and first["source"] != source:
            raise Conflict("这个 Run 已有另一份不同的回执，保留第一份")
        return first

    def record(self, raw):
        self.baseline()
        return self.file(from_generic(json.loads(raw)), False, hashlib.sha256(encode(json.loads(raw))).hexdigest())

    def notice(self, raw):
        """存一条提醒。同一个 Run 的同一种只收第一条，返回是不是新收的。"""
        row = json.loads(raw)
        if not RUN.fullmatch(row["run"]) or row["kind"] not in NOTICES or not self.address(row["requester"]) \
                or not isinstance(row["text"], str) or not 0 < len(row["text"]) <= 2000:
            raise ValueError("提醒的格式不对")
        return keep(self.base/"notices"/f"{row['run']}.{row['kind']}.json", encode(row))

    def alert(self, raw):
        """存一条告警。同一事件、站点、开始时刻、状态只收第一条，返回是不是新收的。文字由本程序拼，不收外来的话。"""
        row = json.loads(raw)
        if set(row) != {"name", "site", "started_at", "state", "remaining_seconds"} or row["state"] not in ALERTS \
                or not all(isinstance(row[name], str) and WORD.fullmatch(row[name]) for name in ("name", "site")) \
                or type(row["started_at"]) is not int or not 0 < row["started_at"] < 2 ** 33 \
                or not (row["remaining_seconds"] is None or type(row["remaining_seconds"]) is int and abs(row["remaining_seconds"]) < 2 ** 31):
            raise ValueError("告警的格式不对")
        same = hashlib.sha256(encode([row["name"], row["site"], row["started_at"], row["state"]])).hexdigest()
        return keep(self.base/"alerts"/(same + ".json"), encode(row))

    # 现役短入口和长入口

    def history(self, job):
        """只读查一条历史。只在有撤销待确认时才查。"""
        submit = load(self.resident()/"plan.json")["submit_container_id"]
        if not re.fullmatch(r"submit@submit#[0-9]+\.0#[0-9]+", job) or not re.fullmatch("[0-9a-f]{64}", submit):
            raise ValueError("撤销记录的作业号不对")
        done = self.run_command([*DOCKER, "exec", "--user", "1000:1000", "--env", "CONDOR_CONFIG=/etc/condor/condor_config", submit,
                                 "/usr/bin/condor_history", "-constraint", f'GlobalJobId =?= "{job}"', "-limit", "1", "-json", "-attributes",
                                 "GlobalJobId,JobStatus,NumJobStarts,QDate,EnteredCurrentStatus"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=True)
        rows = json.loads(done.stdout) if done.stdout.strip() else []
        return rows[0] if rows else None

    def resident(self):
        return Path(os.path.expanduser(self.settings["resident"]))

    def collect(self):
        start = self.baseline()
        for lane, end in (("eval-declared", "finished.json"), ("eval-long", "retired.json")):
            root = self.resident()/lane
            for folder in sorted((root/"runs").glob("*")):
                if not RUN.fullmatch(folder.name) or self.record_of(folder.name).exists():
                    continue
                last = next((folder/name for name in (end, "cancel-intent.json") if (folder/name).exists()), None)
                order = root/"authority/approvals"/folder.name/"request.json"
                if last is None or not order.exists():          # 还没归还；或是没有业务申请的内部探针
                    continue
                try:
                    if load(order)["workflow"] == GENERIC:      # 通用提交的作业自己交回执，内容更全
                        continue
                    stamp = last.stat().st_mtime
                    if last.name == end:
                        fact = (from_short if lane == "eval-declared" else from_long)(folder, load(order))
                    elif stamp < start:                         # 启用以前撤销的，不去查
                        continue
                    else:
                        fact = from_cancelled(folder, load(order), self.history)
                    if fact:
                        self.file(fact, stamp < start)
                except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as why:
                    self.problems.append(f"{folder.name} 的记录没能出回执：{type(why).__name__}")

    # 排队和转发

    def waiting(self):
        """{收信人: [回执]}。同一家几单挨着结束，就等一小会儿合成一封。失败的不等。"""
        groups, now = {}, self.now()
        batched = {run for path in (self.base/"batches").glob("*.json") for run in load(path)["runs"]}
        for receipt in self.records():
            if not receipt["historical"] and receipt["run"] not in batched:
                groups.setdefault(receipt["requester"], []).append(receipt)
        hold = self.settings["combine_seconds"]
        return {who: rows for who, rows in groups.items()
                if any(row["state"] == "failed" for row in rows) or now - min(row["recorded_at"] for row in rows) >= hold}

    def address(self, requester):
        if UUID.fullmatch(requester):
            return "orca_session_id:" + requester
        return requester if re.fullmatch(r"(?:orca_session_id|bot|run|dispatch):.+", requester) else None

    def orca(self, *args):
        """返回 Orca 的回答，说不清就是 None。环境原样传下去，Orca 靠它认出是哪个对话在跑。"""
        try:
            done = self.run_command([ORCA, "orchestration", *args, "--json"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=40)
            answer = json.loads(done.stdout)
            return answer if isinstance(answer, dict) else None
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    def arrived(self, batch):
        """信箱里有没有这一批。True、False，查不了是 None。"""
        answer = self.orca("inbox", "--limit", "1000", "--full")
        if not answer or answer.get("ok") is not True:
            return None
        return next((row["id"] for row in answer["result"]["messages"] if batch in row["subject"]), False)

    def prepare(self):
        for who, rows in self.waiting().items():
            runs = [row["run"] for row in rows]
            batch = "r-" + hashlib.sha256(encode(runs)).hexdigest()[:12]
            keep(self.base/"batches"/(batch + ".json"), encode({"batch": batch, "to": who, "runs": runs, "tries": 0, "message": None,
                                                                "made_at": int(self.now())}))

        for path in sorted((self.base/"notices").glob("*.json")):
            batch = "n-" + hashlib.sha256(path.name.encode()).hexdigest()[:12]
            keep(self.base/"batches"/(batch + ".json"), encode({"batch": batch, "to": load(path)["requester"], "runs": [], "notice": path.name, "tries": 0,
                                                                "message": None, "made_at": int(self.now())}))

        for path in self.unqueued():
            batch = "a-" + path.stem[:12]
            keep(self.base/"batches"/(batch + ".json"), encode({"batch": batch, "to": None, "runs": [], "alert": path.name, "state": load(path)["state"], "tries": 0,
                                                                "message": None, "made_at": int(self.now())}))

    def unqueued(self):
        return [path for path in sorted((self.base/"alerts").glob("*.json")) if not (self.base/"batches"/f"a-{path.stem[:12]}.json").exists()]

    def pending(self):
        """有没有等着转发的。只读，不联网，不拿锁。"""
        return bool(self.unqueued()) or any(self.deliverable(state) for _, state in self.queued())

    def deliverable(self, state):
        return bool(state.get("alert")) or self.address(state["to"]) is not None

    def queued(self):
        """[(文件, 批)]，还没送达的。告警在前，其余先来先发。"""
        rows = [(path, load(path)) for path in (self.base/"batches").glob("*.json")]
        return sorted((row for row in rows if not row[1]["message"]), key=lambda row: (not row[1].get("alert"), row[1]["made_at"], row[1].get("state", ""), row[1]["batch"]))

    def queue(self):
        """排好队，看有没有等太久的。"""
        self.prepare()
        for _, state in self.queued():
            limit = self.settings["alert_overdue_seconds" if state.get("alert") else "overdue_seconds"]
            if not self.deliverable(state):
                self.problems.append(f"{state['batch']} 的收件方不是能发的地址")
            elif self.now() - state["made_at"] >= limit:
                self.problems.append(f"{state['batch']} 排队超过 {limit // 60} 分钟没送达，转发试过 {state['tries']} 次")

    def forward(self):
        """运维管家的自动任务跑。转发一批，回写一批。返回 (送达几批, 还剩几批)。"""
        with self.lock(wait=True):
            self.prepare()
            rows = [(path, state) for path, state in self.queued() if self.deliverable(state)]
            done = 0
            for path, state in rows:
                message = self.tell(state) if state.get("alert") else self.send(path, state)
                state.update(tries=state["tries"] + 1, message=message, sent_at=int(self.now()) if message else None)
                for run in state["runs"] if message else ():
                    keep(self.base/"sent"/(run + ".json"), encode({"run": run, "batch": state["batch"], "message": message, "at": state["sent_at"]}))
                keep(path, encode(state), replace=True)
                done += bool(message)
            return done, len(rows) - done

    def tell(self, state):
        """告警就是给管家的，管家正在跑这条命令，所以直接打印。"""
        row = load(self.base/"alerts"/state["alert"])
        left = "未知" if row["remaining_seconds"] is None else f"{row['remaining_seconds']} 秒"
        since = datetime.datetime.fromtimestamp(row["started_at"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        name = "未知告警" if row["name"] == "UnknownCritical" else row["name"]
        firing = row["state"] == "firing"
        print(f"【{'提醒' if name in LOGIN else ALERTS[row['state']]}】{name}，站点 {row['site']}，开始 {since}" + (f"，剩余 {left}" if firing else "")
              + ("。" + MEANS[name] if firing and name in MEANS else ""), flush=True)
        return "printed"

    @contextlib.contextmanager
    def lock(self, wait=False):
        """sweep 和 forward 不同时改队列。sweep 遇到有人在用就让开。"""
        self.base.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(os.open(self.base/"sweep.lock", os.O_RDWR | os.O_CREAT, 0o600), "r+b") as held:
            fcntl.flock(held, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            yield

    def send(self, path, state):
        """返回消息号，没发成返回 None。"""
        if state.get("attempted"):                              # 上次没有明确结果：先查，查不了就不重发
            seen = self.arrived(state["batch"])
            if seen or seen is None:
                return seen
        state["attempted"] = True
        keep(path, encode(state), replace=True)
        if state.get("notice"):
            row = load(self.base/"notices"/state["notice"])
            title, text = f"{NOTICES[row['kind']]}：{row['run']}", row["text"] + "\n\n自动提醒，不用回复。\n"
        else:
            rows = [load(self.record_of(run)) for run in state["runs"]]
            failed = sum(row["state"] == "failed" for row in rows)
            title = "使用回执：" + (rows[0]["key"] + " " + STATES[rows[0]["state"]] if len(rows) == 1 else
                                f"{len(rows)} 单已归还" + (f"，{failed} 单没跑完" if failed else ""))
            text = "\n\n".join(map(describe, rows)) + f"\n\n自动回执，不用回复。机器可读的在 {self.base/'records'}，文件名是 Run。\n"
        subject, body = f"{title}（{state['batch']}）", self.base/"batches"/(state["batch"] + ".txt")
        keep(body, text.encode(), replace=True)
        answer = self.orca("send", "--to", self.address(state["to"]), "--type", "handoff", "--subject", subject, "--body-file", str(body))
        found = re.search(r"msg_[0-9a-f]{12}", json.dumps(answer.get("result"))) if answer and answer.get("ok") is True else None
        return found[0] if found else self.arrived(state["batch"]) or None

    # 报警

    def alarm(self, was):
        """有问题就报，好了就撤。返回现在是不是报着。"""
        if not self.problems and not was:
            return False

        def stamp(at):
            return datetime.datetime.fromtimestamp(at, datetime.timezone.utc).isoformat(timespec="seconds")

        now = int(self.now())
        entry = [{"labels": {"alertname": "ComputeUsageReceiptUndelivered", "job": "agent-infra-usage-receipts", "severity": "warning"},
                  "annotations": {"summary": f"使用回执或告警没送达、或读不懂：{len(self.problems)} 处，见 usage-receipts-v1/last.json"},
                  "startsAt": stamp(was or now), "endsAt": stamp(now + 300 if self.problems else now)}]
        try:
            self.run_command([*DOCKER, "exec", self.settings["alertmanager"], "/bin/wget", "-qO-", "-T", "5", "--header", "Content-Type: application/json",
                              "--post-data", json.dumps(entry), "http://127.0.0.1:9093/api/v2/alerts"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True)
        except (OSError, subprocess.SubprocessError) as why:
            self.problems.append("报警没送到：" + type(why).__name__)
            return was or now
        return (was or now) if self.problems else False

    def sweep(self):
        try:
            with self.lock():
                return self.look()
        except BlockingIOError:                                 # 上一轮还没完，或正在转发
            return 0

    def look(self):
        try:
            was = load(self.base/"last.json").get("alarm_since") or 0
        except (OSError, ValueError, AttributeError):
            was = 0
        for step in (self.collect, self.queue):
            try:
                step()
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as why:
                self.problems.append(f"{step.__name__} 没做完：{type(why).__name__}")
        since = self.alarm(was)
        keep(self.base/"last.json", encode({"at": int(self.now()), "problems": self.problems, "alarm_since": since or None}), replace=True)
        return 1 if self.problems else 0


def service(verb, run=subprocess.run, agents=None):
    """定时任务的装、核、停。每个都能重复跑。只动写死的这一个服务，文件里写的是别的服务名就拒绝。"""
    label, domain = f"local.{pwd.getpwuid(os.getuid()).pw_name}.@@NAMESPACE@@.usage-receipts", f"gui/{os.getuid()}"
    plist = (agents or Path.home()/"Library/LaunchAgents")/(label + ".plist")
    if plist.exists():
        try:
            same = plistlib.loads(plist.read_bytes())["Label"] == label
        except (ValueError, KeyError, TypeError, plistlib.InvalidFileException, ExpatError):
            same = False
        if not same:
            print(f"{plist.name} 里写的不是 {label}，不动", file=sys.stderr)
            return 1
    elif verb in ("start", "running"):
        return 1

    def call(*args):
        return run(["/bin/launchctl", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20)

    def process():
        """登记着的服务在跑的进程号，没在跑是 0，没登记是 None。只有 113 是没登记，别的非零是读不到。"""
        told = call("print", f"{domain}/{label}")
        if told.returncode == 113:
            return None
        if told.returncode:
            raise OSError(f"launchctl print 退出码 {told.returncode}，看不出 {label} 在不在")
        found = re.search(r"^\s*pid = (\d+)$", told.stdout, re.M)
        return int(found[1]) if found else 0

    def alive(pid):
        try:
            os.kill(pid, 0)                                     # 只问还在不在，不发信号
        except ProcessLookupError:
            return False
        return True

    now = pid = process()
    if verb == "start" and now is None:
        call("bootstrap", domain, str(plist))
    if verb == "stop" and now is not None:
        code = call("bootout", f"{domain}/{label}").returncode
        if code not in (0, 36):                                 # 36 是正在退
            print(f"launchctl bootout 退出码 {code}，没有停", file=sys.stderr)
            return 1
        until = time.monotonic() + 45
        while now is not None or pid and alive(pid):            # 登记可能先没，进程后退
            if time.monotonic() >= until:
                print(f"{label} 45 秒还没退干净", file=sys.stderr)
                return 1
            time.sleep(.25)
            now = process()
            pid = now or pid
    return 0 if (process() is not None) == (verb in ("start", "running")) else 1


def main(args):
    os.umask(0o077)
    if args == ["record"]:
        try:
            receipt = Desk().record(sys.stdin.buffer.read(2 ** 21))
        except Conflict as why:
            print(why, file=sys.stderr)
            return 3
        print(json.dumps({"run": receipt["run"], "recorded": True}))
        return 0
    if args == ["notice"]:
        print(json.dumps({"recorded": Desk().notice(sys.stdin.buffer.read(2 ** 16))}))
        return 0
    if args == ["sweep"]:
        return Desk().sweep()
    if args == ["pending"]:
        return 0 if Desk().pending() else 1
    if args == ["alert"]:
        print(json.dumps({"recorded": Desk().alert(sys.stdin.buffer.read(4096))}))
        return 0
    if args == ["forward"]:
        done, left = Desk().forward()
        print(f"送达 {done} 批，还剩 {left} 批")
        return 1 if left else 0
    if args == ["init"]:
        Desk().baseline()
        return 0
    if args == ["check"]:
        missing = [path for path in (ORCA, DOCKER[0], "/bin/launchctl") if not os.access(path, os.X_OK)]
        print("缺：" + "、".join(missing) if missing else "齐了")
        return 1 if missing else 0
    if len(args) == 2 and args[0] == "show" and RUN.fullmatch(args[1]):
        print(describe(load(Desk().record_of(args[1]))))
        return 0
    if len(args) == 2 and args[0] == "service" and args[1] in ("start", "running", "stop", "stopped"):
        return service(args[1])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

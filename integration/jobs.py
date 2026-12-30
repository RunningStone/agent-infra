"""动调度之前先看队列：有作业在跑就不动，读不到也不动。只动别的模块时，这里什么都不问。

查完到停下之间，可能刚好有作业开始。它重启后会从头跑，README 里写明了，这里不处理。
"""
import json

from . import compare
from .engine import never_ran
from .render import GENERIC, Refuse, module_of

STATES = {1: "排队", 2: "运行中", 3: "正在取消", 4: "已完成", 5: "挂起", 6: "正在传回输出", 7: "暂停"}
IN_FLIGHT = (2, 3, 6, 7)    # 排队和挂起的不受影响：队列存在数据卷里，重启后接着排
UNREAD = "读不到作业队列，只能当作有作业在跑，不动调度。上次操作没做完，就先重跑那条命令；做完了，就用 up 启动好调度再试"


def is_scheduler(name, compose):
    return module_of(compose["services"][name]) == "scheduler"


def is_submit(name):
    return name.split("-")[0] == "submit"


def in_flight(engine, containers):
    """在途作业 [(作业号, 状态)]。只有明确读到空队列才返回空的，其他任何情况都拒绝。"""
    submit = next((item for name, item in containers.items() if is_submit(name)), None)
    if not submit or not submit["State"]["Running"]:
        raise Refuse(UNREAD)

    def ask(*how):
        return engine.exec(submit["Id"], "condor_q", "-allusers", "-json", *how).strip()

    try:
        said = ask("-attributes", "ClusterId,ProcId,JobStatus")
        if not said:        # 队列为空时它什么都不输出，和没读到分不开，所以再要一次合计
            (total,) = json.loads(ask("-totals"))
            if total["MyType"] != "Summary" or type(total["Jobs"]) is not int or total["Jobs"]:
                raise ValueError
            return []
        rows, found = json.loads(said), []
        if type(rows) is not list or not rows:
            raise ValueError
        for row in rows:
            number = [row["ClusterId"], row["ProcId"], row["JobStatus"]]
            if not all(type(part) is int for part in number) or number[2] not in STATES:
                raise ValueError
            found.append((f"{number[0]}.{number[1]}", number[2]))
    except (Refuse, ValueError, KeyError, TypeError):
        raise Refuse(UNREAD)
    return [(number, STATES[state]) for number, state in found if state in IN_FLIGHT]


def mark(container):
    """哪一个容器、哪一次启动。别人又启动过它，就对不上了。"""
    return [container["Id"], container["State"]["StartedAt"]]


def unfinished(operation):
    return bool(operation) and operation["state"] in ("forward", "back")


def stopped_by_us(operation, submit):
    """Submit 没在运行，而且操作记录写明是我们停的：那时没有作业在跑，之后也不会有新的。"""
    if not operation or submit and submit["State"]["Running"]:
        return False
    if submit and mark(submit) in (operation.get("submit"), operation.get("broken")):
        return True
    # 断在换容器的半路：旧的由我们停掉了，或者本来就没有；新的还没建，或者建好了还没启动过
    before = [was for name, was in operation["restore"].items() if is_submit(name)]
    return unfinished(operation) and (not submit or never_ran(submit)) and (bool(operation.get("submit")) or before == [None])


def blocks(site, engine, operation, containers, compose, moved, disturbed, known=()):
    """moved 是操作名单，disturbed 是其中正在用、会被停掉、删掉或重建的。返回不能动调度的原因。"""
    if not any(is_scheduler(name, compose) for name in moved):
        return []
    # 调用者既可传已绑定的现场名，也可传外部 SiteSource。
    site = getattr(site, "name", site)
    if site != GENERIC:
        # 只看是哪个现场、名单里有没有调度，不看容器在不在
        lost = next((f"重建会丢掉只写在容器里的设置，其中有 {entry['loses']}。{entry['unit']} 消除之前一律拒绝"
                     for entry in known if "loses" in entry), "还没有验证过")
        return [f"{site} 这个现场这一版不许动调度：{lost}"]
    disturbed = [name for name in disturbed if name in containers and is_scheduler(name, compose)]
    if not disturbed:
        return []
    found = []
    try:
        submit = next((item for name, item in containers.items() if is_submit(name)), None)
        try:
            busy = [] if stopped_by_us(operation, submit) else in_flight(engine, containers)
        except Refuse:      # 新版起不来，记下了要停它，断在停之前：接着停。别的读不到都拒绝
            if not (submit and unfinished(operation) and operation.get("broken") == mark(submit)):
                raise
            busy = []
        if busy:
            found.append("有作业在跑，不动调度：" + "、".join(f"{number}（{state}）" for number, state in busy))
        for name in disturbed:
            method = "exec" if containers[name]["State"]["Running"] else "cp"
            written = compare.written_inside(engine, compose["services"][name], containers[name], method)
            if written:
                found.append(f"{name} 有只写在容器里的设置：{'、'.join(sorted(written))}。重建会丢掉它们，先收进配置再动调度")
    except Refuse as reason:
        found.append(str(reason))
    return found


def halt(home, engine, operation, compose, disturbed, containers):
    """调度里有要停、要重建的，就先停 Submit，别的后动。containers 是刚查过队列的那些，只停其中那一个。

    先记下要停哪个编号，再按编号停。断了再跑，看到它已经停了就接着做。
    """
    name = next((name for name in containers if is_submit(name)), None)
    if name and containers[name]["State"]["Running"] and any(is_scheduler(name, compose) for name in disturbed):
        operation["submit"] = mark(containers[name])
        if unfinished(operation) and name not in operation["touched"]:
            operation["touched"].append(name)
        home.record(operation)
        engine.stop(containers[name]["Id"])


def start(home, engine, operation, path, name):
    """启动刚建好的 Submit。起不来、连队列都读不到，就停下它，不然退不回去。只停这一个编号，被别人换过就不动。"""
    mine = engine.containers()[name]["Id"]
    try:
        engine.up(path, name)
    except Refuse:
        container = next((item for item in engine.containers().values() if item["Id"] == mine), None)
        try:
            if container:
                in_flight(engine, {name: container})
        except Refuse:
            operation["broken"] = mark(container)
            home.record(operation)
            engine.stop(mine)
        raise

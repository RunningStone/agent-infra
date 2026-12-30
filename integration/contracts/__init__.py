"""四份对外契约的可执行定义。只校验，不改任何东西。

    python3 -m integration.contracts.allocation 文件.json
    python3 -m integration.contracts.metrics    文件.prom
    python3 -m integration.contracts.alerts     文件.json
    python3 -m integration.contracts.retention  文件.json

合格退出码 0，不合格 1，并逐条说明原因。正反样例在 samples/。
"""
import json
import sys
from pathlib import Path


def read_json(text):
    """重复的键和 NaN 都不收：普通解析会悄悄丢掉前一个值。"""
    def once(pairs):
        found = {}
        for key, value in pairs:
            if key in found:
                raise ValueError(f"重复的字段 {key}")
            found[key] = value
        return found

    def no_constant(name):
        raise ValueError(f"不能用 {name}")

    return json.loads(text, object_pairs_hook=once, parse_constant=no_constant)


def whole(value):
    """非负整数。布尔值不算。"""
    return type(value) is int and value >= 0


def text(value):
    return isinstance(value, str) and bool(value.strip())


def run(name, check, parse=read_json):
    """命令行入口：读一个文件，打印问题。"""
    if len(sys.argv) != 2:
        print("要给一个文件", file=sys.stderr)
        return 2
    try:
        problems = check(parse(Path(sys.argv[1]).read_text(encoding="utf-8")))
    except (OSError, ValueError) as reason:
        problems = [f"读不了：{reason}"]
    for problem in problems:
        print(f"- {problem}")
    print(f"{name}：{'合格' if not problems else f'{len(problems)} 个问题'}")
    return 1 if problems else 0

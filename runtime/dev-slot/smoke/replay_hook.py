#!/usr/bin/python3
"""离线判定钩子如何处理命令。只读输入和被引用的脚本，逐条打印 JSON。"""
import argparse
import json
from pathlib import Path
import shlex
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "switch/agent"))
import hook


def rows(path, whole):
    with path.open(encoding="utf-8") as stream:
        if whole:
            yield 0, stream.read(), None
            return
        for index, line in enumerate(stream):
            try:
                row = json.loads(line)
            except ValueError:
                row = line.rstrip("\n")
            if isinstance(row, str):
                yield index, row, None
            elif isinstance(row, dict):
                given = row.get("tool_input", row)
                if isinstance(given, dict) and isinstance(given.get("command"), str):
                    yield index, given["command"], row.get("cwd")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="每行一条命令或一个带 command 的 JSON 对象")
    parser.add_argument("--whole", action="store_true", help="把全文视为一条多行命令")
    parser.add_argument("--cwd", type=Path, help="用本地目录替代输入记录里的 cwd")
    parser.add_argument("--run", default="/opt/devslot/devslot_run.py", help="用于识别已有前缀的运行器路径")
    args = parser.parse_args()
    prefix = "/usr/bin/python3 -IS " + shlex.quote(args.run)
    for index, command, cwd in rows(args.input, args.whole):
        changed, plan = hook.inspect(command, prefix, args.cwd or cwd, args.run)
        note = plan.note(command)
        print(json.dumps(dict(i=index, change=changed != command, kind=note["kind"] if note else None,
                              why=note["why"] if note else "没有命中可识别的测试或构建命令"), ensure_ascii=False))


if __name__ == "__main__":
    main()

"""保留清单：一个作业的产物哪些要留、哪些可以清。规则见 docs/RULEs/ARTIFACT_RETENTION_RULE.md。

这里只回答“按清单它属于哪一类”。拿不准的一律按保护处理，包括路径中间有软链、
或者文件不在这台机器上，没法知道它真正在哪。所以要在存放产物的那台机器上问。
结果不是删除许可，这份代码也不接任何删除。
"""
import os
import posixpath
import sys
import unicodedata

from . import run, text

VERSION = "retention/v1"
POLICIES = ("protect", "disposable", "on_pressure", "after_days")


def safe(path):
    """根目录以内的普通相对路径。"""
    return (text(path) and not path.startswith("/") and "\\" not in path
            and not any(ord(char) < 32 for char in path)
            and all(part not in ("", ".", "..") for part in path.split("/")))


def same(path):
    """Mac 的磁盘不分大小写，也不分两种 Unicode 写法。"""
    return unicodedata.normalize("NFC", path).casefold()


def covers(parent, path):
    return same(path) == same(parent) or same(path).startswith(same(parent) + "/")


def broken(document):
    """格式问题。有任何一条，整份都不能信。"""
    if not isinstance(document, dict):
        return ["应该是一个 JSON 对象"]
    problems = []
    if type(document.get("version")) is not int or document["version"] != 1:
        problems.append("version 应该是 1")
    problems += [f"缺 {name}" for name in ("project", "job_id", "node") if not text(document.get(name))]
    root = document.get("root")
    if not text(root) or not root.startswith("/") or root == "/" or posixpath.normpath(root) != root:
        problems.append("root 应该是一个规范的绝对路径，而且不是 /")
    items = document.get("items")
    if not isinstance(items, list):
        return problems + ["缺 items，没有逐项说明"]
    for number, item in enumerate(items, 1):
        name = f"第 {number} 项"
        if not isinstance(item, dict):
            problems.append(f"{name}不是一个 JSON 对象")
            continue
        if not safe(item.get("path")):
            problems.append(f"{name}的路径越界或不规范")
        if item.get("policy") not in POLICIES:
            problems.append(f"{name}没有写用途，或用途不认识")
        elif item["policy"] == "after_days" and (type(item.get("days")) is not int or item["days"] <= 0):
            problems.append(f"{name}要写正整数 days")
    return problems


def related(document, path):
    """包含这个路径的，和被它包含的。"""
    return [item for item in document["items"] if covers(item["path"], path) or covers(path, item["path"])]


def agree(items):
    return len({(item["policy"], item.get("days")) for item in items}) <= 1


def conflicting(document, item):
    """写了两次，或者和包含它的、它包含的说法不同。"""
    twins = [other for other in document["items"] if same(other["path"]) == same(item["path"])]
    return len(twins) > 1 or not agree(related(document, item["path"]))


def check(document):
    return broken(document) or [f"第 {number} 项和别的项重叠，说法冲突"
                                for number, item in enumerate(document["items"], 1) if conflicting(document, item)]


def really_there(document, path):
    """这个路径在这台机器上，而且从根目录到它中间没有软链。"""
    full = posixpath.join(document["root"], path)
    return os.path.lexists(full) and os.path.realpath(full) == full


def policy_of(document, path):
    """返回 (用途, 原因)。格式有问题、路径越界、没有标注、说法冲突、确认不了位置，都是 protect。"""
    if broken(document):
        return "protect", "清单格式有问题，整份按保护处理"
    if not safe(path):
        return "protect", "路径越界或不规范"
    if not any(covers(item["path"], path) for item in document["items"]):
        return "protect", "没有标注"
    items = related(document, path)
    if not agree(items) or any(conflicting(document, item) for item in items if covers(item["path"], path)):
        return "protect", "说法冲突"
    if not really_there(document, path):
        return "protect", "不在这台机器上，或者路径里有软链，确认不了真正的位置"
    if items[0]["policy"] == "after_days":
        return "after_days", f"满 {items[0]['days']} 天后"
    return items[0]["policy"], "按标注"


if __name__ == "__main__":
    sys.exit(run(VERSION, check))

"""Read-only ACL check for the sources of every selected scoring copy."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shlex
import sys


def registry(book, reruns):
    rows, opened = dict(book["tickets"]), list(book["open"])
    if len(opened) != len(set(opened)) or not set(opened) <= rows.keys():
        raise ValueError("票册的可收名单无效")
    for key, row in reruns["reruns"].items():
        replaces = row["replaces"]
        old = replaces["key"]
        if key in rows or old not in opened:
            raise ValueError(f"重跑票的原票不符：{key}")
        raw = (json.dumps(rows[old], sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)+"\n").encode()
        if sha256(raw).hexdigest() != replaces["ticket_sha256"]:
            raise ValueError(f"重跑票的原票摘要不符：{key}")
        rows[key] = {**rows[old], **row}
        opened.remove(old)
        opened.append(key)
    return rows, opened


def copy_sources(row):
    command = row["command"]
    if sha256(command.encode()).hexdigest() != row["command_sha256"]:
        raise ValueError("票内评分命令的摘要不符")
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split, lexer.commenters = True, ""
    words, sources = [], []
    for word in [*lexer, ";"]:
        if word and not set(word) - set(";&|"):
            if any(Path(token).name == "cp" for token in words):
                if words[:2] != ["cp", "-a"] or len(words) < 4 or words[-1] != "release-copy/":
                    raise ValueError("无法核定票内 cp 的确切来源")
                for value in words[2:-1]:
                    path = Path(value)
                    if not path.is_absolute() or str(path) != value or ".." in path.parts or any(c in value for c in "$`*?[]"):
                        raise ValueError("cp -a 的来源须为确切绝对路径")
                    sources.append(value)
            words.clear()
        else:
            words.append(word)
    if not sources:
        raise ValueError("评分命令没有可核对的 cp -a 来源")
    return sources


def check_sources(paths):
    """Run the GNU ACL reader without a shell, write nothing, fail closed."""
    import os
    from pathlib import Path
    import subprocess

    failures = []
    for name in sorted(set(paths)):
        try:
            path = Path(name)
            if not path.is_absolute() or path.resolve(strict=True) != path or not (path.is_dir() or path.is_file()):
                raise ValueError("来源不是物理绝对路径")
            result = subprocess.run(["/usr/bin/getfacl", "-R", "-s", "-p", "--", name],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=45,
                                    env={**os.environ, "LC_ALL": "C"})
            if result.returncode or result.stderr:
                raise ValueError("getfacl 未遍历完毕")
            if result.stdout:
                raise ValueError("有附加 ACL")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            failures.append(f"{name}: {error}")
    if failures:
        raise ValueError("ACL 核对失败\n"+"\n".join(failures))
    return len(set(paths))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    group = cli.add_mutually_exclusive_group(required=True)
    group.add_argument("--all-open", action="store_true")
    group.add_argument("--data-open", action="store_true")
    group.add_argument("--ticket", action="append")
    args = cli.parse_args()
    from integration.sites import current
    root = Path(__file__).resolve().parents[1]/"site/workflows"/current.values["EXTERNAL_SCORER_STEM"]
    try:
        rows, opened = registry(*(json.loads((root/name).read_bytes()) for name in ("tickets.json", "reruns.json")))
        sources = {key: copy_sources(rows[key]) for key in (args.ticket or opened)}
        if args.data_open:
            sources = {key: paths for key, paths in sources.items() if any(path.startswith("/data/") for path in paths)}
        if not sources:
            raise ValueError("没有要核对的评分票")
        checked = check_sources([path for paths in sources.values() for path in paths])
        print(json.dumps(dict(tickets=sorted(sources), copy_sources_checked=checked, ok=True)))
    except (OSError, ValueError, KeyError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()

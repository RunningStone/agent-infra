#!/usr/bin/python3
"""PreToolUse 钩子：在开发 slot 里，把 agent 照常写的测试和构建命令改成经过 takt 排队。

只改命令文字：在测试命令前面加上 devslot_run.py。命令仍在 agent 自己的沙箱里跑。
只在开发 slot 里生效：没有 DEVSLOT_RUN 和 DEVSLOT_SOCKET 这两个变量时什么都不做。
看不懂的命令一律不改；出任何错也不改，原命令照跑。
"""
import json
import os
import re
import shlex
import sys

TOOLS = {"pytest", "py.test", "tox", "nox", "ninja", "ctest", "jest", "vitest", "mocha", "gradle", "gradlew",
         "mvn", "mvnw", "bazel", "make", "gmake", "phpunit", "rspec"}
MODULES = {"pytest", "unittest", "tox", "nox", "build"}
VERBS = {
    "go": {"test", "build", "vet", "install"}, "cargo": {"test", "build", "check", "clippy", "nextest", "bench"},
    "npm": {"test", "t"}, "pnpm": {"test", "t"}, "yarn": {"test", "build"}, "bun": {"test"}, "dotnet": {"test", "build"},
    "swift": {"test", "build"}, "playwright": {"test"}, "zig": {"test", "build"}}
SCRIPTS = re.compile(r"(test|build|check|e2e|lint|typecheck)([:_\-.].*)?$")
WRAPPERS = {"timeout", "nice", "ionice", "stdbuf", "env", "nohup", "setsid", "xvfb-run", "npx", "bunx", "taskset", "chrt"}
RUNNERS = {"uv", "poetry", "pipenv", "hatch", "pdm", "rye"}         # 后面跟 run
KEYWORDS = {"if", "then", "elif", "else", "do", "while", "until", "!", "time", "{", "exec", "command", "builtin"}
SHELLS = {"bash", "sh", "zsh", "dash"}
PYTHON = re.compile(r"python(\d(\.\d+)?)?$")
TEST_FILE = re.compile(r"(^|.*[_\-.])(tests?|smoke)([_\-].*)?\.(sh|bash|py)$|test_.*\.(sh|py)$")
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
SKIP = re.compile(r"-.*|[A-Za-z_][A-Za-z0-9_]*=.*|\d+(\.\d+)?[smhd]?$")
ASK_ONLY = {"--version", "--help", "-h", "-V"}


class Unclear(Exception):
    """看不懂，整条不改。"""


def closing(text, at, end):
    """从 at 起找配对的收尾符号，跳过引号和里层的 $( )。返回收尾之后的位置。"""
    while at < len(text):
        char = text[at]
        if char == end:
            return at + 1
        if char == "\\":
            at += 2
        elif char == "'" and end != '"':
            at = quote(text, at)
        elif char == '"':
            at = closing(text, at + 1, '"')
        elif char == "`":
            at = closing(text, at + 1, "`")
        elif text.startswith("${", at):
            at = closing(text, at + 2, "}")
        elif text.startswith("$(", at) or (char == "(" and end == ")"):
            at = closing(text, at + (2 if char == "$" else 1), ")")
        else:
            at += 1
    raise Unclear


def quote(text, at):
    end = text.find("'", at + 1)
    if end < 0:
        raise Unclear
    return end + 1


def word_end(text, at):
    """一个词到哪里为止。"""
    while at < len(text):
        char = text[at]
        if char in " \t\n;|&<>()":
            if char in "<>" and text.startswith("(", at + 1):       # <( … )
                at = closing(text, at + 2, ")")
                continue
            if char == "(" and text[at - 1:at] == "=":              # 数组赋值
                raise Unclear
            return at
        if char == "\\":
            at += 2
        elif text.startswith("$'", at):
            at += 2
            while at < len(text) and text[at] != "'":
                at += 2 if text[at] == "\\" else 1
            at += 1
        elif char == "'":
            at = quote(text, at)
        elif char == '"':
            at = closing(text, at + 1, '"')
        elif char == "`":
            at = closing(text, at + 1, "`")
        elif text.startswith("${", at):
            at = closing(text, at + 2, "}")
        elif text.startswith("$(", at):
            at = closing(text, at + 2, ")")
        else:
            at += 1
    return at


def plain(raw):
    try:
        return "".join(shlex.split(raw, comments=False)) if raw else raw
    except ValueError:
        return raw


def commands(text):
    """拆成一条条简单命令，每条是 [(起始位置, 去掉引号的词)]。"""
    found, words, at, pending = [], [], 0, []
    redirect = re.compile(r"(\d*|&)(<<<|<<-|<<|<>|>>|>\||[<>]&|[<>])")

    def cut():
        nonlocal words
        if words:
            found.append(words)
        words = []

    while at < len(text):
        char = text[at]
        if char == "\\" and text.startswith("\\\n", at):
            at += 2
        elif char in " \t":
            at += 1
        elif char == "#":
            at = text.find("\n", at)
            at = len(text) if at < 0 else at
        elif char == "\n":
            cut()
            at += 1
            for mark, dash in pending:
                while True:
                    end = text.find("\n", at)
                    line = text[at:len(text) if end < 0 else end]
                    if end < 0 and (line.lstrip("\t") if dash else line) != mark:
                        raise Unclear
                    at = len(text) if end < 0 else end + 1
                    if (line.lstrip("\t") if dash else line) == mark:
                        break
            pending = []
        elif (match := redirect.match(text, at)) and not text.startswith("(", match.end()):
            at = match.end()
            while text[at:at + 1] in (" ", "\t"):
                at += 1
            end = word_end(text, at)
            if match[2] in ("<<", "<<-"):
                pending.append((plain(text[at:end]), match[2] == "<<-"))
            at = end
        elif char in ";|&()":
            cut()
            at += 1
        else:
            end = word_end(text, at)
            words.append((at, plain(text[at:end])))
            at = end
    if pending:
        raise Unclear
    cut()
    return found


def is_test(words):
    """这些词是不是一条测试或构建命令。"""
    if not words or ASK_ONLY & set(words[1:3]):
        return False
    name, rest = os.path.basename(words[0]), words[1:]
    if name == "devslot_run.py":
        return False
    if len(rest) > 1 and "-m" in rest[:3] and (PYTHON.match(name) or "$" in name or name == "coverage"):
        module = rest[rest.index("-m") + 1:][:1]
        return bool(module) and module[0].partition(".")[0] in MODULES
    if name in TOOLS or TEST_FILE.match(name):
        return True
    if name in VERBS:
        verbs = [word for word in rest if not word.startswith("-")]
        return bool(verbs) and (verbs[0] in VERBS[name] or (
            verbs[0] in ("run", "exec") and len(verbs) > 1 and (bool(SCRIPTS.match(verbs[1])) or is_test(verbs[1:]))))
    if name == "cmake":
        return "--build" in rest
    if name in SHELLS:
        for index, word in enumerate(rest):
            if re.fullmatch(r"-[a-z]*c", word):
                return bool(rest[index + 1:]) and bool(places(rest[index + 1]))
            if not word.startswith("-"):
                return bool(TEST_FILE.match(os.path.basename(word)))
        return False
    if PYTHON.match(name):
        script = next((word for word in rest if not word.startswith("-")), "")
        return bool(TEST_FILE.match(os.path.basename(script)))
    if name in RUNNERS and rest[:1] == ["run"]:
        rest = rest[1:]
    elif name == "coverage" and rest[:1] == ["run"]:
        script = next((word for word in rest[1:] if not word.startswith("-")), "")
        return bool(TEST_FILE.match(os.path.basename(script)))
    elif name not in WRAPPERS:
        return False
    while rest and SKIP.match(rest[0]):
        rest = rest[1:]
    return is_test(rest)


def places(text):
    """要加前缀的位置。"""
    found = []
    for words in commands(text):
        while words and (words[0][1] in KEYWORDS or ASSIGN.match(words[0][1])):
            words = words[1:]
        if words and is_test([word for _, word in words]):
            found.append(words[0][0])
    return found


def rewrite(text, prefix):
    try:
        for at in reversed(places(text)):
            text = text[:at] + prefix + " " + text[at:]
    except (Unclear, RecursionError):
        pass
    return text


def answer(event, environment):
    """返回要打印的内容，不改时返回 None。"""
    run, sock = environment.get("DEVSLOT_RUN"), environment.get("DEVSLOT_SOCKET")
    given = event.get("tool_input")
    if not (run and sock and isinstance(given, dict) and isinstance(given.get("command"), str)):
        return None
    changed = rewrite(given["command"], "/usr/bin/python3 -IS " + shlex.quote(run))
    if changed == given["command"]:
        return None
    given, result = dict(given, command=changed), {"hookEventName": "PreToolUse"}
    if "turn_id" in event:
        result["permissionDecision"] = "allow"      # Codex 只在同时给出 allow 时才采用改写
    elif not given.get("run_in_background"):
        asked = given.get("timeout") or 120000      # 毫秒。给排队留三分钟
        given["timeout"] = max(asked, min(600000, asked + 180000))
    return {"hookSpecificOutput": dict(result, updatedInput=given)}


def main():
    try:
        result = answer(json.load(sys.stdin), os.environ)
    except Exception:
        return 0
    if result:
        print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

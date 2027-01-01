#!/usr/bin/python3
"""PreToolUse：识别测试和构建命令，在原命令文字里插入试跑前缀。"""
import ast
import errno
from functools import cached_property
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import stat
import sys
import time
from dataclasses import dataclass, field

TOOLS = {"pytest", "py.test", "tox", "nox", "ninja", "ctest", "jest", "vitest", "mocha", "gradle", "gradlew",
         "mvn", "mvnw", "bazel", "make", "gmake", "phpunit", "rspec"}
MODULES = {"pytest", "unittest", "tox", "nox", "build"}
VERBS = {
    "go": {"test", "build", "vet", "install"}, "cargo": {"test", "build", "check", "clippy", "nextest", "bench"},
    "npm": {"test", "t"}, "pnpm": {"test", "t", "build"}, "yarn": {"test", "build"}, "bun": {"test"}, "dotnet": {"test", "build"},
    "swift": {"test", "build"}, "playwright": {"test"}, "zig": {"test", "build"}}
SCRIPTS = re.compile(r"(test|build|check|e2e|lint|typecheck)([:_\-.].*)?$")
RUNNERS = {"uv", "poetry", "pipenv", "hatch", "pdm", "rye"}
KEYWORDS = {"if", "then", "elif", "else", "do", "while", "until", "!", "{", "exec", "command"}
SHELLS = {"bash", "sh", "zsh", "dash"}
PYTHON = re.compile(r"python(\d(\.\d+)?)?$")
PYTHON_VAR = re.compile(r"\$(?:py(?:thon)?[0-9]*(?:_\w+)?|\{py(?:thon)?[0-9]*(?:_\w+)?\})$", re.I)
TEST_PATH = re.compile(r"(?:^|[_.-])(?:tests?|smoke)(?:[_.-]|$)")
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
ASK_ONLY = {"--version", "--help", "-h", "-V"}
SCRIPT_LIMIT = 256 * 1024
TEST_WORD = r"(?:%s)" % "|".join(map(re.escape, sorted(TOOLS | {"unittest"})))
TEST_HEAD = re.compile(r"(?:^|[\s;|&(]|`)[\"']?(?:[^\s\"']*/)?(" + TEST_WORD + r")(?=$|[\s;|&)'\"<>])")
TEST_MENTION = re.compile(r"(?<![\w.-])(" + TEST_WORD + r")(?![\w.-])")
PARAMETER = re.compile(r"\$(?:[A-Za-z_0-9@*?#$!-]|\{)")
PYTHON_SPAWN = {"os.system", *("subprocess." + name for name in ("run", "call", "check_call", "check_output", "Popen"))}
REDIRECT = re.compile(r"(\d*|&)(<<<|<<-|<<|<>|>>|>\||[<>]&|[<>])")
SEPARATORS = (";;&", "&&", "||", "|&", ";;", ";&", ";", "|", "&", "\n")

# 只列取参数的选项，尾随 = 表示只取连写值。timeout、taskset、chrt 的位置参数
# 通常在选项后另取，但 CPU 列表或优先级也接受表中相应选项连写。env -S 会展开参数。
OPTION_ARGS = {
    "time": "-f -o --format --output",
    "env": "-u -C -S -a --unset --chdir --split-string --argv0",
    "timeout": "-s -k --signal --kill-after",
    "nice": "-n --adjustment",
    "ionice": "-c -n -p -P -u --class --classdata --pid --pgid --uid",
    "taskset": "-c= --cpu-list=",
    "stdbuf": "-i -o -e --input --output --error",
    "chrt": "-b= -d= -f= -i= -o= -r= -T -P -D --sched-runtime --sched-period --sched-deadline",
    "xvfb-run": "-e -f -n -p -s -w --error-file --auth-file --server-num --xauth-protocol --server-args --wait",
    "nohup": "",
    "setsid": "",
    "npx": "-p -c --package --call --shell --script-shell --cache --registry",
    "bunx": "-p --package",
    "xargs": "-a -d -E -I -J -L -n -P -R -s -S --arg-file --delimiter --max-args --max-procs --max-chars --process-slot-var",
    "runner": "-C --directory --project --cache-dir --config-file --color --allow-insecure-host "
              "--python --group --with --with-requirements",
    "python": "-c -m -W -X --check-hash-based-pycs",
    "shell": "-c -O -o --rcfile --init-file",
    "npm": "--prefix --workspace -w --cache --userconfig --registry",
    "cargo": "--manifest-path --config -Z --color --target-dir",
}


class Unclear(Exception):
    pass


class Deadline(Exception):
    pass


@dataclass
class Word:
    at: int
    raw: str

    @cached_property
    def value(self):
        return "".join(shlex.split(self.raw.replace("\\\n", ""), comments=False))

    def literal(self):
        """文件和目录只认能从词面确定的路径。"""
        quote_char, at = "", 0
        while at < len(self.raw):
            char = self.raw[at]
            if char == quote_char:
                quote_char = ""
            elif quote_char != "'":
                if char == "\\":
                    at += 1
                elif not quote_char and char in ("'", '"'):
                    quote_char = char
                elif char in "$`" or not quote_char and char in "~*?[]{}<>()":
                    return None
            at += 1
        return self.value

    def variable(self):
        return PARAMETER.search(self.raw) and self.literal() is None


@dataclass
class Redirect:
    fd: str
    op: str
    target: Word
    body: str = None

    def merges_stderr(self):
        target = self.target.value
        return (self.fd == "&" or self.op == ">&" and (
            self.fd == "" or self.fd == "2" and (target.lstrip("0") == "1" or self.target.literal() is None)) or
            self.fd == "2" and self.op in (">", ">>", ">|") and
            (target in ("/dev/stdout", "/dev/fd/1") or re.fullmatch(r"/proc/[^/]+/fd/1", target) or
             self.target.literal() is None))


@dataclass
class Command:
    words: list = field(default_factory=list)
    redirects: list = field(default_factory=list)
    substitutions: list = field(default_factory=list)
    group: list = None
    after: str = ""
    piped: str = None

    def stdin_body(self):
        for redirect in reversed(self.redirects):
            if redirect.fd == "0" or not redirect.fd and redirect.op.startswith("<"):
                return redirect.body
        return self.piped

    def merges_stderr(self):
        return self.after == "|&" or any(redirect.merges_stderr() for redirect in self.redirects)


def quote(text, at):
    end = text.find("'", at + 1)
    if end < 0:
        raise Unclear("单引号未闭合")
    return end + 1


class Shell:
    """保留源位置，只认能安全插入普通外部命令前缀的 shell 结构。"""

    def __init__(self, text):
        self.text = text

    def word_end(self, at, substitutions, end="", array=False):
        text = self.text
        while at < len(text):
            char = text[at]
            if char == end:
                return at + 1
            if not end and char in " \t\n;|&<>()":
                if text.startswith(("<(", ">("), at) or char == "(" and array and text[at - 1:at] == "=":
                    body, at = self.commands(at + (1 if char == "(" else 2), ")")
                    if char == "(":
                        for command in body:
                            substitutions.extend(command.substitutions)
                    else:
                        substitutions.append((body, "进程替换保留原命令"))
                    continue
                return at
            if char == "\\":
                at += 2
            elif end != '"' and char == "'":
                at = quote(text, at)
            elif char == '"' and not end:
                at = self.word_end(at + 1, substitutions, '"')
            elif char == "`":
                close = at + 1
                while close < len(text) and text[close] != "`":
                    close += 2 if text[close] == "\\" else 1
                if close >= len(text):
                    raise Unclear("反引号未闭合")
                body = re.sub(r"\\([$`\\])", r"\1", text[at + 1:close])
                substitutions.append((body, "反引号替换保留原命令"))
                at = close + 1
            elif text.startswith("$(", at):
                arithmetic = text.startswith("$((", at)
                body, at = self.commands(at + 2, ")")
                if not arithmetic:
                    substitutions.append((body, ""))
            elif text.startswith("${", at):
                at = self.word_end(at + 2, substitutions, "}")
            else:
                at += 1
        if end:
            raise Unclear("引号或参数展开未闭合")
        return at

    def heredocs(self, at, pending):
        for redirect in pending:
            lines = []
            while at < len(self.text):
                end = self.text.find("\n", at)
                end = len(self.text) if end < 0 else end + 1
                line = self.text[at:end]
                if redirect.op == "<<-":
                    line = line.lstrip("\t")
                at = end
                if line.rstrip("\n") == redirect.target.value:
                    redirect.body = "".join(lines)
                    break
                lines.append(line)
            else:
                raise Unclear("heredoc 未闭合")
        return at

    def conditional_end(self, at, substitutions):
        """[[ ]] 里的 &&、||、<、> 都是表达式的一部分。"""
        expression, at = self.commands(at + 2, "]]")
        for command in expression:
            substitutions.extend(command.substitutions)
        return at

    def commands(self, at=0, end=""):
        text, found, current, pending = self.text, [], Command(), []

        def cut(separator=""):
            nonlocal current
            if current.words or current.redirects or current.group is not None:
                current.after = separator
                found.append(current)
            current = Command()

        while at < len(text):
            char = text[at]
            if end and text.startswith(end, at):
                if pending:
                    raise Unclear("heredoc 未闭合")
                cut()
                return found, at + len(end)
            if text.startswith("\\\n", at):
                at += 2
            elif char in " \t" or end == "]]" and char == "\n":
                at += 1
            elif char == "#":
                newline = text.find("\n", at)
                at = len(text) if newline < 0 else newline
            elif end != "]]" and not text.startswith("&>", at) and (
                    separator := next((op for op in SEPARATORS if text.startswith(op, at)), "")):
                if separator in (";;", ";&", ";;&"):
                    raise Unclear("case 分支保留原命令")
                cut(separator)
                at += len(separator)
                if char == "\n":
                    at = self.heredocs(at, pending)
                    pending.clear()
            elif end != "]]" and (match := REDIRECT.match(text, at)) and not text.startswith("(", match.end()):
                fd, op = match.groups()
                at = match.end()
                while text[at:at + 1] in (" ", "\t"):
                    at += 1
                # heredoc 的结束符只做去引号，不做命令展开。
                subs = [] if op in ("<<", "<<-") else current.substitutions
                stop = self.word_end(at, subs)
                if stop == at:
                    raise Unclear("重定向缺少目标")
                redirect = Redirect(fd, op, Word(at, text[at:stop]))
                current.redirects.append(redirect)
                if op in ("<<", "<<-"):
                    pending.append(redirect)
                elif op == "<<<" and (body := redirect.target.literal()) is not None:
                    redirect.body = body + "\n"
                at = stop
            elif end != "]]" and char == "(":
                arithmetic = text.startswith("((", at)
                if current.group is not None:
                    cut()
                group, at = self.commands(at + 1, ")")
                current.group = [] if arithmetic else group
            elif end != "]]" and text.startswith("[[", at) and text[at + 2:at + 3] in (" ", "\t", "\n") and all(
                    word.raw in KEYWORDS for word in current.words):
                stop = self.conditional_end(at, current.substitutions)
                current.words.append(Word(at, "[["))
                at = stop
            elif end == "]]" and char in ";|&<>()":
                at += 1
            else:
                stop = self.word_end(at, current.substitutions, array=bool(ASSIGN.match(text, at)))
                if stop == at:
                    raise Unclear("不识别的 shell 结构")
                current.words.append(Word(at, text[at:stop]))
                at = stop
        if end or pending:
            raise Unclear("子命令或 heredoc 未闭合")
        cut()
        return found, at


@dataclass
class Match:
    label: str
    why: str
    route: bool = True

    def missed(self, why):
        return Match(self.label, why, False)


@dataclass
class Plan:
    insert: list = field(default_factory=list)
    first_route: Match = None
    first_miss: Match = None

    def report(self, match):
        if match and match.route:
            self.first_route = self.first_route or match
        elif match:
            self.first_miss = self.first_miss or match

    def note(self, text):
        match = self.first_miss or self.first_route
        if match:
            return dict(op="note", v=1, kind="routed" if match.route else "missed",
                        label=match.label[:40], why=match.why[:120], command=text[:300])
        return None


def looks_like_test(text, why, pattern=TEST_HEAD):
    match = pattern.search(text)
    return Match(match[1], str(why), False) if match else None


def asks_for_information(words):
    for word in words:
        if word.value == "--":
            break
        if word.value in ASK_ONLY:
            return True
    return False


def shell_words(words):
    """剥去 shell 前缀，保留真正可执行命令的源位置。"""
    keyword = True
    while words:
        raw = words[0].raw
        if keyword and raw == "time":
            words = words[2:] if len(words) > 1 and words[1].raw == "-p" else words[1:]
        elif raw in KEYWORDS or ASSIGN.match(raw):
            if raw in ("exec", "command") or ASSIGN.match(raw):
                keyword = False
            words = words[1:]
        else:
            break
    return words


def cd_failure_end(commands, start):
    """识别 cd 失败时一定会退出当前 shell 的右侧句子。"""
    def exits(command, brace=False):
        words = command.words[1:] if brace else command.words
        return (words and words[0].raw in ("exit", "return") and command.group is None
                and command.after in ("", ";", "\n"))

    if start == len(commands):
        return None
    first = commands[start]
    if exits(first):
        return start
    if first.words and first.words[0].raw == "{":
        for index in range(start + 1, len(commands)):
            current, previous = commands[index], commands[index - 1]
            if current.words and current.words[0].raw == "}":
                first_in_braces = index == start + 1
                if (current.after in ("", ";", "\n") and exits(previous, brace=first_in_braces) and
                        (first_in_braces or commands[index - 2].after in (";", "\n"))):
                    return index
                break
            if current.group is not None or any(word.raw == "{" for word in current.words):
                break
    return None


def option(word, takes, remaining):
    """取一项选项。返回选项及它的值，同时跳过单独的值。"""
    value = word.value
    if value.startswith("--"):
        flag, eq, attached = value.partition("=")
        if eq:
            literal = shlex.quote(attached) if word.literal() is not None else attached
            return flag, Word(word.at, literal)
        return flag, remaining.pop(0) if flag in takes and remaining else None
    for index, char in enumerate(value[1:], 2):
        flag = "-" + char
        if flag in takes or flag + "=" in takes:
            if index == len(value):
                return flag, remaining.pop(0) if flag in takes and remaining else None
            attached = value[index:]
            literal = shlex.quote(attached) if word.literal() is not None else attached
            return flag, Word(word.at, literal)
    return value, None


def split_env(argument):
    # GNU env -S 支持带引号的空格、\_ 分隔符和少数 env 自己的转义。
    # 复杂的转义和变量展开留给 env，避免把不确定的词当成命令。
    if re.search(r"\\(?!_)|\$\{|(?:^|\s)#", argument) or "\\_" in argument and re.search(r"""['"]""", argument):
        raise Unclear("env -S 有动态展开或复杂转义")
    return [Word(0, shlex.quote(value)) for value in shlex.split(argument.replace("\\_", " "), comments=False)]


def wrapper(name, words, cwd):
    words = list(words)
    takes = OPTION_ARGS[name].split()
    parsed, positioned = [], False
    for _ in range(64):
        if not words or not words[0].value.startswith("-") or words[0].value == "-":
            break
        word = words.pop(0)
        if word.value == "--":
            break
        if word.value in ASK_ONLY:
            return [], cwd
        flag, argument = option(word, takes, words)
        parsed.append(flag)
        positioned |= flag + "=" in takes and argument is not None
        if flag in takes and argument is None:
            return [], cwd
        if name == "env" and flag in ("-S", "--split-string"):
            words = split_env(argument.value) + words
        elif name == "env" and flag in ("-C", "--chdir"):
            cwd = directory(cwd, argument.literal())
        elif name == "runner" and flag in ("-C", "--directory"):
            cwd = directory(cwd, argument.literal())
        elif name == "npx" and flag in ("-c", "--call"):
            return [Word(0, "sh"), Word(0, "-c"), argument], cwd
    else:
        raise Unclear("包装程序选项过多")
    if name == "env":
        if words and words[0].value == "-":
            words.pop(0)
        while words and ASSIGN.match(words[0].value):
            words.pop(0)
    elif name in ("taskset", "chrt") and any(flag == "--pid" or
                                flag.startswith("-") and not flag.startswith("--") and "p" in flag[1:]
                                for flag in parsed):
        return [], cwd
    elif name in ("timeout", "taskset", "chrt") and not positioned:
        words = words[1:]                     # 时长、CPU 列表或掩码、调度优先级
    return words, cwd


def directory(cwd, target):
    if not target or target == "-" or cwd is None and not os.path.isabs(target):
        return None
    return Path(os.path.normpath(Path(cwd or "/") / target))


def script_path(cwd, name):
    if name and (cwd is not None or os.path.isabs(name)):
        return Path(os.path.realpath(Path(cwd or "/") / name))
    return None


def read_script(path):
    """只读普通文件。防止打开前被换成 FIFO，或读取时大小增长。"""
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > SCRIPT_LIMIT:
        raise Unclear("脚本须是 256 KiB 内的普通文件")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as file:
        after = os.fstat(file.fileno())
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise Unclear("检查时脚本被替换")
        if not stat.S_ISREG(after.st_mode) or after.st_size > SCRIPT_LIMIT:
            raise Unclear("脚本须是 256 KiB 内的普通文件")
        body = file.read(SCRIPT_LIMIT + 1)
    if len(body) > SCRIPT_LIMIT:
        raise Unclear("脚本超过 256 KiB")
    return body.decode("utf-8-sig")


def python_names(nodes):
    modules = {"pytest", "unittest", "subprocess", "os", "sys"}
    names = {name: name for name in modules}
    for node in nodes:
        if isinstance(node, ast.Import):
            names.update((item.asname or item.name, item.name) for item in node.names if item.name in modules)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in modules:
            names.update((item.asname or item.name, f"{node.module}.{item.name}") for item in node.names)
    return names


def python_name(node, names):
    if isinstance(node, ast.Name):
        return names.get(node.id, "")
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{names.get(node.value.id, '')}.{node.attr}"
    return ""


def string_value(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class Inspect:
    def __init__(self, run=None):
        self.run = run
        self.active = set()
        self.disk = {}

    def script(self, mode, word, cwd, written):
        label = os.path.basename(word.value)
        literal = word.literal()
        if literal is None:
            return Match(label, "脚本路径不固定", False)
        path = script_path(cwd, literal)
        if path is None:
            return Match(label, "脚本工作目录无法确定", False) if TEST_PATH.search(label) else None
        if path in self.active or len(self.active) >= 3:
            return Match(label, "脚本递归循环或超过三层", False)
        try:
            if path in written:
                body = written[path]
                if body is None:
                    raise Unclear("同一命令改写脚本，正文无法确定")
            else:
                if path not in self.disk:
                    self.disk[path] = read_script(path)
                body = self.disk[path]
        except (OSError, UnicodeError, Unclear) as error:
            if isinstance(error, OSError) and error.errno == errno.ENOENT and not TEST_PATH.search(label):
                return None
            why = str(error) if isinstance(error, Unclear) else "读不到普通脚本"
            return Match(label, why, False)
        self.active.add(path)
        try:
            match = self.body(mode, body, cwd, written)
        finally:
            self.active.remove(path)
        if match and match.route:
            return Match(label, f"脚本中识别到 {match.label}")
        return match

    def body(self, mode, body, cwd, written):
        if len(body.encode("utf-8")) > SCRIPT_LIMIT:
            return looks_like_test(body[:SCRIPT_LIMIT], "脚本正文超过 256 KiB")
        if mode == "python":
            return self.python(body, cwd, written)
        plan = self.shell(body, cwd, written.copy())
        return plan.first_route or plan.first_miss

    def python(self, body, cwd, written):
        try:
            nodes = list(ast.walk(ast.parse(body)))
        except (SyntaxError, ValueError, RecursionError):
            return looks_like_test(body, "Python 正文无法解析")
        names, missed = python_names(nodes), None
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            name = python_name(node.func, names)
            if name in ("pytest.main", "unittest.main"):
                return Match(name.partition(".")[0], "Python 正文调用测试入口")
            if name in PYTHON_SPAWN:
                match = self.python_spawn(node, names, cwd, written, body)
                if match and match.route:
                    return match
                missed = missed or match
        return missed

    def python_spawn(self, call, names, cwd, written, body):
        kwargs = {item.arg: item.value for item in call.keywords}
        command = call.args[0] if call.args else kwargs.get("args", kwargs.get("command"))
        if "cwd" in kwargs:
            cwd = directory(cwd, string_value(kwargs["cwd"]))
        if "executable" not in kwargs:
            if (text := string_value(command)) is not None:
                plan = self.shell(text, cwd, written.copy())
                return plan.first_route or plan.first_miss
            if isinstance(command, (ast.List, ast.Tuple)):
                words = []
                for item in command.elts:
                    text = "python" if not words and python_name(item, names) == "sys.executable" else string_value(item)
                    if text is None:
                        break
                    words.append(Word(0, shlex.quote(text)))
                if match := self.classify(words, Command(), cwd, written):
                    return match
                head = os.path.basename(words[0].value) if words else ""
                if len(words) == len(command.elts) or head and not (
                        head in OPTION_ARGS or head in RUNNERS or head in VERBS or head in SHELLS or PYTHON.fullmatch(head)):
                    return None
        return looks_like_test(body, "Python 动态启动命令，保留原命令", TEST_MENTION)

    def interpreter(self, name, words, command, cwd, written, context):
        mode = "shell" if name in SHELLS else "python"
        words = list(words)
        takes = OPTION_ARGS[mode].split()
        while words and words[0].value.startswith("-") and words[0].value != "-":
            word = words.pop(0)
            value = word.value
            if value in ASK_ONLY:
                return None
            if value == "--":
                break
            if mode == "shell" and re.fullmatch(r"-[a-zA-Z]*c[abefhkmnptuvxBCHP]+", word.raw):
                # 例如 bash -ce '…'，c 后面仍是连写的 shell 标志。
                flag, argument = "-c", words.pop(0) if words else None
            else:
                flag, argument = option(word, takes, words)
            if flag == "-m":
                label = argument.value.partition(".")[0] if argument else ""
                if label == "coverage" and argument.value == label and words and words[0].value == "run":
                    return self.interpreter(name, words[1:], command, cwd, written, context)
                if label in MODULES and not asks_for_information(words):
                    return Match(label, "Python 测试或构建模块")
                return None
            if flag == "-c":
                match = self.body(mode, argument.value, cwd, written) if argument else None
                if not match and argument and argument.variable():
                    return looks_like_test(context, "解释器正文来自变量，保留原命令", TEST_MENTION)
                return match
        if not words or words[0].value == "-":
            body = command.stdin_body()
            return self.body(mode, body, cwd, written) if body is not None else None
        if mode == "python" and (words[0].value == self.run or os.path.basename(words[0].value) == "devslot_run.py"):
            return None
        if asks_for_information(words[1:]):
            return None
        return self.script(mode, words[0], cwd, written)

    def classify(self, words, command, cwd, written, context="", nesting=0):
        for _ in range(32):
            if not words:
                return None
            executable = words[0].value
            name = os.path.basename(executable)
            rest = words[1:]
            head = [word.value for word in rest[:2]]
            if name == "devslot_run.py" or self.run and executable == self.run:
                return None
            if name in OPTION_ARGS and name not in ("runner", "python", "shell") and name not in VERBS:
                words, cwd = wrapper(name, rest, cwd)
                continue
            if name in RUNNERS:
                rest, cwd = wrapper("runner", rest, cwd)
                if rest and rest[0].value == "run":
                    words, cwd = wrapper("runner", rest[1:], cwd)
                    continue
                return (Match(name, "构建子命令") if name == "uv" and rest and rest[0].value == "build"
                        and not asks_for_information(rest[1:]) else None)
            if name == "coverage" and head[:1] == ["run"]:
                words = [Word(0, "python"), *rest[1:]]
                continue
            if name in SHELLS or PYTHON.fullmatch(name) or PYTHON_VAR.fullmatch(name) and words[0].variable():
                return self.interpreter(name, rest, command, cwd, written, context)
            if asks_for_information(rest):
                return None
            if name in TOOLS or name == "cmake" and any(word.value == "--build" for word in rest):
                return Match(name, "测试或构建程序")
            if name in VERBS:
                if name == "cargo" and rest and re.fullmatch(r"\+[\w.-]+", rest[0].value):
                    rest = rest[1:]
                if name in OPTION_ARGS:
                    rest, cwd = wrapper(name, rest, cwd)
                verbs = [word for word in rest if not word.value.startswith("-")]
                if verbs and (verbs[0].value in VERBS[name] or
                              name == "yarn" and SCRIPTS.fullmatch(verbs[0].value) or
                              len(verbs) > 1 and verbs[0].value == "run" and SCRIPTS.fullmatch(verbs[1].value)):
                    return Match(name, "测试或构建子命令")
                if len(verbs) > 1 and verbs[0].value in ("run", "exec"):
                    words = verbs[1:]
                    continue
            if "/" in executable and name.endswith((".sh", ".bash", ".py")):
                return self.script("python" if name.endswith(".py") else "shell", words[0], cwd, written)
            if name in ("source", ".") and rest:
                match = self.script("shell", rest[0], cwd, written)
                return match.missed("source 或点命令需要保留当前 shell") if match else None
            if name == "eval" and rest:
                body = " ".join(word.value for word in rest)
                if any(word.variable() for word in rest):
                    match = looks_like_test(context or body, "eval 参数含测试名", TEST_MENTION)
                else:
                    plan = self.shell(body, cwd, written.copy(), context) if nesting < 1 else Plan()
                    match = plan.first_route or plan.first_miss
                return match.missed("eval 动态解析，保留原命令") if match else None
            if name == "find" and nesting < 1:
                for index, word in enumerate(rest):
                    if word.value in ("-exec", "-execdir", "-ok", "-okdir"):
                        match = self.classify(rest[index + 1:], command, cwd, written, context, nesting + 1)
                        if match:
                            return match.missed("find 的执行动作保留原命令")
            if words[0].variable():
                return looks_like_test(context, "命令名来自变量，保留原命令", TEST_MENTION)
            return None
        raise Unclear("包装程序嵌套过深")

    @staticmethod
    def remember(command, words, cwd, written):
        """只有按原样复制的 heredoc 能作为被写脚本的正文。"""
        name = os.path.basename(words[0].value) if words else ""
        body = command.stdin_body()
        copy = name == "tee" or name == "cat" and all(word.value in ("--", "-", "-u") for word in words[1:])
        output = next((redir for redir in reversed(command.redirects)
                       if redir.op.startswith(">") and redir.fd in ("", "1", "&")), None)
        for redir in command.redirects:
            if redir.op in (">", ">|", ">>", "<>"):
                if path := script_path(cwd, redir.target.literal()):
                    written[path] = body if redir is output and redir.op != ">>" and copy else None
        if name == "tee":
            append, options = False, True
            for word in words[1:]:
                value = word.value
                if options and value == "--":
                    options = False
                elif options and value.startswith("-") and value != "-":
                    append |= value == "--append" or not value.startswith("--") and "a" in value[1:]
                elif path := script_path(cwd, word.literal()):
                    written[path] = None if append else body
        return body if copy and output is None and command.after == "|" else None

    def shell(self, text, cwd, written=None, context=None):
        try:
            block, _ = Shell(text).commands()
            return self.block(block, cwd, {} if written is None else written, text if context is None else context)
        except (Unclear, RecursionError, ValueError) as error:
            plan = Plan()
            plan.report(looks_like_test(text, str(error) or "shell 解析失败"))
            return plan

    def block(self, block, cwd, written, context, skip=""):
        plan, piped, checked_cd = Plan(), None, {}
        for index, command in enumerate(block):
            command.piped = piped
            words = shell_words(command.words)
            if words and (words[0].raw in ("case", "function") or
                          command.group == [] and re.fullmatch(r"[\w.-]+", words[0].raw)):
                raise Unclear("case 或函数声明保留原命令")
            if command.group is None:
                match = self.classify(words, command, cwd, written, context)
                if match and match.route and not skip:
                    plan.insert.append(words[0].at)
                plan.report(match.missed(skip) if match and match.route and skip else match)
            merged = bool(skip) or command.merges_stderr()
            for body, reason in command.substitutions:
                reason = reason or ("命令替换会把标准错误并入输出" if merged or
                                    isinstance(body, list) and self.merges(body) else "")
                if isinstance(body, str):
                    inner = self.shell(body, cwd, written.copy())
                    plan.report(inner.first_miss or (inner.first_route and inner.first_route.missed(reason)))
                else:
                    inner = self.block(body, cwd, written.copy(), context, reason)
                    plan.report(inner.first_miss)
                    plan.report(inner.first_route)
                    plan.insert.extend(inner.insert)
            if command.group:
                inner = self.block(command.group, cwd, written.copy(), context, skip)
                plan.report(inner.first_route)
                plan.report(inner.first_miss)
                plan.insert.extend(inner.insert)
            piped = self.remember(command, words, cwd, written)
            if words and words[0].value == "cd" and command.after not in ("|", "|&", "&"):
                args = [word for word in words[1:] if word.value not in ("--", "-P", "-L")]
                target = directory(cwd, args[0].literal()) if len(args) == 1 else None
                if command.after == "||" and (end := cd_failure_end(block, index + 1)) is not None:
                    checked_cd[end] = target
                else:
                    cwd = None if command.after == "||" else target
            if index in checked_cd:
                cwd = checked_cd.pop(index)
        return plan

    @staticmethod
    def merges(block):
        return any(command.merges_stderr() or command.group and Inspect.merges(command.group) for command in block)


def inspect(text, prefix, cwd=None, run=None):
    plan = Inspect(run).shell(text, Path(cwd or os.getcwd()))
    if not plan.insert:
        return text, plan
    parts, start = [], 0
    for at in sorted(set(plan.insert)):
        parts.extend((text[start:at], prefix, " "))
        start = at
    return "".join([*parts, text[start:]]), plan


def rewrite(text, prefix, cwd=None):
    return inspect(text, prefix, cwd)[0]


def send_note(path, note, deadline=None):
    end = min(time.monotonic() + 1, deadline) if deadline is not None else time.monotonic() + 1
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(max(end - time.monotonic(), 0))
            sock.connect(path)
            sock.settimeout(max(end - time.monotonic(), 0))
            sock.sendall(json.dumps(note).encode() + b"\n")
            sock.settimeout(max(end - time.monotonic(), 0))
            sock.recv(4096)
    except (OSError, ValueError):
        pass


def answer(event, environment, deadline=None):
    """两种 CLI 都把 systemMessage 作为面向用户的提示。"""
    run, sock = environment.get("DEVSLOT_RUN"), environment.get("DEVSLOT_SOCKET")
    given = event.get("tool_input")
    if not (run and sock and isinstance(given, dict) and isinstance(given.get("command"), str)):
        return None
    original = given["command"]
    if deadline is not None:
        signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic() - 0.25))
    try:
        changed, plan = inspect(original, "/usr/bin/python3 -IS " + shlex.quote(run), event.get("cwd"), run)
    except Deadline:
        changed, plan = original, Plan()
        plan.report(looks_like_test(original[:SCRIPT_LIMIT], "钩子检查超时"))
    finally:
        if deadline is not None:
            signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))
    result = {}
    if plan.first_miss:
        result["systemMessage"] = f"devslot: {plan.first_miss.why[:120]}：{original[:300]}"
    if changed != original:
        updated, decision = dict(given, command=changed), {"hookEventName": "PreToolUse"}
        if "turn_id" in event:
            decision["permissionDecision"] = "allow"   # Codex 用 allow 采纳 updatedInput
        elif not given.get("run_in_background"):
            asked = given.get("timeout") or 120000
            updated["timeout"] = max(asked, min(600000, asked + 180000))
        result["hookSpecificOutput"] = dict(decision, updatedInput=updated)
    if note := plan.note(original):
        send_note(sock, note, deadline - 0.1 if deadline is not None else None)
    return result or None


def expired(_number, _frame):
    raise Deadline


def main():
    signal.signal(signal.SIGALRM, expired)
    deadline = time.monotonic() + 1.85
    signal.setitimer(signal.ITIMER_REAL, 1.85)
    try:
        if result := answer(json.load(sys.stdin), os.environ, deadline):
            print(json.dumps(result))
    except Exception:
        pass
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())

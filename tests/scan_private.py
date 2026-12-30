"""找出不该进仓库的内容：密钥、私有地址、个人账号和现场编号。

    python3 tests/scan_private.py              扫仓库里会提交的文件
    python3 tests/scan_private.py 目录或文件…    扫生成的文件和验收日志
    python3 tests/scan_private.py --history    扫全部可达文件、提交和附注标签
    python3 tests/scan_private.py --no-exceptions --extra-terms-file 文件

公开前对当前树和 --history 分别使用 --no-exceptions，并从仓库外提供 UTF-8
词表（也可用 SCAN_PRIVATE_EXTRA_TERMS_FILE）。每行一个字面量或 re: 正则，
忽略大小写、空行和以 # 开头的注释。通用 CI 账号无法推导个人姓名或网名。

只报位置、类别和内容的摘要，不打印命中的内容。
"""
import argparse
import getpass
import hashlib
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXCEPTIONS = Path(__file__).with_name("known_exceptions.txt")

PATTERNS = {
    "私钥或证书": r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)",
    "令牌": r"(?i:bearer)\s+[A-Za-z0-9._~+/-]{16,}"
            r"|(?i:authorization['\"]?\s*[:=]\s*['\"]?basic)\s+[A-Za-z0-9+/]{4,}={0,2}"
            r"|\b(?:sk-|gh[pousr]_|github_pat_|glpat-|tskey-|xox[abpre]-|AKIA)[A-Za-z0-9_-]{12,}"
            r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "口令": r"""(?x)
        (?i:password|passwd|secret|token|api[_-]?key)["']?\s*[:=]\s*
        (?!["']?(?:\$\$?\(|\$\{|@@\w+@@|\$\w+(?=["'\s,;]|$)))  # 变量、命令和模板引用
        (?:
            "(?:\\.|[^"\\]){8,}" | '(?:\\.|[^'\\]){8,}'
          | (?![/<{(\[]) (?![\w.]+[\[(])  # 跳过路径、函数调用和下标表达式
            (?=[^\s"',;]{12}|[^\s"',;]*[!@#$%^&*]) [^\s"',;]{8,}
          | (?!/) (?![\w.]+[\[(]) [a-zA-Z0-9_+./~-]{12,}  # 保留已有长赋值规则及其摘要
        )
      | \b[a-zA-Z][\w+.-]*://[^\s/@:"']+:[^\s/"']+@[^\s/@:"']+(?=[:/"'\s]|$)
    """,
    "IP 地址": r"(?<![\d.])(?:\d{1,3}\\*\.){3}\d{1,3}(?!\d|\.\d)"
               r"|(?i:\bf[cd][a-f0-9]{2}:[a-f0-9:]+)",
    "个人目录": r"/Users/[A-Za-z0-9._-]+|/home/(?!submituser\b|agent\b)[A-Za-z0-9._-]+"
               r"""|(?:(?:~|\$HOME|\$\{HOME\})/|Path\.home\(\)\s*/\s*["'])"""
               r"(?i:Documents|Desktop|Downloads|Projects?|Developer|Development|Developing|"
               r"Work(?:spaces?)?|Code|Repos?|src)"
               r"""(?:/[^\s"'<>;|]*|(?=["']\s*/))""",
    "邮箱": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}",
    "UUID": r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    "长编号": r"(?<!sha256:)(?<![0-9a-f])[0-9a-f]{32,}(?![0-9a-f])",
    "协作编号": r"\b(?:msg|ctx|task)_[0-9a-f]{10,}\b",
}
COMPILED = {kind: re.compile(pattern) for kind, pattern in PATTERNS.items()}
PUBLIC_MAIL = re.compile(r"@(?:example\.(?:com|net|org)|compute\.internal|users\.noreply\.github\.com)$")
# 写文档专用的假地址
EXAMPLE_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
COMMON_LOGINS = {"root", "admin", "user", "runner", "agent", "ubuntu", "build",
                 "builder", "nobody", "test", "guest", "developer"}
SENSITIVE_SUFFIXES = (".sqlite", ".sqlite3", ".db", ".key", ".pem", ".p12", ".pfx",
                      ".crt", ".der", ".jks", ".kdbx", ".bundle", ".tar", ".tar.gz",
                      ".tgz", ".tar.xz", ".tar.bz2", ".zip", ".7z")


def is_private_ip(text):
    try:
        address = ipaddress.ip_address(text.replace("\\", ""))
    except ValueError:
        return False
    if address.version == 6:
        return address.packed[0] in (0xfc, 0xfd)  # ULA 的高 7 位固定
    public = address.is_global or address.is_loopback or address.is_unspecified
    return not public and not any(address in net for net in EXAMPLE_NETS)


def local_logins():
    """getuser 可能只返回通用 CI 账号，或在容器里找不到用户。"""
    for key in ("LOGNAME", "USER", "LNAME", "USERNAME", "SUDO_USER"):
        yield os.environ.get(key, "")
    try:
        yield getpass.getuser()
    except (ImportError, KeyError, OSError):
        pass
    try:
        home = Path.home()
    except RuntimeError:
        return
    if home.parent in (Path("/Users"), Path("/home")):
        yield home.name


def account_pattern(login=None):
    names = set()
    for candidate in local_logins() if login is None else [login]:
        name = re.sub(r"[. _-]", "", candidate).lower()
        if len(name) >= 4 and name not in COMMON_LOGINS:
            names.add(name)
    # 连写时也查主机名前缀。分词位置未知，带分隔符的写法只查完整单词。
    patterns = []
    for name in sorted(names, key=len, reverse=True):
        spaced = r"[. _-]?".join(map(re.escape, name))
        patterns.extend((re.escape(name), rf"(?<![a-z0-9]){spaced}(?![a-z0-9])"))
    return re.compile("|".join(patterns), re.IGNORECASE) if patterns else None


def load_extra_terms(path):
    patterns = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        term = line.strip()
        if not term or term.startswith("#"):
            continue
        expr = term[3:].strip() if term.startswith("re:") else re.escape(term)
        try:
            if not expr:
                raise ValueError
            patterns.append(re.compile(expr, re.IGNORECASE))
        except (re.error, ValueError, OverflowError):
            raise ValueError(f"外部词表第 {number} 行正则无效") from None
    return patterns


def scan_text(text, account=None, extra_terms=()):
    """返回 [(行号, 类别, 命中内容)]。"""
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        for kind, pattern in COMPILED.items():
            for match in pattern.finditer(line):
                value = match.group(0)
                if kind == "IP 地址" and not is_private_ip(value):
                    continue
                if kind == "邮箱" and PUBLIC_MAIL.search(value):
                    continue
                if kind == "长编号" and len(set(value)) <= 2:
                    continue  # 样例里的假摘要，例如 64 个 1
                hits.append((number, kind, value))
        if account:
            hits += [(number, "个人账号", m.group(0)) for m in account.finditer(line)]
        for pattern in extra_terms:
            hits += [(number, "外部敏感词", m.group(0)) for m in pattern.finditer(line) if m.group(0)]
    return hits


def fingerprint(value):
    raw = value.encode() if isinstance(value, str) else value
    return hashlib.sha256(raw).hexdigest()[:16]


def load_exceptions(path=EXCEPTIONS):
    path = Path(path)
    if not path.is_file():
        return set()
    rows = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            name, kind, digest = line.split("\t")[:3]
            rows.add((name, kind, digest))
    return rows


def decode(raw):
    # 二进制文件只算摘要，避免同名文件更换内容后沿用旧例外。
    return raw if b"\0" in raw[:4096] else raw.decode("utf-8", "replace")


def read(path):
    return decode(path.read_bytes())


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True).stdout


def repo_files():
    if not (ROOT / ".git").exists():
        yield from tree_files([ROOT])
        return
    for name in git("ls-files", "-co", "--exclude-standard", "-z").decode().split("\0"):
        if name and (ROOT / name).is_file():
            yield name, read(ROOT / name)


def metadata(raw):
    # 保留原行号，跳过 tree、parent、object 等结构字段里的 Git 哈希。
    headers, _, message = raw.partition(b"\n\n")
    keep = (b"author ", b"committer ", b"tagger ", b"tag ")
    lines = [line if line.startswith(keep) else b"" for line in headers.split(b"\n")]
    return (b"\n".join(lines) + b"\n\n" + message).decode("utf-8", "replace")


def history_blobs(include_metadata=True):
    objects = git("rev-list", "--objects", "--all")
    # 逐个请求并按长度读取，正文可以有换行或 NUL，无需把历史正文全部装入内存。
    cmd = ["git", "-C", str(ROOT), "cat-file", "--batch"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as batch:
        for line in objects.splitlines():
            oid, _, name = line.partition(b" ")
            batch.stdin.write(oid + b"\n")
            batch.stdin.flush()
            header = batch.stdout.readline().split()
            if len(header) != 3 or header[0] != oid:
                raise RuntimeError("Git 历史对象读取失败")
            kind, size = header[1], int(header[2])
            raw = batch.stdout.read(size)
            if len(raw) != size or batch.stdout.read(1) != b"\n":
                raise RuntimeError("Git 历史对象不完整")
            label = f"{kind.decode()}:{oid[:12].decode()}"
            if kind == b"blob":
                yield os.fsdecode(name) or label, decode(raw)
            elif include_metadata and kind in (b"commit", b"tag"):
                yield label, metadata(raw)
    if batch.returncode:
        raise subprocess.CalledProcessError(batch.returncode, cmd)


def tree_files(targets):
    for target in map(Path, targets):
        for path in sorted(target.rglob("*")) if target.is_dir() else [target]:
            if path.is_file():
                yield str(path), read(path)


def apply_exceptions(found, exceptions):
    return [(name, number, kind, digest) for name, number, kind, digest in found
            if (name, kind, digest) not in exceptions]


def scan(files, exceptions=(), account=None, extra_terms=(), content_hashes=()):
    found = []
    for name, text in files:
        if text is None or isinstance(text, bytes):
            if name.lower().endswith(SENSITIVE_SUFFIXES):
                found.append((name, 0, "敏感二进制文件", fingerprint(name if text is None else text)))
            continue
        for number, kind, value in scan_text(text, account, extra_terms):
            # 渲染清单和封签中会出现同目录文件的裸 SHA-256。只认重新计算验证过的值。
            if kind == "长编号" and value in content_hashes:
                continue
            found.append((name, number, kind, fingerprint(value)))
    return apply_exceptions(found, exceptions) if exceptions else found


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    parser.add_argument("--extra-terms-file", default=os.environ.get("SCAN_PRIVATE_EXTRA_TERMS_FILE"),
                        help="外部敏感词表，命令行优先于环境变量")
    parser.add_argument("--no-exceptions", action="store_true", help="公开门禁，忽略已知例外")
    parser.add_argument("--history", action="store_true", help="扫描所有可达 Git 对象")
    parser.add_argument("--no-metadata", action="store_true", help="历史模式下只扫描文件内容")
    parser.add_argument("targets", nargs="*", help="指定文件或目录，始终忽略例外")
    args = parser.parse_args(argv)
    if args.history and args.targets:
        parser.error("--history 不能与文件或目录同时使用")
    if args.no_metadata and not args.history:
        parser.error("--no-metadata 只能与 --history 一起使用")
    if any(not Path(target).exists() for target in args.targets):
        parser.error("指定的扫描路径不存在")

    terms = ()
    if args.extra_terms_file is not None:
        try:
            terms = load_extra_terms(args.extra_terms_file)
        except (OSError, UnicodeError):
            parser.error("无法读取 UTF-8 外部敏感词表")
        except ValueError as error:
            parser.error(str(error))
    exceptions = () if args.no_exceptions or args.targets else load_exceptions()
    if args.history:
        files = history_blobs(not args.no_metadata)
    else:
        files = repo_files()
    found = []
    if args.targets:
        for target in map(Path, args.targets):
            hashes = {hashlib.sha256(path.read_bytes()).hexdigest() for path in target.rglob("*")
                      if path.is_file() and not path.is_symlink()} if target.is_dir() else set()
            found.extend(scan(tree_files([target]), account=account_pattern(), extra_terms=terms, content_hashes=hashes))
    else:
        found = scan(files, account=account_pattern(), extra_terms=terms)
    if exceptions:
        total = len(found)
        found = apply_exceptions(found, exceptions)
        if total > len(found):
            print(f"已按例外忽略 {total - len(found)} 处，公开前请用 --no-exceptions 复查", file=sys.stderr)
    for name, number, kind, digest in found:
        print(f"{name}:{number}\t{kind}\t{digest}")
    print(f"命中 {len(found)} 处", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

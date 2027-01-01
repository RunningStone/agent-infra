"""双机站点程序：从仓库生成整套要装的文件，和线上逐字节核对。两条命令都不改线上。"""
import argparse
import hashlib
import inspect
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path, PurePosixPath

from integration import sites
from integration.render import PLACEHOLDER, ROOT, Refuse, SiteSource, fill, read_env

FOLDER = str(sites.default_site(ROOT).relative_to(ROOT) / "resident")
FIELDS = {"from", "files", "to", "host", "mode", "dir_mode", "inside", "install", "check"}
HOMES = sites.current.homes
PUBLIC = re.compile(r"@@sha256:([0-9a-f]{64})@@")    # 不是私有值的摘要，照抄进文件时去掉这层记号
SCORE_RERUNS_KEY = sites.current.values.get("SCORE_RERUNS_KEY", "SCORE_RERUNS_SHA")
DEFAULT_SCORE_RERUNS = sites.current.values.get("DEFAULT_SCORE_RERUNS", "")


def survey(files, folders):
    """看一台机器上这些文件的权限和摘要、这些目录里有什么。也会整段发到远端执行，只用标准库。"""
    import hashlib, os, stat
    seen, listed = {}, {}
    for path in files:
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                seen[path] = {"kind": "不是普通文件"}
                continue
            with open(path, "rb") as stream:
                digest = hashlib.sha256(stream.read()).hexdigest()
            seen[path] = {"mode": "%04o" % stat.S_IMODE(info.st_mode), "sha256": "sha256:" + digest}
        except (FileNotFoundError, NotADirectoryError):
            seen[path] = None
        except OSError as error:
            seen[path] = {"error": error.strerror}
    for path in folders:
        try:
            listed[path] = sorted(os.listdir(path))
        except (FileNotFoundError, NotADirectoryError):
            listed[path] = None
        except OSError as error:
            listed[path] = {"error": error.strerror}
    return {"files": seen, "folders": listed}


def ask(host, program, values, **given):
    """在那台机器上执行这一个函数。它整段发过去，所以只能用标准库。"""
    if host == getattr(values, "local", "mac"):
        return program(**given)
    if host != "colima":
        key = getattr(values, "ssh_keys", {}).get(host, host.upper().replace("-", "_") + "_SSH")
        login = values.get(key, "")
        if not login or login.startswith("-") or any(c.isspace() for c in login):
            raise Refuse(f"没有有效的 {key}")
        reach = ["ssh", "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-o", "ConnectTimeout=10", login]
    else:
        reach = ["colima", "ssh", "--"]
    text = inspect.getsource(program) + "\nimport json, sys\nprint(json.dumps(%s(**json.load(sys.stdin))))\n" % program.__name__
    command = ["python3", "-I", "-c", text]
    done = subprocess.run(reach + ([shlex.join(command)] if host != "colima" else command),
                          input=json.dumps(given), capture_output=True, text=True, timeout=120)
    if done.returncode:
        raise OSError(done.stderr.strip().splitlines()[-1] if done.stderr.strip() else f"{reach[0]} 失败")
    return json.loads(done.stdout)


def look(host, files, folders, values):
    return ask(host, survey, values, files=files, folders=folders)


def loaded_seat_unit(unit):
    """Read the seat's settings from the remote user manager."""
    import os, subprocess
    runtime = f"/run/user/{os.getuid()}"
    env = {**os.environ, "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"}
    keys = "LoadState,FragmentPath,NeedDaemonReload,CPUAffinity,CPUAffinityFromNUMA"
    done = subprocess.run(["/usr/bin/systemctl", "--user", "show", unit, "--all", "--property=" + keys],
                          env=env, capture_output=True, text=True, timeout=10)
    if done.returncode:
        raise OSError(done.stderr.strip() or "systemctl show 失败")
    return dict(line.split("=", 1) for line in done.stdout.splitlines())


def git(*words):
    return subprocess.run(["git", "-C", str(ROOT), *words], capture_output=True, text=True)


def private_values(path, settings=None):
    if not path.is_file():
        raise Refuse(f"没有这份私有文件：{path}")
    if path.is_symlink() or path.stat().st_mode & 0o777 != 0o600:
        raise Refuse(f"私有文件别人也能读。先执行：chmod 600 '{path}'")
    values = read_env(path)
    if settings is None:
        settings = sites.current.values
    key = settings.get("SCORE_RERUNS_KEY", "SCORE_RERUNS_SHA")
    if settings.get("DEFAULT_SCORE_RERUNS"):
        values[key] = values.get(key) or settings["DEFAULT_SCORE_RERUNS"]
    empty = sorted(key for key, value in values.items() if not value)
    if empty:
        raise Refuse("私有文件里这几个是空的：" + "、".join(empty))
    return values


def digest(content):
    return "sha256:" + hashlib.sha256(content).hexdigest()


class Values(dict):
    """SSH 路由信息不作为可插值的模板变量。"""


def site_values(site, private):
    values = Values(sites.variables(site))
    secrets = private_values(private, values) if private else {}
    repeated = sorted(values.keys() & secrets.keys())
    if repeated:
        raise Refuse("site-vars.env 和私有文件重复：" + "、".join(repeated))
    values.update(secrets)
    for key, value in list(values.items()):
        if key.startswith("POOL_") and not key.endswith("_REGEX"):
            values.setdefault(key + "_REGEX", re.escape(value))
    return values


def tracked(root):
    result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, text=True)
    if result.returncode:
        raise Refuse(f"无法核对 Git 跟踪文件：{root}")
    return {root / name for name in result.stdout.split("\0") if name}


class Plan:
    """这个提交要装的全部文件：哪一处、什么路径、装到哪、权限、内容。"""

    def __init__(self, private, moves, site_dir=None, *, offline=True):
        self.source = SiteSource.from_path(sites.site_path(site_dir, ROOT))
        self.metadata = self.source.verify(offline=offline, engine_root=ROOT)
        self.site_dir = self.source.path
        self.manifest = json.loads((self.site_dir / "resident/manifest.json").read_text(encoding="utf-8"))
        self.values, self.moves = site_values(self.site_dir, private), moves
        self.homes = sites.node_homes(self.manifest, self.values)
        self.values.local = self.manifest.get("local_node", next(iter(self.homes)))
        self.values.ssh_keys = {node: key.removesuffix("_HOME") + "_SSH" for node, key in self.homes.items()}
        if self.values.local not in self.homes:
            raise Refuse("local_node 未在 node_homes 中登记")
        if "remote_ssh_key" in self.manifest:
            remote = self.manifest.get("remote_node", next((n for n in self.homes if n != self.values.local), None))
            if remote not in self.homes or remote == self.values.local:
                raise Refuse("remote_ssh_key 缺少对应远端节点")
            self.values.ssh_keys[remote] = self.manifest["remote_ssh_key"]
        self.entries = {name: self.place(name, entry) for name, entry in self.manifest["places"].items()}
        unknown = sorted(set(moves) - set(self.entries))
        if unknown:
            raise Refuse("清单里没有这一处：" + "、".join(unknown))
        self.original = {name: self.folder(place["to"], place["host"], name) for name, place in self.entries.items()}
        self.target = {name: self.folder(moves[name], self.entries[name]["host"], name) if name in moves else folder
                       for name, folder in self.original.items()}
        for name, folder in self.target.items():
            self.values["PLACE_" + name.upper().replace("-", "_")] = folder
        self.contents, self.busy, self.sources = {}, set(), {}
        self.ops_root = self.source.source_root
        self.tracked = {} if offline and not (ROOT / ".git").exists() else {ROOT: tracked(ROOT)}
        if self.ops_root != ROOT and (self.ops_root / ".git").exists():
            self.tracked[self.ops_root] = tracked(self.ops_root)
        for name, place in self.entries.items():
            for path, source in self.listed(name, place):
                self.add(f"{name}/{self.fill(path, path)}", source)
        for source, uses in self.manifest.get("shared", {}).items():
            name = source if source.startswith("@") else "@site/resident/shared/" + source
            path = self.resolve(name)
            if not source.startswith("@") and not path.exists():
                path = self.resolve("@engine/runtime/resident/shared/" + source)
            for use in uses:
                self.add(self.fill(use, use), path)
        self.baseline = {self.fill(key, key): value for key, value in self.manifest.get("baseline", {}).items()}
        filled = {key.split("/", 1)[0] for key in [*self.sources, *self.baseline]}
        if set(self.entries) - filled:
            raise Refuse("清单登记了，但仓库里一个文件也没有：" + "、".join(sorted(set(self.entries) - filled)))
        rows = [self.row(key) for key in sorted(self.sources)]
        gone = [self.row(key) for key in sorted(set(self.baseline) - set(self.sources))]
        # 对外只给要装的；install 是 false 的只在核对时看
        self.places = {name: entry for name, entry in self.entries.items() if entry.get("install", True)}
        self.rows = [row for row in rows if row["place"] in self.places]
        self.removed = [row for row in gone if row["place"] in self.places]
        self.looked = [row for row in rows + gone
                       if row["place"] not in self.places and self.entries[row["place"]].get("check", True)]
        taken = [(row["host"], row["target"]) for row in self.rows]
        for repeated in sorted({one for one in taken if taken.count(one) > 1}):
            raise Refuse(f"有两份文件要装到同一个位置：{repeated[1]}")

    def place(self, name, entry):
        if isinstance(entry, str):
            entry = {"to": entry, "host": self.manifest.get("hosts", {}).get(name, self.values.local)}
        if "from" not in entry and "files" not in entry:
            entry = {**entry, "from": f"@site/resident/{name}"}
        if ({"from", "files"} <= set(entry) or entry.get("host") not in self.homes or "to" not in entry or set(entry) - FIELDS
                or entry.get("inside", "colima") != "colima" or entry.get("check", True) not in (True, False)
                or (entry.get("install", True) and not entry.get("check", True))):
            raise Refuse(f"清单里 {name} 这一处写得不对：要有 to、host（见 node_homes），from 和 files 只能写一个，不能有别的字段")
        return entry

    def site(self, name):
        """到哪里去看这一处：本机、远端，或本机的 Colima 虚拟机里。"""
        return self.entries[name].get("inside", self.entries[name]["host"])

    def fill(self, text, name):
        return fill(text, self.values, name)

    def folder(self, text, host, name):
        if text.startswith("~/"):
            text = f"@@{self.homes[host]}@@{text[1:]}"
        folder = self.fill(text, name)
        if not folder.startswith("/") or os.path.normpath(folder) != folder:
            raise Refuse(f"{name} 的目标目录要写成完整路径：{folder}")
        return folder

    def resolve(self, source):
        return self.source.resolve(source, ROOT)

    def listed(self, name, place):
        if "files" in place:
            return [(path, self.resolve(source)) for path, source in place["files"].items()]
        base = self.resolve(place["from"])
        return [(str(path.relative_to(base)), path) for path in sorted(base.rglob("*"))
                if path.is_file() and path.name not in (".gitkeep", ".DS_Store") and "__pycache__" not in path.parts]

    def add(self, key, source):
        if key in self.sources:
            raise Refuse(f"{key} 有两个来源")
        place, _, name = key.partition("/")
        if (not name or PurePosixPath(name).is_absolute() or str(PurePosixPath(name)) != name
                or ".." in PurePosixPath(key).parts or place not in self.entries or place in ("", ".")):
            raise Refuse(f"清单里没有这一处：{key}")
        root = self.ops_root if source.is_relative_to(self.ops_root) else ROOT
        if source.resolve() != source or not source.is_relative_to(root):
            raise Refuse(f"{key} 的来源路径无效")
        if root in self.tracked and source not in self.tracked[root]:
            raise Refuse(f"{key} 的来源没有提交进仓库，也可能被 .gitignore 挡住了：{source.relative_to(root)}")
        self.sources[key] = source

    def mode(self, key):
        """先看清单里现役的记录，越具体的越先；再看这一处写的；都没有就按仓库文件。"""
        modes = {self.fill(one, one): mode for one, mode in self.manifest.get("modes", {}).items()}
        for one in (key, *map(str, PurePosixPath(key).parents)):
            if one in modes:
                return modes[one]
        place = self.entries[key.split("/", 1)[0]]
        if "mode" in place or key not in self.sources:
            return place.get("mode")
        return "0755" if os.access(self.sources[key], os.X_OK) else "0644"

    def row(self, key):
        place, path = key.split("/", 1)
        row = {"place": place, "path": path, "host": self.entries[place]["host"],
               "target": f"{self.target[place]}/{path}", "mode": self.mode(key),
               "dir_mode": self.entries[place].get("dir_mode")}
        if key in self.sources:
            row["sha256"] = digest(self.content(key))
        return {**row, "baseline": self.baseline.get(key)}

    def content(self, key):
        """填好私有值的内容。pins 里的名字不是私有值，是另一份要装的文件的摘要，现算。"""
        if key in self.contents:
            return self.contents[key]
        if key in self.busy:
            raise Refuse(f"{key} 的摘要绕回了自己")
        if key not in self.sources:
            raise Refuse(f"清单的 pins 指到了没有的文件：{key}")
        self.busy.add(key)
        source = self.sources[key]
        name = str(source.relative_to(self.ops_root if source.is_relative_to(self.ops_root) else ROOT))
        raw = source.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.contents[key] = raw
            return raw
        values = dict(self.values)
        if source.is_relative_to(ROOT / "runtime"):
            text = sites.runtime_source(text, values)
        for used in PLACEHOLDER.findall(text):
            if used in self.manifest.get("pins", {}):
                pinned = self.manifest["pins"][used]
                values[used] = digest(self.content(self.fill(pinned, pinned)))[len("sha256:"):]
        text = PUBLIC.sub(r"\1", fill(text, values, name))
        if not source.is_relative_to(ROOT / "integration") and "@@" in text:
            raise Refuse(f"{name} 替换后还剩 @@，名字只能用大写字母、数字和下划线")
        self.contents[key] = text.encode("utf-8")
        return self.contents[key]


def version():
    changed = git("status", "--porcelain").stdout.strip()
    if changed:
        raise Refuse("工作区有没提交的改动，先提交再来：\n" + changed)
    tag = git("describe", "--exact-match", "--tags", "HEAD")
    return git("rev-parse", "HEAD").stdout.strip(), tag.stdout.strip() or None


def render(plan, out, commit, tag):
    if out.exists():
        raise Refuse(f"这个目录已经有了，换一个新的：{out}")
    os.umask(0o077)
    out.mkdir(parents=True)
    for row in plan.rows:
        path = out / row["place"] / row["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(plan.content(f"{row['place']}/{row['path']}"))
        path.chmod(int(row["mode"], 8))
    listing = {"schema": "agent-infra.resident/1", "commit": commit, "tag": tag, "files": plan.rows,
               "removed": [row for row in plan.removed if row["place"] not in plan.moves]}
    listing.update(plan.metadata)
    (out / "INSTALL.json").write_text(json.dumps(listing, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"生成了 {len(plan.rows)} 个文件，在 {out}；提交 {commit}，标签 {tag or '没有'}。只核不装的 {len(plan.looked)} 个没有生成")


def check(plan, against, sites):
    """返回 {不同、缺少、多出、将新增、读不到: [说明]} 和核过的个数。"""
    found = {name: [] for name in ("不同", "缺少", "多出", "将新增", "读不到")}
    folders = plan.original if against == "baseline" else plan.target
    same = 0
    for host in sites:
        rows = {f"{folders[row['place']]}/{row['path']}": row for row in plan.rows + plan.removed + plan.looked
                if plan.site(row["place"]) == host and (against == "baseline" or "sha256" in row or row["place"] not in plan.moves)}
        kept = {os.path.dirname(path) for path, row in rows.items() if row["baseline"]}
        fresh = [plan.target[name] for name in plan.moves
                 if against == "baseline" and plan.site(name) == host]
        if not rows and not fresh:
            continue
        try:
            seen = look(host, sorted(rows), sorted(kept | {os.path.dirname(path) for path in fresh}), plan.values)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            found["读不到"].append(f"{host}：{error}")
            continue
        for path in fresh:
            names = seen["folders"][os.path.dirname(path)]
            if isinstance(names, dict):
                found["读不到"].append(f"{host} {path}：{names['error']}")
            elif names and os.path.basename(path) in names:
                found["多出"].append(f"{host} {path}：新目录装之前不该存在")
        for path, row in rows.items():
            live, line = seen["files"][path], f"{host} {path}"
            wanted = row["baseline"] if against == "baseline" else row.get("sha256")
            if live and "error" in live:
                found["读不到"].append(f"{line}：{live['error']}")
            elif wanted is None:
                if live:
                    found["多出"].append(f"{line}：" + ("要新增的文件，线上已经有同名的" if "sha256" in row else "应该已经去掉"))
                elif "sha256" in row:
                    found["将新增"].append(line)
            elif live is None:
                found["缺少"].append(line)
            elif live.get("sha256") != wanted:
                found["不同"].append(f"{line}：内容不同，线上 {live.get('sha256', live.get('kind'))}，应为 {wanted}")
            elif against == "release" and live["mode"] != row["mode"]:
                found["不同"].append(f"{line}：内容相同，权限线上 {live['mode']}，应为 {row['mode']}")
            else:
                same += 1
        for folder in sorted(kept):
            names = seen["folders"][folder]
            if isinstance(names, dict):
                found["读不到"].append(f"{host} {folder}：{names['error']}")
                continue
            for name in names or ():
                path = f"{folder}/{name}"
                if path not in rows and not any(one.startswith(path + "/") for one in rows) and not ignored(plan, folders, path):
                    found["多出"].append(f"{host} {path}")
    return found, same


def check_seat_unit(plan, row, found):
    host, path = row["host"], row["target"]
    try:
        loaded = ask(host, loaded_seat_unit, plan.values, unit=row["path"])
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        found["读不到"].append(f"{host} {path}：{error}")
        return
    expected = {"LoadState": "loaded", "FragmentPath": path, "NeedDaemonReload": "no",
                "CPUAffinity": "", "CPUAffinityFromNUMA": "no"}
    for key, value in expected.items():
        if key not in loaded:
            found["读不到"].append(f"{host} {path}：systemd 没有返回 {key}")
        elif loaded[key] != value:
            found["不同"].append(f"{host} {path}：systemd 读到 {key}={loaded[key]}，应为 {value}")


def ignored(plan, folders, path):
    """运行时自己写出来的东西，清单 ignore 里登记过的不算多出。"""
    for pattern in plan.manifest.get("ignore", []):
        place, rest = pattern.split("/", 1)
        if PurePosixPath(path).match(f"{folders[place]}/{rest}"):
            return True
    return False


def move(text):
    name, equals, folder = text.partition("=")
    if not name or not equals or not folder:
        raise argparse.ArgumentTypeError("要写成 名称=目录")
    return name, folder


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m integration.resident", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("render", "生成整套要装的文件，外加 INSTALL.json"), ("check", "和线上逐字节核对，只读")):
        one = commands.add_parser(name, help=text)
        one.add_argument("--private", type=Path, required=True, help="仓库外的私有文件，0600")
        one.add_argument("--place", type=move, action="append", default=[], help="换某一处的目标目录：renewal=<目录>")
    sites.arguments(parser, commands.choices.values())
    commands.choices["render"].add_argument("--out", type=Path, required=True, help="还不存在的新目录")
    commands.choices["check"].add_argument("--against", choices=("baseline", "release"), required=True,
                                           help="baseline：还是不是收编时那一版；release：是不是这个提交生成的")
    commands.choices["check"].add_argument("--host", default="all")
    commands.choices["check"].add_argument("--json", action="store_true")
    commands.choices["check"].add_argument("--seat-unit", action="store_true", help="另核远端用户级 systemd 已读入席位单元且没有 CPUAffinity")
    options = parser.parse_args(argv)
    try:
        commit, tag = (None, None) if options.command == "render" and not (ROOT / ".git").exists() else version()
        plan = Plan(options.private, dict(options.place), options.site_dir, offline=options.command == "render")
        if options.command == "render":
            render(plan, options.out, commit, tag)
            return 0
        if options.host != "all" and options.host not in plan.homes:
            raise Refuse("未知节点：" + options.host)
        hosts = list(plan.homes) if options.host == "all" else [options.host]
        if plan.values.local in hosts:
            hosts.append("colima")
        if options.seat_unit:
            if options.against != "release" or not tag:
                raise Refuse("--seat-unit 需要在发布标签上使用 --against release")
            key = sites.seat_unit(plan.manifest)
            seat = next((row for row in plan.rows if row["place"] + "/" + row["path"] == key), None)
            if not seat or seat["host"] == plan.values.local or seat["host"] not in hosts:
                raise Refuse("--seat-unit 需要核对清单中席位单元所在的远端节点")
        found, same = check(plan, options.against, hosts)
        if options.seat_unit:
            check_seat_unit(plan, seat, found)
    except (Refuse, OSError, KeyError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2
    status = 2 if found["读不到"] else int(any(found[name] for name in ("不同", "缺少", "多出")))
    if options.json:
        print(json.dumps({"commit": commit, "tag": tag, "against": options.against, "same": same, **found},
                         ensure_ascii=False, indent=1))
    else:
        for name, lines in found.items():
            for line in lines:
                print(f"{name}：{line}")
        print(f"{same} 个相同，" + "，".join(f"{name} {len(lines)}" for name, lines in found.items()))
        if options.seat_unit and status == 0:
            print(f"{seat['host']} {seat['path']} 与 {tag} 一致，NeedDaemonReload=no，systemd 未设置 CPUAffinity")
    return status


if __name__ == "__main__":
    sys.exit(main())

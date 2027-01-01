"""站点选择和双节点程序共用的非机密配置。"""
import argparse
import json
import os
import re
from pathlib import Path

from .render import ROOT, Refuse, SiteSource, fill, read_env

# macOS 登录用户的 LaunchAgent 也能使用 Homebrew 安装的命令。
TOOL_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


def default_site(root=ROOT):
    # 旧版双机包含 resident 清单，拆分后只提供合成示例。
    config = root / "config"
    example = config / "dual-host-example"
    return next((p.parent.parent for p in sorted(config.glob("mac-*/resident/manifest.json"))), example)


def site_path(site_dir=None, root=ROOT):
    selected = site_dir or os.environ.get("AGENT_INFRA_SITE_DIR")
    return Path(selected).expanduser().resolve() if selected else default_site(root)


def arguments(parser, children=()):
    parser.add_argument("--site-dir", type=Path, help="站点目录，默认读取 AGENT_INFRA_SITE_DIR")
    for child in children:
        child.add_argument("--site-dir", type=Path, default=argparse.SUPPRESS)


def contract_arguments():
    """解析契约校验器的站点相对路径，再交给原有的单文件入口。"""
    import sys
    parser = argparse.ArgumentParser()
    arguments(parser)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    path = site_path(args.site_dir)
    if args.site_dir:
        os.environ["AGENT_INFRA_SITE_DIR"] = str(path)
    if not args.file.is_absolute() and not args.file.exists():
        args.file = path / args.file
    sys.argv[1:] = [str(args.file)]


def variables(path):
    file = path / "site-vars.env"
    return read_env(file) if file.is_file() else {}


def read_document(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def runtime_source(text, values):
    """Render shared identifiers before expanding placeholders, including names in embedded scripts."""
    node = values.get("RUNTIME_NODE_ID", "nodeb")
    if not re.fullmatch("[a-z][a-z0-9]*", node):
        raise Refuse("RUNTIME_NODE_ID 必须是小写字母开头的字母数字标识符")

    # Preserve the numeric literals in signed scripts while keeping templates valid Python.
    def epoch(match):
        key = match[1]
        if not re.fullmatch(r"0|[1-9][0-9]*", values.get(key, "")):
            raise Refuse(f"{key} 必须是非负整秒")
        return values[key]

    text = re.sub(r'int\("@@([A-Z0-9_]+_EPOCH)@@"\)', epoch, text)
    for key in ("MAC_OPERATOR_UID", "REMOTE_OPERATOR_UID", "REMOTE_OPERATOR_GID"):
        marker = "@@" + key + "@@"
        if marker not in text:
            continue
        number = values.get(key, "")
        if not re.fullmatch(r"[1-9][0-9]{0,9}", number) or int(number) >= 2**32 - 1:
            raise Refuse(f"{key} 必须是非 root 的数字编号")
        text = text.replace(f'int("{marker}")', number).replace(marker, number)
    # A site's archived templates and current private file can still use a legacy key.
    alias = values.get("SHORT_POLICY_CONFIG_SHA_KEY", "SHORT_POLICY_CONFIG_SHA")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", alias):
        raise Refuse("SHORT_POLICY_CONFIG_SHA_KEY 需要有效的私有变量名")
    text = text.replace("@@SHORT_POLICY_CONFIG_SHA@@", "@@" + alias + "@@")
    solver = values.get("RUNTIME_SOLVER_KEY", "SHORT_SOLVER")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", solver):
        raise Refuse("RUNTIME_SOLVER_KEY 需要有效的常量名")
    return (text.replace("nodeb", node).replace("NODEB", node.upper())
            .replace("SHORT_SOLVER", solver)
            .replace("BatchSolver", values.get("RUNTIME_SOLVER_NAME", "BatchSolver"))
            .replace("batchsolver", values.get("RUNTIME_SOLVER", "batchsolver")))


def seat_unit(manifest):
    """示例站点合并存放两个单元，外部站点也可以单独登记席位单元。"""
    place = manifest.get("seat_unit_place")
    if not place:
        return None
    if not isinstance(place, str) or place not in manifest["places"]:
        raise Refuse("seat_unit_place 未在 places 中登记")
    return place + "/lf-dev-seat.service"


def node_homes(manifest, values):
    homes = manifest.get("node_homes")
    if homes is None:
        hosts = list(manifest.get("hosts", {}).values())
        hosts += [key[:-4].lower() for key in values if key.endswith("_SSH")]
        hosts += [entry.get("host") for entry in manifest.get("places", {}).values() if isinstance(entry, dict)]
        peer = next((name for name in hosts if name and name != "mac"), "remote")
        homes = {"mac": "MAC_HOME", peer: peer.upper().replace("-", "_") + "_HOME"}
    if (not isinstance(homes, dict) or not homes or not all(
            re.fullmatch(r"[a-zA-Z0-9][\w.-]*", node) and isinstance(key, str) and re.fullmatch(r"[A-Z][A-Z0-9_]*", key)
            for node, key in homes.items())):
        raise Refuse("node_homes 必须写成节点名到家目录变量名的映射")
    return homes


class Profile:
    def __init__(self, path):
        self.path = path
        self.manifest = read_document(path / "resident/manifest.json")
        self.data = read_document(path / "cutover-site.json")
        self.values = read_env(path / "site.env") if (path / "site.env").is_file() else {}
        self.values.update(variables(path))
        self.homes = node_homes(self.manifest, self.values)
        self.local = self.manifest.get("local_node", next(iter(self.homes)))
        self.remote = self.manifest.get("remote_node", next((h for h in self.homes if h != self.local), "remote"))
        self.ssh_key = self.manifest.get("remote_ssh_key", self.homes.get(self.remote, "REMOTE_HOME").removesuffix("_HOME") + "_SSH")
        places = self.manifest.get("places", {})
        root = places.get(self.remote)
        if isinstance(root, dict):
            root = root.get("to")
        default = root[2:] if root and root.startswith("~/") else ".agent-infra/resident"
        if "RESIDENT_DOTDIR" in self.values and "GENERATION" in self.values:
            default = self.values["RESIDENT_DOTDIR"] + "/" + self.values["GENERATION"]
        relative = self.manifest.get("resident_rel_root", self.values.get("RESIDENT_REL_ROOT", default))
        self.relative = fill(relative, self.values, "resident_rel_root")
        if not Path(self.relative).parts or Path(self.relative).is_absolute() or ".." in Path(self.relative).parts:
            raise Refuse("resident_rel_root 必须是家目录下的相对路径")
        self.generation = self.values.get("GENERATION", Path(self.relative).name)
        namespace = Path(self.relative).parts[0].lstrip(".").removesuffix("-production")
        self.namespace = self.values.get("NAMESPACE", self.values.get("SERVICE_NAMESPACE", namespace))
        metric = "ci_" + self.remote + "_" if re.fullmatch(r"[a-z][0-9]{3}", self.remote) else "ci_remote_"
        self.metric = self.values.get("REMOTE_METRIC_PREFIX", metric)
        self.tool_path = self.values.get("TOOL_PATH", TOOL_PATH)
        gate = f"/run/{self.namespace}-admission/gate.conf"
        self.gate = os.environ.get("AGENT_INFRA_GATE_MOUNT") or self.values.get("GATE_MOUNT", gate)
        self.hosts = (self.local, self.remote)
        self.protected = (self.data.get("runner_unit", "runner.service"), *self.data.get("protected_services", []))
        self.runtime = ROOT / "runtime" if (ROOT / "runtime").is_dir() else default_site()

    def command_path(self, word):
        """允许步骤表引用双仓文件，旧版配置的可执行程序也随 runtime 移动。"""
        if word.startswith("@site/"):
            return str(self.path / word[6:])
        if word.startswith("@engine/"):
            return str(ROOT / word[8:])
        prefix = f"config/{self.path.name}/"
        if word.startswith(prefix) and self.runtime != self.path:
            name = word[len(prefix):]
            return str(self.program(name, name))
        return word

    @property
    def placement(self):
        return self.data.get("placement", "dev-slot/site/remote_place.py")

    def place_source(self, values=None):
        return self.text(self.placement, f"dev-slot/site/{self.remote}_place.py", values)

    def program(self, name, legacy=None):
        if Path(name).is_absolute() or ".." in Path(name).parts:
            raise Refuse(f"程序路径无效：{name}")
        path = self.runtime / name
        if legacy and not path.exists():
            old = self.runtime / legacy
            return old if old.is_file() else self.path / legacy
        return path

    def text(self, name, legacy=None, values=None):
        path = self.program(name, legacy)
        return fill(runtime_source(path.read_text(encoding="utf-8"), self.values), {**self.values, **(values or {})}, path.name)

    @property
    def root(self):
        return Path(os.environ.get("AGENT_INFRA_RESIDENT_ROOT", Path.home() / self.relative)).expanduser()


current = Profile(site_path())


def select(site_dir=None):
    """CLI 每次只处理一个站点，绝对路径也传给子程序。"""
    global current
    path = site_path(site_dir)
    if site_dir:
        os.environ["AGENT_INFRA_SITE_DIR"] = str(path)
    if path != current.path:
        current = Profile(path)
    if os.environ.get("AGENT_INFRA_SITE_DIR"):
        SiteSource.from_path(path).verify()
    return current

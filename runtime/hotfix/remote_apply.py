#!/usr/bin/python3 -IBS
"""热修安装，远端执行节点这一半。由控制节点上的 `integration.hotfix` 送过来并叫起，不单独用：控制节点要先停住收单，两边的先后也由它管。

    remote_apply.py [选项] check               只看：文件对、没有作业
    remote_apply.py [选项] apply               核、备份、换。只停站点服务和开发位看门服务，执行容器不重启。断过的接着做，装好了的再跑一次也没事
    remote_apply.py [选项] back                放回备份。没装过的，核一遍就算退好
    remote_apply.py [选项] receipts            装好以后，照 receipts.json 给旧短票逐张补归还回执。补不上的只列出来
    remote_apply.py [选项] start VERB NUMBER   在自己的单元里跑上面四个之一，登录断了也照样做完
    remote_apply.py [选项] ask NUMBER          它做完没有，说了什么

站点路径优先从命令行选项（--config / --resident-root / --backup-root / --switch / --namespace / --host / --node-label / --place-script）
或同目录 remote-site.json / table.json["site"] 读取。末行说清做好没有，退出 0 才是。目录由 `integration.hotfix prepare` 生成，不手改。
"""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
SCRIPT = Path(__file__).resolve()
sys.path.insert(0, str(HERE))
import hotfix_files as files

SITE_UNIT, WATCH_UNIT = "lf-site.service", "devslot-watch.service"
SWITCHES = "开发位开关"      # the name integration/hotfix.py gives them
WATCHED = "watch-was-on"    # beside the backup
OPTION_KEYS = {
    "--config": "config_file",
    "--resident-root": "resident_root",
    "--backup-root": "backup_root",
    "--switch": "switch_script",
    "--namespace": "namespace",
    "--host": "expected_host",
    "--node-label": "node_label",
    "--place-script": "place_script",
    "--short-runs-rel": "short_runs_rel",
}


def table():
    return files.load(HERE)


def parse_cli(argv):
    opts, forwarded, words = {}, [], []
    idx = 1
    while idx < len(argv):
        arg = argv[idx]
        if arg in OPTION_KEYS:
            if idx + 1 >= len(argv):
                raise SystemExit(__doc__)
            opts[OPTION_KEYS[arg]] = argv[idx + 1]
            forwarded += [arg, argv[idx + 1]]
            idx += 2
        elif "=" in arg and arg.split("=", 1)[0] in OPTION_KEYS:
            flag, val = arg.split("=", 1)
            opts[OPTION_KEYS[flag]] = val
            forwarded.append(arg)
            idx += 1
        elif arg.startswith("-"):
            raise SystemExit(__doc__)
        else:
            words.append(arg)
            idx += 1
    return opts, forwarded, words


def discover_resident_root(home, doc):
    for row in doc.get("rows") or ():
        target = Path(row["target"])
        parts = target.parts
        for i in range(len(parts) - 2):
            if (parts[i + 1], parts[i + 2]) == ("lf-site", "code"):
                return Path(*parts[:i + 1])
    for candidate in sorted(home.glob(".*/*/lf-site/code")):
        if candidate.is_dir():
            return candidate.parents[1]
    dotdir = doc.get("resident_dotdir", ".agent-infra-resident")
    generation = doc.get("generation", "resident-v1")
    return home / dotdir / generation


def discover_switch_script(home, doc):
    for row in doc.get("rows") or ():
        if str(row.get("name", "")).startswith("dev-slot-switch/"):
            rel = str(row["name"]).split("/", 1)[1]
            target = str(row["target"])
            if target.endswith("/" + rel):
                return Path(target[: -len(rel)] + "devslot.py")
        if Path(row["target"]).name == "devslot.py":
            return Path(row["target"])
    for candidate in sorted(home.glob("*/devslot/switch/devslot.py")):
        if candidate.is_file():
            return candidate
    return home / "devslot/switch/devslot.py"


def infer_namespace(resident_root):
    dot = resident_root.parent.name.lstrip(".")
    for suffix in ("-production", "-resident"):
        if dot.endswith(suffix) and dot[: -len(suffix)]:
            return dot[: -len(suffix)]
    return dot or "agent-infra"


class RemoteSite:
    """远端热修现场路径与命名配置，彻底消除硬编码目录与服务前缀。"""

    def __init__(self, cli_opts=None):
        self.home = Path.home()
        self.doc = table()
        cfg = {}
        if isinstance(self.doc.get("site"), dict):
            cfg.update(self.doc["site"])
        default_cfg = HERE / "remote-site.json"
        if default_cfg.is_file():
            cfg.update(json.loads(default_cfg.read_bytes()))
        cli_opts = cli_opts or {}
        if cli_opts.get("config_file"):
            cfg.update(json.loads(Path(cli_opts["config_file"]).read_bytes()))
        cfg.update({k: v for k, v in cli_opts.items() if k != "config_file" and v})

        self.expected_host = cfg.get("expected_host") or self.doc.get("expected_host")
        self.host = self.expected_host or self.doc.get("host") or "remote"
        self.node_label = cfg.get("node_label") or self.doc.get("node_label") or str(self.host).upper()

        if cfg.get("resident_root"):
            self.root = Path(cfg["resident_root"]).expanduser()
        elif cfg.get("resident_dotdir") and cfg.get("generation"):
            self.root = self.home / cfg["resident_dotdir"] / cfg["generation"]
        else:
            self.root = discover_resident_root(self.home, {**self.doc, **cfg})

        self.backup_parent = (
            Path(cfg["backup_root"]).expanduser()
            if cfg.get("backup_root")
            else self.root.parent
        )
        self.namespace = cfg.get("namespace") or infer_namespace(self.root)
        self.code = self.root / "lf-site/code"
        self.authority = self.root / "lf-site/authority"

        if cfg.get("place_script"):
            place_arg = Path(cfg["place_script"]).expanduser()
            self.place = place_arg if place_arg.is_absolute() else (self.code / place_arg)
        else:
            candidates = [self.code / "site_place.py", *sorted(self.code.glob("*_place.py"))]
            self.place = next((p for p in candidates if p.is_file()), self.code / f"{self.host}_place.py")

        self.written = (self.code / "lf_site_pin.py", self.authority / "order.json")
        self.pin = self.code / "lf_eval_pin.py"
        self.switch = (
            Path(cfg["switch_script"]).expanduser()
            if cfg.get("switch_script")
            else discover_switch_script(self.home, self.doc)
        )
        short_rel = cfg.get("short_runs_rel") or f"{self.host}-eval/runs"
        self.short_runs = self.root / short_rel
        self.stop_markers = tuple(cfg.get("stop_markers") or (f"{self.host}/STOP", "transport/STOP"))
        self.eval_unit_glob = cfg.get("eval_unit_glob") or f"{self.namespace}-eval-*"
        self.hotfix_unit_prefix = cfg.get("hotfix_unit_prefix") or f"{self.namespace}-hotfix-"

    def store(self):
        return self.backup_parent / ("backup-" + self.doc["to"])


def tool(site_cfg, verb, *args):
    done = subprocess.run(
        ["/usr/bin/python3", "-IBS", str(site_cfg.place), verb, *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300,
    )
    print(done.stdout.decode(errors="replace").strip()[-600:], flush=True)
    files.need(done.returncode == 0, f"{site_cfg.place.name} {verb} 退出 {done.returncode}")


def has(service):
    return service in table()["services"]


def ctl(*words, program="/usr/bin/systemctl", capture=False):
    """systemctl --user, with verbs only that do not reload the manager."""
    done = subprocess.run(
        [os.environ.get("PLACE_FAKE_CTL", program), "--user", *words],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=90,
        env={**os.environ, "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}"},
    )
    return done.stdout.decode() if capture else done.returncode


def unsigned():
    """Every ticket of 16 GiB was given back, and none can still begin: it was signed without the word of the other line that the new programs ask for."""
    done = subprocess.run(
        ["/usr/bin/python3", "-IBS", str(HERE / "given_back.py"), "check", "--before"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60,
    )
    files.need(done.returncode == 0, "有 16 GiB 票没归还或还能起跑，或者没查成，先不装：\n" + done.stdout.decode(errors="replace").strip()[-1500:])


def free(site_cfg, place):
    """No job in any slot, no open gate, no development seat. The installed program looks, it changes nothing."""
    place["slots"](place["bound"]())
    files.need(not place["open_seats"](), "还有开着的开发位")
    stuck = files.unclear(site_cfg.short_runs) if site_cfg.short_runs.is_dir() else []
    if stuck:                                                        # one that has its receipt was looked at by a person
        done = subprocess.run(["/usr/bin/python3", "-IBS", str(HERE / "given_back.py"), "list"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60)
        files.need(done.returncode == 0, "查不了归还回执")
        lacking = {row["run"] for row in json.loads(done.stdout)}
        stuck = [run for run in stuck if run in lacking]
    files.need(not stuck, files.STUCK + "\n  ".join(stuck))
    files.need(not any(os.path.lexists(site_cfg.root / name) for name in site_cfg.stop_markers), "立着停止标记")
    files.need(ctl("is-active", "--quiet", "devslot-slot.service") != 0, "有一个手工开的开发位还开着")
    left = ctl("list-units", "--plain", "--no-legend", "--no-pager", "--state=active,activating,deactivating", site_cfg.eval_unit_glob, capture=True).split("\n")
    files.need(not any(left), "上一个作业还没退净：" + "、".join(line.split()[0] for line in left if line))


def swap(site_cfg, change):
    """Change files while nothing can start: the two locks of the node entrances are held, and what has the files open is stopped."""
    if not table()["services"]:
        change()
        return
    place = runpy.run_path(str(site_cfg.place))
    with place["still"]():
        free(site_cfg, place)
        change()


def stop(site_cfg):
    """After the backup, so that a run that is cut off from here on can go back."""
    store_dir = site_cfg.store()
    if has(SWITCHES) and ctl("is-active", "--quiet", WATCH_UNIT) == 0:
        (store_dir / WATCHED).touch(mode=0o600)
        files.need(ctl("stop", WATCH_UNIT) == 0, "看门服务停不下来")
        files.steps("看门服务", "已停")
    if has("site"):
        tool(site_cfg, "unsite")
        files.steps("站点服务", "已停")


def together(site_cfg):
    """What seals itself has to agree with its own list again, and so do the node programs that keep off a development seat."""
    if has(SWITCHES):
        wrong = runpy.run_path(str(site_cfg.switch))["wrong_files"](site_cfg.switch.parent)
        files.need(not wrong, "开发位的程序和它自己的清单对不上：" + "、".join(wrong))
    if site_cfg.pin.exists():
        late = runpy.run_path(str(site_cfg.pin))["differing"](site_cfg.host, site_cfg.root)
        files.need(not late, "这些常驻程序和站点服务不是同一版：" + "、".join(late))
        files.steps("常驻程序", f"{site_cfg.node_label} 上的名单全对")


def watch_again(site_cfg):
    watched_mark = site_cfg.store() / WATCHED
    if os.path.lexists(watched_mark):
        done = subprocess.run(
            ["/usr/bin/python3", "-IBS", str(site_cfg.switch), "watcher", "on"],
            stdin=subprocess.DEVNULL, timeout=60,
            env={**os.environ, "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}"},
        )
        files.need(done.returncode == 0, "看门服务没有起来")
        files.steps("看门服务", "已照原样打开")
        watched_mark.unlink()


def look(site_cfg, again=False):
    count = files.check(HERE, either=again)
    files.steps("文件", f"上次做到一半，{count} 个都是旧版或新版" if again else f"{count} 个都和 {table()['from']} 一致，新文件摘要对")
    unsigned()
    files.steps("大内存票", "都归还了，也没有还能起跑的")
    if table()["services"]:
        free(site_cfg, runpy.run_path(str(site_cfg.place)))
        files.steps("作业", "三个槽都空，闸门都关，没有开发位")


def apply(site_cfg):
    store_dir = site_cfg.store()
    again, done = files.begun(HERE, store_dir), store_dir / files.DONE
    policy = files.job_policy_changed(table(), mac=False)
    if again and os.path.lexists(done):
        files.check(HERE, installed=True)
        if policy:
            files.job_policy(site_cfg.root, "policy-check")
        together(site_cfg)
        if has("site"):
            tool(site_cfg, "site-verify")
        files.steps("文件", "早就装好了，核过一遍")
        return
    look(site_cfg, again)

    def change():
        unsigned()                                                   # again, now that nothing more can be let in
        if not again:
            if policy:
                files.job_policy(site_cfg.root, "policy-check")
            files.backup(HERE, store_dir, site_cfg.written if has("site") else ())
            files.steps("备份", str(store_dir))
        stop(site_cfg)
        files.place(HERE, store_dir)
        if policy:
            files.job_policy(site_cfg.root, "policy-check")
        files.steps("换文件", "已换，读回一致")
    swap(site_cfg, change)
    together(site_cfg)
    if has("site"):
        args = ("--allow-seat-reload",) if files.changes_seat_unit(table()["rows"]) else ()
        tool(site_cfg, "site", *args)                               # writes the two sealed papers from what is installed now, then starts it
        tool(site_cfg, "site-verify")
        files.steps("站点服务", "登记已重写，已拉起，核对过")
    watch_again(site_cfg)
    files.put(done, files.paper(table()), "0400")


def back(site_cfg):
    store_dir = site_cfg.store()
    if not files.begun(HERE, store_dir):
        files.check(HERE)
        files.steps("文件", "没有装过，都是旧版")
        return
    done = store_dir / files.DONE

    def change():
        policy = files.job_policy_changed(table(), mac=False)
        if policy:
            unsigned()
        done.unlink(missing_ok=True)
        stop(site_cfg)
        files.restore(HERE, store_dir)
        if policy:
            files.job_policy(site_cfg.root, "policy-check")
        files.steps("换文件", "已放回，读回一致")
    swap(site_cfg, change)
    together(site_cfg)
    if has("site"):
        files.need(ctl("restart", SITE_UNIT) == 0 and ctl("is-active", SITE_UNIT) == 0, "站点服务没有起来")
        tool(site_cfg, "site-verify")
    watch_again(site_cfg)


def receipts(site_cfg):
    """By the installed program, which takes both locks for each. 10: this one cannot get its receipt, which harms nothing."""
    asked, ends = json.loads((HERE / "receipts.json").read_bytes()), HERE / "ends.json"
    files.put(ends, json.dumps(asked["ends"]).encode(), "0600")
    left = []
    for run in sorted(asked["ends"]["runs"]):
        done = subprocess.run(
            ["/usr/bin/python3", "-IBS", str(site_cfg.root / "eval-long/code/given_back.py"), "write", run, str(ends), "--go", asked["go"]],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60,
        )
        said = done.stdout.decode(errors="replace").strip()[-600:]
        files.need(done.returncode in (0, 10), f"补回执的程序出错，退出 {done.returncode}：{run}\n{said}")
        left += [said] * (done.returncode == 10)
    files.steps("归还回执", f"{len(asked['ends']['runs'])} 张里补不上 {len(left)} 张" + "".join("\n  " + line for line in left))


def undone(site_cfg):
    return "没装好，停在上面那一步。可以接着做，也可以退回" if os.path.lexists(site_cfg.store()) else "没装，什么都没换"


@contextlib.contextmanager
def alone():
    """One at a time, also when an earlier one is still running that the controller has lost sight of."""
    with open(HERE / "run.lock", "a") as lock:
        end = time.monotonic() + 240
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                files.need(time.monotonic() < end, "上一次还没做完")
                time.sleep(.5)
        yield


def start(site_cfg, forwarded, verb, number):
    log = HERE / (number + ".log")
    if not log.exists():
        log.touch(mode=0o600)
        unit = site_cfg.hotfix_unit_prefix + number
        files.need(
            ctl(
                "--quiet", "--collect", "--unit", unit, "--property=UMask=0077",
                f"--property=StandardOutput=append:{log}", f"--property=StandardError=append:{log}",
                "/usr/bin/python3", "-IBS", str(SCRIPT), *forwarded, "run", verb, number,
                program="/usr/bin/systemd-run",
            ) == 0,
            "起不来",
        )


def ask(site_cfg, number):
    unit = site_cfg.hotfix_unit_prefix + number
    end, alive = HERE / (number + ".end"), ctl("is-active", "--quiet", unit) == 0
    print(json.dumps({"alive": alive, "end": int(end.read_text()) if end.exists() else None, "said": (HERE / (number + ".log")).read_text(errors="replace")[-6000:]}))


def main(argv):
    opts, forwarded, words = parse_cli(argv)
    verb, *more = words or [""]
    shape = {"check": 0, "apply": 0, "back": 0, "receipts": 0, "ask": 1, "start": 2, "run": 2}
    if (
        len(more) != shape.get(verb)
        or (verb in ("start", "run") and more[0] not in ("check", "apply", "back", "receipts"))
        or (more and not re.fullmatch("[a-z]+-[0-9]+", more[-1]))
        or not sys.flags.isolated
    ):
        raise SystemExit(__doc__)
    os.umask(0o077)
    site_cfg = RemoteSite(opts)
    if verb == "start":
        start(site_cfg, forwarded, *more)
        return 0
    if verb == "ask":
        ask(site_cfg, *more)
        return 0
    if verb == "run":
        code = main([argv[0], *forwarded, more[0]])
        files.put(HERE / (more[1] + ".end"), str(code).encode(), "0600")
        return code
    if site_cfg.expected_host:
        files.need(table()["host"] == site_cfg.expected_host, "这是另一台机器的文件")
    else:
        files.need(bool(table().get("host")) and table()["host"] != "mac", "这是另一台机器的文件")
    name = table()["to"]
    label = site_cfg.node_label

    def job():
        with alone():
            {"check": look, "apply": apply, "back": back, "receipts": receipts}[verb](site_cfg)

    return files.report(
        job,
        {
            "check": f"可以装 {name}，什么都没动",
            "apply": f"{label} 装好了 {name}",
            "back": f"{label} 已退回 {table()['from']}",
            "receipts": "补回执这一步做完了",
        }[verb],
        {
            "check": lambda: "现在不能装，什么都没动",
            "apply": lambda: undone(site_cfg),
            "back": lambda: "没退好，停在上面那一步，可以再跑",
            "receipts": lambda: "补回执这一步没做完",
        }[verb],
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv))

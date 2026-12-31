"""隔离验收的入口：不像测试机就不动手。"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from tests.acceptance import isolated
from tests.test_compose import has_compose
from tests.test_render import example_home

FOLDER = Path(isolated.__file__).parent
GUIDE = isolated.ROOT / "docs" / "ACCEPTANCE.md"
FAKE_DOCKER = r'''#!/bin/sh
# 假的 docker：容器里的 /check/file 就是测试目录里的 seen
shift 2
case "$1" in
  run) for word in "$@"; do case "$word" in type=bind*) source=${word#*source=}; ln -f "${source%%%%,*}" "$STATE/seen";; esac; done;;
  exec) %s;;
  cp) %s;;
  rm) ;;
esac
'''


# 直接从挂载的文件生成 docker cp 的字节流，不依赖临时副本的时间戳或文件系统元数据。
# 每个参数都是一个归档成员，重复的名字也照写，交给真正的探针检查。
COPY = """python3 -c '
import io, os, sys, tarfile
from pathlib import Path
data = (Path(os.environ["STATE"]) / "seen").read_bytes()
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
    for name in sys.argv[1:]:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
' file"""


class HandOverSteps(unittest.TestCase):
    def test_the_steps_of_the_hand_over_trial_do_nothing_outside_its_container(self):
        """步骤里会按程序路径找进程、发 SIGSTOP。在 /lab 以外跑，第一句就退出，连有哪些步骤都不列。这里不给真的步骤名：保护要是没了，这条测试自己也不能真去做。"""
        with tempfile.TemporaryDirectory() as home:
            for step in ([], ["no-such-step"]):
                done = subprocess.run([sys.executable, "-B", str(FOLDER / "hand_over/steps.py"), *step], capture_output=True, text=True, env={**os.environ, "HOME": home}, timeout=60)
                self.assertEqual((done.returncode, done.stdout), (2, ""), done)
                self.assertIn("什么都没做", done.stderr)
            self.assertEqual(list(Path(home).iterdir()), [])


def blocks(anchor=None):
    """验收说明里可以照抄的命令段。anchor 是哪一节，不写就是全部。"""
    text = GUIDE.read_text(encoding="utf-8")
    if anchor:
        text = re.split(r'\n(?:<a id="(?!still-there)|## )', text.partition(f'<a id="{anchor}"></a>')[2])[0]
    return re.findall(r"```sh\n(.*?)```", text, re.S)


TOOL = r'''#!/bin/sh
# 假的 docker 和 colima：照 STATE 里的文件回答，把会改东西的命令记下来
# 设置
case "$(basename "$0") $*" in
  "colima "*) cat "$STATE/processes"; [ ! -f "$STATE/next" ] || mv "$STATE/next" "$STATE/inspect"; exit;;
  *"compose "*) exec "$REAL_DOCKER" "$@";;
esac
[ "$2" = "$PRODUCTION" ] && here=production || here=test
shift 2
case "$1 $2" in
  "info "*)
    echo "$here" >> "$STATE/asked"; id=$(cat "$STATE/$here.id") || exit 1
    case "$3" in *json*) echo "{\"ID\": \"$id\", \"Name\": \"$here\"}";; *) echo "$id";; esac;;
  "ps "*) cat "$STATE/ps";;
  "inspect "*) cat "$STATE/inspect";;
  "logs "*) cat "$STATE/logs";;
  "network ls"|"volume ls"|"image ls") printf 'b-%s\na-%s\n' "$1" "$1";;
  "exec "*) case "$*" in *wget*) cat "$STATE/answer";; *cat*) printf "secret-of-%s" "$2";; *) echo "$*" >> "$STATE/done";; esac;;
  *) echo "$*" >> "$STATE/done";;
esac
'''


@unittest.skipUnless(has_compose(), "这台机器没有 docker compose，渲染不了要执行的 Compose")
class IsolationTest(unittest.TestCase):
    """真的跑一遍入口脚本，底下换成假的 docker 和 colima。"""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()
        self.user, self.box, self.state = self.folder / "user", self.folder / "box", self.folder / "state"
        tools, vm = self.folder / "tools", self.user / ".colima/infra-accept"
        for path in (self.box / "first", self.box / "scratch", self.box / "logs", self.state, tools, vm):
            path.mkdir(parents=True)
        settings = {"STATE": self.state, "REAL_DOCKER": shutil.which("docker"),
                    "PRODUCTION": f"unix://{self.user}/.colima/default/docker.sock"}
        for name in ("docker", "colima"):
            (tools / name).write_text(TOOL.replace("# 设置", "\n".join(f"{key}='{value}'" for key, value in settings.items())), encoding="utf-8")
            (tools / name).chmod(0o755)
        for name, text in (("production.id", "ID-A"), ("test.id", "ID-B"), ("ps", ""), ("inspect", "[]"), ("logs", "x"), ("processes", "x")):
            (self.state / name).write_text(text, encoding="utf-8")
        self.mounts = vm / "colima.yaml"
        self.mounts.write_text(f"mounts:\n  - location: {self.box}\n    writable: true\n", encoding="utf-8")
        self.env = {"HOME": str(self.user), "PATH": f"{tools}:/usr/bin:/bin", "BOX": str(self.box),
                    "DOCKER": f"unix://{vm}/docker.sock", "AGENT_INFRA_HOME": str(self.box / "first"),
                    "DOCKER_CONFIG": os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker"))}

    def iso(self, *words, **env):
        return subprocess.run([sys.executable, isolated.__file__, *words], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, env=dict(self.env, **env))

    def refused(self, reason, *words, **env):
        done = self.iso(*(words or ["kill-submit"]), **env)
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn(reason, done.stderr)
        self.assertFalse((self.state / "done").exists(), "拒绝了却还是动了手")

    def registered(self):
        done = self.iso("register")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_registered_machine_passes(self):
        self.refused("没核对完")       # 还没有登记
        self.registered()
        done = self.iso("kill-submit")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((self.state / "done").read_text(encoding="utf-8"), "kill agent-infra-submit-1\n")
        self.assertEqual(self.iso("register").returncode, 2, "不能重新登记成另一台")
        done = self.iso("drop-prometheus")
        self.assertEqual((self.state / "done").read_text(encoding="utf-8").splitlines()[1:], ["rm -f agent-infra-prometheus-1"], done.stderr)

    def test_only_an_empty_machine_that_is_not_production_can_be_registered(self):
        for name, text, reason in (("test.id", "ID-A", "线上那台"), ("ps", "x", "已经有容器")):
            before = (self.state / name).read_text(encoding="utf-8")
            (self.state / name).write_text(text, encoding="utf-8")
            self.refused(reason, "register")
            (self.state / name).write_text(before, encoding="utf-8")
        for name in ("production.id", "test.id", "ps"):     # 命令失败，不能当成空的
            (self.state / name).rename(self.state / "gone")
            self.refused("没读到", "register")
            (self.state / "gone").rename(self.state / name)
        for name in ("first/local.env", "scratch/first", "logs/old", "notes"):      # 测试目录要是新的
            (self.box / name).write_text("", encoding="utf-8")
            self.refused("测试目录要是新的", "register")
            (self.box / name).unlink()
        self.assertFalse((self.box / "engine.id").exists())

    def test_every_doubt_stops_it(self):
        self.registered()
        (self.state / "test.id").write_text("ID-C", encoding="utf-8")
        self.refused("不是登记过的")
        (self.state / "test.id").unlink()
        self.refused("没读到")
        (self.state / "test.id").write_text("ID-B", encoding="utf-8")
        (self.state / "production.id").write_text("ID-B", encoding="utf-8")     # 登记以后，套接字被换成了同一台
        self.refused("和线上是同一台")
        (self.state / "production.id").unlink()
        self.refused("没读到")
        (self.state / "production.id").write_text("ID-A", encoding="utf-8")
        self.refused("AGENT_INFRA_HOME", AGENT_INFRA_HOME=str(self.folder / "elsewhere"))
        self.mounts.write_text(f"mounts:\n  - location: {self.box}\n  - location: /elsewhere\n", encoding="utf-8")
        self.refused("只能看到测试目录")
        self.mounts.write_text("mounts: []\n", encoding="utf-8")
        self.refused("只能看到测试目录")
        self.mounts.unlink()
        self.refused("没核对完")

    def test_a_link_out_of_the_box_is_refused(self):
        self.registered()
        outside = self.folder / "outside"
        outside.mkdir()
        (self.box / "scratch").rmdir()
        (self.box / "scratch").symlink_to(outside)
        self.refused("软链", "read-containers", "example/x@sha256:" + "0" * 64)
        self.assertEqual(list(outside.iterdir()), [], "写到了测试目录外面")

    def test_only_listed_commands_run(self):
        self.registered()
        for words in (["docker", "ps"], ["docker", "rm", "-f", "x"], ["kill-submit", "extra"], ["agent-infra", "up", "--home", "/x"],
                      ["agent-infra", "up", "--docker-host=x"], ["agent-infra", "shell"], ["read-containers", "nginx:latest"],
                      ["sh", "-c", "x"], [""]):
            self.refused("清单里没有", *words)

    def test_both_kinds_of_job_say_what_the_submit_side_requires(self):
        """提交端只收写明 should_transfer_files = YES 的作业。12 月 29 日在测试机上，长作业没写，被拒绝。"""
        rules = (isolated.ROOT / "config/single-host/scheduler/submit.conf").read_text(encoding="utf-8")
        self.assertIn('ShouldTransferFiles =?= "YES"', rules)
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(["sh", "-c", "condor_submit() { :; }; " + isolated.LONG_JOBS], cwd=folder, check=True)
            long = Path(folder, "long.sub").read_text(encoding="utf-8")
        small = (FOLDER / "small-job.sh").read_text(encoding="utf-8")
        for text in (long, small.split("JOB")[1]):
            self.assertRegex(text, r"(?m)^should_transfer_files *= *YES$")
        self.assertTrue(long.endswith("\nqueue 2\n"))

    def test_what_will_run_is_checked_first(self):
        """看的是将要执行的那一份，不是已经在跑的。"""
        def look(service=None, **more):
            base = {"services": {"cm": {"volumes": [{"type": "volume", "source": "x"}], **(service or {})}}}
            return isolated.strange(mock.Mock(project="agent-infra"), {**base, **more}, {}, str(self.box))

        self.assertEqual(look(), [])
        for service, more, reason in (
            ({"volumes": [{"type": "bind", "source": "/elsewhere"}]}, {}, "cm 会挂测试目录以外"),
            ({"volumes": [{"type": "bind", "source": "/var/run/docker.sock"}]}, {}, "cm 会挂测试目录以外"),
            ({"ports": [{"published": "9999"}]}, {}, "超出了测试需要的"), ({"privileged": True}, {}, "超出了测试需要的"),
            ({"network_mode": "host"}, {}, "超出了测试需要的"),
            ({}, {"volumes": {"pool": {"external": True, "name": "someone-elses"}}}, "不是这个测试项目自己的"),
            ({}, {"networks": {"pool": {"name": "other-project_pool"}}}, "不是这个测试项目自己的"),
            ({"networks": {"web": {"aliases": [isolated.RECEIVER]}}}, {}, "冒用"),
        ):
            self.assertIn(reason, " ".join(look(service, **more)))

    def test_only_the_repository_template_is_used(self):
        """本地改动能把告警配置换成没核过的一份，所以验收期间一律不许有。"""
        self.registered()
        home = self.box / "first"
        (home / "local.compose.yaml").write_text("services: {}\n", encoding="utf-8")
        self.refused("local.compose.yaml", "agent-infra", "up")
        (home / "local.compose.yaml").unlink()
        (home / "local.env").write_text("SITE=dual-host-example\n", encoding="utf-8")
        (home / "local.env").chmod(0o600)
        self.refused("single-host")
        (home / "local.env").write_text("PROJECT=other-project\n", encoding="utf-8")
        self.refused("项目名")

    def test_where_alerts_go(self):
        engine = mock.Mock(project="agent-infra")
        compose, path = {"services": {}}, "/files/x/alertmanager.yml"
        for receiver, fine in (({"name": "x"}, True), ({"name": "x", "webhook_configs": [{"url": f"http://{isolated.RECEIVER}:3000/x"}]}, True),
                               ({"name": "x", "webhook_configs": [{"url": f"https://example.com/{isolated.RECEIVER}"}]}, False),
                               ({"name": "x", "email_configs": [{"to": "x"}]}, False)):
            engine.read_yaml.return_value = [{"receivers": [receiver]}]
            self.assertEqual(isolated.strange(engine, compose, {path: b""}, str(self.box)) == [], fine, receiver)

    def test_a_stored_release_is_checked_too(self):
        """退回时执行的是存下来的那一份。"""
        self.registered()
        folder = self.box / "first/releases/v1"
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text('{"files": {}}', encoding="utf-8")
        (folder / "compose.json").write_text(json.dumps({"services": {"cm": {"volumes": [
            {"type": "bind", "source": "/elsewhere", "target": "/x"}]}}}), encoding="utf-8")
        self.refused("cm 会挂测试目录以外", "agent-infra", "rollback")

    def five(self, **change):
        """存着密钥的五个容器都在跑，主进程的环境和参数都读得到。change 改其中 akmatori-api 的状态。"""
        self.registered()
        items, said = [], ""
        for number, name in enumerate(isolated.SECRETS):
            one = {"Id": f"{number:x}" * 64, "Name": f"/agent-infra-{name}-1", "Config": {"Env": []},
                   "State": {"Running": True, "Pid": 70 + number, "StartedAt": "2090-01-01T00:00:00Z"}}
            for what in ("environ", "cmdline"):
                said += f"\n@@ {what} {70 + number} 0::/docker/{one['Id']}\n{what} of {name}"
            items.append(one)
            if name == "akmatori-api":
                one["State"].update(change)
        self.put(items=items, processes=said + "\n@@ end\n")
        return items, said + "\n@@ end\n"

    def put(self, items=None, processes=None):
        if items is not None:
            (self.state / "ps").write_text("\n".join(item["Id"] for item in items), encoding="utf-8")
            (self.state / "inspect").write_text(json.dumps(items), encoding="utf-8")
        if processes is not None:
            (self.state / "processes").write_text(processes, encoding="utf-8")

    def unread(self, *lines):
        """有没核到的：返回 3，逐条说出来，不说“别处都没有出现”。"""
        done = self.iso("secrets")
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertNotIn("别处都没有出现", done.stdout)
        self.assertEqual([line for line in done.stdout.splitlines() if line.startswith("未核")], ["未核：agent-infra-" + line for line in lines])

    def test_secrets_are_looked_for_where_they_really_end_up(self):
        """docker inspect 里没有，程序自己读进环境变量的也要看得到。"""
        _, clean = self.five()
        done = self.iso("secrets")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("别处都没有出现", done.stdout)
        original = "secret-of-agent-infra-akmatori-api-1"
        self.assertNotIn(original, done.stdout)
        for name, text, place in (("processes", clean.replace("environ of akmatori-api", "A=" + original), "agent-infra-akmatori-api-1 的进程 environ"),
                                  ("logs", "login " + original, "agent-infra-akmatori-api-1 的日志")):
            before = (self.state / name).read_text(encoding="utf-8")
            (self.state / name).write_text(text, encoding="utf-8")
            done = self.iso("secrets")
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertIn(place + " 里有 akmatori-api 的密钥", done.stdout)
            self.assertNotIn(original, done.stdout + done.stderr)
            (self.state / name).write_text(before, encoding="utf-8")

    def test_five_processes_are_always_required(self):
        """口令都读到了，随后容器列表是空的，进程输出只有结束标记。以前这样会说“别处都没有出现”。"""
        items, clean = self.five()
        names = sorted(isolated.SECRETS)
        self.put(items=[], processes="\n@@ end\n")
        self.unread(*(f"{name}-1 没有这个容器" for name in names))
        self.put(items=items)       # 容器都在，进程一个也没读到
        self.unread(*(f"{name}-1 的主进程 {what} 没有读到" for name in names for what in ("environ", "cmdline")))
        self.put(items=[item for item in items if "grafana" not in item["Name"]], processes=clean)
        self.unread("grafana-1 没有这个容器")
        api = f"{list(isolated.SECRETS).index('akmatori-api'):x}"
        for text, what in ((clean.replace("environ of akmatori-api", ""), ["environ"]),
                           (clean.replace(f" 7{api} ", " 99 "), ["environ", "cmdline"]),            # 同一个容器里别的进程
                           (clean.replace(api * 64, "e" * 64), ["environ", "cmdline"])):            # 进程号相同，不在这个容器里
            self.put(items=items, processes=text)
            self.unread(*(f"akmatori-api-1 的主进程 {each} 没有读到" for each in what))
        self.put(processes="cut short")
        self.refused("没有读完", "secrets")

    def test_the_alert_token_is_looked_for_too(self):
        """它是人自己定的，长得像编号时，扫描程序只会说“长编号”。所以接上告警以后，拿原文去找。"""
        items, clean = self.five()
        settings = self.box / "first/local.env"
        settings.write_text(f"AKMATORI_ALERT_SOURCE={uuid.UUID(int=1)}\n", encoding="utf-8")
        settings.chmod(0o600)
        self.unread("alertmanager-1 没有这个容器")
        items.append({"Id": "f" * 64, "Name": "/agent-infra-alertmanager-1", "Config": {"Env": []},
                      "State": {"Running": True, "Pid": 90, "StartedAt": "2090-01-01T00:00:00Z"}})
        clean = "".join(f"\n@@ {what} 90 0::/docker/{'f' * 64}\n{what}" for what in ("environ", "cmdline")) + clean
        self.put(items=items, processes=clean)
        done = self.iso("secrets")
        self.assertEqual((done.returncode, len(re.findall("sha256:", done.stdout))), (0, 6), done.stdout + done.stderr)
        (self.box / "logs/01.txt").write_text("secret-of-agent-infra-alertmanager-1", encoding="utf-8")
        done = self.iso("secrets")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("logs/01.txt 里有 alertmanager 的密钥", done.stdout)

    def test_a_required_process_must_be_running_and_stay_the_same(self):
        for change in ({"Running": False}, {"Pid": 0}):
            self.five(**change)
            self.unread("akmatori-api-1 没在运行")
            (self.box / "engine.id").unlink()
            (self.state / "ps").write_text("", encoding="utf-8")
        items, _ = self.five()
        items[0]["State"].update(Pid=88)        # 读进程的时候，提交端重启了
        (self.state / "next").write_text(json.dumps(items), encoding="utf-8")
        self.unread("submit-1 读的时候换了主进程")

    def test_any_other_running_container_is_read_too(self):
        items, clean = self.five()
        gateway = {"Id": "f" * 64, "Name": "/agent-infra-mcp-gateway-1", "State": {"Running": True, "Pid": 80, "StartedAt": "x"}}
        self.put(items=[*items, gateway])
        self.unread("mcp-gateway-1 的主进程 environ 没有读到", "mcp-gateway-1 的主进程 cmdline 没有读到")
        gateway["State"]["Running"] = False
        self.put(items=[*items, gateway], processes=clean)
        self.assertEqual(self.iso("secrets").returncode, 0)

    def test_a_snapshot_shows_everything_that_could_have_changed(self):
        self.registered()
        self.put(items=[{"Id": "c" * 64, "Name": "/agent-infra-prometheus-1", "Image": "sha256:" + "d" * 64, "RestartCount": 0,
                         "State": {"StartedAt": "2090-01-01T00:00:00Z", "Status": "running"},
                         "Mounts": [{"Type": "volume", "Name": "agent-infra_prom-data", "Destination": "/prometheus"}]}])
        self.assertEqual(self.iso("snapshot").stdout.splitlines(), [
            f"/agent-infra-prometheus-1 {'c' * 12} {'d' * 12} 2090-01-01T00:00:00Z 0 running agent-infra_prom-data:/prometheus",
            *(f"{kind} {name}-{kind}" for kind in ("network", "volume", "image") for name in "ab")])

    def test_questions_are_fixed_too(self):
        """只读的几条也走同一道检查，参数只能是一个时刻，或者一条告警的编号和开始时刻。"""
        self.refused("没核对完", "targets")
        self.registered()
        for words in (["targets", "x"], ["samples", "now"], ["samples", "17985000000"], ["alerts", "0" * 16], ["alerts", "0" * 16, "today"],
                      ["alerts", "x' OR 1=1", "2026-12-29T00:00:00Z"], ["snapshot", "--all"]):
            self.refused("清单里没有", *words)
        (self.state / "answer").write_text('{"status": "success", "data": {"activeTargets": [{"scrapePool": "x", "health": "down", '
                                           '"lastScrape": "2026-12-29T00:00:00.1Z", "labels": {"job": "pool", "instance": "proxy:8099"}}]}}', encoding="utf-8")
        done = self.iso("targets")
        self.assertEqual((done.returncode, done.stdout), (1, "pool proxy:8099 down 上次抓取 2026-12-29T00:00:00Z\n"), done.stderr)
        self.assertFalse((self.state / "done").exists())

    def probe(self, copy_command, read_command='cat "$STATE/seen"', checked="yes", script=FOLDER / "read-containers.sh", shell=("/bin/sh",)):
        tools = self.box / "bin"
        tools.mkdir(exist_ok=True)
        (tools / "docker").write_text(FAKE_DOCKER % (read_command, copy_command), encoding="utf-8")
        (tools / "docker").chmod(0o755)
        return subprocess.run([*shell, str(script), "unix:///t", "image", str(self.box / "scratch")],
                              capture_output=True, text=True, env={
                                  "PATH": f"{tools}:/usr/bin:/bin", "LC_ALL": "en_US.UTF-8", "STATE": str(self.box), "ISOLATION_CHECKED": checked})

    def test_probe_accepts_a_method_only_when_it_reads_the_expected_bytes(self):
        same, other = COPY, 'cd "$STATE"; mkdir -p as; echo 别的 > as/file; tar -cf - -C as file'
        for copy_command, read_command, by_exec, by_copy in (
            (same, 'cat "$STATE/seen"', "yes", "yes"),
            (other, 'cat "$STATE/seen"', "yes", "no"),
            ("exit 1", 'cat "$STATE/seen"', "yes", "no"),
            (other, 'echo 别的', "no", "no"),       # 两种方法读到的一样，但不是预期的内容
            (same, "exit 1", "no", "no"),
        ):
            done = self.probe(copy_command, read_command)
            self.assertIn(f"exec 能用：{by_exec}　cp 能用：{by_copy}", done.stdout, done.stderr)
            self.assertEqual(done.returncode, 0 if by_exec == "yes" else 1)
        self.assertIn("改名替换：两种方法都读到 second", self.probe(same).stdout, "挂着的是旧的那份")

    def test_probe_accepts_an_honest_cannot_read(self):
        """Mac 上实测：改名替换之后，容器里再也读不到单独挂进去的文件。两种方法都这么说，就都可信。"""
        third = 'echo x >> "$STATE/%s"; [ $(wc -l < "$STATE/%s") -lt 3 ] || { %s; }; %s'
        def gone(name, otherwise, normal): return third % (name, name, otherwise, normal)
        read, copy = 'cat "$STATE/seen"', COPY
        def say(text): return f"echo '{text}' >&2; exit 1"
        missing, broken = say("cat: /check/file: No such file or directory"), say("Error response from daemon")
        absent = 'echo "Error response from daemon: Could not find the file /check/file in container ${3%:*}" >&2; exit 1'
        reset = say("connection reset by peer")
        for by_read, by_copy, exec_ok, cp_ok, said in (
            (gone("r", missing, read), gone("c", absent, copy), "yes", "yes", "两种方法都如实报没有这个文件"),
            (gone("r", missing, read), copy, "yes", "no", "docker cp 却没有报读不到"),
            (gone("r", missing, read), gone("c", "exit 0", copy), "yes", "no", "改名替换："),        # 什么都没给，却说成功
            (gone("r", missing, read), gone("c", "echo 坏的归档", copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", reset, copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", say("/elsewhere: no such file or directory"), copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", say("lstat /unrelated/check/file: no such file or directory"), copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", say("lstat /CHECK/FILE: no such file or directory"), copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", say("lstat /unrelated dir /check/file: no such file or directory"), copy), "yes", "no", "说明不了什么"),
            (gone("r", """echo "cat: can't open '/check/file': No such file or directory" >&2; exit 1""", read), gone("c", absent, copy), "yes", "yes",
             "两种方法都如实报没有这个文件"),
            (gone("r", missing, read), gone("c", absent.replace("/check/file", "/check/file2"), copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", "echo connection reset by peer >&2; " + absent, copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", "echo 半截归档; " + absent, copy), "yes", "no", "说明不了什么"),
            (gone("r", missing, read), gone("c", missing, copy), "yes", "no", "说明不了什么"),       # 说的是另一个命令的话
            (gone("r", "echo 旧内容; " + missing, read), gone("c", absent, copy), "no", "no", "exec 没读到预期的内容"),
            (read, 'tar -cf - -C "$STATE" seen', "yes", "no", "开始：docker cp 没有给出这一个文件"),         # 内容对，名字不是要读的
            (read, COPY + " file", "yes", "no", "开始：docker cp 没有给出这一个文件"),    # 同一个文件给了两次
            (gone("r", broken, read), gone("c", absent, copy), "no", "no", "exec 没读到预期的内容"),
            (gone("r", say("sh: cat: No such file or directory"), read), gone("c", absent, copy), "no", "no", "exec 没读到预期的内容"),
            (missing, absent, "no", "no", "开始：exec 没读到预期的内容"),
        ):
            for name in "rc":
                (self.box / name).unlink(missing_ok=True)
            done = self.probe(by_copy, by_read)
            self.assertIn(f"exec 能用：{exec_ok}　cp 能用：{cp_ok}", done.stdout, done.stderr)
            self.assertIn(said, done.stdout)
            self.assertEqual(done.returncode, 0 if exec_ok == "yes" else 1)

    def test_a_script_that_breaks_halfway_is_not_a_success(self):
        """2026-12-29 第一次试装：变量名紧跟中文标点，UTF-8 环境里被当成另一个变量，脚本中途退出还返回 0。"""
        scripts = [p for p in isolated.ROOT.rglob("*.sh") if "config/" not in p.as_posix() or "dual-host-example" in p.as_posix()]
        for script in scripts:
            glued = re.findall(r"\$[A-Za-z_]\w*[^\x00-\x7f]", script.read_text(encoding="utf-8"), re.ASCII)
            self.assertEqual(glued, [], f"{script}：变量名后面紧跟中文，要写成 ${{名字}}")
        text = (FOLDER / "read-containers.sh").read_text(encoding="utf-8")
        broken = self.folder / "read-containers.sh"
        broken.write_text(text.replace("look 就地改写", "$nowhere"), encoding="utf-8")
        self.assertNotEqual(broken.read_text(encoding="utf-8"), text)
        # 复现 macOS sh 对未设置变量的退出码。
        done = self.probe(COPY, script=broken, shell=("/bin/bash", "--posix"))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertNotIn("结论", done.stdout)
        self.assertIn("没有做完", done.stderr)

    def test_probe_never_writes_to_files_already_there(self):
        """scratch 里已有的文件可能是指向外面的硬链接。"""
        outside = self.folder / "outside"
        outside.write_text("别动", encoding="utf-8")
        for name in ("first", "file", "by-exec"):
            os.link(outside, self.box / "scratch" / name)
        self.probe(COPY)
        self.assertEqual(outside.read_text(encoding="utf-8"), "别动")

    def test_probe_does_not_run_on_its_own(self):
        self.assertEqual(self.probe("exit 1", checked="").returncode, 2)

    def live(self, **env):
        """第 16 步照文档原样跑。"""
        (block,) = blocks("live")
        return subprocess.run(["/bin/sh", "-c", block], capture_output=True, text=True, cwd=isolated.ROOT, stdin=subprocess.DEVNULL,
                              env=dict(self.env, DOCKER_HOST=self.env["DOCKER"], **env))

    def test_the_live_step_really_looks_at_the_live_one(self):
        """测试用的环境变量都还设着，也只能去问线上那一台。"""
        home = self.folder / "live"
        home.mkdir()
        example_home(home, "dual-host-example")
        done = self.live(LIVE_CONFIG=str(home))
        self.assertIn("Docker 编号 ID-A", done.stdout, done.stderr)
        self.assertIn("项目 agent-infra-dual-example", done.stdout)
        self.assertEqual(set((self.state / "asked").read_text(encoding="utf-8").split()), {"production"})

    def test_the_live_step_needs_our_own_settings(self):
        """以前目录是空的或者写错了，会悄悄换成单机模板去核。"""
        home = self.folder / "live"
        home.mkdir()
        self.assertIn("问管家要", self.live().stderr)
        self.assertIn("问管家要", self.live(LIVE_CONFIG="").stderr)
        example_home(home, "dual-host-example")
        for name, text in (("local.env", "SITE=single-host\n"), ("local.env", ""), ("local.compose.yaml", "")):
            before = (home / name).read_text(encoding="utf-8")
            (home / name).write_text(text, encoding="utf-8")
            done = self.live(LIVE_CONFIG=str(home))
            self.assertEqual(done.returncode, 1, done.stdout)
            self.assertIn("没有核", done.stderr)
            (home / name).write_text(before, encoding="utf-8")
        self.assertFalse((self.state / "asked").exists(), "没确认就去问了")

    def test_documented_steps_all_go_through_the_check(self):
        """验收步骤里会碰 Docker 的命令，都要经过同一道检查。只有第 16 步例外，它只能看。开停虚拟机都走 vm.sh。"""
        steps = GUIDE.read_text(encoding="utf-8")
        for words in re.findall(r"\biso ([a-z][\w -]*)", steps):
            self.assertTrue(words.split()[0] in {*isolated.FIXED, "agent-infra", "read-containers"} or isolated.OWN.fullmatch(words.split()[0]), words)
        for word in re.findall(r"\bvm ([a-z]+)", steps):
            self.assertIn(word, {"new", "again", "look", "stop"})
        (live,) = blocks("live")
        self.assertEqual(re.findall(r"cli/agent-infra ([a-z]+)", live), ["compare"])
        for line in steps.replace(live, "").splitlines():
            self.assertNotRegex(line, r"(?<!iso )(cli/agent-infra |docker (--host|exec|kill|run|cp|rm|volume|network|logs) |colima (start|stop) |Application Support)", line)
        after = (isolated.ROOT / "docs" / "AFTER_INSTALL.md").read_text(encoding="utf-8")
        self.assertNotRegex(after, r"docker --host|docker exec|Application Support", "验收引用它，所以命令和目录由 up 现给")

    def test_the_blocks_can_be_pasted(self):
        """交互式的 zsh 不认注释，贴进去会当成参数。具体日期由值守给，不写死。"""
        for block in blocks():
            self.assertNotRegex(block, r"(?m)(^|\s)#", block)
        self.assertNotRegex(GUIDE.read_text(encoding="utf-8"), r"2026-|月 \d+ 日|\d\d:\d\d(?! UTC$)")

    def test_logs_stay_out_of_the_folder_being_checked(self):
        for block in blocks():
            for target in re.findall(r">+ *\"?(\$BOX/[\w/.-]+)", block):
                self.assertRegex(target, r"^\$BOX/(logs/\d\d-|two/local\.env)", block)
        (block,) = blocks("preview")
        self.assertIn('find "$BOX/first"', block)

    def test_every_edit_in_the_clone_is_put_back(self):
        """第 12 到 14 步照抄着跑一遍：改动真的改到了，每一节做完仓库都恢复原样，不带进下一节。"""
        clone, box = self.folder / "clone", self.box
        for name in ("config", "deploy"):
            shutil.copytree(isolated.ROOT / name, clone / name)
        (box / "first/operation.json").write_text("{}", encoding="utf-8")

        def run(script):
            done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, cwd=clone, env=dict(
                self.env, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="x", GIT_AUTHOR_EMAIL="x", GIT_COMMITTER_NAME="x",
                GIT_COMMITTER_EMAIL="x"))
            self.assertEqual(done.returncode, 0, done.stderr)
            return done.stdout

        run("git init -q && git add . && git commit -qm x")
        # 假的 iso 每次升级时，记下仓库这时改了哪些文件、改成了什么
        stub = ('iso() { case "$*" in *upgrade*) echo "== $(git status --porcelain | cut -c4- | xargs)" >> "$BOX/seen"; '
                'git diff -U0 | grep "^[+-] " >> "$BOX/seen";; esac; }\n')
        rules, proxy, monitoring, conf = ("config/single-host/monitoring/rules.yml", "deploy/compose/proxy.yaml",
                                          "deploy/compose/monitoring.yaml", "config/single-host/proxy/default.conf")
        for anchor, wanted, words in (
            ("bad-rule", [rules], ['+        expr: "up =="']),
            ("upgrade", [f"{rules} {proxy}"] * 2 + [monitoring] * 2, ["+        expr: vector(0) > 1", "8099/not-there", "source: prom-moved", "+  prom-moved: {}"]),
            ("cut", [f"{rules} {conf}"], ["+        expr: vector(0) > 1"]),
        ):
            (box / "seen").unlink(missing_ok=True)
            run(stub + re.sub(r" &$", "", "\n".join(blocks(anchor)), flags=re.M))      # 后台那条放到前面跑，不然和恢复抢
            seen = (box / "seen").read_text(encoding="utf-8")
            self.assertEqual([" ".join(sorted(line[3:].split())) for line in seen.splitlines() if line.startswith("==")],
                             [" ".join(sorted(each.split())) for each in wanted], anchor)
            for word in words:
                self.assertIn(word, seen, anchor)
            self.assertEqual(run("git status --porcelain"), "", anchor)
        self.assertIn("prometheus 的数据挂载 /prometheus 会变", GUIDE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

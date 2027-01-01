"""开停测试虚拟机的脚本：照抄着跑，任何一步失败都要停，线上的记录不能丢、不能被覆盖。底下全是假命令。"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "acceptance" / "vm.sh"
TOOL = r'''#!/bin/sh
# 假的 docker、colima 和几个系统命令。STATE 里有 fail-<命令> 就照着失败
STATE='%s'
tool=$(basename "$0"); here=test
if [ "$1" = --host ]; then [ "$2" = "unix://$HOME/.colima/default/docker.sock" ] && here=live; shift 2; fi
echo "$here $tool $*" >> "$STATE/log"
[ ! -e "$STATE/fail-$tool-$1" ] || { echo "$tool $1 坏了" >&2; exit 1; }
case "$tool $1" in
  "docker info") cat "$STATE/$here.id";;
  "docker ps") [ $here = test ] || case "$*" in *-a*) cat "$STATE/all";; *) cut -d' ' -f2 "$STATE/ours";; esac;;
  "docker inspect") cat "$STATE/ours";;
  "docker context") cat "$STATE/context";;
  "colima list") printf 'PROFILE STATUS\ndefault Running\n'; cat "$STATE/profile";;
  "colima start") mkdir -p "$HOME/.colima/infra-accept"
    printf 'mounts:\n  - location: %%s\n    writable: true\n' "$BOX" > "$HOME/.colima/infra-accept/colima.yaml"
    [ ! -e "$STATE/then" ] || . "$STATE/then";;
  "colima ssh") [ "$*" = 'ssh -p infra-accept -- timeout 15 getent ahosts registry-1.docker.io' ];;
  "colima stop") ;;
  "memory_pressure -Q") echo "System-wide memory free percentage: $(cat "$STATE/free")%%";;
  "sysctl -n") echo "{ 1.00 $(cat "$STATE/load") 3.00 }";;
  "lsof "*) for word; do case $word in -iTCP:*) grep "^${word#-iTCP:} " "$STATE/ports" | cut -d' ' -f2;; esac; done | grep .;;
  "ps "*) for pid; do :; done; grep "^$pid " "$STATE/processes" | cut -d' ' -f2- | grep .;;
  "id -un") echo fixture;;
  "launchctl list") cat "$STATE/agents";;
  "date "*) echo 20900101T000000Z;;
esac
'''


class VmTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()
        self.user, self.state, tools = (self.folder / name for name in ("user", "state", "tools"))
        for path in (self.user / ".docker", self.user / ".ssh", self.user / ".colima", self.state, tools):
            path.mkdir(parents=True)
        for name in (".docker/config.json", ".ssh/config", ".colima/ssh_config"):
            (self.user / name).write_text(name, encoding="utf-8")
        for name in ("docker", "colima", "memory_pressure", "sysctl", "lsof", "ps", "id", "launchctl", "date"):
            (tools / name).write_text(TOOL % self.state, encoding="utf-8")
            (tools / name).chmod(0o755)
        # 精简 Linux 根目录可能没有 /etc/alternatives，直接用已安装的 awk 实现。
        path = f"{tools}:/usr/bin:/bin"
        if not shutil.which("awk", path=path):
            awk = shutil.which("mawk", path=path) or shutil.which("gawk", path=path)
            if awk:
                (tools / "awk").symlink_to(awk)
        self.ours = [f"/live-{number} {number:064x} 2090-01-01T00:00:00Z 0 running" for number in range(12)]
        self.put(**{"live.id": "ID-A\n", "test.id": "ID-B\n", "context": "default\n", "profile": "", "free": "57", "load": "4.69", "ports": "", "processes": "", "agents": "",
                    "ours": self.ours, "all": self.everything()})
        self.box = self.user / "agent-infra-accept"
        self.env = {"HOME": str(self.user), "PATH": path, "LC_ALL": "en_US.UTF-8", "BOX": str(self.box), "AGENT_INFRA_HOME": str(self.box / "first"),
                    "DOCKER": f"unix://{self.user}/.colima/infra-accept/docker.sock", "DOCKER_HOST": "unix:///wrong"}

    def put(self, **files):
        for name, text in files.items():
            (self.state / name).write_text(text if isinstance(text, str) else "".join(line + "\n" for line in text), encoding="utf-8")

    def everything(self, *others):
        """docker ps -a 的样子：线上那 12 个，加上别的。"""
        return [f"{line.split()[1]} {line.split()[0]} running" for line in self.ours] + [
            f"{number:064x} {name} running" for number, name in enumerate(others or ("someone-elses-job",), 100)]

    def vm(self, *words, **env):
        return subprocess.run(["/bin/sh", str(SCRIPT), *map(str, words)], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env=dict(self.env, **env))

    def log(self):
        path = self.state / "log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def records(self):
        return next(self.user.glob("infra-accept-live.*"))

    def new(self):
        done = self.vm("new")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.put(profile="infra-accept Stopped\n", log="")
        return self.records()

    def stopped(self, reason, *words, started=False):
        """停下了，说了原因，没有登记。started 是停下之前虚拟机开了没有。"""
        done = self.vm(*(words or ["new"]))
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(reason, done.stdout + done.stderr)
        self.assertEqual("colima start" in self.log(), started, self.log())
        self.assertFalse((self.box / "engine.id").exists(), "失败了还往下登记")
        return done.stdout + done.stderr

    def test_a_new_machine(self):
        done = self.vm("new")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual((self.box / "engine.id").read_text(encoding="utf-8"), "ID-B")
        records = self.records()
        self.assertIn(f"记录目录：{records}", done.stdout)
        self.assertEqual(stat.S_IMODE(records.stat().st_mode), 0o700)
        core = (records / "before.core").read_text(encoding="utf-8")
        for line in ("Docker 编号 ID-A", "项目 agent-infra-dual-example", "默认连 default", *self.ours):
            self.assertIn(line + "\n", core)
        self.assertEqual(core.count(str(self.user)), 3)
        self.assertEqual((records / "before.others").read_text(encoding="utf-8"), f"{100:064x} someone-elses-job running\n")
        start = next(line for line in self.log().splitlines() if "colima start" in line)
        self.assertIn(f"infra-accept --cpu 4 --memory 6 --disk 40 --mount {self.box}:w --activate=false --ssh-config=false", start)
        self.assertLess(self.log().index("live docker inspect"), self.log().index("colima start"), "先记下线上，再开虚拟机")
        dns = self.log().index("colima ssh -p infra-accept -- timeout 15 getent ahosts registry-1.docker.io")
        self.assertLess(self.log().index("colima start"), dns)
        self.assertLess(dns, self.log().index("test docker info"), "检查域名以后才登记")

    def test_its_own_ssh_entry_is_not_a_change(self):
        """colima 开一台就在 ssh_config 里加一段，--ssh-config=false 也关不掉。2026-12-29 第一次试装就停在这里。"""
        config = self.user / ".colima/ssh_config"
        live = "# 说明\nHost colima\n  Hostname 127.0.0.1\n  Port 1\n\n"
        config.write_text(live, encoding="utf-8")
        added = "# 说明\\nHost colima-infra-accept\\n  Hostname 127.0.0.1\\n  Port 2\\n\\n"
        self.put(then=f"printf '{added}' >> \"$HOME/.colima/ssh_config\"")
        records = self.new()
        self.assertIn("colima-infra-accept", config.read_text(encoding="utf-8"))
        self.assertEqual(self.vm("stop", records).returncode, 0)
        for text in (live.replace("Port 1", "Port 3"), live + "Host other\n  Port 4\n", live + "Host colima-infra-accept other\n  Port 5\n",
                     "Host colima-infra-accept\n  Port 2\n", *(live + "Host colima-infra-accept\n  Port 2\n" + other + "\n  Port 6\n" for other in (
                         "Match all", "host other", "HOST=other", "  host = other", "match all", 'Host "other"', "Host\tother"))):
            with self.subTest(text):
                config.write_text(text, encoding="utf-8")
                self.stopped_after(records)

    def stopped_after(self, records):
        (self.state / "log").unlink(missing_ok=True)
        for old in records.glob("20900101*"):
            old.unlink()
        done = self.vm("look", records)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("报告值守", done.stderr)

    def test_any_unread_answer_stops_it_before_the_machine_starts(self):
        """以前 docker ps 失败，后面的 sort 和 shasum 会把它盖过去，照样往下开虚拟机、登记。"""
        for what in ("docker-info", "docker-ps", "docker-inspect", "docker-context", "colima-list", "memory_pressure--Q", "sysctl--n"):
            with self.subTest(what):
                (self.state / f"fail-{what}").touch()
                self.stopped("后面的都没有做")
                self.assertFalse(self.box.exists())
                (self.state / f"fail-{what}").unlink()
        for name in (".ssh/config", ".colima/ssh_config"):
            (self.user / name).rename(self.folder / "aside")
            self.stopped("后面的都没有做")
            (self.folder / "aside").rename(self.user / name)

    def test_breaking_halfway_is_not_a_success(self):
        """macOS 的 sh 遇到没设的变量会中途退出，还返回 0。"""
        broken = self.folder / "acceptance/vm.sh"
        broken.parent.mkdir()
        broken.write_text(SCRIPT.read_text(encoding="utf-8").replace('ready ""', '"$nowhere"').replace(
            "$here/../../config", f"{SCRIPT.parents[2]}/config"), encoding="utf-8")
        # 复现 macOS 的 sh（Bash 的 POSIX 模式），dash 对未设置变量返回 2。
        done = subprocess.run(["/bin/bash", "--posix", str(broken), "new"], capture_output=True, text=True, env=self.env)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("后面的都没有做", done.stderr)

    def test_twelve_means_twelve(self):
        for rows, count in (([], 0), (self.ours[:-1], 11), ([*self.ours, "/live-extra x y 0 running"], 13)):
            self.put(ours=rows)
            self.stopped(f"读到 {count} 个")

    def test_nothing_that_is_already_there_is_touched(self):
        profile = self.user / ".colima/infra-accept"
        for path in (profile, self.box):
            path.mkdir()
            self.stopped("已经有了")
            path.rmdir()
        outside = self.folder / "outside"
        outside.mkdir()
        self.box.symlink_to(outside)
        self.stopped("已经有了")
        self.assertEqual(list(outside.iterdir()), [])
        self.box.unlink()
        for name, text, reason in (("profile", "infra-accept Running\n", "别用别人的"), ("free", "39", "内存空闲 39%"), ("free", "", "内存空闲 读不到%"),
                                   ("load", "14.01", "平均负载"), ("load", "", "平均负载")):
            before = (self.state / name).read_text(encoding="utf-8")
            self.put(**{name: text})
            self.stopped(reason)
            self.put(**{name: before})
        self.assertEqual(list(self.user.glob("infra-accept-live.*")), [])

    def test_only_the_live_machine_may_hold_the_two_ports(self):
        """线上的 proxy 平时就占着 18760 和 18761，由线上那台虚拟机的 ssh 转发出来。别的程序占着，或者说不清是谁，就停。"""
        live = f"41 ssh: {self.user}/.colima/_lima/colima/ssh.sock [mux]   \n"
        for why, processes in (("别的程序", live + "42 python3 -m http.server 18761\n"), ("另一台虚拟机的转发", live + "42 " + live[3:].replace("/colima/", "/colima-other/")),
                               ("刚退出，ps 回空", live)):
            with self.subTest(why):
                self.put(ports="18760 41\n18761 42\n", processes=processes)
                self.stopped("18761 有线上以外的程序在用：42")
                self.assertFalse(self.box.exists())
                self.assertEqual(list(self.user.glob("infra-accept-live.*")), [])
        for ports, held in (("18760 41\n18761 41\n", 2), ("", 0)):
            with self.subTest(held=held):
                self.setUp()
                self.put(ports=ports, processes=f"41 ssh: {self.user}/.colima/_lima/colima/ssh.sock [mux]   \n")
                done = self.vm("new")
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(re.findall(r"(\d+) 线上占着，测试机里要用网页入口就换别的端口", done.stdout), ["18760", "18761"][:held])
                self.assertTrue((self.box / "engine.id").exists())

    def test_what_changed_while_starting_stops_it(self):
        changed = "\\n".join([*self.ours[:-1], self.ours[-1].replace(" 0 running", " 1 running")])
        for then in (f"printf '{changed}\\n' > \"$STATE/ours\"", 'echo ID-C > "$STATE/live.id"', 'echo colima-infra-accept > "$STATE/context"',
                     'echo changed > "$HOME/.docker/config.json"', 'echo changed > "$HOME/.ssh/config"', 'echo changed > "$HOME/.colima/ssh_config"'):
            with self.subTest(then):
                self.setUp()
                self.put(then=then)
                self.stopped("报告值守", started=True)

    def test_only_the_registered_tailscale_relay_is_allowed(self):
        ssh = f"41 ssh: {self.user}/.colima/_lima/colima/ssh.sock [mux]"
        relay = f"42 python3 -IBS {self.user}/Library/Application Support/Fixture/state/access/tailscale_ops_relay.py"
        label = "local.fixture.tailscale-ops-relay"
        self.put(ports=["18760 41", "18760 42", "18761 42"])
        for agents, command in (([f"43 0 {label}"], relay), ([f"42 0 {label}.other"], relay),
                                ([f"42 0 {label}"], relay + ".old")):
            with self.subTest(agents=agents, command=command):
                self.put(agents=agents, processes=[ssh, command])
                self.stopped("18760 有线上以外的程序在用：42")
        self.put(agents=[f"42 0 {label}"], processes=[ssh, relay])
        done = self.vm("new")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(re.findall(r"(\d+) 线上的 Tailscale 转发也开着", done.stdout), ["18760", "18761"])

    def test_dns_failure_stops_the_new_vm_without_registering(self):
        (self.state / "fail-colima-ssh").touch()
        output = self.stopped("测试虚拟机解析不了 registry-1.docker.io", started=True)
        self.assertIn("线上没变", output)
        log = self.log()
        self.assertLess(log.index("colima ssh -p infra-accept"), log.index("colima stop infra-accept"))
        self.assertNotIn("test docker info", log)
        self.assertTrue((self.records() / "started-dns-stopped.core").is_file())

    def test_other_jobs_may_come_and_go(self):
        """别的作业的容器增减单独列出来，不算失败。"""
        self.put(then=f"printf '%s\\n' '{chr(10).join(self.everything('another-job'))}' > \"$STATE/all\"")
        done = self.vm("new")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(done.stdout, r"< .*someone-elses-job running\n(.*\n)*> .*another-job running\n上面是别的作业")
        self.assertTrue((self.box / "engine.id").exists())

    def test_a_failed_start_is_still_compared(self):
        (self.state / "fail-colima-start").touch()
        self.assertIn("线上没变", self.stopped("虚拟机没有开成", started=True))

    def test_records_are_never_overwritten(self):
        records = self.new()
        self.assertEqual(self.vm("look", records).returncode, 0)
        first = {path: path.read_bytes() for path in records.iterdir()}
        self.put(ours=[*self.ours[:-1], self.ours[-1].replace(" 0 ", " 5 ")])
        done = self.vm("look", records)     # 同一秒里再来一次，文件名一样
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual({path: path.read_bytes() for path in records.iterdir()}, first)

    def test_the_same_machine_again(self):
        records = self.new()
        done = self.vm("again", records)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("--activate=false --ssh-config=false", self.log())
        self.assertIn("colima ssh -p infra-accept -- timeout 15 getent ahosts registry-1.docker.io", self.log())
        self.assertEqual(done.stdout.count("线上没变"), 2, "开之前和开之后都要比")
        self.put(log="", ours=[*self.ours[:-1], self.ours[-1].replace(" 0 ", " 5 ")])
        for path in (*records.glob("2*"), self.box / "engine.id"):
            path.unlink()
        self.stopped("报告值守", "again", records)
        self.put(profile="infra-accept Running\n")
        self.stopped("应当是“Stopped”", "again", records)
        self.put(profile="infra-accept Stopped\n")
        for words in (["again"], ["again", self.folder / "nowhere"], ["again", self.state], ["look", self.state], ["restart", records], []):
            self.stopped("停在这里", *(words or [""]))

    def test_stopping_comes_first(self):
        """要停的时候，先停再比。记录目录写错了、线上变了，也要先停下来。"""
        records = self.new()
        done = self.vm("stop", records)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertLess(self.log().index("colima stop infra-accept"), self.log().index("live docker"))
        self.put(log="")
        self.assertNotEqual(self.vm("stop", self.folder / "nowhere").returncode, 0)
        self.assertIn("colima stop infra-accept", self.log())
        for path in records.glob("2*"):
            path.unlink()
        (self.state / "fail-colima-stop").touch()
        done = self.vm("stop", records)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("线上没变", done.stdout)

    def test_live_docker_is_only_read(self):
        records = self.new()
        for word in ("again", "look", "stop"):
            self.put(log=self.log())
            self.vm(word, records)
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r'docker --host "\$live" (\w+)', text)), {"info", "ps", "inspect"})
        self.assertEqual(set(re.findall(r"\bdocker (?!--host)(\w+ \w+)", text)), {"context show"})
        self.assertEqual(set(re.findall(r"^ *(?:if ! )?colima (\w+)|\(colima (\w+)", text, re.M)),
                         {("start", ""), ("stop", ""), ("ssh", ""), ("", "list")})


if __name__ == "__main__":
    unittest.main()

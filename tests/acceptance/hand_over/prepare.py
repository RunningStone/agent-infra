"""交接隔离试验的准备：在当 Mac 的容器里跑一次，把仓库这一份装到两边，再起替身。参数是测试镜像的编号；接真平台再加一个 real。"""
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import trial_platform

HOME = Path.home()
REPO, NOTES = HOME / "repo", HOME / "trial"
BASE = HOME / ".agent-infra-resident/resident-example-v1"
NODE_B = "acceptance@node-b"
FAR = Path("/home") / "acceptance"
sys.path.insert(0, str(REPO))

# 当 Mac 的容器是 Linux，读不了 macOS 的整机读数，改成照 mac.json 说；怎么算够不够还是原来的
READING = '''"""隔离试验：整机读数的替身。"""
import json
from pathlib import Path

GIB, MIB = 2 ** 30, 2 ** 20


def reading(base, seconds=2):
    return json.loads((Path.home() / "trial/mac.json").read_text())


'''
# 8 核 32 GiB、用着三成：一个 1 核的通用作业放得下，加上开发通道的 4 核就过 80%
NUMBERS = {"cores": 8, "memory": 32 * 2 ** 30, "cpu_busy": .3, "memory_used": 12 * 2 ** 30, "pressure": 1, "disk_free": 200 * 2 ** 30}


def run(*words, **more):
    return subprocess.run(words, check=True, **more)


def git(*words):
    run("git", "-C", str(REPO), "-c", "user.name=trial", "-c", "user.email=trial", *words, stdout=subprocess.DEVNULL)


def change(name, pattern, new):
    path = REPO / name
    text, times = re.subn(pattern, lambda _: new, path.read_text(encoding="utf-8"), flags=re.S)
    assert times == 1, name
    path.write_text(text, encoding="utf-8")


def pack(files, home):
    """{路径: (内容, 权限)} 打成一个包。中间的目录都是 0700。"""
    raw, folders = io.BytesIO(), set()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, (content, mode) in sorted(files.items()):
            for folder in reversed(Path(path).parents):
                if home in folder.parents and folder not in folders:
                    folders.add(folder)
                    row = tarfile.TarInfo(str(folder)[1:])
                    row.type, row.mode, row.mtime = tarfile.DIRTYPE, 0o700, int(time.time())
                    tar.addfile(row)
            row = tarfile.TarInfo(str(path)[1:])
            row.size, row.mode, row.mtime = len(content), mode, int(time.time())
            tar.addfile(row, io.BytesIO(content))
    return raw.getvalue()


def main(image, platform=""):
    os.umask(0o077)
    own = trial_platform.enroll() if platform == "real" else {"key": "trial", "node-b": {"sessionToken": "trial", "runnerId": "runner-node-b"}}
    NOTES.mkdir()
    (HOME / ".colima/default").mkdir(parents=True)
    (HOME / ".colima/default/docker.sock").symlink_to("/lab/docker.sock")
    git("init", "-q")
    git("add", "-Af")
    git("commit", "-qm", "送审的这一份")
    git("tag", "v0.0.0-sent")
    # 只为试验改动，单独一个提交，另打一个标签
    change("integration/phase.py", r"(?m)^HAND_OVER_OPEN = (False|True)$", "HAND_OVER_OPEN = True")
    change("runtime/resident/jobs/mac/host.py", r"\A.*?(?=def over\()", READING)
    change("config/dual-host-example/resident/jobs/mac/settings.json", r'(?<="mac-linux-python3": ")sha256:[0-9a-f]{64}', image)
    change("runtime/resident/jobs/job.py", r'(?<=>= )20(?= \* 2 \*\* 30, "the Mac has no room)', "2")     # 测试虚拟机的系统盘一共才 20 GiB
    change("config/dual-host-example/site-vars.env", r"(?m)^MAC_OPERATOR_UID=\d+$", f"MAC_OPERATOR_UID={os.getuid()}")
    git("commit", "-qam", "只为试验调整运行条件")
    git("tag", "v0.0.0-trial")

    from integration import resident
    from integration.render import read_env
    known = {"NODE_A_HOME": HOME, "MAC_HOME": HOME, "NODE_B_HOME": FAR, "REMOTE_HOME": FAR, "NODEB_HOME": FAR, "GUEST_HOME": HOME / "guest",
             "NODEB_SSH": NODE_B, "NODE_B_SSH": NODE_B, "REMOTE_SSH": NODE_B, "ACCOUNT": "acceptance", "NODE_B_ACCOUNT": "acceptance", "REMOTE_ACCOUNT": "acceptance",
             "COMPUTE": "TrialCompute", "NODE_A_OUTPUTS": HOME / "OUTPUTs", "MAC_OUTPUTS": HOME / "OUTPUTs"}
    private = HOME / "private.env"
    private.write_text("".join("%s=%s\n" % (name, known.get(name, "trial-" + name.lower().replace("_", "-"))) for name in read_env(REPO / "config/dual-host-example/resident/private.env.example")))
    plan = resident.Plan(private, {})
    files = {"node-a": {}, "node-b": {}}
    for row in plan.rows + [row for row in plan.looked if "sha256" in row]:
        files[{"mac": "node-a", "nodeb": "node-b"}[row["host"]]][row["target"]] = plan.content("%s/%s" % (row["place"], row["path"])), int(row["mode"], 8)

    # 不归安装管、本来就在线上的：平台口令、两本账、专用 Runner 的登记。内容都是编的
    book = HOME / "Library/Application Support/TrialCompute"
    files["node-a"].update({str(path): (content.encode(), 0o600) for path, content in {
        BASE / "dev-slot-local/state/platform.key": own["key"] + "\n", BASE / "consents/README": "试验用\n", BASE / "jobs/worker.lock": "",
        BASE / "supervisor/short-lane/drive.lock": "", book / "state/nodes/mac-colima/node-allocation.json": '{"remaining": [4000, 4096]}',
        NOTES / "work.json": '{"mac": 0, "node-b": 0}', NOTES / "mac.json": json.dumps(NUMBERS)}.items()})
    settings = json.loads((REPO / "config/dual-host-example/dev-slot/switch/devslot.json").read_text())
    runner, there = settings["runner"], lambda text: str(FAR) + text[1:]
    with tarfile.open("/lab/takt.tar.gz") as archive:
        takt = archive.extractfile(next(one for one in archive if one.isfile() and Path(one.name).name == "takt")).read()
    files["node-b"].update({there(runner["state"]): (json.dumps(own["node-b"]).encode(), 0o600),
                            there(str(Path(runner["state"]).with_name("heartbeat.json"))): (b"{}", 0o600), there(settings["takt"]["program"]): (takt, 0o700)})
    for path in runner["mounts"]:                   # 步骤里要用到的目录，只要在
        if path.startswith("~/") and there(path) not in files["node-b"] and path != runner["program"]:
            files["node-b"][there(path) + "/.trial"] = b"", 0o600
    run("tar", "-xpf", "-", "-C", "/", input=pack(files["node-a"], HOME))
    run("ssh", NODE_B, "tar -xpf - -C /", input=pack(files["node-b"], FAR))
    with open("/lab/runner", "rb") as stream:       # 真的 Runner 程序，走真的放置命令；全程不执行它
        run("ssh", NODE_B, "/usr/bin/python3 -IBS devslot-runtime/devslot/switch/devslot.py runner put", stdin=stream)
    code = Path(plan.target["dev-slot-home"])
    run("/usr/bin/python3", "-IBS", "-c", "import sys; sys.path.insert(0, %r)\n" % str(code) + '''
from lf_deploy import ADMIN, ROOT, create, initial, mkdir
from lf_home_files import state
mkdir(ROOT)
for name, data in (("control", initial()), ("management", {})):
    mkdir(ROOT / name)
    create(ROOT / name / "site.lock", 0o600)
    with state(name).transaction(initialize=data):
        pass
''')
    run("/usr/bin/python3", "-IBS", str(BASE / "jobs/code/mac/node.py"), "ready", "--make")

    time.sleep(1.1)                                 # 起来的时刻要晚于文件写下的那一秒，交接前会核
    with open(NOTES / "stand-in.log", "ab") as log:
        subprocess.Popen(["/usr/bin/python3", "-B", "/lab/stand_in.py", "mac"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    while subprocess.run(["/bin/launchctl", "list"], capture_output=True).returncode:
        time.sleep(.2)
    run("ssh", NODE_B, "systemctl --user daemon-reload && systemctl --user start dev-site.service")
    run("python3", "-B", "-m", "integration.phase", "init", cwd=REPO)
    run("/bin/launchctl", "bootstrap", f"gui/{os.getuid()}", str(HOME / "Library/LaunchAgents/local.acceptance.agent-infra.generic-jobs.plist"))
    run("/usr/bin/python3", "-IBS", str(BASE / "dev-slot-local/code/mac_seat.py"), "start")
    run("python3", "-B", "-m", "integration.resident", "check", "--private", str(private), "--against", "release", cwd=REPO)
    print("装好了，两边和仓库这一份逐字节相同")


if __name__ == "__main__":
    main(*sys.argv[1:])

"""Remote half of a hotfix, driven from the Mac. It runs there in a unit of its own, so a login that ends half way does not cut it off."""
import base64
import inspect
import json
import shlex
import subprocess
import time
from pathlib import Path

from integration import cutover_plan, hotfix_files, resident, sites
from integration.hotfix_files import DONE, STUCK, Refused, digest, need, paper as mark, steps


def give_program():
    return sites.current.program("resident/short-lane/give_back.py", "resident/eval/give_back.py")


def script_name():
    site = sites.current
    name = site.manifest.get("remote_apply_name", "remote_apply.py" if site.runtime != site.path else site.remote + ".py")
    need(isinstance(name, str) and Path(name).name == name and name.endswith(".py"), "远端安装脚本名无效")
    return name


PATIENCE = 20            # seconds for one question. A login that waits for the owner's approval just hangs
IN_THE_WAY = 10          # given_back.py: a ticket is in the way, or cannot get its receipt. Any other number is a failure of the program
LOST = 180               # and for no answer at all. What was started there goes on by itself meanwhile
RECEIVE = """import base64, json, os, sys
from pathlib import Path
os.umask(0o077)
folder, given = Path(sys.argv[1]), {k: base64.b64decode(v) for k, v in json.load(sys.stdin).items()}
part = folder.with_name(folder.name+".part")
if not folder.exists():
    for name, raw in given.items():
        (part/name).parent.mkdir(parents=True, exist_ok=True)
        (part/name).write_bytes(raw)
    os.rename(part, folder)
wrong = [name for name, raw in given.items() if not (folder/name).is_file() or (folder/name).read_bytes() != raw]
sys.exit("%s is another package: %s" % (folder, ", ".join(wrong)) if wrong else 0)
"""


PAPER = """import os, sys
from pathlib import Path
os.umask(0o077)
paper = Path(sys.argv[1])/"receipts.json"
part = paper.with_name(".receipts.part")
part.write_bytes(sys.stdin.buffer.read())
os.replace(part, paper)
"""


class Away(Refused):
    """No answer from remote host. What it was asked to do may have been done."""


def ssh(values, argv, data=b"", patience=PATIENCE, *, strict=False):
    command = cutover_plan.ssh(values, argv)
    if strict:
        command[1:1] = ["-T", "-oStrictHostKeyChecking=yes", "-oClearAllForwardings=yes", "-oUpdateHostKeys=no"]
    try:
        done = subprocess.run(command, input=data, capture_output=True, timeout=patience)
    except subprocess.TimeoutExpired:
        raise Away(f"{sites.current.remote.upper()} 没有回答，登录可能在等主人批准") from None
    if done.returncode == 255:
        raise Away(f"连不上 {sites.current.remote.upper()}：" + done.stderr.decode(errors="replace").strip()[-200:])
    return done


class Far:
    def __init__(self, values, folder, table):
        self.values, self.folder, self.table = values, folder, table
        site = sites.current
        self.label = site.remote.upper()
        self.root = Path(values[site.homes[site.remote]]) / site.relative
        self.name = str(self.root.parent / ("hotfix-" + table["to"]))
        self.asked = self.started = False       # something may have been started there by this run; it surely was
        self.state = None                       # how the last of it ended: done, failed or lost

    @property
    def rows(self):
        return self.table["rows"]

    def ssh(self, argv, data=b"", patience=PATIENCE):
        return ssh(self.values, argv, data, patience)

    def installed(self):
        """Read-only: every new file is there, and the paper that the remote installer leaves when it is through."""
        paper = f"{self.root.parent}/backup-{self.table['to']}/{DONE}"
        found = resident.look(sites.current.remote, [paper, *(row["target"] for row in self.rows)], [], self.values)["files"]
        wanted = {paper: digest(mark(self.table)), **{row["target"]: row["new"] for row in self.rows}}
        return all((found[target] or {"sha256": None}).get("sha256", "") == sha for target, sha in wanted.items())

    def files(self, either=False):
        """Read-only: every file there is what the older tag says, or, when an installation is continued, the newer one."""
        found = resident.look(sites.current.remote, [row["target"] for row in self.rows], [], self.values)["files"]
        wrong = []
        for row in self.rows:
            seen = found[row["target"]]
            seen = seen and (seen.get("sha256"), seen.get("mode"))
            good = [row["old"] and (row["old"], row["old_mode"])] + [row["new"] and (row["new"], row["mode"])] * either
            if seen not in good:
                wrong.append(row["target"])
        need(not wrong, f"{self.label} 上这些文件和预备时不同：\n  " + "\n  ".join(wrong))

    def clear(self):
        """Read-only: no short run there is stuck between its budget and its start. Neither version can go on with one. A person looks, and then gives it
        its receipt by its number: with one that holds by given_back.py it is no longer in the way."""
        text = inspect.getsource(hotfix_files.unclear) + "import json, sys\nprint(json.dumps(unclear(sys.argv[1])))"
        done = self.ssh(["/usr/bin/python3", "-IBS", "-c", text, f"{self.root}/{sites.current.remote}-eval/runs"])
        need(done.returncode == 0, f"查不了 {self.label} 的短票：" + done.stderr.decode(errors="replace").strip()[-300:])
        stuck = json.loads(done.stdout)
        if stuck:
            lacking = {row["run"] for row in self.lacking()}
            stuck = [run for run in stuck if run in lacking]
        need(not stuck, STUCK + "\n  ".join(f"{shlex.join(['/usr/bin/python3', '-IBS', str(give_program())])} {run} --go msg_xxxxxxxxxxxx" for run in stuck))

    def given(self, *words):
        """Read-only: given_back.py of the newer version, which need not be installed there. (nothing is in the way, what it said)"""
        done = self.ssh(["/usr/bin/python3", "-IBS", "-", *words], (self.folder / "given_back.py").read_bytes(), 60)
        need(done.returncode in (0, IN_THE_WAY), f"given_back.py {words[0]} 没查成：" + (done.stdout + done.stderr).decode(errors="replace").strip()[-1500:])
        return done.returncode == 0, done.stdout.decode().strip()

    def unsigned(self):
        """Read-only: every 16 GiB ticket there was given back, and none can still begin. It was signed without the word that the new programs ask for."""
        good, said = self.given("check", "--before")
        need(good, f"{self.label} 有 16 GiB 票没归还或还能起跑，先不装：\n" + said[-1500:])

    def lacking(self):
        """[{run, heavy, missing}] of the short tickets that have no receipt yet."""
        return json.loads(self.given("list")[1])

    def could(self, ends):
        """Read-only: (heavy, light) lines of those that cannot get their receipt from what the Mac has read."""
        rows = [json.loads(line) for line in self.given("try", base64.b64encode(ends).decode())[1].splitlines() if line.startswith("{")]
        need({row["run"] for row in rows} == set(json.loads(ends)["runs"]), "试算的不是这几张")
        return [[f"{row['run']}  {row['why']}" for row in rows if not row["can"] and row["heavy"] == heavy] for heavy in (True, False)]

    def receipts(self, ends, go, until):
        """Writes them, one after the other. One that cannot get its receipt is named and does no harm. A failure of the program does."""
        done = self.ssh(["/usr/bin/python3", "-IBS", "-c", PAPER, self.name], json.dumps({"go": go, "ends": json.loads(ends)}).encode())
        need(done.returncode == 0, "送不过去：" + done.stderr.decode(errors="replace").strip()[-300:])
        self.run("receipts", until)

    def send(self):
        given = {str(path.relative_to(self.folder)): base64.b64encode(path.read_bytes()).decode() for path in sorted(self.folder.rglob("*")) if path.is_file()}
        done = self.ssh(["/usr/bin/python3", "-IBS", "-c", RECEIVE, self.name], json.dumps(given).encode(), 90)
        need(done.returncode == 0, "送不过去：" + done.stderr.decode(errors="replace").strip()[-300:])

    def program(self, *words):
        done = self.ssh(["/usr/bin/python3", "-IBS", f"{self.name}/{script_name()}", *words])
        need(done.returncode == 0, f"{script_name()} {words[0]} 退出 {done.returncode}：" + (done.stdout + done.stderr).decode(errors="replace").strip()[-600:])
        return done.stdout

    def run(self, verb, until):
        """Start it once under a number and ask until it has ended. Losing the login only means waiting; Away when the time is up."""
        first, self.asked, self.started, self.state = not self.asked, True, False, "failed"
        try:
            self.follow(verb, f"{verb}-{time.time_ns()}", until)
            self.state = "done"
        except Away:
            self.state = "lost"
            raise
        except Refused:
            if first and not self.started:                      # Remote host said that it does not begin
                self.asked, self.state = False, None
            raise

    def follow(self, verb, token, until):
        gone, silent = 0, None
        while True:
            try:
                if not self.started:
                    self.program("start", verb, token)          # the same number twice starts it once
                    self.started = True
                row = json.loads(self.program("ask", token))
                silent = None
            except Away as error:
                if silent is None:
                    silent = time.time()
                    steps(f"{self.label}", f"{error}。最多等到 {time.strftime('%H:%M:%S', time.gmtime(min(until, silent + LOST)))}")
                if time.time() >= min(until, silent + LOST):
                    raise Away(f"等不到 {self.label}，那一半做到哪一步不知道") from None
                time.sleep(3)
                continue
            if row["end"] is not None:
                print(f"  {self.label}｜" + row["said"].strip().replace("\n", f"\n  {self.label}｜"), flush=True)
                need(row["end"] == 0, f"{self.label} 那一半没做成，原因在上面")
                return
            gone = 0 if row["alive"] else gone + 1
            need(gone < 5, f"{self.label} 那一半没做完就没了：" + row["said"].strip()[-600:])
            if time.time() >= until:
                raise Away(f"到时间了，{self.label} 那一半还没做完")
            time.sleep(2)

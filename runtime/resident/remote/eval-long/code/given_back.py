"""Has a ticket of ours been given back on NODEB? One answer for everybody who asks: the wait of a ticket of 16 GiB, the booking table, and the
person who installs. And the paper that says so.

Given back means that the lane's own papers hold, under the ticket's own number, for the same signed files and the same native job, and that there is
a receipt, runs/<run>/returned.json. The lane writes it last: the matcher is closed and was read back, the slot is free, and the native job is over or
never began. That its time is over, that nothing of it is seen alive, or that some file has the right name says nothing.

A short ticket from before there were receipts, or one that broke off, gets its receipt by hand, from the same evidence and one ticket at a time. This
file does that too. It runs by itself, also from a machine where it is not installed yet: ssh <NODEB> /usr/bin/python3 -IBS - WORDS < this file

    check                     the tickets of 16 GiB or more that are not given back or can still begin
    check --before            the same before the first installation: one that only lacks the receipt is named, but holds nothing up
    list                      JSON: every short ticket that is not given back, for `give_back.py history` on the Mac
    try ENDS                  for each ticket in ENDS: would `write` give it its receipt, and if not, why not. Writes nothing
    write RUN ENDS --go msg_x writes the receipt of this one; once it is there, says so and changes nothing

ENDS is what `give_back.py history` wrote, as an absolute path or in base64. write takes gate.lock and site.lock itself. A ticket about which something
stays unknown (see unsure) is refused, so that no batch takes it along. A person who names it adds --by-name to try or write; on the Mac give_back.py does.
It ends with 0 when all is well, with 10 when a ticket is in the way or does not get its receipt. Anything else is a failure of the program."""
import base64
import json
import os
import re
import sys
import time
from collections import namedtuple
from pathlib import Path

if __name__ == "__main__":
    sys.path[:0] = [str(Path.home() / "@@RESIDENT_DOTDIR@@/@@GENERATION@@" / name / "code") for name in ("eval-long", "nodeb-eval")]
from coexist import GEN, LONG
from order_model import MIB, RUN, SLOT, decode, digest, encode, matches
from protected_io import directory, read, save

HEAVY = 16384                                       # MiB, the same as in site_pool.py
RETURNED = "returned.json"
SHORT_END = {"schema", "run", "job", "contract", "slot", "outcome", "reason", "usage", "retention", "result", "finished_at"}
LONG_END = {"schema", "generation", "run", "job", "contract", "slot", "starts", "manifest_sha256", "outcome"}
NATIVE = ("globaljobid", "cirunid", "@@NAMESPACE@@contractsha256", "jobstatus", "numjobstarts", "remotehost", "lastremotehost")
RECEIPT = {"schema", "lane", "run", "job", "contract", "opening", "terminal", "native", "matcher", "at", "by"}
OK, HELD_UP, FAILED = 0, 10, 20
OLD = re.compile(r"\.(.+)\.old")                    # the signed papers of a Run while they are being replaced
PROC = Path("/proc")
FRESH = 1800                                        # seconds that what the Mac read may be old


class Missing(ValueError):
    """What of its papers is not there or does not hold."""


def need(ok, why):
    if not ok:
        raise Missing(why)


def paper(path, what):
    """(bytes, content) of a record as the lanes leave it: ours, one link, never to be written again."""
    try:
        raw = read(path, MIB, os.getuid(), 0o400)
        row = decode(raw)
    except FileNotFoundError:
        raise Missing("没有" + what) from None
    except (OSError, ValueError, RecursionError):
        raise Missing(what + "读不出") from None
    need(type(row) is dict, what + "读不出")
    return raw, row


def contract(base, run):
    """What permit() and accepted() call the contract of this ticket, from its signed files alone. The policy is not asked: it changes, and an old ticket
    stays the one that was signed."""
    names = ("request.json", "approval.json") if base.name == "nodeb-eval" else ("request.json", "approval.json", "long-grant.json")
    raws = [paper(base / "authority/approvals" / run / name, "签发文件")[0] for name in names]
    return digest(b"".join(raws) if base.name == "nodeb-eval" else encode([digest(raw) for raw in raws]))


BEGUN, UNBEGUN, UNCLEAR, ODD = "有起跑记录", "没有起跑记录", "起没起跑不明，没有终态", "起没起跑不明，终态却在"


def start(folder):
    """The runner writes the budget, then the marker, then it launches. With the budget alone nobody can say whether it began."""
    if os.path.lexists(folder / "native-running.json"):
        return BEGUN
    if not os.path.lexists(folder / "launch-budget.json"):
        return UNBEGUN
    return ODD if os.path.lexists(folder / "terminal.json") else UNCLEAR


def short_end(folder, same):
    """Its end, once it holds for this very ticket."""
    end = paper(folder / "terminal.json", "终态")[1]
    need(set(end) == SHORT_END and matches(end, dict(same, schema="@@NAMESPACE@@.eval-terminal/1", slot=SLOT)) and type(end["finished_at"]) is int
         and end["outcome"] in (("failed",) if start(folder) == UNBEGUN else ("ok", "failed")), "终态不合格")
    return end


def short(base, run):
    """An opening that never matched has no end. A start is written down before anything runs, and none is accepted after starts_by."""
    folder = base / "runs" / run
    opening = paper(folder / "armed.json", "开场记录")[1]
    same = dict(run=run, job=opening["job"], contract=contract(base, run))
    need(matches(opening["scope"], dict(run=run, contract=same["contract"])), "开场记录和签发文件不是同一张")
    began = start(folder)
    need(began in (BEGUN, UNBEGUN), "起没起跑不明：有起跑预算，没有起跑记录")
    if began == BEGUN:
        need(paper(folder / "native-running.json", "起跑记录")[1]["job"] == same["job"], "起跑记录是另一个作业的")
    if began == BEGUN or os.path.lexists(folder / "terminal.json"):
        short_end(folder, same)
    else:
        need(time.time() >= opening["starts_by"], "没有起跑，起跑窗还没过")


def long(base, run):
    """long_site.py writes the end only after it has seen the unit gone, and names in it the digest of the evidence."""
    folder = base / "runs" / run
    opening = paper(folder / "bound.json", "开场记录")[1]
    same = dict(generation=GEN, run=run, job=opening["job"], contract=contract(base, run))
    need(matches(opening, dict(run=run, binding_hash=same["contract"])), "开场记录和签发文件不是同一张")
    need(paper(folder / "closed.json", "关场记录")[1] == same, "关场记录是另一张的")
    end = paper(folder / "terminal.json", "终态")[1]
    need(set(end) == LONG_END and matches(end, dict(same, schema="@@NAMESPACE@@.long-result/1", slot=LONG)) and type(end["starts"]) is int and end["starts"] in (0, 1)
         and end["outcome"] in ("ok", "failed"), "终态不合格")
    if os.path.lexists(folder / "abandon-evidence.json"):
        raw, evidence = paper(folder / "abandon-evidence.json", "退出证据")
        whole = matches(evidence, dict(same, starts=end["starts"], abandoned=True)) and end["outcome"] == "failed"
    else:
        raw, evidence = paper(folder / "custody.json", "退出证据")
        owner, gone = (paper(folder / name, "退出证据")[1] for name in ("owner.json", "exit-evidence.json"))
        whole = (evidence["owner"] == owner and matches(owner, dict(same, starts=end["starts"])) and matches(gone, dict(same, invocation_id=owner["invocation_id"]))
                 and type(gone["ok"]) is bool and (gone["ok"] or end["outcome"] == "failed"))
    need(whole and digest(raw) == end["manifest_sha256"], "退出证据和终态对不上")


Lane = namedtuple("Lane", "word papers opening scope contract grant last slot")      # last: the last second to begin, as the grant calls it
LANES = {"nodeb-eval": Lane("短", short, "armed.json", lambda row: row["scope"], "contract", "approval.json", "not_after", SLOT),
         "eval-long": Lane("长", long, "bound.json", lambda row: row, "binding_hash", "long-grant.json", "cutoff", LONG)}


def bound(base, run):
    """(what a receipt names, the end): this ticket, this native job, this opening, and the end that is there now."""
    lane, folder = LANES[base.name], base / "runs" / run
    raw, row = paper(folder / lane.opening, "开场记录")
    end = paper(folder / "terminal.json", "终态") if os.path.lexists(folder / "terminal.json") else (None, None)
    need(lane.scope(row)["run"] == run, "开场记录是另一张的")
    return dict(schema="@@NAMESPACE@@.returned/1", lane=base.name, run=run, job=row["job"], contract=lane.scope(row)[lane.contract], opening=digest(raw),
                terminal=None if end[0] is None else digest(end[0])), end[1]


def proven(base, run, note):
    """Does this receipt hold for the ticket whose papers lie here?"""
    (about, end), slot = bound(base, run), LANES[base.name].slot
    native, by_hand = note["native"], note["by"] == "hand"
    need(set(note) == RECEIPT | ({"go", "seen"} if by_hand else set()) and note["by"] in ("lane", "hand") and type(note["at"]) is int
         and all(type(note[name]) is type(value) and note[name] == value for name, value in about.items()), "归还回执不是这一张、这一次开场的")
    need(note["matcher"] == dict(slot=slot, state="Unclaimed", activity="Idle", closed=True), "闸门没有关好，或槽还占着")
    starts, status = native["numjobstarts"], native["jobstatus"]
    need(set(native) == {*NATIVE, "source", "at"} and native["globaljobid"] == about["job"] and native["cirunid"] == run
         and native["@@NAMESPACE@@contractsha256"] == about["contract"] and type(starts) is int and type(status) is int and type(native["at"]) is int
         and native["source"] in ("queue", "history"), "原生作业不是这一个")
    need(not native["remotehost"], "原生作业还占着槽")
    if by_hand or end is not None:
        need(status in (3, 4), "原生作业还没有结束")
        need(starts == (end["starts"] if base.name == "eval-long" else 1) or by_hand and end is None and starts == 0, "原生起跑次数对不上")
        need(native["lastremotehost"] == (slot if starts else None), "原生作业用的不是这个槽")
    else:
        need(starts == 0 and status in (1, 3, 5) and not native["lastremotehost"], "没有终态，原生记录又不是零起跑")
    if by_hand:
        need(re.fullmatch(r"msg_[0-9a-f]{12}", note["go"]) and native["source"] == "history" and note["seen"]["left"] == []
             and note["seen"]["start"] == start(base / "runs" / run), "补的回执缺证据")
        need(starts == 1 or note["seen"]["start"] == UNBEGUN, "原生记录说没有起跑过，这里却有起跑留下的东西")


def missing(base, run, before=False):
    """None if it was given back, else what is missing. `before` is the question from before there were receipts."""
    try:
        folder = directory(base / "runs" / run, os.getuid())
        note = paper(folder / RETURNED, "归还回执")[1] if os.path.lexists(folder / RETURNED) else None
        if note is None or note["by"] != "hand":    # one that was written by hand stands for papers that will never come
            LANES[base.name].papers(base, run)
        if note is not None or not before:
            need(note is not None, "没有归还回执")
            proven(base, run, note)
    except Missing as why:
        return str(why)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "回件的格式不对"
    return None


def hand_in(base, run, native, slot):
    """The lane writes the receipt. It has just closed the matcher and read it back, and holds site.lock. `slot` is what the running startd said then."""
    try:
        about, _ = bound(base, run)
        folder = base / "runs" / run
        if not os.path.lexists(folder / RETURNED):
            need(type(native) is dict, "没有原生作业的证据")
            LANES[base.name].papers(base, run)
            note = dict(about, native=native, matcher=dict(slot=slot["Name"], state=slot["State"], activity=slot["Activity"], closed=True), at=int(time.time()), by="lane")
            proven(base, run, note)
            save(folder / RETURNED, note)
        why = missing(base, run)
    except Missing as problem:
        why = str(problem)
    except (KeyError, TypeError, AttributeError):
        why = "回件的格式不对"
    return dict(returned=True) if why is None else dict(returned=False, missing=why)


def opened(folder):
    """An empty folder is made when a long ticket is signed. One that is called .unused-1 was set aside by the lane, after it saw that nothing began."""
    return folder.is_dir() and not re.fullmatch(r".*\.unused-[0-9]+", folder.name) and any(folder.iterdir())


def standing(base, before=False):
    """(folder, what is missing) of each ticket that was opened and is not given back."""
    for folder in sorted(directory(base / "runs", os.getuid()).iterdir()):
        why = opened(folder) and missing(base, folder.name, before)
        if why:
            yield folder, why


def cut_short(base):
    """The Runs of which there is a .<run>.old, because the replacement of their signed papers was cut short (receive.py). Nothing else is looked at,
    neither what is in it nor whether the Run has begun: until receive.py has cleared it away, no reader goes on. After that the entry judges."""
    aside = (OLD.fullmatch(folder.name) for folder in sorted(directory(base / "authority/approvals", os.getuid()).iterdir()))
    return [found[1] for found in aside if found]


def heavy(base, run):
    """By what NODEB wrote down when it opened the ticket and by what was signed, the larger of the two. If neither says how much it may take, it is heavy."""
    lane, sizes = LANES[base.name], []
    for path, scope in ((base / "runs" / run / lane.opening, lane.scope), (base / "authority/approvals" / run / "request.json", lambda row: row)):
        try:
            row = scope(paper(path, "记录")[1])
            size = (row["limits"] if "limits" in row else row)["memory_mib"]
            need(row["run"] == run and type(size) is int, "不是这一张的")
            sizes.append(size)
        except (ValueError, KeyError, TypeError):
            continue
    return not sizes or max(sizes) >= HEAVY


# ---------------------------------------------------------------- what of a ticket is still there

def names(base, run):
    """What its units and its container are called. None of these names is used twice."""
    if base.name == "eval-long":
        return {run, "@@NAMESPACE@@-eval-long-" + digest(run.encode())[:24] + ".service"}
    found, folder = {run, "@@NAMESPACE@@-eval-watch-" + digest(run.encode())[:20] + ".service"}, base / "runs" / run
    cluster = re.fullmatch(r"[^#]*#([1-9][0-9]*)\.0#[0-9]+", str(paper(folder / "armed.json", "开场记录")[1]["job"]))
    need(cluster, "开场记录里没有作业号")
    found |= {f"@@NAMESPACE@@-{kind}-{cluster[1]}.service" for kind in ("job", "score", "@@SOLVER_UNIT_KIND@@")}
    if os.path.lexists(folder / "container.json"):
        found.add(paper(folder / "container.json", "容器记录")[1]["id"])
    return found


def alive(tickets):
    """{run: what of it lives}, for {run: its names}. One look at the containers and one at the processes, however many tickets there are."""
    from site_adapter import docker
    seen = [("容器", line) for line in docker(None, "ps", "--no-trunc", "--filter", "label=@@NAMESPACE@@.eval", "--format", '{{.Label "@@NAMESPACE@@.eval"}} {{.ID}}').decode().splitlines()]
    for place in (PROC / name for name in os.listdir(PROC) if name.isdigit()):
        try:
            if place.stat().st_uid == os.getuid():
                seen += [("进程 " + place.name, line) for line in (place / "cgroup").read_text().splitlines()]
        except (FileNotFoundError, ProcessLookupError):
            continue
    said = {run: sorted({what for what, line in seen if any(name in re.split(r"[\s/:]|docker-|\.scope", line) for name in mine)}) for run, mine in tickets.items()}
    return {run: what for run, what in said.items() if what}


# ---------------------------------------------------------------- a receipt by hand, for a short ticket

class ByHand:
    """The evidence that is the same for every ticket is read once."""

    def __init__(self, root, ends):
        import site_runner
        self.lane, self.base, self.now = site_runner, root / "nodeb-eval", int(time.time())
        need(set(ends) == {"schema", "at", "runs"} and ends["schema"] == "@@NAMESPACE@@.native-ends/1" and type(ends["at"]) is int and type(ends["runs"]) is dict, "ENDS 的格式不对")
        need(-60 <= self.now - ends["at"] < FRESH, "ENDS 是半小时以前取的，请重新取")
        self.ends = ends
        view = decode(site_runner.engine("exec", "--user", "64:64", site_runner.live_ep(), "/usr/bin/python3", "-IBS", "/opt/@@NAMESPACE@@/eval_reload.py", "probe"))
        closed = site_runner.gate_bytes(site_runner.CLOSED)
        loaded = dict(line.split(" = ", 1) for line in closed.decode().splitlines())
        shut = read(site_runner.GATE, 4096, os.getuid(), 0o444) == closed and view["gate"] == loaded
        self.matcher = dict(slot=view["slot"]["Name"], state=view["slot"]["State"], activity=view["slot"]["Activity"], closed=shut)

    def native(self, run, job):
        row = self.ends["runs"].get(run)
        need(type(row) is dict and set(row) == {"queue", "history"}, "ENDS 里没有这一张")
        need(row["queue"] == [], "原生队列里还有它")
        mine = [one for one in row["history"] if one.get("globaljobid") == job]
        need(mine, "原生历史里查不到这个作业，不当成已结束")
        need(len(mine) == 1, "原生历史里有两条同号的")
        return dict({name: mine[0].get(name) for name in NATIVE}, source="history", at=self.ends["at"])

    def units(self, called):
        raw = self.lane.call(["/usr/bin/systemctl", "--user", "list-units", "--all", "--plain", "--no-pager", "--no-legend", "--", *sorted(n for n in called if n.endswith(".service"))])
        return ["单元 " + line.split()[0] for line in raw.decode().splitlines() if line.strip()]

    def containers(self, run):
        """(what may still run or begin again, what is over and only kept)"""
        found = self.lane.engine("ps", "--all", "--no-trunc", "--quiet", "--filter", "label=@@NAMESPACE@@.eval=" + run).decode().split()
        rows = decode(self.lane.engine("inspect", "--type", "container", *found)) if found else []
        need([row["Id"] for row in rows] == found, "容器查不全")
        kept = [dict(id=row["Id"], state=row["State"]["Status"], restart=row["HostConfig"]["RestartPolicy"]["Name"], exit_code=row["State"]["ExitCode"],
                     finished_at=row["State"]["FinishedAt"]) for row in rows]
        return [f"容器 {row['id'][:12]}（{row['state']}，重启策略 {row['restart']}）" for row in kept if (row["state"], row["restart"]) != ("exited", "no")], kept

    def note(self, run, go):
        """The receipt, once every single thing was seen."""
        about, end = bound(self.base, run)
        folder = self.base / "runs" / run
        try:
            signed = contract(self.base, run)
            need(signed == about["contract"], "开场记录和签发文件不是同一张")
        except Missing as why:
            need(str(why) == "没有签发文件", str(why))
            signed = None                           # the native job names its contract as well, see proven()
        if end is not None:
            short_end(folder, dict(run=run, job=about["job"], contract=about["contract"]))
        else:
            need(self.now >= paper(folder / "armed.json", "开场记录")[1]["return_by"], "没有终态，归还时间也还没到")
        if start(folder) == BEGUN:
            need(paper(folder / "native-running.json", "起跑记录")[1]["job"] == about["job"], "起跑记录是另一个作业的")
        called = names(self.base, run)
        left, kept = self.containers(run)
        left += self.units(called) + alive({run: called}).get(run, [])
        need(not left, "还有它的东西：" + "、".join(left)[:200])
        note = dict(about, native=self.native(run, about["job"]), matcher=self.matcher, at=int(time.time()), by="hand", go=go,
                    seen=dict(left=left, stopped_containers=kept, looked_for=sorted(called), signed_files=signed is not None, start=start(folder)))
        proven(self.base, run, note)
        return note

    def why_not(self, run, named):
        """None if it could get its receipt."""
        if not opened(self.base / "runs" / run):
            return "没有开过场，不用补"
        if not named and unsure(self.base, run):
            return "只能由人点名补：" + unsure(self.base, run)
        try:
            self.note(run, "msg_" + "0" * 12)
        except Missing as why:
            return str(why)
        except (KeyError, TypeError, AttributeError):
            return "回件的格式不对"
        return None


def unsure(base, run):
    """What stays unknown about this ticket even with all the evidence, or None. Then only a person who names it may give it a receipt."""
    if start(base / "runs" / run) not in (BEGUN, UNBEGUN):
        return start(base / "runs" / run)
    try:
        contract(base, run)
    except Missing as why:
        return str(why)
    return None


def ends_of(word):
    raw = Path(word).read_bytes() if word.startswith("/") else base64.b64decode(word, validate=True)
    return decode(raw)


# ---------------------------------------------------------------- commands

def rows(root, now, before=False):
    """(does it hold up an installation?, line)"""
    for name, lane in LANES.items():
        base, word = root / name, lane.word
        for folder, why in standing(base):
            if heavy(base, folder.name):
                papers = missing(base, folder.name, before=True) if before else why
                yield (True, f"{word}  {folder.name}  开过场，没有归还：{papers}") if papers else (False, f"{word}  {folder.name}  只缺归还回执，要补")
        for run in cut_short(base):
            yield True, f"{word}  .{run}.old  换签没做完，原票还没改回去"
        for folder in sorted(directory(base / "authority/approvals", os.getuid()).iterdir()):
            if OLD.fullmatch(folder.name) or opened(base / "runs" / folder.name):
                continue
            try:
                until, size = paper(folder / lane.grant, "签发文件")[1][lane.last], paper(folder / "request.json", "签发文件")[1]["limits"]["memory_mib"]
                if until > now and size >= HEAVY:
                    yield True, f"{word}  {folder.name}  {size} MiB  已签，还没开场，最晚 {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(until))} UTC 起跑"
            except (ValueError, KeyError, TypeError) as why:
                yield True, f"{word}  {folder.name}  签发文件读不明白：{why if isinstance(why, Missing) else type(why).__name__}"


def check(root, before):
    found = list(rows(root, int(time.time()), before))
    stop = sum(holds for holds, _ in found)
    for _, line in found:
        print(line)
    print(f"有 {stop} 张，先不装" if stop else "没有还没归还、或者还能起跑的 16 GiB 票，可以装" + (f"；{len(found)} 张要补归还回执" if found else ""))
    return HELD_UP if stop else OK


def listed(root):
    base = root / "nodeb-eval"
    print(json.dumps([dict(run=folder.name, heavy=heavy(base, folder.name), missing=why, unsure=unsure(base, folder.name)) for folder, why in standing(base)], ensure_ascii=False))
    return OK


def attempt(root, ends, named):
    hand, bad = ByHand(root, ends), 0
    for run in sorted(ends["runs"]):
        there = missing(hand.base, run) is None
        why = None if there else hand.why_not(run, named)
        bad += why is not None
        print(json.dumps(dict(run=run, heavy=heavy(hand.base, run), there=there, can=why is None, why=why), ensure_ascii=False))
    print(f"{len(ends['runs'])} 张里有 {bad} 张补不上" if bad else f"{len(ends['runs'])} 张都能补上或已经有了")
    return HELD_UP if bad else OK


def write(root, run, ends, go, named):
    need(re.fullmatch(r"msg_[0-9a-f]{12}", go) and RUN.fullmatch(run), "票号或放行号的写法不对，放行号是 msg_ 加 12 位")
    base = root / "nodeb-eval"
    import site_pool
    import site_runner
    with site_runner.site_lock(), site_pool.transaction():      # in the order of the short lane
        if missing(base, run) is None:
            print(run + "  已经有归还回执，没有改动")
            return OK
        hand = ByHand(root, ends)
        try:
            need(opened(base / "runs" / run), "没有开过场，不用补")
            need(not os.path.lexists(base / "runs" / run / RETURNED), "已有一份归还回执，但它不合格")
            need(named or unsure(base, run) is None, "只能由人点名补：" + str(unsure(base, run)))
            note = hand.note(run, go)
        except Missing as why:
            print(f"{run}  补不上：{why}")
            return HELD_UP
        save(base / "runs" / run / RETURNED, note)
        why = missing(base, run)
        if why is not None:
            raise RuntimeError("写下去的回执读回来不合格：" + why)
    print(run + "  归还回执已补，读回一致")
    return OK


def main(words, root=None):
    root = root or Path.home() / "@@RESIDENT_DOTDIR@@" / GEN
    if words[:1] == ["check"] and words[1:] in ([], ["--before"]):
        return check(root, len(words) == 2)
    if words == ["list"]:
        return listed(root)
    if words[:1] == ["try"] and len(words) > 1 and words[2:] in ([], ["--by-name"]):
        return attempt(root, ends_of(words[1]), len(words) == 3)
    if words[:1] == ["write"] and words[3:4] == ["--go"] and len(words) > 4 and words[5:] in ([], ["--by-name"]):
        return write(root, words[1], ends_of(words[2]), words[4], len(words) == 6)
    print(__doc__, file=sys.stderr)
    return FAILED


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as problem:                    # a number of its own: neither "all is well" nor "a ticket is in the way"
        print("程序出错，没有查成：" + type(problem).__name__ + ": " + str(problem)[:300], file=sys.stderr)
        sys.exit(FAILED)

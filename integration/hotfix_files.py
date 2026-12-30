"""The files of one hotfix on one machine: compare, keep, replace, put back. Standard library only: a copy goes to the remote host beside table.json.

table.json is made by `integration.hotfix prepare` from two tags. Each row has a target, the mode, the digest before (null: a new file) and
after (null: the file goes), and the name of the new bytes in files/."""
import hashlib
import json
import os
from pathlib import Path
import stat


STUCK = "远端节点上这些短票说不清起没起跑。找人看过，再逐张补上归还回执，补好就不再拦：\n  "
DONE = "installed"          # in the folder of the remote host's backup, once everything of that machine is through


def changes_seat_unit(rows):
    return any(row.get("seat_unit") is True and row["service"] == "site" for row in rows)


class Refused(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def seen(path):
    """(digest, mode) of a plain file of ours, or None if there is nothing."""
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and path.resolve() == path, f"不是我们自己的普通文件：{path}")
    return digest(path.read_bytes()), "%04o" % stat.S_IMODE(info.st_mode)


def load(folder):
    table = json.loads((Path(folder) / "table.json").read_bytes())
    need(table["schema"] == "agent-infra.hotfix/1", "table.json 不是这个程序写的")
    return table


def paper(table):
    return f"{table['to']} {table['commit']}\n".encode()


def payload(folder, row):
    raw = (Path(folder) / "files" / row["file"]).read_bytes()
    need(digest(raw) == row["new"], f"新文件的摘要不对：{row['target']}")
    return raw


def before(row):
    return None if row["old"] is None else (row["old"], row["old_mode"])


def after(row):
    return None if row["new"] is None else (row["new"], row["mode"])


def check(folder, installed=False, either=False):
    """Every file is what the older tag says, or the newer one if installed, or one of the two. All differences at once."""
    rows, wrong = load(folder)["rows"], []
    for row in rows:
        if row["new"] is not None:
            payload(folder, row)
        found, wanted = seen(row["target"]), after(row) if installed else before(row)
        if found != wanted and not (either and found in (before(row), after(row))):
            wrong.append(f"{row['target']}：线上 {found or '没有'}，应为 {wanted or '没有'}")
        need(Path(row["target"]).parent.is_dir(), f"目录不在：{Path(row['target']).parent}")
    need(not wrong, "线上和预备时不同：\n  " + "\n  ".join(wrong))
    return len(rows)


def sync(folder):
    handle = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def put(target, raw, mode, inplace=False):
    """Whole or not at all. inplace keeps the inode, for a single file that a running container has mounted: a new inode would vanish inside."""
    target = Path(target)
    if inplace and target.exists():
        with open(target, "r+b") as out:
            out.write(raw)
            out.truncate()
            out.flush()
            os.fsync(out.fileno())
        os.chmod(target, int(mode, 8))
    else:
        spare = target.with_name("." + target.name + ".hotfix")
        spare.unlink(missing_ok=True)
        with os.fdopen(os.open(spare, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
            out.write(raw)
            os.fchmod(out.fileno(), int(mode, 8))
            out.flush()
            os.fsync(out.fileno())
        os.replace(spare, target)
    sync(target.parent)


def kept(store, number):
    return Path(store) / ("%03d" % number)


def backup(folder, store, extra=()):
    """The bytes of before, and files that a service writes by itself at the start (extra). Read back before anything is replaced.
    It gets its name last, so a folder of that name is always whole."""
    whole = Path(store)
    need(whole.parent.is_dir(), f"放备份的目录不在：{whole.parent}")
    need(not os.path.lexists(whole), f"已经有这一版的备份：{whole}")
    table, store = load(folder), whole.with_name(whole.name + ".part")
    if store.is_dir() and not store.is_symlink():               # cut off while it was being written; nothing was replaced then
        for path in store.iterdir():
            path.unlink()
        store.rmdir()
    store.mkdir(mode=0o700)
    others = []
    for number, target in enumerate([row["target"] for row in table["rows"]] + [str(path) for path in extra]):
        found = seen(target)
        if number >= len(table["rows"]):
            others.append({"target": target, "was": found})
        if found:
            put(kept(store, number), Path(target).read_bytes(), "0400")
            need(seen(kept(store, number))[0] == found[0], f"备份读回不同：{target}")
    put(store / "backup.json", (json.dumps({"schema": "agent-infra.hotfix-backup/1", "from": table["from"], "to": table["to"], "rows": table["rows"],
                                            "extra": others}, ensure_ascii=False, indent=1) + "\n").encode(), "0400")
    os.rename(store, whole)
    sync(whole.parent)


def begun(folder, store):
    """There is a backup, and it is the one of this very installation: going on and going back are both possible."""
    if not os.path.lexists(store):
        return False
    paper, rows = json.loads((Path(store) / "backup.json").read_bytes()), load(folder)["rows"]
    need(paper["rows"] == rows, f"这个备份不是这一次安装的：{store}")
    for number, row in enumerate(rows):
        need(row["old"] is None or seen(kept(store, number))[0] == row["old"], f"备份坏了，什么都没动：{row['target']}")
    return True


def place(folder):
    """New files first, so that no program meets an import that is not there yet. What goes, goes last. What is there already stays."""
    rows = load(folder)["rows"]
    for row in sorted(rows, key=lambda row: (row["new"] is None, row["old"] is not None)):
        if seen(row["target"]) == after(row):
            continue
        need(seen(row["target"]) == before(row), f"换到这里时变了，没有动它：{row['target']}")
        if row["new"] is None:
            Path(row["target"]).unlink()
            sync(Path(row["target"]).parent)
        else:
            put(row["target"], payload(folder, row), row["mode"], row["inplace"])
    check(folder, installed=True)


def restore(folder, store):
    """Can be given again after it was cut off. A file with bytes of neither version belongs to somebody else: nothing is touched then."""
    folder, store = Path(folder), Path(store)
    need(begun(folder, store), f"没有备份：{store}")
    paper, rows = json.loads((store / "backup.json").read_bytes()), load(folder)["rows"]
    for row in rows:
        found = seen(row["target"])
        need(found is None and None in (row["old"], row["new"]) or found and found[0] in (row["old"], row["new"]), f"既不是旧版也不是新版，什么都没动：{row['target']}")
    for number, row in sorted(enumerate(rows), key=lambda pair: pair[1]["old"] is None):       # the new ones go last
        if row["old"] is not None:
            put(row["target"], kept(store, number).read_bytes(), row["old_mode"], row["inplace"])
        elif os.path.lexists(row["target"]):
            Path(row["target"]).unlink()
            sync(Path(row["target"]).parent)
    for number, row in enumerate(paper["extra"], len(rows)):
        if row["was"]:
            put(row["target"], kept(store, number).read_bytes(), row["was"][1])
    check(folder)


def unclear(runs):
    """Short runs on the remote host of which nobody can say whether they began: the budget is there, which is written just before the start marker, and the marker is not.
    Alone in here, because the Mac also sends it over by itself."""
    from pathlib import Path
    return sorted(run.name for run in Path(runs).iterdir() if (run / "launch-budget.json").exists() and not (run / "native-running.json").exists())


def steps(name, words):
    """Print where it is, so that the last line of a run that stopped names the place."""
    print(f"[{time_now()}] {name}：{words}", flush=True)


def time_now():
    import time
    return time.strftime("%H:%M:%S", time.gmtime())


def report(run, done, back):
    """Run it and end with one plain line. 0 only if everything was done."""
    try:
        run()
    except (Exception, SystemExit, KeyboardInterrupt) as error:
        print(f"原因：{type(error).__name__} {error}\n{back()}", flush=True)
        return 1
    print(done, flush=True)
    return 0

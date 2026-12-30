"""One end of the cold start, sent on the standard input behind one line that sets SITE, ACTION, Q and HOT_HOST.
It answers with one line of JSON. A failure is one line too: its kind and where it was. What the error says is not sent:
it can hold identity material."""
import contextlib, fcntl, hashlib, io, json, os, runpy, stat, sys, time, traceback
from pathlib import Path


def hot_host():
    """hot-host.py as it is, and what it says when it only looks: it has then checked the code, the locator and both relays."""
    space = {"__name__": "hot_host"}
    exec(compile(HOT_HOST, "hot-host.py", "exec"), space)
    keep_in, keep_argv, out = sys.stdin, sys.argv, io.StringIO()
    sys.stdin, sys.argv = io.TextIOWrapper(io.BytesIO(json.dumps(Q).encode())), ["hot-host.py", SITE, "inspect"]
    try:
        with contextlib.redirect_stdout(out):
            space["main"]()
    finally:
        sys.stdin, sys.argv = keep_in, keep_argv
    return space, json.loads(out.getvalue())


def names(folder):
    """What is in it. A folder that is not there or cannot be read is a failure, never an empty list."""
    if not stat.S_ISDIR(os.lstat(folder).st_mode):
        raise ValueError("运行目录不是目录")
    return sorted(os.listdir(folder))


def look():
    """Nothing is changed. Both relays, what they have loaded, and the run folders of this end."""
    space, row = hot_host()
    home = Path(space["SITE"][SITE][1]); root = home/"@@RESIDENT_DOTDIR@@"/space["GEN"]
    row["pointer_file"] = hashlib.sha256(space["private"](root/"transport/hot-epochs.json")).hexdigest()
    row["runs"] = names(home/Q["runs"][SITE])
    row["long_runs"] = names(root/"eval-long/runs") if SITE == "nodeb" and os.path.lexists(root/"eval-long") else None
    row["long_empty"] = [run.name for run in map((root/"eval-long/runs").joinpath, row["long_runs"] or ()) if run.is_dir() and not run.is_symlink() and not any(run.iterdir())]
    return row


def select(held):
    """Make the new batch the only TLS identity of this end. The relays read the file themselves, nothing is restarted."""
    space, seen = hot_host()
    need, private, keep = space["need"], space["private"], space["keep"]
    uid, home = space["SITE"][SITE]; root, batch, proof = Path(home)/"@@RESIDENT_DOTDIR@@"/space["GEN"]/"transport", Q["batch"], Q["pair"]
    held.append(os.open(root/".hot-rotation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600))
    fcntl.flock(held[0], fcntl.LOCK_EX | fcntl.LOCK_NB)
    pointer = root/"hot-epochs.json"; old, now = json.loads(private(pointer)), int(time.time())
    need(old == seen["pointer"], "the pointer changed meanwhile")
    if old["active"] == batch and len(old["epochs"]) == 1:
        return seen
    need(proof["generation"] == space["GEN"] and proof["batch"] == batch and proof["port"] == 19641 and proof["lanes"] == ["C", "S", "E"], "not the reviewed lanes")
    need(now+120 < Q["transport_end"] <= proof["not_after"] <= seen["locator_end"] and all(e["issued_at"] < Q["issued_at"] for e in old["epochs"]), "not a newer batch")
    where = root/("hot-"+batch); where.mkdir(mode=0o700, exist_ok=True)
    need(where.resolve(strict=True) == where and where.stat().st_uid == uid and stat.S_IMODE(where.stat().st_mode) == 0o700, "batch folder")
    pair, profile = where/"tls-pair.json", root/("hot-"+batch+".json")
    keep(pair, proof)
    keep(profile, {**proof["profiles"][SITE], "generation": space["GEN"], "site": SITE, "tls_uid": uid, "gateway_uid": uid, "stop_file": str(root/"STOP"), "not_after": Q["transport_end"]})
    leaf = {"batch": batch, "profile": str(profile), "issued_at": Q["issued_at"], "expires_at": proof["not_after"], "transport_not_after": Q["transport_end"], "pair": str(pair),
            "pair_sha256": hashlib.sha256(private(pair)).hexdigest()}
    keep(where/"cold.json", {**old, "active": batch, "epochs": [leaf]})
    runpy.run_path(str(root/"hot-code/phase-pointer.py"))["publish"](pointer, private(where/"cold.json"), root/("hot-"+batch+"-cold-prior.json"))
    return {**seen, "pointer": json.loads(private(pointer))}


def main():
    held = []
    try:
        print(json.dumps({"look": look, "select": lambda: select(held)}[ACTION](), sort_keys=True))
    except Exception as error:
        print(json.dumps({"failed": type(error).__name__, "at": [[f.filename, f.lineno] for f in traceback.extract_tb(error.__traceback__)][-8:]}))
        sys.exit(3)
    finally:
        for fd in held:
            os.close(fd)


if __name__ == "__main__":
    main()

#!/usr/bin/python3 -IBS
"""核对并换掉开发位管理账里的旧席位令摘要。在 Mac 的仓库目录里跑。

    /usr/bin/python3 -IBS runtime/recovery/seat_order_identity.py --site-dir SITE --from 摘要
    /usr/bin/python3 -IBS runtime/recovery/seat_order_identity.py --site-dir SITE --from 摘要 --go 放行号

新摘要取本机已激活的安装。退回旧版并激活后，也用这两条命令，--from 填回退前的新版摘要。
退出码 0 可以换、已经换好或不用换，10 条件不符，20 读写或锁出错。
"""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys


MAX_STATE = 16 * 1024**2
READ_ERRORS = (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


def installed_order():
    """Reuse the installer's calculation and verify the activation it sealed."""
    from lf_home_files import ROOT, build_image, read_bytes
    from lf_protocol import digest, encode, need
    from lf_seat_pin import SEAT_ORDER
    order, inventory = build_image()
    need(order["seat_order_sha256"] == SEAT_ORDER, "本机席位令与批准摘要不同")
    stamp = dict(order_sha256=digest(order), inventory_sha256=digest(inventory))
    image = ROOT/"images"/digest(stamp)
    for name, value in (("sealed", stamp), ("order", order), ("inventory", inventory)):
        need(read_bytes(image/(name+".json"), 2**20) == encode(value), "本机席位令尚未激活或与封签不同")
    return order


def queue(order):
    from lf_home_files import ADMIN
    from lf_protocol import fields, need
    from supervisor import Supervisor
    sup = Supervisor(ADMIN)
    sup.whole_rounds = True                                    # one bounded native read, no timeout retry
    need(fields(sup.p, dict(generation=order["generation"], submit_container_id=order["submit_id"],
                           cm_container_id=order["cm_id"], schedd_start=order["schedd_start"])), "另一套调度器")
    sup.schedd()
    return sup.queue()


def migrate(control, management, lock, load_order, read_queue, expected, go=None):
    from lf_control_v1 import TERMINAL
    from lf_deploy import create
    from lf_home_files import read_bytes
    from lf_protocol import GEN, RUN, SHA, SLOTS, profile, decode, digest, encode, isint, need, same, valid

    need(valid(expected, SHA), "--from 要填 64 位小写十六进制摘要")
    need(go is None or valid(go), "放行号不合规")
    # The driver holds this same lock across each round, including offer and discard.
    with lock("admission.lock"), control.transaction() as c:
        with management.transaction() as m:
            order = load_order()
            site, = SLOTS
            wanted = dict(site=site, generation=GEN, change=order["change_id"], order=order["seat_order_sha256"])
            need(valid(wanted["order"], SHA) and valid(wanted["change"]), "安装身份不合规")
            budget = m.get("admin_budget") or {}
            identity = budget.get("identity") or {}
            offer, retired = m.get("offer_intent"), c.get("retired_plans", {})
            matched = same({k:v for k,v in identity.items() if k != "order"},
                           {k:v for k,v in wanted.items() if k != "order"})
            current = identity.get("order")
            already = matched and current == wanted["order"]
            print("现在的管理记录：", encode(budget).decode().strip())
            print("安装的身份：", encode(wanted).decode().strip(), "待收的准备号：", offer)
            checks = [
                ("site、generation、change 与安装一致", matched),
                ("旧摘要等于 --from 或已经是安装摘要", current == expected or already),
                ("管理连接计数有效", isint(budget.get("count"), 0, 128)),
                ("所有分配已关闭", all(r["state"] in TERMINAL for r in c["allocations"].values())),
                ("没有准备号，或准备号已在 retired_plans",
                 offer in (None, "") or (valid(offer, RUN) and type(retired) is dict and offer in retired)),
            ]
            try:
                rows = read_queue(order)
                quiet = not any(r.get("ciworkload") == profile({"site": site})
                                or r.get("remotehost") == SLOTS[site]
                                or str(r.get("cirunid", "")).startswith(f"lf-{site}-") for r in rows)
            except READ_ERRORS as exc:
                print("调度器未核实：", type(exc).__name__)
                quiet = False
            checks.append(("调度队列没有开发位作业", quiet))
            for label, ok in checks:
                print(("通过" if ok else "未过") + "　" + label)
            if already:
                print("不用换")
                return 0
            if not all(ok for _, ok in checks):
                print("没换：准入条件没过")
                return 10
            if go is None:
                print("可以换，加 --go 放行号")
                return 0
            raw = read_bytes(management.path, MAX_STATE, 0o600)
            need(same(decode(raw), m), "锁内读到的管理账不同")
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
            backup = management.path.with_name("state.before-seat-order-"+stamp+".json")
            create(backup, 0o600, raw)
            saved = read_bytes(backup, MAX_STATE, 0o600)
            need(saved == raw, "备份与原件不一致")
            print("放行号", go)
            print("改前 sha256", digest(raw))
            print("备份 sha256", digest(saved), backup)
            identity["order"] = wanted["order"]
            after = encode(m)
        seen = read_bytes(management.path, MAX_STATE, 0o600)
        need(seen == after, "提交后读回的管理账不同")
        print("改后 sha256", digest(seen))
        print("已换席位令摘要")
        return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--from", dest="expected", required=True, metavar="旧摘要")
    parser.add_argument("--go", metavar="放行号")
    from integration import sites
    parser.add_argument("--site-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    site = sites.select(args.site_dir)
    live = site.manifest["places"]["dev-slot-home"]["to"]
    if not live.startswith("~/") or ".." in Path(live).parts:
        raise ValueError("开发位控制目录必须位于当前用户家目录")
    sys.path.insert(0, str(Path(live).expanduser()))
    from lf_home_files import operator, exclusive, state
    operator()
    return migrate(state("control"), state("management"), exclusive, installed_order, queue,
                   args.expected, args.go)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        sys.exit(main(sys.argv[1:]))
    except READ_ERRORS as exc:
        print("操作未确认：%s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        sys.exit(20)

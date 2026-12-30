"""交接功能的改错检验：克隆一份当前提交，每次改坏一处，点名的测试必须失败。没失败就是缺测试。不改本仓库的文件，没提交的改动不算在内。

python3 tests/mutate_hand_over.py light            轻的一组
python3 tests/mutate_hand_over.py heavy 0/3        重的一组，分三份里的第 0 份，可以同时跑几份

每处一行：caught 是测试抓到了，MISSED 是没抓到，?? 是这处原文已经变了，要跟着改这张表。有 MISSED 或 ?? 时退出 1。
最近一次的结果写在提交说明里。"""
import pathlib
import subprocess
import sys
import tempfile

R = "runtime/resident/"
J, L, S = R+"jobs/job.py", R+"short-lane/lane.py", R+"supervisor/long_supervisor.py"
V, N = R+"short-lane/drive.py", R+"jobs/mac/node.py"
M, K = "runtime/dev-slot/mac/mac_seat.py", "runtime/dev-slot/control/lf_control_v1.py"
D, C, P = ("runtime/dev-slot/seat/"+name for name in ("mac/lf_seat_desk.py", "mac/lf_seat_ctl.py", "nodeb/lf_seat_site.py"))
g, m, d = "tests.test_generic_jobs.", "tests.test_mac_seat.", "tests.test_dev_seat.Seat."
SL, F, W = [g+"ShortLane"], "integration/phase.py", "runtime/dev-slot/switch/watch.py"
light=[
 (M,"        if not opened and not self.shut.exists():","        if False:",[m+"BesideAGeneralJob"]),
 (M,"        self.foreign.unlink(missing_ok=True)\n        if work:","        if work:",[m+"BesideAGeneralJob"]),
 (M,"                if not why:\n                    self.book.put()\n                self.unclear","                self.unclear",[m+"Broken"]),
 (M,"                        self.book.put()\n                        self.reopen()\n                raise","                        self.reopen()\n                raise",[m+"Broken",m+"HandedOver",m+"BesideAGeneralJob",m+"WayBack"]),
 (M,"        try:\n            gate = self.close(self.platform.look(), self.s[\"hold_seconds\"])\n        finally:\n            with contextlib.suppress(OSError):              # only words for a person\n                self.save(self.waiting, why)\n","        self.save(self.waiting, why)\n        gate = self.close(self.platform.look(), self.s[\"hold_seconds\"])\n",[m+"WayBack"]),
 (M,"            if type(last[\"taken\"]) is not bool or not all(","            if False and not all(",[m+"Told"]),
 (J,"                troubles = seat_troubles()\n            except Exception as why:","                troubles = seat_troubles()\n            except KeyError as why:",[g+"SeatAlarms"]),
 (J,"        need(type(row[\"taken\"]) is bool and row","        need(True or row",[g+"SeatAlarms"]),
 (J,"            state, reason = \"withdrawn\", WITHDRAWN","            pass",[g+"Long"]),
 (J,"    if job.row[\"lane\"] == \"long\" and (native / \"withdrawn.json\").exists():","    if False:",[g+"Long"]),
 (J,"    if (native / \"withdrawn.json\").exists():\n        return job.note(\"held\"","    if False:\n        return job.note(\"held\"",[g+"Long"]),
 (J,"                        why = state not in DONE and in_the_way(job)","                        why = \"\"",SL),
 (J,"time.time() - min(since) >= 180 else","time.time() - min(since) >= 0 else",SL),
 (J,"        if (native / \"withdrawn.json\").exists():\n            return ended","        if False:\n            return ended",SL),
 (S,"                if not os.path.lexists(base/\"withdrawn.json\"):\n                    save(","                if False:\n                    save(",[g+"FirstRelease"]),
 (S,"                    or os.path.lexists(target/\"withdrawn.json\")):","                    ):",[g+"FirstRelease"]),
 (L,"        why = held_back(run.o, run.path)\n        if not why:","        why = \"\"\n        if not why:",SL),
 (L,"    with phase_switch.still(ADMIN.parent/\"phase.json\"):","    if True:",SL),
 (L," or run.o[\"workflow\"] != \"declared-command\":",":",SL),
 (L,"any(path.glob(\"release-intent*.json\"))","os.path.lexists(path/\"release-intent.json\")",SL+[g+"FirstRelease",g+"Short"]),
 (L,"    if os.path.lexists(path/\"withdrawn.json\"):","    if False:",SL),
 (L,"                reject(held_back(self.o, self.path), \"it was","                reject(True, \"it was",SL), (L,"                save(self.path/\"withdrawn.json\", self.withdrawing)","                pass",SL),
 (L,"        reject(matches(view[\"native\"], {\"jobstatus\": 5, \"holdreasoncode\": 15}), \"not","        reject(True, \"not",SL),
 (L,"        job = self.unclaimed(view)\n        reject(matches(view","        job = view[\"native\"][\"globaljobid\"]\n        reject(matches(view",SL),
 (L,"        if wish is None:","        if True:",SL),
 (L,"self.leave() or self.withdraw() or view or self.outlived()","self.leave() or view or self.outlived()",SL),
 (L,"self.leave() or self.withdraw() or view or self.outlived()","self.withdraw() or view or self.outlived()",SL),
 (L,"                view = self.leave(view) or view","                pass",SL),
 (L,"        if view[\"state\"] != \"removed\" and not asked:","        if False:",SL),
 (L,"job, (arm or {}).get(\"attempt\"), release","job, done.get(\"attempt\"), release",SL),
 (L,"    if (run.path/\"gate97-closed.json\").exists():","    if False:",SL),
 (L,"        if not self.shut(job):\n            sealed.waiting(","        if False:\n            sealed.waiting(",SL),
 (L,"            view = self.gone(job, 0)\n        except","            view = self.status()\n        except",SL),
 (V,"OVER = (\"finished.json\", \"unstarted.json\")","OVER = (\"finished.json\", \"unstarted.json\", \"cancel-intent.json\")",SL),
 (J,"    gone = load(native / \"unstarted.json\")","    gone = load(native / \"unstarted.json\") or load(native / \"cancel-intent.json\")",SL),
 (J,"not (path.parent / \"unstarted.json\").exists()\n","not (path.parent / \"cancel-intent.json\").exists()\n",SL),
 (J,"native / \"cancel-intent.json\", native / \"withdrawn.json\") if","native / \"withdrawn.json\") if",SL),
 (J,"and row.get(\"numjobstarts\"):\n","and False:\n",SL),
 (N,"        with phase_switch.still(self.s[\"switch\"]):","        if True:",["tests.test_mac_jobs"]),
 (N,"            admitted = phase_switch.admits(self.s[\"switch\"], s[\"key\"])","            admitted = True",["tests.test_mac_jobs"]),
 (N,"            self.unprepare(s)\n            return answer(\"waiting\", [TURNED])","            return answer(\"waiting\", [TURNED])",["tests.test_mac_jobs"]),
 (F,"        with phase_switch.still(STATE, 30):","        if True:",["tests.test_phase"]),
 (F,"        draft.unlink()\n        raise Refuse(","        raise Refuse(",["tests.test_phase"]),
 (F,"                odd.append(f\"{host} {name} 停没停看不清","                one[\"always\"] and odd.append(f\"{host} {name} 停没停看不清",["tests.test_phase"]),
 (F,"            if at.returncode or not at.stdout.strip():\n                found[name] = ","            if at.returncode or not at.stdout.strip():\n                found[name] = None and ",["tests.test_phase"]),
 (L,"self.gone(job, 0)","self.gone(job)",SL),
 (L,"view = self.withdraw() or self.status()             # the way","view = self.status()             # the way",SL),
 (L,"    if order.get(\"workflow\") != \"declared-command\" or any","    if any",SL),
 (F,"state[\"go\"], state[\"changed_at\"])","state[\"go\"])",["tests.test_phase"]),
 (F,"seen[name][0] <= seen[name][1]","seen[name][0] < seen[name][1]",["tests.test_phase"]),
 (F,"没在跑\"] if one[\"always\"] else []","没在跑\"] if False else []",["tests.test_phase"]),
 (F,"    odd = outdated(plan, json","    odd = [] and outdated(plan, json",["tests.test_phase"]),
 (F,"note(\"waiting\") and (state / \"waiting\").stat().st_mtime_ns > STATE.stat().st_mtime_ns","note(\"waiting\")",["tests.test_hand_over.Whole.test_show_does_not_say_that_nobody_is_waited_for_before_somebody_has_looked"]),
 (F,"last[\"taken\"] is True and last[\"version\"] == read()[\"changed_at\"]","last[\"taken\"] is True",["tests.test_hand_over.Whole.test_show_does_not_say_that_nobody_is_waited_for_before_somebody_has_looked"]),
 (W,"new[\"version\"] == old[\"version\"] and new[\"phase\"] != old[\"phase\"]","False",["tests.test_devslot"]),
 (M,"                if time.monotonic() >= until:\n                    raise Refused(\"our launchd","                if time.monotonic() >= until:\n                    break\n                    raise Refused(\"our launchd",[m+"WayBack"]),
 (R+"receipts/usage_receipt.py",", \"withdrawn\": \"被撤回了\"","",["tests.test_usage_receipt"]),
 (V,"            if (RUNS/row[\"run\"]/\"unstarted.json\").exists():","            if False:",SL),
 (J,"            if not any(native.glob(\"release-intent*.json\")):\n                admitted","            if True:\n                admitted",SL),
 (J,"            if not any(native.glob(\"release-intent*.json\")):\n                admitted","            if not (native / \"release-intent.json\").exists():\n                admitted",SL),
 (J,"    if (not native.exists() or now[","    if (not native.exists() or any(native.glob(\"release-intent*.json\")) or now[",SL),
 (J," or now[\"state\"] == \"running\" or now.get(\"begun\")"," or now.get(\"begun\")",SL),
 (J," or now[\"state\"] == \"running\" or now.get(\"begun\")"," or now[\"state\"] == \"running\"",SL),
 (J,"(\"finished.json\", \"start-intent.json\", \"payload-started.json\"))):","(\"finished.json\", \"payload-started.json\"))):",SL),
 (J,"(\"finished.json\", \"start-intent.json\", \"payload-started.json\"))):","(\"finished.json\", \"start-intent.json\"))):",SL),
 (J,"(\"finished.json\", \"start-intent.json\", \"payload-started.json\"))):","(\"start-intent.json\", \"payload-started.json\"))):",SL),
 (J,"    if row.get(\"numjobstarts\") or view.get(\"step\") == \"start\":","    if view.get(\"step\") == \"start\":",SL),
 (J,"    if row.get(\"numjobstarts\") or view.get(\"step\") == \"start\":","    if row.get(\"numjobstarts\"):",SL),
 (F,"told.returncode == 0 and told.stdout.startswith(ask[-1] + \" = {\\n\") else","told.returncode == 0 else",["tests.test_phase"]),
 (F,"told.returncode == 0 and told.stdout.startswith(ask[-1] + \" = {\\n\") else","told.stdout.startswith(ask[-1] + \" = {\\n\") else",["tests.test_phase"]),
 (F,"(told.returncode, told.stdout) == (113, \"\") and none","told.returncode == 113 and none",["tests.test_phase"]),
 (F,"(told.returncode, told.stdout) == (113, \"\") and none","told.stdout == \"\" and none",["tests.test_phase"]),
 (F,"== (113, \"\") and none in told.stderr.splitlines() else","== (113, \"\") else",["tests.test_phase"]),
 (F,"== (113, \"\") and none in told.stderr.splitlines() else","== (113, \"\") and \"Could not find service\" in told.stderr else",["tests.test_phase"]),
 (F,".get((told.returncode, said",".get((0, said",["tests.test_phase"]),
 (F,"            if (state, pid) == (\"not running\", \"0\"):","            if state == \"not running\":",["tests.test_phase"]),
 (F,"            if state != \"running\" or not re","            if not re",["tests.test_phase"]),
]
heavy=[
 (D,"made != (0 if hand else wanted)","False",[d+"test_an_offer_that_was_never_taken_ends_with_the_hand_over_it_was_made_in"]),
 (D,"                    s[\"under\"] = None ","                    pass ",[d+"test_an_offer_that_was_never_taken_ends_with_the_hand_over_it_was_made_in"]),
 (D,"\"drain\" if s[\"close\"].get(\"back\") else \"close\"","\"close\"",[d+"test_the_way_back_takes_no_new_task_and_returns_the_seat_when_the_running_one_has_ended"]),
 (D,"        if r and r[\"state\"] in DONE:                            # rejected","        if False:                            # rejected",[d+"test_a_close_for_a_ticket_that_was_never_sent_does_not_keep_the_next_seat_shut"]),
 (C,"(dict(run=mine[0], why=go, at=now, back=True) if mine else None)","None",[d+"test_an_idle_seat_is_returned_at_once_on_the_way_back"]),
 (C,"    ordered = s[\"close\"] if s[\"close\"] and not s[\"close\"].get(\"back\") else None","    ordered = s[\"close\"]",[d+"test_close_and_lane_off_by_hand_and_short_memory_still_hurry_the_way_back"]),
 (C,"        s[\"close\"] = s[\"close\"] or (dict(run=mine","        s[\"close\"] = (dict(run=mine",[d+"test_close_and_lane_off_by_hand_and_short_memory_still_hurry_the_way_back"]),
 (C,"r[\"contract\"][\"offer\"][\"run_id\"] != by_hand","True",[d+"test_the_way_back_does_not_touch_what_was_opened_by_hand"]),
 (C,"if unit and unit[\"returning\"] else \"\"","if False else \"\"",[d+"test_the_way_back_waits_for_a_unit_without_a_ticket"]),
 (P,"\"BACK\": law.LAST_S}","\"BACK\": law.CLOSE_S}",[d+"test_the_way_back_takes_no_new_task_and_returns_the_seat_when_the_running_one_has_ended"]),
 (P,"in (\"TERM\", \"BACK\") else","in (\"TERM\",) else",[d+"test_the_way_back_ends_at_the_last_moment_the_seat_had_anyway"]),
 (K,"            with self.still():\n","            if True:\n",[d+"test_the_way_back_waits_while_a_seat_is_being_let_go"]),
 (K,"                self.require_current(c)\n                F=","                F=",[d+"test_the_switch_turns_right_before_a_seat_is_let_go"]),
]


def run(tree, tests):
    done = subprocess.run([sys.executable, "-B", "-m", "unittest", *tests], cwd=tree, capture_output=True, text=True)
    return done.returncode, done.stderr.strip().splitlines()[-1]


def main(which, share="0/1"):
    part, of = map(int, share.split("/"))
    rows, bad = {"light": light, "heavy": heavy}[which][part::of], 0
    with tempfile.TemporaryDirectory(prefix="mutate-hand-over-") as folder:
        tree = pathlib.Path(folder).resolve()/"tree"            # a clone and not a plain copy: some tests ask git
        subprocess.run(["git", "clone", "-q", str(pathlib.Path(__file__).resolve().parents[1]), str(tree)], check=True)
        code, last = run(tree, sorted({name for row in rows for name in row[3]}))
        if code:                                                # else every change would look as if it were caught
            sys.exit("没改坏时点名的测试就不过，先修好再跑："+last)
        for path, old, new, tests in rows:
            file = tree/path
            good, where = file.read_text(), "%s | %s" % (path.split("/")[-1], old.strip()[:80].replace("\n", " "))
            if good.count(old) != 1:
                bad += 1
                print("??", good.count(old), where, flush=True)
                continue
            file.write_text(good.replace(old, new))
            code, last = run(tree, tests)
            file.write_text(good)
            bad += not code
            print("caught" if code else "MISSED", last, "|", where, flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in ("light", "heavy"):
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))

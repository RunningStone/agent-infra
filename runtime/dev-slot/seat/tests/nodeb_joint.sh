#!/bin/zsh
# One run of nodeb_joint_trial.py on @@REMOTE_NODE@@, with the files of one commit. The records of both sides come back to OUT/RESULT.
#   nodeb_joint.sh COMMIT HOST OUT LAST_START_HHMM THREADS RESULT [term]
set -eu -o pipefail
commit=$(git rev-parse --verify "$1^{commit}") host=$2 out=$3 last=$4 threads=$5 result=$6 stop=${7:-}
[[ "$threads" =~ '^[0-9]+(,[0-9]+){7}$' && "$result" =~ '^[a-z0-9-]+$' && ( -z "$stop" || "$stop" = term ) && ! -e "$out/$result" ]] || { echo "wrong arguments"; exit 64; }
slot=@@DEVSLOT_REPO_PATH@@ part=$(mktemp -d) name=.@@NAMESPACE@@-seat-trial
trap 'rm -rf "$part"' EXIT
mkdir -p "$part/$name/code" "$out/$result"
for f in seat/tests/nodeb_joint_trial.py seat/tests/nodeb_net_trial.py seat/tests/nodeb_trial.py; do git show "$commit:$slot/$f" > "$part/$name/${f:t}"; done
for f in seat/nodeb/lf_seat_holder.py site/lf_box_holder.py site/lf_ipc.py; do git show "$commit:$slot/$f" > "$part/$name/code/${f:t}"; done
(cd "$part/$name" && find . -type f | sort | xargs shasum -a 256) | tee "$out/$result/SENT"
[ "$host" != none ] || exit 0                                   # only show what would be sent
[ "$(date -u +%H%M)" -lt "$last" ] || { echo "too late to start"; exit 75; }
nodeb=(ssh -oBatchMode=yes -oConnectTimeout=5 -oClearAllForwardings=yes "$host")
code=0
COPYFILE_DISABLE=1 tar cf - --no-xattrs -C "$part" $name | $nodeb "umask 077; test ! -e ~/$name && test ! -e ~/devslot-smoke/$result && tar xf - -C ~ && cd ~/$name && sha256sum -c --quiet - <<'SENT' && timeout -k 5 250 python3 -IBS ~/$name/nodeb_joint_trial.py ~/devslot-smoke $threads $result $stop
$(cat "$out/$result/SENT")
SENT" > "$out/$result/run.txt" 2>&1 || code=$?
echo "exit $code" | tee -a "$out/$result/run.txt"
$nodeb "cd ~ && tar cf - $name/seat-side devslot-smoke/$result" | tar xf - -C "$out/$result"
exit $code

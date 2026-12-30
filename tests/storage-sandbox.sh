#!/bin/sh
# Run through the shared lock. Only the new private directory can be written.
set -eu
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d /private/tmp/storage-test.XXXXXXXX)
cd "$tmp"
export TMPDIR="$tmp" HOME="$tmp" PYTHONPATH="$repo" PYTHONDONTWRITEBYTECODE=1
export STORAGE_SANDBOX="$tmp" GIT_OPTIONAL_LOCKS=0
profile='(version 1) (allow default) (deny network*) (deny file-write*) (allow file-write* (subpath "'"$tmp"'") (literal "/dev/null")) (deny process-exec (literal "/bin/launchctl") (literal "/usr/bin/ssh"))'
exec /usr/bin/sandbox-exec -p "$profile" /usr/bin/python3 -B "$repo/tests/storage_sandbox.py" "$@"

#!/bin/sh
# Both sites live under this private directory. Native jobs, SSH and Docker use fixtures.
set -eu
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd -P)
box=$(mktemp -d "${TMPDIR:-.}"/remote-storage-test.XXXXXXXX)
trap 'rm -rf -- "$box"' EXIT
trap 'exit 1' HUP INT TERM
box=$(cd "$box" && pwd -P)
cd "$box"
mkdir "$box/home"
export HOME="$box/home" TMPDIR="$box" PYTHONPATH="$repo" PYTHONDONTWRITEBYTECODE=1 GIT_OPTIONAL_LOCKS=0
/usr/bin/python3 -B -m unittest -v tests.test_storage_jobs

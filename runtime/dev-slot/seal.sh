#!/bin/sh
# 改过 switch/ 里的文件后重写清单。
set -eu
cd "$(dirname "$0")/switch"
find . -type f ! -name "MANIFEST.*" ! -name takt.off ! -path '*/__pycache__/*' | sed 's|^\./||' | LC_ALL=C sort |
    while read -r name; do printf 'sha256:%s  %s\n' "$(shasum -a 256 "$name" | cut -d' ' -f1)" "$name"; done > MANIFEST.new
mv MANIFEST.new MANIFEST.sha256

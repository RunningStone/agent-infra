#!/bin/sh
# 开、停测试虚拟机。每次都记下线上的样子，和开始前的比。线上的 Docker 只读。任何一步失败就停在那里，不接着往下做。
#   vm.sh new               建记录目录和测试目录，开一台全新的，线上没变才登记
#   vm.sh again <记录目录>   再开同一台
#   vm.sh stop <记录目录>    停掉它
#   vm.sh look <记录目录>    只记一次、比一次
set -euC        # C：已有同名文件就拒绝，不覆盖
unset DOCKER_HOST DOCKER_CONTEXT
PATH="$PATH:/usr/sbin"
name=infra-accept
live="unix://$HOME/.colima/default/docker.sock"
here=$(cd "$(dirname "$0")" && pwd)
project=${LIVE_PROJECT:-$(sed -n 's/^PROJECT=//p' "$here/../../config/dual-host-example/site.env")}

# macOS 的 sh 遇到没设的变量会中途退出，还报成功，所以只有走到最后才算数
finished=
trap 'code=$?; [ -n "$finished" ] || [ $code != 0 ] || code=1; [ $code = 0 ] || echo "没有做完，后面的都没有做" >&2; exit $code' EXIT

fail() {
  echo "停在这里：$*" >&2
  exit 1
}

# 线上现在的样子。每样都先读进变量，读不到整个脚本就停，不会被管道后面的命令盖过去。
# colima 每开停一台，都会在自己的 ssh_config 里写上或拿掉那台的一段，关不掉。测试机自己那一段不算，注释和空行也不算，其余照比。
# 分段照 OpenSSH 的写法认：关键字不分大小写，后面可以是空格或等号
# .core 是不能变的：Docker 编号、项目名、线上部署在跑的 12 个容器、默认连哪个 Docker、三个设置文件。.others 是其余容器
record() {
  engine=$(docker --host "$live" info --format '{{.ID}}')
  ids=$(docker --host "$live" ps -q --no-trunc --filter "label=com.docker.compose.project=$project")
  ours=$(docker --host "$live" inspect --format '{{.Name}} {{.Id}} {{.State.StartedAt}} {{.RestartCount}} {{.State.Status}}' $ids)
  all=$(docker --host "$live" ps -a --no-trunc --format '{{.ID}} {{.Names}} {{.State}}')
  context=$(docker context show)
  files=$(shasum -a 256 "$HOME/.docker/config.json" "$HOME/.ssh/config")
  hosts=$(awk -v mine="colima-$name" '
    /^[ \t]*(#|$)/ { next }
    { word = $0; sub(/^[ \t]+/, "", word); rest = word; sub(/[ \t=].*/, "", word); word = tolower(word) }
    word == "host" || word == "match" { sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", rest); sub(/[ \t\r]+$/, "", rest); skip = (word == "host" && rest == mine) }
    !skip' "$HOME/.colima/ssh_config")
  hosts=$(printf '%s\n' "$hosts" | shasum -a 256 | cut -d ' ' -f 1)
  [ -n "$engine" ] || fail "读不到线上 Docker 的编号"
  count=$(printf '%s\n' "$ours" | awk 'NF { n++ } END { print n + 0 }')
  [ "$count" = 12 ] || fail "线上部署应当有 12 个容器在跑，读到 $count 个"
  others=$(printf '%s\n' "$all" | awk -v ids="$(echo $ids)" 'BEGIN { split(ids, list); for (at in list) ours[list[at]] = 1 } !($1 in ours)')
  printf '%s\n' "Docker 编号 $engine" "项目 $project" "$(printf '%s\n' "$ours" | sort)" "默认连 $context" "$files" "$hosts  $HOME/.colima/ssh_config（不算测试机那一段）" > "$records/$1.core"
  printf '%s\n' "$others" | sort -k 2 > "$records/$1.others"
}

look() {
  record "$1"
  if ! diff "$records/before.others" "$records/$1.others"; then
    echo "上面是别的作业的容器有增减。弄清是谁的，记下来，不算失败"
  fi
  if ! diff "$records/before.core" "$records/$1.core"; then
    fail "线上的 12 个容器、Docker 或三个设置文件变了，报告值守"
  fi
  echo "线上没变，记在 $records/$1.core"
}

tailscale_relay() {
  account=$(id -un) || return 1
  agents=$(launchctl list) || return 1
  printf '%s\n' "$agents" | awk -v pid="$1" -v label="local.$account.tailscale-ops-relay" '
    $1 == pid && $3 == label { found = 1 }
    END { exit !found }'
}

# 能不能开。$1 是这台虚拟机现在应当是什么状态，还没有就是空的
ready() {
  : "${BOX:?先贴准备里的那段设置}" "${DOCKER:?先贴准备里的那段设置}" "${AGENT_INFRA_HOME:?先贴准备里的那段设置}"
  list=$(colima list)
  state=$(printf '%s\n' "$list" | awk -v name="$name" '$1 == name { print $2 }')
  [ "$state" = "$1" ] || fail "$name 现在的状态是“${state}”，应当是“$1”。别用别人的"
  free=$(memory_pressure -Q | sed -n 's/.*percentage: *\([0-9][0-9]*\)%.*/\1/p')
  [ "${free:-0}" -ge 40 ] || fail "内存空闲 ${free:-读不到}%，至少要 40%"
  busy=$(sysctl -n vm.loadavg | awk '{ print (NF == 5 && $3 <= 14) ? "no" : "yes" }')
  [ "$busy" = no ] || fail "5 分钟平均负载超过 14，或者读不到"
  command -v lsof > /dev/null || fail "没有 lsof，查不了端口"
  # 只放行线上虚拟机的 SSH 转发和已登记的 Tailscale 转发。
  for port in 18760 18761; do
    for pid in $(lsof -nP -t -iTCP:$port -sTCP:LISTEN); do
      case $(ps -o command= -p "$pid") in
        "ssh: $HOME/.colima/_lima/colima/ssh.sock [mux]"*) echo "$port 线上占着，测试机里要用网页入口就换别的端口" ;;
        *" -IBS "*"/state/access/tailscale_ops_relay.py")
          tailscale_relay "$pid" || fail "$port 有线上以外的程序在用：$pid"
          echo "$port 线上的 Tailscale 转发也开着，照开"
          ;;
        *) fail "$port 有线上以外的程序在用：$pid" ;;
      esac
    done
  done
}

start() {
  result=0
  colima start "$name" --cpu 4 --memory 6 --disk 40 --mount "$BOX:w" --activate=false --ssh-config=false || result=$?
  look "$1"       # 开没开成，都先看线上变没变
  [ "$result" = 0 ] || fail "虚拟机没有开成"
  registry=registry-1.docker.io
  if ! colima ssh -p "$name" -- timeout 15 getent ahosts "$registry" > /dev/null; then
    echo "测试虚拟机解析不了 ${registry}，停测试虚拟机" >&2
    colima stop "$name" || fail "虚拟机没有停成，报告值守"
    look "$1-dns-stopped"
    fail "开机后域名检查没有通过"
  fi
}

given() {
  records=$1
  if [ ! -d "$records" ] || [ -L "$records" ] || [ ! -O "$records" ] || [ ! -f "$records/before.core" ]; then
    fail "$records 不是 vm.sh new 建的记录目录"
  fi
}

now=$(date -u +%Y%m%dT%H%M%SZ)
case "$#${1:-}" in
  1new)
    ready ""
    if [ -e "$HOME/.colima/$name" ] || [ -e "$BOX" ] || [ -L "$BOX" ]; then
      fail "$HOME/.colima/$name 或 $BOX 已经有了。别用别人的，也别覆盖上次的"
    fi
    records=$(mktemp -d "$HOME/$name-live.XXXXXX")
    echo "记录目录：$records"
    record before
    mkdir "$BOX" "$BOX/first" "$BOX/scratch" "$BOX/logs"
    start started
    "$here/isolated.py" register
    ;;
  2again)
    given "$2"
    ready Stopped
    look "$now-before"
    start "$now-started"
    ;;
  2stop)
    result=0
    colima stop "$name" || result=$?
    [ "$result" = 0 ] || echo "虚拟机没有停成" >&2
    given "$2"
    look "$now-stopped"
    [ "$result" = 0 ] || exit "$result"
    ;;
  2look)
    given "$2"
    look "$now-look"
    ;;
  *) fail "用法：vm.sh new，或者 vm.sh again、stop、look 加上记录目录" ;;
esac
finished=yes

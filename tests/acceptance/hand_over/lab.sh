#!/bin/sh
# 交接隔离试验的现场。只在登记过的测试虚拟机 infra-accept 里建两个容器，一个当 Mac，一个当远端节点 node-b。
# 先开虚拟机、贴好 docs/ACCEPTANCE.md「准备」里的那段设置。步骤和通过条件见 docs/ACCEPTANCE.md。
#   lab.sh image                                建镜像，要联网
#   lab.sh start <提交> <Runner 程序> <takt 包>  建容器，把这个提交装到两边，开发平台用替身
#   lab.sh start <提交> <Runner 程序> <takt 包> <平台镜像> <MySQL 镜像> <加行撤行的目录>  平台用真的镜像，连一个空库
#   lab.sh step <名字>                          走一步；不写名字就列出有哪些
#   lab.sh notes <新目录>                       取出两边的记录
#   lab.sh native <Runner 程序> <加行撤行的目录> <新目录>  附加段：真的 Runner 跑在这台 Mac 上，记录放进新目录
#   lab.sh stop                                 删掉这些容器、它们的网络和目录
set -eu
: "${BOX:?先贴准备里的那段设置}" "${DOCKER:?先贴准备里的那段设置}"
here=$(cd "$(dirname "$0")" && pwd)
site=${AGENT_INFRA_SITE_DIR:-"$here/../../../config/dual-host-example"}
if [ "$#" = 7 ] || [ "${1:-}" = step ]; then
  for key in TRIAL_DATABASE TRIAL_REMOTE_RUNNER TRIAL_PREFIX TRIAL_OFFLINE_PREFIX; do
    value=$(sed -n "s/^$key=//p" "$site/site-vars.env")
    case $value in ""|*[!A-Za-z0-9_-]*) echo "invalid $key" >&2; exit 2;; esac
    export "$key=$value"
  done
fi
image=agent-infra-hand-over:trial name=hand-over-trial account=acceptance
home=/home/$account
lab() { docker --host "$DOCKER" "$@"; }
mac() { lab exec -i -e TRIAL_DATABASE -e TRIAL_REMOTE_RUNNER -u acceptance -e "HOME=$home" -w "$home" "$name-mac" "$@"; }

if [ "$DOCKER" != "unix://$HOME/.colima/infra-accept/docker.sock" ] || [ "$(lab info --format '{{.ID}}')" != "$(cat "$BOX/engine.id")" ]; then
  echo "这不是登记过的测试虚拟机，什么都没做" >&2
  exit 2
fi

case "$#${1:-}" in
1image)
  lab build -t "$image" - <<'EOF'
FROM docker:29-cli AS cli
FROM python:3.9-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends bubblewrap dbus-user-session git libpam-systemd openssh-client openssh-server procps systemd systemd-sysv \
    && ln -sf /usr/local/bin/python3.9 /usr/bin/python3 && mkdir -p /lab /opt/homebrew/bin
COPY --from=cli /usr/local/bin/docker /opt/homebrew/bin/docker
EOF
  ;;
4start | 7start)
  # 两个容器只在一个出不去的网络里，碰不到线上的任何节点
  lab network create --internal "$name" > /dev/null
  lab run -d --init --name "$name-mac" --hostname mac --network "$name" --memory 512m \
    -v "$home:$home" -v /var/run/docker.sock:/lab/docker.sock "$image" sleep infinity > /dev/null
  lab run -d --name "$name-node-b" --hostname node-b --network "$name" --network-alias node-b --memory 768m --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock --stop-signal SIGRTMIN+3 "$image" /lib/systemd/systemd > /dev/null
  tar --no-xattrs --no-mac-metadata -C "$here" -cf - stand_in.py trial_platform.py prepare.py steps.py | lab cp - "$name-mac:/lab"
  lab cp "$here/stand_in.py" "$name-nodeb:/lab/stand_in.py"
  lab cp "$3" "$name-mac:/lab/runner"
  lab cp "$4" "$name-mac:/lab/takt.tar.gz"
  # Python 自报 darwin，仓库里只在 Mac 上跑的程序才肯跑；_scproxy 是 macOS 才有的模块
  lab exec -i -e "HOME=$home" "$name-mac" sh -eu <<'EOF'
useradd -d "$HOME" -s /bin/bash acceptance
install -d -o acceptance -g acceptance -m 700 "$HOME"
group=$(stat -c %g /lab/docker.sock)
getent group "$group" > /dev/null || groupadd -g "$group" engine
usermod -aG "$group" acceptance
library=$(python3 -c 'import os; print(os.path.dirname(os.__file__))')
printf '\nimport sys\nsys.platform = "darwin"\n' >> "$library/encodings/__init__.py"
printf 'def _get_proxies():\n    return {}\n\n\n_get_proxy_settings = _get_proxies\n' > "$library/_scproxy.py"
install -m 755 /lab/stand_in.py /bin/launchctl
printf '#!/bin/sh\nshift 2\nexec "$@"\n' > /usr/local/bin/colima
chmod 755 /usr/local/bin/colima
chmod -R a+rX /lab/*.py /lab/runner /lab/takt.tar.gz
EOF
  lab exec -i "$name-node-b" sh -eu <<'EOF'
useradd -m -s /bin/bash acceptance
cd ~acceptance
chmod 700 .
install -d /etc/systemd/user/dev-site.service.d /etc/ssh/sshd_config.d /run/systemd/resolve
printf '[Service]\nType=simple\nWatchdogSec=0\nExecStart=\nExecStart=/usr/bin/python3 -B /lab/stand_in.py site\n' > /etc/systemd/user/dev-site.service.d/trial.conf
printf 'SetEnv XDG_RUNTIME_DIR=/run/user/%s\n' "$(id -u acceptance)" > /etc/ssh/sshd_config.d/trial.conf
touch /run/systemd/resolve/stub-resolv.conf
timeout 60 sh -c 'until systemctl is-system-running 2> /dev/null | grep -qE "running|degraded"; do sleep .5; done'
ssh-keygen -A
loginctl enable-linger acceptance
systemctl restart ssh.service
install -d -o acceptance -g acceptance -m 700 .ssh
EOF
  mac mkdir -m 700 .ssh
  mac ssh-keygen -q -N '' -t ed25519 -f "$home/.ssh/id_ed25519"
  mac cat "$home/.ssh/id_ed25519.pub" | lab exec -i -u acceptance "$name-node-b" sh -c 'umask 077; cat > ~/.ssh/authorized_keys'
  lab exec "$name-node-b" cat /etc/ssh/ssh_host_ed25519_key.pub | mac sh -c 'sed "s/^/node-b /" > ~/.ssh/known_hosts'
  mac mkdir repo
  git -C "$here/../../.." archive "$2" | mac tar -xf - -C repo
  if [ $# = 7 ]; then
    # 口令都是现编的，只在这两个容器的环境里。库名是加行撤行的那两份文件认的
    MYSQL_DATABASE=${TRIAL_DATABASE:?missing trial database} MYSQL_USER=trial
    : "${TRIAL_REMOTE_RUNNER:?missing trial runner}" "${TRIAL_PREFIX:?missing platform prefix}" "${TRIAL_OFFLINE_PREFIX:?missing offline prefix}"
    MYSQL_PASSWORD=$(openssl rand -hex 16) MYSQL_ROOT_PASSWORD=$(openssl rand -hex 16) PLATFORM_SESSION_SECRET=$(openssl rand -hex 32)
    PLATFORM_MYSQL_DSN="$MYSQL_USER:$MYSQL_PASSWORD@tcp(mysql:3306)/$MYSQL_DATABASE?parseTime=true&loc=UTC"
    export MYSQL_DATABASE MYSQL_USER MYSQL_PASSWORD MYSQL_ROOT_PASSWORD PLATFORM_SESSION_SECRET PLATFORM_MYSQL_DSN
    lab run -d --name "$name-mysql" --network "$name" --network-alias mysql --memory 1g -e MYSQL_DATABASE -e MYSQL_USER -e MYSQL_PASSWORD -e MYSQL_ROOT_PASSWORD \
      "$6" --character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci --innodb-buffer-pool-size=128M > /dev/null
    lab exec "$name-mysql" sh -c 'for _ in $(seq 180); do mysqladmin ping -h 127.0.0.1 --silent && exit; sleep 1; done; exit 1'
    # 平台借当 Mac 的那个容器的网络，听的就是它的 127.0.0.1:18090，和线上一样。隧道和装上去的程序都不用改
    export "${TRIAL_PREFIX}_MYSQL_DSN=$PLATFORM_MYSQL_DSN" "${TRIAL_PREFIX}_SESSION_SECRET=$PLATFORM_SESSION_SECRET"
    lab run -d --name "$name-platform" --network "container:$name-mac" --memory 1g -e "${TRIAL_PREFIX}_MYSQL_DSN" -e "${TRIAL_PREFIX}_SESSION_SECRET" \
      -e "${TRIAL_PREFIX}_AUTH_REQUIRED=true" -e "${TRIAL_PREFIX}_ALLOW_SIGNUP=true" -e "${TRIAL_PREFIX}_SECURE_COOKIES=false" \
      -e "${TRIAL_PREFIX}_DRAIN_TIMEOUT=10s" \
      -e "${TRIAL_PREFIX}_EXECUTE_RUNS=true" -e "${TRIAL_PREFIX}_SCHEDULER_ENABLED=false" -e "${TRIAL_PREFIX}_BOT_WORKERS_ENABLED=false" -e "${TRIAL_OFFLINE_PREFIX}_OFFLINE=1" -e "${TRIAL_OFFLINE_PREFIX}_RELEASE_CHECK=0" "$5" -role all -addr 127.0.0.1:18090 -workspaces /workspaces > /dev/null
    lab exec "$name-mac" mkdir /lab/slot
    tar --no-xattrs --no-mac-metadata -C "$7" -cf - add-mac-slot.sql remove-mac-slot.sql | lab cp - "$name-mac:/lab/slot"
    lab exec "$name-mac" chmod -R a+rX /lab/slot
  fi
  mac python3 -B /lab/prepare.py "$(lab image inspect --format '{{.Id}}' "$image")" ${7:+real}
  ;;
1step | 2step)
  mac python3 -B /lab/steps.py ${2:+"$2"}
  ;;
4native)
  python3 -B "$here/native.py" "$DOCKER" "$2" "$3" "$4"
  ;;
2notes)
  mkdir "$2"
  lab cp "$name-mac:$home/trial" "$2/mac"
  lab cp "$name-node-b:/home/$account/trial" "$2/node-b"
  lab exec "$name-node-b" journalctl --no-pager -q > "$2/node-b/journal.txt"
  for one in $(lab ps -a --filter "name=^$name-(mysql|platform)$" --format '{{.Names}}'); do
    lab logs "$one" > "$2/$one.txt" 2>&1
  done
  ;;
1stop)
  # 平台用着当 Mac 的那个容器的网络，先删它。-v 连 MySQL 自己的卷一起删
  for one in platform mysql mac node-b; do
    containers=$(lab ps -aq --filter "name=^$name-$one$")
    [ -z "$containers" ] || lab rm -f -v $containers > /dev/null
  done
  lab run --rm -v /home:/lab/users "$image" rm -rf /lab/users/acceptance
  lab network rm "$name" > /dev/null
  ;;
*)
  sed -n '2,11s/^# \{0,1\}//p' "$0" >&2
  exit 2
  ;;
esac

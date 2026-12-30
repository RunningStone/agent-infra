#!/bin/sh
# 交接隔离试验的现场。只在登记过的测试虚拟机 infra-accept 里建两个容器，一个当 Mac，一个当远端节点 node-b。
# 先开虚拟机、贴好 docs/ACCEPTANCE.md「准备」里的那段设置。步骤和通过条件见 docs/ACCEPTANCE.md。
#   lab.sh image                                建镜像，要联网
#   lab.sh start <提交> <Runner 程序> <takt 包>  建容器，把这个提交装到两边
#   lab.sh step <名字>                          走一步；不写名字就列出有哪些
#   lab.sh notes <新目录>                       取出两边的记录
#   lab.sh stop                                 删掉这两个容器、它们的网络和目录
set -eu
: "${BOX:?先贴准备里的那段设置}" "${DOCKER:?先贴准备里的那段设置}"
here=$(cd "$(dirname "$0")" && pwd)
image=agent-infra-hand-over:trial name=hand-over-trial account=acceptance
home=/home/$account
lab() { docker --host "$DOCKER" "$@"; }
mac() { lab exec -i -u acceptance -e "HOME=$home" -w "$home" "$name-mac" "$@"; }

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
4start)
  # 两个容器只在一个出不去的网络里，碰不到线上的任何节点
  lab network create --internal "$name" > /dev/null
  lab run -d --init --name "$name-mac" --hostname mac --network "$name" --memory 512m \
    -v "$home:$home" -v /var/run/docker.sock:/lab/docker.sock "$image" sleep infinity > /dev/null
  lab run -d --name "$name-node-b" --hostname node-b --network "$name" --network-alias node-b --memory 768m --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock --stop-signal SIGRTMIN+3 "$image" /lib/systemd/systemd > /dev/null
  tar -C "$here" -cf - stand_in.py prepare.py steps.py | lab cp - "$name-mac:/lab"
  lab cp "$here/stand_in.py" "$name-node-b:/lab/stand_in.py"
  lab cp "$3" "$name-mac:/lab/runner"
  lab cp "$4" "$name-mac:/lab/takt.tar.gz"
  # Python 自报 darwin，仓库里只在 Mac 上跑的程序才肯跑；_scproxy 是 macOS 才有的模块
  lab exec -i -e "HOME=$home" "$name-mac" sh -eu <<'EOF'
useradd -u 501 -d "$HOME" -s /bin/bash acceptance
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
useradd -u 1010 -m -s /bin/bash acceptance
cd ~acceptance
chmod 700 .
install -d /etc/systemd/user/dev-site.service.d /etc/ssh/sshd_config.d /run/systemd/resolve
printf '[Service]\nType=simple\nWatchdogSec=0\nExecStart=\nExecStart=/usr/bin/python3 -B /lab/stand_in.py site\n' > /etc/systemd/user/dev-site.service.d/trial.conf
printf 'SetEnv XDG_RUNTIME_DIR=/run/user/1010\n' > /etc/ssh/sshd_config.d/trial.conf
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
  mac python3 -B /lab/prepare.py "$(lab image inspect --format '{{.Id}}' "$image")"
  ;;
1step | 2step)
  mac python3 -B /lab/steps.py ${2:+"$2"}
  ;;
2notes)
  mkdir "$2"
  lab cp "$name-mac:$home/trial" "$2/mac"
  lab cp "$name-node-b:/home/$account/trial" "$2/node-b"
  lab exec "$name-node-b" journalctl --no-pager -q > "$2/node-b/journal.txt"
  ;;
1stop)
  lab rm -f "$name-mac" "$name-node-b" > /dev/null
  lab run --rm -v /home:/lab/users "$image" rm -rf /lab/users/acceptance
  lab network rm "$name" > /dev/null
  ;;
*)
  sed -n '2,9s/^# \{0,1\}//p' "$0" >&2
  exit 2
  ;;
esac

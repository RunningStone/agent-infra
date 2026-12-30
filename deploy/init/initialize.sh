#!/bin/sh
# 首次安装时为一个模块生成密钥。可以重复执行：已有的一律不动。
# 要配对使用的凭据缺了一半就拒绝，不补：补出来的和另一半对不上，却会报成功。
# 只在一次性容器里跑，不联网，不往屏幕上打印任何密钥。
set -eu
umask 077
ROOT="${INIT_ROOT:-}"          # 只有测试会设，把根目录换到临时目录

secret() {
  file="$ROOT$1"
  if [ ! -s "$file" ]; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$file.new"
    [ "$(wc -c < "$file.new")" -eq 64 ]
    mv "$file.new" "$file"     # 改名是一步完成的，断电也不会留下半个密钥
  fi
}

refuse() { echo "agent-infra：$1" >&2; exit 1; }     # 这个开头的话，命令行会原样转给使用者

own() { [ -n "$ROOT" ] || chown "$@"; }

case "${1:-}" in
  scheduler)
    secret /pool/POOL
    chmod 700 "$ROOT/pool"; chmod 600 "$ROOT/pool/POOL"
    chmod 755 "$ROOT/metrics"
    ;;
  monitoring)
    secret /grafana-key/password
    own 472:0 "$ROOT/grafana-key" "$ROOT/grafana-key/password"
    chmod 700 "$ROOT/grafana-key"; chmod 600 "$ROOT/grafana-key/password"
    ;;
  operations)
    if [ -s "$ROOT/pg-data/PG_VERSION" ] && ! { [ -s "$ROOT/dbkey/password" ] && [ -s "$ROOT/admin/password" ]; }; then
      refuse "数据库里已有数据，却找不到它的口令或管理员口令。没有生成新的，请先找回 dbkey 和 admin 数据卷"
    fi
    secret /dbkey/password
    # PostgreSQL、API 和网关用不同的用户运行，都要能读
    chmod 755 "$ROOT/dbkey"; chmod 444 "$ROOT/dbkey/password"
    secret /admin/password
    own 1000:1000 "$ROOT/admin" "$ROOT/admin/password"
    chmod 700 "$ROOT/admin"; chmod 600 "$ROOT/admin/password"
    if [ -e "$ROOT/admin/username" ]; then
      [ -s "$ROOT/admin/username" ] || refuse "管理员用户名文件是空的，请先检查 admin 数据卷"
      own 1000:1000 "$ROOT/admin/username"
      chmod 600 "$ROOT/admin/username"
    fi
    for name in incidents context skills runbooks memory extensions repos secrets; do
      mkdir -p "$ROOT/ak/$name"
      chmod 755 "$ROOT/ak/$name"
      own 1000:1000 "$ROOT/ak/$name"
    done
    own 1000:1000 "$ROOT/ak"
    chmod 755 "$ROOT/ak"; chmod 700 "$ROOT/ak/secrets"
    ;;
  proxy)
    cd "$ROOT/web-auth"
    # 已有账号的明文可能只存在宿主机，不能用 password 推断或重写 users。
    if [ -s users ] && [ ! -e users.new ] && grep -Eq '^[^:#[:space:]]+:.+' users; then
      chmod 755 .; chmod 444 users
      if [ -e password ]; then chmod 600 password; fi
      exit 0
    fi
    # 唯一可恢复的中断是首次生成后只差最后一次改名。
    if [ ! -s password ] && [ ! -s users ] && [ ! -e users.new ]; then
      value=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
      [ "${#value}" -eq 64 ]
      printf 'admin:{PLAIN}%s\n' "$value" > users.new
      printf %s "$value" > password.new
      mv password.new password
      mv users.new users
    elif [ -s password ] && [ ! -s users ] && [ "$(cat users.new 2>/dev/null)" = "admin:{PLAIN}$(cat password)" ]; then
      mv users.new users
    else
      refuse "网页入口的凭据无效或初始化未完成。文件都没动，请检查 web-auth 数据卷"
    fi
    # NGINX 的工作进程不是 root，要能读 users。这个卷只挂给 proxy
    chmod 755 "$ROOT/web-auth"; chmod 600 "$ROOT/web-auth/password"; chmod 444 "$ROOT/web-auth/users"
    ;;
  *)
    echo "用法：initialize.sh scheduler|monitoring|operations|proxy" >&2
    exit 2
    ;;
esac

#!/bin/sh
# 查清楚 docker cp 和 docker exec cat 读到的是不是进程看见的那份文件。
# 只能经 isolated.py 执行，它会先核对目标是测试机，再把参数传进来：<Docker 地址> <镜像> <测试目录>
#
# 关键在“改名替换”：编辑器和部署脚本常常写一个新文件再改名盖过去。
# 单个文件挂进容器以后，这样换掉来源，容器里可能还是旧的那份，也可能从此读不到，重启容器才好（Mac 上实测是后一种）。
# 旧的、新的、两种方法都明说没有这个文件，都算说得清，别的不算。
set -eu
[ "${ISOLATION_CHECKED:-}" = yes ] || { echo "要经 tests/acceptance/isolated.py 执行" >&2; exit 2; }
url=$1; image=$2; name=read-check-$$
folder=$(mktemp -d "$3/probe.XXXXXX")      # 每次用新的目录，不碰已经在那里的文件
d() { docker --host "$url" "$@"; }

printf '第一份' > "$folder/first"; printf '第二份' > "$folder/second"; printf '第三份' > "$folder/third"
cat "$folder/first" > "$folder/file"
d run -d --name "$name" --network none --entrypoint sleep \
  --mount "type=bind,source=$folder/file,target=/check/file,readonly" "$image" 600 > /dev/null
# macOS 的 sh 遇到没设的变量会中途退出，还报成功，所以只有走到最后才算数
finished=
trap 'code=$?; d rm -f "$name" > /dev/null || code=1; [ -n "$finished" ] || { echo "没有做完，不能下结论" >&2; [ $code != 0 ] || code=1; }; exit $code' EXIT

exec_ok=yes; cp_ok=yes
# 用法：missing <输出> <报错> <原话...>。什么都没输出，报错从头到尾就是其中一句，才算明说没有这个文件。多一个字都不算
missing() {
  [ ! -s "$1" ] || return 1
  said=$(cat "$2"); shift 2
  for words in "$@"; do [ "$said" != "$words" ] || return 0; done
  return 1
}
# 归档里恰好一个叫 file 的普通文件，和 compare 的要求一样
unpacked() {
  [ "$(tar -tf "$folder/by-cp.tar")" = file ] && [ "$(tar -tvf "$folder/by-cp.tar" | cut -c 1)" = - ] &&
    tar -xOf "$folder/by-cp.tar" > "$folder/by-cp"
}
# 用法：look <哪一步> <允许读到的文件...>，最后写 gone 是也允许读不到。先看进程看见的，再看 docker cp 是不是一样
look() {
  step=$1; shift; seen=
  if d exec "$name" cat /check/file > "$folder/by-exec" 2> "$folder/by-exec-error"; then
    for each in "$@"; do [ "$each" = gone ] || ! cmp -s "$folder/by-exec" "$folder/$each" || seen=$each; done
  else
    cat "$folder/by-exec-error" >&2
    for each in "$@"; do
      [ "$each" != gone ] || ! missing "$folder/by-exec" "$folder/by-exec-error" "cat: can't open '/check/file': No such file or directory" \
        "cat: /check/file: No such file or directory" || seen=gone
    done
  fi
  [ -n "$seen" ] || { exec_ok=no; cp_ok=no; echo "${step}：exec 没读到预期的内容"; return; }
  copied=
  if d cp -L "$name:/check/file" - > "$folder/by-cp.tar" 2> "$folder/by-cp-error"; then
    ! unpacked 2>> "$folder/by-cp-error" || copied=yes
  else
    ! missing "$folder/by-cp.tar" "$folder/by-cp-error" \
      "Error response from daemon: Could not find the file /check/file in container $name" || copied=gone
  fi
  cat "$folder/by-cp-error" >&2
  if [ -z "$copied" ]; then
    cp_ok=no; echo "${step}：docker cp 没有给出这一个文件，也没有明说没有它，说明不了什么"
  elif [ "$seen" = gone ] && [ "$copied" = gone ]; then
    echo "${step}：两种方法都如实报没有这个文件，没有给出别的内容"
  elif [ "$seen" = gone ]; then
    cp_ok=no; echo "${step}：进程读不到，docker cp 却没有报读不到"
  elif [ "$copied" = yes ] && cmp -s "$folder/by-cp" "$folder/$seen"; then
    echo "${step}：两种方法都读到 $seen"
  else
    cp_ok=no; echo "${step}：进程看见 ${seen}，docker cp 不是"
  fi
}
look 开始 first
cat "$folder/second" > "$folder/file"; look 就地改写 second
cp "$folder/third" "$folder/file.new"; mv "$folder/file.new" "$folder/file"; look 改名替换 second third gone

echo "结论：exec 能用：${exec_ok}　cp 能用：$cp_ok"
finished=yes
[ "$exec_ok" = yes ]

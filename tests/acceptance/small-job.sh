#!/bin/sh
# 在提交端容器里以 submituser 运行。提交一个真实作业：把一份随机输入传到执行端，算出摘要，再传回来。
# 用法见 docs/ACCEPTANCE.md
set -eu
folder="$HOME/accept-$(date +%s)"
mkdir "$folder"; cd "$folder"
head -c 4096 /dev/urandom > input.bin
cat > job.sub <<'JOB'
executable = /usr/bin/sha256sum
transfer_executable = false
arguments = input.bin
transfer_input_files = input.bin
should_transfer_files = YES
when_to_transfer_output = ON_EXIT
request_cpus = 1
request_memory = 64MB
request_disk = 32MB
output = output.txt
error = error.txt
log = job.log
queue
JOB
# 脚本是从标准输入读进来的，别让这两条命令把后半段吃掉
number=$(condor_submit -terse job.sub </dev/null | cut -d' ' -f1)
condor_wait -wait 180 job.log </dev/null >/dev/null
sent=$(sha256sum input.bin | cut -c1-64)
back=$(cut -c1-64 output.txt)
[ "$sent" = "$back" ] || { echo "作业 ${number}：传回的结果不对"; exit 1; }
# 作业结束后，过一小会儿才进历史
for _ in 1 2 3 4 5 6 7 8 9 10; do
  starts=$(condor_history "$number" -limit 1 -af NumJobStarts ExitCode </dev/null)
  [ -z "$starts" ] || break
  sleep 2
done
[ "$starts" = "1 0" ] || { echo "作业 ${number}：启动次数和退出码是 ${starts}，应该是 1 0"; exit 1; }
echo "作业 $number 通过：输入传入，结果传回，只启动一次"

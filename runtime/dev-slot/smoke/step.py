"""在步骤沙箱里：把一条命令先交给真的钩子改写，再执行。打印一行 JSON。"""
import json
import subprocess
import sys
import time

word, hook, command = sys.argv[1:4]
changed = command
if word == "hook":
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}
    told = subprocess.run(["python3", hook], input=json.dumps(event), text=True, capture_output=True).stdout
    result = json.loads(told) if told else {}
    changed = result.get("hookSpecificOutput", {}).get("updatedInput", {}).get("command", command)
began = time.time()
done = subprocess.run(["/bin/bash", "-c", changed], text=True, capture_output=True, stdin=subprocess.DEVNULL)
print("@@" + json.dumps(dict(code=done.returncode, out=done.stdout, err=done.stderr, began=began, seconds=time.time() - began,
                             changed=changed != command)))

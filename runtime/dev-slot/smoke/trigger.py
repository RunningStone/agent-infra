"""钩子触发样本：真的 Claude 和 Codex 命令行，接一个本机的假模型。

    trigger.py claude|codex 程序 钩子 命令

假模型只会做一件事：第一轮要求执行给定的命令，收到结果后说一句话。
不用任何登录，不连外网。所以它只证明命令行会触发钩子、会采用改写后的命令、会把结果交回模型，
不证明真的模型会怎么做。打印一行 JSON：钩子收到什么、改成什么、模型拿到什么。
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

seen, posts = [], []


def claude_events(body, command):
    """Anthropic Messages 的流式回复。"""
    results = [part for message in body["messages"] if isinstance(message["content"], list)
               for part in message["content"] if part.get("type") == "tool_result"]
    seen.extend(results[len(seen):])
    tools = {tool.get("name") for tool in body.get("tools", ())}
    if "Bash" in tools and not results:
        block, delta = dict(type="tool_use", id="toolu_1", name="Bash", input={}), dict(
            type="input_json_delta", partial_json=json.dumps(dict(command=command, description="跑测试")))
        reason = "tool_use"
    else:
        block, delta, reason = dict(type="text", text=""), dict(type="text_delta", text="完成"), "end_turn"
    usage = dict(input_tokens=1, output_tokens=1)
    return [dict(type="message_start", message=dict(id="msg_1", type="message", role="assistant", model=body["model"], content=[],
                                                    stop_reason=None, stop_sequence=None, usage=usage)),
            dict(type="content_block_start", index=0, content_block=block), dict(type="content_block_delta", index=0, delta=delta),
            dict(type="content_block_stop", index=0),
            dict(type="message_delta", delta=dict(stop_reason=reason, stop_sequence=None), usage=usage), dict(type="message_stop")]


def codex_events(body, command):
    """OpenAI Responses 的流式回复。工具名以命令行自己报上来的为准。"""
    results = [item for item in body["input"] if item.get("type", "").endswith("call_output")]
    seen.extend(results[len(seen):])
    offered = list(body.get("tools") or ())
    for one in body["input"]:
        offered += one.get("tools", ()) if one.get("type") == "additional_tools" else ()
    tools = {tool.get("name") for one in offered for tool in (one.get("tools") or [one])}
    if results:
        item = dict(type="message", role="assistant", id="m1", content=[dict(type="output_text", text="完成", annotations=[])])
    else:
        name = next((one for one in ("exec_command", "shell_command", "shell") if one in tools), None)
        given = {"exec_command": dict(cmd=command, yield_time_ms=30000), "shell_command": dict(command=command, timeout_ms=60000),
                 "shell": dict(command=["bash", "-lc", command])}.get(name)
        if name is None and "exec" in tools:        # 新模型用一段脚本调工具
            script = "const r = await tools.exec_command(%s); text(r.output ?? JSON.stringify(r));" % json.dumps(
                dict(cmd=command, yield_time_ms=30000))
            item = dict(type="custom_tool_call", id="f1", call_id="c1", name="exec", input=script)
            if any(one.get("name") == "functions" for one in offered):
                item["namespace"] = "functions"
        elif name is None:
            seen.append(dict(problem="没有执行命令的工具", tools=sorted(map(str, tools))))
            item = dict(type="message", role="assistant", id="m1", content=[dict(type="output_text", text="无", annotations=[])])
        else:
            item = dict(type="function_call", id="f1", call_id="c1", name=name, arguments=json.dumps(given))
    usage = dict(input_tokens=1, output_tokens=1, total_tokens=2, input_tokens_details=dict(cached_tokens=0),
                 output_tokens_details=dict(reasoning_tokens=0))
    return [dict(type="response.created", response=dict(id="r1")), dict(type="response.output_item.done", output_index=0, item=item),
            dict(type="response.completed", response=dict(id="r1", output=[item], usage=usage))]


def serve(events, command):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            posts.append(self.path)
            if "count_tokens" in self.path or not ({"messages", "input"} & set(body)):
                return self.reply(b'{"input_tokens":1}', "application/json")
            text = "".join(f"event: {one['type']}\ndata: {json.dumps(one)}\n\n" for one in events(body, command))
            return self.reply(text.encode(), "text/event-stream")

        def do_GET(self):
            posts.append(self.path)
            self.reply(b'{"models":[],"data":[]}', "application/json")

        def reply(self, raw, kind):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


def tee(hook, log):
    """记下钩子收到和答复的原文，再原样交给命令行。"""
    given = sys.stdin.read()
    done = subprocess.run(["python3", hook], input=given, text=True, capture_output=True)
    with open(log, "a") as f:
        f.write(json.dumps(dict(given=json.loads(given), answered=json.loads(done.stdout or "null"), code=done.returncode)) + "\n")
    sys.stdout.write(done.stdout)
    return done.returncode


def main(kind, program, hook, command):
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder, "hook.jsonl")
        base = serve(claude_events if kind == "claude" else codex_events, command)
        call = f"python3 '{Path(__file__).resolve()}' tee '{Path(hook).resolve()}' '{log}'"
        env = {key: value for key, value in os.environ.items() if key in ("PATH", "HOME", "LANG", "TERM", "USER") or key.startswith("DEVSLOT_")}
        if kind == "claude":
            env.update(ANTHROPIC_BASE_URL=base, ANTHROPIC_API_KEY="x", CLAUDE_CONFIG_DIR=folder, DISABLE_AUTOUPDATER="1",
                       CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", IS_SANDBOX="1")
            hooks = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": call, "timeout": 10}]}]}}
            argv = [program, "-p", "跑测试", "--settings", json.dumps(hooks), "--permission-mode", "bypassPermissions",
                    "--output-format", "json", "--setting-sources", "", "--no-session-persistence"]
        else:
            env.update(CODEX_HOME=folder, FAKE_KEY="x")
            hooks = "[{matcher=\"Bash\",hooks=[{type=\"command\",command=%s,timeout=10}]}]" % json.dumps(call)
            provider = '{name="fake",base_url="%s/v1",wire_api="responses",env_key="FAKE_KEY",request_max_retries=0,stream_max_retries=0}' % base
            argv = [program, "exec", "--skip-git-repo-check", "--ephemeral", "--dangerously-bypass-approvals-and-sandbox",
                    "--dangerously-bypass-hook-trust", "-c", "model_provider=fake", "-c", f"model_providers.fake={provider}",
                    "-c", "check_for_update_on_startup=false", "-c", f"hooks.PreToolUse={hooks}", "跑测试"]
        done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        version = subprocess.run([program, "--version"], env=env, capture_output=True, text=True).stdout.strip()
        print("@@" + json.dumps(dict(cli=kind, version=version, code=done.returncode, hook=calls, model_got=seen,
                                     error=None if calls else (done.stdout + done.stderr)[-1500:]), ensure_ascii=False))
        return 0 if calls and seen else 1


if __name__ == "__main__":
    sys.exit(tee(*sys.argv[2:]) if sys.argv[1] == "tee" else main(*sys.argv[1:]))

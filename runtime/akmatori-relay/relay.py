#!/usr/bin/env python3
"""Forward Akmatori's @@SEAT_ADAPTER@@ Responses calls to the Mac's VibeProxy."""

import argparse
import http.client
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


LISTEN_PORT = 18317
UPSTREAM_PORT = 8317
VIBEPROXY_HOST_HEADER = "127.0.0.1:8317"
RESPONSES_PATH = "/v1/responses"
MODEL = "@@RELAY_MODEL@@"
MAX_REQUEST_BYTES = 16 * 1024 * 1024


def parse_ip(text):
    return str(ipaddress.ip_address(text.strip()))


def parse_endpoint(text, default_port):
    value = text.strip()
    if ":" in value and not value.startswith("["):
        host_part, _, port_part = value.rpartition(":")
        if host_part and "." in host_part and port_part.isdigit():
            port = int(port_part)
            if not 1 <= port <= 65535:
                raise ValueError(f"invalid port: {port}")
            return parse_ip(host_part), port
    return parse_ip(value), default_port


class Relay(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, _format, *_args):
        # Do not log request headers, paths, bodies, or upstream error text.
        pass

    def reply(self, status, message):
        data = json.dumps({"status" if status == 200 else "error": message}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.client_address[0] != self.server.agent_address:
            self.reply(403, "client denied")
        elif self.path == "/healthz":
            self.reply(200, "relay ready")
        else:
            self.reply(404, "path denied")

    def do_POST(self):
        if self.client_address[0] != self.server.agent_address:
            self.reply(403, "client denied")
            return
        if self.path != RESPONSES_PATH:
            self.reply(404, "path denied")
            return
        if self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding"):
            self.reply(415, "expected JSON with content length")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_REQUEST_BYTES:
                self.reply(413, "invalid request size")
                return
            data = json.loads(self.rfile.read(size))
        except (ValueError, TimeoutError, RecursionError):
            self.reply(400, "invalid JSON")
            return

        if not isinstance(data, dict) or data.get("model") != MODEL:
            self.reply(403, "model denied")
            return
        tools = data.get("tools") or []
        if not isinstance(tools, list) or any(
            not isinstance(tool, dict) or tool.get("type") != "function"
            for tool in tools
        ):
            self.reply(403, "only caller-supplied function tools are allowed")
            return
        if data.get("background"):
            self.reply(403, "background responses are denied")
            return

        data["store"] = False
        self.forward(data)

    def forward(self, data):
        upstream = http.client.HTTPConnection(*self.server.vibeproxy_address, timeout=300)
        started = False
        try:
            upstream.request(
                "POST",
                RESPONSES_PATH,
                json.dumps(data, ensure_ascii=True, allow_nan=False).encode(),
                {
                    "Host": VIBEPROXY_HOST_HEADER,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
            )
            response = upstream.getresponse()
            print(f"VibeProxy response HTTP {response.status}", flush=True)
            if not 200 <= response.status < 300:
                self.reply(response.status if 400 <= response.status < 600 else 502, "VibeProxy request failed")
                return
            self.send_response(response.status)
            self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            started = True
            while chunk := response.read1(65536):
                self.wfile.write(chunk)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            if not started:
                self.reply(502, "VibeProxy unavailable")
        finally:
            upstream.close()


class RelayServer(ThreadingHTTPServer):
    def __init__(self, listen_address, agent_address, vibeproxy_address, handler_class=Relay):
        self.agent_address = agent_address
        self.vibeproxy_address = vibeproxy_address
        super().__init__(listen_address, handler_class)

    def handle_error(self, _request, _client_address):
        print("Relay connection ended before completion", flush=True)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", required=True, help="Relay listen IP (or IP:port)")
    parser.add_argument("--agent", required=True, help="Allowed Akmatori agent IP")
    parser.add_argument("--upstream", required=True, help="Upstream VibeProxy IP (or IP:port)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    listen_address = parse_endpoint(args.listen, LISTEN_PORT)
    agent_address = parse_ip(args.agent)
    vibeproxy_address = parse_endpoint(args.upstream, UPSTREAM_PORT)
    with RelayServer(listen_address, agent_address, vibeproxy_address) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Drive airlock-mcp over stdio JSON-RPC as an end-to-end demo/test."""

import argparse
import json
import os
import queue
import subprocess
import sys
import threading
import time

EXPECTED_TOOLS = {
    "sandbox_create",
    "sandbox_destroy",
    "sandbox_exec",
    "sandbox_fork",
    "sandbox_list_files",
    "sandbox_read_file",
    "sandbox_snapshot",
    "sandbox_write_file",
}

HELLO_SCRIPT = """from pathlib import Path
Path("/workspace/mcp-out.txt").write_text("written via airlock-mcp\\n")
print("mcp-demo-ok " + Path("/workspace/mcp-out.txt").read_text().strip())
"""


class MCPClient:
    def __init__(self, cmd, env):
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        self.inbox = queue.Queue()
        self.next_id = 1
        self.stderr_tail = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.inbox.put(json.loads(line))
            except json.JSONDecodeError:
                print(f"[mcp stdout non-json] {line}", file=sys.stderr)

    def _read_stderr(self):
        for line in self.proc.stderr:
            self.stderr_tail.append(line.rstrip("\n"))
            if len(self.stderr_tail) > 100:
                self.stderr_tail.pop(0)

    def _send(self, obj):
        self.proc.stdin.write(json.dumps(obj, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()

    def notify(self, method, params=None):
        obj = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            obj["params"] = params
        self._send(obj)

    def request(self, method, params=None, timeout=120):
        rid = self.next_id
        self.next_id += 1
        obj = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            obj["params"] = params
        self._send(obj)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                msg = self.inbox.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if msg.get("id") != rid:
                continue
            if "error" in msg:
                raise RuntimeError(f"{method} failed: {msg['error']}")
            return msg.get("result", {})
        raise TimeoutError(
            f"{method} timed out; stderr tail: {self.stderr_tail[-5:]}"
        )

    def tool(self, name, arguments, timeout=120):
        result = self.request(
            "tools/call", {"name": name, "arguments": arguments}, timeout
        )
        text = "".join(
            c.get("text", "")
            for c in result.get("content", [])
            if c.get("type") == "text"
        )
        if result.get("isError"):
            raise RuntimeError(f"tool {name} returned error: {text}")
        return json.loads(text) if text else {}

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mcp-bin", required=True)
    parser.add_argument("--template", default="python")
    args = parser.parse_args()

    env = dict(os.environ)
    env.setdefault("AIRLOCK_URL", "http://127.0.0.1:8080")
    if not env.get("AIRLOCK_API_KEY"):
        print("mcp-stdio demo: AIRLOCK_API_KEY must be set", file=sys.stderr)
        return 2

    client = MCPClient([args.mcp_bin], env)
    sandbox_id = None
    try:
        client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "airlock-mcp-demo", "version": "0.1.0"},
            },
        )
        client.notify("notifications/initialized")

        listed = client.request("tools/list")
        tools = sorted(t["name"] for t in listed.get("tools", []))
        if set(tools) != EXPECTED_TOOLS:
            raise RuntimeError(f"unexpected MCP tools: {tools}")
        if any("approv" in name or "decide" in name for name in tools):
            raise RuntimeError(f"MCP must not expose approval tools: {tools}")

        created = client.tool(
            "sandbox_create",
            {"template": args.template, "ttl_seconds": 180},
        )
        sandbox_id = created["id"]

        written = client.tool(
            "sandbox_write_file",
            {
                "sandbox_id": sandbox_id,
                "path": "/workspace/hello.py",
                "content": HELLO_SCRIPT,
                "mode": "0644",
            },
        )
        executed = client.tool(
            "sandbox_exec",
            {
                "sandbox_id": sandbox_id,
                "cmd": ["python3", "/workspace/hello.py"],
                "cwd": "/workspace",
                "timeout_ms": 30000,
            },
        )
        if executed.get("exit_code") != 0:
            raise RuntimeError(f"sandbox_exec failed: {executed}")
        if "mcp-demo-ok" not in executed.get("stdout", ""):
            raise RuntimeError(f"unexpected exec stdout: {executed}")

        read = client.tool(
            "sandbox_read_file",
            {"sandbox_id": sandbox_id, "path": "/workspace/mcp-out.txt"},
        )
        entries = client.tool(
            "sandbox_list_files",
            {"sandbox_id": sandbox_id, "path": "/workspace"},
        )
        files = sorted(e["name"] for e in entries.get("entries", []))

        destroyed = client.tool("sandbox_destroy", {"sandbox_id": sandbox_id})
        sandbox_id = None

        passed = (
            executed.get("exit_code") == 0
            and "mcp-demo-ok" in executed.get("stdout", "")
            and read.get("content", "").strip() == "written via airlock-mcp"
            and "hello.py" in files
            and "mcp-out.txt" in files
            and destroyed.get("ok") is True
        )
        out = {
            "demo": "mcp-stdio",
            "passed": passed,
            "tools": tools,
            "approval_tools_exposed": False,
            "sandbox_id": created["id"],
            "write_bytes": written.get("bytes"),
            "exec_exit_code": executed.get("exit_code"),
            "exec_stdout": executed.get("stdout", "").strip(),
            "read_content": read.get("content", "").strip(),
            "files": files,
            "destroyed": destroyed.get("ok") is True,
        }
        print(json.dumps(out, indent=2))
        return 0 if passed else 1
    finally:
        if sandbox_id:
            try:
                client.tool("sandbox_destroy", {"sandbox_id": sandbox_id})
            except Exception as exc:  # pragma: no cover - best-effort cleanup
                print(f"mcp-stdio demo: cleanup failed: {exc}", file=sys.stderr)
        client.close()


if __name__ == "__main__":
    sys.exit(main())

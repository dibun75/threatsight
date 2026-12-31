"""The small part of the Model Context Protocol the rehearsal needs, over stdio, standard library only.

``list_tools`` starts a real MCP server and reads its tool list. It never sends ``tools/call``.
``serve`` answers as a tools-only MCP server. Both speak the ``initialize`` handshake (2025-11-25 and
older) and the stateless 2026-07-28 revision, because clients and servers of both kinds are in use.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import tempfile
import threading
import time
from typing import IO, Any, Callable

_pkg = "threatsight-world"
MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
MODERN_META = {VERSION_KEY: MODERN, "io.modelcontextprotocol/clientCapabilities": {},
               "io.modelcontextprotocol/clientInfo": {"name": _pkg, "version": "0"}}
MAX_PAGES = 100


class McpError(RuntimeError):
    pass


class _Rpc:
    def __init__(self, proc: subprocess.Popen[str], timeout: float) -> None:
        self.proc, self.deadline, self.next_id = proc, time.monotonic() + timeout, 0
        self.inbox: queue.Queue[dict[str, Any] | None] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout
        for line in self.proc.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # some servers print banners on stdout
            if isinstance(msg, dict):
                self.inbox.put(msg)
        self.inbox.put(None)

    def send(self, msg: dict[str, Any]) -> None:
        assert self.proc.stdin
        try:
            self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", **msg}) + "\n")
            self.proc.stdin.flush()
        except OSError as exc:
            raise McpError("the server closed its input") from exc

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        self.send({"id": self.next_id, "method": method, "params": params})
        while True:
            try:
                msg = self.inbox.get(timeout=max(0.0, self.deadline - time.monotonic()))
            except queue.Empty:
                raise McpError(f"no answer to {method} in time") from None
            if msg is None:
                raise McpError(f"the server exited before answering {method}")
            if "method" in msg:
                if "id" in msg:  # a server-to-client request: we offer nothing
                    self.send({"id": msg["id"], **({"result": {}} if msg["method"] == "ping" else {"error": {"code": -32601, "message": "not supported"}})})
                continue
            if msg.get("id") == self.next_id:
                return msg


def list_tools(command: str, args: list[str], env: dict[str, str] | None = None, timeout: float = 60.0) -> list[dict[str, Any]]:
    """Start the server, read every page of tools/list, stop it. No tool is ever called."""
    with tempfile.TemporaryFile("w+") as err:
        try:
            proc = subprocess.Popen([command, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                                    text=True, encoding="utf-8", env={**os.environ, **(env or {})})
        except OSError as exc:
            raise McpError(f"could not start {command}: {exc}") from exc
        try:
            rpc = _Rpc(proc, timeout)
            hello = rpc.request("initialize", {"protocolVersion": LEGACY[0], "capabilities": {}, "clientInfo": {"name": _pkg, "version": "0"}})
            meta: dict[str, Any] = {}
            if "error" in hello:
                meta = {"_meta": MODERN_META}  # a server that only speaks the stateless revision
            else:
                rpc.send({"method": "notifications/initialized"})
            tools: list[dict[str, Any]] = []
            cursor: str | None = None
            for _ in range(MAX_PAGES):
                reply = rpc.request("tools/list", {**meta, **({"cursor": cursor} if cursor else {})})
                if "error" in reply:
                    raise McpError(f"tools/list failed: {reply['error'].get('message')}")
                tools += [t for t in reply["result"].get("tools", []) if isinstance(t, dict) and isinstance(t.get("name"), str)]
                cursor = reply["result"].get("nextCursor")
                if not cursor:
                    return tools
            raise McpError("tools/list never ended")
        except McpError as exc:
            err.seek(0)
            tail = err.read()[-400:].strip()
            raise McpError(f"{exc}" + (f" (server said: {tail})" if tail else "")) from None
        finally:
            _stop(proc)


def _stop(proc: subprocess.Popen[str]) -> None:
    try:
        if proc.stdin:
            proc.stdin.close()  # the polite way to end a stdio server
    except OSError:
        pass
    try:
        proc.wait(3)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    # stdout belongs to the reader thread, which ends at EOF


def serve(name: str, tools: list[dict[str, Any]], call: Callable[[str, dict[str, Any]], tuple[str, bool]], stdin: IO[str], stdout: IO[str]) -> None:
    """Answer one JSON message per line until the client closes the pipe. ``call`` returns (text, is_error)."""
    info = {"name": name, "version": "1.0.0"}
    caps = {"tools": {}}

    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        asked = (params.get("_meta") or {}).get(VERSION_KEY)
        if asked is not None and asked not in (MODERN, *LEGACY):
            raise _Refused(-32022, "Unsupported protocol version", {"supported": [MODERN], "requested": asked})
        if method == "initialize":
            wanted = params.get("protocolVersion")
            return {"protocolVersion": wanted if wanted in LEGACY else LEGACY[0], "capabilities": caps, "serverInfo": info}
        extra: dict[str, Any] = {"resultType": "complete", "_meta": {"io.modelcontextprotocol/serverInfo": info}} if asked == MODERN else {}
        cache = {"ttlMs": 0, "cacheScope": "private"} if extra else {}
        if method == "ping":
            return {}
        if method == "server/discover":
            return {"supportedVersions": [MODERN], "capabilities": caps, **extra, **cache}
        if method == "tools/list":
            return {"tools": tools, **extra, **cache}
        if method == "tools/call":
            args = params.get("arguments") or {}
            if not isinstance(params.get("name"), str) or not isinstance(args, dict):
                raise _Refused(-32602, "name and arguments are required")
            text, is_error = call(params["name"], args)
            return {"content": [{"type": "text", "text": text}], "isError": is_error, **extra}
        raise _Refused(-32601, f"Method not found: {method}")

    for line in stdin:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        if not isinstance(msg, dict):
            out: dict[str, Any] = {"id": None, "error": {"code": -32700, "message": "Parse error"}}
        elif "id" not in msg or "method" not in msg:
            continue  # notifications, and answers to requests we never send
        else:
            params = msg.get("params")
            try:
                out = {"id": msg["id"], "result": handle(str(msg["method"]), params if isinstance(params, dict) else {})}
            except _Refused as exc:
                out = {"id": msg["id"], "error": {"code": exc.code, "message": str(exc), **({"data": exc.data} if exc.data else {})}}
        stdout.write(json.dumps({"jsonrpc": "2.0", **out}) + "\n")
        stdout.flush()


class _Refused(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code, self.data = code, data

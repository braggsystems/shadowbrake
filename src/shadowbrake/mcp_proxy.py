"""Zero-dependency stdio MCP proxy that shadows write tools."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import Any, BinaryIO, Iterable

from .audit import AuditLog
from .killswitch import KillSwitch
from .policy import PolicyEngine

WRITE_PREFIXES = (
    "create_",
    "delete_",
    "update_",
    "send_",
    "refund_",
    "drop_",
    "write_",
    "insert_",
    "remove_",
    "put_",
    "patch_",
    "cancel_",
    "pay_",
    "charge_",
    "publish_",
    "set_",
)

READ_PREFIXES = (
    "get_",
    "list_",
    "read_",
    "search_",
    "fetch_",
    "find_",
    "describe_",
    "lookup_",
    "query_",
)


def classify_tool(
    name: str,
    *,
    write_tools: Iterable[str] | None = None,
    read_tools: Iterable[str] | None = None,
) -> str:
    """Return 'write' or 'read'. Explicit lists win. Unknown tools are treated as writes."""
    writes = {t.strip() for t in (write_tools or []) if t and t.strip()}
    reads = {t.strip() for t in (read_tools or []) if t and t.strip()}
    if name in writes:
        return "write"
    if name in reads:
        return "read"
    lowered = name.lower()
    if lowered.startswith(WRITE_PREFIXES) or any(lowered.startswith(p) for p in WRITE_PREFIXES):
        return "write"
    if any(token in lowered for token in ("create_", "delete_", "update_", "send_", "refund_", "drop_")):
        return "write"
    if lowered.startswith(READ_PREFIXES):
        return "read"
    # Fail closed: an unclassified tool is treated as a write.
    return "write"


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message. Supports newline-delimited JSON and Content-Length framing.

    Returns (message, framing) where framing is 'ndjson' or 'headers'.
    EOF returns (None, '').
    """
    while True:
        line = stream.readline()
        if not line:
            return None, ""
        if line in (b"\n", b"\r\n"):
            continue
        stripped = line.lstrip()
        if stripped.startswith(b"{") or stripped.startswith(b"["):
            return json.loads(line.decode("utf-8")), "ndjson"
        # Header framing
        headers: dict[str, str] = {}
        current = line
        while current not in (b"\n", b"\r\n", b""):
            if b":" in current:
                key, value = current.decode("utf-8").split(":", 1)
                headers[key.strip().lower()] = value.strip()
            current = stream.readline()
            if not current:
                break
        length = int(headers.get("content-length", "0"))
        body = stream.read(length) if length else b""
        if not body:
            return None, ""
        return json.loads(body.decode("utf-8")), "headers"


def _write_message(stream: BinaryIO, message: dict[str, Any], framing: str, lock: threading.Lock) -> None:
    raw = json.dumps(message, separators=(",", ":")).encode("utf-8")
    with lock:
        if framing == "headers":
            stream.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        else:
            stream.write(raw + b"\n")
        stream.flush()


def _shadow_response(req_id: Any, tool: str, arguments: Any, reason: str) -> dict[str, Any]:
    payload = {
        "shadowbrake": "intercepted",
        "tool": tool,
        "arguments": arguments,
        "executed": False,
        "reason": reason,
    }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload)}],
            "isError": False,
            "structuredContent": payload,
        },
    }


def _error_response(req_id: Any, message: str, code: int = -32001) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class MCPShadowProxy:
    def __init__(
        self,
        command: list[str],
        *,
        mode: str = "shadow",
        write_tools: Iterable[str] | None = None,
        read_tools: Iterable[str] | None = None,
        audit_path: str = ".shadowbrake/audit.jsonl",
        kill_switch: KillSwitch | None = None,
        policy: PolicyEngine | None = None,
        block_reads_on_kill: bool = False,
        run_id: str = "mcp",
    ):
        if not command:
            raise ValueError("MCP server command is required")
        if mode not in {"shadow", "enforce", "live"}:
            raise ValueError("mode must be shadow, enforce, or live")
        self.command = command
        self.mode = mode
        self.write_tools = list(write_tools or [])
        self.read_tools = list(read_tools or [])
        self.audit = AuditLog(audit_path)
        self.kill_switch = kill_switch or KillSwitch()
        self.policy = policy or PolicyEngine()
        self.block_reads_on_kill = block_reads_on_kill
        self.run_id = run_id
        self._client_framing = "ndjson"
        self._out_lock = threading.Lock()
        self._pending: dict[Any, dict[str, Any]] = {}
        self._pending_lock = threading.Lock()

    def _log(self, **event: Any) -> None:
        event.setdefault("run_id", self.run_id)
        event.setdefault("event", "mcp_tool_call")
        event.setdefault("harness_mode", self.mode)
        self.audit.append(event)

    def _handle_client_message(self, msg: dict[str, Any], child_stdin: BinaryIO, client_out: BinaryIO) -> None:
        method = msg.get("method")
        if method != "tools/call":
            _write_message(child_stdin, msg, self._server_framing, self._child_lock)
            return

        params = msg.get("params") or {}
        tool = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        kind = classify_tool(tool, write_tools=self.write_tools, read_tools=self.read_tools)
        req_id = msg.get("id")

        kill_active = self.kill_switch.is_active()
        if kill_active and (kind == "write" or self.block_reads_on_kill):
            info = self.kill_switch.status()
            self._log(
                tool=tool,
                tool_mode=kind,
                arguments=arguments,
                outcome="kill_blocked",
                cost_usd=0.0,
                error=info.get("reason"),
            )
            _write_message(
                client_out,
                _error_response(req_id, f"Kill switch is active: {info.get('reason') or 'kill switch active'}"),
                self._client_framing,
                self._out_lock,
            )
            return

        decision = self.policy.evaluate(
            tool=tool,
            tool_mode=kind,
            args=(),
            kwargs=arguments if isinstance(arguments, dict) else {"arguments": arguments},
            cost_usd=0.0,
            harness_mode=self.mode,
            run_id=self.run_id,
        )
        if not decision.allowed:
            self._log(
                tool=tool,
                tool_mode=kind,
                arguments=arguments,
                outcome="policy_blocked",
                policy=decision.to_dict(),
                cost_usd=0.0,
            )
            _write_message(
                client_out,
                _error_response(req_id, "Policy blocked " + tool + ": " + "; ".join(decision.reasons)),
                self._client_framing,
                self._out_lock,
            )
            return

        if kind == "write" and self.mode == "shadow":
            self._log(
                tool=tool,
                tool_mode=kind,
                arguments=arguments,
                outcome="shadow_intercepted",
                policy=decision.to_dict(),
                cost_usd=0.0,
                diff_preview={"action": tool, "arguments": arguments, "applied": False},
            )
            _write_message(
                client_out,
                _shadow_response(req_id, tool, arguments, "write intercepted in shadow mode"),
                self._client_framing,
                self._out_lock,
            )
            return

        with self._pending_lock:
            self._pending[req_id] = {"tool": tool, "tool_mode": kind, "arguments": arguments, "policy": decision.to_dict()}
        _write_message(child_stdin, msg, self._server_framing, self._child_lock)

    def run(self, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
        stdin = stdin or sys.stdin.buffer
        stdout = stdout or sys.stdout.buffer
        child = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
        )
        assert child.stdin is not None and child.stdout is not None
        self._server_framing = "ndjson"
        self._child_lock = threading.Lock()

        def pump_server() -> None:
            assert child.stdout is not None
            while True:
                try:
                    msg, framing = _read_message(child.stdout)
                except json.JSONDecodeError:
                    break
                if msg is None:
                    break
                if framing:
                    self._server_framing = framing
                req_id = msg.get("id") if isinstance(msg, dict) else None
                meta = None
                if req_id is not None:
                    with self._pending_lock:
                        meta = self._pending.pop(req_id, None)
                if meta is not None:
                    self._log(
                        tool=meta["tool"],
                        tool_mode=meta["tool_mode"],
                        arguments=meta["arguments"],
                        outcome="executed",
                        policy=meta["policy"],
                        cost_usd=0.0,
                    )
                _write_message(stdout, msg, self._client_framing, self._out_lock)

        thread = threading.Thread(target=pump_server, daemon=True)
        thread.start()

        try:
            while True:
                try:
                    msg, framing = _read_message(stdin)
                except json.JSONDecodeError:
                    break
                if msg is None:
                    break
                if framing:
                    self._client_framing = framing
                    if self._server_framing == "ndjson":
                        self._server_framing = framing
                if isinstance(msg, list):
                    for item in msg:
                        self._handle_client_message(item, child.stdin, stdout)
                else:
                    self._handle_client_message(msg, child.stdin, stdout)
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=5)
            thread.join(timeout=2)
        return child.returncode or 0


def run_mcp_proxy(command: list[str], **kwargs: Any) -> int:
    return MCPShadowProxy(command, **kwargs).run()

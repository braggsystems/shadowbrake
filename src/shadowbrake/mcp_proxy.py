"""Zero-dependency stdio MCP proxy that shadows write tools."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import IO, Any, Literal

from .audit import AuditLog, json_safe
from .errors import AuditLogError, ConfigurationError
from .killswitch import KillSwitch
from .policy import PolicyEngine, _redact

__all__ = ["MCPShadowProxy", "classify_tool", "run_mcp_proxy"]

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

_WRITE_TOKENS = ("create_", "delete_", "update_", "send_", "refund_", "drop_")
_HEADER_PREFIXES = (b"content-length:", b"content-type:")
MAX_MESSAGE_BYTES = 16 * 1024 * 1024

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
BLOCKED_ERROR = -32001


def classify_tool(
    name: str,
    *,
    write_tools: Iterable[str] | None = None,
    read_tools: Iterable[str] | None = None,
) -> Literal["read", "write"]:
    """Return 'write' or 'read'. Explicit lists win. Unknown tools are treated as writes."""
    writes = {t.strip() for t in (write_tools or []) if t and t.strip()}
    reads = {t.strip() for t in (read_tools or []) if t and t.strip()}
    if name in writes:
        return "write"
    if name in reads:
        return "read"
    lowered = name.lower()
    if lowered.startswith(WRITE_PREFIXES) or any(token in lowered for token in _WRITE_TOKENS):
        return "write"
    if lowered.startswith(READ_PREFIXES):
        return "read"
    # Fail closed: an unclassified tool is treated as a write.
    return "write"


class FramingError(ValueError):
    """A message could not be decoded."""

    def __init__(self, message: str, framing: str, *, fatal: bool = False) -> None:
        super().__init__(message)
        self.framing = framing
        self.fatal = fatal


def _decode(raw: bytes, framing: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise FramingError(f"invalid JSON: {exc}", framing) from exc


def _read_message(stream: IO[bytes]) -> tuple[Any, str]:
    """Read one JSON-RPC message. Supports newline-delimited JSON and Content-Length framing.

    Returns (message, framing) where framing is 'ndjson' or 'headers'.
    EOF returns (None, '').
    """
    while True:
        line = stream.readline(MAX_MESSAGE_BYTES + 1)
        if not line:
            return None, ""
        if len(line) > MAX_MESSAGE_BYTES:
            raise FramingError("message exceeds size limit", "ndjson", fatal=True)
        stripped = line.strip()
        if not stripped:
            continue
        if not stripped.lower().startswith(_HEADER_PREFIXES):
            return _decode(stripped, "ndjson"), "ndjson"

        headers: dict[str, str] = {}
        current = stripped
        while current:
            key, sep, value = current.decode("ascii", errors="replace").partition(":")
            if not sep:
                raise FramingError("malformed header", "headers", fatal=True)
            headers[key.strip().lower()] = value.strip()
            nxt = stream.readline(MAX_MESSAGE_BYTES + 1)
            if not nxt:
                raise FramingError("unexpected EOF in headers", "headers", fatal=True)
            current = nxt.strip()
        try:
            length = int(headers.get("content-length", ""))
        except ValueError as exc:
            raise FramingError("invalid Content-Length", "headers", fatal=True) from exc
        if length <= 0 or length > MAX_MESSAGE_BYTES:
            raise FramingError("Content-Length out of range", "headers", fatal=True)
        body = stream.read(length)
        if len(body) < length:
            raise FramingError("unexpected EOF in body", "headers", fatal=True)
        return _decode(body, "headers"), "headers"


def _write_message(stream: IO[bytes], message: Any, framing: str, lock: threading.Lock) -> None:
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


def _error_response(req_id: Any, message: str, code: int = BLOCKED_ERROR) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _valid_id(req_id: Any) -> bool:
    return req_id is None or (isinstance(req_id, (str, int)) and not isinstance(req_id, bool))


class MCPShadowProxy:
    """Interpose Shadowbrake controls between an MCP client and a stdio MCP server."""

    def __init__(
        self,
        command: list[str],
        *,
        mode: str = "shadow",
        write_tools: Iterable[str] | None = None,
        read_tools: Iterable[str] | None = None,
        audit_path: str | os.PathLike[str] = ".shadowbrake/audit.jsonl",
        kill_switch: KillSwitch | None = None,
        policy: PolicyEngine | None = None,
        block_reads_on_kill: bool = False,
        run_id: str = "mcp",
    ) -> None:
        if not command:
            raise ConfigurationError("MCP server command is required")
        if mode not in {"shadow", "enforce", "live"}:
            raise ConfigurationError("mode must be shadow, enforce, or live")
        self.command = list(command)
        self.mode = mode
        self.write_tools = list(write_tools or [])
        self.read_tools = list(read_tools or [])
        self.audit = AuditLog(audit_path)
        self.kill_switch = kill_switch or KillSwitch(Path(audit_path).parent / "killswitch")
        self.policy = policy if policy is not None else PolicyEngine()
        self.block_reads_on_kill = block_reads_on_kill
        self.run_id = run_id
        self._client_framing = "ndjson"
        self._server_framing = "ndjson"
        self._server_framing_seen = False
        self._out_lock = threading.Lock()
        self._child_lock = threading.Lock()
        self._pending: dict[Any, dict[str, Any]] = {}
        self._pending_lock = threading.Lock()

    def _log(self, **event: Any) -> None:
        event.setdefault("run_id", self.run_id)
        event.setdefault("event", "mcp_tool_call")
        event.setdefault("harness_mode", self.mode)
        event.setdefault("cost_usd", 0.0)
        self.audit.append(event)

    def _reply(self, client_out: IO[bytes], message: dict[str, Any]) -> None:
        _write_message(client_out, message, self._client_framing, self._out_lock)

    def _forward(self, child_stdin: IO[bytes], msg: dict[str, Any]) -> None:
        _write_message(child_stdin, msg, self._server_framing, self._child_lock)

    def _handle_client_message(
        self, msg: Any, child_stdin: IO[bytes], client_out: IO[bytes]
    ) -> None:
        if not isinstance(msg, dict):
            self._reply(client_out, _error_response(None, "Invalid Request", INVALID_REQUEST))
            return
        if msg.get("method") != "tools/call":
            self._forward(child_stdin, msg)
            return

        is_notification = "id" not in msg
        req_id = msg.get("id")
        if not _valid_id(req_id):
            self._reply(client_out, _error_response(None, "Invalid Request id", INVALID_REQUEST))
            return

        def respond(response: dict[str, Any]) -> None:
            if not is_notification:
                self._reply(client_out, response)

        params = msg.get("params")
        tool = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if arguments is None:
            arguments = {}
        if not isinstance(tool, str) or not tool or not isinstance(arguments, dict):
            respond(_error_response(req_id, "Invalid tools/call params", INVALID_PARAMS))
            return

        kind = classify_tool(tool, write_tools=self.write_tools, read_tools=self.read_tools)
        base: dict[str, Any] = {"tool": tool, "tool_mode": kind, "arguments": arguments}

        if self._kill_blocked(kind, base, req_id, respond):
            return

        decision = self.policy.evaluate(
            tool=tool,
            tool_mode=kind,
            args=(),
            kwargs=arguments,
            cost_usd=0.0,
            harness_mode=self.mode,
            run_id=self.run_id,
        )
        base["policy"] = decision.to_dict()
        if not decision.allowed:
            if "pii" in decision.rules:
                base["arguments"] = _redact(json_safe(arguments))
                base["policy"] = _redact(base["policy"])
            self._log(**base, outcome="policy_blocked")
            reasons = "; ".join(base["policy"]["reasons"])
            respond(_error_response(req_id, f"Policy blocked {tool}: {reasons}"))
            return

        if self._kill_blocked(kind, base, req_id, respond):
            return

        if kind == "write" and self.mode == "shadow":
            self._log(
                **base,
                outcome="shadow_intercepted",
                diff_preview={"action": tool, "arguments": arguments, "applied": False},
            )
            respond(_shadow_response(req_id, tool, arguments, "write intercepted in shadow mode"))
            return

        if is_notification:
            # tools/call is a request; a notification form cannot be audited on completion.
            self._log(**base, outcome="policy_blocked", error="tools/call notification rejected")
            return

        with self._pending_lock:
            duplicate = req_id in self._pending
            if not duplicate:
                self._pending[req_id] = base
        if duplicate:
            respond(_error_response(req_id, "Duplicate request id", INVALID_REQUEST))
            return
        self._forward(child_stdin, msg)

    def _kill_blocked(self, kind: str, base: dict[str, Any], req_id: Any, respond: Any) -> bool:
        if kind != "write" and not self.block_reads_on_kill:
            return False
        info = self.kill_switch.status()
        if not info["active"]:
            return False
        self._log(**base, outcome="kill_blocked", error=info.get("reason"))
        reason = info.get("reason") or "kill switch active"
        respond(_error_response(req_id, f"Kill switch is active: {reason}"))
        return True

    def _handle_server_message(self, msg: Any, client_out: IO[bytes]) -> None:
        if isinstance(msg, dict) and "method" not in msg and "id" in msg:
            req_id = msg["id"]
            meta = None
            if _valid_id(req_id):
                with self._pending_lock:
                    meta = self._pending.pop(req_id, None)
            if meta is not None:
                result = msg.get("result")
                failed = "error" in msg or (
                    isinstance(result, dict) and result.get("isError") is True
                )
                self._log(**meta, outcome="error" if failed else "executed")
        _write_message(client_out, msg, self._client_framing, self._out_lock)

    def _pump_server(self, child_stdout: IO[bytes], client_out: IO[bytes]) -> None:
        try:
            while True:
                try:
                    msg, framing = _read_message(child_stdout)
                except FramingError as exc:
                    print(f"shadowbrake: dropping server output: {exc}", file=sys.stderr)
                    if exc.fatal:
                        return
                    continue
                if not framing:
                    return
                self._server_framing = framing
                self._server_framing_seen = True
                self._handle_server_message(msg, client_out)
        except (OSError, ValueError):
            return
        except AuditLogError as exc:
            print(f"shadowbrake: audit log failure: {exc}", file=sys.stderr)

    def run(self, stdin: IO[bytes] | None = None, stdout: IO[bytes] | None = None) -> int:
        """Run the proxy until the client closes its input."""
        client_in = stdin if stdin is not None else sys.stdin.buffer
        client_out = stdout if stdout is not None else sys.stdout.buffer
        child = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        child_stdin = child.stdin
        child_stdout = child.stdout
        if child_stdin is None or child_stdout is None:  # pragma: no cover
            child.kill()
            raise RuntimeError("failed to open MCP server pipes")

        thread = threading.Thread(
            target=self._pump_server, args=(child_stdout, client_out), daemon=True
        )
        thread.start()
        try:
            while True:
                try:
                    msg, framing = _read_message(client_in)
                except FramingError as exc:
                    self._client_framing = exc.framing
                    self._reply(
                        client_out, _error_response(None, f"Parse error: {exc}", PARSE_ERROR)
                    )
                    if exc.fatal:
                        break
                    continue
                if not framing:
                    break
                self._client_framing = framing
                if not self._server_framing_seen:
                    self._server_framing = framing
                try:
                    self._handle_client_message(msg, child_stdin, client_out)
                except AuditLogError as exc:
                    req_id = msg.get("id") if isinstance(msg, dict) else None
                    self._reply(
                        client_out,
                        _error_response(
                            req_id if _valid_id(req_id) else None,
                            f"Audit log failure: {exc}",
                            INTERNAL_ERROR,
                        ),
                    )
                    break
        except BrokenPipeError:
            pass
        finally:
            with contextlib.suppress(OSError):
                child_stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    child.kill()
                    child.wait()
            thread.join(timeout=2)
            if not thread.is_alive():
                with contextlib.suppress(OSError):
                    child_stdout.close()
            with self._pending_lock:
                leftover = list(self._pending.values())
                self._pending.clear()
            for meta in leftover:
                with contextlib.suppress(AuditLogError, OSError):
                    self._log(**meta, outcome="error", error="server exited before responding")
        return child.returncode or 0


def run_mcp_proxy(command: list[str], **kwargs: Any) -> int:
    """Convenience wrapper around MCPShadowProxy.run()."""
    return MCPShadowProxy(command, **kwargs).run()

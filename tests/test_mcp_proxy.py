from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from shadowbrake import (
    AuditLog,
    ConfigurationError,
    KillSwitch,
    PolicyEngine,
    mcp_proxy,
    verify_chain,
)
from shadowbrake.mcp_proxy import (
    FramingError,
    MCPShadowProxy,
    _read_message,
    _write_message,
    classify_tool,
)

from .conftest import Paths

FAKE_SERVER = r"""
import json, sys

def read():
    line = sys.stdin.buffer.readline()
    while line and not line.strip():
        line = sys.stdin.buffer.readline()
    if not line:
        return None, None
    if line.lower().startswith(b"content-length:"):
        n = int(line.split(b":")[1])
        sys.stdin.buffer.readline()
        return json.loads(sys.stdin.buffer.read(n)), "headers"
    return json.loads(line), "ndjson"

def write(msg, framing):
    raw = json.dumps(msg).encode()
    if framing == "headers":
        sys.stdout.buffer.write(b"Content-Length: %d\r\n\r\n" % len(raw) + raw)
    else:
        sys.stdout.buffer.write(raw + b"\n")
    sys.stdout.buffer.flush()

while True:
    msg, framing = read()
    if msg is None:
        break
    method = msg.get("method")
    if method == "initialize":
        result = {"serverInfo": {"name": "fake"}}
        write({"jsonrpc": "2.0", "id": msg["id"], "result": result}, framing)
    elif method == "tools/call":
        name = msg["params"]["name"]
        if name == "get_failure":
            error = {"code": -1, "message": "x"}
            write({"jsonrpc": "2.0", "id": msg["id"], "error": error}, framing)
        elif name == "get_silent":
            pass
        else:
            content = [{"type": "text", "text": "executed:" + name}]
            result = {"content": content, "isError": False}
            write({"jsonrpc": "2.0", "id": msg["id"], "result": result}, framing)
    elif method == "noisy":
        sys.stdout.buffer.write(b"not json\n")
        write({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}, framing)
        write({"jsonrpc": "2.0", "id": msg["id"], "result": {}}, framing)
    elif "id" in msg:
        write({"jsonrpc": "2.0", "id": msg["id"], "result": {"echo": method}}, framing)
    else:
        write({"jsonrpc": "2.0", "method": "notifications/ack", "params": {"of": method}}, framing)
"""


def req(i: Any, method: str, **params: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": i, "method": method, "params": params}


def call(i: Any, name: str, **arguments: Any) -> dict[str, Any]:
    return req(i, "tools/call", name=name, arguments=arguments)


def encode(*msgs: Any) -> bytes:
    return b"".join(json.dumps(m).encode() + b"\n" for m in msgs)


@pytest.fixture
def server(tmp_path: Path) -> list[str]:
    script = tmp_path / "server.py"
    script.write_text(FAKE_SERVER, encoding="utf-8")
    return [sys.executable, str(script)]


def make_proxy(paths: Paths, server: list[str], **kwargs: Any) -> MCPShadowProxy:
    kwargs.setdefault("kill_switch", KillSwitch(paths.kill))
    return MCPShadowProxy(server, audit_path=paths.audit, **kwargs)


def drive(proxy: MCPShadowProxy, data: bytes) -> list[dict[str, Any]]:
    out = io.BytesIO()
    assert proxy.run(io.BytesIO(data), out) == 0
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


def by_id(replies: list[dict[str, Any]]) -> dict[Any, dict[str, Any]]:
    return {r["id"]: r for r in replies if "id" in r}


def outcomes(paths: Paths) -> list[tuple[str, str]]:
    return [(r["tool"], r["outcome"]) for r in AuditLog(paths.audit).read()]


def test_classify_tool() -> None:
    assert classify_tool("get_order") == "read"
    for name in ("refund_order", "create_ticket", "delete_row", "update_crm", "send_email"):
        assert classify_tool(name) == "write"
    assert classify_tool("get_or_create_user") == "write"
    assert classify_tool("mystery", write_tools=["mystery"]) == "write"
    assert classify_tool("mystery", read_tools=["mystery", " "]) == "read"
    assert classify_tool("mystery") == "write"


def test_read_passthrough_and_write_shadow(paths: Paths, server: list[str]) -> None:
    replies = by_id(
        drive(
            make_proxy(paths, server),
            encode(
                req(1, "initialize"),
                req(2, "tools/list"),
                call(3, "get_order", id="A1"),
                call(4, "refund_order", id="A1", amount=48),
            ),
        )
    )
    assert replies[1]["result"]["serverInfo"]["name"] == "fake"
    assert replies[2]["result"]["echo"] == "tools/list"
    assert replies[3]["result"]["content"][0]["text"] == "executed:get_order"
    assert replies[4]["result"]["structuredContent"]["shadowbrake"] == "intercepted"
    assert sorted(outcomes(paths)) == [
        ("get_order", "executed"),
        ("refund_order", "shadow_intercepted"),
    ]
    assert verify_chain(paths.audit)["ok"] is True


def test_enforce_mode_forwards_writes(paths: Paths, server: list[str]) -> None:
    replies = drive(make_proxy(paths, server, mode="enforce"), encode(call(1, "refund_order")))
    assert replies[0]["result"]["content"][0]["text"] == "executed:refund_order"
    assert outcomes(paths) == [("refund_order", "executed")]


def test_notifications(paths: Paths, server: list[str]) -> None:
    replies = drive(
        make_proxy(paths, server),
        encode(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "refund_order"}},
            {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "get_order"}},
            {"jsonrpc": "2.0", "method": "tools/call", "params": {}},
        ),
    )
    assert replies == [
        {
            "jsonrpc": "2.0",
            "method": "notifications/ack",
            "params": {"of": "notifications/initialized"},
        }
    ]
    assert outcomes(paths) == [
        ("refund_order", "shadow_intercepted"),
        ("get_order", "policy_blocked"),
    ]


def test_malformed_input_is_survivable(paths: Paths, server: list[str]) -> None:
    data = (
        b"\n{broken\n"
        b"garbage\n"
        b"\xff\n"
        + encode([], req([1], "tools/call", name="get_x"), req(2, "tools/call"))
        + encode(req(3, "tools/call", name="get_x", arguments=[1]), req(4, "ping"))
    )
    replies = drive(make_proxy(paths, server), data)
    codes = [r["error"]["code"] for r in replies if "error" in r]
    assert codes == [-32700, -32700, -32700, -32600, -32600, -32602, -32602]
    assert by_id(replies)[4]["result"]["echo"] == "ping"


def test_kill_switch_active(paths: Paths, server: list[str]) -> None:
    KillSwitch(paths.kill).trip("mcp halt")
    replies = by_id(
        drive(make_proxy(paths, server), encode(call(1, "refund_order"), call(2, "get_order")))
    )
    assert "Kill switch is active: mcp halt" in replies[1]["error"]["message"]
    assert "result" in replies[2]
    blocked = drive(
        make_proxy(paths, server, block_reads_on_kill=True), encode(call(3, "get_order"))
    )
    assert "error" in blocked[0]


def test_kill_switch_during_policy(paths: Paths, server: list[str]) -> None:
    ks = KillSwitch(paths.kill)

    def hook(event: dict[str, Any]) -> bool:
        ks.trip("late")
        return True

    proxy = make_proxy(
        paths, server, mode="enforce", kill_switch=ks, policy=PolicyEngine(on_write_attempt=hook)
    )
    replies = drive(proxy, encode(call(1, "refund_order")))
    assert "late" in replies[0]["error"]["message"]


def test_policy_block_and_redaction(paths: Paths, server: list[str]) -> None:
    proxy = make_proxy(paths, server, policy=PolicyEngine(block_pii=True, max_calls_per_tool=1))
    replies = by_id(
        drive(
            proxy,
            encode(
                call(1, "send_email", to="a@example.com"),
                call(2, "get_order"),
                call(3, "get_order"),
            ),
        )
    )
    assert "Policy blocked send_email" in replies[1]["error"]["message"]
    assert "max calls" in replies[3]["error"]["message"]
    assert "a@example.com" not in paths.audit.read_text()


def test_server_errors_and_noise(paths: Paths, server: list[str]) -> None:
    replies = drive(
        make_proxy(paths, server),
        encode(req(1, "noisy"), call(2, "get_failure"), call(3, "get_silent")),
    )
    assert any(r.get("method") == "notifications/progress" for r in replies)
    assert ("get_failure", "error") in outcomes(paths)
    assert ("get_silent", "error") in outcomes(paths)


def test_duplicate_request_id(paths: Paths, server: list[str]) -> None:
    proxy = make_proxy(paths, server)
    child, client = io.BytesIO(), io.BytesIO()
    proxy._handle_client_message(call(1, "get_order"), child, client)
    proxy._handle_client_message(call(1, "get_order"), child, client)
    assert json.loads(client.getvalue())["error"]["message"] == "Duplicate request id"
    proxy._handle_server_message({"jsonrpc": "2.0", "id": 1, "method": "ping"}, client)
    assert 1 in proxy._pending


def test_header_framing(paths: Paths, server: list[str]) -> None:
    data = io.BytesIO()
    lock = threading.Lock()
    _write_message(data, call(1, "get_order"), "headers", lock)
    _write_message(data, call(2, "refund_order"), "headers", lock)
    out = io.BytesIO()
    assert make_proxy(paths, server).run(io.BytesIO(data.getvalue()), out) == 0
    out.seek(0)
    first, framing = _read_message(out)
    second, _ = _read_message(out)
    assert framing == "headers"
    assert {first["id"], second["id"]} == {1, 2}
    assert _read_message(out) == (None, "")


@pytest.mark.parametrize(
    "raw",
    [
        b"Content-Length: 5\r\n",
        b"Content-Length: 5\r\nbadheader\r\n\r\n",
        b"Content-Length: x\r\n\r\n",
        b"Content-Length: 0\r\n\r\n",
        b"Content-Length: 10\r\n\r\n{}",
    ],
)
def test_fatal_framing(raw: bytes) -> None:
    with pytest.raises(FramingError) as exc:
        _read_message(io.BytesIO(raw))
    assert exc.value.fatal


def test_oversized_line(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_proxy, "MAX_MESSAGE_BYTES", 8)
    with pytest.raises(FramingError, match="size limit"):
        _read_message(io.BytesIO(b"x" * 20))


def test_fatal_framing_stops_proxy(paths: Paths, server: list[str]) -> None:
    out = io.BytesIO()
    assert make_proxy(paths, server).run(io.BytesIO(b"Content-Length: 0\r\n\r\n"), out) == 0
    out.seek(0)
    msg, _ = _read_message(out)
    assert msg["error"]["code"] == -32700


def test_pump_server_failures(paths: Paths, server: list[str]) -> None:
    proxy = make_proxy(paths, server)
    proxy._pump_server(io.BytesIO(b"Content-Length: 0\r\n\r\n"), io.BytesIO())
    closed = io.BytesIO()
    closed.close()
    proxy._pump_server(io.BytesIO(encode({"jsonrpc": "2.0", "id": 1, "result": {}})), closed)
    paths.audit.write_text("corrupt\n")
    proxy._pending[1] = {"tool": "get_x", "tool_mode": "read", "arguments": {}}
    proxy._pump_server(io.BytesIO(encode({"jsonrpc": "2.0", "id": 1, "result": {}})), io.BytesIO())


def test_audit_failure_fails_closed(paths: Paths, server: list[str]) -> None:
    paths.audit.write_text("corrupt\n")
    out = io.BytesIO()
    data = encode(call(1, "refund_order"), call(2, "get_x"))
    assert make_proxy(paths, server).run(io.BytesIO(data), out) == 1
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert len(replies) == 1
    assert replies[0]["error"]["code"] == -32603


class _BrokenOut(io.BytesIO):
    def write(self, b: Any) -> int:
        raise BrokenPipeError


def test_broken_client_pipe(paths: Paths, server: list[str]) -> None:
    proxy = make_proxy(paths, server)
    assert proxy.run(io.BytesIO(encode(call(1, "refund_order"))), _BrokenOut()) == 0


def test_stubborn_server_is_terminated(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    real_wait = subprocess.Popen.wait
    calls: list[float | None] = []

    def wait(self: subprocess.Popen[bytes], timeout: float | None = None) -> int:
        calls.append(timeout)
        if len(calls) == 1:
            raise subprocess.TimeoutExpired("srv", 5)
        return real_wait(self, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", wait)
    script = "import time; time.sleep(30)"
    proxy = make_proxy(paths, [sys.executable, "-c", script])
    assert proxy.run(io.BytesIO(b""), io.BytesIO()) != 0
    assert len(calls) == 2


def test_invalid_config() -> None:
    with pytest.raises(ConfigurationError):
        MCPShadowProxy([])
    with pytest.raises(ConfigurationError):
        MCPShadowProxy(["x"], mode="yolo")


def test_cli_subprocess(paths: Paths, server: list[str]) -> None:
    src = str(Path(mcp_proxy.__file__).resolve().parents[1])
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "shadowbrake",
            "mcp-wrap",
            "--audit",
            str(paths.audit),
            "--write-tools",
            "get_order",
            "--read-tools",
            "refund_order",
            "--",
            *server,
        ],
        input=encode(call(1, "get_order"), call(2, "refund_order")),
        capture_output=True,
        cwd=paths.root,
        env={**os.environ, "PYTHONPATH": src},
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    replies = by_id([json.loads(line) for line in proc.stdout.splitlines()])
    assert "structuredContent" in replies[1]["result"]
    assert replies[2]["result"]["content"][0]["text"] == "executed:refund_order"

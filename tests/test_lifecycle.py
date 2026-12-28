from __future__ import annotations

import io
import json
import numbers
import os
import queue
import signal
import sys
import threading
from typing import Any

import pytest

from shadowbrake import AuditLog, burn_in_report
from shadowbrake.audit import json_safe
from shadowbrake.mcp_proxy import MCPShadowProxy, _install_signal_handlers

from .conftest import Paths

IDLE = [sys.executable, "-c", "import sys; sys.stdin.read()"]


class _Pipe:
    def __init__(self) -> None:
        r, w = os.pipe()
        self.reader = os.fdopen(r, "rb")
        self.writer = os.fdopen(w, "wb")

    def close(self) -> None:
        self.writer.close()
        self.reader.close()


def test_server_exit_ends_session(paths: Paths) -> None:
    pipe = _Pipe()
    try:
        proxy = MCPShadowProxy([sys.executable, "-c", "pass"], audit_path=paths.audit)
        assert proxy.run(pipe.reader, io.BytesIO()) == 0
    finally:
        pipe.close()


def test_queued_message_after_server_exit(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = MCPShadowProxy(IDLE, audit_path=paths.audit)
    pumps: list[threading.Thread] = []
    release = threading.Event()

    def pump(*args: Any) -> None:
        pumps.append(threading.current_thread())
        release.wait(timeout=5)

    monkeypatch.setattr(proxy, "_pump_server", pump)

    def reader(stream: Any, inbox: queue.Queue[Any]) -> None:
        inbox.put(({"jsonrpc": "2.0", "id": 1, "method": "ping"}, "ndjson"))

    real_get = queue.Queue.get
    calls: list[int] = []

    def get(self: queue.Queue[Any], *args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise queue.Empty
        release.set()
        while not pumps:
            threading.Event().wait(0.01)
        pumps[0].join(timeout=5)
        return real_get(self, *args, **kwargs)

    monkeypatch.setattr(proxy, "_read_client", reader)
    monkeypatch.setattr(queue.Queue, "get", get)
    out = io.BytesIO()
    assert proxy.run(io.BytesIO(), out) == 0
    assert out.getvalue() == b""
    assert len(calls) == 2


def test_closed_client_input(paths: Paths) -> None:
    closed = io.BytesIO()
    closed.close()
    assert MCPShadowProxy(IDLE, audit_path=paths.audit).run(closed, io.BytesIO()) == 0


def test_pump_failure_exit_code(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = MCPShadowProxy(IDLE, audit_path=paths.audit)

    def fail(*args: Any) -> None:
        proxy._server_failed = True

    monkeypatch.setattr(proxy, "_pump_server", fail)
    assert proxy.run(io.BytesIO(b""), io.BytesIO()) == 1


def test_notification_audit_failure_is_silent(paths: Paths) -> None:
    paths.audit.write_text("bad\n")
    msg = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "send_x"}}
    out = io.BytesIO()
    data = io.BytesIO(json.dumps(msg).encode() + b"\n")
    assert MCPShadowProxy(IDLE, audit_path=paths.audit).run(data, out) == 1
    assert out.getvalue() == b""


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_sigterm_in_process(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = MCPShadowProxy(IDLE, audit_path=paths.audit)

    def handler(*args: Any) -> None:
        os.kill(os.getpid(), signal.SIGTERM)

    monkeypatch.setattr(proxy, "_handle_client_message", handler)
    data = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    assert proxy.run(data, io.BytesIO()) == 128 + signal.SIGTERM


def test_signal_handlers_skipped_off_main_thread() -> None:
    seen: list[Any] = []
    t = threading.Thread(target=lambda: seen.append(_install_signal_handlers()()))
    t.start()
    t.join()
    assert seen == [None]


def test_misc_edges(paths: Paths) -> None:
    class Int:
        def __int__(self) -> int:
            return 4

    numbers.Integral.register(Int)
    assert json_safe(Int()) == 4

    log = AuditLog(paths.audit)
    log.append({"a": 1})
    log.append({"a": 2})
    lines = paths.audit.read_text().splitlines()
    first = json.loads(lines[0])
    first["a"] = 9
    paths.audit.write_text(json.dumps(first) + "\n" + lines[1] + "\n")
    report = burn_in_report(paths.audit)
    assert report["records"] == 2
    assert report["integrity"]["ok"] is False

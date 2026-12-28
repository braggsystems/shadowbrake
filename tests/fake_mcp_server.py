"""Minimal MCP stdio server used by the integration tests."""

from __future__ import annotations

import json
import os
import signal
import sys
from pathlib import Path
from typing import Any


def main() -> None:
    state = Path(sys.argv[1])
    (state / "server.pid").write_text(str(os.getpid()))
    log = state / "received.jsonl"

    def on_term(signum: int, frame: Any) -> None:
        (state / "server.exit").write_text("sigterm")
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, on_term)

    def send(msg: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(msg) + "\n")
        if "id" not in msg:
            continue
        method = msg.get("method")
        result: dict[str, Any]
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "fake-mcp"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "get_order"}, {"name": "refund_order"}]}
        elif method == "tools/call":
            params = msg["params"]
            text = json.dumps({"ran": params["name"], "args": params.get("arguments", {})})
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        else:
            result = {"echo": method}
        send({"jsonrpc": "2.0", "id": msg["id"], "result": result})
    (state / "server.exit").write_text("eof")


if __name__ == "__main__":
    main()

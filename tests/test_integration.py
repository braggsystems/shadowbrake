from __future__ import annotations

import json
import multiprocessing
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import shadowbrake
from shadowbrake import AuditLog, Harness, PolicyEngine, PolicyViolationError, verify_chain
from shadowbrake.audit import GENESIS, burn_in_report, hash_record

from .conftest import Paths

SRC = str(Path(shadowbrake.__file__).resolve().parents[1])
SERVER = Path(__file__).with_name("fake_mcp_server.py")
ENV = {**os.environ, "PYTHONPATH": SRC}
ENV.pop("SHADOWBRAKE_KILL", None)


def cli(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "shadowbrake", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        env={**ENV, "SHADOWBRAKE_KILL_PATH": str(cwd / "killswitch")},
        timeout=30,
        check=False,
    )


class Session:
    def __init__(self, root: Path, *flags: str) -> None:
        self.root = root
        self.audit = root / "audit.jsonl"
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "shadowbrake",
                "mcp-wrap",
                "--audit",
                str(self.audit),
                *flags,
                "--",
                sys.executable,
                str(SERVER),
                str(root),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=root,
            env={**ENV, "SHADOWBRAKE_KILL_PATH": str(root / "killswitch")},
        )

    def send_raw(self, data: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, msg: dict[str, Any]) -> None:
        self.send_raw(json.dumps(msg).encode() + b"\n")

    def recv(self) -> dict[str, Any]:
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        assert line, "proxy closed stdout"
        reply: dict[str, Any] = json.loads(line)
        return reply

    def request(self, i: int, method: str, **params: Any) -> dict[str, Any]:
        self.send({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
        return self.recv()

    def call(self, i: int, name: str, **arguments: Any) -> dict[str, Any]:
        return self.request(i, "tools/call", name=name, arguments=arguments)

    def received(self) -> list[dict[str, Any]]:
        log = self.root / "received.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()]

    def server_pid(self) -> int:
        return int((self.root / "server.pid").read_text())

    def close(self) -> int:
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        code = self.proc.wait(timeout=20)
        self._drain()
        return code

    def _drain(self) -> None:
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream is not None:
                stream.close()


def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    s = Session(tmp_path)
    try:
        yield s
    finally:
        if s.proc.poll() is None:
            s.proc.kill()
            s.proc.wait()
        s._drain()


@pytest.mark.skipif(os.name != "posix", reason="POSIX process checks")
def test_mcp_end_to_end(session: Session) -> None:
    init = session.request(1, "initialize", protocolVersion="2025-06-18")
    assert init["result"]["serverInfo"]["name"] == "fake-mcp"
    session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    listing = session.request(2, "tools/list")
    assert listing["id"] == 2
    assert [t["name"] for t in listing["result"]["tools"]] == ["get_order", "refund_order"]

    read = session.call(3, "get_order", order_id="A1")
    assert json.loads(read["result"]["content"][0]["text"]) == {
        "ran": "get_order",
        "args": {"order_id": "A1"},
    }

    shadow = session.call(4, "refund_order", order_id="A1", amount=48)
    content = shadow["result"]["structuredContent"]
    assert content["shadowbrake"] == "intercepted"
    assert content["executed"] is False

    session.send_raw(b"{this is not json\n")
    assert session.recv()["error"]["code"] == -32700
    assert session.request(5, "ping")["result"] == {"echo": "ping"}

    killed = cli(
        "kill", "--kill-path", str(session.root / "killswitch"), "--reason", "ops", cwd=session.root
    )
    assert killed.returncode == 0
    blocked = session.call(6, "refund_order", order_id="A2")
    assert blocked["error"]["code"] == -32001
    assert "ops" in blocked["error"]["message"]

    pid = session.server_pid()
    assert session.close() == 0
    assert (session.root / "server.exit").read_text() == "eof"
    assert _gone(pid)

    received = session.received()
    assert received[0] == {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18"},
    }
    methods = [m["method"] for m in received]
    assert methods == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/call",
        "ping",
    ]
    assert verify_chain(session.audit)["ok"] is True
    outcomes = [(r["tool"], r["outcome"]) for r in AuditLog(session.audit)]
    assert outcomes == [
        ("get_order", "executed"),
        ("refund_order", "shadow_intercepted"),
        ("refund_order", "kill_blocked"),
    ]


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_mcp_sigterm_cleans_up_child(session: Session) -> None:
    session.request(1, "initialize")
    pid = session.server_pid()
    session.proc.send_signal(signal.SIGTERM)
    assert session.proc.wait(timeout=20) == 128 + signal.SIGTERM
    assert _gone(pid)
    assert (session.root / "server.exit").exists()
    assert session.proc.stdin is not None
    session.proc.stdin.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_mcp_exits_when_server_dies(session: Session) -> None:
    session.request(1, "initialize")
    os.kill(session.server_pid(), signal.SIGKILL)
    assert session.proc.wait(timeout=20) == 128 + signal.SIGKILL
    assert session.proc.stdin is not None
    session.proc.stdin.close()


def test_mcp_with_policy_file(tmp_path: Path) -> None:
    cfg = tmp_path / "policy.json"
    cfg.write_text(
        json.dumps(
            {
                "write_tools": ["get_order"],
                "read_tools": ["refund_order"],
                "max_calls_per_tool": 1,
                "tools": {"get_order": {"shadow_result": {"status": "queued"}}},
            }
        )
    )
    s = Session(tmp_path, "--policy", str(cfg))
    try:
        first = s.call(1, "get_order")
        assert first["result"]["structuredContent"]["shadow_result"] == {"status": "queued"}
        assert "max calls" in s.call(2, "get_order")["error"]["message"]
        assert "ran" in s.call(3, "refund_order")["result"]["content"][0]["text"]
        assert s.close() == 0
    finally:
        if s.proc.poll() is None:  # pragma: no cover
            s.proc.kill()
            s.proc.wait()
        s._drain()


def test_cli_subprocess(paths: Paths) -> None:
    root = paths.root
    kill = ["--kill-path", str(paths.kill)]
    audit = str(paths.audit)

    version = cli("--version", cwd=root)
    assert version.returncode == 0
    assert version.stdout.strip() == f"shadowbrake {shadowbrake.__version__}"

    usage = cli("bogus", cwd=root)
    assert usage.returncode == 2
    assert "invalid choice" in usage.stderr

    missing = cli("report", audit, cwd=root)
    assert missing.returncode == 2
    assert "not found" in missing.stderr

    h = paths.harness()
    h.tool(mode="write", name="refund", cost_usd=0.2)(lambda oid: oid)("A1")

    tripped = cli("kill", "--reason", "halt", *kill, "--json", cwd=root)
    assert tripped.returncode == 0
    assert json.loads(tripped.stdout)["active"] is True

    status = cli("status", "--audit", audit, *kill, cwd=root)
    assert status.returncode == 0
    assert "Kill switch: ACTIVE" in status.stdout
    status_json = json.loads(cli("status", "--audit", audit, *kill, "--json", cwd=root).stdout)
    assert status_json["audit_records"] == 1

    resumed = cli("resume", *kill, cwd=root)
    assert resumed.returncode == 0
    assert "cleared" in resumed.stdout

    inspected = cli("inspect", audit, cwd=root)
    assert inspected.returncode == 0
    assert "shadow_intercepted" in inspected.stdout
    assert json.loads(cli("inspect", audit, "--json", cwd=root).stdout)[0]["tool"] == "refund"

    report = cli("report", audit, cwd=root)
    assert report.returncode == 0
    assert "PASSED" in report.stdout
    md = cli("report", audit, "--format", "markdown", cwd=root)
    assert "| Tool | Mode |" in md.stdout
    assert json.loads(cli("report", audit, "--format", "json", cwd=root).stdout)["burn_in_passed"]

    with paths.audit.open("a") as fh:
        fh.write("garbage\n")
    broken = cli("inspect", audit, cwd=root)
    assert broken.returncode == 1
    assert "invalid JSON" in broken.stderr
    assert broken.stdout == ""
    assert cli("report", audit, cwd=root).returncode == 1


def _worker(root: str, n: int, calls: int, ceiling: float, start: Any) -> None:
    base = Path(root)
    engine = PolicyEngine(daily_spend_ceiling_usd=ceiling, daily_ledger_path=base / "daily.json")
    h = Harness(mode="live", policy=engine, audit_path=base / "audit.jsonl", run_id=f"w{n}")
    charge = h.tool(mode="write", cost_usd=0.25, name="charge")(lambda i: i)
    start.wait(timeout=30)
    for i in range(calls):
        try:
            charge(i)
        except PolicyViolationError:
            continue


def _run_workers(root: Path, workers: int, calls: int, ceiling: float) -> None:
    ctx = multiprocessing.get_context("spawn")
    start = ctx.Barrier(workers)
    procs = [
        ctx.Process(target=_worker, args=(str(root), n, calls, ceiling, start))
        for n in range(workers)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=60)
        assert p.exitcode == 0


def test_multiprocess_audit_and_ledger(tmp_path: Path) -> None:
    _run_workers(tmp_path, workers=4, calls=25, ceiling=1000.0)
    chain = verify_chain(tmp_path / "audit.jsonl")
    assert chain["ok"] is True
    assert chain["records"] == 100
    ledger = json.loads((tmp_path / "daily.json").read_text())
    assert sum(ledger.values()) == pytest.approx(25.0)


def test_multiprocess_daily_ceiling(tmp_path: Path) -> None:
    _run_workers(tmp_path, workers=4, calls=10, ceiling=3.0)
    rows = AuditLog(tmp_path / "audit.jsonl").read()
    assert sum(r["outcome"] == "executed" for r in rows) == 12
    assert sum(json.loads((tmp_path / "daily.json").read_text()).values()) == pytest.approx(3.0)
    assert verify_chain(tmp_path / "audit.jsonl")["ok"] is True


def _bulk_log(path: Path, n: int) -> None:
    prev = GENESIS
    with path.open("w", encoding="utf-8") as fh:
        for i in range(1, n + 1):
            rec: dict[str, Any] = {
                "seq": i,
                "prev_hash": prev,
                "run_id": f"r{i % 10}",
                "tool": f"tool_{i % 7}",
                "tool_mode": "write",
                "harness_mode": "shadow",
                "outcome": "shadow_intercepted",
                "arguments": {"order_id": f"ord_{i}", "amount": 12.5},
                "cost_usd": 0.01,
            }
            rec["hash"] = prev = hash_record(prev, rec)
            fh.write(json.dumps(rec, sort_keys=True) + "\n")


def test_large_log_streams_quickly(tmp_path: Path) -> None:
    path = tmp_path / "big.jsonl"
    _bulk_log(path, 10_000)
    t0 = time.perf_counter()
    assert verify_chain(path)["records"] == 10_000
    report = burn_in_report(path)
    elapsed = time.perf_counter() - t0
    assert report["writes_intercepted"] == 10_000
    assert report["burn_in_passed"] is True
    assert elapsed < 20

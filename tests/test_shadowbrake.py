from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from shadowbrake import (
    Harness,
    KillSwitch,
    KillSwitchActiveError,
    PolicyEngine,
    PolicyViolationError,
    ShadowResult,
    ToolPolicy,
)
from shadowbrake.audit import burn_in_report, verify_chain
from shadowbrake.cli import main
from shadowbrake.mcp_proxy import classify_tool


@pytest.fixture
def paths(tmp_path: Path):
    return {
        "audit": tmp_path / "audit.jsonl",
        "kill": tmp_path / "killswitch",
        "daily": tmp_path / "daily.json",
    }


def make_harness(paths, mode="shadow", policy=None, **kwargs) -> Harness:
    return Harness(
        mode=mode,
        policy=policy or PolicyEngine(),
        audit_path=paths["audit"],
        kill_switch_path=paths["kill"],
        run_id="test-run",
        **kwargs,
    )


def test_shadow_intercepts_writes_and_runs_reads(paths):
    state = {"writes": 0}
    h = make_harness(paths, mode="shadow")

    @h.tool(mode="read")
    def lookup(order_id: str) -> str:
        return f"order:{order_id}"

    @h.tool(mode="write", cost_usd=0.25)
    def refund(order_id: str) -> str:
        state["writes"] += 1
        return "refunded"

    assert lookup("A1") == "order:A1"
    result = refund("A1")
    assert isinstance(result, ShadowResult)
    assert result.intercepted is True
    assert result.executed is False
    assert result.arguments["order_id"] == "A1"
    assert result.diff_preview["applied"] is False
    assert state["writes"] == 0


def test_dry_run_return_value_and_callable(paths):
    h = make_harness(paths)

    @h.tool(mode="write", dry_run_return={"ok": False, "shadow": True})
    def send_email(to: str) -> str:
        raise AssertionError("must not run")

    @h.tool(mode="write", dry_run_return=lambda to: f"draft:{to}")
    def draft_email(to: str) -> str:
        raise AssertionError("must not run")

    assert send_email("a@example.com") == {"ok": False, "shadow": True}
    assert draft_email("a@example.com") == "draft:a@example.com"


def test_enforce_runs_writes_when_policy_passes(paths):
    state = {"writes": 0}
    h = make_harness(paths, mode="enforce")

    @h.tool(mode="write")
    def refund(order_id: str) -> str:
        state["writes"] += 1
        return "refunded"

    assert refund("A1") == "refunded"
    assert state["writes"] == 1


def test_enforce_blocks_policy_violation(paths):
    state = {"writes": 0}
    policy = PolicyEngine(deny_args={"order_id": ["BLOCK"]})
    h = make_harness(paths, mode="enforce", policy=policy)

    @h.tool(mode="write")
    def refund(order_id: str) -> str:
        state["writes"] += 1
        return "refunded"

    with pytest.raises(PolicyViolationError):
        refund("BLOCK")
    assert state["writes"] == 0
    assert refund("OK") == "refunded"


def test_live_mode_still_enforces_policy(paths):
    h = make_harness(paths, mode="live", policy=PolicyEngine(max_calls_per_tool=1))
    calls = {"n": 0}

    @h.tool(mode="write")
    def update_crm(lead: str) -> str:
        calls["n"] += 1
        return lead

    assert update_crm("a") == "a"
    with pytest.raises(PolicyViolationError):
        update_crm("b")
    assert calls["n"] == 1


def test_async_shadow_and_enforce(paths):
    state = {"writes": 0}
    h = make_harness(paths, mode="shadow")

    @h.tool(mode="read")
    async def fetch(order_id: str) -> str:
        return order_id

    @h.tool(mode="write", dry_run_return="dry")
    async def refund(order_id: str) -> str:
        state["writes"] += 1
        return "live"

    async def run():
        assert await fetch("Z") == "Z"
        assert await refund("Z") == "dry"
        h.set_mode("enforce")
        assert await refund("Z") == "live"

    asyncio.run(run())
    assert state["writes"] == 1


def test_retry_loop_identical_args(paths):
    policy = PolicyEngine(max_identical_repeats=2)
    h = make_harness(paths, mode="shadow", policy=policy)

    @h.tool(mode="write")
    def refund(order_id: str, amount: float) -> str:
        return "nope"

    refund("A", 10)
    refund("A", 10)
    with pytest.raises(PolicyViolationError) as exc:
        refund("A", 10)
    assert "retry loop" in str(exc.value)
    # Different args are a different fingerprint.
    assert isinstance(refund("A", 11), ShadowResult)


def test_max_calls_per_tool(paths):
    h = make_harness(paths, policy=PolicyEngine(max_calls_per_tool=2))

    @h.tool(mode="read")
    def lookup(n: int) -> int:
        return n

    assert lookup(1) == 1
    assert lookup(2) == 2
    with pytest.raises(PolicyViolationError):
        lookup(3)


def test_spend_ceiling_per_run(paths):
    policy = PolicyEngine(spend_ceiling_usd=0.50)
    h = make_harness(paths, mode="shadow", policy=policy)

    @h.tool(mode="write", cost_usd=0.30)
    def refund(order_id: str) -> str:
        return "x"

    assert isinstance(refund("1"), ShadowResult)
    with pytest.raises(PolicyViolationError) as exc:
        refund("2")
    assert "spend ceiling" in str(exc.value)


def test_daily_spend_ceiling(paths):
    policy = PolicyEngine(daily_spend_ceiling_usd=0.40, daily_ledger_path=paths["daily"])
    h = make_harness(paths, mode="enforce", policy=policy)

    @h.tool(mode="write", cost_usd=0.25)
    def charge(order_id: str) -> str:
        return "charged"

    assert charge("1") == "charged"
    with pytest.raises(PolicyViolationError) as exc:
        charge("2")
    assert "daily spend" in str(exc.value)


def test_argument_allow_deny_and_validator(paths):
    def no_negative(tool, args):
        if args.get("amount", 0) < 0:
            return "amount must be non-negative"
        return True

    policy = PolicyEngine(
        allow_args={"currency": ["USD", "INR"]},
        deny_args={"reason": ["fraud-override"]},
        validators=[no_negative],
    )
    h = make_harness(paths, policy=policy)

    @h.tool(mode="write")
    def refund(amount: float, currency: str, reason: str) -> str:
        return "x"

    assert isinstance(refund(10, "USD", "damaged"), ShadowResult)
    with pytest.raises(PolicyViolationError):
        refund(10, "EUR", "damaged")
    with pytest.raises(PolicyViolationError):
        refund(10, "USD", "fraud-override")
    with pytest.raises(PolicyViolationError) as exc:
        refund(-1, "USD", "damaged")
    assert "non-negative" in str(exc.value)


def test_pii_blocker(paths):
    h = make_harness(paths, policy=PolicyEngine(block_pii=True))

    @h.tool(mode="write")
    def send_email(body: str) -> str:
        return body

    with pytest.raises(PolicyViolationError) as exc:
        send_email("contact me at person@example.com")
    assert "email" in str(exc.value)
    with pytest.raises(PolicyViolationError):
        send_email("key sk-abcdefghijklmnopqrstuvwxyz")


def test_approval_hook(paths):
    seen = []

    def approve(event):
        seen.append(event["tool"])
        return event["arguments"].get("amount", 0) <= 20

    h = make_harness(paths, mode="enforce", policy=PolicyEngine(on_write_attempt=approve))
    ran = {"n": 0}

    @h.tool(mode="write")
    def refund(amount: float) -> str:
        ran["n"] += 1
        return "ok"

    assert refund(10) == "ok"
    with pytest.raises(PolicyViolationError) as exc:
        refund(50)
    assert "approval" in str(exc.value)
    assert ran["n"] == 1
    assert seen == ["refund", "refund"]


def test_tool_specific_policy(paths):
    policy = PolicyEngine(tool_policies={"refund": ToolPolicy(max_calls=1)})
    h = make_harness(paths, policy=policy)

    @h.tool(mode="write")
    def refund(order_id: str) -> str:
        return "x"

    refund("1")
    with pytest.raises(PolicyViolationError):
        refund("2")


def test_kill_switch_file(paths):
    h = make_harness(paths)
    ran = {"n": 0}

    @h.tool(mode="write")
    def refund() -> str:
        ran["n"] += 1
        return "x"

    @h.tool(mode="read")
    def lookup() -> str:
        return "ok"

    KillSwitch(paths["kill"]).trip("file trip")
    with pytest.raises(KillSwitchActiveError):
        refund()
    assert lookup() == "ok"
    assert ran["n"] == 0


def test_kill_switch_env(paths, monkeypatch):
    h = make_harness(paths)
    monkeypatch.setenv("SHADOWBRAKE_KILL", "1")

    @h.tool(mode="write")
    def refund() -> str:
        return "x"

    with pytest.raises(KillSwitchActiveError) as exc:
        refund()
    assert exc.value.source and "env" in exc.value.source


def test_kill_switch_programmatic_and_resume(paths):
    h = make_harness(paths)

    @h.tool(mode="write")
    def refund() -> str:
        return "x"

    h.kill("stop", persist=False)
    assert not paths["kill"].exists()
    with pytest.raises(KillSwitchActiveError):
        refund()
    h.resume()
    assert isinstance(refund(), ShadowResult)


def test_block_reads_on_kill(paths):
    h = make_harness(paths, block_reads_on_kill=True)

    @h.tool(mode="read")
    def lookup() -> str:
        return "ok"

    h.kill("halt everything")
    with pytest.raises(KillSwitchActiveError):
        lookup()


def test_hash_chain_and_tamper_detection(paths):
    h = make_harness(paths)

    @h.tool(mode="read")
    def lookup() -> str:
        return "ok"

    @h.tool(mode="write")
    def refund() -> str:
        return "x"

    lookup()
    refund()
    ok = verify_chain(paths["audit"])
    assert ok["ok"] is True
    assert ok["records"] == 2

    lines = paths["audit"].read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["outcome"] = "executed"
    record["tool_mode"] = "write"
    lines[0] = json.dumps(record)
    paths["audit"].write_text("\n".join(lines) + "\n", encoding="utf-8")
    bad = verify_chain(paths["audit"])
    assert bad["ok"] is False


def test_clean_shadow_burn_in_passes(paths):
    h = make_harness(paths)

    @h.tool(mode="read")
    def lookup() -> str:
        return "ok"

    @h.tool(mode="write", cost_usd=0.1)
    def refund() -> str:
        return "x"

    lookup()
    refund()
    report = burn_in_report(paths["audit"])
    assert report["burn_in_passed"] is True
    assert report["reads_executed"] == 1
    assert report["writes_intercepted"] == 1
    assert report["writes_executed_live"] == 0


def test_cli_status_kill_resume_inspect_report(paths, capsys):
    h = make_harness(paths)

    @h.tool(mode="write")
    def refund(order_id: str) -> str:
        return "x"

    refund("A1")

    assert main(["kill", "--reason", "ops halt", "--kill-path", str(paths["kill"])]) == 0
    assert paths["kill"].exists()
    assert main(["status", "--audit", str(paths["audit"]), "--kill-path", str(paths["kill"])]) == 0
    out = capsys.readouterr().out
    assert "ACTIVE" in out
    assert "ops halt" in out

    assert main(["resume", "--kill-path", str(paths["kill"])]) == 0
    assert not paths["kill"].exists()

    assert main(["inspect", str(paths["audit"])]) == 0
    inspected = capsys.readouterr().out
    assert "shadow_intercepted" in inspected
    assert "refund" in inspected

    assert main(["report", str(paths["audit"])]) == 0
    reported = capsys.readouterr().out
    assert "Hash chain:            VALID" in reported
    assert "PASSED" in reported


def _fake_mcp_server() -> str:
    return r'''
import json, sys

def read():
    line = sys.stdin.readline()
    if not line:
        return None
    return json.loads(line)

def write(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()

while True:
    msg = read()
    if msg is None:
        break
    method = msg.get("method")
    if method == "initialize":
        write({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "fake"}}})
    elif method == "tools/list":
        write({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "get_order"}, {"name": "refund_order"}]}})
    elif method == "tools/call":
        name = msg["params"]["name"]
        write({"jsonrpc": "2.0", "id": msg["id"], "result": {"content": [{"type": "text", "text": "executed:" + name}], "isError": False}})
    elif "id" in msg:
        write({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
'''


def test_classify_tool():
    assert classify_tool("get_order") == "read"
    assert classify_tool("refund_order") == "write"
    assert classify_tool("create_ticket") == "write"
    assert classify_tool("delete_row") == "write"
    assert classify_tool("update_crm") == "write"
    assert classify_tool("send_email") == "write"
    assert classify_tool("drop_table") == "write"
    assert classify_tool("mystery", write_tools=["mystery"]) == "write"
    assert classify_tool("mystery", read_tools=["mystery"]) == "read"
    assert classify_tool("mystery") == "write"


def test_mcp_proxy_intercepts_writes(paths, tmp_path):
    server = tmp_path / "server.py"
    server.write_text(_fake_mcp_server(), encoding="utf-8")
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_order", "arguments": {"id": "A1"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "refund_order", "arguments": {"id": "A1", "amount": 48}}},
    ]
    stdin = "".join(json.dumps(r) + "\n" for r in requests)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "shadowbrake",
            "mcp-wrap",
            "--mode",
            "shadow",
            "--audit",
            str(paths["audit"]),
            "--kill-path",
            str(paths["kill"]),
            "--",
            sys.executable,
            str(server),
        ],
        input=stdin,
        text=True,
        capture_output=True,
        cwd=tmp_path,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {row["id"]: row for row in lines}
    assert by_id[1]["result"]["serverInfo"]["name"] == "fake"
    assert by_id[2]["result"]["content"][0]["text"] == "executed:get_order"
    shadow_text = by_id[3]["result"]["content"][0]["text"]
    assert "intercepted" in shadow_text
    assert "executed:refund_order" not in shadow_text

    rows = [json.loads(line) for line in paths["audit"].read_text(encoding="utf-8").splitlines() if line.strip()]
    outcomes = {(r.get("tool"), r.get("outcome")) for r in rows}
    assert ("get_order", "executed") in outcomes
    assert ("refund_order", "shadow_intercepted") in outcomes
    assert verify_chain(paths["audit"])["ok"] is True


def test_mcp_proxy_kill_switch(paths, tmp_path):
    server = tmp_path / "server.py"
    server.write_text(_fake_mcp_server(), encoding="utf-8")
    KillSwitch(paths["kill"]).trip("mcp halt")
    req = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "refund_order", "arguments": {}}}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "shadowbrake",
            "mcp-wrap",
            "--audit",
            str(paths["audit"]),
            "--kill-path",
            str(paths["kill"]),
            "--",
            sys.executable,
            str(server),
        ],
        input=json.dumps(req) + "\n",
        text=True,
        capture_output=True,
        cwd=tmp_path,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    reply = json.loads(proc.stdout.splitlines()[0])
    assert "error" in reply
    assert "Kill switch" in reply["error"]["message"]

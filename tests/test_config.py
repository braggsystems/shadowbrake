from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from shadowbrake import AuditLog, ConfigurationError, Policy, PolicyEngine, _config, cli
from shadowbrake.cli import main
from shadowbrake.mcp_proxy import MCPShadowProxy

from .conftest import Paths

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "policy.json"


def test_example_policy_loads() -> None:
    p = Policy.from_json_file(EXAMPLE)
    assert isinstance(p, Policy)
    assert p.mode == "shadow"
    assert p.write_tools == ["refund_order", "send_email"]
    assert p.cost_for("refund_order") == 0.2
    assert p.cost_for("other") == 0.0
    assert p.daily_ledger_path == EXAMPLE.parent / ".shadowbrake" / "daily.json"
    assert p.blocked_patterns[0][0] == "drop_table"


def test_from_dict_minimal(tmp_path: Path) -> None:
    engine = PolicyEngine.from_dict(
        {
            "blocked_patterns": ["abc"],
            "daily_ledger_path": str(tmp_path / "l.json"),
            "redact_audit": None,
            "default_cost_usd": 0.1,
        },
        base_dir=tmp_path,
    )
    assert type(engine) is PolicyEngine
    assert engine.redact_audit is True
    assert engine.cost_for("x") == 0.1
    assert Policy.from_dict({}).mode is None


@pytest.mark.parametrize(
    "doc",
    [
        [],
        {"unknown": 1},
        {"version": 2},
        {"mode": "yolo"},
        {"daily_ledger_path": 3},
        {"max_calls_per_tool": 1.5},
        {"max_calls_per_tool": -1},
        {"spend_ceiling_usd": "5"},
        {"block_pii": "yes"},
        {"write_tools": "a"},
        {"read_tools": [""]},
        {"allow_args": {"a": "b"}},
        {"deny_args": []},
        {"blocked_patterns": 5},
        {"blocked_patterns": ["("]},
        {"tools": {"a": {"nope": 1}}},
        {"tools": {"a": 1}},
    ],
)
def test_invalid_documents(doc: Any) -> None:
    with pytest.raises(ConfigurationError):
        Policy.from_dict(doc)


def test_invalid_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ConfigurationError, match="cannot read"):
        Policy.from_json_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    with pytest.raises(ConfigurationError, match="invalid JSON"):
        Policy.from_json_file(bad)
    bad.write_text('{"mode": "shadow", "mode": "live"}')
    with pytest.raises(ConfigurationError, match="duplicate"):
        Policy.from_json_file(bad)
    monkeypatch.setattr(_config, "_MAX_BYTES", 2)
    with pytest.raises(ConfigurationError, match="too large"):
        Policy.from_json_file(bad)


def _call(i: int, name: str, **arguments: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": i,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def test_proxy_uses_policy_settings(paths: Paths) -> None:
    p = Policy.from_dict(
        {
            "mode": "shadow",
            "write_tools": ["get_thing"],
            "read_tools": ["mystery"],
            "spend_ceiling_usd": 0.5,
            "tools": {"get_thing": {"cost_usd": 0.3, "shadow_result": {"ok": 1}}},
        }
    )
    proxy = MCPShadowProxy(["srv"], audit_path=paths.audit, policy=p)
    child, client = io.BytesIO(), io.BytesIO()
    proxy._handle_client_message(_call(1, "get_thing"), child, client)
    proxy._handle_client_message(_call(2, "get_thing"), child, client)
    proxy._handle_client_message(_call(3, "mystery", password="pw"), child, client)
    replies = [json.loads(line) for line in client.getvalue().splitlines()]
    assert replies[0]["result"]["structuredContent"]["shadow_result"] == {"ok": 1}
    assert "spend ceiling" in replies[1]["error"]["message"]
    assert json.loads(child.getvalue())["id"] == 3
    proxy._handle_server_message({"jsonrpc": "2.0", "id": 3, "result": {}}, client)
    rows = AuditLog(paths.audit).read()
    assert rows[0]["cost_usd"] == 0.3
    assert rows[-1]["arguments"]["password"] == "[REDACTED:secret]"


def test_proxy_reserve_race_and_opt_out(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = PolicyEngine(spend_ceiling_usd=1.0, default_cost_usd=0.6)
    original = engine.evaluate

    def racing(**kwargs: Any) -> Any:
        decision = original(**kwargs)
        engine.record_spend(0.6, counts_toward_daily=False)
        return decision

    monkeypatch.setattr(engine, "evaluate", racing)
    proxy = MCPShadowProxy(["srv"], audit_path=paths.audit, policy=engine, redact_audit=False)
    client = io.BytesIO()
    proxy._handle_client_message(_call(1, "get_x", token="t0k"), io.BytesIO(), client)
    assert "spend ceiling" in json.loads(client.getvalue())["error"]["message"]
    assert "t0k" in paths.audit.read_text()


def test_cli_policy_flag(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake(command: list[str], **kwargs: Any) -> int:
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(cli, "run_mcp_proxy", fake)
    cfg = paths.root / "p.json"
    cfg.write_text(json.dumps({"daily_spend_ceiling_usd": 5, "mode": "live"}))
    base = ["mcp-wrap", "--audit", str(paths.audit)]
    assert main([*base, "--policy", str(cfg), "--", "srv"]) == 0
    assert seen["mode"] is None
    assert seen["policy"].daily_ledger_path == paths.root / "daily.json"
    assert main([*base, "--policy", str(paths.root / "none.json"), "--", "srv"]) == 2
    cfg.write_text("[]")
    assert main([*base, "--policy", str(cfg), "--", "srv"]) == 1


def test_report_formats(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    AuditLog(paths.audit).append({"outcome": "executed", "tool_mode": "read"})
    audit = str(paths.audit)
    assert main(["report", audit, "--format", "markdown"]) == 0
    assert capsys.readouterr().out.startswith("## Shadowbrake burn-in report")
    assert main(["report", audit, "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["records"] == 1
    assert main(["report", audit, "--format", "text"]) == 0
    assert "Shadowbrake burn-in report" in capsys.readouterr().out
    assert main(["report", audit, "--format", "markdown", "--json"]) == 2
    assert main(["inspect", audit, "--json"]) == 0
    assert capsys.readouterr().out.strip() == "[]"


def test_readme_policy_snippet_loads() -> None:
    text = (EXAMPLE.parents[1] / "README.md").read_text(encoding="utf-8")
    snippet = text.split("```json\n", 1)[1].split("```", 1)[0]
    assert Policy.from_dict(json.loads(snippet)).write_tools == ["refund_order"]

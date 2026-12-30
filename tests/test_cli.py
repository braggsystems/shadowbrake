from __future__ import annotations

import json
import runpy
from typing import Any

import pytest

import shadowbrake
from shadowbrake import AuditLog, PolicyEngine, PolicyViolationError, cli
from shadowbrake.cli import main

from .conftest import Paths


def _populate(paths: Paths) -> None:
    h = paths.harness(policy=PolicyEngine(deny_args={"order_id": ["BAD"]}))

    @h.tool(mode="write")
    def refund(order_id: str) -> str:
        return "x"

    refund("A1")
    with pytest.raises(PolicyViolationError):
        refund("BAD")
    h.kill("halt", persist=False)
    with pytest.raises(shadowbrake.KillSwitchActiveError):
        refund("A2")
    h.resume()


def _json(capsys: pytest.CaptureFixture[str]) -> Any:
    return json.loads(capsys.readouterr().out)


def test_status_kill_resume_text(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    _populate(paths)
    kill = ["--kill-path", str(paths.kill)]
    assert main(["kill", "--reason", "ops halt", *kill]) == 0
    assert paths.kill.exists()
    assert main(["status", "--audit", str(paths.audit), *kill]) == 0
    out = capsys.readouterr().out
    assert "ACTIVE" in out
    assert "ops halt" in out
    assert "shadow_intercepted: 1" in out
    assert main(["resume", *kill]) == 0
    assert not paths.kill.exists()


def test_status_kill_resume_json(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    kill = ["--kill-path", str(paths.kill), "--json"]
    assert main(["status", "--audit", str(paths.audit), *kill]) == 0
    assert _json(capsys)["hash_chain_ok"] is None
    assert main(["kill", "--reason", "x", *kill]) == 0
    assert _json(capsys)["active"] is True
    assert main(["resume", *kill]) == 0
    assert _json(capsys)["active"] is False


def test_status_without_log(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["status", "--audit", str(paths.audit), "--kill-path", str(paths.kill)]) == 0
    assert "Hash chain: n/a" in capsys.readouterr().out


def test_resume_fails_when_env_active(
    paths: Paths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SHADOWBRAKE_KILL", "1")
    assert main(["resume", "--kill-path", str(paths.kill)]) == 1
    assert "Still active via env" in capsys.readouterr().out
    assert main(["resume", "--kill-path", str(paths.kill), "--json"]) == 1


def test_inspect_and_report(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    _populate(paths)
    audit = str(paths.audit)
    assert main(["inspect", audit]) == 0
    out = capsys.readouterr().out
    assert "shadow_intercepted" in out
    assert "policy:" in out
    assert "error: halt" in out
    assert main(["inspect", audit, "--json"]) == 0
    assert len(_json(capsys)) == 3
    assert main(["report", audit]) == 0
    assert "Hash chain:            VALID" in capsys.readouterr().out
    assert main(["report", audit, "--json"]) == 0
    assert _json(capsys)["policy_blocks"] == 1


def test_inspect_empty(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    AuditLog(paths.audit).append({"outcome": "executed", "tool_mode": "read"})
    assert main(["inspect", str(paths.audit)]) == 0
    assert "No intercepted" in capsys.readouterr().out
    AuditLog(paths.audit).append({"outcome": "error"})
    assert main(["inspect", str(paths.audit)]) == 0


@pytest.mark.parametrize("command", ["inspect", "report"])
def test_missing_log(paths: Paths, command: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([command, str(paths.audit)]) == 2
    assert "not found" in capsys.readouterr().err


def test_corrupt_log_exit_codes(paths: Paths, capsys: pytest.CaptureFixture[str]) -> None:
    paths.audit.write_text("{oops\n")
    audit = str(paths.audit)
    assert main(["inspect", audit]) == 1
    assert "invalid JSON" in capsys.readouterr().err
    assert main(["report", audit]) == 1
    assert main(["status", "--audit", audit, "--kill-path", str(paths.kill)]) == 1
    assert "INVALID" in capsys.readouterr().out


def test_usage_errors(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert shadowbrake.__version__ in capsys.readouterr().out
    assert main(["mcp-wrap"]) == 2
    assert main(["mcp-wrap", "--"]) == 2


def test_mcp_wrap_arguments(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake(command: list[str], **kwargs: Any) -> int:
        seen.update(command=command, **kwargs)
        return 0

    monkeypatch.setattr(cli, "run_mcp_proxy", fake)
    argv = ["mcp-wrap", "--audit", str(paths.audit), "--write-tools", "a, b", "--", "srv", "-x"]
    assert main(argv) == 0
    assert seen["command"] == ["srv", "-x"]
    assert seen["write_tools"] == ["a", "b"]
    assert seen["kill_switch"].path == paths.root / "default-killswitch"


def test_mcp_wrap_missing_binary(paths: Paths) -> None:
    assert main(["mcp-wrap", "--audit", str(paths.audit), "--", str(paths.root / "nope")]) == 1


def test_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupt(*args: Any, **kwargs: Any) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_mcp_proxy", interrupt)
    assert main(["mcp-wrap", "--", "srv"]) == 130


def test_module_entry_point(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["shadowbrake", "resume", "--kill-path", str(paths.kill)])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("shadowbrake", run_name="__main__")
    assert exc.value.code == 0

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from shadowbrake import AuditLog, AuditLogError, burn_in_report, verify_chain
from shadowbrake.audit import GENESIS, format_report, hash_record, json_safe

from .conftest import Paths


def _seed(path: Path, n: int = 3) -> list[str]:
    log = AuditLog(path)
    for i in range(n):
        log.append({"i": i, "outcome": "executed", "tool_mode": "read", "harness_mode": "shadow"})
    return path.read_text(encoding="utf-8").splitlines()


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_hash_chain(paths: Paths) -> None:
    log = AuditLog(paths.audit)
    assert log.read() == []
    first = log.append({"b": 1, "a": 2})
    second = log.append({"c": 3})
    assert first["prev_hash"] == GENESIS
    assert second["prev_hash"] == first["hash"]
    assert [r["seq"] for r in log.read()] == [1, 2]
    result = verify_chain(paths.audit)
    assert result == {"ok": True, "records": 2, "tip_hash": second["hash"], "error": None}


def test_hash_is_deterministic() -> None:
    assert hash_record(GENESIS, {"a": 1, "b": 2}) == hash_record(GENESIS, {"b": 2, "a": 1})


def test_json_safe_roundtrip(paths: Paths) -> None:
    class Thing:
        def __repr__(self) -> str:
            return "<Thing>"

    event = {"args": {2: (1, 2), 10: {3, 1}, "x": Thing(), "f": float("inf"), "g": 1.5}}
    safe = json_safe(event)
    assert safe["args"]["10"] == [1, 3]
    assert safe["args"]["x"] == "<Thing>"
    assert safe["args"]["f"] == "inf"
    AuditLog(paths.audit).append(event)
    assert verify_chain(paths.audit)["ok"] is True


def test_modified_line(paths: Paths) -> None:
    lines = _seed(paths.audit)
    record = json.loads(lines[1])
    record["tool_mode"] = "write"
    lines[1] = json.dumps(record)
    _write(paths.audit, lines)
    bad = verify_chain(paths.audit)
    assert bad["ok"] is False
    assert "hash mismatch" in bad["error"]


def test_deleted_line(paths: Paths) -> None:
    lines = _seed(paths.audit)
    _write(paths.audit, [lines[0], lines[2]])
    assert "prev_hash mismatch" in verify_chain(paths.audit)["error"]


def test_sequence_mismatch(paths: Paths) -> None:
    record = {"seq": 5, "prev_hash": GENESIS}
    record["hash"] = hash_record(GENESIS, record)
    _write(paths.audit, [json.dumps(record)])
    assert "sequence mismatch" in verify_chain(paths.audit)["error"]


@pytest.mark.parametrize("garbage", [b"{not json", b"[1]", b"\xff"])
def test_corrupted_line(paths: Paths, garbage: bytes) -> None:
    _seed(paths.audit, 2)
    with paths.audit.open("ab") as fh:
        fh.write(garbage + b"\n")
    result = verify_chain(paths.audit)
    assert result["ok"] is False
    assert result["records"] == 2
    log = AuditLog(paths.audit)
    with pytest.raises(AuditLogError):
        log.read()
    with pytest.raises(AuditLogError, match="corrupt"):
        log.append({"x": 1})
    report = burn_in_report(paths.audit)
    assert report["burn_in_passed"] is False
    assert report["records"] == 2
    assert "INVALID" in format_report(report)


def test_missing_and_empty_logs(paths: Paths) -> None:
    assert verify_chain(paths.audit)["ok"] is False
    assert burn_in_report(paths.audit)["burn_in_passed"] is False
    paths.audit.write_text("\n\n")
    assert verify_chain(paths.audit)["records"] == 0
    AuditLog(paths.audit).append({"x": 1})
    assert verify_chain(paths.audit)["records"] == 1


def test_large_records_and_missing_newline(paths: Paths) -> None:
    log = AuditLog(paths.audit)
    log.append({"blob": "x" * 10000})
    log.append({"blob": "y" * 10000})
    paths.audit.write_bytes(paths.audit.read_bytes().rstrip(b"\n"))
    log.append({"z": 1})
    assert verify_chain(paths.audit)["records"] == 3


def test_concurrent_appends(paths: Paths) -> None:
    logs = [AuditLog(paths.audit), AuditLog(paths.audit)]

    def worker(n: int) -> None:
        for i in range(10):
            logs[n % 2].append({"worker": n, "i": i})

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = verify_chain(paths.audit)
    assert result["ok"] is True
    assert result["records"] == 60


def test_clean_shadow_burn_in_passes(paths: Paths) -> None:
    h = paths.harness()
    h.tool(mode="read")(lambda: "ok")()
    h.tool(mode="write", cost_usd=0.1)(lambda: "x")()
    report = burn_in_report(paths.audit)
    assert report["burn_in_passed"] is True
    assert report["reads_executed"] == 1
    assert report["writes_intercepted"] == 1
    assert report["writes_executed_live"] == 0
    assert report["estimated_shadow_cost_usd"] == 0.1
    assert "PASSED" in format_report(report)


def test_burn_in_failures(paths: Paths) -> None:
    log = AuditLog(paths.audit)
    base = {"run_id": "r", "harness_mode": "shadow", "tool_mode": "write"}
    log.append({**base, "outcome": "executed", "cost_usd": 1})
    log.append({**base, "outcome": "policy_blocked"})
    log.append({**base, "outcome": "kill_blocked"})
    log.append({**base, "outcome": "error", "cost_usd": "oops"})
    log.append({**base, "outcome": "other", "cost_usd": "nan"})
    report = burn_in_report(paths.audit)
    assert report["writes_executed_live"] == 1
    assert report["errors"] == 1
    assert report["executed_cost_usd"] == 1
    assert len(report["burn_in_reasons"]) == 4
    assert "NOT PASSED" in format_report(report)

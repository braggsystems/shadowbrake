"""Append-only JSONL audit log with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def hash_record(prev_hash: str, payload: dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "hash"}
    material = prev_hash + _canonical(body)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def json_safe(value: Any) -> Any:
    try:
        json.dumps(value)
        return value
    except TypeError:
        pass
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


class AuditLog:
    """Thread-safe append-only JSONL log. Each record links to the previous hash."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)
        self._lock = threading.Lock()

    def _last_hash_unlocked(self) -> tuple[str, int]:
        if not self.path.exists():
            return GENESIS, 0
        last = None
        seq = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                last = json.loads(line)
                seq = int(last.get("seq", seq + 1))
        if last is None:
            return GENESIS, 0
        return str(last.get("hash", GENESIS)), seq

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            prev, seq = self._last_hash_unlocked()
            record = dict(event)
            record["seq"] = seq + 1
            record.setdefault("ts", datetime.now(timezone.utc).isoformat())
            record["prev_hash"] = prev
            record = json_safe(record)
            record["hash"] = hash_record(prev, record)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            return record

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        return rows


def verify_chain(path: str | os.PathLike[str]) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {"ok": False, "records": 0, "error": f"audit log not found: {p}"}
    prev = GENESIS
    count = 0
    with p.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                return {"ok": False, "records": count, "error": f"line {lineno}: invalid JSON ({exc})"}
            count += 1
            if record.get("prev_hash") != prev:
                return {
                    "ok": False,
                    "records": count,
                    "error": f"line {lineno}: prev_hash mismatch",
                    "seq": record.get("seq"),
                }
            expected = hash_record(prev, record)
            if record.get("hash") != expected:
                return {
                    "ok": False,
                    "records": count,
                    "error": f"line {lineno}: hash mismatch (record was altered)",
                    "seq": record.get("seq"),
                }
            prev = record["hash"]
    return {"ok": True, "records": count, "tip_hash": prev, "error": None}


def burn_in_report(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Summarize an audit log and decide whether shadow burn-in passed."""
    integrity = verify_chain(path)
    rows = AuditLog(path).read() if Path(path).exists() else []

    reads = 0
    intercepted = 0
    policy_blocks = 0
    kill_blocks = 0
    live_writes = 0
    estimated_cost = 0.0
    executed_cost = 0.0
    runs: set[str] = set()
    modes: set[str] = set()

    for row in rows:
        if row.get("run_id"):
            runs.add(str(row["run_id"]))
        if row.get("harness_mode"):
            modes.add(str(row["harness_mode"]))
        outcome = row.get("outcome")
        tool_mode = row.get("tool_mode")
        cost = float(row.get("cost_usd") or 0.0)
        if outcome == "executed" and tool_mode == "read":
            reads += 1
            executed_cost += cost
        elif outcome == "shadow_intercepted":
            intercepted += 1
            estimated_cost += cost
        elif outcome == "policy_blocked":
            policy_blocks += 1
        elif outcome == "kill_blocked":
            kill_blocks += 1
        elif outcome == "executed" and tool_mode == "write":
            live_writes += 1
            executed_cost += cost

    reasons: list[str] = []
    if not integrity.get("ok"):
        reasons.append(f"hash chain invalid: {integrity.get('error')}")
    if policy_blocks:
        reasons.append(f"{policy_blocks} policy block(s) during the recorded runs")
    if kill_blocks:
        reasons.append(f"{kill_blocks} kill-switch block(s)")
    shadow_seen = any(r.get("harness_mode") == "shadow" for r in rows)
    if not shadow_seen:
        reasons.append("no shadow-mode events recorded")
    shadow_live_writes = [
        r for r in rows
        if r.get("harness_mode") == "shadow" and r.get("outcome") == "executed" and r.get("tool_mode") == "write"
    ]
    if shadow_live_writes:
        reasons.append("writes executed while the harness was in shadow mode")

    return {
        "integrity": integrity,
        "records": len(rows),
        "runs": sorted(runs),
        "modes": sorted(modes),
        "reads_executed": reads,
        "writes_intercepted": intercepted,
        "writes_executed_live": live_writes,
        "policy_blocks": policy_blocks,
        "kill_blocks": kill_blocks,
        "estimated_shadow_cost_usd": round(estimated_cost, 6),
        "executed_cost_usd": round(executed_cost, 6),
        "burn_in_passed": not reasons,
        "burn_in_reasons": reasons,
    }


def format_report(report: dict[str, Any]) -> str:
    integrity = report["integrity"]
    chain = "VALID" if integrity.get("ok") else "INVALID (" + str(integrity.get("error")) + ")"
    verdict = "PASSED" if report["burn_in_passed"] else "NOT PASSED"
    lines = [
        "Shadowbrake burn-in report",
        "==========================",
        f"Hash chain:            {chain}",
        f"Records:               {report['records']}",
        f"Runs:                  {', '.join(report['runs']) or '-'}",
        f"Harness modes:         {', '.join(report['modes']) or '-'}",
        f"Reads executed:        {report['reads_executed']}",
        f"Writes intercepted:    {report['writes_intercepted']}",
        f"Writes executed live:  {report['writes_executed_live']}",
        f"Policy blocks:         {report['policy_blocks']}",
        f"Kill-switch blocks:    {report['kill_blocks']}",
        "Estimated shadow cost: $" + format(report["estimated_shadow_cost_usd"], ".4f"),
        "Executed cost:         $" + format(report["executed_cost_usd"], ".4f"),
        f"Shadow burn-in:        {verdict}",
    ]
    for reason in report["burn_in_reasons"]:
        lines.append(f"  - {reason}")
    return "\n".join(lines)

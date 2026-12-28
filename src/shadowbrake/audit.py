"""Append-only JSONL audit log with SHA-256 hash chaining."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._io import file_lock, path_lock
from .errors import AuditLogError

__all__ = [
    "GENESIS",
    "AuditLog",
    "burn_in_report",
    "format_report",
    "hash_record",
    "json_safe",
    "verify_chain",
]

GENESIS = "0" * 64
_TAIL_CHUNK = 4096


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def hash_record(prev_hash: str, payload: dict[str, Any]) -> str:
    """Return the SHA-256 of prev_hash joined with the canonical JSON of payload."""
    body = {k: v for k, v in payload.items() if k != "hash"}
    material = prev_hash + _canonical(body)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def json_safe(value: Any) -> Any:
    """Convert value into a JSON-serializable structure with string keys."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, Mapping):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((json_safe(v) for v in value), key=repr)
    return repr(value)


def _parse_line(raw: bytes, lineno: int) -> dict[str, Any]:
    try:
        record = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise AuditLogError(f"line {lineno}: invalid JSON ({exc})") from exc
    if not isinstance(record, dict):
        raise AuditLogError(f"line {lineno}: record is not a JSON object")
    return record


def _read_tail(fd: int) -> tuple[bytes, bool]:
    """Return the last non-empty line and whether the file lacks a final newline."""
    size = os.fstat(fd).st_size
    if size == 0:
        return b"", False
    offset = size
    buf = b""
    while offset > 0:
        step = min(_TAIL_CHUNK, offset)
        offset -= step
        os.lseek(fd, offset, os.SEEK_SET)
        buf = os.read(fd, step) + buf
        stripped = buf.rstrip()
        idx = stripped.rfind(b"\n")
        if idx != -1:
            return stripped[idx + 1 :].strip(), not buf.endswith(b"\n")
    return buf.strip(), not buf.endswith(b"\n")


class AuditLog:
    """Thread- and process-safe append-only JSONL log.

    Each record links to the previous record's hash.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = path_lock(self.path)

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Append event to the log and return the stored record."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(
                self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600
            )
            try:
                with file_lock(fd):
                    tail, missing_newline = _read_tail(fd)
                    prev, seq = GENESIS, 0
                    if tail:
                        try:
                            last = json.loads(tail.decode("utf-8"))
                            prev = str(last["hash"])
                            seq = int(last["seq"])
                        except (ValueError, KeyError, TypeError) as exc:
                            raise AuditLogError(
                                f"cannot append to corrupt audit log {self.path}: {exc}"
                            ) from exc
                    record: dict[str, Any] = json_safe(event)
                    record.pop("hash", None)
                    record["seq"] = seq + 1
                    record.setdefault("ts", datetime.now(timezone.utc).isoformat())
                    record["prev_hash"] = prev
                    record["hash"] = hash_record(prev, record)
                    line = json.dumps(record, sort_keys=True, default=str) + "\n"
                    data = (("\n" if missing_newline else "") + line).encode("utf-8")
                    view = memoryview(data)
                    while view:
                        written = os.write(fd, view)
                        view = view[written:]
                    os.fsync(fd)
                    return record
            finally:
                os.close(fd)

    def read(self) -> list[dict[str, Any]]:
        """Return every record in the log."""
        with self._lock:
            if not self.path.exists():
                return []
            rows: list[dict[str, Any]] = []
            with self.path.open("rb") as fh:
                for lineno, raw in enumerate(fh, start=1):
                    if raw.strip():
                        rows.append(_parse_line(raw.strip(), lineno))
            return rows


def verify_chain(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify every link and hash in an audit log."""
    p = Path(path)
    if not p.exists():
        return {"ok": False, "records": 0, "error": f"audit log not found: {p}"}
    prev = GENESIS
    count = 0
    with path_lock(p), p.open("rb") as fh:
        for lineno, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                record = _parse_line(raw, lineno)
            except AuditLogError as exc:
                return {"ok": False, "records": count, "error": str(exc)}
            count += 1
            seq = record.get("seq")
            if record.get("prev_hash") != prev:
                return {
                    "ok": False,
                    "records": count,
                    "error": f"line {lineno}: prev_hash mismatch",
                    "seq": seq,
                }
            if seq != count:
                return {
                    "ok": False,
                    "records": count,
                    "error": f"line {lineno}: sequence mismatch",
                    "seq": seq,
                }
            expected = hash_record(prev, record)
            if record.get("hash") != expected:
                return {
                    "ok": False,
                    "records": count,
                    "error": f"line {lineno}: hash mismatch (record was altered)",
                    "seq": seq,
                }
            prev = expected
    return {"ok": True, "records": count, "tip_hash": prev, "error": None}


def _cost(value: Any) -> float:
    try:
        cost = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return cost if math.isfinite(cost) else 0.0


def burn_in_report(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Summarize an audit log and decide whether shadow burn-in passed."""
    integrity = verify_chain(path)
    rows: list[dict[str, Any]] = []
    p = Path(path)
    if p.exists():
        with p.open("rb") as fh:
            for lineno, raw in enumerate(fh, start=1):
                with contextlib.suppress(AuditLogError):
                    if raw.strip():
                        rows.append(_parse_line(raw.strip(), lineno))

    reads = 0
    intercepted = 0
    policy_blocks = 0
    kill_blocks = 0
    live_writes = 0
    errors = 0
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
        cost = _cost(row.get("cost_usd"))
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
        elif outcome == "error":
            errors += 1
            executed_cost += cost

    reasons: list[str] = []
    if not integrity.get("ok"):
        reasons.append(f"hash chain invalid: {integrity.get('error')}")
    if policy_blocks:
        reasons.append(f"{policy_blocks} policy block(s) during the recorded runs")
    if kill_blocks:
        reasons.append(f"{kill_blocks} kill-switch block(s)")
    if errors:
        reasons.append(f"{errors} tool error(s) during the recorded runs")
    shadow_seen = any(r.get("harness_mode") == "shadow" for r in rows)
    if not shadow_seen:
        reasons.append("no shadow-mode events recorded")
    shadow_live_writes = [
        r
        for r in rows
        if r.get("harness_mode") == "shadow"
        and r.get("outcome") in ("executed", "error")
        and r.get("tool_mode") == "write"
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
        "errors": errors,
        "estimated_shadow_cost_usd": round(estimated_cost, 6),
        "executed_cost_usd": round(executed_cost, 6),
        "burn_in_passed": not reasons,
        "burn_in_reasons": reasons,
    }


def format_report(report: dict[str, Any]) -> str:
    """Render a burn-in report as plain text."""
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
        f"Tool errors:           {report.get('errors', 0)}",
        "Estimated shadow cost: $" + format(report["estimated_shadow_cost_usd"], ".4f"),
        "Executed cost:         $" + format(report["executed_cost_usd"], ".4f"),
        f"Shadow burn-in:        {verdict}",
    ]
    lines.extend(f"  - {reason}" for reason in report["burn_in_reasons"])
    return "\n".join(lines)

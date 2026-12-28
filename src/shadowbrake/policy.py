"""Deterministic policy engine for agent tool calls."""

from __future__ import annotations

import inspect
import json
import math
import re
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._io import atomic_write_text, path_lock
from .errors import ConfigurationError

__all__ = ["PII_PATTERNS", "PolicyDecision", "PolicyEngine", "ToolPolicy"]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I)),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9_\-]{16,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-+=/]{12,}\b", re.I)),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

_EPSILON = 1e-12


@dataclass
class PolicyDecision:
    """Outcome of a policy evaluation."""

    allowed: bool
    reasons: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reasons": list(self.reasons), "rules": list(self.rules)}


@dataclass
class ToolPolicy:
    """Per-tool overrides for PolicyEngine."""

    max_calls: int | None = None
    max_identical_repeats: int | None = None
    allow_args: dict[str, list[Any]] | None = None
    deny_args: dict[str, list[Any]] | None = None
    validators: list[Callable[..., Any]] = field(default_factory=list)
    block_pii: bool | None = None


def _fingerprint(tool: str, named: dict[str, Any]) -> str:
    try:
        return json.dumps({"tool": tool, "arguments": named}, sort_keys=True, default=repr)
    except (TypeError, ValueError, RecursionError):
        return repr((tool, named))


def _flatten_strings(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, Mapping):
        for k, v in value.items():
            out.append(str(k))
            out.extend(_flatten_strings(v))
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            out.extend(_flatten_strings(item))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))
    return out


def _redact(value: Any) -> Any:
    """Mask PII and secret patterns inside a JSON-like structure."""
    if isinstance(value, str):
        for label, pattern in PII_PATTERNS:
            value = pattern.sub(f"[REDACTED:{label}]", value)
        return value
    if isinstance(value, Mapping):
        return {_redact(str(k)): _redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        text = str(value)
        masked = _redact(text)
        return value if masked == text else masked
    return value


def _bound_arguments(
    fn: Callable[..., Any] | None, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    if fn is not None:
        try:
            sig = inspect.signature(fn)
            bound = sig.bind_partial(*args, **kwargs)
        except (TypeError, ValueError):
            pass
        else:
            bound.apply_defaults()
            data: dict[str, Any] = {}
            for key, value in bound.arguments.items():
                if sig.parameters[key].kind is inspect.Parameter.VAR_KEYWORD:
                    data.update(value)
                elif key not in ("self", "cls"):
                    data[key] = value
            return data
    merged = {f"arg{i}": v for i, v in enumerate(args)}
    merged.update(kwargs)
    return merged


def _reject_awaitable(result: Any, message: str) -> None:
    if inspect.isawaitable(result):
        close = getattr(result, "close", None)
        if callable(close):
            close()
        raise TypeError(message)


def _check_limit(name: str, value: float | None) -> None:
    if value is not None and (not math.isfinite(value) or value < 0):
        raise ConfigurationError(f"{name} must be a non-negative finite number, got {value!r}")


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


class PolicyEngine:
    """Evaluate tool calls against deterministic limits.

    Counters are per harness run and safe to share across threads. Daily spend
    is persisted so a ceiling survives process restarts.
    """

    def __init__(
        self,
        *,
        max_calls_per_tool: int | None = None,
        max_identical_repeats: int | None = None,
        spend_ceiling_usd: float | None = None,
        daily_spend_ceiling_usd: float | None = None,
        block_pii: bool = False,
        on_write_attempt: Callable[..., Any] | None = None,
        tool_policies: dict[str, ToolPolicy] | None = None,
        daily_ledger_path: str | Path | None = None,
        validators: list[Callable[..., Any]] | None = None,
        allow_args: dict[str, list[Any]] | None = None,
        deny_args: dict[str, list[Any]] | None = None,
    ) -> None:
        _check_limit("max_calls_per_tool", max_calls_per_tool)
        _check_limit("max_identical_repeats", max_identical_repeats)
        _check_limit("spend_ceiling_usd", spend_ceiling_usd)
        _check_limit("daily_spend_ceiling_usd", daily_spend_ceiling_usd)
        self.max_calls_per_tool = max_calls_per_tool
        self.max_identical_repeats = max_identical_repeats
        self.spend_ceiling_usd = spend_ceiling_usd
        self.daily_spend_ceiling_usd = daily_spend_ceiling_usd
        self.block_pii = block_pii
        self.on_write_attempt = on_write_attempt
        self.tool_policies = dict(tool_policies or {})
        self.daily_ledger_path = Path(daily_ledger_path) if daily_ledger_path else None
        self.validators = list(validators or [])
        self.allow_args = allow_args
        self.deny_args = deny_args
        self._lock = threading.RLock()
        self._calls: dict[str, int] = {}
        self._identical: dict[str, int] = {}
        self.run_spend_usd = 0.0

    def reset_run(self) -> None:
        """Clear per-run counters and spend."""
        with self._lock:
            self._calls = {}
            self._identical = {}
            self.run_spend_usd = 0.0

    def _tool_policy(self, tool: str) -> ToolPolicy:
        return self.tool_policies.get(tool) or ToolPolicy()

    def _load_ledger(self) -> dict[str, float]:
        if not self.daily_ledger_path or not self.daily_ledger_path.exists():
            return {}
        try:
            loaded = json.loads(self.daily_ledger_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return {str(k): float(v) for k, v in loaded.items()}
        except (OSError, TypeError, ValueError):
            pass
        return {}

    def _daily_spend(self) -> float:
        return self._load_ledger().get(_today(), 0.0)

    def record_spend(self, cost_usd: float, *, counts_toward_daily: bool) -> None:
        """Add cost_usd to the run total and optionally the daily ledger."""
        cost = float(cost_usd or 0.0)
        with self._lock:
            self.run_spend_usd += cost
            ledger = self.daily_ledger_path
            if counts_toward_daily and ledger and cost:
                with path_lock(ledger):
                    data = self._load_ledger()
                    day = _today()
                    data[day] = data.get(day, 0.0) + cost
                    atomic_write_text(ledger, json.dumps(data, indent=2, sort_keys=True) + "\n")

    def _spend_violations(self, cost: float) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        projected = self.run_spend_usd + cost
        if self.spend_ceiling_usd is not None and projected > self.spend_ceiling_usd + _EPSILON:
            found.append(
                (
                    "spend_ceiling",
                    f"run spend ceiling exceeded: projected ${projected:.4f} "
                    f"> ceiling ${self.spend_ceiling_usd:.4f}",
                )
            )
        if self.daily_spend_ceiling_usd is not None:
            daily_projected = self._daily_spend() + cost
            # Shadow estimates do not hit the daily ledger, but a projected breach still blocks.
            if daily_projected > self.daily_spend_ceiling_usd + _EPSILON:
                found.append(
                    (
                        "daily_spend_ceiling",
                        f"daily spend ceiling exceeded: projected ${daily_projected:.4f} "
                        f"> ceiling ${self.daily_spend_ceiling_usd:.4f}",
                    )
                )
        return found

    def evaluate(
        self,
        *,
        tool: str,
        tool_mode: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        cost_usd: float,
        fn: Callable[..., Any] | None = None,
        harness_mode: str = "shadow",
        run_id: str | None = None,
    ) -> PolicyDecision:
        """Count this attempt and evaluate every configured rule."""
        reasons: list[str] = []
        rules: list[str] = []
        tp = self._tool_policy(tool)
        named = _bound_arguments(fn, args, kwargs)
        cost = float(cost_usd or 0.0)
        fp = _fingerprint(tool, named)

        with self._lock:
            # Count this attempt before deciding, so a loop cannot slip past the cap.
            calls = self._calls[tool] = self._calls.get(tool, 0) + 1
            repeats = self._identical[fp] = self._identical.get(fp, 0) + 1
            spend = self._spend_violations(cost)

        max_calls = tp.max_calls if tp.max_calls is not None else self.max_calls_per_tool
        if max_calls is not None and calls > max_calls:
            reasons.append(f"tool {tool!r} exceeded max calls per run ({max_calls})")
            rules.append("max_calls")

        repeat_cap = (
            tp.max_identical_repeats
            if tp.max_identical_repeats is not None
            else self.max_identical_repeats
        )
        if repeat_cap is not None and repeats > repeat_cap:
            reasons.append(
                f"retry loop: identical arguments to {tool!r} repeated {repeats} times "
                f"(cap {repeat_cap})"
            )
            rules.append("retry_loop")

        for rule, reason in spend:
            reasons.append(reason)
            rules.append(rule)

        allow = tp.allow_args if tp.allow_args is not None else self.allow_args
        deny = tp.deny_args if tp.deny_args is not None else self.deny_args
        for key, allowed_values in (allow or {}).items():
            if key in named and named[key] not in allowed_values:
                reasons.append(f"argument {key!r}={named[key]!r} is not in the allowlist")
                rules.append("allowlist")
        for key, denied_values in (deny or {}).items():
            if key in named and named[key] in denied_values:
                reasons.append(f"argument {key!r}={named[key]!r} is denylisted")
                rules.append("denylist")

        block_pii = self.block_pii if tp.block_pii is None else tp.block_pii
        if block_pii:
            blob = "\n".join(_flatten_strings(named))
            for label, pattern in PII_PATTERNS:
                if pattern.search(blob):
                    reasons.append(f"argument contains blocked {label} pattern")
                    rules.append("pii")
                    break

        for validator in [*self.validators, *tp.validators]:
            vname = getattr(validator, "__name__", "validator")
            try:
                result = validator(tool, named)
            except Exception as exc:
                reasons.append(f"custom validator {vname} failed: {type(exc).__name__}")
                rules.append("validator")
                continue
            _reject_awaitable(result, "policy validators must be synchronous")
            if result is False:
                reasons.append(f"custom validator {vname} rejected the call")
                rules.append("validator")
            elif isinstance(result, str) and result:
                reasons.append(result)
                rules.append("validator")

        if tool_mode == "write" and self.on_write_attempt is not None and not reasons:
            event = {
                "tool": tool,
                "tool_mode": tool_mode,
                "harness_mode": harness_mode,
                "arguments": named,
                "cost_usd": cost_usd,
                "run_id": run_id,
            }
            try:
                verdict = self.on_write_attempt(event)
            except Exception as exc:
                reasons.append(f"approval hook failed: {type(exc).__name__}")
                rules.append("approval")
            else:
                _reject_awaitable(
                    verdict,
                    "on_write_attempt must be synchronous; wrap async approval outside the hook",
                )
                if verdict is False:
                    reasons.append("approval hook denied the write")
                    rules.append("approval")

        return PolicyDecision(allowed=not reasons, reasons=reasons, rules=rules)

    def _reserve(
        self, decision: PolicyDecision, cost_usd: float, *, counts_toward_daily: bool
    ) -> PolicyDecision:
        """Atomically recheck spend limits and charge an allowed call."""
        if not decision.allowed:
            return decision
        cost = float(cost_usd or 0.0)
        with self._lock:
            spend = self._spend_violations(cost)
            if spend:
                return PolicyDecision(
                    allowed=False,
                    reasons=[reason for _, reason in spend],
                    rules=[rule for rule, _ in spend],
                )
            self.record_spend(cost, counts_toward_daily=counts_toward_daily)
        return decision

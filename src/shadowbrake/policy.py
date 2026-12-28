"""Deterministic policy engine for agent tool calls."""

from __future__ import annotations

import inspect
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I)),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9_\-]{16,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-+=/]{12,}\b", re.I)),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


@dataclass
class PolicyDecision:
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reasons": list(self.reasons), "rules": list(self.rules)}


@dataclass
class ToolPolicy:
    max_calls: int | None = None
    max_identical_repeats: int | None = None
    allow_args: dict[str, list[Any]] | None = None
    deny_args: dict[str, list[Any]] | None = None
    validators: list[Callable[..., Any]] = field(default_factory=list)
    block_pii: bool | None = None


def _fingerprint(tool: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    try:
        payload = json.dumps({"tool": tool, "args": args, "kwargs": kwargs}, sort_keys=True, default=repr)
    except TypeError:
        payload = repr((tool, args, kwargs))
    return payload


def _flatten_strings(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            out.append(str(k))
            out.extend(_flatten_strings(v))
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            out.extend(_flatten_strings(item))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))
    return out


def _bound_arguments(fn: Callable[..., Any] | None, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    if fn is None:
        merged = {f"arg{i}": v for i, v in enumerate(args)}
        merged.update(kwargs)
        return merged
    try:
        sig = inspect.signature(fn)
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        data = dict(bound.arguments)
        data.pop("self", None)
        data.pop("cls", None)
        return data
    except (TypeError, ValueError):
        merged = {f"arg{i}": v for i, v in enumerate(args)}
        merged.update(kwargs)
        return merged


class PolicyEngine:
    """Evaluate tool calls against deterministic limits.

    Counters are per harness run. Daily spend is persisted so a ceiling
    survives process restarts.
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
    ):
        self.max_calls_per_tool = max_calls_per_tool
        self.max_identical_repeats = max_identical_repeats
        self.spend_ceiling_usd = spend_ceiling_usd
        self.daily_spend_ceiling_usd = daily_spend_ceiling_usd
        self.block_pii = block_pii
        self.on_write_attempt = on_write_attempt
        self.tool_policies = tool_policies or {}
        self.daily_ledger_path = Path(daily_ledger_path) if daily_ledger_path else None
        self.validators = validators or []
        self.allow_args = allow_args
        self.deny_args = deny_args
        self.reset_run()

    def reset_run(self) -> None:
        self._calls: dict[str, int] = {}
        self._identical: dict[str, int] = {}
        self.run_spend_usd = 0.0

    def _tool_policy(self, tool: str) -> ToolPolicy:
        return self.tool_policies.get(tool, ToolPolicy())

    def _daily_spend(self) -> float:
        if not self.daily_ledger_path or not self.daily_ledger_path.exists():
            return 0.0
        try:
            data = json.loads(self.daily_ledger_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return 0.0
        day = datetime.now(timezone.utc).date().isoformat()
        return float(data.get(day, 0.0))

    def record_spend(self, cost_usd: float, *, counts_toward_daily: bool) -> None:
        cost = float(cost_usd or 0.0)
        self.run_spend_usd += cost
        if counts_toward_daily and self.daily_ledger_path and cost:
            self.daily_ledger_path.parent.mkdir(parents=True, exist_ok=True)
            data: dict[str, float] = {}
            if self.daily_ledger_path.exists():
                try:
                    loaded = json.loads(self.daily_ledger_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        data = {str(k): float(v) for k, v in loaded.items()}
                except (OSError, json.JSONDecodeError, TypeError, ValueError):
                    data = {}
            day = datetime.now(timezone.utc).date().isoformat()
            data[day] = float(data.get(day, 0.0)) + cost
            self.daily_ledger_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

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
        reasons: list[str] = []
        rules: list[str] = []
        tp = self._tool_policy(tool)
        named = _bound_arguments(fn, args, kwargs)

        # Count this attempt before deciding, so a loop cannot slip past the cap.
        self._calls[tool] = self._calls.get(tool, 0) + 1
        fp = _fingerprint(tool, args, kwargs)
        self._identical[fp] = self._identical.get(fp, 0) + 1

        max_calls = tp.max_calls if tp.max_calls is not None else self.max_calls_per_tool
        if max_calls is not None and self._calls[tool] > max_calls:
            reasons.append(f"tool {tool!r} exceeded max calls per run ({max_calls})")
            rules.append("max_calls")

        repeat_cap = tp.max_identical_repeats if tp.max_identical_repeats is not None else self.max_identical_repeats
        if repeat_cap is not None and self._identical[fp] > repeat_cap:
            reasons.append(
                f"retry loop: identical arguments to {tool!r} repeated {self._identical[fp]} times "
                f"(cap {repeat_cap})"
            )
            rules.append("retry_loop")

        projected = self.run_spend_usd + float(cost_usd or 0.0)
        if self.spend_ceiling_usd is not None and projected > self.spend_ceiling_usd + 1e-12:
            reasons.append(
                f"run spend ceiling exceeded: projected ${projected:.4f} > ceiling ${self.spend_ceiling_usd:.4f}"
            )
            rules.append("spend_ceiling")

        if self.daily_spend_ceiling_usd is not None:
            daily_projected = self._daily_spend() + float(cost_usd or 0.0)
            # Shadow estimates do not hit the daily ledger, but a projected breach still blocks.
            if daily_projected > self.daily_spend_ceiling_usd + 1e-12:
                reasons.append(
                    f"daily spend ceiling exceeded: projected ${daily_projected:.4f} > ceiling ${self.daily_spend_ceiling_usd:.4f}"
                )
                rules.append("daily_spend_ceiling")

        allow = tp.allow_args if tp.allow_args is not None else self.allow_args
        deny = tp.deny_args if tp.deny_args is not None else self.deny_args
        if allow:
            for key, allowed_values in allow.items():
                if key in named and named[key] not in allowed_values:
                    reasons.append(f"argument {key!r}={named[key]!r} is not in the allowlist")
                    rules.append("allowlist")
        if deny:
            for key, denied_values in deny.items():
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

        for validator in list(self.validators) + list(tp.validators):
            result = validator(tool, named)
            if inspect.isawaitable(result):
                raise TypeError("policy validators must be synchronous")
            if result is False:
                reasons.append(f"custom validator {getattr(validator, '__name__', 'validator')} rejected the call")
                rules.append("validator")
            elif isinstance(result, str) and result:
                reasons.append(result)
                rules.append("validator")

        if tool_mode == "write" and self.on_write_attempt is not None:
            event = {
                "tool": tool,
                "tool_mode": tool_mode,
                "harness_mode": harness_mode,
                "arguments": named,
                "cost_usd": cost_usd,
                "run_id": run_id,
            }
            verdict = self.on_write_attempt(event)
            if inspect.isawaitable(verdict):
                raise TypeError("on_write_attempt must be synchronous; wrap async approval outside the hook")
            if verdict is False:
                reasons.append("approval hook denied the write")
                rules.append("approval")

        return PolicyDecision(allowed=not reasons, reasons=reasons, rules=rules)

"""Deterministic policy engine for agent tool calls."""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import json
import math
import os
import re
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar

from ._io import atomic_write_text, sidecar_lock
from ._serialize import json_safe
from .errors import ConfigurationError, ShadowbrakeError
from .redaction import PII_PATTERNS, find_pii, iter_strings, redact

__all__ = ["PII_PATTERNS", "Policy", "PolicyDecision", "PolicyEngine", "ToolPolicy"]

_EPSILON = 1e-12
_redact = redact
_EngineT = TypeVar("_EngineT", bound="PolicyEngine")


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
    """Per-tool overrides for PolicyEngine.

    cost_usd and shadow_result are used by the MCP proxy, where tools are not
    decorated in Python.
    """

    max_calls: int | None = None
    max_identical_repeats: int | None = None
    allow_args: dict[str, list[Any]] | None = None
    deny_args: dict[str, list[Any]] | None = None
    validators: list[Callable[..., Any]] = field(default_factory=list)
    block_pii: bool | None = None
    cost_usd: float | None = None
    shadow_result: Any = None

    def __post_init__(self) -> None:
        _check_limit("max_calls", self.max_calls)
        _check_limit("max_identical_repeats", self.max_identical_repeats)
        _check_limit("cost_usd", self.cost_usd)


def _fingerprint(tool: str, named: dict[str, Any]) -> str:
    return json.dumps(
        {"tool": tool, "arguments": json_safe(named)}, sort_keys=True, separators=(",", ":")
    )


def _signature(fn: Callable[..., Any]) -> inspect.Signature | None:
    try:
        return inspect.signature(fn)
    except (TypeError, ValueError):
        return None


def _bind(
    sig: inspect.Signature | None, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    if sig is not None:
        try:
            bound = sig.bind_partial(*args, **kwargs)
        except TypeError:
            pass
        else:
            bound.apply_defaults()
            data: dict[str, Any] = {}
            first = next(iter(sig.parameters), None)
            for key, value in bound.arguments.items():
                if sig.parameters[key].kind is inspect.Parameter.VAR_KEYWORD:
                    data.update(value)
                elif not (key == first and key in ("self", "cls")):
                    data[key] = value
            return data
    merged = {f"arg{i}": v for i, v in enumerate(args)}
    merged.update(kwargs)
    return merged


def _bound_arguments(
    fn: Callable[..., Any] | None, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    return _bind(_signature(fn) if fn is not None else None, args, kwargs)


def _reject_awaitable(result: Any, message: str) -> None:
    if inspect.isawaitable(result):
        close = getattr(result, "close", None)
        if callable(close):
            close()
        raise TypeError(message)


def _check_limit(name: str, value: float | None) -> None:
    if value is None:
        return
    ok = False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        with contextlib.suppress(OverflowError):
            ok = math.isfinite(value) and value >= 0
    if not ok:
        raise ConfigurationError(f"{name} must be a non-negative finite number, got {value!r}")


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _compile_patterns(
    patterns: Mapping[str, str] | list[str] | None,
) -> list[tuple[str, re.Pattern[str]]]:
    if not patterns:
        return []
    items = patterns.items() if isinstance(patterns, Mapping) else ((p, p) for p in patterns)
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for label, source in items:
        try:
            compiled.append((str(label), re.compile(source)))
        except (re.error, TypeError) as exc:
            raise ConfigurationError(f"invalid blocked pattern {label!r}: {exc}") from exc
    return compiled


class _LedgerError(ShadowbrakeError):
    pass


class PolicyEngine:
    """Evaluate tool calls against deterministic limits.

    Counters are per harness run and safe to share across threads. Daily spend
    is persisted so a ceiling survives process restarts and is shared across
    processes that use the same ledger.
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
        blocked_patterns: Mapping[str, str] | list[str] | None = None,
        default_cost_usd: float = 0.0,
    ) -> None:
        _check_limit("max_calls_per_tool", max_calls_per_tool)
        _check_limit("max_identical_repeats", max_identical_repeats)
        _check_limit("spend_ceiling_usd", spend_ceiling_usd)
        _check_limit("daily_spend_ceiling_usd", daily_spend_ceiling_usd)
        _check_limit("default_cost_usd", default_cost_usd)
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
        self.blocked_patterns = _compile_patterns(blocked_patterns)
        self.default_cost_usd = float(default_cost_usd or 0.0)
        # Deployment settings carried by a policy file and consumed by the MCP proxy.
        self.mode: str | None = None
        self.write_tools: list[str] = []
        self.read_tools: list[str] = []
        self.block_reads_on_kill = False
        self.redact_audit = True
        self._lock = threading.RLock()
        self._calls: dict[str, int] = {}
        self._identical: dict[str, int] = {}
        self._memory_ledger: dict[str, float] = {}
        self.run_spend_usd = 0.0

    @classmethod
    def from_dict(
        cls: type[_EngineT],
        data: Mapping[str, Any],
        *,
        base_dir: str | os.PathLike[str] | None = None,
    ) -> _EngineT:
        """Build a policy from a parsed JSON policy document."""
        from ._config import build_policy

        return build_policy(cls, data, Path(base_dir) if base_dir is not None else None)

    @classmethod
    def from_json_file(cls: type[_EngineT], path: str | os.PathLike[str]) -> _EngineT:
        """Load a policy from a JSON file. Raises ConfigurationError on invalid input."""
        from ._config import load_policy

        return load_policy(cls, Path(path))

    def reset_run(self) -> None:
        """Clear per-run counters and spend."""
        with self._lock:
            self._calls = {}
            self._identical = {}
            self.run_spend_usd = 0.0

    def _tool_policy(self, tool: str) -> ToolPolicy:
        return self.tool_policies.get(tool) or ToolPolicy()

    def cost_for(self, tool: str) -> float:
        """Return the configured per-call cost for tool."""
        cost = self._tool_policy(tool).cost_usd
        return float(cost) if cost is not None else self.default_cost_usd

    @contextlib.contextmanager
    def _ledger_guard(self) -> Iterator[None]:
        if self.daily_ledger_path is None:
            yield
            return
        with sidecar_lock(self.daily_ledger_path):
            yield

    def _load_ledger(self) -> dict[str, float]:
        if self.daily_ledger_path is None:
            return dict(self._memory_ledger)
        try:
            raw = self.daily_ledger_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise _LedgerError(f"daily ledger unreadable: {exc}") from exc
        try:
            loaded = json.loads(raw)
            if not isinstance(loaded, dict):
                raise ValueError("ledger is not a JSON object")
            data: dict[str, float] = {}
            for k, v in loaded.items():
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ValueError(f"ledger value for {k!r} is not a number")
                amount = float(v)
                if not math.isfinite(amount) or amount < 0:
                    raise ValueError(f"ledger value for {k!r} is invalid")
                data[str(k)] = amount
        except (ValueError, OverflowError, RecursionError) as exc:
            raise _LedgerError(f"daily ledger corrupt: {exc}") from exc
        return data

    def _daily_spend(self) -> float:
        return self._load_ledger().get(_today(), 0.0)

    def record_spend(self, cost_usd: float, *, counts_toward_daily: bool) -> None:
        """Add cost_usd to the run total and optionally the daily ledger."""
        _check_limit("cost_usd", cost_usd)
        cost = float(cost_usd or 0.0)
        with self._lock:
            if counts_toward_daily and cost:
                with self._ledger_guard():
                    data = self._load_ledger()
                    day = _today()
                    data[day] = data.get(day, 0.0) + cost
                    if self.daily_ledger_path is None:
                        self._memory_ledger = {day: data[day]}
                    else:
                        atomic_write_text(
                            self.daily_ledger_path,
                            json.dumps(data, indent=2, sort_keys=True) + "\n",
                        )
            self.run_spend_usd += cost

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
            try:
                daily_projected = self._daily_spend() + cost
            except _LedgerError as exc:
                found.append(("daily_spend_ceiling", str(exc)))
                return found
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
        return self._evaluate_named(
            tool=tool,
            tool_mode=tool_mode,
            named=_bound_arguments(fn, args, kwargs),
            cost_usd=cost_usd,
            harness_mode=harness_mode,
            run_id=run_id,
        )

    def _evaluate_named(
        self,
        *,
        tool: str,
        tool_mode: str,
        named: dict[str, Any],
        cost_usd: float,
        harness_mode: str,
        run_id: str | None,
        safe: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        reasons: list[str] = []
        rules: list[str] = []
        tp = self._tool_policy(tool)
        _check_limit("cost_usd", cost_usd)
        cost = float(cost_usd or 0.0)
        if safe is None:
            safe = json_safe(named)
        fp = hashlib.sha256(
            json.dumps([tool, safe], sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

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
            if key in named:
                try:
                    ok = bool(named[key] in allowed_values)
                except Exception:
                    ok = False
                if not ok:
                    reasons.append(f"argument {key!r}={safe.get(key)!r} is not in the allowlist")
                    rules.append("allowlist")
        for key, denied_values in (deny or {}).items():
            if key in named:
                try:
                    hit = bool(named[key] in denied_values)
                except Exception:
                    hit = True
                if hit:
                    reasons.append(f"argument {key!r}={safe.get(key)!r} is denylisted")
                    rules.append("denylist")

        block_pii = self.block_pii if tp.block_pii is None else tp.block_pii
        if block_pii:
            label = find_pii(safe)
            if label is not None:
                reasons.append(f"argument contains blocked {label} pattern")
                rules.append("pii")

        if self.blocked_patterns:
            blob = "\n".join(iter_strings(safe))
            for name, pattern in self.blocked_patterns:
                if pattern.search(blob):
                    reasons.append(f"argument matches blocked pattern {name!r}")
                    rules.append("blocked_pattern")
                    break

        for validator in [*self.validators, *tp.validators]:
            vname = getattr(validator, "__name__", "validator")
            try:
                result = validator(tool, dict(named))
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
                "arguments": dict(named),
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
            guard: contextlib.AbstractContextManager[None] = (
                self._ledger_guard() if counts_toward_daily and cost else contextlib.nullcontext()
            )
            with guard:
                spend = self._spend_violations(cost)
                if spend:
                    return PolicyDecision(
                        allowed=False,
                        reasons=[reason for _, reason in spend],
                        rules=[rule for rule, _ in spend],
                    )
                try:
                    self.record_spend(cost, counts_toward_daily=counts_toward_daily)
                except _LedgerError as exc:
                    return PolicyDecision(allowed=False, reasons=[str(exc)], rules=["daily_ledger"])
        return decision


class Policy(PolicyEngine):
    """A PolicyEngine that can be loaded with Policy.from_json_file(path)."""

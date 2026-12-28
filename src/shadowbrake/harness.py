"""Shadow-mode harness for sync and async agent tools."""

from __future__ import annotations

import functools
import inspect
import sys
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal, ParamSpec, Protocol, TypeVar, cast

from .audit import AuditLog, json_safe
from .errors import ConfigurationError, KillSwitchActiveError, PolicyViolationError
from .killswitch import KillSwitch
from .policy import (
    PolicyDecision,
    PolicyEngine,
    _bound_arguments,
    _check_limit,
    _redact,
    _reject_awaitable,
)

__all__ = ["Harness", "HarnessMode", "ShadowResult", "ToolKind"]

ToolKind = Literal["read", "write"]
HarnessMode = Literal["shadow", "enforce", "live"]

P = ParamSpec("P")
R = TypeVar("R")

_VALID_MODES = frozenset({"shadow", "enforce", "live"})
_VALID_KINDS = frozenset({"read", "write"})
_THIS_FILE = __file__


class ToolDecorator(Protocol):
    """Decorator that preserves the wrapped tool's signature."""

    def __call__(self, fn: Callable[P, R], /) -> Callable[P, R]: ...


@dataclass
class ShadowResult:
    """Returned when a write is intercepted in shadow mode."""

    tool: str
    intercepted: bool = True
    executed: bool = False
    dry_run: bool = True
    harness_mode: str = "shadow"
    arguments: dict[str, Any] = field(default_factory=dict)
    diff_preview: dict[str, Any] = field(default_factory=dict)
    cost_usd: float = 0.0
    run_id: str | None = None
    message: str = "write intercepted in shadow mode; no state was changed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class _ToolSpec:
    name: str
    kind: ToolKind
    cost_usd: float
    dry_run_return: Any


@dataclass
class _Call:
    spec: _ToolSpec
    mode: str
    run_id: str
    named: dict[str, Any]
    caller: dict[str, Any]
    decision: PolicyDecision | None = None


def _caller_metadata() -> dict[str, Any]:
    frame = sys._getframe(1)
    try:
        cur: Any = frame
        while cur is not None and cur.f_code.co_filename == _THIS_FILE:
            cur = cur.f_back
        if cur is None:  # pragma: no cover
            return {"file": None, "line": None, "function": None}
        return {
            "file": cur.f_code.co_filename,
            "line": cur.f_lineno,
            "function": cur.f_code.co_name,
        }
    finally:
        del frame


def _named_args(
    fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    named: dict[str, Any] = json_safe(_bound_arguments(fn, args, kwargs))
    return named


def _validate_mode(mode: str) -> None:
    if mode not in _VALID_MODES:
        raise ConfigurationError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")


class Harness:
    """Wrap agent tools so writes can be shadowed, policy-checked, and killed.

    Modes:
    - shadow: reads run; writes are intercepted and never executed.
    - enforce: writes run only if every deterministic policy passes and the kill switch is off.
    - live: same gate as enforce, intended for production after burn-in.
      Policies and the kill switch still apply. Live does not mean unchecked.
    """

    def __init__(
        self,
        mode: HarnessMode = "shadow",
        *,
        policy: PolicyEngine | None = None,
        audit_path: str | Path = ".shadowbrake/audit.jsonl",
        kill_switch_path: str | Path | None = None,
        block_reads_on_kill: bool = False,
        run_id: str | None = None,
        kill_switch: KillSwitch | None = None,
    ) -> None:
        _validate_mode(mode)
        self.mode: HarnessMode = mode
        self.policy = policy if policy is not None else PolicyEngine()
        self.audit = AuditLog(audit_path)
        self.audit_path = Path(audit_path)
        if kill_switch is not None:
            self.kill_switch = kill_switch
        else:
            path = (
                kill_switch_path
                if kill_switch_path is not None
                else self.audit_path.parent / "killswitch"
            )
            self.kill_switch = KillSwitch(path)
        self.block_reads_on_kill = block_reads_on_kill
        self.run_id = run_id or uuid.uuid4().hex[:12]

    def new_run(self, run_id: str | None = None) -> str:
        """Start a new run and reset per-run policy counters."""
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.policy.reset_run()
        return self.run_id

    def set_mode(self, mode: HarnessMode) -> None:
        _validate_mode(mode)
        self.mode = mode

    def kill(self, reason: str = "manual", *, persist: bool = True) -> None:
        """Trip the kill switch and record the event."""
        self.kill_switch.trip(reason, persist=persist)
        self.audit.append(
            {
                "run_id": self.run_id,
                "event": "kill_switch",
                "harness_mode": self.mode,
                "outcome": "kill_tripped",
                "reason": reason,
            }
        )

    def resume(self) -> None:
        """Clear the kill switch and record the event."""
        self.kill_switch.resume()
        self.audit.append(
            {
                "run_id": self.run_id,
                "event": "kill_switch",
                "harness_mode": self.mode,
                "outcome": "kill_resumed",
            }
        )

    def tool(
        self,
        mode: ToolKind = "read",
        *,
        cost_usd: float = 0.0,
        dry_run_return: Any = None,
        name: str | None = None,
    ) -> ToolDecorator:
        """Decorate a sync or async function as a guarded tool.

        The wrapper keeps the original signature. In shadow mode a write tool
        returns a ShadowResult (or dry_run_return) instead of running.
        """
        if mode not in _VALID_KINDS:
            raise ConfigurationError(f"tool mode must be 'read' or 'write', got {mode!r}")
        _check_limit("cost_usd", cost_usd)
        cost = float(cost_usd or 0.0)

        def decorator(fn: Callable[P, R], /) -> Callable[P, R]:
            if not callable(fn):
                raise ConfigurationError("tool() can only decorate callables")
            spec = _ToolSpec(
                name=name or getattr(fn, "__name__", type(fn).__name__),
                kind=mode,
                cost_usd=cost,
                dry_run_return=dry_run_return,
            )
            wrapper: Callable[..., Any]
            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    return await self._invoke_async(fn, spec, args, kwargs)

                wrapper = async_wrapper
            else:

                @functools.wraps(fn)
                def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                    return self._invoke_sync(fn, spec, args, kwargs)

                wrapper = sync_wrapper
            wrapper.__dict__["_shadowbrake"] = {"tool": spec.name, "mode": spec.kind}
            return cast(Callable[P, R], wrapper)

        return decorator

    def _diff_preview(self, tool_name: str, named: dict[str, Any]) -> dict[str, Any]:
        return {
            "action": tool_name,
            "arguments": named,
            "effect": "would mutate external state",
            "applied": False,
        }

    def _log(
        self,
        call: _Call,
        outcome: str,
        *,
        diff_preview: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        return self.audit.append(
            {
                "run_id": call.run_id,
                "event": "tool_call",
                "tool": call.spec.name,
                "tool_mode": call.spec.kind,
                "harness_mode": call.mode,
                "arguments": call.named,
                "caller": call.caller,
                "policy": call.decision.to_dict() if call.decision else None,
                "outcome": outcome,
                "cost_usd": call.spec.cost_usd,
                "diff_preview": diff_preview,
                "error": error,
            }
        )

    def _enforce_kill(self, call: _Call) -> None:
        if call.spec.kind != "write" and not self.block_reads_on_kill:
            return
        info = self.kill_switch.status()
        if not info["active"]:
            return
        reason = info.get("reason") or "kill switch active"
        self._log(call, "kill_blocked", error=info.get("reason"))
        raise KillSwitchActiveError(
            f"Kill switch is active ({info.get('source')}): {reason}",
            reason=info.get("reason"),
            source=info.get("source"),
        )

    def _prepare(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _Call:
        mode = self.mode
        _validate_mode(mode)
        call = _Call(
            spec=spec,
            mode=mode,
            run_id=self.run_id,
            named=_named_args(fn, args, kwargs),
            caller=_caller_metadata(),
        )
        self._enforce_kill(call)
        decision = self.policy.evaluate(
            tool=spec.name,
            tool_mode=spec.kind,
            args=args,
            kwargs=kwargs,
            cost_usd=spec.cost_usd,
            fn=fn,
            harness_mode=mode,
            run_id=call.run_id,
        )
        call.decision = decision
        if decision.allowed:
            # The kill switch may have tripped while a validator or approval hook ran.
            self._enforce_kill(call)
            shadowed = spec.kind == "write" and mode == "shadow"
            decision = self.policy._reserve(
                decision, spec.cost_usd, counts_toward_daily=not shadowed
            )
            call.decision = decision
        if not decision.allowed:
            if "pii" in decision.rules:
                call.named = _redact(call.named)
                call.decision = PolicyDecision(
                    allowed=False, reasons=_redact(decision.reasons), rules=decision.rules
                )
            self._log(
                call,
                "policy_blocked",
                diff_preview=self._diff_preview(spec.name, call.named)
                if spec.kind == "write"
                else None,
            )
            reasons = call.decision.reasons if call.decision else decision.reasons
            raise PolicyViolationError(
                f"Policy blocked {spec.name}: " + "; ".join(reasons),
                tool=spec.name,
                reasons=reasons,
            )
        return call

    def _shadow(self, call: _Call, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        spec = call.spec
        preview = self._diff_preview(spec.name, call.named)
        self._log(call, "shadow_intercepted", diff_preview=preview)
        if spec.dry_run_return is None:
            return ShadowResult(
                tool=spec.name,
                arguments=call.named,
                diff_preview=preview,
                cost_usd=spec.cost_usd,
                run_id=call.run_id,
            )
        if callable(spec.dry_run_return):
            return spec.dry_run_return(*args, **kwargs)
        return spec.dry_run_return

    def _invoke_sync(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> Any:
        call = self._prepare(fn, spec, args, kwargs)
        if spec.kind == "write" and call.mode == "shadow":
            value = self._shadow(call, args, kwargs)
            _reject_awaitable(value, "dry_run_return returned an awaitable from a sync tool")
            return value
        try:
            result = fn(*args, **kwargs)
        except Exception as exc:
            self._log(call, "error", error=type(exc).__name__)
            raise
        self._log(call, "executed")
        return result

    async def _invoke_async(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> Any:
        call = self._prepare(fn, spec, args, kwargs)
        if spec.kind == "write" and call.mode == "shadow":
            value = self._shadow(call, args, kwargs)
            if inspect.isawaitable(value):
                value = await value
            return value
        try:
            result = await fn(*args, **kwargs)
        except Exception as exc:
            self._log(call, "error", error=type(exc).__name__)
            raise
        self._log(call, "executed")
        return result

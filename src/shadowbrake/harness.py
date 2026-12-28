"""Shadow-mode harness for sync and async agent tools."""

from __future__ import annotations

import contextlib
import contextvars
import copy
import functools
import inspect
import sys
import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal, ParamSpec, Protocol, TypeVar, cast, overload

from .audit import AuditLog, json_safe
from .errors import ConfigurationError, KillSwitchActiveError, PolicyViolationError
from .killswitch import KillSwitch
from .policy import (
    PolicyDecision,
    PolicyEngine,
    _bind,
    _check_limit,
    _reject_awaitable,
    _signature,
)
from .redaction import redact

__all__ = ["Harness", "HarnessMode", "ShadowResult", "ToolKind"]

ToolKind = Literal["read", "write"]
HarnessMode = Literal["shadow", "enforce", "live"]

P = ParamSpec("P")
R = TypeVar("R")

_VALID_MODES = frozenset({"shadow", "enforce", "live"})
_VALID_KINDS = frozenset({"read", "write"})
_THIS_FILE = __file__
_UNSET: Any = object()


class ToolDecorator(Protocol):
    """Decorator that preserves the wrapped tool's signature."""

    @overload
    def __call__(self, fn: classmethod[Any, P, R], /) -> classmethod[Any, P, R]: ...
    @overload
    def __call__(self, fn: staticmethod[P, R], /) -> staticmethod[P, R]: ...
    @overload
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
    shadow_result: Any
    signature: inspect.Signature | None


@dataclass
class _Call:
    spec: _ToolSpec
    mode: str
    run_id: str
    named: dict[str, Any]
    caller: dict[str, Any]
    decision: PolicyDecision | None = None
    logged: dict[str, Any] | None = None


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


def _validate_mode(mode: str) -> None:
    if not isinstance(mode, str) or mode not in _VALID_MODES:
        raise ConfigurationError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")


def _unwrap(fn: Any) -> Any:
    while isinstance(fn, functools.partial):
        fn = fn.func
    return fn


def _callable_name(fn: Any) -> str:
    target = _unwrap(fn)
    name = getattr(target, "__name__", None)
    return name if isinstance(name, str) and name else type(target).__name__


def _call_target(fn: Any) -> Any:
    target = _unwrap(fn)
    if inspect.isroutine(target) or isinstance(target, type):
        return target
    return type(target).__call__


def _copy_static(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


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
        redact_audit: bool | None = None,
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
        self.block_reads_on_kill = block_reads_on_kill or self.policy.block_reads_on_kill
        self.redact_audit = self.policy.redact_audit if redact_audit is None else redact_audit
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self._override: contextvars.ContextVar[HarnessMode | None] = contextvars.ContextVar(
            f"shadowbrake_mode_{id(self):x}", default=None
        )

    def new_run(self, run_id: str | None = None) -> str:
        """Start a new run and reset per-run policy counters."""
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.policy.reset_run()
        return self.run_id

    def set_mode(self, mode: HarnessMode) -> None:
        _validate_mode(mode)
        self.mode = mode

    @property
    def effective_mode(self) -> HarnessMode:
        """The mode in force for the current thread or asyncio task."""
        override = self._override.get()
        return override if override is not None else self.mode

    @contextlib.contextmanager
    def mode_override(self, mode: HarnessMode) -> Iterator[Harness]:
        """Temporarily use mode inside the current context only.

        Backed by a ContextVar, so other threads and concurrent asyncio tasks
        keep their own mode. Nested overrides restore the outer one on exit.
        """
        _validate_mode(mode)
        token = self._override.set(mode)
        try:
            yield self
        finally:
            self._override.reset(token)

    def shadow_mode(self) -> contextlib.AbstractContextManager[Harness]:
        """Shorthand for mode_override("shadow")."""
        return self.mode_override("shadow")

    def kill(self, reason: str = "manual", *, persist: bool = True) -> None:
        """Trip the kill switch and record the event."""
        self.kill_switch.trip(reason, persist=persist)
        self.audit.append(
            {
                "run_id": self.run_id,
                "event": "kill_switch",
                "harness_mode": self.effective_mode,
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
                "harness_mode": self.effective_mode,
                "outcome": "kill_resumed",
            }
        )

    def tool(
        self,
        mode: ToolKind = "read",
        *,
        cost_usd: float = 0.0,
        shadow_result: Any = _UNSET,
        dry_run_return: Any = None,
        name: str | None = None,
    ) -> ToolDecorator:
        """Decorate a sync or async function as a guarded tool.

        The wrapper keeps the original signature. In shadow mode a write tool
        returns a ShadowResult instead of running. Pass shadow_result to return
        a realistic stub instead: a static value (deep-copied per call) or a
        callable invoked with the tool's arguments. dry_run_return is a
        deprecated alias for shadow_result.
        """
        if not isinstance(mode, str) or mode not in _VALID_KINDS:
            raise ConfigurationError(f"tool mode must be 'read' or 'write', got {mode!r}")
        _check_limit("cost_usd", cost_usd)
        cost = float(cost_usd or 0.0)
        if shadow_result is not _UNSET and dry_run_return is not None:
            raise ConfigurationError("pass only one of shadow_result and dry_run_return")
        stub = shadow_result
        if stub is _UNSET and dry_run_return is not None:
            stub = dry_run_return

        def decorator(fn: Any, /) -> Any:
            if isinstance(fn, (classmethod, staticmethod)):
                return type(fn)(decorator(fn.__func__))
            if not callable(fn):
                raise ConfigurationError("tool() can only decorate callables")
            spec = _ToolSpec(
                name=name or _callable_name(fn),
                kind=mode,
                cost_usd=cost,
                shadow_result=stub,
                signature=_signature(fn),
            )
            target = _call_target(fn)
            wrapper: Callable[..., Any]
            if inspect.isasyncgenfunction(target):

                async def async_gen_wrapper(*args: Any, **kwargs: Any) -> AsyncIterator[Any]:
                    stream = self._invoke_async_gen(fn, spec, args, kwargs)
                    try:
                        async for item in stream:
                            yield item
                    finally:
                        await stream.aclose()

                wrapper = async_gen_wrapper
            elif inspect.iscoroutinefunction(target):

                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    return await self._invoke_async(fn, spec, args, kwargs)

                wrapper = async_wrapper
            elif inspect.isgeneratorfunction(target):

                def gen_wrapper(*args: Any, **kwargs: Any) -> Iterator[Any]:
                    yield from self._invoke_gen(fn, spec, args, kwargs)

                wrapper = gen_wrapper
            else:

                def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                    return self._invoke_sync(fn, spec, args, kwargs)

                wrapper = sync_wrapper
            functools.update_wrapper(wrapper, fn)
            wrapper.__dict__["_shadowbrake"] = {"tool": spec.name, "mode": spec.kind}
            return wrapper

        return cast(ToolDecorator, decorator)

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
        preview: bool = False,
        error: str | None = None,
    ) -> dict[str, Any]:
        policy = call.decision.to_dict() if call.decision else None
        scrub = self.redact_audit or (call.decision is not None and "pii" in call.decision.rules)
        if call.logged is None:
            call.logged = redact(call.named) if scrub else call.named
        if scrub and policy is not None:
            policy["reasons"] = redact(policy["reasons"])
        return self.audit.append(
            {
                "run_id": call.run_id,
                "event": "tool_call",
                "tool": call.spec.name,
                "tool_mode": call.spec.kind,
                "harness_mode": call.mode,
                "arguments": call.logged,
                "caller": call.caller,
                "policy": policy,
                "outcome": outcome,
                "cost_usd": call.spec.cost_usd,
                "diff_preview": self._diff_preview(call.spec.name, call.logged)
                if preview
                else None,
                "error": error,
            }
        )

    def _log_failure(self, call: _Call, exc: BaseException) -> None:
        with contextlib.suppress(Exception):
            self._log(call, "error", error=type(exc).__name__)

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

    def _evaluate(
        self,
        fn: Callable[..., Any],
        call: _Call,
        raw: dict[str, Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> PolicyDecision:
        spec = call.spec
        if type(self.policy).evaluate is not PolicyEngine.evaluate:
            return self.policy.evaluate(
                tool=spec.name,
                tool_mode=spec.kind,
                args=args,
                kwargs=kwargs,
                cost_usd=spec.cost_usd,
                fn=fn,
                harness_mode=call.mode,
                run_id=call.run_id,
            )
        return self.policy._evaluate_named(
            tool=spec.name,
            tool_mode=spec.kind,
            named=raw,
            cost_usd=spec.cost_usd,
            harness_mode=call.mode,
            run_id=call.run_id,
            safe=call.named,
        )

    def _prepare(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _Call:
        mode = self.effective_mode
        _validate_mode(mode)
        raw = _bind(spec.signature, args, kwargs)
        call = _Call(
            spec=spec,
            mode=mode,
            run_id=self.run_id,
            named=json_safe(raw),
            caller=_caller_metadata(),
        )
        self._enforce_kill(call)
        decision = self._evaluate(fn, call, raw, args, kwargs)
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
            self._log(call, "policy_blocked", preview=spec.kind == "write")
            reasons = list(decision.reasons)
            if self.redact_audit or "pii" in decision.rules:
                reasons = redact(reasons)
            raise PolicyViolationError(
                f"Policy blocked {spec.name}: " + "; ".join(reasons),
                tool=spec.name,
                reasons=reasons,
            )
        return call

    def _shadow(self, call: _Call, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        spec = call.spec
        self._log(call, "shadow_intercepted", preview=True)
        stub = spec.shadow_result
        if stub is _UNSET:
            arguments = copy.deepcopy(call.named)
            return ShadowResult(
                tool=spec.name,
                arguments=arguments,
                diff_preview=self._diff_preview(spec.name, copy.deepcopy(arguments)),
                cost_usd=spec.cost_usd,
                run_id=call.run_id,
            )
        if callable(stub) and not isinstance(stub, type):
            return stub(*args, **kwargs)
        return _copy_static(stub)

    def _invoke_sync(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> Any:
        call = self._prepare(fn, spec, args, kwargs)
        if spec.kind == "write" and call.mode == "shadow":
            value = self._shadow(call, args, kwargs)
            _reject_awaitable(value, "shadow_result returned an awaitable from a sync tool")
            return value
        try:
            result = fn(*args, **kwargs)
        except BaseException as exc:
            self._log_failure(call, exc)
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
        except BaseException as exc:
            self._log_failure(call, exc)
            raise
        self._log(call, "executed")
        return result

    def _invoke_gen(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> Any:
        call = self._prepare(fn, spec, args, kwargs)
        if spec.kind == "write" and call.mode == "shadow":
            value = self._shadow(call, args, kwargs)
            _reject_awaitable(value, "shadow_result returned an awaitable from a sync tool")
            yield value
            return None
        try:
            result = yield from fn(*args, **kwargs)
        except GeneratorExit:
            self._log(call, "executed")
            raise
        except BaseException as exc:
            self._log_failure(call, exc)
            raise
        self._log(call, "executed")
        return result

    async def _invoke_async_gen(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> AsyncGenerator[Any, None]:
        call = self._prepare(fn, spec, args, kwargs)
        if spec.kind == "write" and call.mode == "shadow":
            value = self._shadow(call, args, kwargs)
            if inspect.isawaitable(value):
                value = await value
            yield value
            return
        inner = fn(*args, **kwargs)
        try:
            async for item in inner:
                yield item
        except GeneratorExit:
            self._log(call, "executed")
            raise
        except BaseException as exc:
            self._log_failure(call, exc)
            raise
        finally:
            await inner.aclose()
        self._log(call, "executed")

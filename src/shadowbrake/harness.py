"""Shadow-mode harness for sync and async agent tools."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import copy
import functools
import inspect
import sys
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal, ParamSpec, Protocol, TypeVar, cast, overload

from .audit import AuditLog, json_safe
from .backends import AuditSink, KillSwitchBackend, SpendLedgerBackend
from .errors import ConfigurationError, KillSwitchActiveError, PolicyViolationError
from .killswitch import KillSwitch
from .policy import (
    PolicyDecision,
    PolicyEngine,
    _bind,
    _check_limit,
    _new_run_id,
    _reject_awaitable,
    _resolve_cost,
    _RunState,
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
    cost_usd: float | Callable[..., float]
    shadow_result: Any
    signature: inspect.Signature | None


@dataclass
class _Call:
    spec: _ToolSpec
    mode: str
    run_id: str
    named: dict[str, Any]
    caller: dict[str, Any]
    cost_usd: float = 0.0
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


class _RunScope:
    """Sync and async context manager for an isolated run."""

    def __init__(self, harness: Harness, run_id: str | None) -> None:
        self._harness = harness
        self._run_id = run_id
        self._token: contextvars.Token[_RunState | None] | None = None

    def __enter__(self) -> Harness:
        state = _RunState(run_id=self._run_id or _new_run_id())
        self._token = self._harness.policy._run.set(state)
        return self._harness

    def __exit__(self, *exc: object) -> None:
        if self._token is not None:
            self._harness.policy._run.reset(self._token)
            self._token = None

    async def __aenter__(self) -> Harness:
        return self.__enter__()

    async def __aexit__(self, *exc: object) -> None:
        self.__exit__(*exc)


class Harness:
    """Wrap agent tools so writes can be shadowed, policy-checked, and killed.

    Rollout lifecycle: shadow -> enforce -> live.

    - shadow: reads run under policy; writes are intercepted and never executed.
    - enforce: writes run only after every policy check passes and the
      on_write_attempt approval hook approves.
    - live: writes run autonomously. The kill switch, spend ceilings, retry
      caps, argument and PII guards, validators, and audit logging stay on;
      only the on_write_attempt approval hook is bypassed.

    Storage defaults to local files. Pass kill_switch_backend, spend_ledger,
    and audit_sink to use shared storage instead.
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
        kill_switch_backend: KillSwitchBackend | None = None,
        spend_ledger: SpendLedgerBackend | None = None,
        audit_sink: AuditSink | None = None,
    ) -> None:
        _validate_mode(mode)
        self.mode: HarnessMode = mode
        self.policy = policy if policy is not None else PolicyEngine()
        if spend_ledger is not None:
            if self.policy.daily_ledger_path is not None:
                raise ConfigurationError(
                    "policy already uses daily_ledger_path; drop it or spend_ledger"
                )
            self.policy.spend_ledger = spend_ledger
        self.audit_path = Path(audit_path)
        self.audit = AuditLog(sink=audit_sink) if audit_sink is not None else AuditLog(audit_path)
        if kill_switch_backend is not None:
            if kill_switch is not None or kill_switch_path is not None:
                raise ConfigurationError(
                    "pass only one of kill_switch, kill_switch_path, and kill_switch_backend"
                )
            self.kill_switch = KillSwitch(backend=kill_switch_backend)
        elif kill_switch is not None:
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
        self.policy._default_run.run_id = run_id or _new_run_id()
        self._override: contextvars.ContextVar[HarnessMode | None] = contextvars.ContextVar(
            f"shadowbrake_mode_{id(self):x}", default=None
        )

    @property
    def run_id(self) -> str:
        """The run_id of the run in force for the current context."""
        return self.policy._state.run_id

    @run_id.setter
    def run_id(self, value: str) -> None:
        self.policy._state.run_id = value

    def run(self, run_id: str | None = None) -> _RunScope:
        """Scope an isolated run to the current thread or asyncio task.

        Use with "with harness.run():" or "async with harness.run():". The
        run_id, call counts, retry counters, and per-run spend inside the block
        are private to this context.
        """
        return _RunScope(self, run_id)

    def new_run(self, run_id: str | None = None) -> str:
        """Start a new run and reset per-run policy counters.

        Inside harness.run() this replaces only the current context's run.
        Outside one it resets the default shared run.
        """
        return self.policy.reset_run(run_id)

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
        mode: ToolKind = "write",
        *,
        cost_usd: float | Callable[..., float] = 0.0,
        shadow_result: Any = _UNSET,
        dry_run_return: Any = None,
        name: str | None = None,
    ) -> ToolDecorator:
        """Decorate a sync or async function as a guarded tool.

        mode defaults to "write" so an unlabelled tool fails closed. Mark
        side-effect-free tools with mode="read".

        cost_usd is a fixed USD amount or a callable that receives the tool's
        arguments and returns the cost of this call. A callable that raises or
        returns an invalid amount blocks the call.

        The wrapper keeps the original signature. In shadow mode a write tool
        returns a ShadowResult instead of running. Pass shadow_result to return
        a realistic stub instead: a static value (deep-copied per call) or a
        callable invoked with the tool's arguments. dry_run_return is a
        deprecated alias for shadow_result.
        """
        if not isinstance(mode, str) or mode not in _VALID_KINDS:
            raise ConfigurationError(f"tool mode must be 'read' or 'write', got {mode!r}")
        cost: float | Callable[..., float]
        if callable(cost_usd):
            cost = cost_usd
        else:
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
                "cost_usd": call.cost_usd,
                "diff_preview": self._diff_preview(call.spec.name, call.logged)
                if preview
                else None,
                "error": error,
            }
        )

    def _log_failure(self, call: _Call, exc: BaseException) -> None:
        with contextlib.suppress(Exception):
            self._log(call, "error", error=type(exc).__name__)

    async def _alog(self, call: _Call, outcome: str, **kwargs: Any) -> dict[str, Any]:
        return await asyncio.shield(asyncio.to_thread(self._log, call, outcome, **kwargs))

    async def _alog_failure(self, call: _Call, exc: BaseException) -> None:
        with contextlib.suppress(Exception):
            await asyncio.shield(asyncio.to_thread(self._log_failure, call, exc))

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

    def _start(
        self, spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[_Call, dict[str, Any]]:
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
        return call, raw

    def _price(self, call: _Call, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
        cost = call.spec.cost_usd
        if not callable(cost):
            call.cost_usd = cost
            return
        try:
            call.cost_usd = _resolve_cost(cost, call.spec.signature, args, kwargs)
        except Exception as exc:
            call.decision = PolicyDecision(
                allowed=False,
                reasons=[f"cost_usd callable failed: {type(exc).__name__}"],
                rules=["cost"],
            )

    def _overridden(self) -> bool:
        return type(self.policy).evaluate is not PolicyEngine.evaluate

    def _evaluate_override(
        self, fn: Callable[..., Any], call: _Call, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> PolicyDecision:
        return self.policy.evaluate(
            tool=call.spec.name,
            tool_mode=call.spec.kind,
            args=args,
            kwargs=kwargs,
            cost_usd=call.cost_usd,
            fn=fn,
            harness_mode=call.mode,
            run_id=call.run_id,
        )

    def _policy_args(self, call: _Call, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": call.spec.name,
            "tool_mode": call.spec.kind,
            "named": raw,
            "cost_usd": call.cost_usd,
            "harness_mode": call.mode,
            "run_id": call.run_id,
            "safe": call.named,
        }

    def _finish(self, call: _Call) -> _Call:
        decision = call.decision
        assert decision is not None
        spec = call.spec
        if decision.allowed:
            # The kill switch may have tripped while a validator or approval hook ran.
            self._enforce_kill(call)
            shadowed = spec.kind == "write" and call.mode == "shadow"
            decision = self.policy._reserve(
                decision, call.cost_usd, counts_toward_daily=not shadowed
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

    def _prepare(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _Call:
        call, raw = self._start(spec, args, kwargs)
        self._enforce_kill(call)
        self._price(call, args, kwargs)
        if call.decision is None:
            if self._overridden():
                call.decision = self._evaluate_override(fn, call, args, kwargs)
            else:
                call.decision = self.policy._evaluate_named(**self._policy_args(call, raw))
        return self._finish(call)

    async def _aprepare(
        self, fn: Callable[..., Any], spec: _ToolSpec, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _Call:
        call, raw = self._start(spec, args, kwargs)
        try:
            await asyncio.to_thread(self._enforce_kill, call)
            self._price(call, args, kwargs)
            if call.decision is None:
                if self._overridden():
                    call.decision = await asyncio.to_thread(
                        self._evaluate_override, fn, call, args, kwargs
                    )
                else:
                    call.decision = await self.policy._evaluate_named_async(
                        **self._policy_args(call, raw)
                    )
            return await asyncio.to_thread(self._finish, call)
        except asyncio.CancelledError as exc:
            await self._alog_failure(call, exc)
            raise

    def _shadow_value(self, call: _Call, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        spec = call.spec
        stub = spec.shadow_result
        if stub is _UNSET:
            arguments = copy.deepcopy(call.named)
            return ShadowResult(
                tool=spec.name,
                arguments=arguments,
                diff_preview=self._diff_preview(spec.name, copy.deepcopy(arguments)),
                cost_usd=call.cost_usd,
                run_id=call.run_id,
            )
        if callable(stub) and not isinstance(stub, type):
            return stub(*args, **kwargs)
        return _copy_static(stub)

    def _shadow(self, call: _Call, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        self._log(call, "shadow_intercepted", preview=True)
        return self._shadow_value(call, args, kwargs)

    async def _ashadow(self, call: _Call, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        await self._alog(call, "shadow_intercepted", preview=True)
        value = self._shadow_value(call, args, kwargs)
        if inspect.isawaitable(value):
            value = await value
        return value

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
        call = await self._aprepare(fn, spec, args, kwargs)
        if spec.kind == "write" and call.mode == "shadow":
            return await self._ashadow(call, args, kwargs)
        try:
            result = await fn(*args, **kwargs)
        except BaseException as exc:
            await self._alog_failure(call, exc)
            raise
        await self._alog(call, "executed")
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
        call = await self._aprepare(fn, spec, args, kwargs)
        if spec.kind == "write" and call.mode == "shadow":
            yield await self._ashadow(call, args, kwargs)
            return
        inner = fn(*args, **kwargs)
        try:
            async for item in inner:
                yield item
        except GeneratorExit:
            await self._alog(call, "executed")
            raise
        except BaseException as exc:
            await self._alog_failure(call, exc)
            raise
        finally:
            await inner.aclose()
        await self._alog(call, "executed")

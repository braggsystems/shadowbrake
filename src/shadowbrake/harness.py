"""Shadow-mode harness for sync and async agent tools."""

from __future__ import annotations

import functools
import inspect
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal

from .audit import AuditLog, json_safe
from .errors import KillSwitchActiveError, PolicyViolationError
from .killswitch import KillSwitch
from .policy import PolicyDecision, PolicyEngine

ToolKind = Literal["read", "write"]
HarnessMode = Literal["shadow", "enforce", "live"]

_VALID_MODES = {"shadow", "enforce", "live"}
_VALID_KINDS = {"read", "write"}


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


def _caller_metadata(depth_skip: int = 0) -> dict[str, Any]:
    frame = inspect.currentframe()
    try:
        # Walk out of harness internals to the first frame outside this module.
        cur = frame
        while cur is not None:
            filename = cur.f_code.co_filename
            if not filename.endswith("shadowbrake/harness.py") and not filename.endswith("shadowbrake\\harness.py"):
                return {
                    "file": filename,
                    "line": cur.f_lineno,
                    "function": cur.f_code.co_name,
                }
            cur = cur.f_back
        return {"file": None, "line": None, "function": None}
    finally:
        del frame


def _named_args(fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    try:
        bound = inspect.signature(fn).bind_partial(*args, **kwargs)
        bound.apply_defaults()
        data = dict(bound.arguments)
        data.pop("self", None)
        data.pop("cls", None)
        return json_safe(data)
    except (TypeError, ValueError):
        return json_safe({"args": list(args), "kwargs": kwargs})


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
    ):
        if mode not in _VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")
        self.mode: str = mode
        self.policy = policy or PolicyEngine()
        self.audit = AuditLog(audit_path)
        self.audit_path = Path(audit_path)
        if kill_switch is not None:
            self.kill_switch = kill_switch
        else:
            path = kill_switch_path
            if path is None:
                path = Path(audit_path).parent / "killswitch"
            self.kill_switch = KillSwitch(path)
        self.block_reads_on_kill = block_reads_on_kill
        self.run_id = run_id or uuid.uuid4().hex[:12]

    def new_run(self, run_id: str | None = None) -> str:
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.policy.reset_run()
        return self.run_id

    def set_mode(self, mode: HarnessMode) -> None:
        if mode not in _VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")
        self.mode = mode

    def kill(self, reason: str = "manual", *, persist: bool = True) -> None:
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
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        if mode not in _VALID_KINDS:
            raise ValueError(f"tool mode must be 'read' or 'write', got {mode!r}")

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or fn.__name__

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    return await self._invoke_async(fn, tool_name, mode, cost_usd, dry_run_return, args, kwargs)

                async_wrapper._shadowbrake = {"tool": tool_name, "mode": mode}  # type: ignore[attr-defined]
                return async_wrapper

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                return self._invoke_sync(fn, tool_name, mode, cost_usd, dry_run_return, args, kwargs)

            wrapper._shadowbrake = {"tool": tool_name, "mode": mode}  # type: ignore[attr-defined]
            return wrapper

        return decorator

    def _kill_blocks(self, tool_kind: str) -> bool:
        if not self.kill_switch.is_active():
            return False
        if tool_kind == "write":
            return True
        return self.block_reads_on_kill

    def _diff_preview(self, tool_name: str, named: dict[str, Any]) -> dict[str, Any]:
        return {
            "action": tool_name,
            "arguments": named,
            "effect": "would mutate external state",
            "applied": False,
        }

    def _shadow_return(self, fn: Callable[..., Any], dry_run_return: Any, args: tuple[Any, ...], kwargs: dict[str, Any], result: ShadowResult) -> Any:
        if dry_run_return is None:
            return result
        if callable(dry_run_return):
            value = dry_run_return(*args, **kwargs)
            if inspect.isawaitable(value):
                return value  # caller awaits if needed
            return value
        return dry_run_return

    def _log(
        self,
        *,
        tool_name: str,
        tool_kind: str,
        named: dict[str, Any],
        caller: dict[str, Any],
        decision: PolicyDecision | None,
        outcome: str,
        cost_usd: float,
        diff_preview: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        return self.audit.append(
            {
                "run_id": self.run_id,
                "event": "tool_call",
                "tool": tool_name,
                "tool_mode": tool_kind,
                "harness_mode": self.mode,
                "arguments": named,
                "caller": caller,
                "policy": decision.to_dict() if decision else None,
                "outcome": outcome,
                "cost_usd": float(cost_usd or 0.0),
                "diff_preview": diff_preview,
                "error": error,
            }
        )

    def _prepare(
        self,
        fn: Callable[..., Any],
        tool_name: str,
        tool_kind: str,
        cost_usd: float,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any], PolicyDecision | None, str | None]:
        """Return named args, caller, decision, and a block outcome if blocked.

        block outcome is 'kill_blocked', 'policy_blocked', or None.
        """
        named = _named_args(fn, args, kwargs)
        caller = _caller_metadata()

        if self._kill_blocks(tool_kind):
            info = self.kill_switch.status()
            self._log(
                tool_name=tool_name,
                tool_kind=tool_kind,
                named=named,
                caller=caller,
                decision=None,
                outcome="kill_blocked",
                cost_usd=cost_usd,
                error=info.get("reason"),
            )
            raise KillSwitchActiveError(
                f"Kill switch is active ({info.get('source')}): {info.get('reason') or 'kill switch active'}",
                reason=info.get("reason"),
                source=info.get("source"),
            )

        decision = self.policy.evaluate(
            tool=tool_name,
            tool_mode=tool_kind,
            args=args,
            kwargs=kwargs,
            cost_usd=cost_usd,
            fn=fn,
            harness_mode=self.mode,
            run_id=self.run_id,
        )
        if not decision.allowed:
            self._log(
                tool_name=tool_name,
                tool_kind=tool_kind,
                named=named,
                caller=caller,
                decision=decision,
                outcome="policy_blocked",
                cost_usd=cost_usd,
                diff_preview=self._diff_preview(tool_name, named) if tool_kind == "write" else None,
            )
            raise PolicyViolationError(
                f"Policy blocked {tool_name}: " + "; ".join(decision.reasons),
                tool=tool_name,
                reasons=decision.reasons,
            )
        return named, caller, decision, None

    def _invoke_sync(
        self,
        fn: Callable[..., Any],
        tool_name: str,
        tool_kind: str,
        cost_usd: float,
        dry_run_return: Any,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> Any:
        named, caller, decision, _ = self._prepare(fn, tool_name, tool_kind, cost_usd, args, kwargs)

        if tool_kind == "write" and self.mode == "shadow":
            preview = self._diff_preview(tool_name, named)
            self._log(
                tool_name=tool_name,
                tool_kind=tool_kind,
                named=named,
                caller=caller,
                decision=decision,
                outcome="shadow_intercepted",
                cost_usd=cost_usd,
                diff_preview=preview,
            )
            self.policy.record_spend(cost_usd, counts_toward_daily=False)
            shadow = ShadowResult(
                tool=tool_name,
                arguments=named,
                diff_preview=preview,
                cost_usd=float(cost_usd or 0.0),
                run_id=self.run_id,
            )
            value = self._shadow_return(fn, dry_run_return, args, kwargs, shadow)
            if inspect.isawaitable(value):
                raise TypeError("dry_run_return returned an awaitable from a sync tool")
            return value

        result = fn(*args, **kwargs)
        self.policy.record_spend(cost_usd, counts_toward_daily=True)
        self._log(
            tool_name=tool_name,
            tool_kind=tool_kind,
            named=named,
            caller=caller,
            decision=decision,
            outcome="executed",
            cost_usd=cost_usd,
        )
        return result

    async def _invoke_async(
        self,
        fn: Callable[..., Any],
        tool_name: str,
        tool_kind: str,
        cost_usd: float,
        dry_run_return: Any,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> Any:
        named, caller, decision, _ = self._prepare(fn, tool_name, tool_kind, cost_usd, args, kwargs)

        if tool_kind == "write" and self.mode == "shadow":
            preview = self._diff_preview(tool_name, named)
            self._log(
                tool_name=tool_name,
                tool_kind=tool_kind,
                named=named,
                caller=caller,
                decision=decision,
                outcome="shadow_intercepted",
                cost_usd=cost_usd,
                diff_preview=preview,
            )
            self.policy.record_spend(cost_usd, counts_toward_daily=False)
            shadow = ShadowResult(
                tool=tool_name,
                arguments=named,
                diff_preview=preview,
                cost_usd=float(cost_usd or 0.0),
                run_id=self.run_id,
            )
            if dry_run_return is None:
                return shadow
            if callable(dry_run_return):
                value = dry_run_return(*args, **kwargs)
                if inspect.isawaitable(value):
                    value = await value
                return value
            return dry_run_return

        result = await fn(*args, **kwargs)
        self.policy.record_spend(cost_usd, counts_toward_daily=True)
        self._log(
            tool_name=tool_name,
            tool_kind=tool_kind,
            named=named,
            caller=caller,
            decision=decision,
            outcome="executed",
            cost_usd=cost_usd,
        )
        return result

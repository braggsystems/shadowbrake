from __future__ import annotations

import asyncio
import contextlib
import inspect
import threading
from typing import TYPE_CHECKING, Any

import pytest

import shadowbrake
from shadowbrake import (
    ConfigurationError,
    Harness,
    HarnessMode,
    KillSwitch,
    KillSwitchActiveError,
    PolicyEngine,
    PolicyViolationError,
    ShadowbrakeError,
)

from .conftest import Paths, shadow_of


def test_public_exports() -> None:
    for name in shadowbrake.__all__:
        assert hasattr(shadowbrake, name)
    assert issubclass(ConfigurationError, ShadowbrakeError)
    assert issubclass(ConfigurationError, ValueError)


def test_shadow_intercepts_writes_and_runs_reads(paths: Paths) -> None:
    writes: list[str] = []
    h = paths.harness()

    @h.tool(mode="read")
    def lookup(order_id: str) -> str:
        return f"order:{order_id}"

    @h.tool(mode="write", cost_usd=0.25)
    def refund(order_id: str) -> str:
        writes.append(order_id)
        return "refunded"

    assert lookup("A1") == "order:A1"
    result = shadow_of(refund("A1"))
    assert result.intercepted is True
    assert result.executed is False
    assert result.arguments["order_id"] == "A1"
    assert result.diff_preview["applied"] is False
    assert result.to_dict()["cost_usd"] == 0.25
    assert writes == []
    rows = h.audit.read()
    assert rows[0]["caller"]["function"] == "test_shadow_intercepts_writes_and_runs_reads"


def test_wrapper_preserves_metadata(paths: Paths) -> None:
    h = paths.harness()

    def original(x: int, y: str = "a") -> int:
        """Doc."""
        return x

    wrapped = h.tool(mode="write", name="custom")(original)
    if TYPE_CHECKING:
        typed: int = wrapped(1)
        print(typed)
        wrapped("bad")  # type: ignore[arg-type]
    assert wrapped.__name__ == "original"
    assert wrapped.__doc__ == "Doc."
    assert inspect.signature(wrapped) == inspect.signature(original)
    assert wrapped.__dict__["_shadowbrake"] == {"tool": "custom", "mode": "write"}
    assert shadow_of(wrapped(1)).tool == "custom"


def test_dry_run_return_value_and_callable(paths: Paths) -> None:
    h = paths.harness()

    @h.tool(mode="write", dry_run_return={"ok": False, "shadow": True})
    def send_email(to: str) -> str:
        raise AssertionError("must not run")

    @h.tool(mode="write", dry_run_return=lambda to: f"draft:{to}")
    def draft_email(to: str) -> str:
        raise AssertionError("must not run")

    async def later(to: str) -> str:
        return to

    @h.tool(mode="write", dry_run_return=later)
    def bad(to: str) -> str:
        raise AssertionError("must not run")

    value: object = send_email("a@example.com")
    assert value == {"ok": False, "shadow": True}
    assert draft_email("a@example.com") == "draft:a@example.com"
    with pytest.raises(TypeError, match="awaitable"):
        bad("x")


@pytest.mark.parametrize("mode", ["enforce", "live"])
def test_enforce_and_live_execute_writes(paths: Paths, mode: HarnessMode) -> None:
    writes: list[str] = []
    h = paths.harness(mode=mode, policy=PolicyEngine(max_calls_per_tool=1))

    @h.tool(mode="write")
    def refund(order_id: str) -> str:
        writes.append(order_id)
        return "refunded"

    assert refund("A1") == "refunded"
    with pytest.raises(PolicyViolationError) as exc:
        refund("A2")
    assert exc.value.tool == "refund"
    assert writes == ["A1"]


def test_async_tools(paths: Paths) -> None:
    writes: list[str] = []
    h = paths.harness()

    @h.tool(mode="read")
    async def fetch(order_id: str) -> str:
        return order_id

    @h.tool(mode="write", dry_run_return="dry")
    async def refund(order_id: str) -> str:
        writes.append(order_id)
        return "live"

    @h.tool(mode="write")
    async def plain() -> str:
        return "plain"

    async def preview() -> str:
        return "preview"

    @h.tool(mode="write", dry_run_return=preview)
    async def with_async_preview() -> str:
        return "real"

    @h.tool(mode="read")
    async def broken() -> str:
        raise RuntimeError("boom")

    assert inspect.iscoroutinefunction(refund)
    if TYPE_CHECKING:
        _coro = fetch(1)  # type: ignore[arg-type]

    async def run() -> None:
        assert await fetch("Z") == "Z"
        assert await refund("Z") == "dry"
        shadow_of(await plain())
        assert await with_async_preview() == "preview"
        h.set_mode("enforce")
        assert await refund("Z") == "live"
        with pytest.raises(RuntimeError):
            await broken()

    asyncio.run(run())
    assert writes == ["Z"]
    assert h.audit.read()[-1]["outcome"] == "error"
    assert h.audit.read()[-1]["error"] == "RuntimeError"


def test_sync_tool_error_is_audited(paths: Paths) -> None:
    h = paths.harness(mode="live")

    @h.tool(mode="write", cost_usd=0.5)
    def broken() -> None:
        raise ValueError("nope")

    with pytest.raises(ValueError, match="nope"):
        broken()
    row = h.audit.read()[-1]
    assert row["outcome"] == "error"
    assert row["error"] == "ValueError"
    assert h.policy.run_spend_usd == 0.5


def test_invalid_configuration(paths: Paths) -> None:
    with pytest.raises(ConfigurationError):
        Harness(mode="yolo", audit_path=paths.audit)  # type: ignore[arg-type]
    h = paths.harness()
    with pytest.raises(ConfigurationError):
        h.set_mode("yolo")  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        h.tool(mode="delete")  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        h.tool(mode="write", cost_usd=-1)
    with pytest.raises(ConfigurationError):
        h.tool()(42)  # type: ignore[call-overload]
    h.mode = "yolo"  # type: ignore[assignment]
    tool = h.tool(mode="write")(lambda: 1)
    with pytest.raises(ConfigurationError):
        tool()


def test_defaults_and_new_run(paths: Paths) -> None:
    h = Harness(audit_path=paths.audit)
    assert h.kill_switch.path == paths.root / "default-killswitch"
    first = h.run_id
    assert h.new_run() != first
    assert h.new_run("named") == "named"
    ks = KillSwitch(paths.root / "other")
    assert Harness(audit_path=paths.audit, kill_switch=ks).kill_switch is ks


def test_methods_and_kwargs(paths: Paths) -> None:
    h = paths.harness()

    class Service:
        @h.tool(mode="write")
        def update(self, key: str, **extra: Any) -> str:
            return key

    result = shadow_of(Service().update("k", region="eu"))
    assert result.arguments == {"key": "k", "region": "eu"}


def test_kill_during_approval_is_honoured(paths: Paths) -> None:
    holder: list[Harness] = []

    def approve(event: dict[str, Any]) -> bool:
        holder[0].kill("during approval")
        return True

    h = paths.harness(mode="enforce", policy=PolicyEngine(on_write_attempt=approve))
    holder.append(h)
    ran: list[int] = []
    tool = h.tool(mode="write")(lambda: ran.append(1))
    with pytest.raises(KillSwitchActiveError):
        tool()
    assert ran == []


def test_concurrent_spend_ceiling(paths: Paths) -> None:
    policy = PolicyEngine(spend_ceiling_usd=1.0)
    h = paths.harness(mode="live", policy=policy)
    barrier = threading.Barrier(8)
    executed: list[int] = []

    @h.tool(mode="write", cost_usd=0.25)
    def charge(n: int) -> int:
        executed.append(n)
        return n

    def worker(n: int) -> None:
        barrier.wait()
        with contextlib.suppress(PolicyViolationError):
            charge(n)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(executed) == 4
    assert policy.run_spend_usd == pytest.approx(1.0)

from __future__ import annotations

import json
import threading
from typing import Any

import pytest

from shadowbrake import ConfigurationError, PolicyEngine, PolicyViolationError, ToolPolicy
from shadowbrake.policy import PolicyDecision, _bound_arguments, _fingerprint, _redact

from .conftest import Paths, shadow_of


def evaluate(engine: PolicyEngine, tool: str = "t", **kwargs: Any) -> PolicyDecision:
    return engine.evaluate(tool=tool, tool_mode="write", args=(), kwargs=kwargs, cost_usd=0.0)


def test_retry_loop_identical_args(paths: Paths) -> None:
    h = paths.harness(policy=PolicyEngine(max_identical_repeats=2))

    @h.tool(mode="write")
    def refund(order_id: str, amount: float) -> str:
        return "nope"

    refund("A", 10)
    refund(order_id="A", amount=10)
    with pytest.raises(PolicyViolationError, match="retry loop"):
        refund("A", 10)
    shadow_of(refund("A", 11))
    h.new_run()
    shadow_of(refund("A", 10))


def test_max_calls_per_tool(paths: Paths) -> None:
    h = paths.harness(policy=PolicyEngine(max_calls_per_tool=2))
    lookup = h.tool(mode="read")(lambda n: n)
    assert lookup(1) == 1
    assert lookup(2) == 2
    with pytest.raises(PolicyViolationError, match="max calls"):
        lookup(3)
    row = h.audit.read()[-1]
    assert row["outcome"] == "policy_blocked"
    assert row["diff_preview"] is None


def test_spend_ceiling_per_run(paths: Paths) -> None:
    h = paths.harness(policy=PolicyEngine(spend_ceiling_usd=0.50))
    refund = h.tool(mode="write", cost_usd=0.30)(lambda order_id: "x")
    shadow_of(refund("1"))
    with pytest.raises(PolicyViolationError, match="spend ceiling"):
        refund("2")


def test_daily_spend_ceiling(paths: Paths) -> None:
    policy = PolicyEngine(daily_spend_ceiling_usd=0.40, daily_ledger_path=paths.daily)
    h = paths.harness(mode="enforce", policy=policy)
    charge = h.tool(mode="write", cost_usd=0.25)(lambda order_id: "charged")
    assert charge("1") == "charged"
    with pytest.raises(PolicyViolationError, match="daily spend"):
        charge("2")
    restarted = PolicyEngine(daily_spend_ceiling_usd=0.40, daily_ledger_path=paths.daily)
    decision = restarted.evaluate(
        tool="charge", tool_mode="write", args=(), kwargs={}, cost_usd=0.25
    )
    assert decision.rules == ["daily_spend_ceiling"]
    assert list(json.loads(paths.daily.read_text()).values()) == [0.25]


def test_shadow_does_not_touch_daily_ledger(paths: Paths) -> None:
    policy = PolicyEngine(daily_spend_ceiling_usd=1.0, daily_ledger_path=paths.daily)
    h = paths.harness(policy=policy)
    h.tool(mode="write", cost_usd=0.1)(lambda: None)()
    assert not paths.daily.exists()
    assert policy.run_spend_usd == 0.1


@pytest.mark.parametrize(
    "content", ["not json", "[1, 2]", '{"x": "y"}', '{"x": NaN}', '{"x": -1}', '{"x": true}']
)
def test_corrupt_ledger_fails_closed(paths: Paths, content: str) -> None:
    paths.daily.write_text(content)
    capped = PolicyEngine(daily_spend_ceiling_usd=10, daily_ledger_path=paths.daily)
    assert evaluate(capped).rules == ["daily_spend_ceiling"]
    uncapped = PolicyEngine(daily_ledger_path=paths.daily)
    decision = uncapped._reserve(PolicyDecision(allowed=True), 0.2, counts_toward_daily=True)
    assert decision.rules == ["daily_ledger"]
    assert uncapped.run_spend_usd == 0.0
    assert paths.daily.read_text() == content


def test_argument_allow_deny_and_validator(paths: Paths) -> None:
    def no_negative(tool: str, args: dict[str, Any]) -> bool | str:
        if args.get("amount", 0) < 0:
            return "amount must be non-negative"
        return True

    policy = PolicyEngine(
        allow_args={"currency": ["USD", "INR"]},
        deny_args={"reason": ["fraud-override"]},
        validators=[no_negative],
    )
    h = paths.harness(policy=policy)

    @h.tool(mode="write")
    def refund(amount: float, currency: str, reason: str) -> str:
        return "x"

    shadow_of(refund(10, "USD", "damaged"))
    with pytest.raises(PolicyViolationError, match="allowlist"):
        refund(10, "EUR", "damaged")
    with pytest.raises(PolicyViolationError, match="denylisted"):
        refund(10, "USD", "fraud-override")
    with pytest.raises(PolicyViolationError, match="non-negative"):
        refund(-1, "USD", "damaged")


def test_validator_rejection_and_failure() -> None:
    def reject(tool: str, args: dict[str, Any]) -> bool:
        return False

    def explode(tool: str, args: dict[str, Any]) -> bool:
        raise RuntimeError("x")

    async def later(tool: str, args: dict[str, Any]) -> bool:
        return True

    assert "rejected" in evaluate(PolicyEngine(validators=[reject])).reasons[0]
    assert "RuntimeError" in evaluate(PolicyEngine(validators=[explode])).reasons[0]
    with pytest.raises(TypeError, match="synchronous"):
        evaluate(PolicyEngine(validators=[later]))


def test_pii_blocker_redacts_audit(paths: Paths) -> None:
    h = paths.harness(policy=PolicyEngine(block_pii=True))

    @h.tool(mode="write")
    def send_email(body: Any) -> str:
        return "sent"

    with pytest.raises(PolicyViolationError, match="email"):
        send_email({"to": ["person@example.com"]})
    with pytest.raises(PolicyViolationError, match="api_key"):
        send_email("key sk-abcdefghijklmnopqrstuvwxyz")
    with pytest.raises(PolicyViolationError, match="credit_card"):
        send_email([4111111111111111, 7, None])
    log = paths.audit.read_text()
    assert "person@example.com" not in log
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in log
    assert "4111111111111111" not in log
    assert "[REDACTED:email]" in log
    shadow_of(send_email({"n": 3, "ok": True}))


def test_redact_passthrough() -> None:
    assert _redact({"a": (1, None, "x")}) == {"a": [1, None, "x"]}


def test_approval_hook(paths: Paths) -> None:
    seen: list[str] = []

    def approve(event: dict[str, Any]) -> bool:
        seen.append(event["tool"])
        return bool(event["arguments"].get("amount", 0) <= 20)

    h = paths.harness(mode="enforce", policy=PolicyEngine(on_write_attempt=approve))
    ran: list[float] = []

    @h.tool(mode="write")
    def refund(amount: float) -> str:
        ran.append(amount)
        return "ok"

    assert refund(10) == "ok"
    with pytest.raises(PolicyViolationError, match="approval"):
        refund(50)
    assert ran == [10]
    assert seen == ["refund", "refund"]


def test_approval_hook_failures() -> None:
    def explode(event: dict[str, Any]) -> bool:
        raise KeyError("x")

    async def later(event: dict[str, Any]) -> bool:
        return True

    assert evaluate(PolicyEngine(on_write_attempt=explode)).rules == ["approval"]
    with pytest.raises(TypeError, match="synchronous"):
        evaluate(PolicyEngine(on_write_attempt=later))


def test_approval_skipped_when_already_blocked() -> None:
    calls: list[Any] = []
    engine = PolicyEngine(max_calls_per_tool=0, on_write_attempt=calls.append)
    assert not evaluate(engine).allowed
    assert calls == []


def test_tool_specific_policy() -> None:
    engine = PolicyEngine(
        block_pii=True,
        tool_policies={
            "refund": ToolPolicy(
                max_calls=2,
                max_identical_repeats=1,
                allow_args={"c": ["USD"]},
                deny_args={"r": ["bad"]},
                block_pii=False,
                validators=[lambda tool, args: True],
            )
        },
    )
    assert evaluate(engine, "refund", c="USD", note="a@example.com").allowed
    assert evaluate(engine, "refund", c="USD", note="a@example.com").rules == ["retry_loop"]
    assert evaluate(engine, "refund", c="EUR", r="bad").rules == [
        "max_calls",
        "allowlist",
        "denylist",
    ]


def test_invalid_limits() -> None:
    with pytest.raises(ConfigurationError):
        PolicyEngine(spend_ceiling_usd=float("nan"))
    with pytest.raises(ConfigurationError):
        PolicyEngine(max_calls_per_tool=-1)


def test_binding_fallbacks() -> None:
    def fn(a: int) -> int:
        return a

    assert _bound_arguments(fn, (1, 2), {"z": 3}) == {"arg0": 1, "arg1": 2, "z": 3}
    assert _bound_arguments(None, (1,), {}) == {"arg0": 1}
    assert "t" in _fingerprint("t", {"a": {1: "x", "b": "y"}})


def test_reserve_rechecks_spend() -> None:
    engine = PolicyEngine(spend_ceiling_usd=1.0)
    allowed = PolicyDecision(allowed=True)
    assert engine._reserve(allowed, 0.8, counts_toward_daily=False).allowed
    second = engine._reserve(allowed, 0.8, counts_toward_daily=False)
    assert second.rules == ["spend_ceiling"]
    denied = PolicyDecision(allowed=False)
    assert engine._reserve(denied, 0.1, counts_toward_daily=False) is denied


def test_concurrent_counters() -> None:
    engine = PolicyEngine(max_calls_per_tool=50)
    results: list[bool] = []

    def worker() -> None:
        for i in range(25):
            results.append(evaluate(engine, i=i).allowed)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(results) == 50

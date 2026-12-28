#!/usr/bin/env python3
"""E-commerce support agent demo. No API keys required.

Shows:
- reads succeeding in shadow mode
- a refund write intercepted before it mutates state
- a runaway duplicate refund stopped by retry-loop detection
- a spend-cap block
- a kill-switch trip
- a verified hash-chained burn-in report
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from shadowbrake import (
    Harness,
    KillSwitchActiveError,
    PolicyEngine,
    PolicyViolationError,
    ShadowResult,
)
from shadowbrake.audit import burn_in_report, format_report, format_report_markdown


class Store:
    def __init__(self) -> None:
        self.refunds: list[dict[str, Any]] = []
        self.orders = {
            "ord_1042": {"customer": "Maya", "total_usd": 48.00, "status": "delivered"},
            "ord_1043": {"customer": "Owen", "total_usd": 120.00, "status": "delivered"},
        }


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="shadowbrake-demo-"))
    audit_path = work / "audit.jsonl"
    store = Store()

    policy = PolicyEngine(
        max_identical_repeats=2,
        spend_ceiling_usd=1.00,
        daily_ledger_path=work / "daily.json",
    )
    harness = Harness(
        mode="shadow",
        policy=policy,
        audit_path=audit_path,
        kill_switch_path=work / "killswitch",
        run_id="demo-shadow",
    )

    @harness.tool(mode="read", cost_usd=0.0)
    def lookup_order(order_id: str) -> dict[str, Any]:
        return dict(store.orders[order_id])

    @harness.tool(mode="write", cost_usd=0.20)
    def issue_refund(order_id: str, amount_usd: float, reason: str) -> dict[str, Any]:
        record = {"order_id": order_id, "amount_usd": amount_usd, "reason": reason}
        store.refunds.append(record)
        return {"refunded": True, **record}

    print("Shadowbrake refund-agent demo")
    print(f"workdir: {work}")
    print()

    print("1) Reads run normally in shadow mode")
    order = lookup_order("ord_1042")
    print(f"   lookup_order -> {order}")

    print("2) Refund write is intercepted; store is unchanged")
    result: object = issue_refund("ord_1042", 48.00, "damaged item")
    assert isinstance(result, ShadowResult)
    print(f"   issue_refund -> intercepted={result.intercepted} executed={result.executed}")
    print(f"   diff preview: {result.diff_preview}")
    print(f"   refunds in store: {store.refunds}")

    print("3) Runaway duplicate refunds hit the retry-loop cap")
    # First call already counted once. Second identical call is still allowed (cap=2).
    issue_refund("ord_1042", 48.00, "damaged item")
    try:
        issue_refund("ord_1042", 48.00, "damaged item")
        print("   ERROR: duplicate refund was not blocked")
    except PolicyViolationError as exc:
        print(f"   blocked: {exc}")
    print(f"   refunds in store: {store.refunds}")

    print("4) Spend ceiling blocks an expensive write")
    harness.new_run("demo-spend")
    # Ceiling is $1.00. A $0.80 write is fine; a following $0.80 write exceeds it.
    issue_refund("ord_1043", 10.00, "late delivery")
    try:

        @harness.tool(mode="write", cost_usd=0.80, name="issue_refund_expensive")
        def issue_refund_expensive(order_id: str, amount_usd: float) -> dict[str, Any]:
            store.refunds.append({"order_id": order_id, "amount_usd": amount_usd})
            return {"refunded": True}

        issue_refund_expensive("ord_1043", 80.00)
        issue_refund_expensive("ord_1043", 90.00)
        print("   ERROR: spend ceiling was not enforced")
    except PolicyViolationError as exc:
        print(f"   blocked: {exc}")
    print(f"   refunds in store: {store.refunds}")

    print("5) Kill switch stops the next write")
    harness.new_run("demo-kill")
    harness.kill("operator stopped refunds after duplicate attempts")
    try:
        issue_refund("ord_1043", 5.00, "goodwill")
        print("   ERROR: kill switch did not stop the write")
    except KillSwitchActiveError as exc:
        print(f"   blocked: {exc}")
    # Reads still work unless block_reads_on_kill is set.
    print(f"   lookup still works: {lookup_order('ord_1043')['status']}")
    print(f"   refunds in store: {store.refunds}")

    print()
    print("6) Burn-in report")
    report = burn_in_report(audit_path)
    print(format_report(report))
    print()
    print(f"audit log: {audit_path}")
    if store.refunds:
        raise SystemExit("demo failed: a refund mutated store state")
    print("No refunds were applied. Shadow mode held.")

    print()
    print("7) A clean shadow run, with no policy or kill blocks, passes burn-in")
    clean_audit = work / "clean-audit.jsonl"
    clean = Harness(
        mode="live",
        policy=PolicyEngine(max_identical_repeats=3, spend_ceiling_usd=5.00),
        audit_path=clean_audit,
        kill_switch_path=work / "clean-killswitch",
        run_id="demo-clean",
    )

    @clean.tool(mode="read")
    def clean_lookup(order_id: str) -> dict[str, Any]:
        return dict(store.orders[order_id])

    @clean.tool(
        mode="write",
        cost_usd=0.20,
        shadow_result=lambda order_id, amount_usd: {
            "refunded": True,
            "refund_id": f"re_shadow_{order_id}",
            "amount_usd": amount_usd,
        },
    )
    def clean_refund(order_id: str, amount_usd: float) -> dict[str, Any]:
        store.refunds.append({"order_id": order_id, "amount_usd": amount_usd})
        return {"refunded": True}

    # A scoped override keeps this block in shadow mode even on a live harness.
    with clean.shadow_mode():
        clean_lookup("ord_1042")
        print(f"   clean_refund -> {clean_refund('ord_1042', 12.00)}")
    clean_report = burn_in_report(clean_audit)
    print(format_report_markdown(clean_report))
    if not clean_report["burn_in_passed"] or store.refunds:
        raise SystemExit("demo failed: clean burn-in did not pass")


if __name__ == "__main__":
    main()

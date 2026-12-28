# Shadowbrake

[![CI](https://github.com/braggsystems/shadowbrake/actions/workflows/ci.yml/badge.svg)](https://github.com/braggsystems/shadowbrake/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)

**Run AI agents in shadow mode. Intercept writes before they touch production. Stop a runaway agent with a kill switch.**

Shadowbrake is a zero-dependency Python harness for teams putting operational agents into production. Reads go through. Writes can be held back, checked against deterministic policies, logged in a tamper-evident audit trail, and killed globally.

## Installation

```bash
pip install git+https://github.com/braggsystems/shadowbrake.git
```

Requires Python 3.10 or newer. There are no runtime dependencies.

## 30-second quickstart

```python
from typing import Any

from shadowbrake import Harness, PolicyEngine, ShadowResult

harness = Harness(
    mode="shadow",  # "shadow" | "enforce" | "live"
    policy=PolicyEngine(
        max_identical_repeats=2,  # stop retry loops
        spend_ceiling_usd=1.00,  # hard cap per run
        block_pii=True,
    ),
)


@harness.tool(mode="read")
def lookup_order(order_id: str) -> dict[str, Any]:
    return {"order_id": order_id, "status": "delivered"}


@harness.tool(mode="write", cost_usd=0.20)
def issue_refund(order_id: str, amount_usd: float) -> dict[str, Any]:
    # This body does not run while mode="shadow".
    return {"refunded": True, "order_id": order_id, "amount_usd": amount_usd}


print(lookup_order("ord_1042"))
result: object = issue_refund("ord_1042", 48.00)
assert isinstance(result, ShadowResult)
print(result.diff_preview)
```

Shadow-mode output looks like this:

```text
{'order_id': 'ord_1042', 'status': 'delivered'}
{'action': 'issue_refund', 'arguments': {'order_id': 'ord_1042', 'amount_usd': 48.0}, 'effect': 'would mutate external state', 'applied': False}
```

## Architecture

```mermaid
flowchart LR
    Agent["AI agent"] --> Decorator["@harness.tool"]
    Client["MCP client"] --> Proxy["shadowbrake mcp-wrap"]

    subgraph Shadowbrake
        Decorator --> Kill{"Kill switch"}
        Proxy --> Kill
        Kill -->|off| Policy{"Policy engine"}
        Policy -->|allowed| Mode{"Mode"}
    end

    Kill -->|active| Blocked["Blocked"]
    Policy -->|violation| Blocked
    Mode -->|read| Tools["Tools / MCP server"]
    Mode -->|write in shadow| Shadow["ShadowResult<br/>no side effects"]
    Mode -->|write in enforce or live| Tools
    Tools --> Systems["Payments, CRM, email, databases"]

    Blocked -.-> Audit[("Hash-chained audit log")]
    Shadow -.-> Audit
    Mode -.-> Audit
```

## Modes

| Harness mode | Read tools | Write tools |
| --- | --- | --- |
| `shadow` | Execute normally | Intercepted before the function body. Returns a `ShadowResult`, or your `dry_run_return` value/callable. Real state is not changed. |
| `enforce` | Execute normally | Execute only if every policy passes and the kill switch is off. Otherwise raises `PolicyViolationError` or `KillSwitchActiveError`. |
| `live` | Execute normally | Same gate as `enforce`. Live is for production after burn-in. It does not bypass policies or the kill switch. |

Sync and async tools are both supported. Decorated tools keep their original signature for type checkers. Mark every side-effecting tool with `mode="write"`, because `@harness.tool()` defaults to `read`.

## Policies

`PolicyEngine` checks, in order:

- per-tool max calls per run
- identical-argument retry loops
- USD spend ceiling per run
- global daily USD spend ceiling (persisted ledger)
- argument allowlists and denylists
- PII and secret patterns (email, card-like numbers, SSN, API keys, bearer tokens, private keys)
- custom validator functions
- `on_write_attempt` approval hook for human-in-the-loop escalation

```python
from typing import Any

from shadowbrake import Harness, PolicyEngine, ToolPolicy


def approve(event: dict[str, Any]) -> bool:
    return bool(event["arguments"]["amount_usd"] <= 100)


policy = PolicyEngine(
    max_calls_per_tool=20,
    daily_spend_ceiling_usd=50.0,
    daily_ledger_path=".shadowbrake/daily.json",
    on_write_attempt=approve,
    tool_policies={
        "issue_refund": ToolPolicy(max_calls=3, allow_args={"currency": ["USD", "EUR"]}),
    },
)
harness = Harness(mode="enforce", policy=policy)
```

A blocked call raises `PolicyViolationError` and is written to the audit log as `policy_blocked`. Validators and the approval hook must be synchronous. If either raises, the call is blocked.

## Kill switch

Before every write, Shadowbrake checks:

- the state file (default `.shadowbrake/killswitch`, next to the audit log)
- the environment variable `SHADOWBRAKE_KILL=1`
- an in-process trip via `harness.kill(..., persist=False)`

If any is active, the write raises `KillSwitchActiveError`. Reads still run unless `block_reads_on_kill=True`.

```bash
shadowbrake kill --reason "duplicate refunds in checkout agent"
shadowbrake status
shadowbrake resume
```

## Audit trail

Every tool call is appended to a JSONL log. Each record stores the run id, tool, arguments, caller file/line/function, policy decision, outcome, and cost, plus `prev_hash` and a SHA-256 `hash` chained from the previous record. When a call is blocked for PII, the matching values are redacted before logging.

```bash
shadowbrake inspect .shadowbrake/audit.jsonl
shadowbrake report .shadowbrake/audit.jsonl
```

`report` verifies the hash chain and prints a shadow burn-in verdict: reads executed, writes intercepted, policy blocks, kill-switch blocks, tool errors, and estimated cost. Burn-in passes only when the chain is intact, the log contains shadow-mode events, no write executed while in shadow mode, and there are no policy blocks, kill-switch blocks, or tool errors.

## MCP stdio wrapper

Wrap any MCP server command. Write tools are intercepted in shadow mode. Classification uses an explicit list first, then name heuristics (`create_`, `delete_`, `update_`, `send_`, `refund_`, `drop_`, and similar). Unknown tools are treated as writes.

```bash
shadowbrake mcp-wrap --write-tools refund_order,send_email -- python my_mcp_server.py
```

The proxy speaks newline-delimited JSON-RPC and Content-Length framing. It forwards reads and protocol messages, and answers shadowed writes with a structured result that says the call was intercepted.

## CLI

```text
shadowbrake status [--audit PATH] [--json]
shadowbrake kill [--reason TEXT] [--json]
shadowbrake resume [--json]
shadowbrake inspect AUDIT [--json]
shadowbrake report AUDIT [--json]
shadowbrake mcp-wrap [--mode MODE] [--write-tools A,B] [--read-tools C,D] -- COMMAND ...
```

Exit codes: `0` success, `1` failed check or runtime error, `2` usage error or missing audit log.

## Demo

```bash
git clone https://github.com/braggsystems/shadowbrake.git
cd shadowbrake
pip install -e .
python examples/refund_agent_demo.py
```

The demo needs no API keys. It shows reads succeeding, a refund intercepted in shadow mode, a duplicate-refund retry loop blocked, a spend-cap block, a kill-switch trip, and hash-chain verification.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest --cov=shadowbrake
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE). Copyright (c) 2026 Bragg Systems.

---

Built by [Bragg Systems](https://braggsystems.com).

Pro and enterprise: team approval flows, hosted audit retention, and rollout support. Contact [hello@braggsystems.com](mailto:hello@braggsystems.com).

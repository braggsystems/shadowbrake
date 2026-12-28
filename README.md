# Shadowbrake

**Run AI agents in shadow mode. Intercept writes before they touch production. Stop a runaway agent with a kill switch.**

Shadowbrake is a zero-dependency Python harness for teams putting operational agents into production. Reads go through. Writes can be held back, checked against deterministic policies, logged in a tamper-evident audit trail, and killed globally.

```bash
pip install shadowbrake
```

## 30-second quickstart

```python
from shadowbrake import Harness, PolicyEngine, ShadowResult

harness = Harness(
    mode="shadow",  # "shadow" | "enforce" | "live"
    policy=PolicyEngine(
        max_identical_repeats=2,   # stop retry loops
        spend_ceiling_usd=1.00,    # hard cap per run
        block_pii=True,
    ),
)

@harness.tool(mode="read")
def lookup_order(order_id: str) -> dict:
    return {"order_id": order_id, "status": "delivered"}

@harness.tool(mode="write", cost_usd=0.20)
def issue_refund(order_id: str, amount_usd: float) -> dict:
    # This body does not run while mode="shadow".
    return {"refunded": True, "order_id": order_id, "amount_usd": amount_usd}

print(lookup_order("ord_1042"))
result = issue_refund("ord_1042", 48.00)
assert isinstance(result, ShadowResult)
print(result.diff_preview)
```

Shadow-mode output looks like this:

```text
{'order_id': 'ord_1042', 'status': 'delivered'}
{'action': 'issue_refund', 'arguments': {'order_id': 'ord_1042', 'amount_usd': 48.0}, 'effect': 'would mutate external state', 'applied': False}
```

## Modes

| Harness mode | Read tools | Write tools |
| --- | --- | --- |
| `shadow` | Execute normally | Intercepted before the function body. Returns a `ShadowResult`, or your `dry_run_return` value/callable. Real state is not changed. |
| `enforce` | Execute normally | Execute only if every policy passes and the kill switch is off. Otherwise raises `PolicyViolationError` or `KillSwitchActiveError`. |
| `live` | Execute normally | Same gate as `enforce`. Live is for production after burn-in. It does not bypass policies or the kill switch. |

Sync and async tools are both supported.

## Policies

`PolicyEngine` checks, in order:

- per-tool max calls per run
- identical-argument retry loops
- USD spend ceiling per run
- global daily USD spend ceiling (persisted ledger)
- argument allowlists and denylists
- custom validator functions
- PII and secret patterns (email, card-like numbers, SSN, API keys, bearer tokens, private keys)
- `on_write_attempt` approval hook for human-in-the-loop escalation

A blocked call raises `PolicyViolationError` and is written to the audit log as `policy_blocked`.

## Kill switch

Before every write, Shadowbrake checks:

- the state file (default `.shadowbrake/killswitch`)
- the environment variable `SHADOWBRAKE_KILL=1`
- an in-process trip via `harness.kill(...)`

If any is active, the write raises `KillSwitchActiveError`. Reads still run unless `block_reads_on_kill=True`.

```bash
shadowbrake kill --reason "duplicate refunds in checkout agent"
shadowbrake status
shadowbrake resume
```

## Audit trail

Every tool call is appended to a JSONL log. Each record stores the run id, tool, arguments, caller file/line/function, policy decision, outcome, and cost, plus `prev_hash` and a SHA-256 `hash` chained from the previous record.

```bash
shadowbrake inspect .shadowbrake/audit.jsonl
shadowbrake report .shadowbrake/audit.jsonl
```

`report` verifies the hash chain and prints a shadow burn-in verdict: reads executed, writes intercepted, policy blocks, kill-switch blocks, and estimated cost. Burn-in passes only when the chain is intact, the log contains shadow-mode events, no write executed while in shadow mode, and there are no policy or kill-switch blocks.

## MCP stdio wrapper

Wrap any MCP server command. Write tools are intercepted in shadow mode. Classification uses an explicit list first, then name heuristics (`create_`, `delete_`, `update_`, `send_`, `refund_`, `drop_`, and similar). Unknown tools are treated as writes.

```bash
shadowbrake mcp-wrap --write-tools refund_order,send_email -- python my_mcp_server.py
```

The proxy speaks newline-delimited JSON-RPC and Content-Length framing. It forwards reads and protocol messages, and answers shadowed writes with a structured result that says the call was intercepted.

## CLI

```text
shadowbrake status
shadowbrake kill --reason "..."
shadowbrake resume
shadowbrake inspect <audit.jsonl>
shadowbrake report <audit.jsonl>
shadowbrake mcp-wrap --write-tools ... -- <cmd>
```

## Demo

```bash
python examples/refund_agent_demo.py
```

The demo needs no API keys. It shows reads succeeding, a refund intercepted in shadow mode, a duplicate-refund retry loop blocked, a spend-cap block, a kill-switch trip, and hash-chain verification.

## Architecture

```text
agent tool call
    |
    v
@harness.tool(mode="read" | "write")
    |
    +--> kill switch (file, SHADOWBRAKE_KILL, programmatic)
    |
    +--> policy engine (caps, retries, spend, args, PII, approval)
    |
    +--> shadow? intercept write, return ShadowResult
    |    enforce/live? execute only if allowed
    |
    v
append-only JSONL audit log (SHA-256 hash chain)
```

MCP clients can sit in front of the same controls through `shadowbrake mcp-wrap`.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Runtime dependencies: none. Python 3.10+.

## License

MIT. Copyright (c) 2026 Bragg Systems.

---

Built by [Bragg Systems](https://braggsystems.com).

Pro and enterprise: team approval flows, hosted audit retention, and rollout support. Contact [hello@braggsystems.com](mailto:hello@braggsystems.com).

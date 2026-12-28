# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | Yes |
| < 0.3 | No |

Security fixes are released for the latest minor version.

## Reporting a vulnerability

Please do not open a public GitHub issue for security problems.

Email [hello@braggsystems.com](mailto:hello@braggsystems.com) with the subject `[SECURITY] Shadowbrake`. Include:

- the affected version or commit
- a description of the issue and its impact
- steps to reproduce or a proof of concept
- any suggested fix

## Response targets

| Stage | Target |
| --- | --- |
| Acknowledgement | Within 2 business days |
| Initial assessment | Within 5 business days |
| Fix or mitigation plan for confirmed high-severity issues | Within 14 days |

We will keep you informed while we work on a fix and credit you in the release notes unless you prefer to stay anonymous. Please give us a reasonable window to ship a fix before public disclosure.

## Scope and limitations

Shadowbrake is an in-process control for tool calls that are routed through it. Code that calls the underlying function directly bypasses the harness. The audit log is tamper-evident, not tamper-proof: anyone who can rewrite the whole file can recompute the chain, so ship logs to append-only storage if you need stronger guarantees.

### Storage and deployment

The default kill switch, daily spend ledger, and audit log are local files. They are coordinated between processes on a single host with `flock` and atomic writes, and they do not reach other hosts or containers. Multi-replica deployments should plug shared storage into the `KillSwitchBackend`, `SpendLedgerBackend`, and `AuditSink` protocols (for example Redis, Postgres, or OpenTelemetry). The durability and atomicity of a custom backend are the responsibility of that implementation. Errors from a backend fail closed. Records written to a custom audit sink are hash-chained per process.

### Defaults and rollout

- `@harness.tool()` defaults to `mode="write"`. Unknown or ambiguous MCP tool names, including `query_*` and `fetch_*`, are treated as writes.
- Roll out through `shadow` (writes intercepted), then `enforce` (writes need policy checks and `on_write_attempt` approval), then `live` (autonomous writes with every other control still on).
- `allow_args` blocks a call that omits an allowlisted key. `deny_args` inspects nested arguments.
- A dynamic `cost_usd` callable that fails or returns an invalid amount blocks the call.
- Use `harness.run()` to isolate per-run limits between concurrent requests.
- PII and secret detection is pattern-based. It reduces accidental exposure but cannot recognize every sensitive value.
- The MCP proxy supports stdio only.

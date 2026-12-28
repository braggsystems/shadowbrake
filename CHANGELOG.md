# Changelog

## 0.1.0 — 2026-12-28

Initial release.

- Shadow, enforce, and live modes for sync and async Python tools.
- Deterministic policies: per-tool call caps, identical-argument retry-loop detection, per-run and daily USD spend ceilings, argument allow/deny lists, custom validators, and PII/secret blocking.
- Human approval hook (`on_write_attempt`).
- Kill switch via state file, `SHADOWBRAKE_KILL=1`, or in-process trip.
- Append-only JSONL audit log with SHA-256 hash chaining and a shadow burn-in report.
- Stdio MCP proxy that classifies tools and intercepts writes in shadow mode.
- CLI: `status`, `kill`, `resume`, `inspect`, `report`, `mcp-wrap`.

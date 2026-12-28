# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-28

### Added

- `ConfigurationError` and `AuditLogError` exceptions.
- `--json` output for `shadowbrake kill` and `shadowbrake resume`, and a `--version` flag.
- Audit records with outcome `error` when a tool raises.
- Redaction of blocked PII and secrets in the audit log.

### Changed

- Spend is reserved atomically before a tool runs, so concurrent calls cannot exceed a ceiling.
- Retry-loop detection treats positional and keyword forms of the same call as identical.
- The approval hook runs only when every other policy has passed.
- A persisted kill-switch trip can be cleared by `shadowbrake resume` from another process.
- The MCP proxy answers malformed JSON-RPC with an error and keeps running.
- `shadowbrake status` exits with code 1 when the audit hash chain is invalid.

### Fixed

- Audit hashing now round-trips non-string keys and other non-JSON values.
- Audit appends are serialized across instances and processes.
- Kill-switch and daily-ledger files are written atomically.
- Burn-in reports no longer crash on corrupt logs.

## [0.1.0] - 2026-12-28

Initial release.

- Shadow, enforce, and live modes for sync and async Python tools.
- Deterministic policies: per-tool call caps, identical-argument retry-loop detection, per-run and daily USD spend ceilings, argument allow/deny lists, custom validators, and PII/secret blocking.
- Human approval hook (`on_write_attempt`).
- Kill switch via state file, `SHADOWBRAKE_KILL=1`, or in-process trip.
- Append-only JSONL audit log with SHA-256 hash chaining and a shadow burn-in report.
- Stdio MCP proxy that classifies tools and intercepts writes in shadow mode.
- CLI: `status`, `kill`, `resume`, `inspect`, `report`, `mcp-wrap`.

[Unreleased]: https://github.com/braggsystems/shadowbrake/commits/main
[0.1.1]: https://github.com/braggsystems/shadowbrake/commits/main
[0.1.0]: https://github.com/braggsystems/shadowbrake/commit/4b6e0ff

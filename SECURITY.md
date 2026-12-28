# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |
| < 0.2 | No |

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

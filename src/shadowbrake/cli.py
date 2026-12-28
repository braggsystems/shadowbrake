"""Command-line interface for Shadowbrake."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import AuditLog, burn_in_report, format_report, verify_chain
from .killswitch import DEFAULT_KILL_PATH, KillSwitch
from .mcp_proxy import run_mcp_proxy

DEFAULT_AUDIT = ".shadowbrake/audit.jsonl"


def _kill(path: str | None) -> KillSwitch:
    return KillSwitch(path or DEFAULT_KILL_PATH)


def cmd_status(args: argparse.Namespace) -> int:
    ks = _kill(args.kill_path)
    info = ks.status()
    audit_path = Path(args.audit)
    rows = AuditLog(audit_path).read()
    runs = []
    for row in rows:
        rid = row.get("run_id")
        if rid and rid not in runs:
            runs.append(rid)
    outcomes: dict[str, int] = {}
    for row in rows:
        outcome = str(row.get("outcome") or "unknown")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    integrity = verify_chain(audit_path) if audit_path.exists() else {"ok": None, "records": 0, "error": "no audit log"}
    payload = {
        "kill_switch": info,
        "audit_path": str(audit_path),
        "audit_records": len(rows),
        "recent_runs": runs[-5:],
        "outcomes": outcomes,
        "hash_chain_ok": integrity.get("ok"),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    state = "ACTIVE" if info["active"] else "off"
    print(f"Kill switch: {state}")
    if info["active"]:
        print(f"  source: {info.get('source')}")
        print(f"  reason: {info.get('reason')}")
    print(f"Kill switch file: {info['path']}")
    print(f"Audit log: {audit_path} ({len(rows)} records)")
    print(f"Recent runs: {', '.join(str(r) for r in runs[-5:]) or '-'}")
    if outcomes:
        print("Outcomes:")
        for key in sorted(outcomes):
            print(f"  {key}: {outcomes[key]}")
    chain = integrity.get("ok")
    print(f"Hash chain: {'VALID' if chain else ('n/a' if chain is None else 'INVALID')}")
    return 0


def cmd_kill(args: argparse.Namespace) -> int:
    ks = _kill(args.kill_path)
    ks.trip(args.reason)
    print(f"Kill switch tripped: {args.reason}")
    print(f"State file: {ks.path}")
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    ks = _kill(args.kill_path)
    ks.resume()
    print("Kill switch cleared.")
    if ks.is_active():
        info = ks.status()
        print(f"Still active via {info.get('source')}: {info.get('reason')}")
        return 1
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    path = Path(args.audit)
    if not path.exists():
        print(f"audit log not found: {path}", file=sys.stderr)
        return 2
    rows = AuditLog(path).read()
    interesting = [
        row
        for row in rows
        if row.get("outcome") in {"shadow_intercepted", "policy_blocked", "kill_blocked"}
    ]
    if args.json:
        print(json.dumps(interesting, indent=2))
        return 0
    if not interesting:
        print("No intercepted writes or policy/kill blocks.")
        return 0
    for row in interesting:
        print(
            f"#{row.get('seq')} run={row.get('run_id')} {row.get('outcome')} "
            f"tool={row.get('tool')} mode={row.get('harness_mode')}"
        )
        if row.get("arguments") is not None:
            print(f"  args: {json.dumps(row.get('arguments'), default=str)}")
        policy = row.get("policy") or {}
        if policy.get("reasons"):
            print(f"  policy: {'; '.join(policy['reasons'])}")
        if row.get("diff_preview"):
            print(f"  diff: {json.dumps(row.get('diff_preview'), default=str)}")
        if row.get("error"):
            print(f"  error: {row.get('error')}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    path = Path(args.audit)
    if not path.exists():
        print(f"audit log not found: {path}", file=sys.stderr)
        return 2
    report = burn_in_report(path)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))
    return 0 if report["integrity"].get("ok") else 1


def cmd_mcp_wrap(args: argparse.Namespace) -> int:
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("mcp-wrap requires a server command after --", file=sys.stderr)
        return 2
    write_tools = [t.strip() for t in (args.write_tools or "").split(",") if t.strip()]
    read_tools = [t.strip() for t in (args.read_tools or "").split(",") if t.strip()]
    return run_mcp_proxy(
        command,
        mode=args.mode,
        write_tools=write_tools,
        read_tools=read_tools,
        audit_path=args.audit,
        kill_switch=KillSwitch(args.kill_path or DEFAULT_KILL_PATH),
        block_reads_on_kill=args.block_reads_on_kill,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadowbrake",
        description="Shadow-mode, policy, and kill-switch harness for production AI agents.",
    )
    sub = parser.add_subparsers(dest="command_name", required=True)

    status = sub.add_parser("status", help="Show kill-switch state and audit stats")
    status.add_argument("--audit", default=DEFAULT_AUDIT)
    status.add_argument("--kill-path", default=None)
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    kill = sub.add_parser("kill", help="Trip the kill switch")
    kill.add_argument("--reason", default="manual")
    kill.add_argument("--kill-path", default=None)
    kill.set_defaults(func=cmd_kill)

    resume = sub.add_parser("resume", help="Clear the kill switch file")
    resume.add_argument("--kill-path", default=None)
    resume.set_defaults(func=cmd_resume)

    inspect = sub.add_parser("inspect", help="Pretty-print intercepted writes and blocks")
    inspect.add_argument("audit")
    inspect.add_argument("--json", action="store_true")
    inspect.set_defaults(func=cmd_inspect)

    report = sub.add_parser("report", help="Burn-in readiness report and hash-chain verification")
    report.add_argument("audit")
    report.add_argument("--json", action="store_true")
    report.set_defaults(func=cmd_report)

    wrap = sub.add_parser("mcp-wrap", help="Wrap an MCP stdio server and shadow write tools")
    wrap.add_argument("--write-tools", default="", help="Comma-separated tool names to treat as writes")
    wrap.add_argument("--read-tools", default="", help="Comma-separated tool names to treat as reads")
    wrap.add_argument("--mode", default="shadow", choices=["shadow", "enforce", "live"])
    wrap.add_argument("--audit", default=DEFAULT_AUDIT)
    wrap.add_argument("--kill-path", default=None)
    wrap.add_argument("--block-reads-on-kill", action="store_true")
    wrap.add_argument("command", nargs=argparse.REMAINDER)
    wrap.set_defaults(func=cmd_mcp_wrap)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())

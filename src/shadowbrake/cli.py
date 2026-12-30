"""Command-line interface for Shadowbrake.

Exit codes: 0 success, 1 a failed check or runtime error, 2 usage error or missing input.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .audit import burn_in_report, format_report, format_report_markdown, iter_records, verify_chain
from .errors import ShadowbrakeError
from .killswitch import KillSwitch
from .mcp_proxy import run_mcp_proxy
from .policy import Policy

__all__ = ["build_parser", "main"]

DEFAULT_AUDIT = ".shadowbrake/audit.jsonl"
KILL_PATH_HELP = (
    "kill-switch state file (default: $SHADOWBRAKE_KILL_PATH or ~/.shadowbrake/killswitch)"
)
EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2


def _kill(path: str | None) -> KillSwitch:
    return KillSwitch(path or None)


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def cmd_status(args: argparse.Namespace) -> int:
    info = _kill(args.kill_path).status()
    audit_path = Path(args.audit)
    integrity: dict[str, Any]
    if audit_path.exists():
        integrity = verify_chain(audit_path)
    else:
        integrity = {"ok": None, "records": 0, "error": "no audit log"}
    runs: dict[str, None] = {}
    outcomes: dict[str, int] = {}
    records = 0
    for row in iter_records(audit_path, skip_invalid=True):
        records += 1
        rid = row.get("run_id")
        if rid:
            runs.setdefault(str(rid))
        outcome = str(row.get("outcome") or "unknown")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    chain = integrity.get("ok")
    code = EXIT_FAILURE if chain is False else EXIT_OK
    if args.json:
        _emit_json(
            {
                "kill_switch": info,
                "audit_path": str(audit_path),
                "audit_records": records,
                "recent_runs": list(runs)[-5:],
                "outcomes": outcomes,
                "hash_chain_ok": chain,
            }
        )
        return code
    print(f"Kill switch: {'ACTIVE' if info['active'] else 'off'}")
    if info["active"]:
        print(f"  source: {info.get('source')}")
        print(f"  reason: {info.get('reason')}")
    print(f"Kill switch file: {info['path']}")
    print(f"Audit log: {audit_path} ({records} records)")
    print(f"Recent runs: {', '.join(list(runs)[-5:]) or '-'}")
    if outcomes:
        print("Outcomes:")
        for key in sorted(outcomes):
            print(f"  {key}: {outcomes[key]}")
    print(f"Hash chain: {'VALID' if chain else ('n/a' if chain is None else 'INVALID')}")
    return code


def cmd_kill(args: argparse.Namespace) -> int:
    ks = _kill(args.kill_path)
    ks.trip(args.reason)
    if args.json:
        _emit_json(ks.status())
    else:
        print(f"Kill switch tripped: {args.reason}")
        print(f"State file: {ks.path}")
    return EXIT_OK


def cmd_resume(args: argparse.Namespace) -> int:
    ks = _kill(args.kill_path)
    ks.resume()
    info = ks.status()
    code = EXIT_FAILURE if info["active"] else EXIT_OK
    if args.json:
        _emit_json(info)
        return code
    print("Kill switch cleared.")
    if info["active"]:
        print(f"Still active via {info.get('source')}: {info.get('reason')}")
    return code


def cmd_inspect(args: argparse.Namespace) -> int:
    path = Path(args.audit)
    if not path.exists():
        print(f"audit log not found: {path}", file=sys.stderr)
        return EXIT_USAGE
    # Validate up front so a corrupt line never leaves half-written output behind.
    for _ in iter_records(path):
        pass
    interesting = (
        row
        for row in iter_records(path)
        if row.get("outcome") in ("shadow_intercepted", "policy_blocked", "kill_blocked", "error")
    )
    if args.json:
        _stream_json_array(interesting)
        return EXIT_OK
    seen = False
    for row in interesting:
        seen = True
        print(
            f"#{row.get('seq')} run={row.get('run_id')} {row.get('outcome')} "
            f"tool={row.get('tool')} mode={row.get('harness_mode')}"
        )
        if row.get("arguments") is not None:
            print(f"  args: {json.dumps(row.get('arguments'), default=str)}")
        policy = row.get("policy")
        if isinstance(policy, dict) and policy.get("reasons"):
            print(f"  policy: {'; '.join(str(r) for r in policy['reasons'])}")
        if row.get("diff_preview"):
            print(f"  diff: {json.dumps(row.get('diff_preview'), default=str)}")
        if row.get("error"):
            print(f"  error: {row.get('error')}")
    if not seen:
        print("No intercepted writes or policy/kill blocks.")
    return EXIT_OK


def _stream_json_array(rows: Any) -> None:
    iterator = iter(rows)
    first = next(iterator, None)
    if first is None:
        print("[]")
        return
    out = sys.stdout
    out.write("[\n")
    row = first
    while row is not None:
        body = json.dumps(row, indent=2, sort_keys=True, default=str)
        out.write("  " + body.replace("\n", "\n  "))
        row = next(iterator, None)
        out.write(",\n" if row is not None else "\n]\n")


def cmd_report(args: argparse.Namespace) -> int:
    path = Path(args.audit)
    if not path.exists():
        print(f"audit log not found: {path}", file=sys.stderr)
        return EXIT_USAGE
    fmt = args.format or ("json" if args.json else "text")
    if args.json and fmt != "json":
        print(f"--json conflicts with --format {fmt}", file=sys.stderr)
        return EXIT_USAGE
    report = burn_in_report(path)
    if fmt == "json":
        _emit_json(report)
    elif fmt == "markdown":
        print(format_report_markdown(report))
    else:
        print(format_report(report))
    return EXIT_OK if report["integrity"].get("ok") else EXIT_FAILURE


def _split_names(value: str | None) -> list[str]:
    return [t.strip() for t in (value or "").split(",") if t.strip()]


def cmd_mcp_wrap(args: argparse.Namespace) -> int:
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("mcp-wrap requires a server command after --", file=sys.stderr)
        return EXIT_USAGE
    kill_path = args.kill_path
    policy: Policy | None = None
    if args.policy is not None:
        if not Path(args.policy).exists():
            print(f"policy file not found: {args.policy}", file=sys.stderr)
            return EXIT_USAGE
        policy = Policy.from_json_file(args.policy)
        if policy.daily_spend_ceiling_usd is not None and policy.daily_ledger_path is None:
            policy.daily_ledger_path = Path(args.audit).parent / "daily.json"
    return run_mcp_proxy(
        command,
        mode=args.mode,
        policy=policy,
        write_tools=_split_names(args.write_tools),
        read_tools=_split_names(args.read_tools),
        audit_path=args.audit,
        kill_switch=KillSwitch(kill_path),
        block_reads_on_kill=args.block_reads_on_kill,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadowbrake",
        description="Shadow-mode, policy, and kill-switch harness for production AI agents.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command_name", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--kill-path", default=None, help=KILL_PATH_HELP)
        p.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    status = sub.add_parser("status", help="Show kill-switch state and audit stats")
    status.add_argument("--audit", default=DEFAULT_AUDIT, help="audit log path")
    common(status)
    status.set_defaults(func=cmd_status)

    kill = sub.add_parser("kill", help="Trip the kill switch")
    kill.add_argument("--reason", default="manual", help="why the kill switch was tripped")
    common(kill)
    kill.set_defaults(func=cmd_kill)

    resume = sub.add_parser("resume", help="Clear the kill switch file")
    common(resume)
    resume.set_defaults(func=cmd_resume)

    inspect = sub.add_parser("inspect", help="Pretty-print intercepted writes and blocks")
    inspect.add_argument("audit", help="audit log path")
    inspect.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    inspect.set_defaults(func=cmd_inspect)

    report = sub.add_parser("report", help="Burn-in readiness report and hash-chain verification")
    report.add_argument("audit", help="audit log path")
    report.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default=None,
        help="output format (default: text)",
    )
    report.add_argument("--json", action="store_true", help="alias for --format json")
    report.set_defaults(func=cmd_report)

    wrap = sub.add_parser("mcp-wrap", help="Wrap an MCP stdio server and shadow write tools")
    wrap.add_argument(
        "--write-tools", default="", help="Comma-separated tool names to treat as writes"
    )
    wrap.add_argument(
        "--read-tools", default="", help="Comma-separated tool names to treat as reads"
    )
    wrap.add_argument(
        "--mode",
        default=None,
        choices=["shadow", "enforce", "live"],
        help="rollout mode (default: the policy file's mode, else shadow)",
    )
    wrap.add_argument("--policy", default=None, metavar="PATH", help="JSON policy file")
    wrap.add_argument("--audit", default=DEFAULT_AUDIT, help="audit log path")
    wrap.add_argument("--kill-path", default=None, help=KILL_PATH_HELP)
    wrap.add_argument("--block-reads-on-kill", action="store_true")
    wrap.add_argument("command", nargs=argparse.REMAINDER)
    wrap.set_defaults(func=cmd_mcp_wrap)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except (ShadowbrakeError, OSError) as exc:
        print(f"shadowbrake: error: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

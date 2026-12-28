"""Strict loader for JSON policy documents."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .errors import ConfigurationError
from .policy import ToolPolicy, _EngineT

_TOP = frozenset(
    {
        "version",
        "mode",
        "write_tools",
        "read_tools",
        "block_reads_on_kill",
        "redact_audit",
        "max_calls_per_tool",
        "max_identical_repeats",
        "spend_ceiling_usd",
        "daily_spend_ceiling_usd",
        "daily_ledger_path",
        "default_cost_usd",
        "block_pii",
        "blocked_patterns",
        "allow_args",
        "deny_args",
        "tools",
    }
)
_TOOL = frozenset(
    {
        "max_calls",
        "max_identical_repeats",
        "allow_args",
        "deny_args",
        "block_pii",
        "cost_usd",
        "shadow_result",
    }
)
_MAX_BYTES = 4 * 1024 * 1024


def _fail(where: str, message: str) -> ConfigurationError:
    return ConfigurationError(f"policy {where}: {message}")


def _object(value: Any, where: str, allowed: frozenset[str] | None = None) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _fail(where, "must be a JSON object")
    if allowed is not None:
        unknown = sorted(str(k) for k in value if k not in allowed)
        if unknown:
            raise _fail(where, f"unknown key(s): {', '.join(unknown)}")
    return value


def _bool(doc: Mapping[str, Any], key: str, where: str, default: bool | None) -> Any:
    value = doc.get(key, default)
    if value is not None and not isinstance(value, bool):
        raise _fail(f"{where}{key}", "must be a boolean")
    return value


def _count(doc: Mapping[str, Any], key: str, where: str) -> int | None:
    value = doc.get(key)
    if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
        raise _fail(f"{where}{key}", "must be an integer")
    return value


def _money(doc: Mapping[str, Any], key: str, where: str) -> float | None:
    value = doc.get(key)
    if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))):
        raise _fail(f"{where}{key}", "must be a number")
    return value


def _names(doc: Mapping[str, Any], key: str) -> list[str]:
    value = doc.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise _fail(key, "must be a list of non-empty strings")
    return [v.strip() for v in value]


def _argmap(doc: Mapping[str, Any], key: str, where: str) -> dict[str, list[Any]] | None:
    value = doc.get(key)
    if value is None:
        return None
    mapping = _object(value, f"{where}{key}")
    out: dict[str, list[Any]] = {}
    for name, options in mapping.items():
        if not isinstance(options, list):
            raise _fail(f"{where}{key}.{name}", "must be a list of values")
        out[str(name)] = list(options)
    return out


def _patterns(doc: Mapping[str, Any]) -> dict[str, str] | list[str] | None:
    value = doc.get("blocked_patterns")
    if value is None:
        return None
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    if isinstance(value, Mapping) and all(isinstance(v, str) for v in value.values()):
        return {str(k): v for k, v in value.items()}
    raise _fail("blocked_patterns", "must be a list of regexes or an object of name -> regex")


def build_policy(cls: type[_EngineT], data: Mapping[str, Any], base_dir: Path | None) -> _EngineT:
    doc = _object(data, "document", _TOP)
    version = doc.get("version", 1)
    if version != 1 or isinstance(version, bool):
        raise _fail("version", f"unsupported version {version!r}")
    mode = doc.get("mode")
    if mode is not None and mode not in ("shadow", "enforce", "live"):
        raise _fail("mode", "must be shadow, enforce, or live")

    ledger = doc.get("daily_ledger_path")
    ledger_path: Path | None = None
    if ledger is not None:
        if not isinstance(ledger, str) or not ledger:
            raise _fail("daily_ledger_path", "must be a non-empty string")
        ledger_path = Path(ledger)
        if base_dir is not None and not ledger_path.is_absolute():
            ledger_path = base_dir / ledger_path

    tools: dict[str, ToolPolicy] = {}
    for name, raw in _object(doc.get("tools", {}), "tools").items():
        where = f"tools.{name}."
        spec = _object(raw, f"tools.{name}", _TOOL)
        tools[str(name)] = ToolPolicy(
            max_calls=_count(spec, "max_calls", where),
            max_identical_repeats=_count(spec, "max_identical_repeats", where),
            allow_args=_argmap(spec, "allow_args", where),
            deny_args=_argmap(spec, "deny_args", where),
            block_pii=_bool(spec, "block_pii", where, None),
            cost_usd=_money(spec, "cost_usd", where),
            shadow_result=spec.get("shadow_result"),
        )

    engine = cls(
        max_calls_per_tool=_count(doc, "max_calls_per_tool", ""),
        max_identical_repeats=_count(doc, "max_identical_repeats", ""),
        spend_ceiling_usd=_money(doc, "spend_ceiling_usd", ""),
        daily_spend_ceiling_usd=_money(doc, "daily_spend_ceiling_usd", ""),
        daily_ledger_path=ledger_path,
        default_cost_usd=_money(doc, "default_cost_usd", "") or 0.0,
        block_pii=bool(_bool(doc, "block_pii", "", False)),
        blocked_patterns=_patterns(doc),
        allow_args=_argmap(doc, "allow_args", ""),
        deny_args=_argmap(doc, "deny_args", ""),
        tool_policies=tools,
    )
    engine.mode = mode
    engine.write_tools = _names(doc, "write_tools")
    engine.read_tools = _names(doc, "read_tools")
    engine.block_reads_on_kill = bool(_bool(doc, "block_reads_on_kill", "", False))
    redact_audit = _bool(doc, "redact_audit", "", True)
    engine.redact_audit = True if redact_audit is None else redact_audit
    return engine


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def load_policy(cls: type[_EngineT], path: Path) -> _EngineT:
    try:
        if path.stat().st_size > _MAX_BYTES:
            raise ConfigurationError(f"policy file {path} is too large")
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)
    except OSError as exc:
        raise ConfigurationError(f"cannot read policy file {path}: {exc.strerror or exc}") from exc
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, ConfigurationError):
            raise
        raise ConfigurationError(f"invalid JSON in policy file {path}: {exc}") from exc
    return build_policy(cls, data, path.resolve().parent)

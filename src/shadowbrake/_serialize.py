"""Deterministic conversion of arbitrary Python values into JSON-native data."""

from __future__ import annotations

import dataclasses
import datetime as dt
import enum
import json
import math
import numbers
import re
import uuid
from collections import deque
from collections.abc import Mapping
from decimal import Decimal
from pathlib import PurePath
from typing import Any

MAX_DEPTH = 64
_MAX_INT_BITS = 13_000  # comfortably below CPython's 4300-digit conversion limit
_ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")


def _sort_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _key(key: Any) -> str:
    if isinstance(key, enum.Enum):
        key = key.value
    if isinstance(key, str):
        return str.__str__(key)
    if isinstance(key, int) and not isinstance(key, bool) and key.bit_length() > _MAX_INT_BITS:
        return hex(key)
    try:
        return _ADDRESS.sub("", str(key))
    except Exception:
        return type(key).__qualname__


def _bytes(value: bytes) -> str:
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return "0x" + value.hex()
    return text


def _object(value: Any, depth: int, seen: set[int]) -> Any:
    cls: Any = type(value)
    if cls.__repr__ is object.__repr__:
        attrs: dict[str, Any] = {}
        state = getattr(value, "__dict__", None)
        if isinstance(state, dict):
            attrs.update({str(k): v for k, v in state.items()})
        for klass in cls.__mro__:
            slots = klass.__dict__.get("__slots__", ())
            for slot in (slots,) if isinstance(slots, str) else slots:
                if slot not in ("__dict__", "__weakref__") and hasattr(value, slot):
                    attrs[slot] = getattr(value, slot)
        name = f"{cls.__module__}.{cls.__qualname__}"
        if not attrs:
            return f"<{name}>"
        return {"__type__": name, **{k: _convert(v, depth + 1, seen) for k, v in attrs.items()}}
    try:
        return _ADDRESS.sub("", repr(value))
    except Exception:
        return f"<{cls.__module__}.{cls.__qualname__}>"


def _mapping(items: Any, depth: int, seen: set[int]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in items:
        key = _key(k)
        if key in out:
            base = f"{type(k).__name__}:{key}"
            key, n = base, 2
            while key in out:
                key, n = f"{base}#{n}", n + 1
        out[key] = _convert(v, depth + 1, seen)
    return out


def _convert(value: Any, depth: int, seen: set[int]) -> Any:
    if value is None or value is True or value is False:
        return value
    if isinstance(value, enum.Enum):
        return _convert(value.value, depth + 1, seen)
    if isinstance(value, str):
        return value if type(value) is str else str.__str__(value)
    if isinstance(value, int):
        return int(value) if value.bit_length() <= _MAX_INT_BITS else hex(value)
    if isinstance(value, float):
        return float(value) if math.isfinite(value) else repr(float(value))
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        return value.total_seconds()
    if isinstance(value, (Decimal, uuid.UUID, PurePath)):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _bytes(bytes(value))
    if isinstance(value, numbers.Integral):
        return _convert(int(value), depth, seen)
    if isinstance(value, numbers.Real):
        return _convert(float(value), depth, seen)

    if depth >= MAX_DEPTH:
        return "<max-depth>"
    ident = id(value)
    if ident in seen:
        return "<cycle>"
    seen.add(ident)
    try:
        if isinstance(value, Mapping):
            return _mapping(list(value.items()), depth, seen)
        if isinstance(value, tuple) and hasattr(value, "_asdict"):
            return _mapping(list(value._asdict().items()), depth, seen)
        if isinstance(value, (list, tuple, deque)):
            return [_convert(v, depth + 1, seen) for v in value]
        if isinstance(value, (set, frozenset)):
            return sorted((_convert(v, depth + 1, seen) for v in value), key=_sort_key)
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return _mapping(
                [(f.name, getattr(value, f.name, None)) for f in dataclasses.fields(value)],
                depth,
                seen,
            )
        return _object(value, depth, seen)
    except Exception:
        return f"<unserializable {type(value).__qualname__}>"
    finally:
        seen.discard(ident)


def json_safe(value: Any) -> Any:
    """Return a new, deterministic, JSON-native copy of value.

    Handles datetimes, Decimal, UUID, paths, bytes, sets, enums, dataclasses,
    named tuples, and arbitrary objects. Cycles and excessive nesting are
    replaced by markers. The input is never mutated.
    """
    return _convert(value, 0, set())

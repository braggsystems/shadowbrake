"""PII and secret detection and redaction."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from ._serialize import json_safe

__all__ = ["PII_PATTERNS", "SENSITIVE_KEYS", "find_pii", "is_sensitive_key", "redact"]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-+=/~]{12,}", re.I)),
    ("email", re.compile(r"[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,255}\.[A-Z]{2,24}", re.I)),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9_\-]{16,}")),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}")),
    ("webhook_secret", re.compile(r"\bwhsec_[A-Za-z0-9]{10,}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b\d(?:[ -]?\d){12,18}\b")),
]

SENSITIVE_KEYS = frozenset(
    {
        "apikey",
        "authorization",
        "auth",
        "bearer",
        "cardnumber",
        "cookie",
        "credential",
        "credentials",
        "cvc",
        "cvv",
        "passphrase",
        "passwd",
        "password",
        "privatekey",
        "pwd",
        "secret",
        "sessionid",
        "setcookie",
        "ssn",
        "token",
    }
)
_SENSITIVE_SUFFIXES = (
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "credentials",
    "cardnumber",
    "authorization",
)
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_INLINE_SECRET = re.compile(
    r"(?i)(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|"
    r"secret|token)[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED)([^\s\"',;&}]+)"
)


def is_sensitive_key(key: str) -> bool:
    """Return True when a field name conventionally holds a secret."""
    norm = _NON_ALNUM.sub("", key.lower())
    return norm in SENSITIVE_KEYS or norm.endswith(_SENSITIVE_SUFFIXES)


def _luhn(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _matches(label: str, pattern: re.Pattern[str], text: str) -> bool:
    if label == "credit_card":
        return any(_luhn(m.group(0)) for m in pattern.finditer(text))
    return pattern.search(text) is not None


def _redact_text(text: str) -> str:
    for label, pattern in PII_PATTERNS:
        marker = f"[REDACTED:{label}]"
        if label == "credit_card":
            text = pattern.sub(
                lambda m: "[REDACTED:credit_card]" if _luhn(m.group(0)) else m.group(0), text
            )
        else:
            text = pattern.sub(marker, text)
    return _INLINE_SECRET.sub(r"\1[REDACTED:secret]", text)


def _walk_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _walk_strings(v)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        yield str(value)


def iter_strings(value: Any) -> Iterator[str]:
    """Yield every string-like leaf (and key) of an arbitrary value."""
    return _walk_strings(json_safe(value))


def find_pii(value: Any) -> str | None:
    """Return the label of the first PII or secret pattern found in value."""
    blob = "\n".join(iter_strings(value))
    for label, pattern in PII_PATTERNS:
        if _matches(label, pattern, blob):
            return label
    return None


def _redact_safe(value: Any) -> Any:
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = _redact_text(k)
            if is_sensitive_key(k) and v is not None and not isinstance(v, bool):
                out[key] = "[REDACTED:secret]"
            else:
                out[key] = _redact_safe(v)
        return out
    if isinstance(value, list):
        return [_redact_safe(v) for v in value]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        text = str(value)
        masked = _redact_text(text)
        return value if masked == text else masked
    return value


def redact(value: Any) -> Any:
    """Return a JSON-native copy of value with PII and secrets masked.

    The caller's objects are never modified.
    """
    return _redact_safe(json_safe(value))

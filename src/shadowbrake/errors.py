"""Exceptions raised by Shadowbrake."""

from __future__ import annotations

__all__ = [
    "AuditLogError",
    "ConfigurationError",
    "KillSwitchActiveError",
    "PolicyViolationError",
    "ShadowbrakeError",
]


class ShadowbrakeError(Exception):
    """Base class for every error raised by Shadowbrake."""


class ConfigurationError(ShadowbrakeError, ValueError):
    """Raised when a harness, tool, or proxy is configured incorrectly."""


class AuditLogError(ShadowbrakeError):
    """Raised when the audit log cannot be read or safely appended to."""


class PolicyViolationError(ShadowbrakeError):
    """Raised when a deterministic policy blocks a tool call."""

    def __init__(
        self, message: str, *, tool: str | None = None, reasons: list[str] | None = None
    ) -> None:
        super().__init__(message)
        self.tool = tool
        self.reasons = list(reasons or [])


class KillSwitchActiveError(ShadowbrakeError):
    """Raised when the kill switch is tripped."""

    def __init__(
        self, message: str, *, reason: str | None = None, source: str | None = None
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.source = source

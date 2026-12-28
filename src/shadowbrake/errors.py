"""Exceptions raised by Shadowbrake."""

from __future__ import annotations


class ShadowbrakeError(Exception):
    """Base error for the harness."""


class PolicyViolationError(ShadowbrakeError):
    """Raised when a deterministic policy blocks a tool call."""

    def __init__(self, message: str, *, tool: str | None = None, reasons: list[str] | None = None):
        super().__init__(message)
        self.tool = tool
        self.reasons = reasons or []


class KillSwitchActiveError(ShadowbrakeError):
    """Raised when the kill switch is tripped."""

    def __init__(self, message: str, *, reason: str | None = None, source: str | None = None):
        super().__init__(message)
        self.reason = reason
        self.source = source

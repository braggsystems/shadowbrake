"""Shadowbrake: shadow-mode and kill-switch harness for production AI agents."""

from __future__ import annotations

from .audit import AuditLog, burn_in_report, verify_chain
from .errors import (
    AuditLogError,
    ConfigurationError,
    KillSwitchActiveError,
    PolicyViolationError,
    ShadowbrakeError,
)
from .harness import Harness, HarnessMode, ShadowResult, ToolKind
from .killswitch import KillSwitch
from .policy import Policy, PolicyDecision, PolicyEngine, ToolPolicy
from .redaction import redact

__version__ = "0.2.0"

__all__ = [
    "AuditLog",
    "AuditLogError",
    "ConfigurationError",
    "Harness",
    "HarnessMode",
    "KillSwitch",
    "KillSwitchActiveError",
    "Policy",
    "PolicyDecision",
    "PolicyEngine",
    "PolicyViolationError",
    "ShadowResult",
    "ShadowbrakeError",
    "ToolKind",
    "ToolPolicy",
    "__version__",
    "burn_in_report",
    "redact",
    "verify_chain",
]

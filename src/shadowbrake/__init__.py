"""Shadowbrake: shadow-mode and kill-switch harness for production AI agents."""

from .audit import AuditLog, burn_in_report, verify_chain
from .errors import KillSwitchActiveError, PolicyViolationError, ShadowbrakeError
from .harness import Harness, ShadowResult
from .killswitch import KillSwitch
from .policy import PolicyEngine, ToolPolicy

__all__ = [
    "AuditLog",
    "Harness",
    "KillSwitch",
    "KillSwitchActiveError",
    "PolicyEngine",
    "PolicyViolationError",
    "ShadowResult",
    "ShadowbrakeError",
    "ToolPolicy",
    "burn_in_report",
    "verify_chain",
]

__version__ = "0.1.0"

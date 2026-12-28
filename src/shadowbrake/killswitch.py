"""Global kill switch backed by a state file, an environment variable, and process memory."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .errors import KillSwitchActiveError

DEFAULT_KILL_PATH = ".shadowbrake/killswitch"
ENV_VAR = "SHADOWBRAKE_KILL"


def _truthy(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


class KillSwitch:
    """Trip and inspect the kill switch.

    Active when any of these is true:
    - the state file exists
    - SHADOWBRAKE_KILL is 1/true/yes/on
    - trip() was called on this instance (programmatic)
    """

    def __init__(self, path: str | os.PathLike[str] | None = None, env_var: str = ENV_VAR):
        self.path = Path(path) if path is not None else Path(DEFAULT_KILL_PATH)
        self.env_var = env_var
        self._programmatic = False
        self._programmatic_reason: str | None = None

    def trip(self, reason: str = "manual", *, persist: bool = True) -> None:
        self._programmatic = True
        self._programmatic_reason = reason
        if persist:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "active": True,
                "reason": reason,
                "tripped_at": datetime.now(timezone.utc).isoformat(),
            }
            self.path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def resume(self) -> None:
        self._programmatic = False
        self._programmatic_reason = None
        if self.path.exists():
            self.path.unlink()

    def status(self) -> dict:
        file_active = self.path.exists()
        env_active = _truthy(os.environ.get(self.env_var))
        reason = None
        tripped_at = None
        source = None
        if file_active:
            source = "file"
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    reason = data.get("reason")
                    tripped_at = data.get("tripped_at")
            except (OSError, json.JSONDecodeError):
                reason = "kill switch file present"
        if env_active:
            source = "env" if source is None else f"{source}+env"
            reason = reason or f"{self.env_var} is set"
        if self._programmatic:
            source = "programmatic" if source is None else f"{source}+programmatic"
            reason = reason or self._programmatic_reason
        active = file_active or env_active or self._programmatic
        return {
            "active": active,
            "source": source,
            "reason": reason,
            "tripped_at": tripped_at,
            "path": str(self.path),
            "env_var": self.env_var,
            "file_active": file_active,
            "env_active": env_active,
            "programmatic": self._programmatic,
        }

    def is_active(self) -> bool:
        return bool(self.status()["active"])

    def check(self) -> None:
        info = self.status()
        if info["active"]:
            reason = info.get("reason") or "kill switch active"
            raise KillSwitchActiveError(
                f"Kill switch is active ({info.get('source')}): {reason}",
                reason=reason,
                source=info.get("source"),
            )

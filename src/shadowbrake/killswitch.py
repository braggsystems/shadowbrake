"""Global kill switch backed by a state file, an environment variable, and process memory."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._io import atomic_write_text
from .errors import KillSwitchActiveError

__all__ = ["DEFAULT_KILL_PATH", "ENV_VAR", "KillSwitch"]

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
    - trip(persist=False) was called on this instance
    """

    def __init__(self, path: str | os.PathLike[str] | None = None, env_var: str = ENV_VAR) -> None:
        self.path = Path(path) if path is not None else Path(DEFAULT_KILL_PATH)
        self.env_var = env_var
        self._lock = threading.Lock()
        self._programmatic = False
        self._programmatic_reason: str | None = None

    def trip(self, reason: str = "manual", *, persist: bool = True) -> None:
        """Activate the kill switch.

        A persisted trip lives in the state file, so "shadowbrake resume" from
        another process can clear it. persist=False trips only this instance.
        """
        with self._lock:
            if persist:
                payload = {
                    "active": True,
                    "reason": reason,
                    "tripped_at": datetime.now(timezone.utc).isoformat(),
                }
                atomic_write_text(self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                self._programmatic = True
                self._programmatic_reason = reason

    def resume(self) -> None:
        """Clear the in-process trip and remove the state file."""
        with self._lock:
            self._programmatic = False
            self._programmatic_reason = None
            self.path.unlink(missing_ok=True)

    def _file_active(self) -> bool:
        try:
            os.lstat(self.path)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            # Fail closed when the state file cannot be inspected.
            return True
        return True

    def status(self) -> dict[str, Any]:
        """Return a snapshot of every kill-switch source."""
        with self._lock:
            programmatic = self._programmatic
            programmatic_reason = self._programmatic_reason
        file_active = self._file_active()
        env_active = _truthy(os.environ.get(self.env_var))
        reason: Any = None
        tripped_at: Any = None
        sources: list[str] = []
        if file_active:
            sources.append("file")
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                reason = "kill switch file present"
            else:
                if isinstance(data, dict):
                    reason = data.get("reason")
                    tripped_at = data.get("tripped_at")
                else:
                    reason = "kill switch file present"
        if env_active:
            sources.append("env")
            reason = reason or f"{self.env_var} is set"
        if programmatic:
            sources.append("programmatic")
            reason = reason or programmatic_reason
        return {
            "active": bool(sources),
            "source": "+".join(sources) or None,
            "reason": reason,
            "tripped_at": tripped_at,
            "path": str(self.path),
            "env_var": self.env_var,
            "file_active": file_active,
            "env_active": env_active,
            "programmatic": programmatic,
        }

    def is_active(self) -> bool:
        return bool(self.status()["active"])

    def check(self) -> None:
        """Raise KillSwitchActiveError if the switch is active."""
        info = self.status()
        if info["active"]:
            reason = info.get("reason") or "kill switch active"
            raise KillSwitchActiveError(
                f"Kill switch is active ({info.get('source')}): {reason}",
                reason=reason,
                source=info.get("source"),
            )

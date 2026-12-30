from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from shadowbrake import Harness, HarnessMode, PolicyEngine, ShadowResult


@dataclass(frozen=True)
class Paths:
    root: Path
    audit: Path
    kill: Path
    daily: Path

    def harness(
        self, mode: HarnessMode = "shadow", policy: PolicyEngine | None = None, **kwargs: Any
    ) -> Harness:
        return Harness(
            mode=mode,
            policy=policy if policy is not None else PolicyEngine(),
            audit_path=self.audit,
            kill_switch_path=self.kill,
            run_id="test-run",
            **kwargs,
        )


def shadow_of(value: object) -> ShadowResult:
    assert isinstance(value, ShadowResult)
    return value


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SHADOWBRAKE_KILL", raising=False)
    # Keep the default kill switch out of the real home directory.
    monkeypatch.setenv("SHADOWBRAKE_KILL_PATH", str(tmp_path / "default-killswitch"))


@pytest.fixture
def paths(tmp_path: Path) -> Paths:
    return Paths(
        root=tmp_path,
        audit=tmp_path / "audit.jsonl",
        kill=tmp_path / "killswitch",
        daily=tmp_path / "daily.json",
    )

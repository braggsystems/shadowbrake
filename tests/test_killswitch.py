from __future__ import annotations

import os
from pathlib import Path

import pytest

from shadowbrake import ConfigurationError, Harness, KillSwitch, KillSwitchActiveError
from shadowbrake._io import atomic_write_text
from shadowbrake.killswitch import DEFAULT_KILL_PATH, default_kill_path

from .conftest import Paths, shadow_of


def test_kill_switch_file(paths: Paths) -> None:
    h = paths.harness()
    ran: list[int] = []
    refund = h.tool(mode="write")(lambda: ran.append(1))
    lookup = h.tool(mode="read")(lambda: "ok")

    KillSwitch(paths.kill).trip("file trip")
    with pytest.raises(KillSwitchActiveError) as exc:
        refund()
    assert exc.value.reason == "file trip"
    assert exc.value.source == "file"
    assert lookup() == "ok"
    assert ran == []


@pytest.mark.parametrize("value", ["1", "true", "YES", " on "])
def test_kill_switch_env(paths: Paths, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    h = paths.harness()
    monkeypatch.setenv("SHADOWBRAKE_KILL", value)
    refund = h.tool(mode="write")(lambda: "x")
    with pytest.raises(KillSwitchActiveError) as exc:
        refund()
    assert exc.value.source == "env"


def test_env_falsy(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHADOWBRAKE_KILL", "0")
    ks = KillSwitch(paths.kill)
    assert not ks.is_active()
    ks.check()


def test_kill_switch_programmatic_and_resume(paths: Paths) -> None:
    h = paths.harness()
    refund = h.tool(mode="write")(lambda: "x")
    h.kill("stop", persist=False)
    assert not paths.kill.exists()
    with pytest.raises(KillSwitchActiveError, match="programmatic"):
        refund()
    h.resume()
    shadow_of(refund())
    outcomes = [r["outcome"] for r in h.audit.read()]
    assert outcomes == ["kill_tripped", "kill_blocked", "kill_resumed", "shadow_intercepted"]


def test_external_resume_clears_persisted_trip(paths: Paths) -> None:
    h = paths.harness()
    h.kill("halt")
    KillSwitch(paths.kill).resume()
    assert not h.kill_switch.is_active()


def test_block_reads_on_kill(paths: Paths) -> None:
    h = paths.harness(block_reads_on_kill=True)
    lookup = h.tool(mode="read")(lambda: "ok")
    h.kill("halt everything")
    with pytest.raises(KillSwitchActiveError):
        lookup()


def test_combined_sources(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    ks = KillSwitch(paths.kill)
    ks.trip("a")
    ks.trip("b", persist=False)
    monkeypatch.setenv("SHADOWBRAKE_KILL", "1")
    status = ks.status()
    assert status["source"] == "file+env+programmatic"
    assert status["tripped_at"]
    with pytest.raises(KillSwitchActiveError, match="file\\+env\\+programmatic"):
        ks.check()
    ks.resume()
    ks.resume()
    assert ks.status()["source"] == "env"


@pytest.mark.parametrize("content", [b"", b"garbage", b"\xff\xfe", b"[]"])
def test_unreadable_state_file_fails_closed(paths: Paths, content: bytes) -> None:
    paths.kill.write_bytes(content)
    status = KillSwitch(paths.kill).status()
    assert status["active"] is True
    assert status["reason"] == "kill switch file present"


def test_permission_error_fails_closed(paths: Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(path: object) -> os.stat_result:
        raise PermissionError("nope")

    ks = KillSwitch(paths.kill)
    with monkeypatch.context() as m:
        m.setattr(os, "lstat", deny)
        assert ks.is_active()


def test_default_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert KillSwitch().path == tmp_path / "default-killswitch"
    monkeypatch.delenv("SHADOWBRAKE_KILL_PATH")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    expected = tmp_path / "home" / ".shadowbrake" / "killswitch"
    assert KillSwitch().path == expected
    assert default_kill_path() == expected
    assert DEFAULT_KILL_PATH == "~/.shadowbrake/killswitch"


def test_default_path_ignores_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent_dir = tmp_path / "agent"
    ops_dir = tmp_path / "ops"
    agent_dir.mkdir()
    ops_dir.mkdir()
    monkeypatch.chdir(agent_dir)
    agent = Harness(mode="live", audit_path=agent_dir / "audit.jsonl")

    @agent.tool(mode="write")
    def send(x: int) -> int:
        return x

    assert send(1) == 1
    monkeypatch.chdir(ops_dir)
    KillSwitch().trip("ops")
    monkeypatch.chdir(agent_dir)
    with pytest.raises(KillSwitchActiveError):
        send(2)


def test_relative_path_is_fixed_at_construction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    ks = KillSwitch("state/killswitch")
    assert ks.path == tmp_path / "state" / "killswitch"
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.chdir(other)
    ks.trip("later")
    assert (tmp_path / "state" / "killswitch").exists()


def test_atomic_write_cleans_up_on_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "state"
    atomic_write_text(target, "one")

    def fail(src: object, dst: object) -> None:
        raise OSError("disk")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="disk"):
        atomic_write_text(target, "two")
    assert target.read_text() == "one"
    assert [p.name for p in tmp_path.iterdir()] == ["state"]


def test_default_path_without_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SHADOWBRAKE_KILL_PATH")

    def no_home(self: Path) -> Path:
        raise RuntimeError("no home")

    monkeypatch.setattr(Path, "expanduser", no_home)
    with pytest.raises(ConfigurationError, match="SHADOWBRAKE_KILL_PATH"):
        default_kill_path()

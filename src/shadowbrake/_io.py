"""Internal filesystem helpers."""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path

_locks: dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


def path_lock(path: Path) -> threading.RLock:
    """Return a process-wide lock shared by every user of path."""
    key = os.path.realpath(path)
    with _locks_guard:
        lock = _locks.get(key)
        if lock is None:
            lock = _locks[key] = threading.RLock()
        return lock


def atomic_write_text(path: Path, text: str) -> None:
    """Write text to path so readers never observe a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


_held = threading.local()


@contextlib.contextmanager
def sidecar_lock(path: Path) -> Iterator[None]:
    """Serialize read-modify-write cycles on path across threads and processes.

    The lock lives on a sibling file because path itself is replaced atomically.
    Re-entrant within the same thread.
    """
    key = os.path.realpath(path)
    held: set[str] = getattr(_held, "keys", None) or set()
    _held.keys = held
    with path_lock(path):
        if key in held:
            yield
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = path.with_name(f".{path.name}.lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            with file_lock(fd):
                held.add(key)
                try:
                    yield
                finally:
                    held.discard(key)
        finally:
            os.close(fd)


@contextlib.contextmanager
def file_lock(fd: int, *, shared: bool = False) -> Iterator[None]:
    """Hold an advisory lock on fd across processes."""
    if sys.platform == "win32":  # pragma: no cover
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)

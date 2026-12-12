"""Private, atomic JSON state for the optional Prompt Guard API client."""

import errno
import json
import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Dict


MAX_STATE_BYTES = 4 * 1024 * 1024


def api_cache_dir() -> Path:
    if os.environ.get("PG_API_CACHE_DIR"):
        return Path(os.environ["PG_API_CACHE_DIR"]).expanduser()
    base = os.environ.get("XDG_CACHE_HOME") or os.environ.get("LOCALAPPDATA")
    root = Path(base).expanduser() if base else Path.home() / ".cache"
    return root / "prompt-guard" / "api"


def read_state(path: Path) -> Dict[str, Any]:
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_STATE_BYTES + 1)
        if len(content) <= MAX_STATE_BYTES:
            value = json.loads(content)
            if isinstance(value, dict):
                return value
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def write_state(path: Path, state: Dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(state, stream, ensure_ascii=False, separators=(",", ":"))
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


class StateLocked(Exception):
    """Another process is updating this cache or activity state."""


@contextmanager
def lock_state(path: Path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(str(path) + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise StateLocked from error
            raise
        yield
    finally:
        os.close(descriptor)

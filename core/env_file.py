"""
Read and edit the project ``.env`` in place.

The installer used to be the only writer of ``.env``; the dashboard Settings
tab now edits the notification keys at runtime too. Both want the same thing:
change a handful of keys without disturbing the rest of the file — its
comments, blank lines, key order, and every unrelated key stay exactly as the
operator (or the installer) left them.

``read_env`` parses the file the same way ``mcp_server._app._load_dotenv``
does (strip surrounding quotes, skip comments and blanks). ``update_env``
applies a set/clear delta, writes atomically (temp file + ``os.replace`` in the
same directory), and chmods the result to ``0600`` because ``.env`` holds bot
tokens and webhook URLs — the same mode the install scripts give it.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from core.paths import REPO_ROOT

# The canonical project .env. Tests monkeypatch this module attribute to point
# at a temp file; the helpers read it at call time, never capture it as a default.
ENV_PATH: Path = REPO_ROOT / ".env"


def _env_path(path: str | os.PathLike | None = None) -> Path:
    return Path(path) if path else ENV_PATH


def read_env(path: str | os.PathLike | None = None) -> dict[str, str]:
    """Return the ``.env`` as a ``{key: value}`` dict (last occurrence wins).

    Surrounding single/double quotes are stripped; comment and blank lines are
    skipped. A missing file yields an empty dict — never raises for absence.
    """
    p = _env_path(path)
    out: dict[str, str] = {}
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        key, _, val = s.partition("=")
        key = key.strip()
        if key:
            out[key] = val.strip().strip('"').strip("'")
    return out


def _format_value(val: str) -> str:
    """Serialize a value for a ``KEY=value`` line, quoting only when needed.

    Tokens, webhook URLs and integers write bare (matching how the installer's
    ``_set_env`` writes them, so round-tripping is stable). A value that is
    empty or contains whitespace or ``#`` is double-quoted so the reader
    recovers it intact.
    """
    v = str(val)
    # A newline would let a single value inject extra KEY=value lines when the
    # file is read back (read_env splits on physical lines, inside quotes too),
    # so refuse it outright rather than try to quote around it.
    if "\n" in v or "\r" in v:
        raise ValueError("env value cannot contain a newline")
    # Quote (without backslash-escaping, which read_env would not undo) when the
    # value is empty or holds a char that the bare-line reader would mangle.
    if v == "" or any(c in v for c in ' \t#"'):
        return '"' + v + '"'
    return v


def update_env(
    set_map: dict[str, object] | None = None,
    clear_keys: list[str] | None = None,
    path: str | os.PathLike | None = None,
) -> None:
    """Apply a set/clear delta to ``.env``, preserving everything untouched.

    * ``set_map`` — keys to set/overwrite. An existing key is rewritten in
      place (its first occurrence keeps its position); a new key is appended.
    * ``clear_keys`` — keys to remove entirely (every occurrence).

    Comments, blank lines, and the order and formatting of all other keys are
    kept. The write is atomic and the file is left mode ``0600``. A key listed
    in both ``set_map`` and ``clear_keys`` is cleared (clear wins).
    """
    set_map = dict(set_map or {})
    clear = set(clear_keys or [])
    # Clear wins over set for the same key, so a caller never half-applies both.
    for k in clear:
        set_map.pop(k, None)

    p = _env_path(path)
    lines = p.read_text(encoding="utf-8").splitlines() if p.is_file() else []

    out: list[str] = []
    written: set[str] = set()
    for line in lines:
        s = line.strip()
        if "=" in s and not s.startswith("#"):
            key = s.partition("=")[0].strip()
            if key in clear:
                continue  # drop this line entirely
            if key in set_map:
                if key in written:
                    continue  # collapse a later duplicate of a key we already set
                out.append(f"{key}={_format_value(set_map[key])}")
                written.add(key)
                continue
        out.append(line)

    # Keys not already present in the file are appended in insertion order.
    for key, val in set_map.items():
        if key not in written:
            out.append(f"{key}={_format_value(val)}")
            written.add(key)

    _atomic_write(p, ("\n".join(out) + "\n") if out else "")


def _atomic_write(p: Path, content: str) -> None:
    """Write ``content`` to ``p`` atomically, leaving the file mode ``0600``."""
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".env.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

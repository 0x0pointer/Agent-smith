"""Write the engagement digest to Source while the scan runs, not only when it ends.

A scan that dies (crash, killed process, lost machine) never reaches ``complete()``, so a
digest written only there is lost with it. ``checkpoint()`` is called after every tool call
and every filed finding; it writes the same single digest note ``complete()`` writes (same
id, so Source upserts it) whenever the digest has changed.

Each write makes Source rebuild that vault's index, so writes are spaced: at most one per
``SMITH_SOURCE_CHECKPOINT_SECONDS`` (default 60; ``0`` = on every change; ``off`` = only the
terminal writes). A change that lands inside the interval is not dropped: a timer writes it
when the interval ends, so what Source holds is never more than one interval old.
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import os
import time
from typing import Any

from core import session as scan_session

INTERVAL_ENV = "SMITH_SOURCE_CHECKPOINT_SECONDS"
_DEFAULT_INTERVAL = 60.0
_OFF = {"off", "none", "false", "no"}

_tasks: set[asyncio.Task] = set()
_state: dict[str, Any] = {}


def _reset() -> None:
    """Forget everything (tests, and a new session)."""
    timer = _state.get("timer")
    if timer is not None:
        timer.cancel()
    _state.clear()
    _state.update({"session": None, "written": None, "last": None, "busy": False, "timer": None})


_reset()


def interval() -> float | None:
    """Seconds between writes; None when live checkpoints are switched off."""
    raw = (os.environ.get(INTERVAL_ENV) or "").strip().lower()
    if not raw:
        return _DEFAULT_INTERVAL
    if raw in _OFF:
        return None
    try:
        value = float(raw)
    except ValueError:
        return _DEFAULT_INTERVAL
    return value if math.isfinite(value) and value >= 0 else _DEFAULT_INTERVAL


def _digest(current: dict) -> tuple[list[dict], str]:
    from core import coverage as _coverage
    from core import findings as _findings
    from scripts.build_engagement_digest import project_notes

    notes = project_notes(
        current,
        _findings._load().get("findings", []),
        known_assets=current.get("known_assets"),
        coverage=_coverage.get_matrix(),
        kind="digest",
    )
    blob = "\x00".join(f"{n.get('id')}\x00{n.get('text')}" for n in notes)
    return notes, hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()


async def _write(notes: list[dict], destination: dict, session_id: Any, fingerprint: str) -> None:
    from core import source_client

    try:
        result = await source_client.ingest_best_effort(notes, destination)
        # Only a write Source accepted counts; a failed one is tried again next time.
        if result.get("ok") and _state["session"] == session_id:
            _state["written"] = fingerprint
    finally:
        _state["busy"] = False


def _arm_timer(loop: asyncio.AbstractEventLoop, delay: float) -> None:
    if _state["timer"] is not None:
        return

    def _fire() -> None:
        _state["timer"] = None
        checkpoint()

    _state["timer"] = loop.call_later(max(delay, 0.05), _fire)


def checkpoint(force: bool = False) -> bool:
    """Write the digest to Source if it changed and a write is due. Returns True when a
    write was started. ``force`` skips the interval (and the off switch): used when the
    scan is ending. Never raises, never blocks: the write runs as a background task."""
    try:
        return _checkpoint(force)
    except Exception:  # noqa: BLE001 - a checkpoint must never break a tool call
        return False


def _checkpoint(force: bool) -> bool:
    current = scan_session.get() or {}
    session_id = current.get("id")
    if not session_id:
        return False
    if not force and current.get("status") != "running":
        return False
    every = interval()
    if every is None and not force:
        return False

    from core import source_client
    destination = source_client.digest_destination(current)
    if not destination:
        return False

    if _state["session"] != session_id:
        _reset()
        _state["session"] = session_id

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if not force:
        if loop is None or _state["busy"]:
            return False
        # No write yet this session: nothing to space it from. (The clock's zero is
        # arbitrary, often boot time, so "never" must not be stored as 0.)
        last = _state["last"]
        wait = 0.0 if last is None else last + (every or 0.0) - time.monotonic()
        if wait > 0:
            _arm_timer(loop, wait)
            return False

    notes, fingerprint = _digest(current)
    if not notes or fingerprint == _state["written"]:
        return False

    _state["last"] = time.monotonic()
    if loop is None:
        asyncio.run(_write(notes, destination, session_id, fingerprint))
        return True
    _state["busy"] = True
    task = loop.create_task(_write(notes, destination, session_id, fingerprint))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return True

"""
Per-run progress heartbeat for the control-plane supervisor.
========================================================================
The control-plane supervisor must tell a WORKING run from a WEDGED one — and
the hard case is a run that is genuinely working but blocked for a long time
inside a SINGLE slow tool (the thorough spider runs katana + playwright + a ZAP
client-spider with 40-min per-subtool timeouts). While that one tool runs, every
PASSIVE signal is frozen: the worker log stops (the client is blocked awaiting
the tool result), ``tools_called`` does not grow, and no finding lands. A
coarse "no activity for N minutes" check kills the working spider.

So the tool server writes an EXPLICIT heartbeat at two points:

  * tool dispatch   -> ``{in_flight: True,  seq, ts, tool}``   (a tool started)
  * tool completion -> ``{in_flight: False, seq, ts, tool}``   (a tool finished)

``seq`` increases monotonically. The supervisor reads the file and classifies:

  in_flight and ``ts`` recent              -> a tool is running (WORKING, even if slow)
  in_flight and ``ts`` older than MAX_TOOL -> the tool itself is stuck (WEDGED)
  not in_flight and ``seq`` advanced        -> forward progress (WORKING)
  not in_flight and ``seq`` stale + alive   -> agent stopped calling tools (WEDGED)

Written only in multi-run mode (``SMITH_RUN_ID`` set) into the run's workdir
(``SMITH_WORKDIR``); the single-run watchdog has its own signals and must not be
perturbed. Fail-soft throughout — a heartbeat read/write error must never affect
a tool call or the supervisor loop.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from core import run_context as _run_context

_HEARTBEAT_FILENAME = "heartbeat.json"

# Monotonic per-process sequence. The tool server is one process per run, so a
# module-global counter is exactly "how many tool events this run has emitted".
_seq_lock = threading.Lock()
_seq = 0


def _heartbeat_path() -> Path | None:
    """The run's heartbeat file, or None when not in multi-run mode / no workdir."""
    if not _run_context.multi_run_mode():
        return None
    workdir = str(os.environ.get("SMITH_WORKDIR") or "").strip()
    if not workdir:
        return None
    try:
        return Path(workdir) / _HEARTBEAT_FILENAME
    except (OSError, ValueError):
        return None


def beat(event: str, tool: str = "") -> None:
    """Record a tool lifecycle event. ``event`` is ``"tool_start"`` or ``"tool_end"``.

    No-op outside multi-run mode. Never raises — a failure here must not break the
    tool call that is emitting it.
    """
    path = _heartbeat_path()
    if path is None:
        return
    global _seq
    try:
        with _seq_lock:
            _seq += 1
            seq = _seq
        payload = {
            "seq": seq,
            "ts": time.time(),
            "event": str(event or ""),
            "tool": str(tool or "")[:80],
            "in_flight": event == "tool_start",
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, path)          # atomic swap so the supervisor never reads a half-write
    except (OSError, ValueError, TypeError):
        pass


def read(workdir: str | os.PathLike[str] | None) -> dict | None:
    """Read a run's heartbeat document from its workdir, or None.

    Used by the supervisor (a different process). Fail-soft: a missing or
    malformed file reads as None, which the supervisor treats as "no heartbeat
    signal yet" rather than an error.
    """
    if not workdir:
        return None
    try:
        data = json.loads((Path(workdir) / _HEARTBEAT_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None

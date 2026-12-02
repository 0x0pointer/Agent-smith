"""
Per-run QA companion
=====================
A standalone process that runs the QA agent's deterministic checks against ONE
control-plane run's workdir, so the depth / stall / stuck HIR escalations
(``HIR_STUCK_ON_TARGET`` — HINT / SKIP / DEEPER / ABORT_TARGET) fire for
control-plane runs again.

Why this exists
---------------
``core.qa_agent.daemon`` reads process-global paths that ``core.paths`` freezes
from ``SMITH_WORKDIR`` at import, and its single in-dashboard instance watches
the dashboard process's root — which, in the multi-run control plane, holds no
running session. So for every control-plane run the QA checks silently no-op:
no ``qa_state.json``, no stall / stuck HIRs; only the worker's own *in-process*
scope prompts (``mcp_server.session_tools``) survive. That is why the operator
stopped seeing GO-DEEPER / SKIP prompts after the control-plane refactor.

The fix is one QA process per run. The orchestrator spawns this companion
alongside each worker with ``SMITH_WORKDIR`` pointed at the run. Because every
QA subsystem (``core.qa_agent`` paths, ``core.quick_log``, ``core.steering``,
``core.session``) resolves through ``SMITH_WORKDIR``, the UNCHANGED single-run
QA code now operates on exactly this run. It reproduces the proven single-run
concurrency model — worker process + a separate QA process sharing the
workdir's ``session.json`` — just scoped per run.

Lifecycle
---------
Polls every ``SMITH_QA_INTERVAL_S`` seconds (default 120). Self-terminates when
the run reaches a terminal status, or when its ``session.json`` disappears after
having been active (run deleted), so an orphan can't linger. The orchestrator
also stops it explicitly in ``_stop_run_tooling``. Fail-soft: a bad cycle logs
and continues; it never crashes the loop or the worker.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time

_log = logging.getLogger("qa_companion")

# A scan is OVER once any of these lands on disk. Superset of
# core.session.persistence._TERMINAL_STATUSES plus the control-plane terminal
# statuses (orchestrator writes "stopped"/"failed"); duplicated rather than
# imported so this leaf process stays import-light.
_TERMINAL_STATUSES = frozenset({
    "complete", "completed", "incomplete_with_unresolved_blockers",
    "limit_reached", "stopped", "failed", "error", "errored",
    "cancelled", "canceled",
})
# Statuses that keep the companion alive. intervention_required is ACTIVE — the
# operator may still resume — so the companion must NOT exit while paused.
_ACTIVE_STATUSES = frozenset({"starting", "running", "intervention_required"})

_DEFAULT_INTERVAL_S = 120
# If no active session ever appears within this window, a mis-spawned companion
# gives up instead of polling forever.
_STARTUP_GRACE_S = 300
# Consecutive missing-session reads (after the run was active) before we treat
# session.json as gone-for-good and exit — tolerates a transient read during a
# concurrent write.
_MISSING_EXIT_THRESHOLD = 3


def _session_status() -> str | None:
    """This run's status read straight from disk, or None if missing/unreadable.

    ``core.paths.SESSION_FILE`` is this run's session.json because the process
    was started with ``SMITH_WORKDIR`` set to the run's workdir.
    """
    from core import paths as _paths
    try:
        data = json.loads(_paths.SESSION_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None
    status = data.get("status") if isinstance(data, dict) else None
    return str(status) if status else None


def _is_terminal(status: str | None) -> bool:
    return status is not None and status in _TERMINAL_STATUSES


async def run(interval_s: int = _DEFAULT_INTERVAL_S) -> None:
    """Poll the QA checks for this run's workdir until the run ends."""
    from core.qa_agent import qa_daemon

    started = time.time()
    seen_active = False
    consecutive_missing = 0
    while True:
        status = _session_status()
        if status in _ACTIVE_STATUSES:
            seen_active = True
            consecutive_missing = 0
        if _is_terminal(status):
            _log.info("qa_companion: run reached terminal status %r — exiting", status)
            return
        if status is None and seen_active:
            consecutive_missing += 1
            if consecutive_missing >= _MISSING_EXIT_THRESHOLD:
                _log.info("qa_companion: session.json gone after active — exiting")
                return
        if not seen_active and (time.time() - started) > _STARTUP_GRACE_S:
            _log.info("qa_companion: no active session within %ds — exiting", _STARTUP_GRACE_S)
            return
        try:
            await qa_daemon._cycle()
        except Exception as exc:  # fail-soft: a bad cycle must not kill the loop
            _log.warning("qa_companion: cycle error: %s", exc)
        await asyncio.sleep(interval_s)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if not os.environ.get("SMITH_WORKDIR"):
        # Guardrail: without SMITH_WORKDIR, core.paths points at the repo root —
        # running there would watch the wrong (idle) session. Refuse.
        _log.error("qa_companion: SMITH_WORKDIR is not set — refusing to run against repo root")
        return 2
    interval = _DEFAULT_INTERVAL_S
    env_iv = os.environ.get("SMITH_QA_INTERVAL_S", "").strip()
    if env_iv.isdigit() and int(env_iv) > 0:
        interval = int(env_iv)
    try:
        asyncio.run(run(interval_s=interval))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

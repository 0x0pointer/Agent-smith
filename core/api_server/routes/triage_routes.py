"""Scan completion + triage lifecycle routes."""
from __future__ import annotations

import asyncio
import logging

from fastapi import Request
from fastapi.responses import JSONResponse

import core.api_server as _api
import core.api_server.routes as _routes  # for _wake_smith_if_idle (patch-transparent)

from ._common import router

from core.run_status import FINISHED

_log = logging.getLogger(__name__)
_ERR_DB_UNAVAILABLE = "database unavailable"
_TRIAGE_CANCELLED_REASON = "triage cancelled by operator"


def _load_run_session(run_id: str):
    """(doc, error) for a run via the run record. ``error`` is a JSONResponse when the DB is down or
    the run_id fails the workdir containment check."""
    from control_plane import run_record
    from core import db as _db

    if _db.get_repository() is None:
        return {}, JSONResponse({"ok": False, "error": _ERR_DB_UNAVAILABLE}, status_code=503)
    try:
        return run_record.load(run_id)[0], None
    except run_record.UnsafeRunPath:
        return {}, JSONResponse({"ok": False, "error": "run not found"}, status_code=404)


def _terminal_scan(sess: dict) -> bool:
    return sess.get("status") in FINISHED


def _triage_closing_note(terminal: bool) -> str:
    if terminal:
        return (
            "\n\nNOTE: This is a post-scan TRIAGE pass requested by the human "
            "operator on a STOPPED scan. After you have adjudicated ALL findings "
            "above, STOP — do NOT resume testing and do NOT call "
            "session(action='start'). The scan stays complete."
        )
    return (
        "\n\nNOTE: This is a standalone TRIAGE pass requested by the human "
        "operator. After you have adjudicated ALL findings above, DO NOT "
        "complete the scan — resume normal testing where you left off. The "
        "scan stays open."
    )


def _pending_triage_findings(findings_data: dict) -> list[dict]:
    # Operator-triggered triage reviews the WIDER scope (incl. medium), not just
    # the completion-gate's high/critical — the dashboard's "run triage" nudge
    # shows on medium findings, so the button must actually adjudicate them.
    try:
        from core.adjunction import TRIAGE_SEVERITIES, pending_findings

        return pending_findings(findings_data, severities=TRIAGE_SEVERITIES)
    except Exception:
        return []


def _enqueue_triage_directive(pending: list[dict], *, terminal: bool, run_id: str | None = None) -> None:
    from core.adjunction.directive import build_adjudication_directive
    from core.steering import RESUME_REQUIRED, steering_queue

    directive_body = build_adjudication_directive(pending) + _triage_closing_note(terminal)
    steering_queue.add_directive(
        code=RESUME_REQUIRED,
        message=directive_body,
        priority="high",
        skill=None,
        trigger="TRIAGE_ADJUDICATION",
        force=True,
        run_id=run_id,
    )
    try:
        from core.adjunction.log import log_directive

        log_directive(pending)
    except Exception:
        pass


def _cancel_triage_directives(run_id: str | None = None) -> int:
    from core.steering import steering_queue

    removed = steering_queue.cancel_by_trigger(
        "TRIAGE_ADJUDICATION", _TRIAGE_CANCELLED_REASON, run_id=run_id
    )
    return removed + steering_queue.cancel_by_trigger(
        "FORCE_COMPLETE_ADJUDICATION", _TRIAGE_CANCELLED_REASON, run_id=run_id
    )


def _run_scoped_triage(run_id: str) -> JSONResponse:
    """Blocking (it may start the run's agent): call it off the event loop."""
    from control_plane import orchestrator, run_record, worker
    from core import db as _db

    # The worker's terminal-scan gate reads triage_requested from its WORKDIR
    # session.json, so the flag must land there (plus the runs row + snapshot).
    sess, error = _load_run_session(run_id)
    if error is not None:
        return error
    pending = _pending_triage_findings(_db.load_snapshot("findings", run_id=run_id) or {"findings": []})
    if not pending:
        return JSONResponse({"ok": True, "status": "nothing_to_triage", "pending_adjudication": 0})
    if not sess.get("target"):
        return JSONResponse({"ok": False, "error": "no scan to triage"}, status_code=409)
    if run_record.is_ended(sess) and not _terminal_scan(sess):
        # No agent is there to run the pass and none may be started on it as it stands.
        return JSONResponse({"ok": False, "error": "this scan is stopped; resume it to triage its findings"},
                            status_code=409)
    run_record.set_triage(run_id, True)
    _enqueue_triage_directive(pending, terminal=_terminal_scan(sess), run_id=run_id)
    try:
        woken = orchestrator.wake_for_triage(run_id)
    except Exception as exc:
        # Without an agent the run would show "triaging" forever: undo the request and say why.
        _log.exception("triage: could not start an agent")
        _run_scoped_triage_cancel(run_id)
        reason = exc.public if isinstance(exc, worker.WorkerStartError) else \
            "the agent could not be started"
        return JSONResponse({"ok": False, "error": reason}, status_code=503)
    return JSONResponse({
        "ok": True,
        "status": "triaging",
        "pending_adjudication": len(pending),
        "smith_spawned": woken,
    })


async def _single_run_triage() -> JSONResponse:
    from core.findings import _load as _load_findings
    from core import session as scan_session

    scan_session.load_from_disk(force=True)
    pending = _pending_triage_findings(_load_findings())
    if not pending:
        return JSONResponse({"ok": True, "status": "nothing_to_triage", "pending_adjudication": 0})
    sess = scan_session.get() or {}
    if not sess.get("target"):
        return JSONResponse({"ok": False, "error": "no scan to triage"}, status_code=409)
    scan_session.set_triage_requested(True)
    _enqueue_triage_directive(pending, terminal=_terminal_scan(sess))
    smith_spawned = await _routes._wake_smith_if_idle()
    return JSONResponse({
        "ok": True,
        "status": "triaging",
        "pending_adjudication": len(pending),
        "smith_spawned": smith_spawned,
    })


def _run_scoped_triage_cancel(run_id: str) -> JSONResponse:
    from control_plane import run_record

    sess, error = _load_run_session(run_id)
    if error is not None:
        return error
    run_record.set_triage(run_id, False)
    removed = 0
    try:
        removed = _cancel_triage_directives(run_id)
    except Exception:
        _log.exception("api_triage_cancel: directive cleanup failed")
    return JSONResponse({"ok": True, "removed_directives": removed})


def _single_run_triage_cancel() -> JSONResponse:
    from core import session as scan_session

    scan_session.load_from_disk(force=True)
    scan_session.set_triage_requested(False)
    removed = 0
    try:
        removed = _cancel_triage_directives()
    except Exception:
        _log.exception("api_triage_cancel: directive cleanup failed")
    return JSONResponse({"ok": True, "removed_directives": removed})


async def _end_platform_run(run_id: str, *, complete: bool, notes: str = "") -> JSONResponse:
    """Complete or force-stop a scan the platform started.

    Such a scan has its own agent, tool server and files; the platform process's
    own session is a different (repo-root) scan. Ending the run goes through the
    orchestrator, which stops that agent and records how the run ended. Runs off
    the event loop: it waits for the agent to exit and stops the run's containers.
    """
    from control_plane import orchestrator

    try:
        if complete:
            result = await asyncio.to_thread(orchestrator.complete_run, run_id, notes)
        else:
            result = await asyncio.to_thread(orchestrator.stop_run, run_id)
    except KeyError:
        return JSONResponse({"ok": False, "error": "run not found"}, status_code=404)
    except RuntimeError:
        _log.exception("ending run failed")
        return JSONResponse({"ok": False, "error": _ERR_DB_UNAVAILABLE}, status_code=503)
    # The scan is over — automatically clean up tunnels (the old manual
    # "Cleanup Tunnels" button) so stale chisel tunnels don't linger.
    try:
        await _api._cleanup_tunnels()
    except Exception:
        _log.exception("auto tunnel cleanup failed")
    # Its agent is gone, so no triage pass can still be running.
    try:
        await asyncio.to_thread(_run_scoped_triage_cancel, run_id)
    except Exception:
        _log.exception("triage cleanup failed")
    body = {"ok": True, "status": str(result.get("status") or ""), "run_id": run_id}
    if result.get("cleanup_errors"):
        body["cleanup_incomplete"] = True
    return JSONResponse(body)


@router.post("/api/complete")
async def api_complete(request: Request) -> JSONResponse:
    """Human-triggered scan completion (the dashboard's Complete Scan button).

    The operator's unconditional finish. Smith can also finalize on its own: an unattended run
    whose three phases are saturated self-completes from session(action='complete'), while an
    operator-attended run (SMITH_OPERATOR_RESUME_ONLY) holds for this button / the sign-off.
    Body: {"notes": "optional completion notes"}

    Completion is unconditional — it does NOT run the adjudication pass. Triaging
    findings is a separate, operator-chosen step via POST /api/triage (the
    "Triage findings" button). This keeps the two decisions independent: review
    findings when you want, finish the scan when you want.

    Side-effect cleanup mirrors Clear All but narrower: scan-tied operational
    pointers (smith.pid, smith.client, quick_log heartbeat) are wiped so the
    dashboard immediately reflects "smith stopped" instead of waiting 5 min
    for the activity signal to age out. Deliverables (findings.json,
    coverage_matrix.json, session.json, artifacts/, pocs/, pentest.log) are
    intentionally preserved — they're the report you'll export from."""
    try:
        from core import session as scan_session
        body  = await request.json()
        notes = str(body.get("notes", "")).strip()
        run_id = getattr(request.state, "run_id", None) or None
        if run_id:
            return await _end_platform_run(run_id, complete=True, notes=notes)
        # Force-reload so we mutate against the freshest disk state, not a
        # cached _current snapshot.
        scan_session.load_from_disk(force=True)

        cfg    = scan_session.complete(notes)
        status = cfg.get("status", "complete")

        # Clean up operational pointers now that the scan is terminal.
        # The watchdog gates on `session.status == "running"`, so flipping
        # to "complete" first (above) means it won't fire a "smith stopped"
        # alert from these deletions.
        for path in (_api._SMITH_PID_FILE, _api._SMITH_CLIENT_FILE, _api._QUICK_LOG_FILE):
            _api._safe_unlink(path)

        # Scan complete → auto-clean tunnels (replaces the manual rail button).
        try:
            await _api._cleanup_tunnels()
        except Exception:
            _log.exception("auto tunnel cleanup failed")
        return JSONResponse({"ok": True, "status": status})
    except Exception:
        _log.exception("api_complete failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)


@router.post("/api/triage")
async def api_triage(request: Request) -> JSONResponse:
    """Operator-triggered adjudication (triage) pass — does NOT complete the scan.

    Injects the senior-review directive for every un-adjudicated in-scope
    finding and wakes Smith if it has gone idle. Smith records a verdict per
    finding, then resumes normal testing — the scan stays open. Completion is a
    separate decision (POST /api/complete).
    """
    try:
        run_id = getattr(request.state, "run_id", None) or None
        if run_id:
            return await asyncio.to_thread(_run_scoped_triage, run_id)
        return await _single_run_triage()
    except Exception:
        _log.exception("api_triage failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)


@router.post("/api/triage-cancel")
async def api_triage_cancel(request: Request) -> JSONResponse:
    """Clear an in-flight triage pass — operator escape hatch for the banner.

    Drops the triage_requested flag and removes any un-consumed
    TRIAGE_ADJUDICATION steering directives so the banner disappears and Smith
    won't pick up a stale review directive. Does NOT touch findings or verdicts
    already recorded.
    """
    try:
        run_id = getattr(request.state, "run_id", None) or None
        if run_id:
            return _run_scoped_triage_cancel(run_id)
        return _single_run_triage_cancel()
    except Exception:
        _log.exception("api_triage_cancel failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)


@router.post("/api/force-stop")
async def api_force_stop(request: Request) -> JSONResponse:
    """Hard stop — the "just stop it now" control.

    Unlike /api/complete (which finalizes the session but leaves a
    mid-adjudication Smith still running) and /api/triage-cancel (which only
    drops the triage flag), this flips the session terminal, cancels any triage
    pass, AND kills the running Smith process so it can neither keep working nor
    be respawned by the watchdog. Deliverables (findings, coverage, PoCs) are
    preserved — only the live process + operational pointers are torn down."""
    _reason = "force-stopped by operator"
    try:
        run_id = getattr(request.state, "run_id", None) or None
        if run_id:
            # A platform scan: stop ITS agent. The process scan below would look
            # for any agent process on the machine, not this run's.
            return await _end_platform_run(run_id, complete=False)
        from core import session as scan_session
        scan_session.load_from_disk(force=True)
        # Capture a live Smith PID BEFORE the kill + pointer-wipe below.
        pid = _api._live_pid_from_pid_file() or _api._live_pid_from_process_scan()
        # Force-stop is the operator override — it must finalize from ANY non-terminal
        # state. complete() only transitions from 'running', so a scan wedged in
        # intervention_required (an open HIR — exactly when you most need to kill it)
        # couldn't be stopped at all. Clear the HIR first so complete() flips it terminal.
        if (scan_session.get() or {}).get("status") == "intervention_required":
            scan_session.resolve_intervention("FORCE_STOP", _reason)
        # Terminal status first so the watchdog won't respawn after the kill.
        cfg = scan_session.complete(_reason)
        scan_session.set_triage_requested(False)
        removed = 0
        try:
            from core.steering import steering_queue
            removed = steering_queue.cancel_by_trigger("TRIAGE_ADJUDICATION", _reason)
            removed += steering_queue.cancel_by_trigger("FORCE_COMPLETE_ADJUDICATION", _reason)
        except Exception:
            _log.exception("api_force_stop: directive cleanup failed")
        killed = bool(pid) and _api._kill_hung_smith(pid)
        # _kill_hung_smith clears smith.pid/client on success; wipe the rest too.
        for path in (_api._SMITH_PID_FILE, _api._SMITH_CLIENT_FILE, _api._QUICK_LOG_FILE):
            _api._safe_unlink(path)
        # Scan force-stopped → auto-clean tunnels (replaces the manual rail button).
        try:
            await _api._cleanup_tunnels()
        except Exception:
            _log.exception("auto tunnel cleanup failed")
        return JSONResponse({
            "ok": True,
            "status": cfg.get("status", "complete"),
            "killed": killed,
            "pid": pid,
            "removed_directives": removed,
        })
    except Exception:
        _log.exception("api_force_stop failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)


async def _pause_platform_run(run_id: str) -> JSONResponse:
    """Pause a platform-started run: stop its agent + tooling but keep it RESUMABLE.

    The orchestrator lands the run in the ``stopped`` state (reason
    ``operator_pause``); the operator's Resume button (POST
    /api/runs/{run_id}/resume) revives it. Runs off the event loop like
    _end_platform_run — it waits for the agent to exit and stops the containers."""
    import asyncio

    from control_plane import orchestrator

    try:
        result = await asyncio.to_thread(orchestrator.pause_run, run_id)
    except KeyError:
        return JSONResponse({"ok": False, "error": "run not found"}, status_code=404)
    except RuntimeError:
        _log.exception("pausing run failed")
        return JSONResponse({"ok": False, "error": _ERR_DB_UNAVAILABLE}, status_code=503)
    # Paused mid-engagement → tear down stale chisel tunnels; the worker
    # re-establishes whatever it needs on resume.
    try:
        await _api._cleanup_tunnels()
    except Exception:
        _log.exception("auto tunnel cleanup failed")
    body = {"ok": True, "paused": True, "status": str(result.get("status") or "stopped"), "run_id": run_id}
    if result.get("cleanup_errors"):
        body["cleanup_incomplete"] = True
    return JSONResponse(body)


@router.post("/api/pause")
async def api_pause(request: Request) -> JSONResponse:
    """Pause the scan — a REVERSIBLE hold, the counterpart to Force stop.

    Stops Smith (and, for a platform run, its tooling/containers) right now but
    keeps the scan resumable and does NOT finalize it: the operator presses
    Resume to pick it straight back up later. Contrast:
      - /api/complete    — ends the scan (terminal).
      - /api/force-stop  — kills Smith AND flips the session terminal (ends it).
      - /api/pause       — kills Smith but leaves the scan open + resumable.

    Platform run (has a run token): the orchestrator stops the run's agent and
    marks it ``stopped`` (reason ``operator_pause``); Resume →
    /api/runs/{id}/resume revives it. Single scan: Smith is killed and the scan
    is marked idle (reason ``paused``) so the watchdog HOLDS instead of
    respawning; the session stays non-terminal, so Resume → /api/restart-smith
    continues it. Deliverables (findings, coverage, PoCs) are untouched."""
    try:
        run_id = getattr(request.state, "run_id", None) or None
        if run_id:
            # A platform scan: pause ITS agent. The process scan below would find
            # any Smith on the machine, not this run's.
            return await _pause_platform_run(run_id)
        from core import session as scan_session
        from core.api_server.smith import idle as smith_idle

        scan_session.load_from_disk(force=True)
        # Capture a live Smith PID before tearing down the pointers.
        pid = _api._live_pid_from_pid_file() or _api._live_pid_from_process_scan()
        killed = bool(pid) and _api._kill_hung_smith(pid)
        # Drop the live-process pointers so the dashboard reads "idle" at once;
        # the SESSION is left non-terminal on purpose, so the scan is resumable.
        for path in (_api._SMITH_PID_FILE, _api._SMITH_CLIENT_FILE):
            _api._safe_unlink(path)
        # Mark idle so the watchdog waits for the operator instead of respawning.
        smith_idle.mark_idle("paused")
        try:
            await _api._cleanup_tunnels()
        except Exception:
            _log.exception("auto tunnel cleanup failed")
        return JSONResponse({"ok": True, "paused": True, "status": "paused", "killed": killed, "pid": pid})
    except Exception:
        _log.exception("api_pause failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)

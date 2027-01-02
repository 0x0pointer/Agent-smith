"""Scan-state mutation routes: clear, tunnels, intervention, steering, phase advance."""
from __future__ import annotations

import asyncio
import logging
import re

from fastapi import Request
from fastapi.responses import JSONResponse

import core.api_server as _api

from ._common import router, _wake_smith_if_idle

_log = logging.getLogger(__name__)


# ── Operator phase-advance (human-gated A→B→C) ──────────────────────────────
# Phases never auto-advance; the operator drives them via the dashboard button
# (/api/phase/advance) or a typed steer ("advance to phase B", "next phase"),
# which we parse here so it fires deterministically server-side.
_PHASE_ADVANCE_RE = re.compile(
    r'\b(?:advance|proceed|move|switch|go|goto|jump|progress|start|begin|enter)\b'
    r'[\w\s]{0,20}?\b'
    r'(?:phase\s*(?P<letter>[abc])\b'
    r'|(?P<name>coverage|synthesis|sweep|exploit)\s+phase\b'
    r'|phase\s+(?P<name2>coverage|synthesis|sweep|exploit)\b)', re.I)
_NEXT_PHASE_RE = re.compile(r'\bnext\s+phase\b|\badvance\s+(?:the\s+)?phase\b', re.I)


def _parse_phase_steer(message: str):
    """Detect an operator phase-advance instruction in a free-form steer.
    Returns (True, target) where target is 'exploit'/'coverage'/'synthesis' or None (=next phase),
    or (False, None) for a normal steer. Conservative: needs an advance verb AND an explicit phase
    reference, and a bare 'coverage'/'exploit' must be qualified by the word 'phase' (so
    'go check the coverage tab' is NOT read as an advance)."""
    m = _PHASE_ADVANCE_RE.search(message or "")
    if m:
        letter = (m.group("letter") or "").lower()
        name = (m.group("name") or m.group("name2") or "").lower()
        tgt = ({"a": "exploit", "b": "coverage", "c": "synthesis"}.get(letter)
               or {"coverage": "coverage", "sweep": "coverage",
                   "synthesis": "synthesis", "exploit": "exploit"}.get(name))
        return (True, tgt)
    if _NEXT_PHASE_RE.search(message or ""):
        return (True, None)
    return (False, None)


# ── Scan-state mutation ─────────────────────────────────────────────────────

@router.delete("/api/clear")
async def api_clear() -> JSONResponse:
    """Wipe all scan state — findings, session, coverage, logs, quick_log, qa_state."""
    from core.findings import _save

    # findings.json
    _save({"meta": {"created": "", "target": ""}, "findings": [], "diagrams": []})

    # coverage_matrix.json — reset to empty (keep the file so /api/coverage returns valid JSON)
    try:
        from core.coverage import reset as _reset_coverage
        await _reset_coverage()
    except Exception:
        pass

    # ai_redteam.json — reset the AI Red Team tab's store
    try:
        from core import ai_redteam
        ai_redteam.reset()
    except Exception:
        pass

    # Resolve via core.paths (RUNTIME_ROOT), where the envelope writes them — not
    # _REPO_ROOT, which differs under SMITH_WORKDIR and would miss the real files.
    from core import paths as _paths
    _RECOVERY_SNAP = _paths.RECOVERY_SNAP_FILE
    _METRICS_FILE  = _api._METRICS_FILE
    # _COVERAGE_FILE is intentionally omitted — reset() above already wrote the empty state.
    # Deleting it would cause /api/coverage to return {} instead of an empty-but-valid matrix.
    # _SMITH_PID_FILE + _SMITH_CLIENT_FILE are scan-tied pointers — a stale
    # PID from the previous scan biases _detect_active_client() toward the old
    # client and clutters smith-status diagnostics for the next scan.
    for path in (_api._SESSION_FILE, _api._QUICK_LOG_FILE, _api._QA_STATE_FILE,
                 _api._COST_FILE, _api._STEERING_FILE, _RECOVERY_SNAP, _METRICS_FILE,
                 _api._SMITH_PID_FILE, _api._SMITH_CLIENT_FILE):
        _api._safe_unlink(path)

    # log files in logs/
    try:
        from core.logger import _LOG_DIR
        _api._clear_log_files(_LOG_DIR)
    except Exception:
        pass

    # pocs/ — clear .http files so PoC count doesn't bleed between sessions
    try:
        pocs_dir = _api._REPO_ROOT / "pocs"
        if pocs_dir.exists():
            for poc_file in pocs_dir.glob("*.http"):
                _api._safe_unlink(poc_file)
    except Exception:
        pass

    # artifacts/ — raw scanner output files
    _api._clear_dir_files(_api._REPO_ROOT / "artifacts")

    # threat-model/ — generated HTML/MD reports
    _api._clear_dir_files(_api._REPO_ROOT / "threat-model")

    # gh-issues.md — exported GitHub issue blocks
    _api._safe_unlink(_api._REPO_ROOT / "gh-issues.md")

    # wishlist_queue.json — agent→operator "Resource requests" are per-engagement state; "Clear
    # All" must wipe them so stale requests don't bleed into the next scan. (It lives at the repo
    # root, not under logs/, so the log-clear above misses it.)
    try:
        from core.wishlist import wishlist_queue as _wl
        _wl.clear()
    except Exception:
        pass

    await _api._cleanup_tunnels()
    return JSONResponse({"ok": True})


@router.delete("/api/tunnels")
async def api_cleanup_tunnels() -> JSONResponse:
    """Kill chisel tunnels in Kali. Remote clients disconnect automatically."""
    result = await _api._cleanup_tunnels()
    return JSONResponse({"ok": True, "message": result})


@router.get("/api/intervention")
async def api_intervention() -> JSONResponse:
    """Return current HIR state if the scan is paused, else {active: false}.

    Force-reloads from disk: the MCP process (separate from this dashboard
    uvicorn process) writes session.json on every tool call, so our cached
    _current would otherwise stay stuck on the snapshot taken at startup.
    """
    try:
        from core import session as scan_session
        scan_session.load_from_disk(force=True)
        iv = scan_session.get_intervention()
        if iv:
            return JSONResponse({"active": True, **iv})
    except Exception:
        pass
    return JSONResponse({"active": False})


@router.post("/api/intervention/respond")
async def api_intervention_respond(request: Request) -> JSONResponse:
    """Human responds to an HIR event from the dashboard.

    Body: {"choice": "ACCEPT_PARTIAL", "message": "optional free text"}
    Transitions scan back to running and injects a steering directive for Smith.
    """
    try:
        body   = await request.json()
        choice  = str(body.get("choice", "")).strip()
        message = str(body.get("message", "")).strip()
        if not choice and not message:
            return JSONResponse({"ok": False, "error": "choice or message required"}, status_code=400)
        from core import session as scan_session
        from core.steering import steering_queue, RESUME_REQUIRED
        # Force-reload before mutating — see api_intervention docstring for why.
        scan_session.load_from_disk(force=True)
        pending_code = str((scan_session.get_intervention() or {}).get("code") or "")
        scan_session.resolve_intervention(choice, message)
        human_instruction = f"Human resolved HIR — choice='{choice}'" + (f": {message}" if message else "")

        # Consume the operator's TERMINAL choices. resolve_intervention only RECORDS
        # the choice and returns the scan to 'running' — so without this, ACCEPT_PARTIAL
        # / ABORT just bounce the agent back into the same blockers and re-fire the HIR
        # (the write-only-resolution loop). Terminal choices must actually end the scan.
        # C3b: hir_choice also strips a trailing ':' (a colon-format option's choice).
        from core.session.completion import FINALIZE_SIGNOFF, hir_choice, operator_signoff
        choice_u = hir_choice(choice)
        if operator_signoff(pending_code, choice):
            # C3c: the operator SIGNED OFF a saturated, held run — a passed completion, not a
            # failed force-complete.
            scan_session.complete(
                notes=message or "operator sign-off — completed after all phases saturated",
                stop_reason=FINALIZE_SIGNOFF[1], quality_gate=FINALIZE_SIGNOFF[0])
            return JSONResponse({"ok": True, "completed": True, "instruction": human_instruction})
        if choice_u in ("ACCEPT_PARTIAL", "FORCE_COMPLETE", "COMPLETE", "ABORT"):
            aborted = choice_u == "ABORT"
            scan_session.complete(
                notes=(message or (
                    "operator ABORT — scan stopped with current findings"
                    if aborted else
                    "operator ACCEPT_PARTIAL — completed with documented coverage gaps")),
                stop_reason=("operator_abort" if aborted else "operator_accept_partial"),
                quality_gate="failed",  # honest: distinguishes a force-complete from a clean one
            )
            return JSONResponse({"ok": True, "completed": True, "instruction": human_instruction})

        # Non-terminal choices (CONTINUE / GUIDE / EXTEND / REDUCE_SCOPE / SKIP_CELLS):
        # resume and let the agent act on the operator's instruction on its next call.
        steering_queue.add_directive(
            code=RESUME_REQUIRED,
            message=(
                f"HUMAN RESPONSE: {human_instruction}. "
                "Act on this instruction now, then continue the scan."
            ),
            priority="high",
            skill=None,
            trigger="HIR_RESOLVED",
        )
        return JSONResponse({"ok": True, "resumed": True, "instruction": human_instruction})
    except Exception:
        _log.exception("api_intervention_respond failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)


@router.post("/api/steer")
async def api_steer(request: Request) -> JSONResponse:
    """Human sends a free-form steering instruction outside of an HIR event.

    Creates a high-priority steering directive so Smith sees it on the next tool call.
    Body: {"message": "..."}
    """
    try:
        body    = await request.json()
        message = str(body.get("message", "")).strip()
        if not message:
            return JSONResponse({"ok": False, "error": "message required"}, status_code=400)
        run_id = getattr(request.state, "run_id", None) or None
        # Operator phase-advance via typed steer ("advance to phase B", "next phase") — handle it
        # deterministically server-side (don't route it through the model) so the phase moves NOW.
        is_phase, target = _parse_phase_steer(message)
        if is_phase:
            if run_id:                     # control-plane run: advance ITS phase
                resp = _advance_run_phase(run_id, target)
                import json as _json
                body = _json.loads(bytes(resp.body))
                return JSONResponse({"phase_advanced": bool(body.get("ok")), **body},
                                    status_code=resp.status_code)
            from core import session as scan_session
            scan_session.load_from_disk(force=True)
            res = scan_session.advance_phase(target)
            return JSONResponse(
                {"phase_advanced": bool(res.get("ok")), **res},
                status_code=200 if res.get("ok") else 400)
        from core.steering import steering_queue, RESUME_REQUIRED
        steering_queue.add_directive(
            code=RESUME_REQUIRED,
            message=f"HUMAN INSTRUCTION: {message}",
            priority="high",
            skill=None,
            trigger="HUMAN_STEER",
            force=True,  # human instructions always go through — never deduped
            run_id=run_id,
        )
        # A queued instruction only reaches Smith on its next tool call. If Smith
        # is not running (the scan is idle), the instruction is what resumes it.
        resumed = False
        if run_id:
            try:
                from control_plane import orchestrator
                # Off the event loop: resuming an IDLE run spawns a worker and waits a
                # few seconds to confirm it stays up. Done inline that blocks the whole
                # dashboard, so "Instruct Smith" appears to hang on send (#steer-hang).
                res = await asyncio.to_thread(orchestrator.resume_run, run_id)
                resumed = bool(res.get("resumed"))
            except Exception:
                _log.exception("api_steer: could not resume run %s", run_id)
        else:
            resumed = await _wake_smith_if_idle()
        return JSONResponse({"ok": True, "resumed": resumed})
    except Exception:
        _log.exception("api_steer failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)


def _phase_session(request: Request) -> dict:
    """The session to read the phase from: the SELECTED control-plane run's DB
    snapshot when one is open, else the global on-disk session. Without this the
    phase control read the single-run session for a control-plane run, so
    ``running``/``next`` were wrong and the Advance button never appeared (#phase)."""
    run_id = getattr(getattr(request, "state", None), "run_id", None)
    if run_id:
        from core import db as _db
        return _db.load_snapshot("session", run_id=run_id) or {}
    from core import session as scan_session
    scan_session.load_from_disk(force=True)
    return scan_session.get() or {}


def _phase_readiness(request: Request, cur: dict):
    """What the scan's current phase still owes, assessed live and never written back. A
    control-plane run is judged on its own snapshots, profile and artifacts, not on this process's."""
    from core.session import readiness as _readiness
    run_id = getattr(getattr(request, "state", None), "run_id", None)
    if not run_id:
        return _readiness.assess()
    from control_plane import run_record
    from core import db as _db
    from core.graph import build_graph, candidate_chains
    from mcp_server.scan_engine.budget import get_profile
    findings = _db.load_snapshot("findings", run_id=run_id) or {}
    matrix = _db.load_snapshot("coverage", run_id=run_id) or {}
    artifacts = run_record.load(run_id)[1].parent / "artifacts"
    stored = {p.name for p in artifacts.iterdir()} if artifacts.is_dir() else set()
    graph = build_graph(session=cur, matrix={"endpoints": [], "matrix": [], **matrix}, findings=findings.get("findings") or [])
    return _readiness.assess(_readiness.Snapshot(
        sess=cur, findings_data=findings, matrix=matrix,
        enforce_deep=bool(get_profile(cur.get("model_profile", "full")).get("enforce_coverage", True)),
        bridges=candidate_chains(graph),
        artifact_exists=lambda aid: f"{aid}.txt" in stored))


def _phase_outlook(request: Request, cur: dict) -> tuple[str | None, list[dict], list[dict]]:
    """(the phase this scan could advance to, what it still owes, the gates with skills still owed).
    An autonomous run moves the phase itself, so only an OPERATOR-GATED one gets the live hint: its persisted ``phase_advice`` is
    refreshed by write paths it is steered away from. Fail-soft: the persisted hint, nothing owed."""
    stored = cur.get("phase_advice")
    if cur.get("status") != "running":
        return stored, [], []
    try:
        from core.session import gates as _gates
        from core.session import readiness as _readiness
        r = _phase_readiness(request, cur)
        owed = [{"kind": o.kind, "why": o.why, "count": o.count} for o in r.owed(r.phase)]
        gates = [{"id": gid, "required_skills": skills}
                 for gid, skills in _readiness.owed_skills_by_gate(r).items() if skills]
        return (r.next_phase if _gates._phases_operator_gated(cur) else stored), owed, gates
    except Exception:
        _log.debug("live phase readiness failed", exc_info=True)
        return stored, [], []


@router.get("/api/phase")
async def api_phase(request: Request) -> JSONResponse:
    """Current scan phase + advisory hint, for the dashboard's phase control."""
    try:
        from core.session import phases as _phases
        cur = _phase_session(request)
        phase = _phases.current_phase(cur)
        advice, owed, gates = _phase_outlook(request, cur)
        return JSONResponse({
            "phase": phase,
            "label": _phases.phase_label(phase),
            "advice": advice,                           # phase it COULD advance to (advisory only)
            "gates": gates,                             # skill-chain gates with the skills still missing
            "owed": owed,                               # what holds the phase, from phase readiness
            "next": _phases.forced_next(phase),         # the next forward phase (for the button)
            "phases": list(_phases.PHASES),
            "running": cur.get("status") == "running",
        })
    except Exception:
        _log.exception("api_phase failed")
        return JSONResponse({"phase": "exploit", "label": "", "advice": None, "next": "coverage",
                             "phases": ["exploit", "coverage", "synthesis"], "running": False})


_PHASE_ALIAS = {"a": "exploit", "b": "coverage", "c": "synthesis",
                "exploit": "exploit", "coverage": "coverage", "synthesis": "synthesis"}


def _advance_run_phase(run_id: str, target) -> JSONResponse:
    """Advance a control-plane RUN's phase forward. The worker owns its session, so
    we write the phase into its workdir session.json (the worker reconciles it on its
    next tool call, exactly like single-run), mirror it into the DB snapshot for the
    dashboard and the runs row, and queue a steering directive so the agent actually
    transitions. The state change is ``readiness.apply_transition`` — the same one the
    in-process ``gates._apply_phase_transition`` applies — so the stale advisory
    ``phase_advice`` is cleared here too, and a ``PHASE_ADVANCE … (operator)`` note is
    appended to the run's own pentest.log."""
    from control_plane import run_record
    from core.session import phases as _phases
    from core.steering import steering_queue, RESUME_REQUIRED

    try:                                   # workdir session.json (worker's truth), snapshot fallback
        doc, _ = run_record.load(run_id)
    except run_record.UnsafeRunPath:
        return JSONResponse({"ok": False, "error": "run not found"}, status_code=404)
    cur = _phases.current_phase(doc)
    tgt = _PHASE_ALIAS.get(str(target or "").strip().lower()) if target else _phases.forced_next(cur)
    if not tgt or tgt not in _phases.PHASES:
        return JSONResponse({"ok": False, "error": "unknown phase"}, status_code=400)
    if _phases.PHASES.index(tgt) <= _phases.PHASES.index(cur):
        return JSONResponse({"ok": False, "error": "phase only moves forward"}, status_code=400)
    label = _phases.phase_label(tgt)
    run_record.advance_phase(run_id, tgt)  # all three stores, and a note in the run's own log
    steering_queue.add_directive(          # reliable cross-process transition signal
        code=RESUME_REQUIRED,
        message=f"OPERATOR advanced the scan to Phase {tgt} ({label}). Wrap up the current "
                f"phase and begin {label} now.",
        priority="high", skill=None, trigger="PHASE_ADVANCE", force=True, run_id=run_id)
    # Return the {ok, from, to} contract the dashboard renders (same shape as the single-run
    # gates.advance_phase), plus phase/label for any other consumer. Without from/to the UI
    # printed "Advanced undefined → undefined" on a successful control-plane advance, so the
    # operator believed the gate was wedged when it had actually moved.
    return JSONResponse({"ok": True, "from": cur, "to": tgt, "phase": tgt, "label": label})


@router.post("/api/phase/advance")
async def api_phase_advance(request: Request) -> JSONResponse:
    """Operator advances the scan phase FORWARD (dashboard button), IGNORING saturation — the
    human can move on EARLY at any time. Phases also auto-advance on genuine saturation
    (``readiness.advance``) unless the run is operator-gated (per-scan wizard flag or
    ``SMITH_OPERATOR_GATED_PHASES``), in which case this button is the only way forward.
    Body (optional): {"target": "coverage"|"synthesis"|"b"|"c"}; omit target = next phase
    forward."""
    try:
        try:
            body = await request.json()
        except Exception:
            body = {}
        target = body.get("target") if isinstance(body, dict) else None
        run_id = getattr(getattr(request, "state", None), "run_id", None)
        if run_id:
            return _advance_run_phase(run_id, target)
        from core import session as scan_session
        # Force-reload before mutating — the MCP process owns session.json; the dashboard's cached
        # _current would otherwise be stale (same pattern as api_intervention_respond). The MCP
        # picks up our write via _reconcile_if_external_write on its next tool call.
        scan_session.load_from_disk(force=True)
        res = scan_session.advance_phase(target)
        return JSONResponse(res, status_code=200 if res.get("ok") else 400)
    except Exception:
        _log.exception("api_phase_advance failed")
        return JSONResponse({"ok": False, "error": _api._ERR_REQUEST_FAILED}, status_code=500)

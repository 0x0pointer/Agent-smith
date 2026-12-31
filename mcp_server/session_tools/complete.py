"""session(action='complete') — the entry point: ``_do_complete(notes) = render(run(notes))``.

The decision is ``core.session.completion`` (pure), its effects are ``completion_run`` (the one
sequencer) and its words are ``completion_render``. What remains here: the pre-complete
cross-cutting autoclose (called by the async dispatcher), the Source digest hook (a patch point),
and thin compatibility wrappers over the new modules, kept until the test migration / cleanup
(S6 / S12) removes their last users.
"""
from core import logger as log

import mcp_server.session_tools as _st


async def _autoclose_crosscutting_best_effort() -> None:
    """Propagate app-wide cross-cutting verdicts to their cells before completion.

    The matrix fans cors/csrf/security_headers across every endpoint, but their
    verdict is app-wide — the model files the finding ("Wildcard CORS on all
    endpoints") yet rarely marks the 50+ per-endpoint cells, so the coverage gate
    sees an empty matrix and the scan wedges (the overnight no-progress loop).
    Running the honest propagator here (links the finding, cites a real response,
    marks GET-endpoint CSRF N/A) means a completion attempt automatically reflects
    the work already done. Best-effort + idempotent — only touches pending
    cross-cutting cells and never blocks completion.
    """
    try:
        from core import coverage as _cov
        from mcp_server.report_tools import _do_coverage_auto_crosscutting
        res = await _do_coverage_auto_crosscutting({"type": "auto_crosscutting"}, _cov)
        log.note(f"auto_crosscutting (pre-complete): {str(res)[:200]}")
    except Exception:
        log.note("auto_crosscutting (pre-complete) failed — non-fatal")


def _do_complete(notes: str | None = None) -> str:
    """session(action='complete'): decide, apply, render. ``notes`` (the documented complete
    option) are recorded by lifecycle.complete when the call finalizes (C15)."""
    from . import completion_render, completion_run
    return completion_render.render_text(completion_run.run(notes))


def _schedule_digest_writeback_best_effort() -> None:
    """Progress digest to Source on a clean complete(): written now, whatever the interval."""
    try:
        from core import source_checkpoint
        source_checkpoint.checkpoint(force=True)
    except Exception:
        pass


# ── compatibility wrappers (no longer on the complete() path; removed at S6 / S12) ──────────

def _operator_signed_off_complete(current: dict) -> bool:
    """See core.session.completion.signed_off_complete."""
    from core.session.completion import signed_off_complete
    return signed_off_complete(current)


def _completion_held_for_operator(current: dict) -> str | None:
    """The operator sign-off hold for an already-saturated scan: an operator-attended run
    (SMITH_OPERATOR_RESUME_ONLY=1, non-benchmark) that has not signed off raises ONE
    HIR_COMPLETION_SIGNOFF and returns the HELD text; None when the run should self-complete.
    The decision is ``completion._finish``'s; this wrapper reuses its pieces."""
    from core.session.completion import signoff_hir, signed_off_complete
    from .completion_render import HELD_TEXT
    from .completion_run import raise_hir
    from .hir import _operator_resume_only
    if not _operator_resume_only(current) or signed_off_complete(current):
        return None
    if not _st.scan_session.intervention_pending(current):
        raise_hir(signoff_hir())
    return HELD_TEXT


def _autonomous_finalize(reason: str) -> str:
    """Finalize an already-saturated scan (or hold it for the attending operator)."""
    from .completion_render import FINALIZE_NOOP_TEXT, FINALIZED_TEXT
    from .completion_run import _write_counters, doc_counters, finalize_now
    held = _completion_held_for_operator(_st.scan_session.get() or {})
    if held is not None:
        return held
    before = doc_counters()
    _write_counters(before.replace(attempts=0, passes=0, last_blocker_count=None))
    if not finalize_now("passed", reason):      # C2b: not recorded — restore, do not claim it
        _write_counters(before)
        return FINALIZE_NOOP_TEXT
    return FINALIZED_TEXT


def _thorough_keep_working_response(current: dict, r=None) -> str:
    """The keep-working directive for the live phase (render only — never advances, never
    finalizes). ``r`` is the Readiness to render (assessed live when omitted)."""
    from core import session as _sess
    from core.session import phases as _phases
    from .completion_render import keep_working_text
    from .recovery_build import _live_readiness
    now = _sess.get() or current
    pending = 0
    try:
        from core.coverage import get_matrix
        pending = sum(1 for c in get_matrix().get("matrix", []) if c.get("status") == "pending")
    except Exception:
        pass
    return keep_working_text(_live_readiness(r), _phases.current_phase(now), pending)

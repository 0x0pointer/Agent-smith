"""session(action='complete') — the entry point: ``_do_complete(notes) = render(run(notes))``.

The decision is ``core.session.completion`` (pure), its effects are ``completion_run`` (the one
sequencer) and its words are ``completion_render``. What remains here: the pre-complete
cross-cutting autoclose (called by the async dispatcher) and the Source digest hook (a patch
point). See docs/architecture.md, "Completion verdict".
"""
from core import logger as log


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

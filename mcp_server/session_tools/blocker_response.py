"""Blocked-completion response builder + pending-steering surfacing."""
from core import logger as log
from core import session as scan_session

import mcp_server.session_tools as _st


def _pending_steer_block() -> str:
    """Return a formatted block of pending steering directives, or ''.

    session() responses bypass the envelope wrapper, which is where
    steering directives are normally injected. When Smith is stuck in a
    complete()→HIR→resume loop, it never makes an envelope-wrapped tool
    call, so HUMAN_STEER messages from the dashboard pile up in
    steering_queue.json with status='pending' and are never seen.
    This helper surfaces them inline so the blocked path delivers them
    too. mark_injected is called so the envelope's nag mode picks up
    from here on the next non-session tool call. The wording lives in
    completion_render.steer_block.
    """
    try:
        from core.steering import steering_queue
        from .completion_render import blocked_steer_order, steer_block, steering_tuples
        steering = blocked_steer_order(steering_tuples(steering_queue.get_active()))
        if not steering:
            return ""
        for sid, *_rest in steering:
            steering_queue.mark_injected(sid)
        return steer_block(steering)
    except Exception:
        # Steering failures must never break tool dispatch.
        return ""


# Priority for surfacing ONE blocker at a time under condensed (small/medium)
# profiles — lower number = fix first. Concrete data prerequisites and required
# verdicts come before the "re-run deeper" iteration brief.
#
# Phase / deep-pivot / surface-cover blockers sit right after QA/GATE:
#  - DEEP-PIVOT (1): a hard wall on every profile and phase, discharged only by
#    reaching (or one-probe dead-ending) the discovered internal hosts — nothing
#    else the agent fixes moves it, so surface it before data-hygiene blockers.
#  - PHASE A NOT COMPLETE (1): the depth pass must finish (terminal or dismissed
#    lead) before breadth work counts; it auto-advances, so it is the next action.
#  - PHASE B NOT COMPLETE (2) / COVER UNCOVERED SURFACE (2): both are "drain the
#    remaining coverage" — the same tier as EMPTY/LOW COVERAGE.
# Without these entries they defaulted to 5 and tied with NO POC FILES.
# Generated from core.session.completion.BLOCKER_SPEC (the ONE tag + priority table) in the
# legacy order, so the tuple is identical to the pre-refactor literal (pinned by
# tests/test_completion_types.py). Tags without an entry keep the default 5.
from core.session.completion import legacy_priority_table as _legacy_priority_table  # noqa: E402

_BLOCKER_PRIORITY = _legacy_priority_table()


def _blocker_priority(b: str) -> int:
    # Match the blocker's LEADING family tag only: several blockers embed finding titles /
    # leads (attacker-controlled target content), so a substring match anywhere would let a
    # title containing e.g. 'DEEP-PIVOT' or 'GATE [' reorder the condensed blocker view.
    # Leading decoration (whitespace, '⛔ ') is stripped before matching.
    head = str(b).lstrip().lstrip("⛔").lstrip()
    for key, pri in _BLOCKER_PRIORITY:
        if head.startswith(key):
            return pri
    return 5


def _build_blocker_response(blockers: list) -> str:
    """Build the blocked-completion response string or HIR JSON — RENDER ONLY (no HIR trigger:
    the escalation is completion_run.apply's). Surfaces (and marks) pending steering."""
    from .completion_render import blocked_log_line, blocked_text, escalate_payload
    from .completion_run import doc_counters
    steer_block = _pending_steer_block()
    texts = [str(b) for b in blockers]
    counters = doc_counters()
    attempts, passes = counters.attempts, counters.passes
    if attempts >= _st._MAX_COMPLETE_ATTEMPTS:
        return escalate_payload(texts, attempts) + steer_block
    depth = (scan_session.get() or {}).get("depth", "")
    thorough = scan_session.is_thorough_like(depth)
    msg, shown = blocked_text(
        texts, [_blocker_priority(t) for t in texts], attempts=attempts,
        max_attempts=_st._MAX_COMPLETE_ATTEMPTS, passes=passes,
        min_passes=_st._min_iterations() if thorough else 0,
        condensed=_st._condensed_directives(), thorough=thorough)
    log.note(blocked_log_line(texts, attempts=attempts, passes=passes, shown=shown))
    return msg + steer_block

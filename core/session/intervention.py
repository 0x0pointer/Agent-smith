"""
Human Intervention Required (HIR)
=================================
Pause/resume of a scan pending an operator decision: `trigger_intervention`
transitions to ``intervention_required`` (envelope.py then blocks all
non-session tool calls), `resolve_intervention` records the human's choice and
returns to ``running``, and `get_intervention` is the dedup-safe read used by
every HIR-triggering path.

Reaches the mutable session state in the ``core.session`` package namespace via
``import core.session as _sess`` (``_sess._current`` / ``_sess._flush`` /
``_sess._reconcile_if_external_write``), read at call time so every name stays
patchable and no import cycle forms.
"""
from __future__ import annotations

from datetime import datetime, timezone

import core.session as _sess
from core.run_status import ENDED


def new_intervention(code: str, situation: str, tried: list[str], options: list[str]) -> dict:
    return {
        "code":         code,
        "situation":    situation,
        "tried":        tried,
        "options":      options,
        "triggered_at": datetime.now(timezone.utc).isoformat(),
        "resolved_at":  None,
        "resolution":   None,
    }


def resolve_on(doc: dict, choice: str, message: str = "", *, resume: bool = True) -> None:
    """Record the operator's answer on a session document. The scan goes back to running unless it
    has ended (a late answer must not undo that) or ``resume`` is False (the answer ends it)."""
    intervention = doc.get("intervention")
    history = doc.setdefault("intervention_history", [])
    history[:] = [h for h in history if h is not None]      # None entries: left by an old bug
    if isinstance(intervention, dict):
        intervention["resolved_at"] = datetime.now(timezone.utc).isoformat()
        intervention["resolution"] = {"choice": choice, "message": message}
        history.append(intervention)
    doc["intervention"] = None
    if resume and doc.get("status") not in ENDED:
        doc["status"] = "running"


def trigger_intervention(
    code: str,
    situation: str,
    tried: list[str],
    options: list[str],
) -> dict:
    """Transition session to intervention_required state.

    Pauses the scan — envelope.py blocks all non-session tool calls while in this state.
    The human responds via the dashboard or session(action='resume').
    """
    _sess._reconcile_if_external_write()
    if not _sess._current:
        return {}
    _sess._current["status"] = "intervention_required"
    _sess._current["intervention"] = new_intervention(code, situation, tried, options)
    _sess._flush()
    # Out-of-band notification (Telegram etc.) — optional, fire-and-forget.
    # No-op when nothing is configured in .env. Wrapped so a notifier import
    # error never breaks the HIR fire path itself.
    try:
        from core.notifiers import notify as _notify
        _notify(
            title=code,
            body=situation,
            urgency="high",
            code=code,
            options=options,
        )
    except Exception:
        pass
    return _sess._current


def resolve_intervention(choice: str, message: str = "") -> dict:
    """Human responded — transition back to running and record their decision.

    Idempotent: if there is no active intervention (already resolved), only
    the running-status flip is applied. Previously this path was appending
    a None entry to intervention_history every time it was called twice in
    a row (e.g. operator clicks REAUTH then watchdog also calls us), which
    broke the dashboard renderer that iterated history without null checks.
    """
    _sess._reconcile_if_external_write()
    if not _sess._current:
        return {}
    resolve_on(_sess._current, choice, message)
    _sess._flush()
    # No counter reset here: the resolved HIR_FORCE_COMPLETE entry just appended to the history
    # IS the reset. The worker's next complete() reads the completion counters from the doc
    # (core.session.completion.Counters.from_doc), sees one more resolution than its epoch has
    # honoured and grants a fresh 4-attempt budget — whichever process resolved it (this one,
    # the dashboard route, or the control-plane route).
    return _sess._current


def intervention_pending(doc: dict | None) -> bool:
    """True when a session doc holds an UNRESOLVED operator-intervention prompt.

    The authoritative "is this run paused for the operator?" signal, keyed on the
    ``intervention`` dict itself (present and ``resolved_at is None``) rather than on
    the ``status`` field. The two can desync across the worker and supervisor
    processes — a worker self-resume or a cross-process lost-update race can leave
    ``status='running'`` while an unresolved prompt is still waiting — so the worker
    gate, the resume-guard, the dialog route and the supervisor all key on THIS one
    predicate to stay in agreement (otherwise the dashboard shows a "paused" badge
    over an empty answer panel, which is exactly the desync this closes).
    """
    iv = (doc or {}).get("intervention")
    return isinstance(iv, dict) and iv.get("resolved_at") is None


def get_intervention() -> dict | None:
    """Return the current UNRESOLVED intervention dict if the scan is paused, else None.

    Keyed on the intervention dict (see ``intervention_pending``), NOT the status
    field — a worker that flips its own status back to ``running`` (or a cross-process
    lost-update race) must not be able to slip the pause while an unresolved prompt is
    still waiting.

    Reconciles against disk first because this is the dedup-check used by every
    HIR-triggering path. If a previous HIR fired and flushed to disk but our cached
    _current hasn't observed that flush yet (the dashboard process and MCP server keep
    separate _current caches; same family of cross-process desync we fixed for Clear
    All in PR #111), the dedup check returns None and a duplicate HIR fires.
    _reconcile_if_external_write only pays for a disk read when session.json's mtime is
    newer than our last local write, so the steady-state cost is near zero.
    """
    _sess._reconcile_if_external_write()
    return _sess._current.get("intervention") if intervention_pending(_sess._current) else None

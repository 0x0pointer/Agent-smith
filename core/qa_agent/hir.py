"""
QA agent — Human-Intervention-Required (HIR) trigger.

``_hir`` is the single entry point every HIR check uses to pause the scan.
It reads the dedup state (``_last_hir_trigger_ts``) and the min-gap floor
(``_HIR_MIN_GAP_SECONDS``) from the package namespace so tests that reset
``core.qa_agent._last_hir_trigger_ts`` take effect.
"""
from __future__ import annotations

from datetime import datetime, timezone

import core.qa_agent as _qa
from ._util import _ts_age_secs


def _recently_resolved_age(session_data: dict, code: str) -> float | None:
    """Seconds since the most recent operator-RESOLVED HIR of this ``code``, or None.

    Read from ``intervention_history`` (persisted to session.json) rather than any
    in-memory state, so the post-resolution cooldown survives the qa_companion <->
    dashboard process split (the HIR fires in one process, the operator resolves it
    in another) and context compaction — which ``_last_hir_trigger_ts`` cannot.
    """
    now = datetime.now(timezone.utc)
    best: float | None = None
    for h in (session_data.get("intervention_history") or []):
        if not isinstance(h, dict) or h.get("code") != code:
            continue
        resolved_at = h.get("resolved_at")
        if not resolved_at:
            continue
        age = _ts_age_secs(resolved_at, now)
        if best is None or age < best:
            best = age
    return best


def _autoresolve_nudge(code: str, situation: str, tried: list[str], label: str = "autonomous") -> None:
    """Turn a would-be self-resolvable HIR into a NON-BLOCKING steering nudge: the run keeps
    going and the MODEL picks the next action — or self-escalates via session(action='intervene')
    only if it judges a human is genuinely required. Fail-soft.

    This is the condition-nature redesign: heuristic-imposed, self-resolvable HIRs (stuck,
    tool-failure, unreachable, auth, endpoints, budget) become steering, not pauses. The hard-floor
    HIRs (NO_PROGRESS / POLICY_REFUSAL / STALLED_DEPTH / FORCE_COMPLETE) bypass _hir() and still pause.
    The model's OWN intervene (HIR_MANUAL) also still pauses outside benchmark — we honour a human
    request the model deliberately makes."""
    try:
        from core.steering import steering_queue, RESUME_TESTING
        tried_s = ("; already tried: " + ", ".join(tried)) if tried else ""
        steering_queue.add_directive(
            code=RESUME_TESTING,
            message=(f"[{label.upper()}] Auto-resolved a would-be pause ({code}): {situation}{tried_s}. "
                     "This run is autonomous — do NOT wait for a human. Pick the best next action and "
                     "continue. Call session(action='intervene') ONLY if you genuinely cannot proceed "
                     "without a human (e.g. credentials only the operator holds, or a scope decision)."),
            priority="high", skill=None, trigger=f"HIR_AUTORESOLVE:{code}")
    except Exception:
        pass


def _benchmark_autoresolve(code: str, situation: str, tried: list[str]) -> None:
    """Back-compat wrapper — benchmark is one autonomous posture."""
    _autoresolve_nudge(code, situation, tried, label="benchmark")


def _hir_autonomous(sess: dict) -> bool:
    """Should a self-resolvable HIR become a non-blocking nudge instead of pausing?

    Default **yes** — the research-backed posture is to run on-the-loop and surface only genuine
    blockers; a truly dead/looping run is still caught by the hard-floor HIRs that bypass _hir()
    (NO_PROGRESS / STALLED_DEPTH / the budget ceiling). Benchmark is always autonomous. An operator
    restores the old blocking pauses per run with `hir_mode='supervised'` or globally with
    SMITH_HIR_MODE=supervised — a deliberate choice to babysit, never inferred from model size."""
    import os as _os
    if (sess.get("scan_mode") or "") == "benchmark":
        return True
    mode = (sess.get("hir_mode") or _os.environ.get("SMITH_HIR_MODE") or "autonomous").strip().lower()
    return mode != "supervised"


def _hir(code: str, situation: str, tried: list[str], options: list[str]) -> None:
    """Trigger HIR if one is not already active — EXCEPT in benchmark mode, where these
    self-resolvable conditions auto-resolve to a steering nudge instead of pausing.

    Benchmark is fully autonomous: every HIR routed through ``_hir`` (auth / budget /
    endpoints / unreachable / tool-failure / stuck) is downgraded to a non-blocking nudge.
    The watchdog-level events (HIR_NO_PROGRESS / HIR_POLICY_REFUSAL) bypass ``_hir`` and so
    still fire — a dead or policy-refusing process is not a pentest decision.

    Three-layer dedup:

      1. ``get_intervention()`` — primary check. Pre-fix this read a
         cached ``_current`` and could miss a freshly-triggered HIR in
         the same QA cycle when multiple checks fire back-to-back.
         Post-fix it force-reloads session.json mtime first.

      2. ``_HIR_MIN_GAP_SECONDS`` floor — backstop. Even if layer 1
         were ever defeated again, this prevents the same HIR code from
         re-triggering within 60s, which kills the "Stuck Events" dash
         flood the user reported (5 HIRs in 137ms).

      3. post-resolution cooldown — once an operator RESOLVES a code it is
         suppressed for ``_HIR_RESOLVED_COOLDOWN_SECONDS`` even while its condition
         is still true, so a "sticky" HIR cannot re-fire every QA cycle (the "HIRs
         keep coming back" flood). Keyed off ``intervention_history`` (session.json)
         to survive the qa_companion <-> dashboard process split.
         HIR_STUCK_ON_TARGET is exempt — it has its own finer per-target cooldown.
    """
    import time as _time
    now = _time.time()
    last = _qa._last_hir_trigger_ts.get(code, 0.0)
    if now - last < _qa._HIR_MIN_GAP_SECONDS:
        return
    try:
        from core import session as scan_session
        sess = scan_session.get() or {}
        # Autonomous posture (the default): a self-resolvable HIR becomes a non-blocking nudge
        # instead of pausing the capable model mid-work. Supervised mode (operator opt-in) falls
        # through to the blocking path below. Benchmark is one autonomous posture.
        if _hir_autonomous(sess):
            _autoresolve_nudge(code, situation, tried,
                               "benchmark" if (sess.get("scan_mode") or "") == "benchmark" else "autonomous")
            _qa._last_hir_trigger_ts[code] = now
            return
        # Layer 3 — post-resolution cooldown. Once an operator RESOLVES this code,
        # don't re-raise it for _HIR_RESOLVED_COOLDOWN_SECONDS even if the condition
        # is still true (the "HIRs keep coming back" flood). HIR_STUCK_ON_TARGET is
        # exempt: it carries its own finer per-TARGET cooldown
        # (_last_resolved_stuck_age); a code-only cooldown here would wrongly
        # suppress a genuinely-new stuck on a DIFFERENT target within the window.
        if code != "HIR_STUCK_ON_TARGET":
            age = _recently_resolved_age(sess, code)
            if age is not None and age < _qa._HIR_RESOLVED_COOLDOWN_SECONDS:
                return
        if not scan_session.get_intervention():
            scan_session.trigger_intervention(code, situation, tried, options)
            _qa._last_hir_trigger_ts[code] = now
    except Exception:
        pass

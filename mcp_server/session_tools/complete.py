"""session(action='complete') — completion counters, thorough-depth gate, dispatch."""
import asyncio
import json

from core import cost as cost_tracker
from core import findings as findings_store
from core import logger as log
from core import session as scan_session
from core.session.persistence import _TERMINAL_STATUSES

import mcp_server.session_tools as _st
from .blocker_response import _build_blocker_response


def _persist_completion_counters() -> dict:
    """Flush attempt/pass counters to session.json and return current session."""
    current = scan_session.get() or {}
    if current:
        current["complete_attempts"] = _st._complete_attempts
        current["analysis_passes"] = _st._analysis_passes
        scan_session._flush()
    return current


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


def _fully_saturated(current: dict, findings_data: dict) -> bool:
    """The scan is genuinely EXHAUSTED: it has reached Phase C (synthesis) AND every saturation
    predicate holds — depth mined out, the coverage matrix drained, every provable cross-finding
    bridge proven or dismissed. All three predicates are dischargeable (a documented dead-end
    counts), so this always terminates. Phases AUTO-ADVANCE on genuine saturation (the operator can
    also advance early), so reaching synthesis means A and B were each saturated or operator-advanced;
    we re-check all three predicates defensively before an autonomous finalize. Returns False (keep
    digging) until the whole A→B→C pipeline is done."""
    from core.coverage import get_matrix
    from core.session import phases as _phases
    from core.session import readiness as _readiness
    snap = _readiness.Snapshot(sess=current or {}, findings_data=findings_data or {},
                               matrix=get_matrix(), enforce_deep=_phases.enforce_deep_safe())
    return _readiness.assess(snap).finalize_eligible


def _operator_signed_off_complete(current: dict) -> bool:
    """True when the operator resolved a completion-sign-off HIR with a COMPLETE choice (rather
    than KEEP_GOING). Lets the agent's next complete() actually finalize instead of re-raising the
    hold — so the HIR's own 'COMPLETE' resolve choice works, not just the dashboard's direct
    Complete-Scan button. The MOST RECENT sign-off decides (a later KEEP_GOING re-opens the hold)."""
    for iv in reversed((current or {}).get("intervention_history", []) or []):
        if not isinstance(iv, dict) or iv.get("code") != "HIR_COMPLETION_SIGNOFF":
            continue
        choice = str((iv.get("resolution") or {}).get("choice") or "").strip().upper()
        return choice.startswith("COMPLETE")
    return False


def _signoff_facts() -> list[str]:
    """Factual one-liners for the sign-off HIR, rendered from the live readiness (phase reached,
    blocking / advisory obligations still owed) instead of hard-coded claims. Fail-soft."""
    try:
        from core.session import readiness as _readiness
        from .readiness_render import signoff_summary
        return signoff_summary(_readiness.assess())
    except Exception:
        return []


def _completion_held_for_operator(current: dict) -> str | None:
    """HOLD completion for the operator's dashboard sign-off instead of self-completing.

    The autonomous control plane removed the human who, in V1.1.0, was the final
    completeness check ("COMPLETION HELD — human sign-off required via dashboard"). The
    operator's decision ("Honest autonomous gates, hold at completion") restores that final
    gate: an OPERATOR-ATTENDED run (a control-plane run the operator drives from the
    dashboard — SMITH_OPERATOR_RESUME_ONLY=1, non-benchmark) never self-marks complete. The
    phases still auto-advance A→B→C on genuine saturation; only the FINAL finalize waits for
    the human.

    Raises a one-time completion-sign-off HIR so (a) the supervisor pauses the run cleanly
    instead of churning complete() into the recovery cap, and (b) the dashboard shows the
    operator a Complete / keep-hunting choice. The canonical sign-off is the dashboard's
    Complete Scan button (operator force-complete → scan_session.complete() → terminal, caught
    by the terminal short-circuit at the top of _do_complete); resuming with KEEP_GOING sends
    the agent back to work and the next saturated complete() re-raises the prompt.

    Returns the HELD directive, or None when the run should self-complete (benchmark, or no
    attending operator — holding one of those would hang with nobody to sign off)."""
    from .hir import _operator_resume_only
    if not _operator_resume_only(current):
        return None  # benchmark / unattended — self-complete (a hold would hang forever)
    if _operator_signed_off_complete(current):
        return None  # operator approved completion via the sign-off HIR → finalize now
    if not _st.scan_session.intervention_pending(current):
        _st.scan_session.trigger_intervention(
            "HIR_COMPLETION_SIGNOFF",
            ("All three phases are saturated (deep exploitation → systematic coverage → "
             "synthesis). The scan is READY TO COMPLETE and is holding for your sign-off — "
             "this operator-attended run never self-marks complete. Review the findings and "
             "the coverage matrix, then finalize from the dashboard (Complete Scan), or resume "
             "it to keep hunting / widen coverage."),
            _signoff_facts(),
            ["COMPLETE — finalize the scan (dashboard Complete Scan button)",
             "KEEP_GOING — resume and keep hunting / widen coverage"],
        )
        try:
            log.note("COMPLETION HELD for operator sign-off (all three phases saturated)")
        except Exception:
            pass
    return (
        "COMPLETION HELD — all three phases are saturated, but this operator-attended run does "
        "NOT self-complete: the final sign-off is the operator's, via the dashboard. The scan is "
        "now PAUSED awaiting that decision. Write ONE brief final summary of the findings for the "
        "operator, then END your turn. Do NOT call session(action='complete') again and do NOT "
        "start a new scan — the operator finalizes it (Complete Scan), or resumes you to keep "
        "hunting, from the dashboard."
    )


def _autonomous_finalize(reason: str) -> str:
    """Finalize a genuinely-exhausted scan. This is NOT an early finish — it only fires once
    _fully_saturated() holds (all three phases drained).

    OPERATOR-ATTENDED runs (control-plane, non-benchmark) HOLD here for the operator's dashboard
    sign-off instead of self-completing (the V1.1.0 contract, restored per the operator's
    "hold at completion" decision — see _completion_held_for_operator). A fully-autonomous run
    (benchmark, or no attending operator) self-completes, since holding it would hang on a human
    sign-off that never comes."""
    current = _st.scan_session.get() or {}
    held = _completion_held_for_operator(current)
    if held is not None:
        return held
    _st.scan_session.complete(
        notes=("autonomous completion — all phases saturated (deep exploitation, systematic "
               "coverage, synthesis); every applicable skill ran and every provable chain was pursued"),
        stop_reason=reason, quality_gate="passed")
    _st._complete_attempts = 0
    _st._analysis_passes = 0
    _schedule_digest_writeback_best_effort()
    return (
        "SCAN COMPLETE — all three phases saturated (deep exploitation → systematic coverage → "
        "synthesis). Findings, chains and the coverage matrix are persisted. Write ONE brief final "
        "summary of the findings for the user, then END your turn. Do NOT start a new scan."
    )


def _thorough_keep_working_response(current: dict, r=None) -> str:
    """Directive returned to the AGENT when it calls complete() but the scan is NOT yet fully
    saturated — it keeps working (never finishes early). PHASE-AWARE: each phase's text names what
    that phase still owes (rendered from the readiness obligations — fenced evidence, no method),
    plus, in B and C, any obligation an earlier phase left behind (F7: it still holds the final
    completion). Prescriptive hints are a separate, OPTIONAL block. The phase was already advanced
    on saturation by the caller (one ``readiness.advance`` per complete() path — this function
    never advances), and once the whole A→B→C pipeline is saturated it finalizes autonomously —
    so this directive is only ever the 'still work to do' branch. ``r`` is the caller's
    post-advance ``Readiness`` (assessed live when omitted)."""
    from core import session as _sess
    from core.session import phases as _phases
    from core import findings as _findings
    now = _sess.get() or current
    # Genuinely exhausted? Finalize instead of looping on 'keep working'.
    if _fully_saturated(now, _findings._load()):
        return _autonomous_finalize("autonomous_saturated")
    from .recovery_build import (_SUGGESTED_HEADING, _exploit_hunt_call, _live_readiness,
                                 _owed_block, _residue_block, _synthesis_call)
    r = _live_readiness(r)
    phase = _phases.current_phase(now)
    header = (
        "SCAN NOT YET COMPLETE — there is still work owed in the current phase; keep testing. "
        "Phases AUTO-ADVANCE A→B→C on genuine saturation of the current phase (the operator can also "
        "advance early from the dashboard, or with a typed 'advance to phase B' / 'complete' steer). "
        "Do NOT call session(complete) to force a phase advance, and do NOT stop or hand off; keep "
        "doing the current phase's work — it advances on its own once this phase is genuinely drained. "
        f"Current phase: {_phases.phase_label(phase)}."
    )
    # PR-C: append the ADVISORY uncovered per-instance surface to the next-work directive
    # (non-blocking — the agent may cover these or skip them). Fail-soft.
    try:
        from core.session import surface_ledger as _ledger
        _adv = _ledger.advisory_line()
        if _adv:
            header += "\n" + _adv
    except Exception:
        pass
    if phase == _phases.EXPLOIT:
        return header + "\n\n" + _exploit_hunt_call(r)
    if phase == _phases.SYNTHESIS:
        return header + "\n\n" + _synthesis_call(r)
    # COVERAGE (Phase B) — what the matrix still owes, plus any Phase-A residue (F7).
    lines = [header]
    lines.extend(_owed_block(r, _phases.COVERAGE, "Phase B still owes:"))
    lines.extend(_residue_block(r))
    # F4: owed skills come from the readiness skill_owed obligations (non-deferred gates). The
    # blocking ones are already named by the Phase-A residue above, so only the advisory ones
    # (weak profiles) are listed here — never the same skill twice.
    missing: list[str] = []
    if r is not None:
        try:
            from mcp_server.session_tools import readiness_render as _render
            missing = sorted({s for skills in _render.owed_skills_by_gate(
                r, advisory_only=True).values() for s in skills})
        except Exception:
            missing = []
    if missing:
        lines.append(
            f"  • Skills not yet run: {', '.join(missing)} — chain each APPLICABLE one and do its "
            "work. If one cannot run here (false-positive trigger / absent precondition, e.g. "
            "reverse-shell with no RCE), dismiss its gate with a documented dead-end instead of "
            "re-chaining it: session(action='dismiss_gate', options={gate_id, rationale}).")
    lines.append(_SUGGESTED_HEADING)
    try:
        from core.coverage import get_matrix
        pending = sum(1 for c in get_matrix().get("matrix", []) if c.get("status") == "pending")
        if pending:
            lines.append(
                f"  • {pending} coverage cells still pending — burn them down: "
                "report(action='coverage', data={type:'sweep', max_cells:60}) repeatedly, then "
                "report(action='coverage', data={type:'auto_crosscutting'}), then next_batch/bulk_tested.")
    except Exception:
        pass
    lines.append("  • Adjudicate each high/critical finding, then go DEEPER — chain confirmed findings "
                 "to maximum impact and re-test at escalating aggression.")
    lines.append("Keep going — the scan AUTO-ADVANCES to synthesis once coverage is genuinely drained "
                 "(the operator can also advance early from the dashboard). Once all three phases are "
                 "saturated an operator-attended run HOLDS for the operator's dashboard sign-off (it "
                 "never self-marks complete); a fully-autonomous run self-completes.")
    return "\n".join(lines)


def _thorough_gate(current: dict) -> str:
    """Thorough completion = 3 enforced re-run passes, THEN unlimited/operator-terminated.

    Each complete() call in thorough mode advances ONE analysis pass. While fewer
    than _min_iterations() passes are done (full=3), it hands back THAT pass's
    escalating deepen brief and requires another complete() after the re-run work —
    so the 3 phases are actually driven, not skipped. Only once the 3-pass floor is
    met does thorough become purely operator-terminated: no auto-complete, no
    cost/time/call caps — the operator ends it via the dashboard.

    Root cause this fixes: _do_complete() used to short-circuit thorough BEFORE
    _apply_thorough_depth_gate, making _THOROUGH_MIN_ITERATIONS dead code — thorough
    enforced neither the 3 passes nor a coverage floor, and even told the agent not
    to call complete() again, so a single call (or none) let the scan be treated as
    finished. This restores the '3 phases + unlimited' contract."""
    # Fix 6a — the session DOC is authoritative for the pass counter, not the in-memory global.
    # A per-run MCP respawn (watchdog/orchestrator) reimports this module fresh, zeroing
    # ``_st._analysis_passes``; the resume path restores it, but a dropped-write respawn could
    # still leave the global behind the persisted value, snapping the 3-pass floor back to 1 (the
    # 12→1 reset seen live). Reconcile up to the persisted doc value here so no pass is lost.
    _st._analysis_passes = max(int(_st._analysis_passes or 0),
                               int(current.get("analysis_passes") or 0))
    _st._analysis_passes += 1
    current["analysis_passes"] = _st._analysis_passes
    _st.scan_session._flush()
    # Evaluate skill-chain gates honestly so unrun mandatory skills surface in the brief.
    _st.scan_session.restore_gates()
    _st.scan_session.reconcile_worked_gates()
    # The ONE phase advance of the thorough path (after the gates are reconciled, like
    # _do_complete): up to A→B→C in a single call when both phases are saturated.
    from core.session import readiness as _readiness
    _readiness.advance(max_steps=2)
    min_passes = _st._min_iterations()
    if _st._analysis_passes < min_passes:
        brief = (
            _st._deepen_brief_whitebox(_st._analysis_passes)
            if _st._is_whitebox_scan()
            else _st._deepen_brief(_st._analysis_passes)
        )
        return (
            f"THOROUGH PASS {_st._analysis_passes}/{min_passes} — the scan is NOT done "
            f"({min_passes - _st._analysis_passes} more mandatory pass(es) after this). "
            "Execute EVERY step below (re-run tools + skills at escalating aggression, "
            "burn down pending coverage, chain confirmed findings), THEN call "
            "session(action='complete') again to advance to the next pass:\n\n" + brief
        )
    # 3-pass floor met — thorough is now unlimited + operator-terminated.
    return _thorough_keep_working_response(current)


def _surface_cover_nudge():
    """BOUNDED cover-before-complete nudge (PR-C). Record the still-uncovered per-skill
    surface, then — once per distinct gap (bounded by the ledger pending fingerprint) —
    return a blocker response naming the EXACT re-runs so the agent DRIVES coverage of the
    gap instead of recording it and deferring. Returns None when there's nothing new to
    cover (completion proceeds). An unchanged / unreachable gap never re-nudges, so this
    can't stall the local model the way an unbounded hard gate would. Fail-soft."""
    try:
        from core.session import surface_ledger as _ledger
        _ledger.record_skipped_surfaces("budget/time")
        if _ledger.nudge_needed():
            _ledger.mark_nudged()
            directive = _ledger.cover_directive()
            if directive:
                return _build_blocker_response([directive])
    except Exception:
        pass
    return None


def _blocker_response_or_none(data, r=None):
    """Evaluate completion blockers with the progress-aware HIR accounting; return a
    blocker response to send back, or None when the scan is clear to complete. Extracted
    from _do_complete to keep its cognitive complexity bounded. ``r`` is the post-advance
    ``Readiness`` threaded through to the phase blocker."""
    effective = _st._effective_tools()
    blockers = _st._collect_completion_blockers(data, effective, r=r)
    # Progress-aware HIR (condensed profiles): blockers surfaced one at a time, so a model
    # clearing them across several complete() calls is progressing, not stalling. When the
    # count DROPS, refund the attempt budget; HIR still fires when the count is stuck.
    if _st._condensed_directives() and blockers:
        n = len(blockers)
        if _st._last_blocker_count is not None and n < _st._last_blocker_count:
            _st._complete_attempts = 1
        _st._last_blocker_count = n
    elif not blockers:
        _st._last_blocker_count = None
    if blockers:
        # Log the adjudication directive whenever the gate fires so the Activity tab
        # reflects that a review pass is owed.
        try:
            from core.adjunction import pending_findings
            from core.adjunction.log import log_directive
            pending = pending_findings(data)
            if pending:
                log_directive(pending)
        except Exception:
            pass
        return _build_blocker_response(blockers)
    return None


def _do_complete():
    # Authoritative disk truth FIRST. The operator may have force-completed or
    # cleared the scan from the dashboard — a SEPARATE process whose write our
    # cached _current hasn't observed (get() does not reconcile). Without this,
    # a model that ignores the "stop calling complete" directive keeps re-entering
    # the gate on a stale 'running' cache: the infinite HIR/force-complete loop,
    # and the reason a dashboard "Clear All" is immediately recreated by the next
    # counter-flush. Once the scan is terminal or gone, acknowledge and STOP —
    # never re-run the quality gate.
    _st.scan_session.load_from_disk(force=True)
    current0 = _st.scan_session.get() or {}
    if not current0 or current0.get("status") in _TERMINAL_STATUSES:
        return (
            "SCAN IS OVER — the operator finalized or cleared this scan from the "
            "dashboard. Do NOT call session(action='complete') again and do NOT "
            "start a new scan. Write one brief final summary of the findings for "
            "the user, then END your turn."
        )
    # Fix 5 (opt-in, SMITH_GRAPH_CROSSRUN=1): persist this target's recon asset map
    # so a future scan of the same target starts with its hosts/endpoints present.
    # Default OFF ⇒ no file written. Fail-soft.
    try:
        from core.graph import build_graph, persist
        if persist.crossrun_enabled():
            persist.save_snapshot(build_graph(), current0.get("target", ""))
    except Exception:
        pass

    # Deep-pivot (danger/benchmark): HARD-block completion while promoted internal hosts
    # are unscanned. Checked FIRST (after the terminal short-circuit) so it applies on
    # every path — including the thorough gate below, which returns before the normal
    # blocker collection. Operator force-complete (scan_session.complete via the
    # dashboard) still bypasses this.
    from .completion_gates import _deep_pivot_host_blocker
    _dp = _deep_pivot_host_blocker()
    if _dp:
        return _build_blocker_response([_dp])
    # PR-C: record the still-uncovered per-instance surface, and (bounded, once per gap)
    # bounce the agent back to COVER it before completing — see _surface_cover_nudge().
    _nudge = _surface_cover_nudge()
    if _nudge is not None:
        return _nudge
    # THOROUGH = 3 mandatory re-run passes, THEN unlimited/operator-terminated. The
    # AGENT can never end a thorough scan (only the operator's dashboard Complete Scan
    # → scan_session.complete() does), but it MUST be driven through the 3 escalating
    # passes first (_thorough_gate). We handle thorough separately and do NOT touch
    # _complete_attempts, so this never trips HIR_FORCE_COMPLETE.
    if scan_session.is_thorough_like(str(current0.get("depth", "")).lower()):
        return _thorough_gate(current0)
    _st._complete_attempts += 1

    data = findings_store._load()
    _persist_completion_counters()  # side effect: persist counters (return value unused)

    # Skill-chain gates must be EVALUATED honestly at completion:
    #  - restore_gates() un-defers gates the per-response throttle parked, so a
    #    deferred gate can no longer leak past the terminal check (they were both
    #    non-blocking AND invisible to recovery).
    #  - reconcile_worked_gates() satisfies each gate whose required skills actually
    #    DID work — a merely-declared skill (set_skill without running the workflow)
    #    does not clear its gate. Together: thorough mode genuinely requires the
    #    applicable skills to run before it can complete.
    _st.scan_session.restore_gates()
    _st.scan_session.reconcile_worked_gates()

    # The ONE phase advance of this complete() call — after the gates are reconciled and BEFORE
    # the blockers, so every blocker, the finalize decision and the keep-working text see the
    # same phase state. Moves up to A→B→C when both phases are saturated (as the three
    # single-step advances it replaces could).
    from core.session import readiness as _readiness
    _readiness.advance(max_steps=2)
    r = _readiness.assess()

    resp = _blocker_response_or_none(data, r)
    if resp is not None:
        return resp

    _schedule_digest_writeback_best_effort()   # progress digest to Source on each clean complete()

    # Quality gates pass. Decide (the phase was already walked forward above): FINISH only when
    # the whole A→B→C pipeline is genuinely exhausted (_fully_saturated) — otherwise there is
    # still a phase to drain, so keep digging. This is what stops a scan ending early on a thin
    # surface: passing the blocker gates is necessary but not sufficient; the systematic coverage
    # (Phase B) and synthesis (Phase C) sweeps must also saturate first. Applies to every scan
    # type, so an autonomous run self-completes instead of hanging on a human sign-off.
    current_now = scan_session.get() or current0
    if _fully_saturated(current_now, data):
        return _autonomous_finalize("autonomous_saturated")

    _st._complete_attempts = 0

    # Surface any active steering directives inline (session() bypasses the envelope pipeline),
    # then send the agent back to the work still owed in the current phase.
    keep_working = _thorough_keep_working_response(current_now, r)
    try:
        from core.steering import steering_queue
        active = steering_queue.get_active()
        if active:
            directive_lines = "\n".join(
                f"  ⚠ STEERING [{d.priority.upper()}]: {d.message}" for d in active
            )
            steering_queue.mark_injected(active[0].id)
            return keep_working + "\n\nPENDING HUMAN INSTRUCTIONS — act on these now:\n" + directive_lines
    except Exception:
        pass
    return keep_working


def _schedule_digest_writeback_best_effort() -> None:
    """Progress digest to Source on a clean complete(): written now, whatever the interval."""
    try:
        from core import source_checkpoint
        source_checkpoint.checkpoint(force=True)
    except Exception:
        pass

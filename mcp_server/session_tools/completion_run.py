"""Completion run — the ONE effect sequencer of session(action='complete').

``core.session.completion`` decides (pure); this module reads the live state into its inputs,
performs the pre-decision writes the decision depends on, and applies the Verdict. The order is
fixed and documented once:

  1. ``load_from_disk(force=True)``; ``pre = gather_pre()``                         (read only)
  2. ``completion.precheck(pre)`` — over / paused: return, NO writes (a cleared session is never
     recreated; a paused scan re-runs nothing — C6); the deep-pivot wall: apply it (no surface
     record, no advance — H2/H4)
  3. ``surface_ledger.record_skipped_surfaces('budget/time')``                     (write, H4)
  4. ``completion.nudge(pre)`` — the bounded cover-before-complete nudge: apply it
  5. graph cross-run persist (opt-in, file only), then ``settle()``: restore_gates →
     reconcile_worked_gates → ``readiness.advance(max_steps=2)`` — exactly once (H3)
  6. ``inp = gather(pre)`` (ONE assess, one matrix read, one effective-tools read);
     ``completion.decide(inp)``; ``apply(verdict, notes)``

``apply`` is a function of the Verdict alone, each step fail-soft, in fixed order: counters
(``Counters.to_doc`` into ``sess['completion']``, ONE flush, before any HIR /
lifecycle call — H5) → activity notes → HIR → clean-complete digest → finalize (+ its digest; the
status is re-read, and a no-op restores the pre-finalize counters and is recorded as
``finalize_noop`` — C2b) → steering (read once, marked, handed to the renderer).

S11: ``gather`` also reads the progress mark (``completion.progress_mark`` over the session's
tool-invocation log, the stored-artifact count, the matrix and the findings) — the "was work
recorded since" signal C2 (thorough pass credit) and C10b (idle escalation) compare against the
persisted ``pass_mark`` / ``stall_mark``. The tool-invocation log alone is not enough: the log is
capped at 100 entries and dedups repeats, and ``report()`` work (coverage sweeps, closures,
findings) never reaches it.

C3a: the session doc is the ONLY counter store. ``gather_pre`` reads ``Counters.from_doc`` (the
epoch reset makes a HIR_FORCE_COMPLETE resolution by ANY process visible here); there are no
process globals to reconcile. The stored HIR_FORCE_COMPLETE options are the em-dash ones the agent
is shown (C3b). A benchmark run at the attempt limit ends (terminate_partial, quality_gate
'failed' — C7) instead of waiting on an operator. The caller's ``notes`` reach lifecycle.complete
on every finalize path, terminate_partial included (C15).
"""
from __future__ import annotations

import dataclasses

from core.run_status import FINISHED
from core import logger as log
from core.session import completion as C


def _sess():
    from core import session as scan_session
    return scan_session


def _st():
    import mcp_server.session_tools as st
    return st


def _safe(fn, default):
    try:
        return fn()
    except Exception:
        return default


# ── reads ───────────────────────────────────────────────────────────────────────────────

def _policy(cur: dict) -> C.Policy:
    """Every profile / env read the decision depends on, resolved once (fail-soft per read)."""
    st, ss = _st(), _sess()

    def _enforce() -> bool:
        from mcp_server.scan_engine.budget import get_profile
        return bool(get_profile().get("enforce_coverage", True))

    def _attended() -> bool:
        from .hir import _operator_resume_only
        return bool(_operator_resume_only(cur))

    def _gated() -> bool:
        from core.session import gates
        return bool(gates._phases_operator_gated(cur))

    thorough = _safe(lambda: bool(ss.is_thorough_like(str(cur.get("depth", "")).lower())), False)
    return C.Policy(
        enforce_coverage=_safe(_enforce, True),
        condensed=_safe(lambda: bool(st._condensed_directives()), False),
        thorough=thorough,
        min_passes=_safe(lambda: int(st._min_iterations()), 3) if thorough else 3,
        deep_pivot=_safe(lambda: bool(ss.deep_pivot_enabled(cur)), False),
        benchmark=cur.get("scan_mode") == "benchmark",
        operator_attended=_safe(_attended, False),
        operator_gated=_safe(_gated, False),
        max_attempts=C.MAX_ATTEMPTS,
    )


def _counters(cur: dict | None) -> C.Counters:
    """The completion counters as the session doc holds them (C3a: the ONE store)."""
    return C.Counters.from_doc(cur, resolved_force_count=C.resolved_force_count(cur))


def doc_counters() -> C.Counters:
    """The live session's counters (read only; zeros when there is no session)."""
    return _counters(_safe(lambda: _sess().get(), None))


def _deep_pivot(cur: dict, policy: C.Policy) -> tuple[tuple, bool]:
    if not policy.deep_pivot:
        return (), False
    try:
        from core.session import host_reach
        from core.session.readiness import Evidence
        pend = tuple(Evidence("host", str(h), True) for h in host_reach.pending())
        return pend, bool(pend and host_reach.route_exists(cur))
    except Exception:
        return (), False


def _surface() -> C.SurfaceGap | None:
    try:
        from core.session import surface_ledger as _ledger
        from core.session.readiness import Evidence
        fp = _ledger.pending_fingerprint()
        if not fp:
            return None
        items = []
        for item in _ledger.pending_overview(limit_per_skill=8):
            items.append(Evidence("skill", str(item.get("skill", "")), False))
            items.append(Evidence("uncovered", str(int(item.get("pending_count") or 0)), False))
            items.extend(Evidence("instance", str(k), True) for k in item.get("pending", []))
        return C.SurfaceGap(fp, tuple(items))
    except Exception:
        return None


def accepting() -> bool:
    """READ ONLY: a session exists on disk and is ``running`` — the only state in which the
    dispatcher's pre-complete cross-cutting autoclose may write coverage cells (C12)."""
    def _live() -> bool:
        ss = _sess()
        ss.load_from_disk(force=True)
        cur = ss.get()
        return bool(cur) and cur.get("status") == "running"
    return _safe(_live, False)


def _artifact_count() -> int:
    """How many artifacts are stored (the progress mark's artifact part). Read where the coverage
    validation reads them (``core.coverage._ARTIFACTS_DIR`` — the same directory store_artifact
    writes). Fail-soft: 0."""
    import os

    def _count() -> int:
        from core import coverage as _cov
        with os.scandir(_cov._ARTIFACTS_DIR) as it:
            return sum(1 for e in it if e.name.endswith(".txt"))
    return _safe(_count, 0)


def gather_pre() -> C.PreInputs:
    """READ ONLY — the inputs of precheck / nudge (after ``load_from_disk(force=True)``)."""
    cur = _safe(lambda: _sess().get(), None) or {}
    if not cur:
        return C.PreInputs(status=None, policy=C.Policy(), counters=C.Counters())
    policy = _policy(cur)
    pending, reachable = _deep_pivot(cur, policy)
    return C.PreInputs(
        status=str(cur.get("status") or ""), policy=policy, counters=_counters(cur),
        deep_pivot_pending=pending, deep_pivot_reachable=reachable, surface=_surface(),
        intervention_code=_safe(lambda: str((cur.get("intervention") or {}).get("code") or ""),
                                ""),
        # C6 keys on the unresolved prompt (the envelope gate's predicate), not on status: a
        # 'running' doc with an open prompt is paused; an 'intervention_required' doc with none
        # is not (it falls through instead of answering 'paused' forever).
        paused=_safe(lambda: bool(_sess().intervention_pending(cur)),
                     cur.get("status") == "intervention_required"))


def gather(pre: C.PreInputs) -> C.CompletionInputs:
    """READ ONLY — the post-settle inputs of decide: ONE readiness assessment (plus the empty live
    view on a non-running scan), one matrix read, one effective-tools read."""
    from core.session import phases as _phases
    from core.session import readiness as _readiness
    from . import completion_gates as _cg
    st, ss = _st(), _sess()
    degraded: list[str] = []
    cur = _safe(lambda: ss.get(), None) or {}

    def _read(name, fn, default):
        try:
            return fn()
        except Exception:
            degraded.append(name)
            return default
    from core import findings as _findings
    data = _read("findings", lambda: _findings._load() or {}, {})

    def _matrix():
        from core.coverage import get_matrix
        return get_matrix() or {}
    matrix = _read("matrix", _matrix, {})
    effective = _read("effective_tools", lambda: frozenset(_sess().tools_called()), frozenset())
    ctf = _read("ctf", lambda: bool(st._has_ctf_flag(data)), False)
    snap = _readiness.Snapshot(sess=cur, findings_data=data, matrix=matrix,
                               enforce_deep=_phases.enforce_deep_safe())
    final_r = _readiness.assess(snap)
    live_r = final_r if cur.get("status") == "running" else _readiness.assess()
    mark = _read("work_mark", lambda: C.progress_mark(cur, data, matrix, _artifact_count()), 0)
    policy = dataclasses.replace(pre.policy, ctf=ctf)
    return C.CompletionInputs(
        status=pre.status, policy=policy, counters=pre.counters,
        deep_pivot_pending=pre.deep_pivot_pending, deep_pivot_reachable=pre.deep_pivot_reachable,
        surface=pre.surface, paused=pre.paused, intervention_code=pre.intervention_code,
        work_mark=mark,
        readiness=live_r, final_readiness=final_r, findings=data, matrix=matrix,
        effective_tools=effective,
        qa_alerts=_read("qa", lambda: _cg._read_qa_alerts(_cg._qa_state_path(),
                                                          _cg.last_resumed_at(cur)), ()),
        signed_off_complete=C.signed_off_complete(cur),
        intervention_pending=_read("intervention", lambda: bool(ss.intervention_pending(cur)),
                                   False),
        session=cur,
        whitebox=_read("whitebox", lambda: bool(st._is_whitebox_scan()), False)
        if policy.thorough else False,
        degraded=tuple(degraded))


# ── writes ──────────────────────────────────────────────────────────────────────────────

def settle() -> None:
    """The pre-decision derived-state writes: un-defer the gates, satisfy each gate whose skill
    did attributable work, then the ONE phase advance (up to A→B→C) of this complete() call."""
    from core.session import readiness as _readiness
    ss = _sess()
    ss.restore_gates()
    ss.reconcile_worked_gates()
    _readiness.advance(max_steps=2)


def raise_hir(hir: C.HirRequest, readiness=None) -> None:
    """Trigger ``hir`` (sign-off facts rendered from ``readiness`` when the request carries none)."""
    from .completion_render import signoff_facts
    facts = list(hir.facts)
    if hir.code == "HIR_COMPLETION_SIGNOFF" and not facts:
        if readiness is None:
            from core.session import readiness as _readiness
            readiness = _readiness.assess()
        facts = signoff_facts(readiness)
    _sess().trigger_intervention(hir.code, hir.situation, facts, list(hir.options))
    if hir.code == "HIR_COMPLETION_SIGNOFF":
        _safe(lambda: log.note("COMPLETION HELD for operator sign-off (all three phases "
                               "saturated)"), None)


def schedule_digest() -> None:
    """Through the complete module attribute (tests patch it there)."""
    from . import complete as _cmod
    _cmod._schedule_digest_writeback_best_effort()


def finalize_now(quality_gate: str, stop_reason: str, notes: str | None = None,
                 default_notes: str | None = None) -> bool:
    """lifecycle.complete, then RE-READ the status (C2b): returns True when the scan is now
    terminal (and schedules the finalize digest), False when lifecycle.complete was a silent no-op
    (the scan was not running). ``notes`` — session(complete, notes=…) — are recorded when given
    (C15); otherwise ``default_notes`` (the autonomous-completion text when None)."""
    from .completion_render import FINALIZE_NOTES
    ss = _sess()
    text = notes.strip() if isinstance(notes, str) else ""
    ss.complete(notes=text or default_notes or FINALIZE_NOTES, stop_reason=stop_reason,
                quality_gate=quality_gate)
    status = (ss.get() or {}).get("status")
    if status not in FINISHED:
        return False
    schedule_digest()
    return True


# The sub-dict plus the legacy keys to_doc drops (so dropping them on a pre-C3a doc is a change
# that is flushed).
_COUNTER_KEYS = ("completion",) + C.LEGACY_COUNTER_KEYS


def _write_counters(counters: C.Counters, verdict: dict | None = None) -> bool:
    """``counters`` (and the verdict, for readers outside this process) → the session doc, ONE flush — skipped when the doc
    already holds exactly these values. An external write since the last load (the dashboard /
    control plane) is reconciled first so only the counter keys are overwritten. Returns whether
    a flush happened."""
    ss = _sess()
    _safe(ss._reconcile_if_external_write, None)
    cur = ss.get()
    if not cur:
        return False
    keys = (*_COUNTER_KEYS, C.VERDICT_KEY)
    before = {k: cur.get(k) for k in keys}
    counters.to_doc(cur)
    if verdict is not None:
        cur[C.VERDICT_KEY] = verdict
    if {k: cur.get(k) for k in keys} == before:
        return False
    ss._flush()
    return True


def _log(v: C.Verdict) -> None:
    from .completion_render import log_line
    if "log_adjudication" in v.effects:
        from core import findings as _findings
        from core.adjunction import pending_findings
        from core.adjunction.log import log_directive
        pending = pending_findings(_findings._load())
        if pending:
            log_directive(pending)
    line = log_line(v)
    if line:
        log.note(line)
    families = C.gate_degraded(v.degraded)
    if families:
        log.note(f"complete(): completion check(s) not evaluated (raised or unreadable input, no "
                 f"blocker): {', '.join(families)}")


def _steer(v: C.Verdict) -> tuple:
    """Read the active steering once, mark EVERY directive the reply will surface, return it for
    the render. Blocked / escalate order HUMAN_STEER first; a standard keep-working lists them in
    queue order (C14: it used to list all but mark only the first)."""
    from core.steering import steering_queue
    from .completion_render import blocked_steer_order, steering_tuples
    steering = steering_tuples(steering_queue.get_active())
    if not steering:
        return ()
    if v.outcome in ("blocked", "escalate"):
        steering = blocked_steer_order(steering)
    elif v.outcome != "keep_working":
        return ()
    for sid, *_rest in steering:
        steering_queue.mark_injected(sid)
    return steering


def apply(v: C.Verdict, notes: str | None = None) -> C.Verdict:
    """Perform the Verdict's effects (each fail-soft, fixed order) and return it with ``applied``
    and ``steering`` filled in. over / paused write nothing."""
    if v.outcome in ("over", "paused"):
        return v
    applied: list[str] = []

    def step(name, fn):
        try:
            fn()
            applied.append(name)
        except Exception:
            applied.append(f"{name}:failed")

    # C2b: what the doc held before a finalize verdict's counter reset, restored on a no-op.
    before = _safe(doc_counters, None) if v.finalize is not None else None
    if v.counters is not None:
        step("counters", lambda: _write_counters(v.counters, v.to_doc()))
    step("log", lambda: _log(v))
    if v.hir is not None:
        step(f"hir:{v.hir.code}", lambda: raise_hir(v.hir, v.readiness))
    if "digest" in v.effects:
        step("digest", schedule_digest)
    if v.finalize is not None:
        default_notes = None
        if v.outcome == "terminate_partial":     # C7
            from .completion_render import TERMINATE_NOTES, terminate_tags
            default_notes = _safe(lambda: TERMINATE_NOTES.format(tags=terminate_tags(v)), None)
        try:
            done = finalize_now(v.finalize[0], v.finalize[1], notes, default_notes)
        except Exception:
            done = None
        if done:
            applied.append("finalized")
        else:
            # C2b: lifecycle.complete did not record the completion (the scan is not running) —
            # the reply must not claim it, and the counters must not stay reset.
            applied.append("finalize_noop" if done is False else "finalized:failed")
            if before is not None and v.counters is not None:
                step("counters_restored", lambda: _write_counters(before))
    steering: tuple = ()
    if "steer" in v.effects:
        try:
            steering = _steer(v)
        except Exception:
            steering = ()
    return dataclasses.replace(v, applied=tuple(applied), steering=steering)


def _persist_graph() -> None:
    """Fix 5 (opt-in, SMITH_GRAPH_CROSSRUN=1): persist this target's recon asset map. File only."""
    try:
        from core.graph import build_graph, persist
        if persist.crossrun_enabled():
            persist.save_snapshot(build_graph(), (_sess().get() or {}).get("target", ""))
    except Exception:
        pass


def run(notes: str | None = None) -> C.Verdict:
    """session(action='complete'): the fixed sequence documented in the module docstring."""
    ss = _sess()
    ss.load_from_disk(force=True)
    pre = gather_pre()
    v = C.precheck(pre)
    if v is not None:
        return v if v.outcome in ("over", "paused") else apply(v, notes)
    try:
        from core.session import surface_ledger as _ledger
        _ledger.record_skipped_surfaces("budget/time")
    except Exception:
        pass
    v = C.nudge(pre)
    if v is not None:
        return apply(v, notes)
    _persist_graph()
    settle()
    return apply(C.decide(gather(pre)), notes)

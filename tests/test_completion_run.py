"""S5 — mcp_server.session_tools.completion_run: the one effect sequencer of complete().

Real tmp session (conftest-isolated paths); the graph engine is stubbed. Pins the fixed run()
order, that over writes nothing, the single assessment, and apply over hand-built Verdicts.
"""
from __future__ import annotations

import json

import pytest

import core.session as scan_session
import core.session.phases as ph
from core.session import completion as C
from core.session import readiness
import mcp_server.session_tools as st
from mcp_server.session_tools import completion_run as run_mod

WORKED = [{"skill": "web-exploit", "worked": True, "tools": ["http_request"], "tool_calls": 5}]


@pytest.fixture
def live(tmp_path, monkeypatch):
    for var in ("SMITH_OPERATOR_GATED_PHASES", "SMITH_OPERATOR_RESUME_ONLY", "SMITH_GRAPH_CROSSRUN"):
        monkeypatch.delenv(var, raising=False)
    from core import steering as steering_mod
    monkeypatch.setattr(steering_mod, "_STEERING_FILE", tmp_path / "steering_queue.json")
    monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
    saved = set(st._session_tools_called)
    st._session_tools_called.clear()
    scan_session.start("https://example.com")
    cur = scan_session.get()
    cur.update({"tools_called": ["nmap"], "gates": [], "deferred_gates": [],
                "skill_history": list(WORKED), "model_profile": "full"})
    scan_session._flush()
    yield cur
    scan_session._current = None
    st._session_tools_called.clear()
    st._session_tools_called.update(saved)


def _spy(monkeypatch, obj, name, calls, tag=None):
    real = getattr(obj, name)

    def spy(*a, **k):
        calls.append(tag or name)
        return real(*a, **k)
    monkeypatch.setattr(obj, name, spy)


def test_settle_order_restore_reconcile_then_one_advance(live, monkeypatch):
    calls: list = []
    _spy(monkeypatch, scan_session, "restore_gates", calls)
    _spy(monkeypatch, scan_session, "reconcile_worked_gates", calls)
    _spy(monkeypatch, readiness, "advance", calls)
    run_mod.run()
    assert calls == ["restore_gates", "reconcile_worked_gates", "advance"]


def test_over_writes_nothing(live, monkeypatch):
    live["status"] = "complete"
    scan_session._flush()
    for name in ("_flush", "trigger_intervention", "complete", "restore_gates"):
        monkeypatch.setattr(scan_session, name, lambda *a, **k: pytest.fail(f"{name} on over"))
    monkeypatch.setattr(readiness, "advance", lambda **k: pytest.fail("advance on over"))
    v = run_mod.run()
    assert v.outcome == "over" and v.applied == ()


def test_one_assessment_on_a_running_scan_two_when_not(live, monkeypatch):
    n = []
    real = readiness.assess

    def spy(snap=None):
        n.append(snap is None)
        return real(snap)
    monkeypatch.setattr(readiness, "assess", spy)
    inp = run_mod.gather(run_mod.gather_pre())
    assert n == [False] and inp.readiness is inp.final_readiness
    n.clear()
    live["status"] = "intervention_required"
    inp = run_mod.gather(run_mod.gather_pre())
    assert n == [False, True] and inp.readiness.obligations == ()   # the empty live view


def test_gather_pre_reads_the_policy_and_counters(live, monkeypatch):
    live.update({"depth": "thorough", "scan_mode": "benchmark", "analysis_passes": 4,
                 "surface_nudged": "fp",
                 "completion": {"attempts": 2, "passes": 1, "last_blocker_count": 5}})
    pre = run_mod.gather_pre()
    assert pre.status == "running"
    assert pre.policy.thorough and pre.policy.benchmark and pre.policy.deep_pivot
    # C3a: the doc is the store; passes take the max with the legacy mirror (Fix 6a)
    assert pre.counters == C.Counters(attempts=2, passes=4, last_blocker_count=5,
                                      surface_fingerprint="fp")


def _disk():
    return json.loads(scan_session._SESSION_FILE.read_text())


def _no_diagram_findings():
    from core import findings
    findings.FINDINGS_FILE.write_text(json.dumps({"findings": [], "diagrams": []}))


def test_blocked_counters_reach_the_doc_with_one_flush(live, monkeypatch):
    _no_diagram_findings()
    real_write, real_flush = run_mod._write_counters, scan_session._flush
    flushes_in_write = []

    def write(counters):
        n = []
        monkeypatch.setattr(scan_session, "_flush", lambda *a, **k: n.append(1) or real_flush())
        try:
            return real_write(counters)
        finally:
            monkeypatch.setattr(scan_session, "_flush", real_flush)
            flushes_in_write.append(len(n))
    monkeypatch.setattr(run_mod, "_write_counters", write)
    v = run_mod.run()
    assert v.outcome == "blocked" and v.counters.attempts == 1
    assert v.applied[0] == "counters" and flushes_in_write == [1]
    doc = _disk()
    assert doc["complete_attempts"] == 1 and doc["completion"]["attempts"] == 1   # H5
    assert st._complete_attempts == 1                  # the read-only view reads the doc


def test_counters_write_is_skipped_when_unchanged(live, monkeypatch):
    C.Counters(attempts=2).to_doc(live)
    scan_session._flush()
    monkeypatch.setattr(scan_session, "_flush", lambda *a, **k: pytest.fail("no-op flush"))
    assert run_mod._write_counters(C.Counters(attempts=2)) is False


def test_counter_globals_are_absent_from_the_package():
    # C3a: no process-global counters; the legacy names are a read-only __getattr__ view of the
    # doc. A stray assignment would create a real global shadowing the view — none may exist.
    for name in ("_complete_attempts", "_analysis_passes", "_last_blocker_count"):
        assert name not in vars(st), name


def test_counter_views_read_the_doc(live):
    C.Counters(attempts=3, passes=2, last_blocker_count=4).to_doc(live)
    assert (st._complete_attempts, st._analysis_passes, st._last_blocker_count) == (3, 2, 4)
    scan_session._current = None
    assert (st._complete_attempts, st._analysis_passes, st._last_blocker_count) == (0, 0, None)
    with pytest.raises(AttributeError):
        st._no_such_counter


def test_condensed_refund_is_persisted(live):                  # S0 row C3a flipped
    _no_diagram_findings()
    live["model_profile"] = "medium"
    C.Counters(attempts=2, last_blocker_count=3).to_doc(live)
    scan_session._flush()
    v = run_mod.run()
    assert v.outcome == "blocked" and v.counters.attempts == 1        # refunded (1 < 3 blockers)
    doc = _disk()
    assert doc["complete_attempts"] == 1 and doc["completion"]["attempts"] == 1
    assert doc["completion"]["last_blocker_count"] == len(v.blockers)


def test_clean_keep_working_reset_is_persisted(live, monkeypatch):   # S0 row C3a flipped
    monkeypatch.setattr(C, "collect", lambda inp: C.Collected(()))
    C.Counters(attempts=2, last_blocker_count=3).to_doc(live)
    scan_session._flush()
    v = run_mod.run()
    assert v.outcome == "keep_working"
    doc = _disk()
    assert doc["complete_attempts"] == 0 and doc["completion"]["attempts"] == 0
    assert doc["completion"]["last_blocker_count"] is None


def _escalate_once(live):
    """Drive the worker to HIR_FORCE_COMPLETE: three counted attempts on disk, then a 4th."""
    _no_diagram_findings()
    C.Counters(attempts=3).to_doc(live)
    scan_session._flush()
    v = run_mod.run()
    assert v.outcome == "escalate"
    doc = _disk()
    assert doc["status"] == "intervention_required"
    assert doc["completion"]["attempts"] == 4 and doc["completion"]["force_pending"] is True
    return doc


def test_epoch_reset_after_a_direct_doc_edit_resolution(live):     # S0 row C3a flipped
    """The control-plane route resolves the HIR by appending to intervention_history and
    flipping the status in the doc — no resolve_intervention, no shared process. The worker's
    next complete() must see the resolution and grant a fresh budget (not re-fire the HIR)."""
    doc = _escalate_once(live)
    iv = dict(doc["intervention"], resolved_at="now", resolution={"choice": "CONTINUE"})
    doc["intervention_history"] = list(doc.get("intervention_history") or []) + [iv]
    doc["intervention"] = None
    doc["status"] = "running"
    scan_session._SESSION_FILE.write_text(json.dumps(doc))   # another process wrote the doc
    v = run_mod.run()
    assert v.outcome == "blocked" and v.counters.attempts == 1        # fresh budget
    disk = _disk()
    assert disk["status"] == "running"
    assert disk["completion"]["attempts"] == 1 and disk["completion"]["force_epoch"] == 1
    assert disk["completion"]["force_pending"] is False


def test_epoch_reset_after_resolve_intervention(live):
    _escalate_once(live)
    scan_session.resolve_intervention("CONTINUE", "fix the cells")
    v = run_mod.run()
    assert v.outcome == "blocked" and v.counters.attempts == 1


def test_status_flip_fallback_without_a_history_entry(live):
    """A future resolver that flips the scan back to running WITHOUT appending to history still
    grants a fresh budget (the HIR raised from this count is no longer pending)."""
    doc = _escalate_once(live)
    doc.update(intervention=None, status="running")
    scan_session._SESSION_FILE.write_text(json.dumps(doc))
    v = run_mod.run()
    assert v.outcome == "blocked" and v.counters.attempts == 1


def test_other_hir_resolution_does_not_reset_the_count(live):
    _no_diagram_findings()
    C.Counters(attempts=2).to_doc(live)
    scan_session._flush()
    scan_session.trigger_intervention(code="HIR_AUTH_FAILURE", situation="x", tried=[],
                                      options=[])
    scan_session.resolve_intervention("REAUTH", "use admin:admin")
    v = run_mod.run()
    assert v.counters.attempts == 3                                   # unchanged + this attempt


# ── apply over hand-built verdicts ──────────────────────────────────────────────────────

SYN = readiness.Readiness(phase=ph.SYNTHESIS, enforce_deep=True)


def test_apply_escalate_raises_the_force_hir_with_stored_options(live, monkeypatch):
    seen = []
    monkeypatch.setattr(scan_session, "trigger_intervention",
                        lambda code, situation, tried, options: seen.append((code, options)))
    b = C.Blocker("diagram_missing", "d")
    v = C.Verdict("escalate", blockers=(b,), counters=C.Counters(attempts=4),
                  hir=C.force_complete_hir(1, 4), effects=frozenset({"steer"}))
    out = run_mod.apply(v)
    # C3b: the stored options are the em-dash ones the agent is shown (stored == displayed)
    assert seen == [("HIR_FORCE_COMPLETE", list(C.FORCE_COMPLETE_OPTIONS))]
    assert all(" — " in o and ":" not in o.split(" — ")[0] for o in seen[0][1])
    assert "hir:HIR_FORCE_COMPLETE" in out.applied


def test_apply_hold_signoff_facts_come_from_the_verdict_readiness(live, monkeypatch):
    seen = []
    monkeypatch.setattr(scan_session, "trigger_intervention",
                        lambda code, situation, tried, options: seen.append((code, tried)))
    monkeypatch.setattr(readiness, "assess", lambda snap=None: pytest.fail("no second assess"))
    run_mod.apply(C.Verdict("hold", hir=C.signoff_hir(), readiness=SYN, counters=C.Counters()))
    assert seen[0][0] == "HIR_COMPLETION_SIGNOFF"
    assert seen[0][1][0] == "phase reached: " + ph.phase_label(ph.SYNTHESIS)


def test_apply_finalize_completes_and_digests(live, monkeypatch):
    import mcp_server.session_tools.complete as cmod
    digests = []
    monkeypatch.setattr(cmod, "_schedule_digest_writeback_best_effort",
                        lambda: digests.append(1))
    v = C.Verdict("finalize", finalize=C.FINALIZE_PASSED, readiness=SYN, counters=C.Counters(),
                  effects=frozenset({"digest"}))
    out = run_mod.apply(v, notes="ignored until C15")
    assert scan_session.get()["status"] == "complete"
    assert scan_session.get()["stop_reason"] == "autonomous_saturated"
    assert digests == [1, 1] and "finalized" in out.applied


def _steer(*msgs):
    from core import steering as steering_mod
    codes = ("RESUME_REQUIRED", "COMPOSE_REQUIRED", "RESUME_TESTING")   # the queue dedups by code
    for (m, trig), code in zip(msgs, codes):
        steering_mod.steering_queue.add_directive(code=code, trigger=trig, message=m,
                                                  priority="high")
    return steering_mod.steering_queue


def test_apply_blocked_marks_all_steering_human_first(live):
    q = _steer(("other", "QA"), ("reply", "HUMAN_STEER"))
    b = C.Blocker("diagram_missing", "d")
    out = run_mod.apply(C.Verdict("blocked", blockers=(b,), counters=C.Counters(attempts=1),
                                  effects=frozenset({"steer"})))
    assert [s[3] for s in out.steering] == ["reply", "other"]
    assert q.get_pending() == []


def test_apply_keep_working_marks_every_directive(live):        # C14 (S0: only the first)
    q = _steer(("first", "QA"), ("second", "QA"))
    d = C.Directive(phase=ph.SYNTHESIS, readiness=SYN)
    out = run_mod.apply(C.Verdict("keep_working", directive=d, effects=frozenset({"steer"})))
    assert [s[3] for s in out.steering] == ["first", "second"]
    assert q.get_pending() == []


def test_apply_without_steer_effect_reads_no_steering(live):
    q = _steer(("first", "QA"))
    d = C.Directive(phase=ph.SYNTHESIS, readiness=SYN)
    out = run_mod.apply(C.Verdict("keep_working", directive=d))
    assert out.steering == () and len(q.get_pending()) == 1


def test_apply_steps_are_fail_soft(live, monkeypatch):
    monkeypatch.setattr(scan_session, "trigger_intervention",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    b = C.Blocker("diagram_missing", "d")
    out = run_mod.apply(C.Verdict("escalate", blockers=(b,), counters=C.Counters(attempts=4),
                                  hir=C.force_complete_hir(1, 4)))
    assert "hir:HIR_FORCE_COMPLETE:failed" in out.applied


async def test_dispatcher_threads_notes(live, monkeypatch):
    seen = []

    async def no_autoclose():
        return None
    monkeypatch.setattr(st, "_autoclose_crosscutting_best_effort", no_autoclose)
    monkeypatch.setattr(run_mod, "run", lambda notes=None: seen.append(notes) or C.Verdict("over"))
    out = await st._dispatch_async_action("complete", {"notes": "operator notes"})
    assert out.startswith("SCAN IS OVER") and seen == ["operator notes"]


# ── session(start) resume: the doc-held counters carry over (C3a, no globals) ──────────

def test_same_target_resume_carries_attempts_and_passes_into_the_new_doc(live):
    from mcp_server.session_tools import start as start_mod
    prior = {"scan_phase": "coverage",
             "completion": {"attempts": 2, "passes": 2, "force_epoch": 1, "last_blocker_count": 3,
                            "surface_fingerprint": "fp", "pass_mark": 9},
             "intervention_history": [{"code": "HIR_FORCE_COMPLETE",
                                       "resolution": {"choice": "CONTINUE"}}]}
    attempts, passes, phase = start_mod._prior_progress(prior)
    assert (attempts, passes, phase) == (2, 2, "coverage")
    start_mod._apply_classification_and_resume({}, True, attempts, passes, phase)
    disk = _disk()
    # only attempts + passes carry; the epoch is rebased on the NEW doc's (empty) history
    assert run_mod._counters(disk) == C.Counters(attempts=2, passes=2)
    assert disk["complete_attempts"] == 2 and disk["analysis_passes"] == 2
    assert disk["scan_phase"] == "coverage"


def test_resume_does_not_carry_a_count_the_operator_already_reset():
    from mcp_server.session_tools import start as start_mod
    prior = {"completion": {"attempts": 5, "passes": 1, "force_epoch": 0},
             "intervention_history": [{"code": "HIR_FORCE_COMPLETE",
                                       "resolution": {"choice": "CONTINUE"}}]}
    assert start_mod._prior_progress(prior)[:2] == (0, 1)


def test_fresh_start_seeds_zeroed_counters(live):
    doc = _disk()
    assert run_mod._counters(doc) == C.Counters()
    assert doc["completion"]["attempts"] == 0 and doc["analysis_passes"] == 0

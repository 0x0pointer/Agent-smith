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
    monkeypatch.setattr(st, "_complete_attempts", 0)
    monkeypatch.setattr(st, "_analysis_passes", 0)
    monkeypatch.setattr(st, "_last_blocker_count", None)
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
    monkeypatch.setattr(st, "_complete_attempts", 2)
    monkeypatch.setattr(st, "_last_blocker_count", 5)
    live.update({"depth": "thorough", "scan_mode": "benchmark", "analysis_passes": 4,
                 "surface_nudged": "fp"})
    pre = run_mod.gather_pre()
    assert pre.status == "running"
    assert pre.policy.thorough and pre.policy.benchmark and pre.policy.deep_pivot
    assert pre.counters == C.Counters(attempts=2, last_blocker_count=5, surface_fingerprint="fp")
    assert pre.legacy_doc_passes == 4


def test_blocked_counters_reach_the_doc_and_the_globals(live):
    from core import findings
    findings.FINDINGS_FILE.write_text(json.dumps({"findings": [], "diagrams": []}))
    v = run_mod.run()
    assert v.outcome == "blocked" and v.counters.attempts == 1
    doc = json.loads(scan_session._SESSION_FILE.read_text())
    assert doc["complete_attempts"] == 1 and st._complete_attempts == 1
    assert v.applied[0] == "counters"


# ── apply over hand-built verdicts ──────────────────────────────────────────────────────

SYN = readiness.Readiness(phase=ph.SYNTHESIS, enforce_deep=True)


def test_apply_escalate_raises_the_force_hir_with_stored_options(live, monkeypatch):
    seen = []
    monkeypatch.setattr(scan_session, "trigger_intervention",
                        lambda code, situation, tried, options: seen.append((code, options)))
    b = C.Blocker("diagram_missing", "d", legacy_text="NO DIAGRAM: x")
    v = C.Verdict("escalate", blockers=(b,), counters=C.Counters(attempts=4),
                  hir=C.force_complete_hir(1, 4), effects=frozenset({"steer"}))
    out = run_mod.apply(v)
    assert seen == [("HIR_FORCE_COMPLETE", list(C.FORCE_COMPLETE_OPTIONS_STORED))]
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
    b = C.Blocker("diagram_missing", "d", legacy_text="NO DIAGRAM: x")
    out = run_mod.apply(C.Verdict("blocked", blockers=(b,), counters=C.Counters(attempts=1),
                                  effects=frozenset({"steer"})))
    assert [s[3] for s in out.steering] == ["reply", "other"]
    assert q.get_pending() == []


def test_apply_keep_working_marks_only_the_first(live):        # C14 flips this
    q = _steer(("first", "QA"), ("second", "QA"))
    d = C.Directive(phase=ph.SYNTHESIS, readiness=SYN)
    out = run_mod.apply(C.Verdict("keep_working", directive=d, effects=frozenset({"steer"})))
    assert [s[3] for s in out.steering] == ["first", "second"]
    assert [x.message for x in q.get_pending()] == ["second"]


def test_apply_without_steer_effect_reads_no_steering(live):
    q = _steer(("first", "QA"))
    d = C.Directive(phase=ph.SYNTHESIS, readiness=SYN)
    out = run_mod.apply(C.Verdict("keep_working", directive=d))
    assert out.steering == () and len(q.get_pending()) == 1


def test_apply_steps_are_fail_soft(live, monkeypatch):
    monkeypatch.setattr(scan_session, "trigger_intervention",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    b = C.Blocker("diagram_missing", "d", legacy_text="NO DIAGRAM: x")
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

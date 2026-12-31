"""S3 — the pure completion decision: ``completion.precheck`` / ``nudge`` / ``decide`` / ``collect``.

Inputs are built directly (``Readiness`` from ``Obligation`` tuples, typed ``Blocker`` s) — no
engines, no session, no monkeypatching beyond swapping ``completion.collect`` / ``GATES``. Every
row mirrors a tests/test_completion_characterization.py row (tag in the test name / comment) with
ALL ``FIX_FLAGS`` off, plus a seeded property sweep: the decision never raises and every verdict
satisfies the invariants.
"""
from __future__ import annotations

import random

import pytest

from core.session import completion as C
from core.session import completion_gates as CG
from core.session import phases as ph
from core.session.readiness import Evidence, Obligation, Readiness

SYN, COV, EXP = ph.SYNTHESIS, ph.COVERAGE, ph.EXPLOIT


def R(phase=SYN, obs=()) -> Readiness:
    return Readiness(phase=phase, enforce_deep=True, obligations=tuple(obs))


def ob(kind="coverage_open", phase=COV, blocking=True, key="k") -> Obligation:
    return Obligation(kind=kind, phase=phase, key=key, blocking=blocking, why="w",
                      discharged_by="d")


def pol(**kw) -> C.Policy:
    return C.Policy(**kw)


WEAK = C.Policy(enforce_coverage=False, condensed=True)    # medium/small: no GATE / PHASE rows


def pre(**kw) -> C.PreInputs:
    base = dict(status="running", policy=pol(), counters=C.Counters())
    base.update(kw)
    return C.PreInputs(**base)


def inputs(**kw) -> C.CompletionInputs:
    base = dict(status="running", policy=pol(), counters=C.Counters(), readiness=R(),
                findings={"findings": [], "diagrams": ["d"]}, matrix={})
    base.update(kw)
    return C.CompletionInputs(**base)


def B(kind="diagram_missing", text=None, **kw) -> C.Blocker:
    return C.Blocker(kind, kind, legacy_text=text or f"{C.BLOCKER_SPEC[kind].tag}: x", **kw)


@pytest.fixture
def blocks(monkeypatch):
    """Make collect() return the given typed blockers."""
    def _set(*bs):
        monkeypatch.setattr(C, "collect", lambda inp: C.Collected(bs))
    return _set


@pytest.fixture(autouse=True)
def _flags_off(monkeypatch):
    for k in list(C.FIX_FLAGS):
        monkeypatch.setitem(C.FIX_FLAGS, k, False)


# ── precheck ────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("status", [None, "complete", "incomplete_with_unresolved_blockers",
                                    "limit_reached"])
def test_precheck_over_writes_nothing(status):            # S0 test_over_*
    v = C.precheck(pre(status=status))
    assert v.outcome == "over"
    assert v.counters is None and not v.effects and v.hir is None


def test_precheck_continues_on_a_running_scan():
    assert C.precheck(pre()) is None
    assert C.precheck(pre(status="intervention_required")) is None   # C6 off: not paused


def _hosts(*hs):
    return tuple(Evidence("host", h, True) for h in hs)


def test_deep_pivot_wall_blocks_uncounted():              # S0 test_danger_pending_hosts_*
    v = C.precheck(pre(policy=pol(deep_pivot=True, thorough=True),
                       deep_pivot_pending=_hosts("10.0.0.5", "10.0.0.6")))
    assert v.outcome == "blocked" and [b.kind for b in v.blockers] == ["deep_pivot"]
    assert v.blockers[0].legacy_text.startswith("DEEP-PIVOT")
    assert v.blockers[0].count == 2
    assert v.counters == C.Counters()                               # C11 off: not counted
    assert "steer" in v.effects


def test_deep_pivot_wall_escalates_on_a_stale_count():    # S0 test_danger_wall_fires_hir_*
    v = C.precheck(pre(policy=pol(deep_pivot=True), counters=C.Counters(attempts=4),
                       deep_pivot_pending=_hosts("10.0.0.5")))
    assert v.outcome == "escalate" and v.hir.code == "HIR_FORCE_COMPLETE"
    assert v.counters.attempts == 4                                  # not incremented
    assert v.counters.force_pending is True          # remembered for the epoch fallback (C3a)


def test_deep_pivot_off_or_nothing_pending_is_no_wall():
    assert C.precheck(pre(deep_pivot_pending=_hosts("10.0.0.5"))) is None
    assert C.precheck(pre(policy=pol(deep_pivot=True))) is None


# ── nudge ───────────────────────────────────────────────────────────────────────────────

GAP = C.SurfaceGap("fp1", (Evidence("skill", "ai-redteam", False),),
                   legacy_text="COVER UNCOVERED SURFACE BEFORE COMPLETING — x")


def test_nudge_once_per_fingerprint():                    # S0 test_nudge_once_then_proceed
    v = C.nudge(pre(surface=GAP))
    assert v.outcome == "blocked" and [b.kind for b in v.blockers] == ["surface_uncovered"]
    # C3a: the bound is the persisted fingerprint in the counters (no separate mark_nudged write)
    assert v.effects == frozenset({"steer"}) and v.counters.surface_fingerprint == "fp1"
    assert v.counters.attempts == 0
    assert C.nudge(pre(surface=GAP, counters=C.Counters(surface_fingerprint="fp1"))) is None
    assert C.nudge(pre()) is None


def test_nudge_reads_the_current_attempts_on_the_ladder():
    # Legacy parity: the nudge goes through the same blocked-response builder, so a stale count
    # escalates it too (never incremented).
    v = C.nudge(pre(surface=GAP, counters=C.Counters(attempts=4)))
    assert v.outcome == "escalate" and v.counters.attempts == 4


# ── decide: thorough ────────────────────────────────────────────────────────────────────

def test_thorough_pass_below_the_floor(blocks):           # S0 test_thorough_pass_1_and_2_of_3
    blocks(B())
    v = C.decide(inputs(policy=pol(thorough=True, min_passes=3), readiness=R(EXP)))
    assert v.outcome == "keep_working" and v.directive.thorough_pass == (1, 3)
    assert v.counters.passes == 1
    assert v.counters.attempts == 0 and not v.effects


def test_thorough_reconciles_up_to_the_doc_passes():      # S0 test_thorough_reconciles_doc_passes
    # Fix 6a is a property of Counters.from_doc (C3a): the passes are the max of the sub-dict and
    # the legacy analysis_passes mirror.
    c = C.Counters.from_doc({"completion": {"passes": 0}, "analysis_passes": 1})
    v = C.decide(inputs(policy=pol(thorough=True, min_passes=3), counters=c))
    assert v.directive.thorough_pass == (2, 3) and v.counters.passes == 2


def test_thorough_medium_floor(blocks):                   # S0 test_thorough_medium_1_of_2
    v = C.decide(inputs(policy=pol(thorough=True, min_passes=2, condensed=True),
                        readiness=R(EXP), whitebox=True))
    assert v.directive.thorough_pass == (1, 2) and v.directive.whitebox is True


def test_thorough_post_floor_finalizes_without_collecting(monkeypatch):   # S0 row C1
    monkeypatch.setattr(C, "collect", lambda inp: pytest.fail("thorough must not collect (C1 off)"))
    v = C.decide(inputs(policy=pol(thorough=True, min_passes=3),
                        counters=C.Counters(passes=2, attempts=2, last_blocker_count=3)))
    assert v.outcome == "finalize" and v.finalize == ("passed", "autonomous_saturated")
    assert v.counters == C.Counters()                                # finalize zeroes them all
    assert v.effects == frozenset()


def test_thorough_post_floor_keeps_working_unsaturated():
    v = C.decide(inputs(policy=pol(thorough=True, min_passes=1), readiness=R(COV, [ob()])))
    assert v.outcome == "keep_working" and v.directive.thorough_pass is None
    assert v.effects == frozenset()                                  # no steering, no digest


def test_thorough_post_floor_holds_for_an_attending_operator():
    v = C.decide(inputs(policy=pol(thorough=True, min_passes=1, operator_attended=True)))
    assert v.outcome == "hold" and v.hir.code == "HIR_COMPLETION_SIGNOFF"
    assert v.counters.passes == 1


# ── decide: standard ────────────────────────────────────────────────────────────────────

def test_standard_blocked_counts_the_attempt(blocks):     # S0 test_standard_full_wall_*
    blocks(B("qa_alert", "QA BLOCKER [X]: m"), B())
    v = C.decide(inputs(counters=C.Counters(passes=2)))
    assert v.outcome == "blocked"
    assert [b.kind for b in v.blockers] == ["qa_alert", "diagram_missing"]   # collection order
    assert v.counters == C.Counters(attempts=1, passes=2)
    assert v.effects == frozenset({"steer"})


def test_condensed_refund_and_last_count(blocks):         # S0 test_condensed_refund_* (C3a)
    blocks(B(), B("spider_missing"))
    v = C.decide(inputs(policy=pol(condensed=True),
                        counters=C.Counters(attempts=1, last_blocker_count=3)))
    assert v.outcome == "blocked"
    # refunded, and (C3a) the refunded count is what apply persists
    assert v.counters == C.Counters(attempts=1, last_blocker_count=2)
    v2 = C.decide(inputs(policy=pol(condensed=True),
                         counters=C.Counters(attempts=1, last_blocker_count=2)))
    assert v2.counters.attempts == 2                                 # stuck: no refund


def test_full_profile_keeps_the_last_count(blocks):
    blocks(B())
    v = C.decide(inputs(counters=C.Counters(last_blocker_count=7)))
    assert v.counters.last_blocker_count == 7


def test_fourth_attempt_escalates_with_colon_options(blocks):   # S0 row C3b
    blocks(B())
    v = C.decide(inputs(counters=C.Counters(attempts=3)))
    assert v.outcome == "escalate" and v.counters.attempts == 4
    assert v.counters.force_pending is True
    assert v.hir.code == "HIR_FORCE_COMPLETE"
    assert [o.split(":")[0] for o in v.hir.options] == ["CONTINUE", "SKIP_CELLS",
                                                        "REDUCE_SCOPE", "ACCEPT_PARTIAL"]
    assert v.hir.facts == tuple(f"complete() attempt {i}/4" for i in range(1, 5))


def test_benchmark_escalates_too(blocks):                 # S0 row C7
    blocks(B())
    v = C.decide(inputs(policy=pol(benchmark=True), counters=C.Counters(attempts=3)))
    assert v.outcome == "escalate"


def test_adjudication_blocker_logs_the_directive(blocks):
    blocks(B("adjudication_pending", "ADJUDICATION REQUIRED — x"))
    assert "log_adjudication" in C.decide(inputs()).effects


def test_clean_keep_working_resets_the_counters():        # S0 test_clean_keep_working_* (C3a)
    v = C.decide(inputs(readiness=R(EXP, [ob("hunt_not_started", EXP)]), policy=WEAK,
                        counters=C.Counters(attempts=2, last_blocker_count=3)))
    assert v.outcome == "keep_working" and v.directive.phase == EXP
    # C3a: the clean reset is the persisted value (the legacy doc kept the incremented 3)
    assert v.counters == C.Counters()
    assert v.effects == frozenset({"digest", "steer"})


def test_keep_working_counts_pending_cells():
    m = {"matrix": [{"status": "pending"}, {"status": "tested_clean"}, "junk"]}
    v = C.decide(inputs(readiness=R(COV, [ob()]), matrix=m, policy=WEAK))
    assert v.directive.pending_cells == 1


def test_clean_saturated_finalizes():                     # S0 test_saturated_unattended_finalizes
    v = C.decide(inputs(counters=C.Counters(attempts=1, passes=1)))
    assert v.outcome == "finalize" and v.finalize == ("passed", "autonomous_saturated")
    assert v.counters == C.Counters()
    assert v.effects == frozenset({"digest"})


def test_attended_hold_signoff_cycle():                   # S0 test_attended_hold_signoff_cycle
    attended = pol(operator_attended=True)
    v1 = C.decide(inputs(policy=attended))
    assert v1.outcome == "hold" and v1.hir.code == "HIR_COMPLETION_SIGNOFF"
    assert v1.hir.options == C.SIGNOFF_OPTIONS and v1.counters.attempts == 1
    v2 = C.decide(inputs(policy=attended, intervention_pending=True))
    assert v2.outcome == "hold" and v2.hir is None                   # idempotent
    v3 = C.decide(inputs(policy=attended, signed_off_complete=True))
    assert v3.outcome == "finalize"


def test_finalize_is_judged_on_the_final_readiness():     # S0 row C2b
    # A non-running scan: the live view is EMPTY (phase from the doc) but finalize is judged on
    # the full snapshot.
    v = C.decide(inputs(status="intervention_required", readiness=R(SYN),
                        final_readiness=R(SYN, [ob()])))
    assert v.outcome == "keep_working"
    v2 = C.decide(inputs(status="intervention_required", readiness=R(EXP), final_readiness=R(),
                         policy=WEAK))
    assert v2.outcome == "finalize" and v2.readiness.finalize_eligible


def test_signed_off_complete_reads_the_latest_signoff():
    hist = [{"code": "HIR_COMPLETION_SIGNOFF", "resolution": {"choice": "COMPLETE — x"}},
            {"code": "HIR_FORCE_COMPLETE", "resolution": {"choice": "CONTINUE"}}]
    assert C.signed_off_complete({"intervention_history": hist}) is True
    hist.append({"code": "HIR_COMPLETION_SIGNOFF", "resolution": {"choice": "KEEP_GOING"}})
    assert C.signed_off_complete({"intervention_history": hist}) is False
    assert C.signed_off_complete(None) is False and C.signed_off_complete({}) is False


# ── collect: the real GATES walk ────────────────────────────────────────────────────────

CELL_UNTOOLED = {"id": "c1", "endpoint_id": "e1", "param": "q", "param_type": "query",
                 "injection_type": "sqli", "status": "tested_clean", "notes": ""}


def _kinds(inp):
    return [b.kind for b in C.collect(inp)]


def test_collect_clean_inputs_yield_nothing():
    assert _kinds(inputs()) == []


def test_collect_ctf_exempts_empty_matrix_and_phase():    # S0 test_ctf_exemptions
    empty = {"meta": {"total_cells": 0}, "matrix": []}
    web = frozenset({"httpx", "spider"})
    owed = R(COV, (ob("coverage_empty", COV),))
    assert _kinds(inputs(readiness=owed, matrix=empty, effective_tools=web)) == [
        "phase_open", "coverage_empty_matrix"]
    assert _kinds(inputs(readiness=owed, matrix=empty, effective_tools=web,
                         policy=pol(ctf=True))) == []
    # C9: nothing owed in the phase on a non-gated run -> no phase_open blocker (degraded note)
    assert _kinds(inputs(readiness=R(COV), matrix=empty, effective_tools=web)) == [
        "coverage_empty_matrix"]


def test_collect_phase_a_skips_coverage_and_integrity():  # S0 test_phase_a_skips_*
    m = {"meta": {"total_cells": 1}, "matrix": [CELL_UNTOOLED], "endpoints": []}
    weak = pol(enforce_coverage=False, condensed=True)
    assert _kinds(inputs(readiness=R(EXP), matrix=m, policy=weak)) == []
    assert "integrity_untooled" in _kinds(inputs(readiness=R(COV), matrix=m, policy=weak))


def test_collect_a_raising_row_is_fail_soft(monkeypatch):
    def boom(inp):
        raise RuntimeError("row broke")
    rows = (CG.Gate("diagram_missing", lambda inp: True, boom),) + CG.GATES
    monkeypatch.setattr(CG, "GATES", rows)
    got = C.collect(inputs(findings={"findings": [], "diagrams": []}))
    assert [b.kind for b in got] == ["diagram_missing"]               # the real row still fires
    assert got.degraded == ("diagram_missing",)
    v = C.decide(inputs(findings={"findings": [], "diagrams": []}))
    assert v.outcome == "blocked" and "diagram_missing" in v.degraded


def test_decide_is_total(monkeypatch):
    monkeypatch.setattr(C, "collect", lambda inp: 1 / 0)
    v = C.decide(inputs())
    assert v.outcome == "keep_working" and v.degraded == ("decide",)
    assert v.counters is None and v.finalize is None


# ── property sweep ──────────────────────────────────────────────────────────────────────

KINDS = list(C.BLOCKER_SPEC)
PHASES = [EXP, COV, SYN]


def _random_blocker(rng):
    kind = rng.choice(KINDS)
    variant = rng.choice(["A", "B"]) if kind == "phase_open" else ""
    return C.Blocker(kind, f"{kind}:{rng.randint(0, 9)}", variant=variant,
                     legacy_text=rng.choice([None, "x"]))


def _random_inputs(rng):
    policy = C.Policy(enforce_coverage=rng.random() < .5, condensed=rng.random() < .5,
                      thorough=rng.random() < .4, min_passes=rng.choice([1, 2, 3]),
                      deep_pivot=rng.random() < .3, benchmark=rng.random() < .3,
                      operator_attended=rng.random() < .3, ctf=rng.random() < .2)
    counters = C.Counters(attempts=rng.randint(0, 6), passes=rng.randint(0, 4),
                          last_blocker_count=rng.choice([None, 0, 1, 3, 9]),
                          surface_fingerprint=rng.choice([None, "fp1", "fp2"]))
    obs = [ob(rng.choice(["coverage_open", "high_unpursued", "unevaluated"]),
              rng.choice(PHASES[:2]), rng.random() < .7, key=str(i))
           for i in range(rng.randint(0, 3))]
    r = R(rng.choice(PHASES), obs)
    return dict(
        status=rng.choice([None, "running", "running", "intervention_required", "complete"]),
        policy=policy, counters=counters, readiness=r,
        final_readiness=rng.choice([None, R(SYN), r]),
        deep_pivot_pending=_hosts(*rng.sample(["10.0.0.1", "10.0.0.2", "a b"], rng.randint(0, 2))),
        surface=rng.choice([None, GAP, C.SurfaceGap(None), C.SurfaceGap("fp2", (), None)]),
        signed_off_complete=rng.random() < .3,
        intervention_pending=rng.random() < .3, whitebox=rng.random() < .5,
        findings=rng.choice([{}, {"findings": "junk"}, {"findings": [], "diagrams": []}]),
        matrix=rng.choice([{}, {"matrix": None}, {"meta": {"total_cells": 0}, "matrix": []}]),
        effective_tools=frozenset(rng.sample(["httpx", "spider", "garak", "nmap"],
                                             rng.randint(0, 3))),
        qa_alerts=tuple(C.QaAlert(rng.choice(["X", "bad code!"]), "m")
                        for _ in range(rng.randint(0, 2))),
    )


@pytest.mark.parametrize("seed", range(400))
def test_property_sweep_never_raises_and_holds_invariants(seed, monkeypatch):
    rng = random.Random(seed)
    kw = _random_inputs(rng)
    if rng.random() < .5:   # half the sweep injects random typed blockers instead of the rows
        bs = tuple(_random_blocker(rng) for _ in range(rng.randint(0, 4)))
        monkeypatch.setattr(C, "collect", lambda inp: C.Collected(bs))
    pre_kw = {k: kw[k] for k in ("status", "policy", "counters", "deep_pivot_pending",
                                 "surface")}
    p = C.PreInputs(**pre_kw)
    for v in (C.precheck(p), C.nudge(p)):
        assert v is None or isinstance(v, C.Verdict)
    v = C.decide(C.CompletionInputs(**kw))
    assert isinstance(v, C.Verdict)          # __post_init__ enforced I1/I2/I5
    if v.outcome in ("blocked", "escalate", "terminate_partial"):
        assert v.blockers and v.counters is not None
    if kw["policy"].thorough:
        passes = kw["counters"].passes + 1
        assert v.outcome != "escalate"       # the thorough path never escalates (flags off)
        if passes < kw["policy"].min_passes:
            assert v.outcome == "keep_working" and v.directive.thorough_pass is not None
    if v.outcome == "finalize":
        assert v.readiness.finalize_eligible

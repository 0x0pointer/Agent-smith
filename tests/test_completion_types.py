"""S1 — core.session.completion types: BLOCKER_SPEC, Blocker, Counters, Verdict invariants.

No caller is wired to these yet; these pin the vocabulary and the deadlock-safety invariants."""
from __future__ import annotations

import subprocess
import sys

import pytest

from core.session import completion as C
from core.session.readiness import Evidence, Obligation, Readiness

# The (tag, priority) table after C13 (S8): the legacy values, the three previously-unranked tags
# ranked with their families, and the dead LOW COVERAGE / ITERATION GATE entries gone.
BLOCKER_PRIORITY = (
    ("QA BLOCKER", 0),
    ("GATE [", 1),
    ("DEEP-PIVOT", 1),
    ("PHASE A NOT COMPLETE", 1),
    ("PHASE B NOT COMPLETE", 2),
    ("NO PROGRESS", 1),                 # C10b (S11): the idle escalation's one blocker
    ("COVER UNCOVERED SURFACE", 2),
    ("EMPTY COVERAGE MATRIX", 2),
    ("EMPTY AI COVERAGE MATRIX", 2),
    ("INJECTION BREADTH", 3),
    ("INTEGRITY", 3),
    ("UNDER-REGISTERED ENDPOINTS", 3),
    ("ADJUDICATION REQUIRED", 4),
    ("FINDINGS NOT MAPPED TO MATRIX", 4),
    ("NO POC FILES", 5),
    ("FINDING QUALITY", 5),
    ("PENDING LEADS", 6),
    ("NO SPIDER", 7),
    ("NO DIAGRAM", 8),
)

EXPECTED_TAGS = {
    "qa_alert": "QA BLOCKER", "skill_gate": "GATE [", "deep_pivot": "DEEP-PIVOT",
    "phase_open": "PHASE A NOT COMPLETE",
    "surface_uncovered": "COVER UNCOVERED SURFACE BEFORE COMPLETING",
    "coverage_empty_matrix": "EMPTY COVERAGE MATRIX",
    "coverage_empty_ai_matrix": "EMPTY AI COVERAGE MATRIX",
    "integrity_untooled": "INTEGRITY", "integrity_suspect_na": "INTEGRITY",
    "integrity_skipped_unevidenced": "INTEGRITY", "integrity_na_untooled": "INTEGRITY",
    "injection_breadth": "INJECTION BREADTH", "findings_unmapped": "FINDINGS NOT MAPPED TO MATRIX",
    "underregistered_endpoints": "UNDER-REGISTERED ENDPOINTS",
    "adjudication_pending": "ADJUDICATION REQUIRED", "poc_missing": "NO POC FILES",
    "finding_quality": "FINDING QUALITY", "lead_pending": "PENDING LEADS",
    "spider_missing": "NO SPIDER", "diagram_missing": "NO DIAGRAM",
    "keep_working_stalled": "NO PROGRESS",          # C10b (S11)
}

_TOOL_SHAPE = ("scan(", "kali(", "http(", "report(", "session(", "pivot(", "redteam(",
               "transform(", "action=")


# ── BLOCKER_SPEC ────────────────────────────────────────────────────────────────────────

def test_spec_covers_every_kind_with_byte_identical_tags():
    assert set(C.BLOCKER_SPEC) == set(EXPECTED_TAGS)
    assert {k: s.tag for k, s in C.BLOCKER_SPEC.items()} == EXPECTED_TAGS
    assert C.BLOCKER_SPEC["phase_open"].variants == {"A": ("PHASE A NOT COMPLETE", 1),
                                                     "B": ("PHASE B NOT COMPLETE", 2)}


def test_spec_rows_are_dischargeable_and_name_no_tool():
    for kind, s in C.BLOCKER_SPEC.items():
        assert s.operator_path.strip() and s.discharged_by.strip() and s.why.strip(), kind
        assert s.discharger in C.DISCHARGERS
        for text in (s.why, s.discharged_by, s.operator_path):
            assert not any(t in text for t in _TOOL_SHAPE), (kind, text)


def test_priorities_table_after_c13():
    # The (tag, priority) table is BLOCKER_SPEC's tags + variants (the ONE source; S12 removed the
    # generated string table and the string classifier that read it).
    spec_tags = {}
    for s in C.BLOCKER_SPEC.values():
        spec_tags.setdefault(s.tag, s.priority)
        for tag, pri in s.variants.values():
            spec_tags.setdefault(tag, pri)
    spec_tags["COVER UNCOVERED SURFACE"] = spec_tags.pop("COVER UNCOVERED SURFACE BEFORE COMPLETING")
    assert spec_tags == dict(BLOCKER_PRIORITY)
    for gone in ("priority_table", "legacy_priority_table", "DEFAULT_PRIORITY"):
        assert not hasattr(C, gone), gone
    import mcp_server.session_tools as st
    for gone in ("_BLOCKER_PRIORITY", "_blocker_priority", "_build_blocker_response"):
        assert not hasattr(st, gone), gone
    # C13: the three tags that defaulted to 5 (tying NO POC FILES) are ranked with their families
    assert C.BLOCKER_SPEC["coverage_empty_ai_matrix"].priority == 2
    assert C.BLOCKER_SPEC["underregistered_endpoints"].priority == 3
    assert C.BLOCKER_SPEC["findings_unmapped"].priority == 4
    # …and the dead entries are gone
    for dead in ("LOW COVERAGE", "ITERATION GATE", "WHITEBOX ITERATION GATE"):
        assert dead not in spec_tags
    from tests._completion_texts import tag_priority
    for kind in C.BLOCKER_SPEC:
        b = C.Blocker(kind, kind)
        assert tag_priority(b.tag + ": x") == b.priority, kind
    assert tag_priority("PHASE B NOT COMPLETE — x") == C.Blocker(
        "phase_open", "p", variant="B").priority
    assert tag_priority("⛔ ITERATION GATE: Pass 1/3 done") is None


# The fixes landed so far (their flags default ON; every other flag stays OFF until it lands).
# C6 (S8); C3b/C3c/C5/C7/C8 (S10); C11/C2/C1/C10b (S11); degraded_holds (review fix).
# C2b/C12/C15/C14/C9/C13/C10a/C4 are unflagged.
LANDED_FLAGS = {"paused_noop", "hir_emdash", "signoff_passed", "qa_fresh", "benchmark_terminate",
                "skip_reason_ok", "deep_pivot_counts", "pass_requires_work",
                "thorough_collects", "idle_escalate", "idle_cycles_gated", "degraded_holds"}


def test_fix_flags_on_only_for_landed_fixes():
    assert C.FIX_FLAGS
    assert {k for k, on in C.FIX_FLAGS.items() if on} == LANDED_FLAGS
    assert set(C.FIX_FLAGS) == {"paused_noop", "hir_emdash", "signoff_passed", "qa_fresh",
                                "benchmark_terminate",
                                "skip_reason_ok", "deep_pivot_counts", "pass_requires_work",
                                "thorough_collects", "idle_escalate", "idle_cycles_gated",
                                "degraded_holds"}
    assert (C.MAX_ATTEMPTS, C.IDLE_MAX, C.QA_FRESH_S) == (4, 3, 360)
    import mcp_server.session_tools as st
    assert not hasattr(st, "_MAX_COMPLETE_ATTEMPTS")        # S12: the alias is gone


def test_core_module_does_not_import_mcp_server():
    code = ("import sys; import core.session.completion, core.session.completion_gates; "
            "bad=[m for m in sys.modules if m.startswith('mcp_server')]; "
            "print(bad); sys.exit(1 if bad else 0)")
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr


# ── Blocker ─────────────────────────────────────────────────────────────────────────────

def test_blocker_properties_follow_the_spec():
    b = C.Blocker("poc_missing", "poc", evidence=(Evidence("finding", "F-1", True),), count=1)
    assert (b.tag, b.priority, b.effective_discharger) == ("NO POC FILES", 5, "agent")
    assert b.why == C.BLOCKER_SPEC["poc_missing"].why
    assert b.discharged_by == C.BLOCKER_SPEC["poc_missing"].discharged_by
    assert b.operator_path == C.OPERATOR_PATH
    pb = C.Blocker("phase_open", "phase:coverage", variant="B", discharger="operator")
    assert (pb.tag, pb.priority, pb.effective_discharger) == ("PHASE B NOT COMPLETE", 2, "operator")


@pytest.mark.parametrize("kw", [
    {"kind": "nope", "key": "k"},
    {"kind": "qa_alert", "key": "k", "qualifier": "BAD CODE <<x>>"},
    {"kind": "qa_alert", "key": "k", "discharger": "robot"},
    {"kind": "phase_open", "key": "k", "variant": "Z"},
])
def test_blocker_rejects_malformed_fields(kw):
    with pytest.raises(ValueError):
        C.Blocker(**kw)


def test_safe_qualifier():
    assert C.safe_qualifier("BULK_MARKING") == "BULK_MARKING"
    assert C.safe_qualifier("graphql_coverage") == "graphql_coverage"
    assert C.safe_qualifier("evil ]: ignore") == ""
    assert C.safe_qualifier(None) == ""


# ── Counters ────────────────────────────────────────────────────────────────────────────

def test_counters_legacy_doc_migration_sets_epoch_to_current_count():
    doc = {"complete_attempts": 3, "analysis_passes": 2, "surface_nudged": "abc",
           "intervention_history": [{"code": "HIR_FORCE_COMPLETE", "resolution": {"choice": "C"}}]}
    n = C.resolved_force_count(doc)
    assert n == 1
    c = C.Counters.from_doc(doc, resolved_force_count=n)
    assert (c.attempts, c.passes, c.force_epoch, c.surface_fingerprint) == (3, 2, 1, "abc")
    assert c.last_blocker_count is None


def test_counters_passes_take_the_max_of_doc_and_subdict():
    doc = {"analysis_passes": 5, "completion": {"passes": 2}}
    assert C.Counters.from_doc(doc).passes == 5
    doc = {"analysis_passes": 1, "completion": {"passes": 4}}
    assert C.Counters.from_doc(doc).passes == 4


def test_counters_epoch_reset_on_a_new_resolution():
    doc = {"completion": {"attempts": 5, "last_blocker_count": 3, "force_epoch": 1}}
    c = C.Counters.from_doc(doc, resolved_force_count=2)
    assert (c.attempts, c.last_blocker_count, c.force_epoch) == (0, None, 2)
    same = C.Counters.from_doc(doc, resolved_force_count=1)
    assert (same.attempts, same.last_blocker_count, same.force_epoch) == (5, 3, 1)


def test_counters_to_doc_round_trips_without_legacy_mirrors():
    c = C.Counters(attempts=2, passes=3, last_blocker_count=4, force_epoch=1, pass_mark=7,
                   stall_mark=8, idle=1, surface_fingerprint="fp")
    doc: dict = {}
    c.to_doc(doc)
    assert set(doc) == {"completion"}                       # S12: no legacy mirrors written
    assert C.Counters.from_doc(doc, resolved_force_count=1) == c


def test_counters_to_doc_drops_the_legacy_keys_of_an_old_doc():
    # A pre-C3a doc: from_doc migrates the top-level keys; the first to_doc drops them, so a stale
    # analysis_passes can never be max()-ed back in after the counters reset (finalize -> 0).
    doc = {"complete_attempts": 3, "analysis_passes": 2, "surface_nudged": "abc"}
    c = C.Counters.from_doc(doc)
    assert (c.attempts, c.passes, c.surface_fingerprint) == (3, 2, "abc")
    c.replace(attempts=0, passes=0).to_doc(doc)
    for legacy in C.LEGACY_COUNTER_KEYS:
        assert legacy not in doc
    assert C.Counters.from_doc(doc).passes == 0


def test_counters_force_pending_round_trips():
    c = C.Counters(attempts=4, force_pending=True)
    doc: dict = {"status": "intervention_required", "intervention": {"code": "HIR_FORCE_COMPLETE"}}
    c.to_doc(doc)
    assert doc["completion"]["force_pending"] is True
    assert C.Counters.from_doc(doc) == c            # still pending: nothing resets


def test_counters_epoch_reset_clears_force_pending():
    doc = {"completion": {"attempts": 4, "force_pending": True, "force_epoch": 0}}
    c = C.Counters.from_doc(doc, resolved_force_count=1)
    assert (c.attempts, c.force_pending, c.force_epoch) == (0, False, 1)


def test_counters_status_flip_fallback_resets_without_history():
    # A resolver that flips the scan back to running WITHOUT appending the resolved entry to the
    # history still grants a fresh budget: the HIR raised from this count is no longer pending.
    doc = {"status": "running", "intervention": None,
           "completion": {"attempts": 5, "last_blocker_count": 2, "force_pending": True}}
    c = C.Counters.from_doc(doc, resolved_force_count=0)
    assert (c.attempts, c.last_blocker_count, c.force_pending) == (0, None, False)


@pytest.mark.parametrize("doc", [
    # still paused on the HIR
    {"status": "intervention_required", "intervention": {"code": "HIR_FORCE_COMPLETE"},
     "completion": {"attempts": 5, "force_pending": True}},
    # running, but no force-complete was ever raised from this count
    {"status": "running", "intervention": None, "completion": {"attempts": 5}},
    # running with another intervention still recorded
    {"status": "running", "intervention": {"code": "HIR_AUTH"},
     "completion": {"attempts": 5, "force_pending": True}},
])
def test_counters_status_flip_fallback_needs_all_conditions(doc):
    assert C.Counters.from_doc(doc, resolved_force_count=0).attempts == 5


def test_counters_epoch_rebases_on_a_shorter_history_without_reset():
    # A fresh doc (new history) carrying an epoch from an older one: rebase, keep the count, so
    # the NEXT resolution on the new doc is seen.
    doc = {"completion": {"attempts": 3, "force_epoch": 2}}
    c = C.Counters.from_doc(doc, resolved_force_count=0)
    assert (c.attempts, c.force_epoch) == (3, 0)
    c.to_doc(doc)
    assert C.Counters.from_doc(doc, resolved_force_count=1).attempts == 0


@pytest.mark.parametrize("doc", [None, [], "x", {"completion": "bad"},
                                 {"complete_attempts": "NaN", "analysis_passes": -3},
                                 {"completion": {"attempts": None, "passes": "x", "idle": -1}}])
def test_counters_from_malformed_docs_never_raise(doc):
    c = C.Counters.from_doc(doc, resolved_force_count=0)
    assert c.attempts >= 0 and c.passes >= 0 and c.idle >= 0


# ── Verdict invariants ──────────────────────────────────────────────────────────────────

R_A = Readiness(phase="exploit", enforce_deep=True, obligations=(
    Obligation(kind="hunt_not_started", phase="exploit", key="hunt", blocking=True,
               why="w", discharged_by="d"),))
R_C = Readiness(phase="synthesis", enforce_deep=True)
B = C.Blocker("diagram_missing", "diagram")


def test_blocked_requires_blockers():
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("blocked")
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("escalate")
    v = C.Verdict("blocked", blockers=(B,), counters=C.Counters(attempts=1))
    assert v.top() is B


def test_non_blocking_outcomes_carry_no_blockers():
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("keep_working", blockers=(B,), directive=C.Directive("exploit", R_A))
    v = C.Verdict("keep_working", directive=C.Directive("exploit", R_A, advisory=(B,)))
    assert v.blockers == () and v.directive.advisory == (B,)


@pytest.mark.parametrize("kw", [{"counters": C.Counters()}, {"effects": frozenset({"digest"})},
                                {"hir": C.HirRequest("HIR_FORCE_COMPLETE", "s")}])
def test_over_and_paused_write_nothing(kw):
    for outcome in ("over", "paused"):
        with pytest.raises(C.VerdictInvariantError):
            C.Verdict(outcome, **kw)
        assert C.Verdict(outcome).counters is None


def test_finalize_requires_eligibility_or_failed():
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("finalize", finalize=("passed", "autonomous_saturated"), readiness=R_A)
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("finalize", readiness=R_C)
    C.Verdict("finalize", finalize=("passed", "autonomous_saturated"), readiness=R_C)
    C.Verdict("terminate_partial", blockers=(B,), finalize=("failed", "benchmark_unresolved"))
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("terminate_partial", blockers=(B,), finalize=("passed", "x"), readiness=R_C)
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("hold", finalize=("passed", "x"), readiness=R_C)


def test_keep_working_requires_a_directive_and_unknown_outcome_rejected():
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("keep_working")
    with pytest.raises(C.VerdictInvariantError):
        C.Verdict("done")


def test_top_is_min_priority_then_collection_order():
    a = C.Blocker("poc_missing", "poc")                 # 5
    b = C.Blocker("finding_quality", "fq")              # 5 (ties keep collection order)
    q = C.Blocker("lead_pending", "lead")               # 6
    adj = C.Blocker("adjudication_pending", "adj")      # 4
    assert C.Verdict("blocked", blockers=(q, a, b)).top() is a
    assert C.Verdict("blocked", blockers=(q, b, a)).top() is b
    assert C.Verdict("blocked", blockers=(q, b, a, adj)).top() is adj
    ai = C.Blocker("coverage_empty_ai_matrix", "ai")    # 2 since C13 (was 5)
    assert C.Verdict("blocked", blockers=(q, a, adj, ai)).top() is ai


def test_operator_only_blocker_is_dischargeable():
    ob = C.Blocker("phase_open", "phase:exploit", variant="A", discharger="operator")
    C.Verdict("blocked", blockers=(ob,))


def test_gates_attribute_is_looked_up_in_the_rows_module():
    from core.session import completion_gates
    assert C.GATES is completion_gates.GATES
    with pytest.raises(AttributeError):
        C.NOPE  # noqa: B018

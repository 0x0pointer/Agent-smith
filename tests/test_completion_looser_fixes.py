"""S10 — the looser completion fixes, each with its flag on and off.

* C3b ``hir_emdash``      one 'CHOICE — text' option format (stored == displayed), a trailing ':'
                          stripped off a dashboard choice, applied to every ACCEPT_PARTIAL producer
* C3c ``signoff_passed``  a sign-off COMPLETE is a passed / operator_signoff end
* C5  ``qa_fresh``        a QA alert blocks only when fresh and (COMPOSITION) non-phantom
* C7  ``benchmark_terminate``  a benchmark run at the ladder top ends (terminate_partial)
* C8  ``skip_reason_ok``  a canonical skip_reason evidences a skipped cell

Pure-level rows (verdict / gates / render) plus the QA producers. The end-to-end rows are in
tests/test_completion_characterization.py and the dashboard routes in test_api_smith_endpoints /
test_runs_routes.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from core.session import completion as C
from core.session import completion_gates as CG
from core.session import phases as ph
from core.session.readiness import Evidence, Obligation, Readiness
from mcp_server.session_tools import completion_render as R

SYN = ph.SYNTHESIS


def _r(obs=()) -> Readiness:
    return Readiness(phase=SYN, enforce_deep=True, obligations=tuple(obs))


def _bridge(pid="F-9", bid="F-10") -> Obligation:
    return Obligation(kind="bridge_open", phase=ph.EXPLOIT,
                      key=f"bridge:primitive_unblock:{pid}>{bid}", blocking=True, why="w",
                      discharged_by="d",
                      evidence=(Evidence("provider", pid, True), Evidence("blocked", bid, True)))


def _inputs(**kw) -> C.CompletionInputs:
    base = dict(status="running", policy=C.Policy(), counters=C.Counters(), readiness=_r(),
                findings={"findings": [], "diagrams": ["d"]}, matrix={})
    base.update(kw)
    return C.CompletionInputs(**base)


def _flag(monkeypatch, name, on):
    monkeypatch.setitem(C.FIX_FLAGS, name, on)


def js_choice(opt: str) -> str:
    """A Python port of dashboard/js/common.js's HIR option → choice derivation (post-C3b)."""
    return opt.split("—")[0].strip().split(" ")[0].rstrip(":")


# ── C3b ─────────────────────────────────────────────────────────────────────────────────

def test_emdash_options_converts_only_code_shaped_colon_options():
    assert C.emdash_options(["ACCEPT_PARTIAL: finish now", "KEEP_GOING — resume", "free text",
                             "lower: x"]) == (
        "ACCEPT_PARTIAL — finish now", "KEEP_GOING — resume", "free text", "lower: x")


@pytest.mark.parametrize("on", [True, False])
def test_force_complete_hir_options_follow_the_flag(monkeypatch, on):
    _flag(monkeypatch, "hir_emdash", on)
    opts = C.force_complete_hir(1, 4).options
    if on:
        assert opts == C.FORCE_COMPLETE_OPTIONS
        assert [js_choice(o) for o in opts] == ["CONTINUE", "SKIP_CELLS", "REDUCE_SCOPE",
                                                "ACCEPT_PARTIAL"]
    else:
        assert opts == C.FORCE_COMPLETE_OPTIONS_STORED
        # the S0 bug: the unported JS derivation yields 'ACCEPT_PARTIAL:'
        assert opts[-1].split("—")[0].strip().split(" ")[0] == "ACCEPT_PARTIAL:"


@pytest.mark.parametrize("on", [True, False])
def test_escalate_payload_shows_the_stored_options(monkeypatch, on):
    _flag(monkeypatch, "hir_emdash", on)
    v = C.Verdict("escalate", blockers=(C.Blocker("diagram_missing", "d"),),
                  hir=C.force_complete_hir(1, 4), counters=C.Counters(attempts=4))
    shown = json.loads(R.render_text(v))["options"]
    if on:
        assert shown == list(v.hir.options)
    else:
        assert shown == list(R.FORCE_COMPLETE_OPTIONS_SHOWN) != list(v.hir.options)


@pytest.mark.parametrize("on, raw, want", [
    (True, "ACCEPT_PARTIAL:", "ACCEPT_PARTIAL"),
    (True, " accept partial: ", "ACCEPT_PARTIAL"),
    (True, "COMPLETE", "COMPLETE"),
    (False, "ACCEPT_PARTIAL:", "ACCEPT_PARTIAL:"),
    (False, "accept partial", "ACCEPT_PARTIAL"),
])
def test_hir_choice_normalisation(monkeypatch, on, raw, want):
    _flag(monkeypatch, "hir_emdash", on)
    assert C.hir_choice(raw) == want


@pytest.mark.parametrize("on", [True, False])
def test_hir_options_for_other_producers(monkeypatch, on):
    _flag(monkeypatch, "hir_emdash", on)
    opts = ["ACCEPT_PARTIAL: finish now", "ABORT: stop"]
    assert C.hir_options(opts) == (("ACCEPT_PARTIAL — finish now", "ABORT — stop") if on
                                   else tuple(opts))


@pytest.mark.parametrize("on", [True, False])
def test_budget_hir_producer_stores_emdash_options(monkeypatch, on):
    _flag(monkeypatch, "hir_emdash", on)
    from core.qa_agent import checks_health
    seen = {}
    monkeypatch.setattr(checks_health, "_hir", lambda **kw: seen.update(kw))
    alert = checks_health._check_budget_limit({"calls_used": 95, "max_tool_calls": 100},
                                              {"meta": {"total_cells": 10, "tested": 1}})
    assert alert and seen["code"] == "HIR_BUDGET_LIMIT"
    accept = [o for o in seen["options"] if o.startswith("ACCEPT_PARTIAL")][0]
    assert js_choice(accept) == "ACCEPT_PARTIAL"
    heads = [o.split(" ")[0] for o in seen["options"]]
    if on:
        assert all(" — " in o for o in seen["options"]) and not any(h.endswith(":") for h in heads)
    else:
        assert all(h.endswith(":") for h in heads)


@pytest.mark.parametrize("on", [True, False])
def test_no_progress_hir_producer_stores_emdash_options(monkeypatch, on):
    _flag(monkeypatch, "hir_emdash", on)
    import core.api_server.smith as smith
    from core.api_server.smith import progress
    from core import session as scan_session
    seen = {}
    monkeypatch.setattr(scan_session, "trigger_intervention", lambda **kw: seen.update(kw))
    monkeypatch.setattr(smith, "_watchdog_no_progress_count", 5, raising=False)
    monkeypatch.setattr(smith, "_last_spawn_failure", "usage limit reached", raising=False)
    monkeypatch.setattr(smith, "_pending_cell_count", lambda: 0, raising=False)
    monkeypatch.setattr(progress, "_classify_spawn_failure", lambda r: ("usage", "wait"))
    import core.notifiers as nfr
    monkeypatch.setattr(nfr, "notify", lambda **kw: None)
    progress._escalate_no_progress_hir()
    accept = [o for o in seen["options"] if o.startswith("ACCEPT_PARTIAL")][0]
    assert (" — " in accept) == on
    assert all((" — " in o) == on for o in seen["options"])


def test_dashboard_js_strips_a_trailing_colon_off_the_choice():
    js = (Path(__file__).resolve().parent.parent / "dashboard" / "js" / "common.js").read_text()
    assert ".split('—')[0].trim().split(' ')[0].replace(/:+$/, '')" in js


# ── C3c ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("on", [True, False])
def test_operator_signoff(monkeypatch, on):
    _flag(monkeypatch, "signoff_passed", on)
    assert C.operator_signoff("HIR_COMPLETION_SIGNOFF", "COMPLETE") is on
    assert C.operator_signoff("HIR_COMPLETION_SIGNOFF", "complete") is on
    assert C.operator_signoff("HIR_FORCE_COMPLETE", "COMPLETE") is False
    assert C.operator_signoff("HIR_COMPLETION_SIGNOFF", "KEEP_GOING") is False
    assert C.FINALIZE_SIGNOFF == ("passed", "operator_signoff")


# ── C5 ──────────────────────────────────────────────────────────────────────────────────

COMP = "COMPOSITION_UNATTEMPTED"


def _qa(code="BULK_MARKING", fresh=True, refs=()):
    return C.QaAlert(code=code, message="m <<x>>", refs=tuple(refs), fresh=fresh)


def test_qa_gate_drops_a_stale_alert_into_degraded(monkeypatch):
    _flag(monkeypatch, "qa_fresh", True)
    out = CG.qa_gate([_qa(fresh=False)], _r())
    assert list(out) == [] and out.degraded == ("qa_stale:BULK_MARKING",)


def test_qa_gate_keeps_a_fresh_alert(monkeypatch):
    _flag(monkeypatch, "qa_fresh", True)
    out = CG.qa_gate([_qa()], _r())
    assert [b.kind for b in out] == ["qa_alert"] and out.degraded == ()


@pytest.mark.parametrize("refs, obs, blocks", [
    (("bridge:primitive_unblock:F-9>F-10",), (), False),                  # phantom
    (("bridge:primitive_unblock:F-9>F-10",), (_bridge(),), True),         # open bridge key
    (("F-10",), (_bridge(),), True),                                     # open blocked id
    (("F-9",), (_bridge(),), False),                                     # a provider is not it
    (("bridge:primitive_unblock:A>B",), (_bridge(),), False),            # a different bridge
    ((), (_bridge(),), True),                                            # pre-C5 alert, open
    ((), (), False),                                                     # pre-C5 alert, none
])
def test_qa_gate_composition_cross_check(monkeypatch, refs, obs, blocks):
    _flag(monkeypatch, "qa_fresh", True)
    out = CG.qa_gate([_qa(COMP, refs=refs)], _r(obs))
    assert (len(out) == 1) is blocks
    if not blocks:
        assert out.degraded == (f"qa_phantom:{COMP}",)


def test_qa_gate_flag_off_blocks_stale_and_phantom(monkeypatch):
    _flag(monkeypatch, "qa_fresh", False)
    out = CG.qa_gate([_qa(fresh=False), _qa(COMP, refs=("x",))], _r())
    assert [b.kind for b in out] == ["qa_alert", "qa_alert"]


def test_collect_carries_the_qa_degraded_notes(monkeypatch):
    _flag(monkeypatch, "qa_fresh", True)
    got = C.collect(_inputs(qa_alerts=(_qa(fresh=False),),
                            policy=C.Policy(enforce_coverage=False, condensed=True)))
    assert "qa_stale:BULK_MARKING" in got.degraded
    assert not any(b.kind == "qa_alert" for b in got)


def test_advisory_text_names_validated_codes_only():
    v = C.Verdict("blocked", blockers=(C.Blocker("diagram_missing", "d"),),
                  counters=C.Counters(attempts=1),
                  degraded=("qa_stale:BULK_MARKING", "qa_phantom:COMPOSITION_UNATTEMPTED",
                            "qa_stale:bad code<<", "findings"))
    text = R.render_text(v)
    assert "QA alert(s) BULK_MARKING, ? come from a QA state" in text
    assert "QA alert(s) COMPOSITION_UNATTEMPTED name no bridge" in text
    assert "bad code" not in text


def test_qa_alert_freshness_reads_updated_at_then_ts_then_mtime(tmp_path):
    from mcp_server.session_tools import completion_gates as mcg
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()
    alert = {"code": "BULK_MARKING", "message": "m", "blocking": True, "urgency": "high"}
    p = tmp_path / "qa_state.json"
    for doc, fresh in (({"updated_at": now}, True), ({"ts": now}, True),
                       ({"updated_at": "2020-01-01T00:00:00+00:00"}, False),
                       ({"ts": "2020-01-01T00:00:00+00:00"}, False)):
        p.write_text(json.dumps({"alerts": [alert], **doc}))
        assert mcg._read_qa_alerts(str(p))[0].fresh is fresh, doc
    p.write_text(json.dumps({"alerts": [alert]}))            # no timestamp: the file mtime
    assert mcg._read_qa_alerts(str(p))[0].fresh is True
    old = time.time() - C.QA_FRESH_S - 60
    os.utime(p, (old, old))
    assert mcg._read_qa_alerts(str(p))[0].fresh is False


def test_qa_alert_age_counts_only_from_the_last_resume(tmp_path):
    """Review fix: the QA daemon skips its cycle while the scan is paused, so a blocking alert
    written before a long HIR pause must not turn stale (and stop gating) the moment the run
    resumes — its age counts from the resume, until the daemon has had QA_FRESH_S to refresh it."""
    from mcp_server.session_tools import completion_gates as mcg
    from datetime import datetime, timezone
    alert = {"code": "BULK_MARKING", "message": "m", "blocking": True, "urgency": "high"}
    p = tmp_path / "qa_state.json"
    p.write_text(json.dumps({"alerts": [alert], "ts": "2020-01-01T00:00:00+00:00"}))
    assert mcg._read_qa_alerts(str(p))[0].fresh is False             # no resume on record
    just = datetime.now(timezone.utc)
    doc = {"intervention_history": [
        {"code": "HIR_X", "resolved_at": "2019-01-01T00:00:00+00:00"},
        {"code": "HIR_Y", "resolved_at": just.isoformat()}, None, {"resolved_at": "garbage"}]}
    resumed = mcg.last_resumed_at(doc)
    assert resumed == just.timestamp()
    assert mcg._read_qa_alerts(str(p), resumed)[0].fresh is True     # just resumed: still gating
    old_resume = time.time() - C.QA_FRESH_S - 60
    assert mcg._read_qa_alerts(str(p), old_resume)[0].fresh is False  # daemon had its chance
    assert mcg.last_resumed_at({}) is None and mcg.last_resumed_at(None) is None


def test_gather_passes_the_last_resume_to_the_qa_read(monkeypatch):
    from mcp_server.session_tools import completion_gates as mcg
    from mcp_server.session_tools import completion_run as run_mod
    seen = []
    monkeypatch.setattr(mcg, "_read_qa_alerts", lambda path, resumed=None: seen.append(resumed)
                        or ())
    monkeypatch.setattr(mcg, "last_resumed_at", lambda doc: 123.0)
    run_mod.gather(C.PreInputs(status="running", policy=C.Policy(), counters=C.Counters()))
    assert seen == [123.0]


def test_qa_alert_refs_are_read(tmp_path):
    from mcp_server.session_tools import completion_gates as mcg
    p = tmp_path / "qa_state.json"
    p.write_text(json.dumps({"alerts": [{"code": COMP, "message": "m", "blocking": True,
                                         "urgency": "high", "refs": ["F-10", 3]}]}))
    assert mcg._read_qa_alerts(str(p))[0].refs == ("F-10", "3")


def test_composition_alert_carries_bridge_refs(monkeypatch):
    from core.qa_agent import checks_depth
    import core.graph as graph
    from core.session.readiness import bridge_key
    bridge = {"kind": "primitive_unblock", "provider_id": "F-9", "blocked_id": "F-10",
              "primitive": "file_read"}
    monkeypatch.setattr(graph, "build_graph", lambda: None)
    monkeypatch.setattr(graph, "candidate_chains", lambda g: [bridge])
    monkeypatch.setattr(checks_depth._qa, "_has_pending_directives", lambda: True)
    alert = checks_depth._check_composition_obligation({"findings": [], "chains": []})
    assert alert["refs"] == [bridge_key(bridge), "F-10"]
    assert bridge_key(bridge) == "bridge:primitive_unblock:F-9>F-10"


# ── C7 ──────────────────────────────────────────────────────────────────────────────────

def _ladder(policy, attempts=4):
    return C._ladder((C.Blocker("diagram_missing", "d"),), counters=C.Counters(attempts=attempts),
                     policy=policy, effects=frozenset({"steer"}))


@pytest.mark.parametrize("on", [True, False])
def test_benchmark_ladder_top(monkeypatch, on):
    _flag(monkeypatch, "benchmark_terminate", on)
    v = _ladder(C.Policy(benchmark=True))
    if on:
        assert v.outcome == "terminate_partial" and v.hir is None
        assert v.finalize == C.TERMINATE_PARTIAL == ("failed", "benchmark_unresolved_blockers")
    else:
        assert v.outcome == "escalate" and v.hir.code == "HIR_FORCE_COMPLETE"


def test_benchmark_below_the_top_and_attended_runs_are_unchanged(monkeypatch):
    _flag(monkeypatch, "benchmark_terminate", True)
    assert _ladder(C.Policy(benchmark=True), attempts=3).outcome == "blocked"
    assert _ladder(C.Policy(benchmark=False)).outcome == "escalate"


def test_benchmark_deep_pivot_wall_at_the_top_terminates(monkeypatch):
    _flag(monkeypatch, "benchmark_terminate", True)
    hosts = (Evidence("host", "10.0.0.5", True),)
    p = C.PreInputs(status="running", policy=C.Policy(benchmark=True, deep_pivot=True),
                    counters=C.Counters(wall_attempts=3,
                                        wall_fingerprint=C.wall_fingerprint(hosts)),
                    deep_pivot_pending=hosts)
    v = C.precheck(p)
    assert v.outcome == "terminate_partial" and v.blockers[0].kind == "deep_pivot"


def test_terminate_partial_render_and_noop_variant():
    v = C.Verdict("terminate_partial", blockers=(C.Blocker("skill_gate", "g", qualifier="web"),
                                                 C.Blocker("diagram_missing", "d")),
                  finalize=C.TERMINATE_PARTIAL, counters=C.Counters(attempts=4))
    import dataclasses
    done = R.render_text(dataclasses.replace(v, applied=("counters", "finalized")))
    assert done.startswith("SCAN ENDED WITH UNRESOLVED BLOCKERS") and "GATE [web], NO DIAGRAM" \
        in done
    noop = R.render_text(dataclasses.replace(v, applied=("counters", "finalize_noop")))
    assert noop.startswith("SCAN END NOT RECORDED") and "SCAN ENDED" not in noop
    assert R.log_line(v).startswith("benchmark run terminated after 4")


def test_property_terminate_partial_keeps_the_invariants(monkeypatch):
    """Benchmark × attempts × flag: every ladder verdict satisfies the invariants (built through
    Verdict.__post_init__) and a benchmark run never produces an HIR at the top."""
    for on in (True, False):
        _flag(monkeypatch, "benchmark_terminate", on)
        for bench in (True, False):
            for attempts in range(0, 7):
                v = _ladder(C.Policy(benchmark=bench), attempts=attempts)
                if bench and on:
                    assert v.hir is None


# ── C8 ──────────────────────────────────────────────────────────────────────────────────

def _skip(reason=None, notes="n/a"):
    c = {"id": "c1", "endpoint_id": "e1", "param": "q", "param_type": "query",
         "injection_type": "sqli", "status": "skipped", "notes": notes}
    if reason is not None:
        c["skip_reason"] = reason
    return c


@pytest.mark.parametrize("reason", sorted(C.SKIP_REASONS))
def test_canonical_skip_reasons_are_evidence(monkeypatch, reason):
    _flag(monkeypatch, "skip_reason_ok", True)
    assert CG.integrity_skipped_rows([_skip(reason)]) == []
    assert CG.integrity_skipped_rows([_skip(reason.upper() + " ")]) == []


@pytest.mark.parametrize("reason", [None, "", "bored", "operator"])
def test_non_canonical_skip_still_blocks(monkeypatch, reason):
    _flag(monkeypatch, "skip_reason_ok", True)
    rows = CG.integrity_skipped_rows([_skip(reason)])
    assert [b.kind for b in rows] == ["integrity_skipped_unevidenced"]


def test_skip_reason_flag_off_blocks(monkeypatch):
    _flag(monkeypatch, "skip_reason_ok", False)
    rows = CG.integrity_skipped_rows([_skip("needs_credentials")])
    assert [b.kind for b in rows] == ["integrity_skipped_unevidenced"]


def test_waf_notes_still_evidence_a_skip_either_way(monkeypatch):
    for on in (True, False):
        _flag(monkeypatch, "skip_reason_ok", on)
        assert CG.integrity_skipped_rows([_skip(None, notes="HTTP 429 rate limit")]) == []

"""Regression table for the phase-readiness rules: one crossed table of session / findings /
matrix / bridge states, evaluated under BOTH values of ``_enforce_deep_skills``.

Each row is asserted twice in one test: through ``readiness.assess`` (the rules) and through the
public bool predicates ``depth_saturated`` / ``coverage_saturated`` / ``synthesis_saturated`` /
``next_phase`` (thin wrappers over it) — so the wrappers cannot drift from the module.

The rows began as a characterization of the pre-readiness predicates (Step 0). A row tagged with a
fix id records the post-fix value (F4: a skill_owed item uses the GATE blocker's per-skill bar,
``gates.skill_worked_in`` — a raw-worked-but-unmined hunt skill and a garak-only ai-redteam hold
Phase A on the full profile; on the weak profile skill_owed is advisory and does not hold it).

Bridges are injected through the ``core.graph`` one-positional-arg stubs (``candidate_chains(g)``)
the rest of the suite uses, and artifact existence through ``phases._artifact_on_disk``, so the
same rows exercise the call-time lookup seams.
"""
from __future__ import annotations

import pytest

import core.session.phases as ph


def _sess(*, recon=True, hunt=True, phase="exploit", skills=(), gates=(), deferred=()):
    hist = []
    if hunt:
        hist.append({"skill": "web-exploit", "worked": True, "tools": ["http_request"],
                     "tool_calls": 5})
    else:
        hist.append({"skill": "web-exploit", "worked": False})
    hist.extend(skills)
    return {
        "status": "running",
        "scan_phase": phase,
        "tools_called": ["httpx"] if recon else ["kali"],
        "tool_invocations": [{"tool": "http_request"}],
        "skill_history": hist,
        "gates": list(gates),
        "deferred_gates": list(deferred),
    }


def _gate(gid, skill, status="pending", satisfied=()):
    return {"id": gid, "status": status, "required_skills": [skill],
            "satisfied_skills": list(satisfied), "trigger": f"{gid} trigger"}


def _f(fid, title, severity="high", **kw):
    f = {"id": fid, "title": title, "severity": severity, "description": "", "status": "confirmed"}
    f.update(kw)
    return f


ART = "exec_sandbox_120000_deadbeef"
_SQLI = _f("s1", "SQL Injection in /login", "critical")
_RCE = _f("r1", "Remote Code Execution via COPY FROM PROGRAM", "critical",
          description="os command exec")
_IDOR = _f("i1", "IDOR on /account/{id}")
_P = _f("p", "SSRF in /fetch", "medium")
_B = _f("b", "Internal admin panel", "medium")
_UB = {"kind": "primitive_unblock", "provider_id": "p", "blocked_id": "b", "primitive": "network"}
_LAT = {"kind": "lateral_pivot", "finding_ids": ["p", "b"], "reached_host": "10.0.0.9", "via": "ssrf"}
_DISMISSED = [{"lead": "no further path", "status": "dismissed"}]
_CLOSED = {"status": "tested_clean", "injection_type": "sqli"}


def _row(name, *, sess=None, findings=(), chains=(), matrix=None, bridges=(), on_disk=(),
         depth, coverage=False, synthesis=True, tags=()):
    """``depth`` is ``(enforce_deep=True, enforce_deep=False)`` (or one bool for both)."""
    if isinstance(depth, bool):
        depth = (depth, depth)
    return pytest.param(
        dict(sess=sess or _sess(), fd={"findings": list(findings), "chains": list(chains)},
             matrix=matrix if matrix is not None else {"matrix": []},
             bridges=list(bridges), on_disk=set(on_disk)),
        dict(depth=depth, coverage=coverage, synthesis=synthesis, tags=set(tags)),
        id=name)


ROWS = [
    # ── recon / hunt ────────────────────────────────────────────────────────────────────
    _row("no_recon", sess=_sess(recon=False), depth=False),
    _row("no_hunt", sess=_sess(hunt=False), depth=False),
    _row("clean_after_hunt", depth=True),
    # ── skill-chain gates ───────────────────────────────────────────────────────────────
    _row("gate_pending_unworked", sess=_sess(gates=[_gate("params", "param-fuzz")]),
         depth=(False, True)),
    _row("gate_pending_worked_raw_not_mined",
         sess=_sess(skills=[{"skill": "param-fuzz", "worked": True, "tools": ["http_request"],
                             "tool_calls": 1}],
                    gates=[_gate("params", "param-fuzz")]),
         depth=(False, True), tags=["F4"]),
    _row("gate_pending_worked_mined",
         sess=_sess(skills=[{"skill": "param-fuzz", "worked": True, "tools": ["http_request"],
                             "tool_calls": 4}],
                    gates=[_gate("params", "param-fuzz")]),
         depth=True),
    _row("gate_satisfied", sess=_sess(gates=[_gate("g", "reverse-shell", "satisfied",
                                                   ["reverse-shell"])]),
         depth=True),
    _row("gate_not_applicable", sess=_sess(gates=[_gate("g", "reverse-shell", "not_applicable")]),
         depth=True),
    _row("gate_deferred_still_holds",
         sess=_sess(gates=[_gate("params", "param-fuzz")], deferred=["params"]),
         depth=(False, True)),
    _row("ai_redteam_garak_only",
         sess=_sess(skills=[{"skill": "ai-redteam", "worked": True, "tools": ["garak"],
                             "tool_calls": 6}],
                    gates=[_gate("llm", "ai-redteam")]),
         depth=(False, True), tags=["F4"]),
    # ── foothold weaponization (STRICT bar) ─────────────────────────────────────────────
    _row("foothold_codeexec_chain", findings=[_SQLI, _RCE],
         chains=[{"terminal_impact": "remote code execution",
                  "steps": [{"from_finding_id": "s1", "to_finding_id": "r1"}]}],
         depth=True),
    _row("foothold_artifact_lead",
         findings=[{**_SQLI, "escalation_leads": [{"lead": "not superuser", "status": "dismissed",
                                                   "artifact_id": ART}]}],
         on_disk=[ART], depth=True),
    _row("foothold_artifact_lead_missing_on_disk",
         findings=[{**_SQLI, "escalation_leads": [{"lead": "not superuser", "status": "dismissed",
                                                   "artifact_id": ART}]}],
         depth=(False, True)),
    _row("foothold_freetext_lead", findings=[{**_SQLI, "escalation_leads": _DISMISSED}],
         depth=(False, True)),
    _row("foothold_none", findings=[_SQLI], depth=False),
    _row("foothold_app_layer_chain",
         findings=[_SQLI, _f("t1", "Admin account takeover", "critical")],
         chains=[{"terminal_impact": "full account takeover",
                  "steps": [{"from_finding_id": "s1", "to_finding_id": "t1"}]}],
         depth=(False, True)),
    # ── high/critical pursuit (LENIENT bar) ─────────────────────────────────────────────
    _row("high_pursued_by_chain", findings=[_IDOR],
         chains=[{"steps": [{"from_finding_id": "i1", "to_finding_id": "x"}]}], depth=True),
    _row("high_pursued_by_lead", findings=[{**_IDOR, "escalation_leads": _DISMISSED}], depth=True),
    _row("high_pursued_by_string_lead",
         findings=[{**_IDOR, "escalation_leads": "Dead end: no further escalation path."}],
         depth=True),
    _row("high_pursued_by_terminal_text", findings=[_f("x1", "RCE via code execution on /x",
                                                       "critical")], depth=True),
    _row("high_unpursued", findings=[_IDOR], depth=False),
    _row("high_false_positive", findings=[{**_IDOR, "status": "false_positive"}], depth=True),
    _row("medium_never_holds", findings=[_f("m1", "Verbose error", "medium")], depth=True),
    # ── compositional bridges ───────────────────────────────────────────────────────────
    _row("bridge_real_open", findings=[_P, _B], bridges=[_UB], depth=False, synthesis=False),
    _row("bridge_phantom", findings=[_P], bridges=[
        {"kind": "primitive_unblock", "provider_id": "ghost1", "blocked_id": "ghost2"}],
         depth=True, synthesis=True),
    _row("bridge_fp_end", findings=[_P, {**_B, "status": "false_positive"}], bridges=[_UB],
         depth=True, synthesis=True),
    _row("bridge_chain_covered", findings=[_P, _B], bridges=[_UB],
         chains=[{"steps": [{"from_finding_id": "p", "to_finding_id": "b"}]}],
         depth=True, synthesis=True),
    _row("bridge_blocked_pursued", findings=[_P, {**_B, "escalation_leads": _DISMISSED}],
         bridges=[_UB], depth=True, synthesis=True),
    _row("bridge_unknown_kind_ignored", findings=[_P, _B],
         bridges=[{"kind": "co_located", "finding_ids": ["p", "b"]}], depth=True, synthesis=True),
    _row("lateral_open", findings=[_P, _B], bridges=[_LAT], depth=False, synthesis=False),
    _row("lateral_source_pursued", findings=[{**_P, "escalation_leads": _DISMISSED}, _B],
         bridges=[_LAT], depth=True, synthesis=True),
    _row("lateral_terminal_pursued", findings=[_P, {**_B, "escalation_leads": _DISMISSED}],
         bridges=[_LAT], depth=True, synthesis=True),
    # ── coverage matrix (Phase B) ───────────────────────────────────────────────────────
    _row("matrix_empty", sess=_sess(phase="coverage"), matrix={"matrix": []},
         depth=True, coverage=False),
    _row("matrix_all_closed", sess=_sess(phase="coverage"), matrix={"matrix": [_CLOSED]},
         depth=True, coverage=True),
    _row("matrix_pending_real", sess=_sess(phase="coverage"),
         matrix={"matrix": [_CLOSED, {"status": "pending", "injection_type": "xss",
                                      "endpoint_path": "/search"}]},
         depth=True, coverage=False),
    _row("matrix_in_progress", sess=_sess(phase="coverage"),
         matrix={"matrix": [_CLOSED, {"status": "in_progress", "injection_type": "sqli"}]},
         depth=True, coverage=False),
    _row("matrix_autocloser_pending", sess=_sess(phase="coverage"),
         matrix={"matrix": [_CLOSED, {"status": "pending", "injection_type": "rate_limit"},
                            {"status": "pending", "injection_type": "jwt"}]},
         depth=True, coverage=True),
    _row("matrix_candidate_pending", sess=_sess(phase="coverage"),
         matrix={"matrix": [_CLOSED, {"status": "pending", "injection_type": "sqli",
                                      "candidate": True}]},
         depth=True, coverage=True),
    # ── Phase C ─────────────────────────────────────────────────────────────────────────
    _row("synthesis_clean", sess=_sess(phase="synthesis"), matrix={"matrix": [_CLOSED]},
         depth=True, coverage=True, synthesis=True),
    _row("synthesis_bridge_open", sess=_sess(phase="synthesis"), findings=[_P, _B],
         bridges=[_LAT], matrix={"matrix": [_CLOSED]}, depth=False, coverage=True,
         synthesis=False),
]


def _install(monkeypatch, state, enforce_deep):
    import core.graph as cg
    bridges = state["bridges"]
    on_disk = state["on_disk"]
    monkeypatch.setattr(cg, "build_graph", lambda *a, **k: object())
    monkeypatch.setattr(cg, "candidate_chains", lambda graph: list(bridges))
    monkeypatch.setattr(ph, "_artifact_on_disk", lambda a: a in on_disk)
    monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: enforce_deep)


def _expected_next(state, exp, depth):
    cur = ph.current_phase(state["sess"])
    if cur == ph.EXPLOIT:
        return ph.COVERAGE if depth else None
    if cur == ph.COVERAGE:
        return ph.SYNTHESIS if exp["coverage"] else None
    return None


@pytest.mark.parametrize("enforce_deep", [True, False], ids=["full", "weak"])
@pytest.mark.parametrize("state,exp", ROWS)
def test_rules_match_recorded(monkeypatch, state, exp, enforce_deep):
    from core.session import readiness as rd
    _install(monkeypatch, state, enforce_deep)
    depth = exp["depth"][0 if enforce_deep else 1]
    sess, fd, matrix = state["sess"], state["fd"], state["matrix"]
    nxt = _expected_next(state, exp, depth)
    # the rules (invariant I1)
    r = rd.assess(rd.Snapshot(sess=sess, findings_data=fd, matrix=matrix,
                              enforce_deep=enforce_deep))
    assert (not r.owed(ph.EXPLOIT)) is depth
    assert (not r.owed(ph.COVERAGE)) is exp["coverage"]
    assert (not r.owed(ph.SYNTHESIS)) is exp["synthesis"]
    assert r.next_phase == nxt
    assert r.degraded == ()
    # the public wrappers agree
    assert ph.depth_saturated(sess, fd) is depth
    assert ph.coverage_saturated(matrix) is exp["coverage"]
    assert ph.synthesis_saturated(fd) is exp["synthesis"]
    assert ph.next_phase(ph.current_phase(sess), sess, fd, matrix) == nxt


@pytest.mark.parametrize("enforce_deep", [True, False], ids=["full", "weak"])
@pytest.mark.parametrize("state,exp", ROWS)
def test_assess_explicit_bridges_match_graph_path(monkeypatch, state, exp, enforce_deep):
    """Passing the candidate list explicitly (Snapshot.bridges) is the same as resolving it
    from the stubbed global graph."""
    from core.session import readiness as rd
    _install(monkeypatch, state, enforce_deep)
    sess, fd, matrix = state["sess"], state["fd"], state["matrix"]
    via_graph = rd.assess(rd.Snapshot(sess, fd, matrix, enforce_deep))
    explicit = rd.assess(rd.Snapshot(sess, fd, matrix, enforce_deep, bridges=state["bridges"],
                                     artifact_exists=lambda a: a in state["on_disk"]))
    assert via_graph.obligations == explicit.obligations

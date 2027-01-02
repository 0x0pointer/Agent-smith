"""Step 1 of the phase-readiness refactor: the pure extractions behave exactly like the code they
were lifted from, and expose the injection seams the readiness snapshot uses."""
from __future__ import annotations

import copy

import core.graph as cg
import core.session as _sess
import core.session.gates as gates
import core.session.phases as ph


# ── phases.bridge_items ──────────────────────────────────────────────────────────────────

_FD = {"findings": [{"id": "p", "severity": "medium", "title": "SSRF", "description": ""},
                    {"id": "b", "severity": "medium", "title": "panel", "description": ""}],
       "chains": []}
_UB = {"kind": "primitive_unblock", "provider_id": "p", "blocked_id": "b"}
_GHOST = {"kind": "primitive_unblock", "provider_id": "ghost", "blocked_id": "b"}


def test_bridge_items_returns_surviving_dicts_from_explicit_list():
    assert ph.bridge_items(_FD, [_UB, _GHOST]) == [_UB]


def test_bridge_items_resolves_global_graph_at_call_time_with_one_arg(monkeypatch):
    import core.graph as cg
    monkeypatch.setattr(cg, "build_graph", lambda *a, **k: object())
    monkeypatch.setattr(cg, "candidate_chains", lambda graph: [_UB])   # exactly one positional
    assert ph.bridge_items(_FD) == [_UB]
    assert ph.open_bridges(_FD) == 1


def test_bridge_items_raises_but_open_bridges_fails_soft(monkeypatch):
    import core.graph as cg

    def boom(*a, **k):
        raise RuntimeError("graph store unreadable")
    monkeypatch.setattr(cg, "build_graph", boom)
    try:
        ph.bridge_items(_FD)
    except RuntimeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("bridge_items must surface the graph error to its caller")
    assert ph.open_bridges(_FD) == 0


def test_open_bridges_honours_patched_bridge_items(monkeypatch):
    monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [_UB, _UB])
    assert ph.open_bridges(_FD) == 2


# ── artifact_exists seam on the STRICT foothold bar ──────────────────────────────────────

ART = "exec_sandbox_120000_deadbeef"
_SQLI_ART = {"id": "s1", "severity": "critical", "title": "SQL Injection in /login",
             "escalation_leads": [{"lead": "denied", "status": "dismissed", "artifact_id": ART}]}


def test_artifact_exists_param_overrides_disk(monkeypatch):
    monkeypatch.setattr(ph, "_artifact_on_disk", lambda a: False)   # disk says no
    fd = {"findings": [_SQLI_ART], "chains": []}
    assert ph.unweaponized_foothold_classes(fd) == {"sqli"}
    assert ph.unweaponized_foothold_classes(fd, artifact_exists=lambda a: a == ART) == set()
    assert ph._resolved_lead_proven(_SQLI_ART, lambda a: a == ART) is True
    assert ph._lead_has_proof(_SQLI_ART["escalation_leads"][0], lambda a: False) is False


def test_artifact_on_disk_checker_param():
    assert ph._artifact_on_disk(ART, lambda a: True) is True
    assert ph._artifact_on_disk(ART, lambda a: False) is False


def test_raising_artifact_checker_stays_strict():
    def boom(a):
        raise OSError("disk gone")
    fd = {"findings": [_SQLI_ART], "chains": []}
    assert ph.unweaponized_foothold_classes(fd, artifact_exists=boom) == {"sqli"}
    assert ph._artifact_on_disk(ART, boom) is False


# ── gates.skill_worked_in (pure core of skill_worked) ────────────────────────────────────

def _hist(skill, *, tools=("http_request",), calls=1, worked=True):
    return {"skill_history": [{"skill": skill, "worked": worked, "tools": list(tools),
                               "tool_calls": calls}]}


def test_skill_worked_in_requires_worked_flag():
    assert gates.skill_worked_in("osint", _hist("osint", worked=False), {}, True) is False
    assert gates.skill_worked_in("osint", _hist("osint"), {}, True) is True
    assert gates.skill_worked_in("osint", None, {}, True) is False


def test_skill_worked_in_hunt_mined_bar_is_profile_gated():
    s = _hist("web-exploit", calls=1)
    assert gates.skill_worked_in("web-exploit", s, {}, True) is False    # full: needs >=3 calls
    assert gates.skill_worked_in("web-exploit", s, {}, False) is True    # weak: single touch
    assert gates.skill_worked_in("web-exploit", _hist("web-exploit", calls=3), {}, True) is True


def test_skill_worked_in_ai_redteam_deep_requirement_uses_given_matrix():
    s = _hist("ai-redteam", tools=("garak",), calls=6)
    assert gates.skill_worked_in("ai-redteam", s, {"matrix": []}, True) is False
    tested = {"matrix": [{"injection_type": "jailbreak", "status": "tested_clean",
                          "artifact_id": "redteam_120000_deadbeef"}]}
    assert gates.skill_worked_in("ai-redteam", s, tested, True) is True
    s2 = _hist("ai-redteam", tools=("garak", "redteam"), calls=6)
    assert gates.skill_worked_in("ai-redteam", s2, {"matrix": []}, True) is True


def test_skill_worked_in_never_mutates_sess():
    s = _hist("web-exploit", calls=5)
    before = copy.deepcopy(s)
    gates.skill_worked_in("web-exploit", s, {"matrix": []}, True)
    assert s == before


def test_skill_worked_wraps_skill_worked_in_over_globals(monkeypatch):
    s = {"status": "running", **_hist("web-exploit", calls=1)}
    monkeypatch.setattr(_sess, "_current", s)
    monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
    assert gates.skill_worked("web-exploit") is gates.skill_worked_in("web-exploit", s, None, True)
    monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: False)
    assert gates.skill_worked("web-exploit") is True


# ── phases.proposable_chains ─────────────────────────────────────────────────────────────

def _suggestions(monkeypatch, findings, chains=(), **kw):
    lead = {"kind": "escalation", "finding_ids": ["A"]}
    ghost = {"kind": "escalation", "finding_ids": ["gone"]}
    bridge = {"kind": "primitive_unblock", "provider_id": "B", "blocked_id": "A", "finding_ids": ["B", "A"]}
    monkeypatch.setattr(cg, "candidate_chains", lambda g, proven: [lead, ghost, bridge])
    fd = {"findings": findings, "chains": list(chains)}
    return [c["finding_ids"] for c in ph.proposable_chains(fd, object(), **kw)]


def test_proposals_need_real_findings_and_open_bridges(monkeypatch):
    a, b = {"id": "A", "severity": "high"}, {"id": "B", "severity": "high"}
    assert _suggestions(monkeypatch, [a, b]) == [["A"], ["B", "A"]]
    assert _suggestions(monkeypatch, [a, {**b, "status": "false_positive"}]) == [["A"]]
    dismissed = {**a, "escalation_leads": [{"lead": "x", "status": "dismissed"}]}
    assert ["B", "A"] not in _suggestions(monkeypatch, [dismissed, b])


def test_owed_gates_use_the_completion_bar(monkeypatch):
    from core.session import gates, readiness
    gate = {"id": "g", "trigger": "t", "required_skills": ["x", "y"], "satisfied_skills": ["y"], "status": "pending"}
    monkeypatch.setattr(gates, "skill_worked_in", lambda *a: False)
    assert readiness.owed_gates({"gates": [gate]}) == [{"gate_id": "g", "trigger": "t", "missing_skills": ["x"]}]
    assert readiness.owed_gates({"gates": [gate], "deferred_gates": ["g"]}) == []
    monkeypatch.setattr(gates, "skill_worked_in", lambda *a: True)
    assert readiness.owed_gates({"gates": [gate]}) == []

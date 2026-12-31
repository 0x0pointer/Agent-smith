"""Step 12 (F4) — Phase A's skill_owed uses the GATE completion blocker's per-skill bar.

Before F4 the Phase-A exit read the RAW ``worked`` flag while the GATE blocker (via
``reconcile_worked_gates`` → ``gates.skill_worked``) demanded the ai-redteam deep requirement and
the frontier-only >=3-call / 2-entry mined bar for hunt skills — so a phase could advance with a
skill the completion wall still called un-run. Now ``skill_owed`` is evaluated with
``gates.skill_worked_in`` against the snapshot, and the GATE blocker rows plus the Phase-B
keep-working text derive from ``skill_owed`` (non-deferred gates only, for presentation)."""
from __future__ import annotations

import pytest

import core.coverage as cov_mod
import core.findings as findings
import core.session as scan_session
import core.session.gates as gates
import core.session.phases as ph
import mcp_server.session_tools.complete as cmod
from core.session import readiness as rd
from core.session import completion_gates as G
from tests._completion_texts import texts as _render


def _gate_blockers(r=None) -> list[str]:
    """The rendered GATE blockers complete() would collect (C4: typed rows + renderer)."""
    sess = scan_session.get() or {}
    return _render(G.skill_gate_rows(sess.get("gates", []), r if r is not None else rd.assess()))

EMPTY = {"matrix": [], "endpoints": []}
CLOSED = {"matrix": [{"status": "tested_clean", "injection_type": "sqli"}], "endpoints": []}
LLM_CLOSED = {"matrix": [{"status": "tested_clean", "injection_type": "jailbreak",
                          "artifact_id": "redteam_120000_abcd"}], "endpoints": []}
HUNT = {"skill": "web-exploit", "worked": True, "tools": ["http_request"], "tool_calls": 5}


def _gate(gid, skill, status="pending"):
    return {"id": gid, "status": status, "required_skills": [skill], "satisfied_skills": [],
            "trigger": f"{gid} trigger"}


def _sess(skills=(), gates_=(), deferred=()):
    return {"status": "running", "scan_phase": "exploit", "tools_called": ["httpx"],
            "tool_invocations": [{"tool": "http_request"}],
            "skill_history": [HUNT, *skills], "gates": list(gates_),
            "deferred_gates": list(deferred)}


def _assess(sess, enforce_deep, matrix=EMPTY):
    return rd.assess(rd.Snapshot(sess=sess, findings_data={"findings": [], "chains": []},
                                 matrix=matrix, enforce_deep=enforce_deep, bridges=()))


def _owed_skills(r, blocking_only=False):
    return [o.key for o in r.owed(kind="skill_owed", blocking_only=blocking_only)]


# ── the pure bar ─────────────────────────────────────────────────────────────────────────

def test_F4_unmined_hunt_skill_holds_phase_a_on_full_profile():
    s = _sess(skills=[{"skill": "param-fuzz", "worked": True, "tools": ["http_request"],
                       "tool_calls": 1}], gates_=[_gate("params", "param-fuzz")])
    full = _assess(s, True)
    assert _owed_skills(full, blocking_only=True) == ["skill:params:param-fuzz"]
    assert full.next_phase is None
    # Weak profile: the single-touch bar counts (no game-then-stall) — nothing owed.
    assert _owed_skills(_assess(s, False)) == []


def test_F4_mined_hunt_skill_discharges():
    for hist in ([{"skill": "param-fuzz", "worked": True, "tool_calls": 3}],
                 [{"skill": "param-fuzz", "worked": True, "tool_calls": 1},
                  {"skill": "param-fuzz", "worked": True, "tool_calls": 1}]):
        s = _sess(skills=hist, gates_=[_gate("params", "param-fuzz")])
        assert _owed_skills(_assess(s, True)) == []


def test_F4_ai_redteam_needs_its_manual_layer_on_every_profile():
    s = _sess(skills=[{"skill": "ai-redteam", "worked": True, "tools": ["garak"],
                       "tool_calls": 6}], gates_=[_gate("llm", "ai-redteam")])
    full, weak = _assess(s, True), _assess(s, False)
    assert _owed_skills(full, blocking_only=True) == ["skill:llm:ai-redteam"]
    # Weak: still owed (the deep requirement is not a profile bar) but advisory.
    assert _owed_skills(weak) == ["skill:llm:ai-redteam"]
    assert not weak.owed(ph.EXPLOIT)
    # A toolchain-closed LLM cell IN THE SNAPSHOT matrix discharges it (no disk read).
    assert _owed_skills(_assess(s, True, matrix=LLM_CLOSED)) == []


def test_F4_matches_gates_skill_worked_in_exactly():
    hist = [{"skill": "param-fuzz", "worked": True, "tool_calls": 2},
            {"skill": "ai-redteam", "worked": True, "tools": ["redteam"], "tool_calls": 1},
            {"skill": "business-logic", "worked": False}]
    s = _sess(skills=hist, gates_=[_gate("a", "param-fuzz"), _gate("b", "ai-redteam"),
                                   _gate("c", "business-logic")])
    for enforce in (True, False):
        expected = sorted(f"skill:{g['id']}:{g['required_skills'][0]}" for g in s["gates"]
                          if not gates.skill_worked_in(g["required_skills"][0], s, EMPTY, enforce))
        assert sorted(_owed_skills(_assess(s, enforce))) == expected


def test_F4_raising_bar_counts_as_worked(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("read error")
    monkeypatch.setattr(gates, "skill_worked_in", boom)
    s = _sess(gates_=[_gate("params", "param-fuzz")])
    r = _assess(s, True)
    assert _owed_skills(r) == [] and r.degraded == ()


def test_F4_depth_saturated_agrees():
    s = _sess(skills=[{"skill": "param-fuzz", "worked": True, "tool_calls": 1}],
              gates_=[_gate("params", "param-fuzz")])
    import unittest.mock as um
    with um.patch.object(ph, "bridge_items", lambda fd, bridges=None: []), \
         um.patch.object(ph, "_enforce_deep_skills", lambda: True):
        assert ph.depth_saturated(s, {"findings": [], "chains": []}) is False
    with um.patch.object(ph, "bridge_items", lambda fd, bridges=None: []), \
         um.patch.object(ph, "_enforce_deep_skills", lambda: False):
        assert ph.depth_saturated(s, {"findings": [], "chains": []}) is True


# ── the surfaces derive from skill_owed ──────────────────────────────────────────────────

@pytest.fixture
def running(tmp_path, monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    monkeypatch.delenv("SMITH_OPERATOR_RESUME_ONLY", raising=False)
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
    scan_session.start("https://example.com", depth="standard")
    cur = scan_session.get()
    cur.update({"tools_called": ["httpx"], "gates": [], "deferred_gates": [],
                "skill_history": [dict(HUNT)]})
    scan_session._flush()
    monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
    monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
    monkeypatch.setattr(cov_mod, "get_matrix", lambda *a, **k: CLOSED)
    monkeypatch.setattr(cov_mod, "_load", lambda *a, **k: CLOSED)
    monkeypatch.setattr(findings, "_load", lambda: {"findings": [], "chains": []})
    yield cur
    scan_session._current = None


def test_F4_gate_blocker_and_phase_a_agree_after_reconcile(running):
    running["gates"] = [_gate("params", "param-fuzz"), _gate("creds", "credential-audit")]
    running["skill_history"].append({"skill": "param-fuzz", "worked": True,
                                     "tools": ["http_request"], "tool_calls": 1})
    scan_session.reconcile_worked_gates()
    out = _gate_blockers()
    assert len(out) == 2
    assert out[0].startswith("GATE [params]: ")
    assert "trigger: <<UNTRUSTED>>params trigger<<END>>; skill owed: param-fuzz." in out[0]
    assert out[1].startswith("GATE [creds]:")
    assert set(_owed_skills(rd.assess())) == {"skill:params:param-fuzz",
                                             "skill:creds:credential-audit"}
    # Mining param-fuzz clears BOTH the gate blocker line and the Phase-A obligation.
    running["skill_history"][-1]["tool_calls"] = 3
    scan_session.reconcile_worked_gates()
    out = _gate_blockers()
    assert len(out) == 1 and out[0].startswith("GATE [creds]:")
    assert _owed_skills(rd.assess()) == ["skill:creds:credential-audit"]


def test_F4_gate_blocker_omits_deferred_gate_but_it_stays_owed(running):
    running["gates"] = [_gate("params", "param-fuzz")]
    running["deferred_gates"] = ["params"]
    assert _gate_blockers() == []
    assert _owed_skills(rd.assess()) == ["skill:params:param-fuzz"]


def test_F4_gate_blocker_uses_the_passed_readiness(running):
    running["gates"] = [_gate("params", "param-fuzz")]
    empty = rd.Readiness(phase=ph.EXPLOIT, enforce_deep=True)
    assert _gate_blockers(empty) == []
    assert len(_gate_blockers(rd.assess())) == 1


def test_F4_phase_b_text_lists_each_owed_skill_once_full(running):
    running["scan_phase"] = ph.COVERAGE
    running["gates"] = [_gate("params", "param-fuzz")]
    out = cmod._thorough_keep_working_response(scan_session.get())
    assert "Still owed from an earlier phase" in out and "skill: param-fuzz" in out
    assert "Skills not yet run" not in out


def test_F4_phase_b_text_lists_advisory_skills_weak(running, monkeypatch):
    monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: False)
    running["scan_phase"] = ph.COVERAGE
    running["gates"] = [_gate("llm", "ai-redteam"), _gate("later", "param-fuzz")]
    running["deferred_gates"] = ["later"]
    running["skill_history"].append({"skill": "ai-redteam", "worked": True, "tools": ["garak"],
                                     "tool_calls": 4})
    out = cmod._thorough_keep_working_response(scan_session.get())
    assert "Skills not yet run: ai-redteam " in out
    assert "param-fuzz" not in out.split("Skills not yet run:", 1)[1].split("\n", 1)[0]

"""Step 8 — complete() advances the phase exactly ONCE per path (readiness.advance(max_steps=2)),
before the blockers, and threads one Readiness through blockers / finalize."""
from __future__ import annotations

import pytest

import core.session as scan_session
import core.session.phases as ph
from core.session import readiness
import mcp_server.session_tools as st
import mcp_server.session_tools.complete as cmod
from core.session import completion as C
from mcp_server.session_tools import completion_run as run_mod
from tests._completion_texts import keep_working_live


def _mark_terminal() -> dict:
    """A fake lifecycle.complete must still RECORD the terminal transition: complete() re-reads the
    status afterwards and refuses to claim a completion that did not happen (C2b)."""
    import core.session as _ss
    cur = _ss.get()
    if cur:
        cur["status"] = "complete"
    return cur or {}


def _collect_returns(monkeypatch, *texts):
    """S5: the decision walks ``completion.collect`` — patch it with typed blockers."""
    bs = tuple(C.Blocker("diagram_missing", f"b{i}") for i, _t in enumerate(texts))
    monkeypatch.setattr(C, "collect", lambda inp: C.Collected(bs))

CLOSED = {"matrix": [{"status": "tested_clean", "injection_type": "sqli"}], "endpoints": []}


@pytest.fixture
def saturated(tmp_path, monkeypatch):
    """A running standard scan whose Phase A and Phase B are both saturated."""
    import core.coverage as cov_mod
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    monkeypatch.delenv("SMITH_OPERATOR_RESUME_ONLY", raising=False)
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
    # fresh start: the doc-held completion counters are zero (C3a — no globals to reset)
    scan_session.start("https://example.com", depth="standard")
    cur = scan_session.get()
    cur.update({"tools_called": ["httpx"], "gates": [], "deferred_gates": [],
                "skill_history": [{"skill": "web-exploit", "worked": True,
                                   "tools": ["http_request"], "tool_calls": 5}]})
    scan_session._flush()
    monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
    monkeypatch.setattr(cov_mod, "get_matrix", lambda *a, **k: CLOSED)
    monkeypatch.setattr("core.session.tools_called", lambda: set())
    yield cur
    scan_session._current = None


def _spy_advance(monkeypatch):
    calls = []
    real = readiness.advance

    def spy(**kw):
        calls.append(kw.get("max_steps", 1))
        return real(**kw)
    monkeypatch.setattr(readiness, "advance", spy)
    return calls


def _phase_notes(monkeypatch):
    from core import logger
    notes = []
    real = logger.note
    monkeypatch.setattr(logger, "note", lambda m, *a, **k: notes.append(m) or real(m, *a, **k))
    return notes


def test_one_complete_moves_A_to_C_before_the_blockers(saturated, monkeypatch):
    notes = _phase_notes(monkeypatch)
    seen = {}

    def blockers(inp):
        seen["phase"] = scan_session.get()["scan_phase"]
        seen["r_phase"] = inp.readiness.phase
        return C.Collected((C.Blocker("diagram_missing", "d"),))
    monkeypatch.setattr(C, "collect", blockers)
    out = cmod._do_complete()
    assert "NO DIAGRAM" in out
    assert seen == {"phase": ph.SYNTHESIS, "r_phase": ph.SYNTHESIS}
    adv = [n for n in notes if str(n).startswith("PHASE_ADVANCE")]
    assert len(adv) == 2
    assert adv[0].startswith("PHASE_ADVANCE exploit → coverage (auto/saturation)")
    assert adv[1].startswith("PHASE_ADVANCE coverage → synthesis (auto/saturation)")


def test_saturated_scan_finalizes_in_one_complete(saturated, monkeypatch):
    seen = {}
    monkeypatch.setattr(scan_session, "complete",
                        lambda notes="", stop_reason=None, quality_gate=None: seen.update(
                            stop_reason=stop_reason, quality_gate=quality_gate) or _mark_terminal())
    _collect_returns(monkeypatch)
    out = cmod._do_complete()
    assert "SCAN COMPLETE" in out
    assert seen == {"stop_reason": "autonomous_saturated", "quality_gate": "passed"}


def test_exactly_one_advance_on_the_standard_path(saturated, monkeypatch):
    calls = _spy_advance(monkeypatch)
    saturated["tools_called"] = ["kali"]          # Phase A not saturated → keep-working branch
    scan_session._flush()                         # complete() reloads the doc from disk
    _collect_returns(monkeypatch)
    out = cmod._do_complete()
    assert "NOT YET COMPLETE" in out.upper()
    assert calls == [2]
    assert scan_session.get()["scan_phase"] == ph.EXPLOIT


def test_exactly_one_advance_on_the_blocked_path(saturated, monkeypatch):
    calls = _spy_advance(monkeypatch)
    _collect_returns(monkeypatch, "X")
    assert "BLOCKED" in cmod._do_complete()
    assert calls == [2]


def test_exactly_one_advance_on_the_thorough_path(saturated, monkeypatch):
    calls = _spy_advance(monkeypatch)
    saturated["depth"] = "thorough"
    saturated["tools_called"] = ["kali"]
    scan_session._flush()
    monkeypatch.setattr(st, "_min_iterations", lambda: 1)
    _collect_returns(monkeypatch)     # C1 (S11): post-floor thorough collects the quality gates
    out = cmod._do_complete()
    assert "NOT YET COMPLETE" in out.upper()
    assert calls == [2]


def test_keep_working_response_never_advances(saturated, monkeypatch):
    monkeypatch.setattr(readiness, "advance",
                        lambda **k: pytest.fail("keep-working must not advance"))
    saturated["tools_called"] = ["kali"]
    out = keep_working_live()
    assert "NOT YET COMPLETE" in out.upper()


def test_finalize_is_the_gathered_readiness_finalize_eligible(saturated, monkeypatch):
    """S5: the legacy _fully_saturated is gone — finalize is the ONE gathered Readiness's
    finalize_eligible (no second assess / graph build)."""
    from core import findings
    saturated["scan_phase"] = ph.SYNTHESIS
    inp = run_mod.gather(run_mod.gather_pre())
    assert inp.final_readiness.finalize_eligible is True
    assert inp.readiness is inp.final_readiness                 # running: one assessment
    saturated["scan_phase"] = ph.EXPLOIT
    assert run_mod.gather(run_mod.gather_pre()).final_readiness.finalize_eligible is False
    saturated["scan_phase"] = ph.SYNTHESIS
    high = {"findings": [{"id": "i1", "title": "IDOR", "severity": "high",
                          "status": "confirmed"}], "chains": []}
    monkeypatch.setattr(findings, "_load", lambda: high)
    assert run_mod.gather(run_mod.gather_pre()).final_readiness.finalize_eligible is False


def test_phase_blocker_uses_threaded_readiness(saturated):
    from core.session.completion_gates import phase_open_rows
    r_b = readiness.Readiness(phase=ph.COVERAGE, enforce_deep=True)
    assert [b.tag for b in phase_open_rows(r_b)] == ["PHASE B NOT COMPLETE"]
    r_c = readiness.Readiness(phase=ph.SYNTHESIS, enforce_deep=True)
    assert phase_open_rows(r_c) == []
    assert scan_session.get()["scan_phase"] == ph.EXPLOIT   # untouched by the read

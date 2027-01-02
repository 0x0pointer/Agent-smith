"""Completion-hold for operator sign-off (the 'honest autonomous gates, hold at completion'
decision). An operator-attended control-plane run must NOT self-mark complete — it holds for the
operator's dashboard sign-off via a one-time HIR; benchmark / unattended runs still self-complete
(holding one would hang on a human who never answers).

S12: driven through the real entry point (``_do_complete`` = render(run())) over a
finalize-eligible readiness with clean quality gates — the hold is ``completion._finish``'s
decision, the HIR ``completion_run.apply``'s effect (the old wrappers are gone)."""
import pytest

import core.session as scan_session
from core.session import completion as C
from core.session import phases as ph
from core.session import readiness
from mcp_server.session_tools import complete as _complete


@pytest.fixture(autouse=True)
def _saturated(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    monkeypatch.setattr(readiness, "assess",
                        lambda snap=None: readiness.Readiness(phase=ph.SYNTHESIS,
                                                              enforce_deep=True))
    monkeypatch.setattr(C, "collect", lambda inp: C.Collected(()))


def _running_synthesis_session(scan_mode="pentest"):
    """A running session parked in Phase C."""
    scan_session.start("http://t", scan_mode=scan_mode)
    scan_session._current["scan_phase"] = "synthesis"
    scan_session._flush()
    return scan_session._current


def test_completion_holds_for_operator_attended(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("pentest")
    msg = _complete._do_complete()
    assert "COMPLETION HELD" in msg
    now = scan_session.get()
    assert now["status"] == "intervention_required"          # paused for the operator
    assert now["intervention"]["code"] == "HIR_COMPLETION_SIGNOFF"


def test_completion_self_completes_for_benchmark(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("benchmark")
    msg = _complete._do_complete()                            # self-complete, don't hang
    assert "SCAN COMPLETE" in msg
    assert scan_session.get()["status"] == "complete"


def test_completion_self_completes_without_operator_env(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_RESUME_ONLY", raising=False)
    _running_synthesis_session("pentest")
    assert "SCAN COMPLETE" in _complete._do_complete()        # unattended → self-complete
    assert scan_session.get()["status"] == "complete"


def test_completion_hold_is_idempotent(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("pentest")
    _complete._do_complete()
    first_ts = scan_session.get()["intervention"]["triggered_at"]
    # A second call while the HIR is still pending must NOT stack a fresh intervention (C6: the
    # paused reply names the pending decision).
    msg2 = _complete._do_complete()
    assert "HIR_COMPLETION_SIGNOFF" in msg2
    assert scan_session.get()["intervention"]["triggered_at"] == first_ts
    assert scan_session.get()["status"] == "intervention_required"


def test_operator_complete_signoff_finalizes_not_reholds(monkeypatch):
    """Operator resolves the sign-off HIR with COMPLETE → the next complete() finalizes instead
    of re-raising the hold (so the HIR's own COMPLETE choice works, not just the dashboard button)."""
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("pentest")
    _complete._do_complete()                                         # raises the hold HIR
    scan_session.resolve_intervention("COMPLETE — finalize the scan")  # operator signs off
    msg = _complete._do_complete()                                   # now must finalize
    assert "SCAN COMPLETE" in msg
    assert scan_session.get()["status"] == "complete"


def test_operator_keep_going_reholds(monkeypatch):
    """Operator resolves with KEEP_GOING → the run resumes and a later saturated complete() HOLDS
    again (re-prompts), never silently self-completing."""
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("pentest")
    _complete._do_complete()
    scan_session.resolve_intervention("KEEP_GOING — keep hunting")
    msg = _complete._do_complete()
    assert "COMPLETION HELD" in msg
    assert scan_session.get()["status"] == "intervention_required"

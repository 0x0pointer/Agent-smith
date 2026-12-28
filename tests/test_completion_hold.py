"""Completion-hold for operator sign-off (the 'honest autonomous gates, hold at completion'
decision). An operator-attended control-plane run must NOT self-mark complete — it holds for the
operator's dashboard sign-off via a one-time HIR; benchmark / unattended runs still self-complete
(holding one would hang on a human who never answers)."""
import core.session as scan_session
from mcp_server.session_tools import complete as _complete


def _running_synthesis_session(scan_mode="pentest"):
    """A running session parked in Phase C, as _autonomous_finalize sees it."""
    scan_session.start("http://t", scan_mode=scan_mode)
    scan_session._current["scan_phase"] = "synthesis"
    scan_session._flush()
    return scan_session._current


def test_completion_holds_for_operator_attended(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    cur = _running_synthesis_session("pentest")
    msg = _complete._completion_held_for_operator(cur)
    assert msg is not None and "COMPLETION HELD" in msg
    now = scan_session.get()
    assert now["status"] == "intervention_required"          # paused for the operator
    assert now["intervention"]["code"] == "HIR_COMPLETION_SIGNOFF"


def test_completion_self_completes_for_benchmark(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    cur = _running_synthesis_session("benchmark")
    assert _complete._completion_held_for_operator(cur) is None   # self-complete, don't hang
    assert scan_session.get()["status"] == "running"             # no HIR raised


def test_completion_self_completes_without_operator_env(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_RESUME_ONLY", raising=False)
    cur = _running_synthesis_session("pentest")
    assert _complete._completion_held_for_operator(cur) is None   # unattended → self-complete


def test_completion_hold_is_idempotent(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    cur = _running_synthesis_session("pentest")
    _complete._completion_held_for_operator(cur)
    first_ts = scan_session.get()["intervention"]["triggered_at"]
    # A second call while the HIR is still pending must NOT stack a fresh intervention.
    msg2 = _complete._completion_held_for_operator(scan_session.get())
    assert msg2 is not None and "COMPLETION HELD" in msg2
    assert scan_session.get()["intervention"]["triggered_at"] == first_ts


def test_autonomous_finalize_holds_operator_attended(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("pentest")
    msg = _complete._autonomous_finalize("autonomous_saturated")
    assert "COMPLETION HELD" in msg
    assert scan_session.get()["status"] == "intervention_required"   # NOT self-completed


def test_autonomous_finalize_completes_benchmark(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("benchmark")
    msg = _complete._autonomous_finalize("autonomous_saturated")
    assert "SCAN COMPLETE" in msg
    assert scan_session.get()["status"] == "complete"


def test_operator_complete_signoff_finalizes_not_reholds(monkeypatch):
    """Operator resolves the sign-off HIR with COMPLETE → the next complete() finalizes instead
    of re-raising the hold (so the HIR's own COMPLETE choice works, not just the dashboard button)."""
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("pentest")
    _complete._autonomous_finalize("autonomous_saturated")           # raises the hold HIR
    scan_session.resolve_intervention("COMPLETE — finalize the scan")  # operator signs off
    msg = _complete._autonomous_finalize("autonomous_saturated")     # now must finalize
    assert "SCAN COMPLETE" in msg
    assert scan_session.get()["status"] == "complete"


def test_operator_keep_going_reholds(monkeypatch):
    """Operator resolves with KEEP_GOING → the run resumes and a later saturated complete() HOLDS
    again (re-prompts), never silently self-completing."""
    monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
    _running_synthesis_session("pentest")
    _complete._autonomous_finalize("autonomous_saturated")
    scan_session.resolve_intervention("KEEP_GOING — keep hunting")
    msg = _complete._autonomous_finalize("autonomous_saturated")
    assert "COMPLETION HELD" in msg
    assert scan_session.get()["status"] == "intervention_required"

"""Phase 2 remainder (docs/plan-danger-depth.md):
  2e — exploit-escalation push generalised from benchmark-only to deep-pivot (danger too)
  2f — deep-pivot start-norm block
  2h — benchmark mode auto-resolves the self-resolvable HIRs instead of pausing
"""
import pytest

import core.session as scan_session
import core.steering as steering
import core.qa_agent as _qa
from core.qa_agent import hir
from core.qa_agent.checks_health import _check_exploit_escalation


@pytest.fixture
def steer_session(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
    monkeypatch.setattr(steering, "_STEERING_FILE", tmp_path / "steering.json")
    monkeypatch.setattr(_qa, "_last_hir_trigger_ts", {})
    scan_session._current = None
    yield tmp_path
    scan_session._current = None


# ── HIR redesign: autonomous (nudge) is the DEFAULT even in pentest/danger; the
#    self-resolvable HIRs no longer pause unless the operator opts into supervised. ──

def test_hir_nudges_in_pentest_by_default(steer_session, monkeypatch):
    monkeypatch.delenv("SMITH_HIR_MODE", raising=False)        # default = autonomous
    scan_session.start("http://x.test", depth="standard", scan_mode="pentest")
    hir._hir("HIR_BUDGET_LIMIT", "budget nearly exhausted", [], ["EXTEND", "COMPLETE"])
    assert scan_session.get_intervention() is None             # NOT paused — steered
    directives = steering.steering_queue._load()
    assert any(d.get("trigger") == "HIR_AUTORESOLVE:HIR_BUDGET_LIMIT" for d in directives)


def test_hir_autoresolves_in_benchmark(steer_session):
    scan_session.start("http://x.test", depth="standard", scan_mode="benchmark")
    hir._hir("HIR_BUDGET_LIMIT", "budget nearly exhausted", [], ["EXTEND", "COMPLETE"])
    assert scan_session.get_intervention() is None             # NOT paused
    directives = steering.steering_queue._load()
    assert any(d.get("trigger") == "HIR_AUTORESOLVE:HIR_BUDGET_LIMIT" for d in directives)


def test_hir_pauses_when_supervised(steer_session, monkeypatch):
    # Operator opt-in restores the old blocking pause — a deliberate choice, not a size guess.
    monkeypatch.setenv("SMITH_HIR_MODE", "supervised")
    scan_session.start("http://x.test", depth="danger", scan_mode="pentest")
    hir._hir("HIR_BUDGET_LIMIT", "budget nearly exhausted", [], ["EXTEND", "COMPLETE"])
    iv = scan_session.get_intervention()
    assert iv and iv.get("code") == "HIR_BUDGET_LIMIT"          # supervised → paused


def test_agent_intervene_suppressed_in_benchmark(steer_session):
    from mcp_server.session_tools.hir import _do_intervene
    scan_session.start("http://x.test", depth="standard", scan_mode="benchmark")
    out = _do_intervene({"situation": "stuck on target"})
    assert "CONTINUE" in out
    assert scan_session.get_intervention() is None          # autonomous → NOT paused


def test_agent_intervene_pauses_in_danger(steer_session):
    from mcp_server.session_tools.hir import _do_intervene
    scan_session.start("http://x.test", depth="danger", scan_mode="pentest")
    _do_intervene({"situation": "need a human decision"})
    assert scan_session.get_intervention() is not None      # danger keeps human-in-the-loop


# ── 2e: exploit-escalation fires under deep-pivot (danger + benchmark), not normal ──

def _crit_findings():
    # findings carry their time under "timestamp" (core.findings.append)
    return {"findings": [{"title": "RCE via SSTI", "severity": "critical",
                          "target": "http://x.test/t", "timestamp": "2020-01-01T00:00:00+00:00"}]}


@pytest.mark.parametrize("session_data,fires", [
    ({"scan_mode": "benchmark"}, True),
    ({"depth": "danger"}, True),
    ({"scan_mode": "pentest", "depth": "standard"}, False),
    ({"scan_mode": "pentest", "depth": "thorough"}, False),
])
def test_exploit_escalation_deep_pivot_gating(steer_session, session_data, fires):
    scan_session.start("http://x.test", depth=session_data.get("depth", "standard"),
                       scan_mode=session_data.get("scan_mode", "pentest"))
    res = _check_exploit_escalation([], _crit_findings(), session_data)
    assert (res is not None) is fires
    if fires:
        assert res["code"] == "EXPLOIT_ESCALATION"


# ── deep-pivot nudge is SILENCED once the finding was genuinely followed up, through any of
#    several robust signals — so it stops regenerating forever on a finding the agent already
#    chained / documented / exploited (the live #deep-pivot false-negative bug). ──

_OLD = "2020-01-01T00:00:00+00:00"          # well past the 10-min grace
_NEWER = "2020-01-01T01:00:00+00:00"        # a tool entry AFTER the finding
_OLDER = "2019-12-31T23:00:00+00:00"        # a tool entry BEFORE the finding


def _finding(**over):
    f = {"id": "f-rce", "title": "RCE via SSTI", "severity": "critical",
         "target": "http://x.test/t", "timestamp": _OLD}
    f.update(over)
    return f


def _fires(entries, findings, tmp):
    scan_session.start("http://x.test", depth="danger", scan_mode="pentest")
    return _check_exploit_escalation(entries, findings, {"depth": "danger"}) is not None


def test_exploit_escalation_silenced_by_proven_chain(steer_session):
    # The finding is an endpoint of a proven chain → demonstrated impact, no nag.
    findings = {"findings": [_finding()],
                "chains": [{"name": "k", "steps": [{"from_finding_id": "f-rce",
                                                    "to_finding_id": "f-x"}]}]}
    assert _fires([], findings, steer_session) is False


def test_exploit_escalation_silenced_by_dismissed_lead(steer_session):
    # An honest documented dead-end (dismissed) is a resolution, not a gap.
    findings = {"findings": [_finding(escalation_leads=[
        {"lead": "RCE path blocked — PIN not derivable remotely.", "status": "dismissed"}])]}
    assert _fires([], findings, steer_session) is False


def test_exploit_escalation_silenced_by_string_deadend_lead(steer_session):
    # A bare-string lead is coerced (normalize_escalation_leads) → 'dismissed' → silences.
    findings = {"findings": [_finding(
        escalation_leads="DISMISSED: not exploitable, read-only disclosure.")]}
    assert _fires([], findings, steer_session) is False


def test_exploit_escalation_silenced_by_done_lead(steer_session):
    findings = {"findings": [_finding(escalation_leads=[
        {"lead": "weaponized to shell", "status": "done"}])]}
    assert _fires([], findings, steer_session) is False


def test_exploit_escalation_silenced_by_host_tooling(steer_session):
    # http_request against the finding host AFTER it was logged counts as follow-up.
    entries = [{"type": "TOOL", "name": "http_request",
                "target": "http://x.test/console", "ts": _NEWER}]
    assert _fires(entries, {"findings": [_finding()]}, steer_session) is False


def test_exploit_escalation_silenced_by_kali_command_host(steer_session):
    # kali/sqlmap entries log an EMPTY target; the host rides in the command string.
    entries = [{"type": "TOOL", "name": "kali_sqlmap", "target": "",
                "command": "sqlmap -u http://x.test/t --dump", "ts": _NEWER}]
    assert _fires(entries, {"findings": [_finding()]}, steer_session) is False


def test_exploit_escalation_not_silenced_by_other_host(steer_session):
    # Tooling against a DIFFERENT host must not silence this finding's nudge.
    entries = [{"type": "TOOL", "name": "http_request",
                "target": "http://other.test/x", "ts": _NEWER},
               {"type": "TOOL", "name": "kali", "target": "",
                "command": "nmap 10.0.0.5", "ts": _NEWER}]
    assert _fires(entries, {"findings": [_finding()]}, steer_session) is True


def test_exploit_escalation_not_silenced_by_tooling_before_finding(steer_session):
    # A tool run BEFORE the finding was logged is not follow-up.
    entries = [{"type": "TOOL", "name": "http_request",
                "target": "http://x.test/t", "ts": _OLDER}]
    assert _fires(entries, {"findings": [_finding()]}, steer_session) is True


# ── 2f: deep-pivot start norm shows for danger + benchmark, not a normal scan ──

def test_start_norm_deep_pivot_block(coverage_file):
    # Three INDEPENDENT start scenarios on one target. Complete each before the next:
    # a re-issued start over a still-running scan now resumes in place rather than
    # re-initialising (IMPROVEMENT-PLAN 1.1), so the scenarios must not overlap.
    import core.session as scan_session
    from mcp_server.session_tools import _do_start
    assert "DEEP-PIVOT MODE" in _do_start({"target": "example.com", "depth": "danger"})
    scan_session.complete()
    assert "DEEP-PIVOT MODE" in _do_start(
        {"target": "example.com", "depth": "standard", "scan_mode": "benchmark"})
    scan_session.complete()
    assert "DEEP-PIVOT MODE" not in _do_start({"target": "example.com", "depth": "standard"})

"""Step 7 — the Phase-A drain gate is an advance point (wedge guard).

With the status() advance gone (F3), a saturated Phase A must not be refused a drain op with an
empty owed list: the gate advances when nothing blocking is owed, returns an operator notice when
the run is operator-gated, and otherwise redirects with the owed obligations named."""
from __future__ import annotations

import pytest

import core.session as _sess
import core.session.phases as ph
from mcp_server.report_tools import coverage as covmod


@pytest.fixture
def running(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    _sess.start("example.com")
    cur = _sess.get()
    cur.update({"tools_called": ["httpx"], "gates": [], "deferred_gates": [],
                "skill_history": [{"skill": "web-exploit", "worked": True,
                                   "tools": ["http_request"], "tool_calls": 5}]})
    _sess._flush()
    monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])

    async def fake_sweep(data, cov):
        return "SWEPT"
    monkeypatch.setattr(covmod, "_do_coverage_sweep", fake_sweep)
    yield cur
    _sess._current = None


async def test_saturated_phase_a_advances_and_drain_proceeds(running):
    out = await covmod._do_coverage({"type": "sweep"})
    assert out == "SWEPT"
    assert _sess.get()["scan_phase"] == ph.COVERAGE


async def test_operator_gated_returns_notice_not_empty_refusal(running, monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_GATED_PHASES", "1")
    out = await covmod._do_coverage({"type": "sweep"})
    assert out.startswith("AWAITING OPERATOR")
    assert "saturated" in out and "DEFERRED" not in out
    assert _sess.get()["scan_phase"] == ph.EXPLOIT
    assert _sess.get().get("phase_advice") == ph.COVERAGE


async def test_unsaturated_redirects_with_owed_lines(running, monkeypatch):
    import core.findings as findings
    monkeypatch.setattr(findings, "_load", lambda: {"findings": [
        {"id": "f1", "severity": "high", "title": "IDOR on /acct", "status": "confirmed"}],
        "chains": []})
    out = await covmod._do_coverage({"type": "bulk_tested"})
    assert out.startswith("DEFERRED") and "PHASE A" in out
    assert "IDOR on /acct" in out
    assert _sess.get()["scan_phase"] == ph.EXPLOIT


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(tools_called=["kali"]),                       # recon_not_run only
    lambda c: c.update(skill_history=[{"skill": "web-exploit"}]),    # hunt_not_started only
])
async def test_deferred_never_has_an_empty_owed_list(running, mutate):
    mutate(running)
    out = await covmod._do_coverage({"type": "next_batch"})
    assert out.startswith("DEFERRED")
    body = out.split("\n", 1)[1]
    assert "discharged by:" in body                                  # a named obligation
    assert "Drive every confirmed finding" not in body               # not the generic fallback

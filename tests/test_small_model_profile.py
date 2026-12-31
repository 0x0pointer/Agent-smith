"""
Tests for the small-model profile behaviour: profile-gated thorough passes,
condensed adjudication directive, and one-blocker-at-a-time completion.
"""
import pytest

import core.session
from core.adjunction.directive import build_adjudication_directive
from core.adjunction.rubric import rubric_digest, rubric_text
import mcp_server.session_tools as st


def _set_profile(monkeypatch, profile):
    monkeypatch.setattr(core.session, "_current",
                        {"status": "running", "model_profile": profile, "depth": "standard"})


# ── #4 profile-gated thorough passes ────────────────────────────────────────

@pytest.mark.parametrize("profile,expected", [("full", 3), ("medium", 2), ("small", 1)])
def test_min_iterations(monkeypatch, profile, expected):
    _set_profile(monkeypatch, profile)
    assert st._min_iterations() == expected


@pytest.mark.parametrize("profile,expected", [("full", False), ("medium", True), ("small", True)])
def test_condensed_flag(monkeypatch, profile, expected):
    _set_profile(monkeypatch, profile)
    assert st._condensed_directives() is expected


# ── #3 digest adjudication directive ────────────────────────────────────────

def test_rubric_digest_is_compact():
    assert len(rubric_digest()) < len(rubric_text())
    # one line per band, no examples
    assert rubric_digest().count("\n") <= 6


def test_adjudication_directive_digest_much_shorter():
    pending = [{"id": "1", "severity": "high", "title": "SQLi", "description": "d"}]
    full = build_adjudication_directive(pending, digest=False)
    dig = build_adjudication_directive(pending, digest=True)
    assert len(dig) < len(full) / 2
    assert "ADJUDICATION REQUIRED" in dig and "SQLi" in dig
    assert "FINDINGS BAR" in dig            # anti_fp_digest embedded
    assert "REJECT THESE ANTI-PATTERNS" in full and "REJECT THESE ANTI-PATTERNS" not in dig


# ── #1 one-blocker-at-a-time ─────────────────────────────────────────────────

def test_blocker_priority_orders_concrete_before_hygiene():
    # (C13 removed the dead ITERATION GATE entry — no blocker carries that tag any more.)
    assert st._blocker_priority("GATE [x]: chain") < st._blocker_priority("NO POC FILES: 1")
    assert st._blocker_priority("ADJUDICATION REQUIRED — 3") < st._blocker_priority("NO DIAGRAM: ...")


def _blocked_verdict(monkeypatch, profile, *blockers):
    """A blocked Verdict under ``profile``'s resolved Policy (what gather_pre would build)."""
    from core.session import completion as C
    from mcp_server.session_tools import completion_run
    _set_profile(monkeypatch, profile)
    policy = completion_run._policy(core.session._current)
    return C.Verdict("blocked", blockers=tuple(blockers), counters=C.Counters(attempts=1),
                     policy=policy)


def test_small_profile_surfaces_one_blocker(monkeypatch):
    from core.session import completion as C
    from mcp_server.session_tools import completion_render
    v = _blocked_verdict(
        monkeypatch, "small",
        C.Blocker("diagram_missing", "diagram", legacy_text="NO DIAGRAM: add a Mermaid diagram"),
        C.Blocker("skill_gate", "gate:auth_coverage", qualifier="auth_coverage",
                  legacy_text="GATE [auth_coverage]: chain into credential-audit"),
        C.Blocker("lead_pending", "leads", legacy_text="PENDING LEADS: 1 lead"))
    assert v.policy.condensed is True
    assert v.top().kind == "skill_gate"
    out = completion_render.render_text(v)
    assert "ONE AT A TIME" in out
    # the highest-priority blocker (GATE) is surfaced; the others are held back
    assert "GATE [auth_coverage]" in out
    assert "PENDING LEADS" not in out
    assert "NO DIAGRAM" not in out


def test_full_profile_shows_all_blockers(monkeypatch):
    """Full profile (condensed_directives=False) gets the whole wall at once —
    large-context models absorb it in one pass and a batched fix is fewer
    round-trips. Serialization is only for condensed (medium/small) profiles."""
    from core.session import completion as C
    from mcp_server.session_tools import completion_render
    v = _blocked_verdict(
        monkeypatch, "full",
        C.Blocker("skill_gate", "gate:a", qualifier="a", legacy_text="GATE [a]: x"),
        C.Blocker("diagram_missing", "diagram", legacy_text="NO DIAGRAM: y"))
    assert v.policy.condensed is False
    out = completion_render.render_text(v)
    assert "ONE AT A TIME" not in out
    assert "GATE [a]" in out
    assert "NO DIAGRAM" in out

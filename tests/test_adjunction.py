"""
Tests for the adjunction final-QA adjudication package and its wiring into the
completion gate.

Covers:
  - rubric: rubric_text content, validate_severity_vs_impact, severity_rank
  - verdict: is_adjudicated, coerce_adjudication
  - gate: pending_findings scope, adjudication_blockers
  - directive: persona/rubric/illustration present, inflated-severity hint
  - integration: completion.collect blocks until findings are adjudicated
"""
import pytest

import core.adjunction as A


# ── rubric ─────────────────────────────────────────────────────────────────────

def test_rubric_text_lists_all_bands_and_anchors():
    text = A.rubric_text()
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert sev in text
    # A few anchor phrases that pin the canonical meaning.
    assert "Unauthenticated RCE" in text
    assert "BOLA" in text or "IDOR" in text
    assert "bearer headers" in text  # the CORS / header-auth low-severity anchor


def test_severity_rank_orders_correctly():
    assert A.severity_rank("critical") > A.severity_rank("high") > A.severity_rank("medium")
    assert A.severity_rank("medium") > A.severity_rank("low") > A.severity_rank("info")
    assert A.severity_rank("bogus") == -1


def test_validate_severity_vs_impact_flags_inflated():
    ok, hint = A.validate_severity_vs_impact("critical", "missing security header, informational only")
    assert ok is False
    assert hint and "low-impact" in hint


def test_validate_severity_vs_impact_passes_real_high():
    ok, hint = A.validate_severity_vs_impact("high", "BOLA reading another user's records")
    assert ok is True and hint is None


def test_validate_severity_vs_impact_ignores_medium_and_below():
    assert A.validate_severity_vs_impact("medium", "missing header") == (True, None)
    assert A.validate_severity_vs_impact("low", "anything") == (True, None)


# ── exploit-chain terminal-blast-radius rescoring ───────────────────────────────

def test_chain_terminal_severity_critical_on_proven_ato():
    finding = {"escalation_leads": [
        {"lead": "info-disclosure leaks reset token", "status": "done",
         "result": "used token to achieve full account takeover of victim"},
    ]}
    assert A.chain_terminal_severity(finding) == "critical"


def test_chain_terminal_severity_high_on_cross_object():
    finding = {"escalation_leads": [
        {"lead": "enumerate ids", "status": "done", "result": "read another user's records via IDOR"},
    ]}
    assert A.chain_terminal_severity(finding) == "high"


def test_chain_terminal_severity_none_when_unproven_or_absent():
    # done but no result → not proven
    assert A.chain_terminal_severity(
        {"escalation_leads": [{"lead": "RCE maybe", "status": "done"}]}
    ) is None
    # pending lead → not proven
    assert A.chain_terminal_severity(
        {"escalation_leads": [{"lead": "RCE", "status": "pending", "result": "code execution"}]}
    ) is None
    # no leads at all
    assert A.chain_terminal_severity({}) is None
    assert A.chain_terminal_severity({"escalation_leads": "nope"}) is None


def test_coerce_adjudication_raises_severity_for_proven_chain():
    finding = {
        "id": "f1", "severity": "medium",
        "escalation_leads": [
            {"lead": "open redirect + oauth", "status": "done",
             "result": "captured victim code → account takeover"},
        ],
    }
    out = A.coerce_adjudication(
        {"reproducible": True, "revised_severity": "medium", "rationale": "chained to ATO",
         "artifact_id": "http_request_1_a"},
        finding,
    )
    assert out["revised_severity"] == "critical"
    assert out["chain_escalated_from"] == "medium"


def test_coerce_adjudication_does_not_lower_for_weaker_chain():
    # A high finding whose proven chain only reaches a 'high' terminal stays high
    # (the rule only ever raises, never lowers).
    finding = {
        "id": "f1", "severity": "high",
        "escalation_leads": [
            {"lead": "idor", "status": "done", "result": "read another user's data"},
        ],
    }
    out = A.coerce_adjudication(
        {"reproducible": True, "revised_severity": "high", "rationale": "x", "artifact_id": "a1"},
        finding,
    )
    assert out["revised_severity"] == "high"
    assert "chain_escalated_from" not in out


# ── verdict ──────────────────────────────────────────────────────────────────

def test_is_adjudicated_requires_rationale():
    assert A.is_adjudicated({"adjudication": {"rationale": "reproduced; confirmed"}}) is True
    assert A.is_adjudicated({"adjudication": {"rationale": ""}}) is False
    assert A.is_adjudicated({"adjudication": {}}) is False
    assert A.is_adjudicated({}) is False
    assert A.is_adjudicated({"adjudication": "nope"}) is False


def test_is_adjudicated_reproducible_requires_artifact():
    # reproducible=true with no artifact_id is hollow → not adjudicated.
    assert A.is_adjudicated(
        {"adjudication": {"reproducible": True, "rationale": "it works"}}
    ) is False
    assert A.is_adjudicated(
        {"adjudication": {"reproducible": True, "rationale": "it works", "artifact_id": "   "}}
    ) is False
    # reproducible=true WITH an artifact_id present → adjudicated.
    assert A.is_adjudicated(
        {"adjudication": {"reproducible": True, "rationale": "it works", "artifact_id": "http_request_1_a"}}
    ) is True
    # reproducible=false never needs an artifact.
    assert A.is_adjudicated(
        {"adjudication": {"reproducible": False, "rationale": "could not reproduce"}}
    ) is True


def test_coerce_adjudication_fills_original_from_finding():
    finding = {"id": "f1", "severity": "high"}
    out = A.coerce_adjudication(
        {"reproducible": True, "revised_severity": "low", "rationale": "header auth, no cookie ride"},
        finding,
    )
    assert out["original_severity"] == "high"
    assert out["revised_severity"] == "low"
    assert out["reproducible"] is True
    assert out["rationale"]


def test_coerce_adjudication_coerces_string_reproducible():
    out = A.coerce_adjudication({"reproducible": "no", "rationale": "could not reproduce"}, {})
    assert out["reproducible"] is False


def test_coerce_adjudication_carries_artifact_id():
    # coerce normalizes and carries artifact_id through; it does NOT enforce
    # presence (that's the report_tools boundary + is_adjudicated backstop).
    out = A.coerce_adjudication(
        {"reproducible": True, "rationale": "reproduced it", "artifact_id": "http_request_1_a"}, {}
    )
    assert out["artifact_id"] == "http_request_1_a"
    # reproducible=false does not require / carry an artifact.
    out2 = A.coerce_adjudication({"reproducible": False, "rationale": "no repro"}, {})
    assert "artifact_id" not in out2
    # A reproducible verdict with no artifact still coerces (not None) but will
    # fail is_adjudicated and be rejected at the boundary.
    out3 = A.coerce_adjudication({"reproducible": True, "rationale": "works"}, {})
    assert out3 is not None and A.is_adjudicated({"adjudication": out3}) is False


def test_coerce_adjudication_rejects_empty_rationale():
    assert A.coerce_adjudication({"reproducible": True, "rationale": "   "}, {}) is None
    assert A.coerce_adjudication("not a dict", {}) is None


def test_coerce_adjudication_invalid_revised_falls_back_to_original():
    out = A.coerce_adjudication(
        {"revised_severity": "bogus", "original_severity": "high", "rationale": "x"}, {}
    )
    assert out["revised_severity"] == "high"


# ── gate ─────────────────────────────────────────────────────────────────────

def _finding(fid, sev, adjudicated=False, **extra):
    f = {"id": fid, "severity": sev, "title": f"finding {fid}", "target": "https://t/x"}
    f.update(extra)
    if adjudicated:
        f["adjudication"] = {"reproducible": True, "rationale": "reviewed", "artifact_id": "art1"}
    return f


def test_pending_findings_only_unadjudicated_high_critical():
    data = {"findings": [
        _finding("c1", "critical"),
        _finding("h1", "high"),
        _finding("h2", "high", adjudicated=True),
        _finding("m1", "medium"),       # out of scope
        _finding("l1", "low"),          # out of scope
    ]}
    pending = A.pending_findings(data)
    assert {f["id"] for f in pending} == {"c1", "h1"}


def test_adjudication_blockers_present_then_clears():
    data = {"findings": [_finding("h1", "high")]}
    blockers = A.adjudication_blockers(data)
    assert len(blockers) == 1
    assert "ADJUDICATION REQUIRED" in blockers[0]

    data["findings"][0]["adjudication"] = {"reproducible": True, "rationale": "reviewed", "artifact_id": "art1"}
    assert A.adjudication_blockers(data) == []


def test_adjudication_blockers_empty_when_no_inscope_findings():
    assert A.adjudication_blockers({"findings": [_finding("m1", "medium")]}) == []
    assert A.adjudication_blockers({"findings": []}) == []
    assert A.adjudication_blockers({}) == []


# ── directive ─────────────────────────────────────────────────────────────────

def test_directive_contains_persona_rubric_and_illustration():
    data = {"findings": [_finding("h1", "high", description="reflected xss in search")]}
    d = A.adjudication_blockers(data)[0]
    assert "SENIOR SECURITY REVIEWER" in d
    assert "SEVERITY RUBRIC" in d
    assert "Allow-Credentials" in d            # the illustrative CORS reasoning
    assert "update_finding" in d               # output contract
    assert "id=h1" in d                        # the concrete finding is listed


def test_directive_flags_inflated_severity_inline():
    data = {"findings": [
        _finding("h1", "high", description="missing security header, informational"),
    ]}
    d = A.adjudication_blockers(data)[0]
    assert "⚠" in d  # the validate_severity_vs_impact hint is surfaced to the reviewer


# ── integration: completion gate wiring ─────────────────────────────────────────

def _collect_kinds(data, *, condensed=False):
    """The completion decision's collected blocker kinds over constructed inputs (Phase C, nothing
    owed by readiness, no QA / gates / matrix) — the adjudication row in isolation, no patching."""
    from core.session import completion as C
    from core.session import phases as ph
    from core.session.readiness import Readiness
    inp = C.CompletionInputs(status="running", policy=C.Policy(condensed=condensed),
                             counters=C.Counters(),
                             readiness=Readiness(phase=ph.SYNTHESIS, enforce_deep=True),
                             findings=data, matrix={})
    return C.collect(inp)


def test_collect_completion_blockers_includes_adjudication():
    # A high finding that passes the POC + quality gates but is unadjudicated.
    finding = _finding(
        "h1", "high",
        poc_files=["pocs/h1.http"],
        evidence="HTTP/1.1 200 ... reflected",
        reproduction={"type": "http", "command": "curl ...", "expected": "200"},
    )
    data = {"findings": [finding], "diagrams": [{"id": "d1", "mermaid": "graph TD"}]}
    blockers = _collect_kinds(data)
    assert [b.kind for b in blockers] == ["adjudication_pending"]
    from mcp_server.session_tools.completion_render import blocker_text
    text = blocker_text(blockers[0])
    assert text.startswith("ADJUDICATION REQUIRED: ")
    assert "finding: <<UNTRUSTED>>h1<<END>>" in text          # C4: the facts, fenced
    # condensed profiles collect the same blocker (C4: the wording no longer differs by profile)
    [dig] = _collect_kinds(data, condensed=True)
    assert (dig.kind, dig.count, dig.evidence) == ("adjudication_pending", blockers[0].count,
                                                   blockers[0].evidence)

    # Once adjudicated, the adjudication blocker is gone.
    finding["adjudication"] = {"reproducible": True, "rationale": "reproduced; stays high", "artifact_id": "art1"}
    assert not any(b.kind == "adjudication_pending" for b in _collect_kinds(data))


# ── verification_from_adjudication (adjudication → dashboard label) ──────────────

def test_verification_none_without_rationale():
    # Not a real verdict → leave verification_status untouched.
    assert A.verification_from_adjudication({}, None) is None
    assert A.verification_from_adjudication({}, {"reproducible": True}) is None
    assert A.verification_from_adjudication({}, {"rationale": "   "}) is None
    assert A.verification_from_adjudication({}, "nope") is None


def test_verification_not_confirmed_when_not_reproducible():
    adj = {"reproducible": False, "rationale": "re-test could not reproduce"}
    assert A.verification_from_adjudication({}, adj) == "not_confirmed"


def test_verification_confirmed_dynamic_for_live_repro():
    adj = {"reproducible": True, "rationale": "reproduced live", "artifact_id": "a1"}
    assert A.verification_from_adjudication({}, adj) == "confirmed_dynamic"


def test_verification_code_confirmed_when_trace_present():
    adj = {"reproducible": True, "rationale": "proven in source", "artifact_id": "a1"}
    finding = {"trace": [{"kind": "entrypoint"}, {"kind": "sink"}]}
    assert A.verification_from_adjudication(finding, adj) == "code_confirmed"


def test_verification_confirmed_dynamic_when_reproducible_omitted():
    # coerce defaults reproducible→True for a kept finding; a rationale-only
    # verdict is still "confirmed", not left unverified.
    adj = {"rationale": "kept — clearly exploitable"}
    assert A.verification_from_adjudication({}, adj) == "confirmed_dynamic"
    # empty / non-list trace does not upgrade to code_confirmed
    assert A.verification_from_adjudication({"trace": []}, adj) == "confirmed_dynamic"


# ── triage scope wider than completion scope (medium included in triage) ────────

def _mk(sev, adjudicated=False):
    f = {"severity": sev, "title": f"{sev} finding"}
    if adjudicated:
        f["adjudication"] = {"reproducible": True, "rationale": "ok", "artifact_id": "a1"}
    return f


def test_triage_severities_includes_medium_completion_does_not():
    assert "medium" in A.TRIAGE_SEVERITIES
    assert "medium" not in A.ADJUDICATION_SEVERITIES
    assert set(A.ADJUDICATION_SEVERITIES) == {"critical", "high"}


def test_pending_findings_default_scope_excludes_medium():
    data = {"findings": [_mk("critical"), _mk("high"), _mk("medium"), _mk("info")]}
    pending = A.pending_findings(data)  # default = completion scope
    sevs = sorted(f["severity"] for f in pending)
    assert sevs == ["critical", "high"]


def test_pending_findings_triage_scope_includes_medium():
    data = {"findings": [_mk("critical"), _mk("high"), _mk("medium"), _mk("info")]}
    pending = A.pending_findings(data, severities=A.TRIAGE_SEVERITIES)
    sevs = sorted(f["severity"] for f in pending)
    assert sevs == ["critical", "high", "medium"]  # info still excluded


def test_pending_findings_triage_scope_skips_adjudicated_medium():
    data = {"findings": [_mk("medium"), _mk("medium", adjudicated=True)]}
    pending = A.pending_findings(data, severities=A.TRIAGE_SEVERITIES)
    assert len(pending) == 1  # the already-adjudicated medium is not pending


def test_adjudication_blockers_ignore_unadjudicated_medium():
    # A medium finding must NOT block scan completion (completion scope stays high/crit).
    data = {"findings": [_mk("medium"), _mk("high", adjudicated=True)]}
    assert A.adjudication_blockers(data) == []
    # but an un-adjudicated high still blocks
    data2 = {"findings": [_mk("high")]}
    assert A.adjudication_blockers(data2) != []

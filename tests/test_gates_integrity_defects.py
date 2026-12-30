"""Regression tests for small correctness defects in the completion / coverage gates.

(a) N/A evidence: the completion gate + QA NA_ABUSE check must use na_is_evidenced
    (artifact or na_basis), not free-text tested_by.
(b) A dismissed false-positive high finding must not demand a PoC.
(c) Free-text string escalation leads are judged the same way phases.py judges them.
(d) Finding auto-link must not report a PERSISTENCE FAULT as a linked cell.
(e) Phase / deep-pivot / surface-cover blockers have explicit condensed priorities.
"""
import json
from unittest.mock import patch

import pytest

import core.session
import mcp_server.session_tools as st
from core.qa_agent import _check_na_abuse


def _na(cid, **kw):
    c = {"id": cid, "endpoint_id": "ep1", "param": "q", "param_type": "query",
         "injection_type": "sqli", "status": "not_applicable",
         "tested_by": "", "artifact_id": "", "notes": ""}
    c.update(kw)
    return c


# ── (a) N/A evidence ─────────────────────────────────────────────────────────

def test_integrity_gate_rejects_na_evidenced_only_by_free_text_tested_by():
    cells = [_na("c1", tested_by="manual")]
    out = st._integrity_blockers(cells, enforce_cov=False, ctf_mode=False)
    assert any("injection-type N/A cell(s) cite no artifact_id" in b for b in out), out


def test_integrity_gate_accepts_na_with_artifact_or_basis():
    cells = [_na("c1", artifact_id="http_request_1"), _na("c2", na_basis="fact")]
    out = st._integrity_blockers(cells, enforce_cov=False, ctf_mode=False)
    assert not any("injection-type N/A" in b for b in out), out


def test_na_abuse_does_not_count_artifact_backed_na(tmp_path, monkeypatch):
    import core.steering as st_mod
    import core.qa_agent as qa_mod
    sf = tmp_path / "steering_queue.json"
    monkeypatch.setattr(st_mod, "_STEERING_FILE", sf)
    monkeypatch.setattr(qa_mod, "_STEERING_FILE", sf)
    matrix = ([{"status": "not_applicable", "artifact_id": f"http_request_{i}"} for i in range(8)]
              + [{"status": "tested_clean"}] * 2)
    assert _check_na_abuse({"matrix": matrix}) is None


def test_na_abuse_still_counts_tested_by_only_na(tmp_path, monkeypatch):
    import core.steering as st_mod
    import core.qa_agent as qa_mod
    sf = tmp_path / "steering_queue.json"
    monkeypatch.setattr(st_mod, "_STEERING_FILE", sf)
    monkeypatch.setattr(qa_mod, "_STEERING_FILE", sf)
    matrix = ([{"status": "not_applicable", "tested_by": "manual"}] * 8
              + [{"status": "tested_clean"}] * 2)
    alert = _check_na_abuse({"matrix": matrix})
    assert alert is not None and alert["code"] == "NA_ABUSE"


# ── (b) false positive excluded from PoC requirement ─────────────────────────

def _collect(data):
    with patch("mcp_server.session_tools._gate_blockers", return_value=[]), \
         patch("mcp_server.session_tools._qa_blockers", return_value=[]), \
         patch("mcp_server.session_tools._escalation_lead_blockers", return_value=[]), \
         patch("mcp_server.session_tools._coverage_blockers", return_value=[]):
        return st._collect_completion_blockers(data=data, effective=set())


def test_false_positive_high_finding_does_not_require_poc(coverage_file):
    core.session.start("https://example.com")
    data = {"findings": [{"id": "f1", "title": "Bogus SQLi", "severity": "high",
                          "status": "false_positive", "poc_files": []}],
            "diagrams": ["d"]}
    blockers = _collect(data)
    assert not any("NO POC" in b for b in blockers), blockers
    assert not any("FINDING QUALITY" in b for b in blockers), blockers


def test_confirmed_high_finding_still_requires_poc(coverage_file):
    core.session.start("https://example.com")
    data = {"findings": [{"id": "f1", "title": "Real SQLi", "severity": "high",
                          "poc_files": []}],
            "diagrams": ["d"]}
    assert any("NO POC" in b for b in _collect(data))


# ── (c) string escalation leads ──────────────────────────────────────────────

def test_free_text_pending_lead_blocks_completion():
    data = {"findings": [{"title": "SQLi", "escalation_leads":
                          "will try stacked queries for RCE next"}]}
    out = st._escalation_lead_blockers(data)
    assert out and "PENDING LEADS: 1" in out[0], out


def test_free_text_string_list_element_pending_lead_blocks():
    data = {"findings": [{"title": "SQLi", "escalation_leads":
                          ["will try stacked queries for RCE next"]}]}
    assert st._escalation_lead_blockers(data)


def test_completion_and_phases_agree_on_leads():
    from core.session.phases import _lead_dicts
    for raw in ("will try X next", "dead end: error-based only, no stacked queries",
                [{"lead": "x", "status": "pending"}], [{"lead": "y", "status": "done"}]):
        f = {"title": "t", "escalation_leads": raw}
        phases_pending = any(l.get("status") == "pending" for l in _lead_dicts(f))
        gate_pending = bool(st._escalation_lead_blockers({"findings": [f]}))
        assert phases_pending == gate_pending, raw


# ── (d) auto-link persistence fault ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_autolink_persistence_fault_is_not_a_link(coverage_file, tmp_path, monkeypatch):
    import core.coverage as cov
    import core.findings
    import mcp_server.report_tools as rt
    ff = tmp_path / "findings.json"
    ff.write_text(json.dumps({"findings": [{"id": "F-sqli", "title": "F", "severity": "high"}]}))
    monkeypatch.setattr(core.findings, "FINDINGS_FILE", ff)
    await cov.add_endpoint(
        "/login", "POST",
        params=[{"name": "username", "type": "body_json", "value_hint": "string"}],
        discovered_by="test")
    art = "http_request-autolinkpf"
    (cov._ARTIFACTS_DIR / f"{art}.txt").write_text('{"status":200,"headers":{},"body":"x"}')
    # Simulate the read-back durability check failing (write silently dropped).
    monkeypatch.setattr(cov, "_verify_cells_persisted", lambda applied: list(applied))
    cell_id = await rt._autolink_finding_to_cell(
        "F-sqli", "SQL Injection in /login username parameter", "x",
        "http://t/login", art)
    assert cell_id is None


# ── (e) condensed blocker priorities ─────────────────────────────────────────

PHASE_A = "PHASE A NOT COMPLETE — you can't finish yet."
PHASE_B = "PHASE B NOT COMPLETE — you can't finish yet."
DEEP_PIVOT = "DEEP-PIVOT — 2 internal host(s) discovered but NONE reached yet: 10.0.0.2, 10.0.0.3."
COVER = "COVER UNCOVERED SURFACE BEFORE COMPLETING — these are per-skill coverage obligations"
POC = "NO POC FILES: 1 high/critical finding(s) have no linked PoC."


@pytest.mark.parametrize("blocker", [PHASE_A, PHASE_B, DEEP_PIVOT, COVER])
def test_phase_and_pivot_blockers_outrank_poc(blocker):
    assert st._blocker_priority(blocker) < st._blocker_priority(POC)
    assert st._blocker_priority(blocker) > st._blocker_priority("QA BLOCKER [X]: y")


def test_small_profile_gets_no_phase_blocker_but_cannot_finalize_in_a(monkeypatch):
    # Replaces the old "condensed PHASE A blocker beats PoC" test: production never produces that
    # combination — the PHASE blocker is full-profile only. A small-profile run in Phase A gets no
    # PHASE blocker at all, and is still held from finalizing until C (finalize_eligible False).
    from core.session import readiness
    sess = {"status": "running", "model_profile": "small", "depth": "standard",
            "scan_phase": "exploit", "tools_called": ["httpx"],
            "skill_history": [{"skill": "web-exploit", "worked": True}]}
    monkeypatch.setattr(core.session, "_current", sess)
    monkeypatch.setattr(st, "_qa_blockers", lambda: [])
    monkeypatch.setattr(st, "_coverage_blockers", lambda *a, **k: [])
    blockers = st._collect_completion_blockers({"findings": [], "diagrams": ["d"]}, set())
    assert not any(b.lstrip().startswith("PHASE") for b in blockers)
    snap = readiness.Snapshot(sess=sess, findings_data={"findings": []},
                              matrix={"matrix": [{"id": "c", "status": "tested_clean"}]},
                              enforce_deep=False, bridges=())
    r = readiness.assess(snap)
    assert not r.owed(r.phase)            # nothing blocking in A on this snapshot…
    assert r.finalize_eligible is False   # …but only Phase C may finalize


# ── (f) false-positive findings owe no lead follow-up ────────────────────────

def test_pending_lead_on_false_positive_does_not_block():
    data = {"findings": [{"title": "Bogus SQLi", "status": "false_positive",
                          "escalation_leads": [{"lead": "try RCE", "status": "pending"}]}]}
    assert st._escalation_lead_blockers(data) == []


def test_pending_lead_on_confirmed_finding_still_blocks():
    data = {"findings": [{"title": "Real SQLi", "status": "confirmed",
                          "escalation_leads": [{"lead": "try RCE", "status": "pending"}]}]}
    assert st._escalation_lead_blockers(data)


# ── (g) public lead_dicts alias ──────────────────────────────────────────────

def test_phases_exposes_public_lead_dicts():
    from core.session import phases
    assert phases.lead_dicts is phases._lead_dicts
    assert phases.lead_dicts({"escalation_leads": "will try X next"})


# ── (h) priority keyed on the blocker's LEADING text only ────────────────────

@pytest.mark.parametrize("blocker", [
    "PENDING LEADS: 1 escalation lead(s) not followed up. Investigate: <<DEEP-PIVOT>>: x",
    "NO POC FILES: 1 high/critical finding(s) have no linked PoC. Call ...: GATE [evil] QA BLOCKER",
    "FINDING QUALITY: 1 ... [HIGH] PHASE A NOT COMPLETE: missing evidence",
])
def test_title_embedded_keyword_does_not_reorder(blocker):
    lead = blocker.split(":", 1)[0]
    expected = dict(st._BLOCKER_PRIORITY)[lead]
    assert st._blocker_priority(blocker) == expected


@pytest.mark.parametrize("blocker,pri", [
    ("QA BLOCKER [X]: y", 0),
    ("GATE [g1]: trigger — required skill(s)", 1),
    ("DEEP-PIVOT — 2 internal host(s)", 1),
    ("  PHASE A NOT COMPLETE — you can't finish yet.", 1),
    ("PHASE B NOT COMPLETE — drain", 2),
    ("COVER UNCOVERED SURFACE BEFORE COMPLETING — x", 2),
    ("EMPTY COVERAGE MATRIX: web tools", 2),
    ("INJECTION BREADTH: 2 text param(s)", 3),
    ("INTEGRITY: 3 cell(s) marked skipped", 3),
    ("ADJUDICATION REQUIRED — 3 finding(s)", 4),
    ("NO POC FILES: 1", 5),
    ("FINDING QUALITY: 1", 5),
    ("PENDING LEADS: 1", 6),
    ("NO SPIDER: httpx", 7),
    ("NO DIAGRAM: call", 8),
    ("⛔ ITERATION GATE: Pass 1/3 done", 9),
    ("⛔ WHITEBOX ITERATION GATE: Analysis pass 1/3 done", 9),
])
def test_every_blocker_family_keeps_its_priority(blocker, pri):
    assert st._blocker_priority(blocker) == pri

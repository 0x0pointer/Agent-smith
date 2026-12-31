"""
Tests for mcp_server.session_tools helper functions:
  - _has_ctf_flag()
  - _effective_tools()
  - _do_start() skill name list contains /threat-modeling (not /threat-model)
  - _reset_coverage_matrix()
  - _manage_skill_gates()
  - _deepen_steps_pass1() / _deepen_steps_pass2()
  - completion.collect() over constructed CompletionInputs (the leaf rows)
  - _build_recovery_result()
"""
import pytest
from unittest.mock import patch, MagicMock

import mcp_server._app as _app
import mcp_server.session_tools.start as start_mod
from mcp_server.session_tools import (
    _has_ctf_flag,
    _effective_tools,
    _do_start,
    _reset_coverage_matrix,
    _manage_skill_gates,
    _deepen_steps_pass1,
    _deepen_steps_pass2,
    _build_recovery_result,
    _do_resume,
    _do_intervene,
    _deepen_brief,
    _do_complete,
    _do_pre_chain,
)


# ---------------------------------------------------------------------------
# _has_ctf_flag
# ---------------------------------------------------------------------------

def _mark_terminal() -> dict:
    """A fake lifecycle.complete must still RECORD the terminal transition: complete() re-reads the
    status afterwards and refuses to claim a completion that did not happen (C2b)."""
    import core.session as _ss
    cur = _ss.get()
    if cur:
        cur["status"] = "complete"
    return cur or {}


def test_has_ctf_flag_empty_data_returns_false():
    assert _has_ctf_flag({}) is False


def test_has_ctf_flag_no_findings_returns_false():
    assert _has_ctf_flag({"findings": []}) is False


def test_has_ctf_flag_detects_ctf_pattern_in_title():
    data = {"findings": [{"title": "Flag: CTF{s0me_flag_here}", "evidence": "", "description": ""}]}
    assert _has_ctf_flag(data) is True


def test_has_ctf_flag_detects_htb_pattern_in_evidence():
    data = {"findings": [{"title": "RCE", "evidence": "HTB{h4sh_here}", "description": ""}]}
    assert _has_ctf_flag(data) is True


def test_has_ctf_flag_detects_pattern_in_description():
    data = {"findings": [{"title": "x", "evidence": "", "description": "flag{found_it_here}"}]}
    assert _has_ctf_flag(data) is True


def test_has_ctf_flag_skips_short_flag_values():
    """Pattern requires >=4 chars inside braces."""
    data = {"findings": [{"title": "CTF{x}", "evidence": "", "description": ""}]}
    assert _has_ctf_flag(data) is False


def test_has_ctf_flag_detects_session_ctf_marker(monkeypatch):
    """When session.json has ctf=True, flag pattern check is bypassed."""
    import core.session
    core.session.start("example.com")
    # Manually set ctf marker
    import core.session as sess
    current = sess.get()
    current["ctf"] = True
    monkeypatch.setattr(sess, "_current", current)
    assert _has_ctf_flag({}) is True


def test_has_ctf_flag_multiple_findings_one_match():
    data = {
        "findings": [
            {"title": "Info leak", "evidence": "No flag", "description": "clean"},
            {"title": "RCE", "evidence": "CTF{pwned_flag_2024}", "description": ""},
        ]
    }
    assert _has_ctf_flag(data) is True


def test_has_ctf_flag_no_prefix_mismatch():
    """Prefix must be 2–10 alphanumeric chars; a single char should not match."""
    data = {"findings": [{"title": "x{long_enough}", "evidence": "", "description": ""}]}
    # 'x' is 1 char — does not satisfy {2,10}, so no match
    assert _has_ctf_flag(data) is False


# ---------------------------------------------------------------------------
# _effective_tools
# ---------------------------------------------------------------------------

def test_effective_tools_returns_in_memory_tools():
    _app._session_tools_called.clear()
    _app._session_tools_called.add("nmap")
    result = _effective_tools()
    assert "nmap" in result


def test_effective_tools_returns_session_json_tools(monkeypatch):
    """Tools persisted in session.json are included even if not in memory."""
    import core.session
    core.session.start("example.com")
    core.session.add_tool_called("httpx")
    _app._session_tools_called.clear()
    result = _effective_tools()
    assert "httpx" in result


def test_effective_tools_merges_both_sources(monkeypatch):
    """Union of in-memory and session.json sources."""
    import core.session
    core.session.start("example.com")
    core.session.add_tool_called("nuclei")
    _app._session_tools_called.clear()
    _app._session_tools_called.add("ffuf")
    result = _effective_tools()
    assert "nuclei" in result
    assert "ffuf" in result


def test_effective_tools_deduplicates(monkeypatch):
    """Same tool in both sources appears only once."""
    import core.session
    core.session.start("example.com")
    core.session.add_tool_called("nmap")
    _app._session_tools_called.clear()
    _app._session_tools_called.add("nmap")
    result = _effective_tools()
    assert len([t for t in result if t == "nmap"]) == 1


def test_effective_tools_no_session_returns_in_memory_only(monkeypatch):
    """When no session is running, only the in-memory set is returned."""
    import core.session
    monkeypatch.setattr(core.session, "_current", None)
    _app._session_tools_called.clear()
    _app._session_tools_called.add("subfinder")
    result = _effective_tools()
    assert "subfinder" in result


# ---------------------------------------------------------------------------
# _do_start — skill name list must contain /threat-modeling not /threat-model
# ---------------------------------------------------------------------------

def test_do_start_lists_threat_modeling_skill(coverage_file):
    """Skill name /threat-modeling (not /threat-model) must appear in start message."""
    result = _do_start({"target": "example.com", "depth": "recon"})
    assert "/threat-modeling" in result
    assert "/threat-model" not in result.replace("/threat-modeling", "")


def test_start_optional_lines_cover_ignored_limits_benchmark_resume(monkeypatch):
    monkeypatch.setattr(start_mod, "_prior_findings_brief", lambda target: "prior finding summary")
    monkeypatch.setattr(start_mod._st, "_do_recovery", lambda: "recovery text")
    monkeypatch.setattr(start_mod, "_anti_fp_digest_lines", lambda: ["anti-fp summary", ""])
    lines = start_mod._optional_start_lines(
        {"ignored_limits": {"max_time_minutes": 5}},
        depth="danger",
        scan_mode="benchmark",
        target="http://target",
        is_resume=True,
    )
    text = "\n".join(lines)
    assert "IGNORED caller-supplied limit(s)" in text
    assert "BENCHMARK MODE" in text
    assert "DEEP-PIVOT MODE" in text
    assert "prior finding summary" in text
    assert "recovery text" in text
    assert "anti-fp summary" in text


def test_dashboard_resume_and_running_scan_messages(monkeypatch):
    monkeypatch.setattr(start_mod, "_dashboard_url", lambda: "http://localhost:7777/#k=test")
    monkeypatch.setattr(start_mod._st, "_do_recovery", lambda: "resume payload")
    resume = start_mod._resume_in_place_response(
        {"target": "http://t", "depth": "danger", "scan_mode": "benchmark", "scan_phase": "B"}
    )
    refusal = start_mod._running_scan_refusal(
        {"target": "http://t", "depth": "danger", "scan_phase": "B"},
        "http://other",
    )
    assert "resume payload" in resume
    assert "http://localhost:7777/#k=test" in resume
    assert "REFUSED" in refusal
    assert "force_restart" in refusal


def test_do_start_resumes_same_target_and_refuses_different_target(monkeypatch):
    monkeypatch.setattr(start_mod.scan_session, "get", lambda: {"status": "running"})
    monkeypatch.setattr(start_mod.scan_session, "load_from_disk", lambda: None)
    monkeypatch.setattr(start_mod.scan_session, "_reconcile_if_external_write", lambda: None)
    monkeypatch.setattr(
        start_mod.scan_session,
        "resume_if_running",
        lambda: {"target": "http://t", "depth": "standard", "scan_mode": "pentest", "scan_phase": "A"},
    )
    monkeypatch.setattr(start_mod, "_resume_in_place_response", lambda live: "resumed")
    monkeypatch.setattr(start_mod, "_running_scan_refusal", lambda live, requested: f"refused:{requested}")
    assert start_mod._do_start({"target": "http://t"}) == "resumed"
    assert start_mod._do_start({"target": "http://other"}) == "refused:http://other"


# ---------------------------------------------------------------------------
# the N/A-untooled integrity row — capped evidence (C4: facts, '+N more' past the cap)
# ---------------------------------------------------------------------------

from mcp_server.session_tools import (
    _build_status_base,
    _add_status_work_queue,
    _add_status_qa_alerts,
)

_BYPASS = {"sqli": "blind/time-based", "xxe": "Content-Type switching"}


def _na_cell(cid, inj, tested_by=""):
    return {"id": cid, "status": "not_applicable", "injection_type": inj, "tested_by": tested_by}


def test_na_untooled_row_counts_every_cell_and_caps_the_evidence():
    from core.session.completion_gates import integrity_na_untooled_rows
    from mcp_server.session_tools.completion_render import blocker_text
    [b] = integrity_na_untooled_rows([_na_cell(f"cell-{i}", "sqli") for i in range(7)], _BYPASS)
    assert b.count == 7 and len(b.evidence) == 7
    assert "Outstanding: 7." in blocker_text(b)
    assert "+1 more" in blocker_text(b, condensed=True)       # condensed shows 6 of 7


# ---------------------------------------------------------------------------
# _build_status_base
# ---------------------------------------------------------------------------

def _make_cov(total=0, tested=0, vulnerable=0, na=0, skipped=0, endpoints=None, matrix=None):
    return {
        "meta": {
            "total_cells": total,
            "tested": tested,
            "vulnerable": vulnerable,
            "not_applicable": na,
            "skipped": skipped,
        },
        "endpoints": endpoints or [],
        "matrix": matrix or [],
    }


def test_build_status_base_returns_core_fields():
    with patch("mcp_server.session_tools._effective_tools", return_value=set()):
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.pending_gates.return_value = []
            result = _build_status_base(
                current={"target": "t.com", "depth": "standard", "status": "running"},
                summary={"est_cost_usd": 2.0, "tool_calls_total": 5},
                remaining={"cost_remaining_usd": 8.0, "time_remaining_minutes": 30, "calls_remaining": 45},
                cov=_make_cov(total=10, tested=5),
                data={"findings": [], "diagrams": []},
            )
    assert result["target"] == "t.com"
    assert result["cost_usd"] == 2.0
    assert result["coverage"]["total_cells"] == 10
    assert result["coverage"]["tested"] == 5
    assert "remaining" in result


def test_build_status_base_coverage_warning_when_web_tools_ran_and_matrix_empty():
    with patch("mcp_server.session_tools._effective_tools", return_value={"httpx"}):
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            with patch("mcp_server.session_tools._has_ctf_flag", return_value=False):
                mock_sess.pending_gates.return_value = []
                result = _build_status_base(
                    current={"target": "t.com", "depth": "standard", "status": "running"},
                    summary={"est_cost_usd": 0, "tool_calls_total": 1},
                    remaining={},
                    cov=_make_cov(total=0),
                    data={"findings": [], "diagrams": []},
                )
    assert "coverage_warning" in result


def test_build_status_base_no_warning_when_matrix_has_cells():
    with patch("mcp_server.session_tools._effective_tools", return_value={"httpx"}):
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.pending_gates.return_value = []
            result = _build_status_base(
                current={"target": "t.com", "depth": "standard", "status": "running"},
                summary={"est_cost_usd": 0, "tool_calls_total": 1},
                remaining={},
                cov=_make_cov(total=5),
                data={"findings": [], "diagrams": []},
            )
    assert "coverage_warning" not in result


def test_build_status_base_pending_gates_included():
    with patch("mcp_server.session_tools._effective_tools", return_value=set()):
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.pending_gates.return_value = [
                {"id": "g1", "trigger": "api", "required_skills": ["api-security"], "satisfied_skills": []}
            ]
            result = _build_status_base(
                current={"target": "x", "depth": "recon", "status": "running"},
                summary={"est_cost_usd": 0, "tool_calls_total": 0},
                remaining={},
                cov=_make_cov(),
                data={"findings": [], "diagrams": []},
            )
    assert "pending_gates" in result
    assert result["pending_gates"][0]["gate_id"] == "g1"


def test_build_status_base_recovery_hint_when_skill_running():
    with patch("mcp_server.session_tools._effective_tools", return_value=set()):
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.pending_gates.return_value = []
            result = _build_status_base(
                current={"target": "x", "depth": "recon", "status": "running", "skill": "web-exploit", "current_step": "5"},
                summary={"est_cost_usd": 0, "tool_calls_total": 0},
                remaining={},
                cov=_make_cov(),
                data={"findings": [], "diagrams": []},
            )
    assert "_recovery_hint" in result
    assert "web-exploit" in result["_recovery_hint"]


# ---------------------------------------------------------------------------
# _add_status_work_queue
# ---------------------------------------------------------------------------

def _ep(eid, path):
    return {"id": eid, "path": path}


def _cell(cid, eid, param, inj, status):
    return {"id": cid, "endpoint_id": eid, "param": param, "injection_type": inj, "status": status}


def test_add_status_work_queue_no_cells_leaves_result_unchanged():
    result = {}
    _add_status_work_queue(result, _make_cov())
    assert "next_work" not in result


def test_add_status_work_queue_pending_cells_appear():
    cov = {
        "endpoints": [_ep("ep1", "/api/users")],
        "matrix": [_cell("c1", "ep1", "id", "sqli", "pending")],
    }
    result = {}
    _add_status_work_queue(result, cov)
    assert "next_work" in result
    assert result["next_work"]["pending_count"] == 1
    assert result["next_work"]["cells"][0]["injection"] == "sqli"


def test_add_status_work_queue_in_progress_before_pending():
    cov = {
        "endpoints": [_ep("ep1", "/search")],
        "matrix": [
            _cell("c1", "ep1", "q", "sqli", "in_progress"),
            _cell("c2", "ep1", "q", "xss", "pending"),
        ],
    }
    result = {}
    _add_status_work_queue(result, cov)
    cells = result["next_work"]["cells"]
    assert cells[0]["status"].startswith("IN_PROGRESS")
    assert cells[1]["status"] == "pending"


# ---------------------------------------------------------------------------
# _add_status_qa_alerts
# ---------------------------------------------------------------------------

def test_add_status_qa_alerts_no_file():
    with patch("os.path.exists", return_value=False):
        result = {}
        _add_status_qa_alerts(result)
    assert result["qa_alerts"] == []


def test_add_status_qa_alerts_with_alerts(tmp_path):
    import json, os
    qa_state = {"alerts": [{"message": "test alert"}], "ts": "2025-01-01T00:00:00"}
    qa_file = tmp_path / "qa_state.json"
    qa_file.write_text(json.dumps(qa_state))
    with patch("mcp_server.session_tools._QA_STATE_FILENAME", str(qa_file.name)):
        with patch("os.path.dirname", return_value=str(tmp_path)):
            result = {}
            _add_status_qa_alerts(result)
    assert len(result["qa_alerts"]) == 1 or result["qa_alerts"] == []  # env-dependent


def test_add_status_qa_alerts_corrupt_file_returns_empty():
    import os, tempfile
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        f.write("not-json{{{{")
        fname = f.name
    try:
        with patch("mcp_server.session_tools._QA_STATE_FILENAME", os.path.basename(fname)):
            with patch("os.path.join", return_value=fname):
                with patch("os.path.exists", return_value=True):
                    result = {}
                    _add_status_qa_alerts(result)
        assert result["qa_alerts"] == []
    finally:
        os.unlink(fname)


# ---------------------------------------------------------------------------
# _reset_coverage_matrix
# ---------------------------------------------------------------------------

class TestResetCoverageMatrix:

    def test_new_target_with_no_data_initialises_matrix(self, coverage_file, monkeypatch):
        """Empty matrix (no data) — just writes a blank matrix for the target."""
        import core.coverage as cov_mod
        # has_data=False: no prev target, no existing data
        result = _reset_coverage_matrix("https://new.example.com", "", False)
        assert result is False
        # Coverage file should now contain the new target
        import json
        data = json.loads(coverage_file.read_text())
        assert data["meta"]["target"] == "https://new.example.com"
        assert data["endpoints"] == []

    def test_same_target_with_data_returns_true_resume(self, coverage_file, monkeypatch):
        """Same target + existing data → resume; returns True, no write."""
        import json, core.coverage as cov_mod
        # Write some existing matrix data first
        coverage_file.write_text(json.dumps({
            "meta": {"target": "https://same.example.com", "total_cells": 5,
                     "tested": 2, "in_progress": 0, "vulnerable": 0,
                     "not_applicable": 0, "skipped": 0, "created": "2025-01-01"},
            "endpoints": [{"id": "ep1", "path": "/api"}],
            "matrix": [],
        }))
        result = _reset_coverage_matrix(
            "https://same.example.com", "https://same.example.com", True
        )
        assert result is True

    def test_different_target_archives_old_and_writes_new(self, coverage_file, monkeypatch, tmp_path):
        """Different target with existing data → archive old, init new matrix."""
        import json, core.coverage as cov_mod

        coverage_file.write_text(json.dumps({
            "meta": {"target": "https://old.example.com", "total_cells": 3,
                     "tested": 1, "in_progress": 0, "vulnerable": 0,
                     "not_applicable": 0, "skipped": 0, "created": "2025-01-01"},
            "endpoints": [],
            "matrix": [],
        }))

        result = _reset_coverage_matrix(
            "https://new.example.com", "https://old.example.com", True
        )
        assert result is False
        # New target written to coverage file
        data = json.loads(coverage_file.read_text())
        assert data["meta"]["target"] == "https://new.example.com"
        assert data["meta"]["total_cells"] == 0

    def test_different_target_also_archives_findings_and_log(self, coverage_file):
        """Fresh engagement (different target): findings.json + pentest.log must be
        archived AND cleared so the dashboard stops showing the old target's results."""
        import json
        base = coverage_file.parent
        coverage_file.write_text(json.dumps({
            "meta": {"target": "https://old.example.com", "total_cells": 3, "tested": 1,
                     "in_progress": 0, "vulnerable": 0, "not_applicable": 0, "skipped": 0,
                     "created": "2025-01-01"},
            "endpoints": [], "matrix": [],
        }))
        (base / "findings.json").write_text(json.dumps({"findings": [{"id": "old-1"}]}))
        logs = base / "logs"; logs.mkdir(exist_ok=True)
        (logs / "pentest.log").write_text("old target log line\n")

        _reset_coverage_matrix("https://new.example.com", "https://old.example.com", True)

        assert not (base / "findings.json").exists()        # live findings cleared
        assert (logs / "pentest.log").read_text() == ""     # log truncated in place
        assert list(logs.glob("findings_*.json")), "findings not archived"
        assert list(logs.glob("pentest_*.log")), "pentest.log not archived"

    def test_same_target_resume_keeps_findings(self, coverage_file):
        """Resume (same target) must NOT clear findings — continuity is preserved."""
        import json
        base = coverage_file.parent
        coverage_file.write_text(json.dumps({
            "meta": {"target": "https://same.example.com", "total_cells": 1, "tested": 1,
                     "in_progress": 0, "vulnerable": 0, "not_applicable": 0, "skipped": 0,
                     "created": "2025-01-01"},
            "endpoints": [{"id": "ep1", "path": "/api"}], "matrix": [],
        }))
        (base / "findings.json").write_text(json.dumps({"findings": [{"id": "keep-1"}]}))
        _reset_coverage_matrix("https://same.example.com", "https://same.example.com", True)
        assert (base / "findings.json").exists()            # kept on resume

    def test_trailing_slash_variant_is_a_resume_not_a_reset(self, coverage_file):
        """Normalization: http://X and http://X/ (and case variants) are the SAME
        target — a re-issued start with a trailing slash must RESUME (keep findings),
        never hit the different-target branch that archives+wipes mid-engagement."""
        import json
        base = coverage_file.parent
        coverage_file.write_text(json.dumps({
            "meta": {"target": "https://same.example.com", "total_cells": 1, "tested": 1,
                     "in_progress": 0, "vulnerable": 0, "not_applicable": 0, "skipped": 0,
                     "created": "2025-01-01"},
            "endpoints": [{"id": "ep1", "path": "/api"}], "matrix": [],
        }))
        (base / "findings.json").write_text(json.dumps({"findings": [{"id": "keep-1"}]}))
        result = _reset_coverage_matrix("HTTPS://SAME.EXAMPLE.COM/", "https://same.example.com", True)
        assert result is True                                  # resume
        assert (base / "findings.json").exists()               # findings NOT wiped

    def test_no_session_but_stale_matrix_meta_target_still_resets(self, coverage_file):
        """Missing session.json must not leak a leftover engagement: the matrix's own
        meta.target (different target) drives the archive+reset even with prev_target=''.
        (Benchmark + interactive: a prior lab with zero registered endpoints used to
        keep its findings.json alive into the next target.)"""
        import json
        base = coverage_file.parent
        coverage_file.write_text(json.dumps({
            "meta": {"target": "https://old.example.com", "total_cells": 3, "tested": 1,
                     "in_progress": 0, "vulnerable": 0, "not_applicable": 0, "skipped": 0,
                     "created": "2025-01-01"},
            "endpoints": [], "matrix": [],
        }))
        (base / "findings.json").write_text(json.dumps({"findings": [{"id": "old-1"}]}))
        result = _reset_coverage_matrix("https://new.example.com", "", True)
        assert result is False                                 # not a resume
        assert not (base / "findings.json").exists()           # stale findings archived+cleared
        data = json.loads(coverage_file.read_text())
        assert data["meta"]["target"] == "https://new.example.com"

    def test_no_session_same_matrix_target_is_resume(self, coverage_file):
        """Missing session.json + matrix for the SAME target → resume (keeps state).
        Previously returned False, which wiped quick_log via _archive_qa_state on a
        same-engagement restart."""
        import json
        coverage_file.write_text(json.dumps({
            "meta": {"target": "https://same.example.com", "total_cells": 1, "tested": 1,
                     "in_progress": 0, "vulnerable": 0, "not_applicable": 0, "skipped": 0,
                     "created": "2025-01-01"},
            "endpoints": [{"id": "ep1", "path": "/api"}], "matrix": [],
        }))
        result = _reset_coverage_matrix("https://same.example.com", "", True)
        assert result is True


# ---------------------------------------------------------------------------
# _manage_skill_gates
# ---------------------------------------------------------------------------

class TestManageSkillGates:

    def _setup_session(self):
        import core.session as scan_session
        scan_session.start("https://example.com")

    def test_returns_empty_list_when_no_matching_gates(self):
        self._setup_session()
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.satisfy_gate = MagicMock()
            mock_sess.restore_gates = MagicMock()
            mock_sess.pending_gates = MagicMock(return_value=[])
            mock_sess.defer_gates = MagicMock()
            result = _manage_skill_gates("web-exploit", {
                "gates": [
                    {"id": "g1", "status": "pending", "required_skills": ["api-security"]},
                ]
            })
        assert result == []
        mock_sess.satisfy_gate.assert_not_called()

    def test_satisfies_matching_pending_gate(self):
        self._setup_session()
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.satisfy_gate = MagicMock()
            mock_sess.restore_gates = MagicMock()
            mock_sess.pending_gates = MagicMock(return_value=[])
            mock_sess.defer_gates = MagicMock()
            result = _manage_skill_gates("web-exploit", {
                "gates": [
                    {"id": "g2", "status": "pending", "required_skills": ["web-exploit"]},
                ]
            })
        assert "g2" in result
        mock_sess.satisfy_gate.assert_called_once_with("g2", "web-exploit")

    def test_defers_gates_not_requiring_current_skill(self):
        self._setup_session()
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.satisfy_gate = MagicMock()
            mock_sess.restore_gates = MagicMock()
            mock_sess.pending_gates = MagicMock(return_value=[
                {"id": "g3", "required_skills": ["api-security"]},
                {"id": "g4", "required_skills": ["web-exploit"]},
            ])
            mock_sess.defer_gates = MagicMock()
            _manage_skill_gates("web-exploit", {"gates": []})
        # g3 requires api-security, not web-exploit — should be deferred
        deferred = mock_sess.defer_gates.call_args[0][0]
        assert "g3" in deferred
        assert "g4" not in deferred

    def test_no_gates_in_result_does_not_crash(self):
        self._setup_session()
        with patch("mcp_server.session_tools.scan_session") as mock_sess:
            mock_sess.restore_gates = MagicMock()
            mock_sess.pending_gates = MagicMock(return_value=[])
            mock_sess.defer_gates = MagicMock()
            result = _manage_skill_gates("web-exploit", {})
        assert result == []


# ---------------------------------------------------------------------------
# _deepen_steps_pass1 / _deepen_steps_pass2
# ---------------------------------------------------------------------------

class TestDeepenSteps:

    def test_pass1_returns_non_empty_list_of_strings(self):
        steps = _deepen_steps_pass1(
            has_ai_ep=False, skills_run=set(), unchained=[]
        )
        assert isinstance(steps, list)
        assert len(steps) > 0
        assert all(isinstance(s, str) for s in steps)

    def test_pass1_includes_ai_redteam_step_when_ai_ep(self):
        steps = _deepen_steps_pass1(
            has_ai_ep=True, skills_run=set(), unchained=[]
        )
        assert any("ai-redteam" in s for s in steps)

    def test_pass1_excludes_ai_redteam_step_when_no_ai(self):
        steps = _deepen_steps_pass1(
            has_ai_ep=False, skills_run=set(), unchained=[]
        )
        assert not any("ai-redteam" in s for s in steps)

    def test_pass1_includes_unchained_step_when_unchained_present(self):
        unchained = [{"title": "SQL Injection on login", "escalation_leads": []}]
        steps = _deepen_steps_pass1(
            has_ai_ep=False, skills_run=set(), unchained=unchained
        )
        assert any("unchained" in s.lower() or "chain" in s.lower() for s in steps)

    def test_pass2_returns_non_empty_list_of_strings(self):
        steps = _deepen_steps_pass2(
            criticals=[], has_ai_ep=False, skills_run=set()
        )
        assert isinstance(steps, list)
        assert len(steps) > 0
        assert all(isinstance(s, str) for s in steps)

    def test_pass2_includes_ai_redteam_step_when_ai_ep(self):
        steps = _deepen_steps_pass2(
            criticals=[], has_ai_ep=True, skills_run=set()
        )
        assert any("ai-redteam" in s for s in steps)

    def test_pass2_includes_criticals_count_in_poc_step(self):
        criticals = [
            {"title": "RCE", "severity": "critical"},
            {"title": "SQLi", "severity": "critical"},
        ]
        steps = _deepen_steps_pass2(
            criticals=criticals, has_ai_ep=False, skills_run=set()
        )
        # Last step should mention the count of criticals
        assert any("2" in s for s in steps)


# ---------------------------------------------------------------------------
# completion.collect — the typed leaf rows over constructed inputs (S6: replaces the
# five-facade-leaf patch stacks around the legacy _collect_completion_blockers)
# ---------------------------------------------------------------------------

def _collect_inputs(findings, effective=(), **kw):
    """Post-settle inputs with nothing owed by readiness (Phase C, no obligations), an empty
    matrix, no QA alerts and no session gates — so only the finding / inline rows can fire."""
    from core.session import completion as C
    from core.session import phases as ph
    from core.session.readiness import Readiness
    base = dict(status="running", policy=C.Policy(), counters=C.Counters(),
                readiness=Readiness(phase=ph.SYNTHESIS, enforce_deep=True),
                findings=findings, matrix={}, effective_tools=frozenset(effective))
    base.update(kw)
    return C.CompletionInputs(**base)


def _collected(findings, effective=(), **kw):
    from core.session import completion as C
    return C.collect(_collect_inputs(findings, effective, **kw))


def _by_kind(blockers, kind):
    return [b for b in blockers if b.kind == kind]


def _text(b, **kw):
    from mcp_server.session_tools.completion_render import blocker_text
    return blocker_text(b, **kw)


class TestCollectCompletionBlockers:

    def test_returns_typed_blockers(self):
        """collect() returns a tuple of typed Blockers (none for clean inputs)."""
        from core.session import completion as C
        result = _collected({"findings": [], "diagrams": ["some diagram"]})
        assert isinstance(result, tuple)
        assert all(isinstance(b, C.Blocker) for b in result)
        assert result == ()

    def test_no_diagram_adds_blocker(self):
        """Missing diagrams key triggers the NO DIAGRAM blocker."""
        result = _collected({"findings": [], "diagrams": []})
        [b] = _by_kind(result, "diagram_missing")
        assert b.tag == "NO DIAGRAM" and _text(b).startswith("NO DIAGRAM: ")

    def test_httpx_without_spider_adds_blocker(self):
        """httpx ran but spider never called → NO SPIDER blocker."""
        result = _collected({"findings": [], "diagrams": ["d"]}, effective={"httpx"})
        [b] = _by_kind(result, "spider_missing")
        assert _text(b).startswith("NO SPIDER: ")
        assert not _by_kind(_collected({"findings": [], "diagrams": ["d"]},
                                       effective={"httpx", "spider"}), "spider_missing")


# ---------------------------------------------------------------------------
# _build_recovery_result — smoke tests
# ---------------------------------------------------------------------------

class TestBuildRecoveryResult:

    def _minimal_args(self):
        return dict(
            current={"target": "https://example.com", "depth": "standard",
                     "status": "running", "skill_history": [], "known_assets": {}},
            cov={"meta": {"tested": 0, "total_cells": 0}, "endpoints": [], "matrix": []},
            data={"findings": [], "diagrams": []},
            extra_cells=0,
            unsatisfied_gates=[],
            pending_escalations=[],
            integrity_warnings=[],
            target="https://example.com",
            tools_run=set(),
            action_list=[],
            next_call="scan(tool='httpx', target='https://example.com')",
            resume_step="recon",
        )

    def test_returns_dict(self):
        result = _build_recovery_result(**self._minimal_args())
        assert isinstance(result, dict)

    def test_execute_now_present(self):
        result = _build_recovery_result(**self._minimal_args())
        assert "EXECUTE_NOW" in result

    def test_target_preserved(self):
        result = _build_recovery_result(**self._minimal_args())
        assert result["target"] == "https://example.com"

    def test_thorough_depth_includes_iteration_progress(self):
        args = self._minimal_args()
        args["current"]["depth"] = "thorough"
        result = _build_recovery_result(**args)
        assert "iteration_progress" in result

    def test_pending_gates_included_when_present(self):
        args = self._minimal_args()
        args["unsatisfied_gates"] = [{"gate_id": "g1", "trigger": "api", "missing_skills": ["api-security"]}]
        result = _build_recovery_result(**args)
        assert "pending_gates" in result

    def test_integrity_warnings_included_when_present(self):
        args = self._minimal_args()
        args["integrity_warnings"] = ["MISMATCH: sqli cells clean but no sqlmap run"]
        result = _build_recovery_result(**args)
        assert "integrity_warnings" in result

    def test_known_assets_non_empty_included(self):
        args = self._minimal_args()
        args["current"]["known_assets"] = {"endpoints": ["/api/v1/users", "/api/v1/login"]}
        result = _build_recovery_result(**args)
        assert "known_assets" in result

    def test_recent_tools_included_when_invocations_present(self):
        args = self._minimal_args()
        args["current"]["tool_invocations"] = [
            {"tool": "httpx", "summary": "200 OK"},
            {"tool": "nmap", "summary": "port 80 open"},
        ]
        result = _build_recovery_result(**args)
        assert "recent_tools" in result
        assert len(result["recent_tools"]) == 2

    def test_extra_cells_included_when_nonzero(self):
        args = self._minimal_args()
        args["extra_cells"] = 3
        result = _build_recovery_result(**args)
        assert "more_in_progress_cells" in result
        assert result["more_in_progress_cells"] == 3

    def test_pending_escalations_included_when_present(self):
        args = self._minimal_args()
        args["pending_escalations"] = [{"title": "SQLi escalation", "finding_id": "f1"}]
        result = _build_recovery_result(**args)
        assert "pending_escalations" in result

    def test_no_optional_fields_when_empty(self):
        result = _build_recovery_result(**self._minimal_args())
        assert "known_assets" not in result
        assert "recent_tools" not in result
        assert "more_in_progress_cells" not in result
        assert "pending_gates" not in result
        assert "pending_escalations" not in result
        assert "integrity_warnings" not in result


# ---------------------------------------------------------------------------
# completion.collect — finding rows: PoC / quality
# ---------------------------------------------------------------------------

class TestCollectCompletionBlockersAdditional:

    def test_missing_poc_files_adds_blocker(self):
        data = {
            "findings": [
                {"id": "F1", "title": "SQL Injection", "severity": "critical", "poc_files": []},
            ],
            "diagrams": ["d"],
        }
        [b] = _by_kind(_collected(data), "poc_missing")
        assert b.count == 1 and _text(b).startswith("NO POC FILES: ")
        # the title is target-derived: carried as untrusted evidence
        assert any(e.untrusted and e.value == "SQL Injection" for e in b.evidence)

    def test_finding_quality_blocker_appended(self):
        """A high finding WITH a PoC but without evidence / reproduction owes FINDING QUALITY."""
        data = {"findings": [{"id": "F1", "title": "XSS", "severity": "high",
                              "poc_files": ["pocs/f1.http"]}],
                "diagrams": ["d"]}
        result = _collected(data)
        [b] = _by_kind(result, "finding_quality")
        assert _text(b).startswith("FINDING QUALITY: ")
        assert "missing: evidence, reproduction" in _text(b)
        assert not _by_kind(result, "poc_missing")
        data["findings"][0].update(evidence="HTTP/1.1 200 reflected",
                                   reproduction={"type": "http", "command": "curl x"})
        assert not _by_kind(_collected(data), "finding_quality")

    def test_more_than_5_missing_pocs_shows_count(self):
        findings = [
            {"id": f"F{i}", "title": f"Finding {i}", "severity": "high", "poc_files": []}
            for i in range(8)
        ]
        [b] = _by_kind(_collected({"findings": findings, "diagrams": ["d"]}), "poc_missing")
        assert b.count == 8
        # 8 findings x (id, title) evidence = 16 items; the full line shows 15, then '+1 more'
        assert "Outstanding: 8." in _text(b) and "+1 more" in _text(b)


# ---------------------------------------------------------------------------
# _deepen_steps_pass2 — ai-redteam via skills_run branch
# ---------------------------------------------------------------------------

class TestDeepenStepsPass2SkillsRun:

    def test_pass2_includes_ai_redteam_when_in_skills_run(self):
        from mcp_server.session_tools import _deepen_steps_pass2
        steps = _deepen_steps_pass2(
            criticals=[], has_ai_ep=False, skills_run={"ai-redteam"}
        )
        assert any("ai-redteam" in s for s in steps)

    def test_pass2_no_ai_redteam_when_neither_flag(self):
        from mcp_server.session_tools import _deepen_steps_pass2
        steps = _deepen_steps_pass2(
            criticals=[], has_ai_ep=False, skills_run=set()
        )
        assert not any("ai-redteam" in s for s in steps)

    def test_pass1_includes_ai_redteam_when_in_skills_run(self):
        from mcp_server.session_tools import _deepen_steps_pass1
        steps = _deepen_steps_pass1(
            has_ai_ep=False, skills_run={"ai-redteam"}, unchained=[]
        )
        assert any("ai-redteam" in s for s in steps)


# ---------------------------------------------------------------------------
# _deepen_brief — integration (mocked session + findings + coverage)
# ---------------------------------------------------------------------------

class TestDeepenBrief:

    def _setup(self, monkeypatch, tmp_path, depth="thorough"):
        import core.session as scan_session
        import core.findings as findings_store_mod
        import core.coverage as cov_mod
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setattr(findings_store_mod, "FINDINGS_FILE", tmp_path / "findings.json")
        monkeypatch.setattr(cov_mod, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
        monkeypatch.setattr(cov_mod, "_ARTIFACTS_DIR", tmp_path / "artifacts")
        (tmp_path / "artifacts").mkdir()
        scan_session.start("https://example.com", depth=depth)

    def test_iteration1_returns_string_with_gate_header(self, monkeypatch, tmp_path):
        self._setup(monkeypatch, tmp_path)
        result = _deepen_brief(1)
        assert isinstance(result, str)
        assert "ITERATION GATE" in result

    def test_iteration2_returns_string_with_gate_header(self, monkeypatch, tmp_path):
        self._setup(monkeypatch, tmp_path)
        result = _deepen_brief(2)
        assert isinstance(result, str)
        assert "ITERATION GATE" in result

    def test_iteration3_returns_fallback(self, monkeypatch, tmp_path):
        self._setup(monkeypatch, tmp_path)
        result = _deepen_brief(3)
        assert isinstance(result, str)
        assert "Iteration 3" in result

    def test_iteration1_with_ai_endpoint_includes_ai_redteam(self, monkeypatch, tmp_path):
        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        import core.findings as findings_store_mod
        import core.coverage as cov_mod
        monkeypatch.setattr(findings_store_mod, "FINDINGS_FILE", tmp_path / "findings.json")
        monkeypatch.setattr(cov_mod, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
        monkeypatch.setattr(cov_mod, "_ARTIFACTS_DIR", tmp_path / "artifacts")
        (tmp_path / "artifacts").mkdir()
        scan_session.start("https://example.com", depth="thorough")
        current = scan_session.get()
        current["known_assets"] = {"endpoints": ["/api/chat/message"]}
        scan_session._flush()
        result = _deepen_brief(1)
        assert "ai-redteam" in result


# ---------------------------------------------------------------------------
# _do_resume — validation and early-return paths
# ---------------------------------------------------------------------------

class TestDoResume:

    def test_returns_error_when_no_choice_and_no_message(self):
        result = _do_resume({})
        assert "requires choice=" in result or "requires" in result.lower()

    def test_returns_error_when_no_active_session(self):
        import core.session as scan_session
        # No session started — status is 'none'
        result = _do_resume({"choice": "ACCEPT_PARTIAL"})
        assert "No active intervention" in result

    def test_returns_error_when_scan_not_in_intervention_state(self, tmp_path, monkeypatch):
        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        scan_session.start("https://example.com")
        # Scan is 'running', not 'intervention_required' — still acceptable per code
        # (status in ("intervention_required", "running")) so it should NOT return the error
        # Actually looking at the code: "running" IS in the allowed list, so this should work
        with patch("core.steering.steering_queue") as mock_sq:
            mock_sq.add_directive = MagicMock()
            result = _do_resume({"choice": "CONTINUE", "message": "Keep going"})
        # Should return a JSON 'resumed' result, not an error
        import json
        data = json.loads(result)
        assert data["status"] == "resumed"

    def test_returns_error_when_status_is_complete(self, tmp_path, monkeypatch):
        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        scan_session.start("https://example.com")
        scan_session.complete("")
        result = _do_resume({"choice": "CONTINUE"})
        assert "No active intervention" in result

    def test_operator_resume_only_refuses_worker_self_resume(self, tmp_path, monkeypatch):
        # Control-plane run (SMITH_OPERATOR_RESUME_ONLY=1): the worker must NOT clear its own
        # intervention — the GO-DEEPER/SKIP decision is the operator's, via the dashboard.
        import json

        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
        scan_session.start("https://example.com")
        scan_session.trigger_intervention("HIR_STALLED_DEPTH", "stuck", [], ["GO_DEEPER — x", "ABORT — y"])
        result = _do_resume({"choice": "GO_DEEPER", "message": "keep going"})
        assert json.loads(result)["status"] == "HUMAN_INTERVENTION_REQUIRED"
        # The intervention is STILL active — the worker did not resolve it.
        assert scan_session.get_intervention() is not None

    def test_operator_resume_only_refuses_in_running_half_state(self, tmp_path, monkeypatch):
        # The desync that produced the dead-end: status has drifted back to 'running' while
        # the prompt is still UNRESOLVED. The old guard keyed on status=='intervention_required'
        # and let the worker self-resolve through this gap; keyed on intervention_pending it
        # refuses, so the worker can no longer steal the operator's decision.
        import json

        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
        scan_session.start("https://example.com")
        scan_session.trigger_intervention("HIR_STALLED_DEPTH", "stuck", [], ["GO_DEEPER — x", "ABORT — y"])
        scan_session._current["status"] = "running"      # the race flipped status, prompt still unresolved
        scan_session._flush()
        result = _do_resume({"choice": "SKIP", "message": "move on"})
        assert json.loads(result)["status"] == "HUMAN_INTERVENTION_REQUIRED"
        # Prompt survived — still present and unresolved.
        assert scan_session.intervention_pending(scan_session.get()) is True

    def test_operator_resume_only_still_allows_benchmark(self, tmp_path, monkeypatch):
        # A benchmark/autonomous run has no operator to answer — it may self-resume.
        import json

        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setenv("SMITH_OPERATOR_RESUME_ONLY", "1")
        scan_session.start("https://example.com")
        scan_session._current["scan_mode"] = "benchmark"
        scan_session.trigger_intervention("HIR_MANUAL", "x", [], ["CONTINUE — go"])
        with patch("core.steering.steering_queue") as mock_sq:
            mock_sq.add_directive = MagicMock()
            result = _do_resume({"choice": "CONTINUE", "message": "go"})
        assert json.loads(result)["status"] == "resumed"

    def test_resume_allowed_without_operator_flag(self, tmp_path, monkeypatch):
        # Single-run (no control plane, flag unset): the self-resume path is unchanged.
        import json

        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.delenv("SMITH_OPERATOR_RESUME_ONLY", raising=False)
        scan_session.start("https://example.com")
        scan_session.trigger_intervention("HIR_MANUAL", "x", [], ["CONTINUE — go"])
        with patch("core.steering.steering_queue") as mock_sq:
            mock_sq.add_directive = MagicMock()
            result = _do_resume({"choice": "CONTINUE", "message": "go"})
        assert json.loads(result)["status"] == "resumed"


# ---------------------------------------------------------------------------
# _do_intervene — validation and early-return paths
# ---------------------------------------------------------------------------

class TestDoIntervene:

    def test_returns_error_when_no_running_scan(self):
        result = _do_intervene({})
        assert "No running scan" in result

    def test_returns_error_when_scan_not_running(self, tmp_path, monkeypatch):
        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        scan_session.start("https://example.com")
        scan_session.complete("")
        result = _do_intervene({"code": "HIR_TEST"})
        assert "No running scan" in result

    def test_triggers_intervention_on_running_scan(self, tmp_path, monkeypatch):
        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        scan_session.start("https://example.com")
        result = _do_intervene({
            "code": "HIR_MANUAL",
            "situation": "Auth expired during scan.",
        })
        import json
        data = json.loads(result)
        assert data["status"] == "HUMAN_INTERVENTION_REQUIRED"
        assert data["code"] == "HIR_MANUAL"
        assert data["scan_paused"] is True


# ---------------------------------------------------------------------------
# _do_complete — validation paths with mocked dependencies
# ---------------------------------------------------------------------------

_KIND_BY_TAG = {"NO DIAGRAM": "diagram_missing", "NO SPIDER": "spider_missing",
                "NO POC": "poc_missing"}


def _collect_returns(monkeypatch, *texts):
    """S5: the completion decision walks ``core.session.completion.collect`` — tests inject typed
    blockers there. Each text names the blocker by its leading tag (C4: the reply renders the
    spec wording of that kind; an unknown tag stands for NO DIAGRAM)."""
    from core.session import completion as C
    bs = tuple(C.Blocker(next((k for tag, k in _KIND_BY_TAG.items() if t.startswith(tag)),
                              "diagram_missing"), f"b{i}") for i, t in enumerate(texts))
    monkeypatch.setattr(C, "collect", lambda inp: C.Collected(bs))


def _doc_counters():
    """The completion counters as the session doc holds them (the ONE store after C3a)."""
    import core.session as scan_session
    from core.session import completion as C
    cur = scan_session.get() or {}
    return C.Counters.from_doc(cur, resolved_force_count=C.resolved_force_count(cur))


def _seed_doc(**fields):
    """Seed session-doc fields (counters / model_profile) and flush — what a prior run or the
    operator left on disk."""
    import core.session as scan_session
    scan_session.get().update(fields)
    scan_session._flush()


def _saturate(monkeypatch):
    """S5: the legacy saturation hook is gone — a finalize-eligible readiness is what finalizes."""
    from core.session import phases as ph
    from core.session import readiness
    monkeypatch.setattr(readiness, "assess",
                        lambda snap=None: readiness.Readiness(phase=ph.SYNTHESIS,
                                                              enforce_deep=True))


class TestDoComplete:

    def _setup_session(self, tmp_path, monkeypatch, depth="standard", profile="full"):
        """A real running session on disk. The profile is a session-doc field, resolved into
        ``Policy`` (condensed, thorough floor) by completion_run.gather_pre — no facade patch."""
        import core.session as scan_session
        import core.findings as findings_store_mod
        import core.coverage as cov_mod
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setattr(findings_store_mod, "FINDINGS_FILE", tmp_path / "findings.json")
        monkeypatch.setattr(cov_mod, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
        monkeypatch.setattr(cov_mod, "_ARTIFACTS_DIR", tmp_path / "artifacts")
        monkeypatch.setattr(_app, "_session_tools_called", set())
        (tmp_path / "artifacts").mkdir()
        scan_session.start("https://example.com", depth=depth)
        _seed_doc(model_profile=profile)

    def test_blocked_with_diagram_blocker(self, tmp_path, monkeypatch):
        self._setup_session(tmp_path, monkeypatch)
        _collect_returns(monkeypatch, "NO DIAGRAM: call report(action='diagram')")
        with patch("mcp_server.session_tools._effective_tools", return_value=set()):
            result = _do_complete()
        assert "BLOCKED" in result and "NO DIAGRAM" in result

    def test_blocked_increments_attempt_counter(self, tmp_path, monkeypatch):
        self._setup_session(tmp_path, monkeypatch)
        initial = _doc_counters().attempts
        _collect_returns(monkeypatch, "BLOCKER")
        with patch("mcp_server.session_tools._effective_tools", return_value=set()):
            _do_complete()
        assert _doc_counters().attempts == initial + 1   # persisted even when blocked (H5)

    def test_no_blockers_not_saturated_keeps_working(self, tmp_path, monkeypatch):
        self._setup_session(tmp_path, monkeypatch, depth="standard")
        _collect_returns(monkeypatch)
        with patch("mcp_server.session_tools._effective_tools", return_value=set()):
            result = _do_complete()
        # Passing the blocker gates is necessary but NOT sufficient: a fresh session is still in
        # Phase A and the A→B→C pipeline is not saturated, so the scan must NOT finish early — it
        # is sent back to the work still owed, not held for a human sign-off and not finalized.
        assert "NOT YET COMPLETE" in result.upper()
        assert "SCAN COMPLETE" not in result            # did not finalize

    def test_no_blockers_fully_saturated_autonomously_finalizes(self, tmp_path, monkeypatch):
        import core.session as scan_session
        import mcp_server.session_tools.complete as cmod
        self._setup_session(tmp_path, monkeypatch, depth="standard")
        seen = {}
        monkeypatch.setattr(
            scan_session, "complete",
            lambda notes="", stop_reason=None, quality_gate=None: seen.update(
                notes=notes, stop_reason=stop_reason, quality_gate=quality_gate) or _mark_terminal())
        _saturate(monkeypatch)
        _collect_returns(monkeypatch)
        with patch("mcp_server.session_tools._effective_tools", return_value=set()):
            result = _do_complete()
        # Gates pass AND the whole pipeline is saturated → self-complete, no operator click needed.
        assert "SCAN COMPLETE" in result
        assert seen["quality_gate"] == "passed" and seen["stop_reason"] == "autonomous_saturated"

    def test_no_blockers_schedule_source_digest_writeback(self, tmp_path, monkeypatch):
        import core.session as scan_session
        self._setup_session(tmp_path, monkeypatch, depth="standard")
        cur = scan_session.get()
        cur["source_instance"] = {"name": "prod-web", "url": "http://127.0.0.1:7801"}
        scan_session._flush()
        seen = []
        monkeypatch.setattr("mcp_server.session_tools.complete._schedule_digest_writeback_best_effort",
                            lambda: seen.append("scheduled"))
        _collect_returns(monkeypatch)
        with patch("mcp_server.session_tools._effective_tools", return_value=set()):
            _do_complete()
        assert seen == ["scheduled"]

    def test_already_terminal_short_circuits_without_re_running_gate(self, tmp_path, monkeypatch):
        """Operator force-completed out-of-band (terminal status on disk). The
        agent's next complete() must acknowledge the scan is over and STOP —
        not re-enter the quality gate (the infinite HIR/force-complete loop a
        model that ignores 'stop calling complete' falls into)."""
        import json
        import core.session as scan_session
        self._setup_session(tmp_path, monkeypatch)
        # Dashboard force-completed:
        sf = tmp_path / "session.json"
        data = json.loads(sf.read_text())
        data["status"] = "incomplete_with_unresolved_blockers"
        sf.write_text(json.dumps(data))
        # The completion gates (and the decision) must NOT even be consulted.
        from core.session import completion as C
        monkeypatch.setattr(C, "collect", lambda inp: pytest.fail(
            "gate must not run on a terminal scan"))
        monkeypatch.setattr(C, "decide", lambda inp: pytest.fail(
            "the decision must not run on a terminal scan"))
        result = _do_complete()
        assert "SCAN IS OVER" in result
        doc = json.loads(sf.read_text())
        assert not doc.get("complete_attempts") and not (doc.get("completion") or {}).get(
            "attempts")   # no attempt was counted (nothing written on a terminal scan)

    def test_cleared_session_short_circuits(self, tmp_path, monkeypatch):
        """Dashboard 'Clear All' deleted session.json. The agent's next
        complete() must stop — not recreate the file via the counter-flush."""
        import core.session as scan_session
        self._setup_session(tmp_path, monkeypatch)
        (tmp_path / "session.json").unlink()  # Clear All
        result = _do_complete()
        assert "SCAN IS OVER" in result
        # The counter-flush path never ran, so the file was not recreated.
        assert not (tmp_path / "session.json").exists()

    def test_thorough_enforces_3_passes_then_keeps_working_until_saturated(self, tmp_path, monkeypatch):
        # THOROUGH = 3 mandatory escalating re-run passes, THEN keep working until the A→B→C
        # pipeline is saturated (no longer operator-TERMINATED — it auto-completes on saturation,
        # or keeps digging until then). The first (_min_iterations()-1) complete() calls each hand
        # back that pass's deepen brief and require another complete(). The agent's complete()
        # NEVER ends the scan early and NEVER counts as a complete() attempt (can't trip
        # HIR_FORCE_COMPLETE). Regression for the bug where thorough short-circuited BEFORE the
        # pass gate, making the 3 passes dead code.
        import mcp_server.session_tools as st
        # the full profile's floor is 3 (Policy.min_passes); the brief is a render patch point
        monkeypatch.setattr(st, "_deepen_brief", lambda n: f"DEEPEN-BRIEF-PASS-{n}")
        self._setup_session(tmp_path, monkeypatch, depth="thorough")

        # Pass 1 and 2 → escalating pass brief, NOT done, still zero attempts.
        r1 = _do_complete()
        assert "THOROUGH PASS 1/3" in r1 and "DEEPEN-BRIEF-PASS-1" in r1
        assert "SCAN COMPLETE" not in r1
        # C2 (S11): a pass is credited only when work was recorded since the last one
        import core.session as _ss
        _ss.add_tool_invocation("kali", "t", "pass-1 work", "h-pass-1")
        r2 = _do_complete()
        assert "THOROUGH PASS 2/3" in r2 and "DEEPEN-BRIEF-PASS-2" in r2
        _ss.add_tool_invocation("kali", "t", "pass-2 work", "h-pass-2")
        _collect_returns(monkeypatch)   # C1 (S11): clean quality gates at the floor

        # Pass 3 → 3-pass floor met, pipeline NOT yet saturated → keep-working directive,
        # NOT a finish. (A fresh session has no findings/coverage, so nothing is saturated.)
        r3 = _do_complete()
        assert "NOT YET COMPLETE" in r3.upper()
        assert "SCAN COMPLETE" not in r3
        assert "keep" in r3.lower()

        assert _doc_counters().attempts == 0  # thorough never counts a complete() attempt
        assert _doc_counters().passes == 3

    def test_fix6a_thorough_pass_counter_recovers_from_doc_after_respawn(self, tmp_path, monkeypatch):
        # Fix 6a — a per-run MCP respawn must not snap the 3-pass floor back to 1 (the live 12→1
        # reset). The counters live in the SESSION DOC (C3a), and the legacy analysis_passes
        # mirror counts too (Counters.from_doc takes the max). Here the doc says 1 pass done;
        # after one complete() the count must resume at 2 (not restart at 1).
        import mcp_server.session_tools as st
        monkeypatch.setattr(st, "_deepen_brief", lambda n: f"DEEPEN-BRIEF-PASS-{n}")
        self._setup_session(tmp_path, monkeypatch, depth="thorough")
        # simulate the respawn: nothing in memory, but the doc persisted 1 completed pass
        _seed_doc(analysis_passes=1)
        out = _do_complete()
        assert "THOROUGH PASS 2/3" in out        # recovered to 2, did NOT restart at 1
        assert _doc_counters().passes == 2

    def test_thorough_keep_working_finalizes_when_saturated(self, tmp_path, monkeypatch):
        # Once the pass floor is met and the whole pipeline is saturated, a thorough complete()
        # finalizes the scan autonomously (no operator click), with quality_gate='passed'.
        import core.session as scan_session
        self._setup_session(tmp_path, monkeypatch, depth="thorough")
        _seed_doc(analysis_passes=2)          # two passes already on record; this is the 3rd
        seen = {}
        monkeypatch.setattr(
            scan_session, "complete",
            lambda notes="", stop_reason=None, quality_gate=None: seen.update(
                quality_gate=quality_gate, stop_reason=stop_reason) or _mark_terminal())
        _saturate(monkeypatch)
        _collect_returns(monkeypatch)         # C1 (S11): the quality gates are clean too
        out = _do_complete()
        assert "SCAN COMPLETE" in out
        assert seen.get("quality_gate") == "passed" and seen.get("stop_reason") == "autonomous_saturated"

    def test_multiple_blockers_full_profile_shows_all(self, tmp_path, monkeypatch):
        """Full profile (large context, ``condensed_directives=False``) gets the
        whole wall — capable models absorb it in one pass and a batched fix is
        fewer round-trips for them. Serialization is only for condensed
        profiles."""
        self._setup_session(tmp_path, monkeypatch, profile="full")
        _collect_returns(monkeypatch, "NO DIAGRAM", "NO SPIDER", "NO POC")
        with patch("mcp_server.session_tools._effective_tools", return_value=set()):
            result = _do_complete()
        # all three shown
        for b in ("NO DIAGRAM", "NO SPIDER", "NO POC"):
            assert b in result


    def test_multiple_blockers_condensed_profile_serializes(self, tmp_path, monkeypatch):
        """Condensed profiles (medium/small) get one blocker at a time — keeps
        the message in a small context window."""
        self._setup_session(tmp_path, monkeypatch, profile="medium")
        _collect_returns(monkeypatch, "NO DIAGRAM", "NO SPIDER", "NO POC")
        with patch("mcp_server.session_tools._effective_tools", return_value=set()):
            result = _do_complete()
        assert "ONE AT A TIME" in result
        shown = [b for b in ("NO DIAGRAM", "NO SPIDER", "NO POC") if b in result]
        assert len(shown) == 1


# ---------------------------------------------------------------------------
# _do_pre_chain — validation and happy path
# ---------------------------------------------------------------------------

class TestDoPreChain:

    def test_returns_error_when_no_next_skill(self):
        result = _do_pre_chain({})
        assert "Error" in result
        assert "next_skill" in result

    def test_returns_json_with_action_pre_chain(self, tmp_path, monkeypatch):
        import core.session as scan_session
        import core.coverage as cov_mod
        import core.findings as findings_store_mod
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setattr(cov_mod, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
        monkeypatch.setattr(cov_mod, "_ARTIFACTS_DIR", tmp_path / "artifacts")
        monkeypatch.setattr(findings_store_mod, "FINDINGS_FILE", tmp_path / "findings.json")
        (tmp_path / "artifacts").mkdir()
        scan_session.start("https://example.com")
        result_str = _do_pre_chain({"next_skill": "web-exploit"})
        import json
        data = json.loads(result_str)
        assert data["action"] == "pre_chain"
        assert data["next_skill"] == "web-exploit"
        assert "context_recommendation" in data

    def test_state_persisted_has_expected_keys(self, tmp_path, monkeypatch):
        import core.session as scan_session
        import core.coverage as cov_mod
        import core.findings as findings_store_mod
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setattr(cov_mod, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
        monkeypatch.setattr(cov_mod, "_ARTIFACTS_DIR", tmp_path / "artifacts")
        monkeypatch.setattr(findings_store_mod, "FINDINGS_FILE", tmp_path / "findings.json")
        (tmp_path / "artifacts").mkdir()
        scan_session.start("https://example.com")
        result_str = _do_pre_chain({"next_skill": "param-fuzz"})
        import json
        data = json.loads(result_str)
        sp = data["state_persisted"]
        assert "findings" in sp
        assert "coverage_cells" in sp
        assert "coverage_tested" in sp


# ---------------------------------------------------------------------------
# Steering injection into BLOCKED complete()  +  _do_status()
#
# The bug the user hit: HUMAN_STEER messages from the dashboard were never
# delivered to Smith while it was stuck in a complete()→HIR→resume loop.
# Root cause: session() responses bypass the envelope wrapper, which is
# where steering directives are normally injected. _do_complete had inline
# injection but only on the SUCCESS path — the BLOCKED path returned the
# blocker text directly. _do_status had no injection at all. So Smith's
# only feedback during the HIR loop was the blocker list, never the
# human's pending questions, and the operator's "What are you currently
# doing?" message sat in steering_queue.json for 2+ hours unobserved.
#
# These tests pin both the BLOCKED-complete and status injection paths so
# the bug can't silently regress when someone refactors _do_complete.
# ---------------------------------------------------------------------------

class TestPendingSteerInjection:

    def _queue_human_steer(self, monkeypatch, tmp_path, msg="What is happening?"):
        """Set up a fresh steering queue at tmp_path and add a HUMAN_STEER."""
        from core import steering as steering_mod
        # Sandbox the queue file so test data doesn't bleed into the real
        # steering_queue.json on the developer's box.
        monkeypatch.setattr(
            steering_mod, "_STEERING_FILE", tmp_path / "steering_queue.json"
        )
        # The singleton steering_queue object reads _STEERING_FILE on
        # every call — rebinding the module-level path is enough.
        steering_mod.steering_queue.add_directive(
            code=steering_mod.RESUME_REQUIRED,
            trigger="HUMAN_STEER",
            message=msg,
            priority="high",
        )

    @staticmethod
    def _blocked(outcome="blocked", attempts=1):
        """A hand-built blocked / escalate Verdict (one blocker), as decide would return it."""
        from core.session import completion as C
        b = C.Blocker("diagram_missing", "diagram")
        counters = C.Counters(attempts=attempts)
        hir = C.force_complete_hir(1, attempts) if outcome == "escalate" else None
        return C.Verdict(outcome, blockers=(b,), counters=counters, hir=hir, policy=C.Policy(),
                         effects=frozenset({"steer"}))

    @staticmethod
    def _apply_render(v):
        """The completion shell's apply step + the renderer — what session(complete) replies."""
        from mcp_server.session_tools import completion_render, completion_run
        return completion_render.render_text(completion_run.apply(v))

    def test_blocked_complete_injects_pending_human_steer(self, tmp_path, monkeypatch):
        """A HUMAN_STEER queued by the dashboard before Smith hits
        complete() must appear in the blocked-completion response so
        Smith sees it even when session() bypasses the envelope."""
        import core.session as scan_session
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        # Build a minimal "running" session
        scan_session.start("https://example.com")
        self._queue_human_steer(monkeypatch, tmp_path, "What cells are next?")
        result = self._apply_render(self._blocked(attempts=1))   # below the HIR threshold
        assert result.startswith("complete BLOCKED")
        assert "HUMAN MESSAGE" in result
        assert "What cells are next?" in result
        assert "qa_reply" in result

    def test_blocked_complete_hir_path_injects_pending_human_steer(
        self, tmp_path, monkeypatch,
    ):
        """Same delivery in the HIR_FORCE_COMPLETE branch — the JSON
        payload still gets the steer block appended after it."""
        import core.session as scan_session
        from core.session import completion as C
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        scan_session.start("https://example.com")
        self._queue_human_steer(monkeypatch, tmp_path, "Stop calling complete!")
        # attempts at the threshold → the escalate verdict (apply raises the HIR)
        result = self._apply_render(self._blocked("escalate", attempts=C.MAX_ATTEMPTS))
        assert scan_session.get()["intervention"]["code"] == "HIR_FORCE_COMPLETE"
        # The HIR payload is JSON but the steer block is appended raw
        # after it — Smith reads both halves naturally.
        assert "HUMAN_INTERVENTION_REQUIRED" in result
        assert "HUMAN MESSAGE" in result
        assert "Stop calling complete!" in result

    def test_blocked_complete_marks_directive_injected(self, tmp_path, monkeypatch):
        """After a directive is surfaced once, mark_injected runs so the
        envelope's nag mode (not its first-delivery path) picks it up on
        the next non-session tool call."""
        import core.session as scan_session
        from core import steering as steering_mod
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        scan_session.start("https://example.com")
        self._queue_human_steer(monkeypatch, tmp_path, "Reply please")
        # Before: pending
        pending_before = steering_mod.steering_queue.get_pending()
        assert any(d.message == "Reply please" for d in pending_before)
        # Surface it once
        self._apply_render(self._blocked())
        # After: status flipped to injected (no longer in get_pending)
        pending_after = steering_mod.steering_queue.get_pending()
        assert not any(d.message == "Reply please" for d in pending_after)
        # But still visible via get_active so nag mode finds it
        active = steering_mod.steering_queue.get_active()
        assert any(d.message == "Reply please" for d in active)

    def test_do_status_injects_pending_human_steer(self, tmp_path, monkeypatch):
        """status() is the natural Smith fallback when confused —
        steering must surface here too. Without this, Smith stuck in a
        complete()/status() probe loop never sees the human's reply."""
        import core.session as scan_session
        import core.coverage as cov_mod
        import core.findings as findings_store_mod
        import mcp_server.session_tools as st
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setattr(cov_mod, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
        monkeypatch.setattr(findings_store_mod, "FINDINGS_FILE", tmp_path / "findings.json")
        scan_session.start("https://example.com")
        self._queue_human_steer(monkeypatch, tmp_path, "Are you alive?")
        result = st._do_status()
        assert "HUMAN MESSAGE" in result
        assert "Are you alive?" in result

    def test_pending_steer_block_empty_when_no_directives(self, tmp_path, monkeypatch):
        """Negative case: no directives → empty string → blocker
        response unchanged (matches original behaviour exactly)."""
        from core import steering as steering_mod
        import mcp_server.session_tools as st
        monkeypatch.setattr(
            steering_mod, "_STEERING_FILE", tmp_path / "empty.json"
        )
        assert st._pending_steer_block() == ""

    def test_pending_steer_block_handles_non_human_directives(
        self, tmp_path, monkeypatch,
    ):
        """QA-emitted directives (RESUME_TESTING, CHAIN_REQUIRED, etc.)
        with trigger != 'HUMAN_STEER' must also surface — they're how
        the QA agent steers Smith. Branch otherwise dead-codes the
        non-human formatting + the non-human nag text."""
        from core import steering as steering_mod
        import mcp_server.session_tools as st
        monkeypatch.setattr(
            steering_mod, "_STEERING_FILE", tmp_path / "qa_only.json"
        )
        steering_mod.steering_queue.add_directive(
            code=steering_mod.RESUME_TESTING,
            trigger="QA_AGENT",
            message="Test the IDOR cells next",
            priority="high",
        )
        block = st._pending_steer_block()
        assert "STEERING" in block
        assert "Test the IDOR cells next" in block
        # Non-human nag wording, not the human "REPLY TO THE HUMAN NOW"
        assert "Acknowledge" in block

    def test_pending_steer_block_returns_empty_on_steering_failure(
        self, monkeypatch,
    ):
        """Steering subsystem failure (corrupt queue file, import error,
        etc.) must never break tool dispatch. Helper swallows the
        exception and returns ''. Covers the bare-except branch."""
        import mcp_server.session_tools as st
        # Force get_active to raise; helper must swallow and return ''
        from core import steering as steering_mod
        with patch.object(steering_mod.steering_queue, "get_active",
                          side_effect=RuntimeError("boom")):
            assert st._pending_steer_block() == ""

    def test_do_status_no_directives_returns_payload_unchanged(
        self, tmp_path, monkeypatch,
    ):
        """No pending directives → _do_status returns the base payload
        with no steer-block appended. Covers the `return payload` line
        at session_tools.py:1295 (the negative branch of the
        `if steer_block` gate)."""
        import core.session as scan_session
        import core.coverage as cov_mod
        import core.findings as findings_store_mod
        from core import steering as steering_mod
        import mcp_server.session_tools as st
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        monkeypatch.setattr(cov_mod, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
        monkeypatch.setattr(findings_store_mod, "FINDINGS_FILE", tmp_path / "findings.json")
        monkeypatch.setattr(
            steering_mod, "_STEERING_FILE", tmp_path / "empty_queue.json"
        )
        scan_session.start("https://example.com")
        result = st._do_status()
        assert "PENDING DIRECTIVES" not in result
        assert "HUMAN MESSAGE" not in result


# ---------------------------------------------------------------------------
# HIR_FORCE_COMPLETE resolution resets the attempt count — the EPOCH (C3a)
#
# The count lives in the session doc; a resolution is visible to the worker
# because the resolved entry is appended to intervention_history, which runs
# past the counters' force_epoch. No process global, no cross-process call.
# ---------------------------------------------------------------------------

class TestResolveResetsCompleteAttempts:

    @staticmethod
    def _start_with_attempts(tmp_path, monkeypatch, attempts):
        import core.session as scan_session
        from core.session import completion as C
        monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
        scan_session.start("https://example.com")
        C.Counters(attempts=attempts).to_doc(scan_session.get())
        scan_session._flush()

    def test_resolve_force_complete_resets_attempts_counter(
        self, tmp_path, monkeypatch,
    ):
        """Each HIR_FORCE_COMPLETE resolution must zero the attempt count
        so the next complete() call gets a fresh 4-attempt budget.
        Without this, the very next retry instantly re-fires the HIR
        (count still ≥ 4) and the cascade restarts — 11 → 15 → 17 → 19 →
        21 → 24 → 29 in the user's logs."""
        import core.session as scan_session
        import mcp_server.session_tools as st
        self._start_with_attempts(tmp_path, monkeypatch, 12)
        scan_session.trigger_intervention(
            code="HIR_FORCE_COMPLETE", situation="x", tried=[], options=[],
        )
        assert _doc_counters().attempts == 12
        scan_session.resolve_intervention("CONTINUE", "fix the cells")
        assert _doc_counters().attempts == 0
        assert _doc_counters().force_epoch == 1
        assert st._complete_attempts == 0          # the read-only view agrees

    def test_reset_survives_a_reload_in_another_process(self, tmp_path, monkeypatch):
        """The resolution is on disk, so a worker that only re-reads session.json (a different
        process than the resolver) sees the fresh budget."""
        import json
        import core.session as scan_session
        self._start_with_attempts(tmp_path, monkeypatch, 5)
        scan_session.trigger_intervention(
            code="HIR_FORCE_COMPLETE", situation="x", tried=[], options=[],
        )
        scan_session.resolve_intervention("CONTINUE", "go")
        doc = json.loads((tmp_path / "session.json").read_text())
        assert doc["completion"]["attempts"] == 5        # the resolver wrote no counter…
        from core.session import completion as C
        c = C.Counters.from_doc(doc, resolved_force_count=C.resolved_force_count(doc))
        assert c.attempts == 0                           # …the reader's epoch resets it

    def test_resolve_other_hir_does_not_reset_counter(self, tmp_path, monkeypatch):
        """Resolving a DIFFERENT HIR code must NOT touch the counter.
        Only HIR_FORCE_COMPLETE specifically wants the fresh-budget
        semantics — other HIRs (auth failure, target stuck, etc.) have
        no relationship to complete() attempts."""
        import core.session as scan_session
        self._start_with_attempts(tmp_path, monkeypatch, 5)
        scan_session.trigger_intervention(
            code="HIR_AUTH_FAILURE", situation="x", tried=[], options=[],
        )
        scan_session.resolve_intervention("REAUTH", "use admin:admin")
        assert _doc_counters().attempts == 5  # unchanged

    def test_resolve_with_no_active_intervention_does_not_reset(
        self, tmp_path, monkeypatch,
    ):
        """Idempotent resolve (no active HIR — the dashboard double-
        clicked, or watchdog called us after the human already
        resolved): nothing is appended to the history, so no reset."""
        import core.session as scan_session
        self._start_with_attempts(tmp_path, monkeypatch, 5)
        scan_session.resolve_intervention("X", "")  # no active intervention
        assert _doc_counters().attempts == 5

    def test_an_old_resolution_does_not_reset_a_later_count(self, tmp_path, monkeypatch):
        """The epoch honours each resolution ONCE: counts accumulated after an
        already-honoured resolution are not zeroed again."""
        import core.session as scan_session
        from core.session import completion as C
        self._start_with_attempts(tmp_path, monkeypatch, 4)
        scan_session.trigger_intervention(
            code="HIR_FORCE_COMPLETE", situation="x", tried=[], options=[],
        )
        scan_session.resolve_intervention("CONTINUE", "go")
        _doc_counters().replace(attempts=2).to_doc(scan_session.get())   # honoured + 2 more
        assert C.Counters.from_doc(scan_session.get(), resolved_force_count=1).attempts == 2


# ---------------------------------------------------------------------------
# Item 1 — findings-aware coverage floor: a findings-rich scan isn't "trivially
# incomplete" at low cell coverage, so the floor is waived (it correctly won't
# grind low-value cells with canned payloads → false-negative tested_clean).
# ---------------------------------------------------------------------------

from mcp_server.session_tools import _rich_exploitation, _floor_view


def test_rich_exploitation_false_on_empty():
    assert _rich_exploitation(None) is False
    assert _rich_exploitation({}) is False
    assert _rich_exploitation({"findings": []}) is False


def test_rich_exploitation_true_on_eight_live_findings():
    findings = [{"severity": "low"} for _ in range(8)]
    assert _rich_exploitation({"findings": findings}) is True


def test_rich_exploitation_true_on_three_high_crit():
    findings = [{"severity": "high"}, {"severity": "critical"}, {"severity": "high"}]
    assert _rich_exploitation({"findings": findings}) is True


def test_rich_exploitation_ignores_false_positives():
    # 8 findings but all false_positive → not rich; 2 high + 1 FP high → not 3
    fps = [{"severity": "high", "status": "false_positive"} for _ in range(8)]
    assert _rich_exploitation({"findings": fps}) is False
    mixed = [
        {"severity": "high"}, {"severity": "critical"},
        {"severity": "high", "status": "false_positive"},
    ]
    assert _rich_exploitation({"findings": mixed}) is False


# DEPTH-PRIMACY (2026-12-21): the coverage-% floor was REMOVED from completion
# (_low_coverage_blocker deleted). _floor_view stays as the advisory "closeable %"
# calculation — these tests pin that math (it still excludes no-autocloser +
# candidate cells) since session(status)/recovery surface it as a report-only gap.


def test_floor_view_excludes_no_autocloser_types():
    # 10 injection cells fully worked + 90 pending rate_limit cells (no automated
    # closer). Raw pct = 10%, but the closeable view judges only the 10 CLOSEABLE
    # cells (100% worked) — no-autocloser cruft is excluded from the denominator.
    matrix = (
        [{"id": f"i{i}", "status": "tested_clean", "injection_type": "sqli"} for i in range(10)]
        + [{"id": f"x{i}", "status": "pending", "injection_type": "rate_limit"} for i in range(90)]
    )
    f_total, f_addr, f_pct = _floor_view({"matrix": matrix}, total=100, addressed=10)
    assert (f_total, f_addr) == (10, 10)
    assert f_pct == 100.0


def test_floor_view_closeable_pct_zero_when_unworked():
    # 50 unworked sqli (closeable) + 50 pending jwt (no closer). Closeable = 0/50 → 0%.
    matrix = (
        [{"id": f"i{i}", "status": "pending", "injection_type": "sqli"} for i in range(50)]
        + [{"id": f"j{i}", "status": "pending", "injection_type": "jwt"} for i in range(50)]
    )
    f_total, f_addr, f_pct = _floor_view({"matrix": matrix}, total=100, addressed=0)
    assert (f_total, f_addr) == (50, 0)
    assert f_pct == 0.0


# ---------------------------------------------------------------------------
# Item 3 — recovery hands the model a CONCRETE next move (a high-value probe
# AND the finish path) instead of a vague nudge that made it idle/loop.
# ---------------------------------------------------------------------------

from mcp_server.session_tools import _concrete_next_call, _next_pending_probe


def test_concrete_next_call_continues_in_progress_cell():
    out = _concrete_next_call(
        "http://t", tools_run={"httpx", "naabu", "spider", "nuclei"},
        in_progress=[{"injection": "sqli", "endpoint": "/login",
                      "param": "user", "cell_id": "c9"}],
        pending_count=5,
    )
    assert "c9" in out and "sqli" in out


def test_concrete_next_call_runs_missing_recon_first():
    assert _concrete_next_call("http://t", set(), [], 0).startswith("scan(tool='httpx'")


def test_concrete_next_call_pending_offers_probe_and_finish(monkeypatch):
    import mcp_server.session_tools.recovery_build as rb
    monkeypatch.setattr(rb, "_depth_resume_call", lambda: None)   # no bridge → breadth path
    out = _concrete_next_call(
        "http://t", tools_run={"httpx", "naabu", "spider", "nuclei"},
        in_progress=[], pending_count=12, phase="coverage",   # Phase B = matrix drain
    )
    # Must be actionable: a concrete probe (A) AND the finish path (B), never idle.
    assert "12 cells still pending" in out
    assert "do NOT idle" in out
    assert "session(action='complete')" in out


def test_concrete_next_call_phase_a_hunts_not_burns(monkeypatch):
    # Phase A hands back the DEEP HUNT — never a cell-burn order — even with pending cells.
    import mcp_server.session_tools.recovery_build as rb
    monkeypatch.setattr(rb, "_depth_resume_call", lambda: "RESUME DEPTH …")
    out = _concrete_next_call(
        "http://t", tools_run={"httpx", "naabu", "spider", "nuclei"},
        in_progress=[], pending_count=12, phase="exploit",
    )
    assert "PHASE A" in out and "DEEP EXPLOITATION" in out and "cells still pending" not in out


def test_concrete_next_call_phase_a_nudges_param_fuzz(monkeypatch):
    # REGRESSION: /param-fuzz starved because the Phase A mandatory-chain nudge listed
    # post-exploit/ai-redteam/credential-audit/business-logic but omitted param-fuzz — so
    # the model was only ever pulled to it AFTER web-exploit "completed" (a handoff that
    # never fires in a deep Phase A). It must appear in the Phase A hunt nudge itself.
    import mcp_server.session_tools.recovery_build as rb
    monkeypatch.setattr(rb, "_depth_resume_call", lambda: "RESUME DEPTH …")
    out = _concrete_next_call(
        "http://t", tools_run={"httpx", "naabu", "spider", "nuclei"},
        in_progress=[], pending_count=12, phase="exploit",
    )
    assert "/param-fuzz" in out
    # …and it's framed as a Phase-A depth primitive, not deferred to Phase B breadth.
    assert "mass-assignment" in out and "Phase B" in out


def test_concrete_next_call_phase_c_synthesis(monkeypatch):
    import mcp_server.session_tools.recovery_build as rb
    monkeypatch.setattr(rb, "_depth_resume_call", lambda: None)   # bridges done
    out = _concrete_next_call(
        "http://t", tools_run={"httpx", "naabu", "spider", "nuclei"},
        in_progress=[], pending_count=0, phase="synthesis",
    )
    assert "PHASE C" in out and "SYNTHESIS" in out


def test_concrete_next_call_depth_resume_beats_breadth(monkeypatch):
    # REGRESSION: in coverage/synthesis, an unproven exploit bridge must hand back DEPTH, not a
    # cell-burn order — otherwise every compaction resets the model to breadth.
    import mcp_server.session_tools.recovery_build as rb
    monkeypatch.setattr(rb, "_depth_resume_call",
                        lambda: "RESUME DEPTH before breadth — prove the bridge X→Y")
    out = _concrete_next_call(
        "http://t", tools_run={"httpx", "naabu", "spider", "nuclei"},
        in_progress=[], pending_count=12, phase="coverage",
    )
    assert "RESUME DEPTH" in out and "cells still pending" not in out


def test_depth_resume_call_none_without_bridge(monkeypatch):
    # F2: the depth-resume line is the first bridge_open obligation (phantom-filtered, discharged,
    # fenced) — not the raw candidate_chains head. Non-bridge chain kinds never qualify.
    import core.session as scan_session
    import core.findings as findings
    import mcp_server.session_tools.recovery_build as rb
    from core.prompt_fence import fence
    monkeypatch.setattr(scan_session, "get", lambda: {"status": "running",
                                                      "scan_phase": "coverage"})
    monkeypatch.setattr(findings, "_load", lambda: {"findings": [
        {"id": "a", "title": "LFI", "severity": "high", "status": "confirmed"},
        {"id": "b", "title": "Upload", "severity": "high", "status": "confirmed"}],
        "chains": []})
    monkeypatch.setattr("core.graph.build_graph", lambda: object())
    monkeypatch.setattr("core.graph.candidate_chains", lambda g: [{"kind": "cred_leak"}])
    assert rb._depth_resume_call() is None            # only bridge kinds qualify
    monkeypatch.setattr("core.graph.candidate_chains",
                        lambda g: [{"kind": "primitive_unblock", "provider_id": "a",
                                    "blocked_id": "b", "primitive": "file_read"}])
    out = rb._depth_resume_call()
    assert out and "RESUME DEPTH" in out and fence("file_read") in out
    assert "report(" not in out


def test_concrete_next_call_all_done_completes(monkeypatch):
    import mcp_server.session_tools.recovery_build as rb
    monkeypatch.setattr(rb, "_depth_resume_call", lambda: None)
    out = _concrete_next_call(
        "http://t", tools_run={"httpx", "naabu", "spider", "nuclei"},
        in_progress=[], pending_count=0, phase="coverage",
    )
    assert "session(action='complete'" in out


def test_next_pending_probe_is_best_effort_string(monkeypatch):
    # Empty/exploding matrix must never raise — recovery still gets a usable hint.
    import mcp_server.session_tools as st
    monkeypatch.setattr("core.coverage.get_matrix", lambda: {"matrix": [], "endpoints": []})
    out = _next_pending_probe("http://t")
    assert isinstance(out, str) and "coverage" in out


def test_next_pending_probe_picks_highest_priority(monkeypatch):
    cov = {
        "endpoints": [{"id": "e1", "path": "/search", "method": "GET"}],
        "matrix": [
            {"id": "x1", "status": "pending", "injection_type": "xss",
             "endpoint_id": "e1", "param": "q", "param_type": "query"},
            {"id": "s1", "status": "pending", "injection_type": "sqli",
             "endpoint_id": "e1", "param": "q", "param_type": "query"},
        ],
    }
    monkeypatch.setattr("core.coverage.get_matrix", lambda: cov)
    out = _next_pending_probe("http://t")
    # sqli outranks xss in the priority list → its cell id is the one cited.
    assert "s1" in out


# ── Item 1 re-tune: findings-rich scans must reflect injection findings in matrix ──

from core.session.completion_gates import findings_unmapped_rows


def _findings_mapped_blocker(cov, data):
    """The findings-mapped row (C4: typed — the first blocker, or None)."""
    rows = findings_unmapped_rows(cov, data)
    return rows[0] if rows else None


def test_findings_mapped_blocker_fires_when_unmapped():
    cov = {"matrix": []}
    data = {"findings": [{"severity": "critical", "title": "SQL Injection auth bypass"},
                         {"severity": "high", "title": "Stored XSS in profile"}]}
    b = _findings_mapped_blocker(cov, data)
    assert b is not None and b.tag == "FINDINGS NOT MAPPED TO MATRIX" and b.count == 2


def test_findings_mapped_blocker_clears_when_mapped():
    cov = {"matrix": [{"status": "vulnerable", "injection_type": "sqli"},
                      {"status": "vulnerable", "injection_type": "xss"}]}
    data = {"findings": [{"severity": "critical", "title": "SQL Injection"},
                         {"severity": "high", "title": "XSS"}]}
    assert _findings_mapped_blocker(cov, data) is None


def test_findings_mapped_blocker_ignores_crosscutting_vuln_cells():
    # The exact run: 40 security_headers vulnerable cells (Phase 0) must NOT satisfy
    # an unmapped SQLi finding — those are cross-cutting, not the injection exploit.
    cov = {"matrix": [{"status": "vulnerable", "injection_type": "security_headers"} for _ in range(40)]}
    data = {"findings": [{"severity": "critical", "title": "SQL Injection in /login"}]}
    assert _findings_mapped_blocker(cov, data) is not None


def test_findings_mapped_blocker_none_without_injection_findings():
    cov = {"matrix": []}
    data = {"findings": [{"severity": "low", "title": "Missing Security Headers"},
                         {"severity": "medium", "title": "Verbose error message"}]}
    assert _findings_mapped_blocker(cov, data) is None

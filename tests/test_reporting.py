"""The instant, deterministic HTML report builder (core/reporting.py).

No agent, no tokens: build_report_html renders straight from a run's
findings.json + session.json. These tests exercise the rich path (every config
row, every finding section, on-disk artifact + PoC inlining, path-safety and
truncation) and the empty-state path, plus the filename helper.
"""
from __future__ import annotations

import json
from pathlib import Path

from core import reporting


def _write(workdir: Path, findings, session) -> None:
    if findings is not None:
        (workdir / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    if session is not None:
        (workdir / "session.json").write_text(json.dumps(session), encoding="utf-8")


def _rich_session() -> dict:
    return {
        "target": "https://shop.example.test",
        "depth": "thorough",
        "depth_label": "Thorough",
        "scan_mode": "benchmark",
        "client": "opencode",
        "model": "agent-smith/qwen",
        "model_profile": "full",
        "model_profile_reason": "cloud model, no local signal",
        "codebase": "/src/shop",
        "source_instance": "shop-kb",
        "limits": {"max_time_minutes": 120, "max_cost_usd": 5, "max_tool_calls": 400},
        "scope": ["*.example.test", "api.example.test"],
        "out_of_scope": ["billing.example.test"],
        "notes": "test account qa@example.test / hunter2; focus on checkout",
    }


def test_rich_report_covers_every_section(tmp_path: Path):
    wd = tmp_path
    (wd / "artifacts").mkdir()
    (wd / "pocs").mkdir()
    (wd / "artifacts" / "art1.txt").write_text("RAW nmap output 443/tcp open", encoding="utf-8")
    (wd / "pocs" / "sqli.http").write_text("GET /?id=1' OR 1=1-- HTTP/1.1", encoding="utf-8")

    findings = {"findings": [
        {
            "title": "SQL injection in search",
            "severity": "critical",
            "target": "https://shop.example.test/search",
            "tool_used": "sqlmap",
            "cve": "CVE-2026-0001",
            "description": "User input reaches the query unparameterised.",
            "evidence": "Boolean-based blind confirmed.",
            "evidence_artifact_id": "art1",
            "poc_files": ["sqli.http", "sqli.http"],  # dedup exercised
            "reproduction": {"step": 1, "cmd": "sqlmap -u ..."},  # structured block
            "remediation": "Use parameterised queries.",
            "timestamp": "2026-01-01T00:00:00Z",
        },
        {"title": "Reflected XSS", "severity": "high", "target": "https://shop.example.test/q"},
        {"title": "Verbose errors", "severity": "medium"},
        {"title": "Missing HSTS", "severity": "low"},
        {"title": "Server banner", "severity": "info"},
        {"title": "Weird one", "severity": "not-a-real-severity"},  # -> normalised to info
    ]}
    _write(wd, findings, _rich_session())

    html = reporting.build_report_html("run-abc", wd)

    # Document shell + confidentiality banner.
    assert html.startswith("<!doctype html>")
    assert "CONFIDENTIAL" in html
    assert "Penetration Test Report" in html
    # Executive summary names the total and the top (critical/high) issues.
    assert "<strong>6</strong> finding" in html
    assert "SQL injection in search" in html
    assert "Reflected XSS" in html
    # Severity stat boxes + overview table + detail cards all rendered.
    assert "CRITICAL" in html
    assert "Findings overview" in html
    assert "Findings detail" in html
    # Config section: every engagement row.
    assert "Engagement &amp; scope" in html
    assert "Thorough" in html
    assert "benchmark" in html.lower()
    assert "opencode" in html
    assert "agent-smith/qwen" in html
    assert "full — cloud model, no local signal" in html
    assert "/src/shop" in html
    assert "shop-kb" in html
    assert "120 min" in html
    assert "$5" in html
    assert "400 tool calls" in html
    assert "In scope" in html
    assert "Never touch" in html
    assert "billing.example.test" in html
    assert "Notes" in html
    assert "focus on checkout" in html
    # Finding card detail: meta, description, evidence (summary + raw artifact + PoC), repro, remediation.
    assert "CVE-2026-0001" in html
    assert "sqlmap" in html
    assert "RAW nmap output" in html          # artifact inlined
    assert "sqli.http" in html               # PoC name
    assert "OR 1=1" in html                   # PoC content inlined
    assert "Use parameterised queries." in html


def test_empty_run_renders_valid_empty_state(tmp_path: Path):
    # No findings.json / session.json at all -> still a valid report, no exception.
    html = reporting.build_report_html("run-empty", tmp_path)
    assert html.startswith("<!doctype html>")
    assert "no findings" in html.lower()
    assert "recorded no" in html.lower()           # exec-summary empty branch
    assert "Findings overview" not in html         # no table when empty
    assert "run-empty" in html                      # run id used as title fallback


def test_findings_as_bare_list_and_target_from_first_finding(tmp_path: Path):
    # findings.json may be a bare list; target falls back to the first finding's.
    findings = [{"title": "Open redirect", "severity": "medium",
                 "target": "https://fromfinding.example.test"}]
    (tmp_path / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    html = reporting.build_report_html("run-x", tmp_path)
    assert "Open redirect" in html
    assert "fromfinding.example.test" in html


def test_garbled_json_is_failsoft(tmp_path: Path):
    (tmp_path / "findings.json").write_text("{not valid json", encoding="utf-8")
    (tmp_path / "session.json").write_text("also broken", encoding="utf-8")
    html = reporting.build_report_html("run-bad", tmp_path)
    assert html.startswith("<!doctype html>")
    assert "no findings" in html.lower()


def test_path_traversal_artifact_and_poc_are_refused(tmp_path: Path):
    wd = tmp_path / "run"
    (wd / "artifacts").mkdir(parents=True)
    (wd / "pocs").mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP SECRET OUTSIDE THE RUN", encoding="utf-8")

    findings = {"findings": [{
        "title": "Crafted paths",
        "severity": "high",
        "evidence_artifact_id": "../../secret",      # traversal in artifact id
        "poc_files": [str(secret)],                   # absolute path outside workdir
    }]}
    _write(wd, findings, {"target": "t"})
    html = reporting.build_report_html("run-trav", wd)
    assert "TOP SECRET OUTSIDE THE RUN" not in html   # neither leaked
    assert "Crafted paths" in html                      # card still renders


def test_oversized_artifact_is_truncated(tmp_path: Path):
    wd = tmp_path
    (wd / "artifacts").mkdir()
    big = "A" * (reporting._ARTIFACT_CAP + 500)
    (wd / "artifacts" / "huge.log").write_text(big, encoding="utf-8")
    findings = {"findings": [{"title": "Big evidence", "severity": "low",
                              "evidence_artifact_id": "huge"}]}
    _write(wd, findings, {"target": "t"})
    html = reporting.build_report_html("run-big", wd)
    assert "truncated" in html
    assert "500 more characters" in html


def test_report_filename_slug_from_target_and_fallback(tmp_path: Path):
    _write(tmp_path, {"findings": []}, {"target": "https://shop.example.test/app"})
    name = reporting.report_filename("run-abc", tmp_path)
    # Non-alphanumerics each become '_' (so '://' -> '___').
    assert name.startswith("report_https")
    assert "shop_example_test_app" in name
    assert name.endswith(".html")

    # No session/target -> slug falls back to the run id.
    empty = tmp_path / "empty"
    empty.mkdir()
    name2 = reporting.report_filename("run-xyz", empty)
    assert "run_xyz" in name2
    assert name2.endswith(".html")


def test_render_block_handles_structured_values():
    assert reporting._render_block("") == ""
    assert reporting._render_block({"a": 1}).startswith("<pre")
    assert "a" in reporting._render_block({"a": 1})
    assert reporting._render_block(["x", "y"]).startswith("<pre")

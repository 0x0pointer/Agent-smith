"""
Tests for the finding "dossier" routes added by the dashboard redesign:
  - GET /finding/{id}          → standalone detail page (HTML)
  - GET /api/findings/{id}     → one finding + related exploit chains (JSON)

Uses FastAPI's TestClient — no real HTTP server needed.
"""
import json
from unittest.mock import patch

from fastapi.testclient import TestClient

from core.api_server import app

client = TestClient(app)


# ── GET /finding/{id} — standalone dossier page ───────────────────────────────

def test_finding_detail_page_renders_html():
    resp = client.get("/finding/abc-123")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]


def test_finding_detail_page_embeds_the_id():
    # Jinja autoescapes finding_id into data-finding-id so finding.js can read it.
    resp = client.get("/finding/d508b493-39d7-4606-9702-9ff9bcc3d5c6")
    assert resp.status_code == 200
    assert "d508b493-39d7-4606-9702-9ff9bcc3d5c6" in resp.text


# ── GET /api/findings/{id} — single finding + related chains ──────────────────

def _write_findings(tmp_path, monkeypatch, data):
    import core.api_server as srv
    f = tmp_path / "findings.json"
    f.write_text(json.dumps(data))
    monkeypatch.setattr(srv, "_FINDINGS_FILE", f)
    return f


def test_api_finding_returns_finding_when_present(tmp_path, monkeypatch):
    _write_findings(tmp_path, monkeypatch, {
        "meta": {"target": "example.com"},
        "findings": [{"id": "f1", "title": "SQLi", "severity": "high"}],
        "chains": [],
    })
    resp = client.get("/api/findings/f1")
    assert resp.status_code == 200
    body = resp.json()
    assert body["finding"]["id"] == "f1"
    assert body["finding"]["title"] == "SQLi"
    assert body["archived"] is False
    assert body["chains"] == []
    assert body["meta"]["target"] == "example.com"


def test_api_finding_404_when_unknown(tmp_path, monkeypatch):
    _write_findings(tmp_path, monkeypatch, {"findings": [{"id": "f1"}], "chains": []})
    resp = client.get("/api/findings/does-not-exist")
    assert resp.status_code == 404
    assert resp.json()["error"] == "not found"


def test_api_finding_falls_back_to_archived(tmp_path, monkeypatch):
    _write_findings(tmp_path, monkeypatch, {
        "findings": [{"id": "live"}],
        "archived": [{"id": "gone", "title": "Deleted finding"}],
        "chains": [],
    })
    resp = client.get("/api/findings/gone")
    assert resp.status_code == 200
    body = resp.json()
    assert body["finding"]["title"] == "Deleted finding"
    assert body["archived"] is True


def test_api_finding_attaches_related_chain_as_linear_steps(tmp_path, monkeypatch):
    # The detail endpoint resolves each chain step's finding ids -> {title, severity}
    # (pretty_steps) so the page draws a compact LINEAR kill-chain instead of a Mermaid
    # flowchart. No SVG/mermaid is rendered server-side (#findings-slow / chain redesign).
    _write_findings(tmp_path, monkeypatch, {
        "findings": [
            {"id": "f1", "title": "Prompt injection", "severity": "high"},
            {"id": "f2", "title": "PII exfiltration", "severity": "critical"},
        ],
        "chains": [{
            "name": "PI to PII exfil",
            "combined_severity": "critical",
            "mermaid": "graph TD\n  A-->B",
            "steps": [{"from_finding_id": "f1", "to_finding_id": "f2",
                       "mitre_technique": "T1190"}],
        }],
    })
    with patch("core.api_server._render_mermaid_svgs") as mock_render:
        resp = client.get("/api/findings/f1")
    assert resp.status_code == 200
    chains = resp.json()["chains"]
    assert len(chains) == 1
    assert "mermaid" not in chains[0] and "svg" not in chains[0]   # flowchart dropped
    step = chains[0]["pretty_steps"][0]
    assert step["from"]["title"] == "Prompt injection" and step["from"]["severity"] == "high"
    assert step["to"]["title"] == "PII exfiltration" and step["to"]["severity"] == "critical"
    assert step["mitre"] == "T1190"
    mock_render.assert_not_called()


def test_api_finding_skips_unrelated_chain(tmp_path, monkeypatch):
    _write_findings(tmp_path, monkeypatch, {
        "findings": [{"id": "f1"}],
        "chains": [{
            "name": "unrelated",
            "mermaid": "graph TD\n  X-->Y",
            "steps": [{"from_finding_id": "other", "to_finding_id": "another"}],
        }],
    })
    with patch("core.api_server._render_mermaid_svgs") as mock_render:
        resp = client.get("/api/findings/f1")
    assert resp.status_code == 200
    assert resp.json()["chains"] == []
    mock_render.assert_not_called()


def test_api_finding_drops_chain_flowchart_fields(tmp_path, monkeypatch):
    # The linear-chain redesign drops the Mermaid/SVG flowchart entirely — even a
    # pre-rendered svg is not passed through; the page draws from pretty_steps.
    _write_findings(tmp_path, monkeypatch, {
        "findings": [{"id": "f1", "title": "Entry", "severity": "high"}],
        "chains": [{
            "name": "cached",
            "mermaid": "graph TD\n  A-->B",
            "svg": "<svg>cached</svg>",
            "steps": [{"to_finding_id": "f1"}],
        }],
    })
    with patch("core.api_server._render_mermaid_svgs") as mock_render:
        resp = client.get("/api/findings/f1")
    assert resp.status_code == 200
    chain = resp.json()["chains"][0]
    assert "svg" not in chain and "mermaid" not in chain
    assert chain["pretty_steps"][0]["to"]["title"] == "Entry"
    mock_render.assert_not_called()


# ── POST /api/findings/delete — run-scoped bulk archive ──────────────────────

def _write_both(tmp_path, monkeypatch, data):
    """Point BOTH the read file (api_server) and the write file (core.findings)
    at one temp findings.json, so the bulk-delete round-trips in a single-run test."""
    import core.api_server as srv
    import core.findings as cf
    f = tmp_path / "findings.json"
    f.write_text(json.dumps(data))
    monkeypatch.setattr(srv, "_FINDINGS_FILE", f)
    monkeypatch.setattr(cf, "FINDINGS_FILE", f)
    return f


def test_bulk_delete_archives_several_findings(tmp_path, monkeypatch):
    f = _write_both(tmp_path, monkeypatch, {"meta": {}, "findings": [
        {"id": "a", "title": "A", "severity": "high"},
        {"id": "b", "title": "B", "severity": "low"},
        {"id": "c", "title": "C", "severity": "info"},
    ], "archived": []})

    # Dupe 'a' is counted once; a blank id is dropped; a missing id is reported.
    resp = client.post("/api/findings/delete", json={"ids": ["a", "c", "a", "", "missing"]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True and body["removed"] == 2 and body["requested"] == 3
    assert body["missing"] == ["missing"]

    data = json.loads(f.read_text())
    assert [x["id"] for x in data["findings"]] == ["b"]
    assert sorted(x["id"] for x in data["archived"]) == ["a", "c"]


def test_bulk_delete_rejects_an_empty_or_missing_list(tmp_path, monkeypatch):
    _write_both(tmp_path, monkeypatch, {"meta": {}, "findings": [], "archived": []})
    assert client.post("/api/findings/delete", json={"ids": []}).status_code == 400
    assert client.post("/api/findings/delete", json={}).status_code == 400
    assert client.post("/api/findings/delete", json={"ids": "nope"}).status_code == 400

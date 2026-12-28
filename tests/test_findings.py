"""
Tests for core.findings — async findings/diagram store.
"""
import json
import pytest
import core.findings


@pytest.mark.asyncio
async def test_add_finding_returns_entry_with_id(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="http://example.com",
        description="Login bypass", evidence="' OR 1=1--",
    )
    assert "id" in entry
    assert len(entry["id"]) == 36


@pytest.mark.asyncio
async def test_add_finding_persists_to_file(findings_file):
    await core.findings.add_finding(
        title="XSS", severity="medium", target="http://example.com/search",
        description="Reflected XSS", evidence="<script>alert(1)</script>",
    )
    data = json.loads(findings_file.read_text())
    assert len(data["findings"]) == 1
    assert data["findings"][0]["title"] == "XSS"


@pytest.mark.asyncio
async def test_add_finding_stores_all_fields(findings_file):
    entry = await core.findings.add_finding(
        title="CVE Test", severity="critical", target="http://t.com",
        description="desc", evidence="proof", tool_used="nuclei", cve="CVE-2024-1234",
    )
    assert entry["tool_used"] == "nuclei"
    assert entry["cve"] == "CVE-2024-1234"
    assert entry["severity"] == "critical"


@pytest.mark.asyncio
async def test_add_finding_links_evidence_artifact(findings_file):
    # The proof artifact from the producing tool call is bound to the finding so
    # adjudication can reuse it (no re-run).
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="http://t.com",
        description="d", evidence="e", evidence_artifact_id="http_request_120000_abcd",
    )
    assert entry["evidence_artifact_id"] == "http_request_120000_abcd"
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["evidence_artifact_id"] == "http_request_120000_abcd"


@pytest.mark.asyncio
async def test_add_finding_omits_empty_evidence_artifact(findings_file):
    entry = await core.findings.add_finding(
        title="X", severity="low", target="http://t.com", description="d", evidence="e",
    )
    assert "evidence_artifact_id" not in entry


@pytest.mark.asyncio
async def test_add_finding_multiple_accumulates(findings_file):
    await core.findings.add_finding(
        title="A", severity="low", target="t", description="d", evidence="e"
    )
    await core.findings.add_finding(
        title="B", severity="low", target="t", description="d", evidence="e"
    )
    data = json.loads(findings_file.read_text())
    assert len(data["findings"]) == 2


@pytest.mark.asyncio
async def test_add_finding_default_tool_and_cve(findings_file):
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    assert entry["tool_used"] == ""
    assert entry["cve"] == ""


@pytest.mark.asyncio
async def test_add_diagram_persists_mermaid(findings_file):
    entry = await core.findings.add_diagram(
        title="Topology", mermaid="flowchart TD\n  A --> B"
    )
    data = json.loads(findings_file.read_text())
    assert len(data["diagrams"]) == 1
    assert data["diagrams"][0]["mermaid"] == "flowchart TD\n  A --> B"
    assert entry["title"] == "Topology"


@pytest.mark.asyncio
async def test_add_diagram_returns_entry_with_id(findings_file):
    entry = await core.findings.add_diagram(title="T", mermaid="flowchart TD")
    assert "id" in entry
    assert len(entry["id"]) == 36


@pytest.mark.asyncio
async def test_update_finding_attaches_gh_issue(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="t", description="d", evidence="e"
    )
    result = await core.findings.update_finding(entry["id"], gh_issue="## GitHub Issue\nFix this.")
    assert result is True
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["gh_issue"] == "## GitHub Issue\nFix this."


@pytest.mark.asyncio
async def test_update_finding_returns_false_for_missing_id(findings_file):
    result = await core.findings.update_finding("nonexistent-uuid", gh_issue="issue")
    assert result is False


@pytest.mark.asyncio
async def test_add_finding_with_reproduction(findings_file):
    repro = {"type": "http", "command": "curl http://target/?q=1' OR 1=1--", "expected": "returns all rows"}
    entry = await core.findings.add_finding(
        title="SQLi", severity="critical", target="t", description="d", evidence="e",
        reproduction=repro,
    )
    assert entry["reproduction"] == repro
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["reproduction"]["command"] == repro["command"]


@pytest.mark.asyncio
async def test_update_finding_remediation(findings_file):
    entry = await core.findings.add_finding(
        title="XSS", severity="high", target="t", description="d", evidence="e"
    )
    remediation = {"summary": "Add output encoding", "effort": "low", "fix_type": "code_patch"}
    result = await core.findings.update_finding(entry["id"], remediation=remediation)
    assert result is True
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["remediation"]["summary"] == "Add output encoding"


@pytest.mark.asyncio
async def test_update_finding_no_valid_fields(findings_file):
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    result = await core.findings.update_finding(entry["id"], invalid_field="nope")
    assert result is False


@pytest.mark.asyncio
async def test_load_creates_empty_structure_when_file_missing(findings_file):
    """File doesn't exist yet — _load() should return an empty valid structure."""
    assert not findings_file.exists()
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    # If _load() failed we'd get an exception; success means it handled missing file
    assert entry["title"] == "T"


@pytest.mark.asyncio
async def test_load_recovers_from_corrupted_json(findings_file):
    findings_file.write_text("not valid json {{")
    # Should not raise — _load() silently discards corrupt data
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    assert entry["title"] == "T"


@pytest.mark.asyncio
async def test_findings_and_diagrams_coexist(findings_file):
    await core.findings.add_finding(
        title="Bug", severity="high", target="t", description="d", evidence="e"
    )
    await core.findings.add_diagram(title="Map", mermaid="flowchart TD")
    data = json.loads(findings_file.read_text())
    assert len(data["findings"]) == 1
    assert len(data["diagrams"]) == 1


# ---------------------------------------------------------------------------
# escalation_leads
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_add_finding_with_escalation_leads(findings_file):
    leads = [
        {"lead": "Crack admin hash", "status": "pending"},
        {"lead": "Try --os-shell for RCE", "status": "pending"},
    ]
    entry = await core.findings.add_finding(
        title="SQLi", severity="critical", target="t",
        description="d", evidence="e", escalation_leads=leads,
    )
    assert "escalation_leads" in entry
    assert len(entry["escalation_leads"]) == 2
    assert entry["escalation_leads"][0]["status"] == "pending"


@pytest.mark.asyncio
async def test_update_finding_escalation_leads(findings_file):
    leads = [{"lead": "Crack hash", "status": "pending"}]
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="t",
        description="d", evidence="e", escalation_leads=leads,
    )
    updated_leads = [{"lead": "Crack hash", "status": "done", "result": "Password: admin123"}]
    ok = await core.findings.update_finding(entry["id"], escalation_leads=updated_leads)
    assert ok
    data = json.loads(findings_file.read_text())
    f = data["findings"][0]
    assert f["escalation_leads"][0]["status"] == "done"
    assert "admin123" in f["escalation_leads"][0]["result"]


@pytest.mark.asyncio
async def test_add_finding_without_escalation_leads(findings_file):
    entry = await core.findings.add_finding(
        title="XSS", severity="medium", target="t",
        description="d", evidence="e",
    )
    assert "escalation_leads" not in entry


# ---------------------------------------------------------------------------
# escalation_leads normalization — coerce the free-text STRING form models emit
# into the canonical [{lead, status}] list (stall-trap fix). See core.findings.
# ---------------------------------------------------------------------------

def test_infer_lead_status_inverted_default():
    inf = core.findings.infer_lead_status
    # dead-end prose -> dismissed
    assert inf("Dead end: no injectable parameter") == "dismissed"
    assert inf("Role not superuser, pg_read unavailable") == "dismissed"
    # driven-home / ambiguous resolution -> done (the inverted default)
    assert inf("Chained to admin takeover, exploit chain filed") == "done"
    assert inf("Used to confirm the mass-assignment vector") == "done"
    # explicit still-to-do -> pending (keeps blocking so the model follows through)
    assert inf("Should try pg_read next") == "pending"
    assert inf("TODO: test second-order injection") == "pending"
    assert inf("Untested: time-based blind") == "pending"
    # empty -> pending (nothing asserted)
    assert inf("") == "pending"


def test_normalize_escalation_leads_shapes():
    norm = core.findings.normalize_escalation_leads
    assert norm(None) == []
    assert norm("") == []
    # bare string -> one dict with inferred status
    out = norm("Dead end: not injectable")
    assert out == [{"lead": "Dead end: not injectable", "status": "dismissed"}]
    # list with a mix of strings and canonical dicts -> all dicts, dicts kept verbatim
    out = norm(["Terminal: chained to RCE", {"lead": "crack hash", "status": "pending"}])
    assert out[0] == {"lead": "Terminal: chained to RCE", "status": "done"}
    assert out[1] == {"lead": "crack hash", "status": "pending"}
    # canonical dict preserved unchanged
    assert norm([{"lead": "x", "status": "done", "result": "r"}]) == \
        [{"lead": "x", "status": "done", "result": "r"}]


@pytest.mark.asyncio
async def test_add_finding_coerces_string_escalation_lead(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="critical", target="t", description="d", evidence="e",
        escalation_leads="Dead end: error-based only, sqlmap found no injectable param.",
    )
    leads = entry["escalation_leads"]
    assert isinstance(leads, list) and isinstance(leads[0], dict)
    assert leads[0]["status"] == "dismissed"
    # persisted in canonical shape
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["escalation_leads"][0]["status"] == "dismissed"


@pytest.mark.asyncio
async def test_update_finding_coerces_string_escalation_lead(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="t", description="d", evidence="e",
    )
    ok = await core.findings.update_finding(
        entry["id"],
        escalation_leads="Terminal: dumped all hashes via UNION. No further escalation.",
    )
    assert ok
    data = json.loads(findings_file.read_text())
    lead = data["findings"][0]["escalation_leads"][0]
    assert isinstance(lead, dict)
    # "no further" is a dead-end marker -> dismissed (both done/dismissed are resolved)
    assert lead["status"] in ("done", "dismissed")


# ---------------------------------------------------------------------------
# update_finding — new fields (severity, title, description, evidence, status)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_update_finding_severity(findings_file):
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    ok = await core.findings.update_finding(entry["id"], severity="critical")
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["severity"] == "critical"


@pytest.mark.asyncio
async def test_update_finding_title(findings_file):
    entry = await core.findings.add_finding(
        title="Old", severity="low", target="t", description="d", evidence="e"
    )
    ok = await core.findings.update_finding(entry["id"], title="New Title")
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["title"] == "New Title"


@pytest.mark.asyncio
async def test_update_finding_description(findings_file):
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="old", evidence="e"
    )
    ok = await core.findings.update_finding(entry["id"], description="new desc")
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["description"] == "new desc"


@pytest.mark.asyncio
async def test_update_finding_evidence(findings_file):
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="old"
    )
    ok = await core.findings.update_finding(entry["id"], evidence="new evidence")
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["evidence"] == "new evidence"


@pytest.mark.asyncio
async def test_update_finding_status(findings_file):
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    ok = await core.findings.update_finding(entry["id"], status="false_positive")
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["status"] == "false_positive"


@pytest.mark.asyncio
async def test_update_finding_multiple_fields(findings_file):
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    ok = await core.findings.update_finding(
        entry["id"], severity="high", status="confirmed", title="Updated"
    )
    assert ok
    data = json.loads(findings_file.read_text())
    f = data["findings"][0]
    assert f["severity"] == "high"
    assert f["status"] == "confirmed"
    assert f["title"] == "Updated"


# ---------------------------------------------------------------------------
# delete_finding — archive
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_delete_finding_moves_to_archived(findings_file):
    entry = await core.findings.add_finding(
        title="FP", severity="low", target="t", description="d", evidence="e"
    )
    ok = await core.findings.delete_finding(entry["id"])
    assert ok
    data = json.loads(findings_file.read_text())
    assert len(data["findings"]) == 0
    assert len(data["archived"]) == 1
    assert data["archived"][0]["id"] == entry["id"]
    assert "archived_at" in data["archived"][0]


@pytest.mark.asyncio
async def test_delete_finding_returns_false_for_missing_id(findings_file):
    ok = await core.findings.delete_finding("nonexistent-uuid")
    assert ok is False


@pytest.mark.asyncio
async def test_delete_finding_preserves_other_findings(findings_file):
    e1 = await core.findings.add_finding(
        title="Keep", severity="high", target="t", description="d", evidence="e"
    )
    e2 = await core.findings.add_finding(
        title="Remove", severity="low", target="t", description="d", evidence="e"
    )
    await core.findings.delete_finding(e2["id"])
    data = json.loads(findings_file.read_text())
    assert len(data["findings"]) == 1
    assert data["findings"][0]["id"] == e1["id"]


@pytest.mark.asyncio
async def test_delete_finding_creates_archived_key_if_missing(findings_file):
    """archived[] key should be created on first delete even if not in file."""
    entry = await core.findings.add_finding(
        title="T", severity="low", target="t", description="d", evidence="e"
    )
    # Verify no archived key yet
    data = json.loads(findings_file.read_text())
    assert "archived" not in data
    # Delete should create it
    await core.findings.delete_finding(entry["id"])
    data = json.loads(findings_file.read_text())
    assert "archived" in data
    assert len(data["archived"]) == 1


# ---------------------------------------------------------------------------
# business_impact
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_add_finding_with_business_impact_stores_it(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="critical", target="t", description="d", evidence="e",
        business_impact="Attacker can read all patient records.",
    )
    assert entry["business_impact"] == "Attacker can read all patient records."
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["business_impact"] == "Attacker can read all patient records."


@pytest.mark.asyncio
async def test_add_finding_without_business_impact_omits_field(findings_file):
    entry = await core.findings.add_finding(
        title="XSS", severity="medium", target="t", description="d", evidence="e",
    )
    assert "business_impact" not in entry
    data = json.loads(findings_file.read_text())
    assert "business_impact" not in data["findings"][0]


@pytest.mark.asyncio
async def test_add_finding_empty_business_impact_omits_field(findings_file):
    entry = await core.findings.add_finding(
        title="XSS", severity="medium", target="t", description="d", evidence="e",
        business_impact="",
    )
    assert "business_impact" not in entry


@pytest.mark.asyncio
async def test_update_finding_business_impact(findings_file):
    entry = await core.findings.add_finding(
        title="IDOR", severity="high", target="t", description="d", evidence="e",
    )
    ok = await core.findings.update_finding(
        entry["id"], business_impact="Exposes all user profiles to unauthenticated access."
    )
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["business_impact"] == "Exposes all user profiles to unauthenticated access."


@pytest.mark.asyncio
async def test_update_finding_sets_verification_status_from_adjudication(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="http://example.com",
        description="d", evidence="e",
    )
    ok = await core.findings.update_finding(
        entry["id"],
        adjudication={"reproducible": True, "rationale": "reproduced", "artifact_id": "a1"},
    )
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["verification_status"] == "confirmed_dynamic"


@pytest.mark.asyncio
async def test_update_finding_verification_code_confirmed_with_trace(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="http://example.com",
        description="d", evidence="e",
        trace=[{"kind": "entrypoint"}, {"kind": "sink"}],
    )
    ok = await core.findings.update_finding(
        entry["id"],
        adjudication={"reproducible": True, "rationale": "proven in source", "artifact_id": "a1"},
    )
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["verification_status"] == "code_confirmed"


@pytest.mark.asyncio
async def test_update_finding_verification_not_confirmed_when_not_reproducible(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="http://example.com",
        description="d", evidence="e",
    )
    ok = await core.findings.update_finding(
        entry["id"],
        adjudication={"reproducible": False, "rationale": "could not reproduce"},
    )
    assert ok
    data = json.loads(findings_file.read_text())
    assert data["findings"][0]["verification_status"] == "not_confirmed"


@pytest.mark.asyncio
async def test_update_finding_without_adjudication_leaves_verification_unset(findings_file):
    entry = await core.findings.add_finding(
        title="SQLi", severity="high", target="http://example.com",
        description="d", evidence="e",
    )
    ok = await core.findings.update_finding(entry["id"], gh_issue="#1")
    assert ok
    data = json.loads(findings_file.read_text())
    assert "verification_status" not in data["findings"][0]

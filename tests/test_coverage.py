"""
Tests for core.coverage — coverage matrix store.
"""
import json
import pytest
import core.coverage


def _make_artifact(tool: str = "sqlmap") -> str:
    """Create a fake artifact file in _ARTIFACTS_DIR and return its artifact_id."""
    import uuid
    artifact_id = f"{tool}-{uuid.uuid4().hex[:8]}"
    core.coverage._ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    (core.coverage._ARTIFACTS_DIR / f"{artifact_id}.txt").write_text("test output")
    return artifact_id


def _seed_findings(monkeypatch, tmp_path, *ids: str):
    """Register findings with the given ids so a 'vulnerable' cell closure resolves.
    _validate_finding_link now rejects a finding_id that doesn't exist on record."""
    import core.findings
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(
        {"findings": [{"id": i, "title": i, "severity": "high"} for i in ids]}
    ))
    monkeypatch.setattr(core.findings, "FINDINGS_FILE", path)
    return path


# ---------------------------------------------------------------------------
# add_endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_add_endpoint_creates_entry(coverage_file):
    result = await core.coverage.add_endpoint(
        path="/login",
        method="POST",
        params=[
            {"name": "username", "type": "body_form", "value_hint": ""},
            {"name": "password", "type": "body_form", "value_hint": ""},
        ],
        discovered_by="spider",
        auth_context="none",
    )
    assert result["dedup"] is False
    assert result["new_cells"] > 0
    assert result["endpoint_id"].startswith("ep-")


@pytest.mark.asyncio
async def test_add_endpoint_persists_to_file(coverage_file):
    await core.coverage.add_endpoint(
        path="/search", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    assert len(data["endpoints"]) == 1
    assert data["endpoints"][0]["path"] == "/search"
    assert data["meta"]["total_cells"] > 0


@pytest.mark.asyncio
async def test_add_endpoint_generates_correct_cells_for_path_integer(coverage_file):
    result = await core.coverage.add_endpoint(
        path="/profile/{id}", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    data = json.loads(coverage_file.read_text())
    param_cells = [c for c in data["matrix"] if c["param"] == "id"]
    inj_types = {c["injection_type"] for c in param_cells}
    # path/integer should get: sqli, idor, traversal
    assert inj_types == {"sqli", "idor", "traversal"}


@pytest.mark.asyncio
async def test_add_endpoint_generates_endpoint_level_cells(coverage_file):
    await core.coverage.add_endpoint(
        path="/api/data", method="GET", params=[],
    )
    data = json.loads(coverage_file.read_text())
    # Fix 3: app-wide cross-cutting types live on the single '_app' scope (one per matrix); the
    # genuinely per-endpoint types live on '_endpoint'.
    app_types = {c["injection_type"] for c in data["matrix"] if c["param"] == "_app"}
    ep_types = {c["injection_type"] for c in data["matrix"] if c["param"] == "_endpoint"}
    assert "cors" in app_types
    assert "csrf" in app_types
    assert "security_headers" in app_types
    assert "rate_limit" in ep_types


@pytest.mark.asyncio
async def test_appwide_crosscutting_generated_once_per_matrix(coverage_file):
    # Fix 3: registering many endpoints must NOT fan cors/security_headers/csrf/cache across all of
    # them — exactly ONE app-wide cell per type for the whole app (that fan-out was ~58% of cells).
    names = ("alpha", "bravo", "charlie", "delta", "echo")
    for nm in names:
        await core.coverage.add_endpoint(
            path=f"/api/{nm}", method="GET",
            params=[{"name": "q", "type": "query", "value_hint": "string"}],
        )
    data = json.loads(coverage_file.read_text())
    for t in ("cors", "security_headers", "csrf", "cache"):
        n = sum(1 for c in data["matrix"] if c["injection_type"] == t)
        assert n == 1, f"{t} fanned out {n}× — app-wide type must be a single cell"
    # per-endpoint types still fan out (one per distinct endpoint)
    assert sum(1 for c in data["matrix"] if c["injection_type"] == "rate_limit") == len(names)


@pytest.mark.asyncio
async def test_add_endpoint_dedup_on_normalized_path(coverage_file):
    r1 = await core.coverage.add_endpoint(
        path="/profile/1", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    r2 = await core.coverage.add_endpoint(
        path="/profile/2", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    assert r1["dedup"] is False
    assert r2["dedup"] is True
    data = json.loads(coverage_file.read_text())
    assert len(data["endpoints"]) == 1


@pytest.mark.asyncio
async def test_add_endpoint_different_methods_not_deduped(coverage_file):
    await core.coverage.add_endpoint(
        path="/api/users", method="GET", params=[],
    )
    await core.coverage.add_endpoint(
        path="/api/users", method="POST",
        params=[{"name": "name", "type": "body_json", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    assert len(data["endpoints"]) == 2


@pytest.mark.asyncio
async def test_add_endpoint_query_default_applicability(coverage_file):
    await core.coverage.add_endpoint(
        path="/search", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    param_cells = [c for c in data["matrix"] if c["param"] == "q"]
    inj_types = {c["injection_type"] for c in param_cells}
    assert "sqli" in inj_types
    assert "xss" in inj_types
    assert "ssti" in inj_types
    assert "ssrf" in inj_types


@pytest.mark.asyncio
async def test_add_endpoint_body_json_applicability(coverage_file):
    await core.coverage.add_endpoint(
        path="/api/update", method="POST",
        params=[{"name": "data", "type": "body_json", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    param_cells = [c for c in data["matrix"] if c["param"] == "data"]
    inj_types = {c["injection_type"] for c in param_cells}
    assert "nosqli" in inj_types
    assert "prototype" in inj_types
    assert "mass_assignment" in inj_types
    assert "sqli" in inj_types


# ---------------------------------------------------------------------------
# update_cell
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_update_cell_marks_tested(coverage_file):
    await core.coverage.add_endpoint(
        path="/test", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    data = json.loads(coverage_file.read_text())
    cell = data["matrix"][0]
    # Must pass through in_progress first (integrity rule)
    await core.coverage.update_cell(cell["id"], "in_progress", notes="Starting test")
    artifact_id = _make_artifact("sqlmap")
    ok = await core.coverage.update_cell(
        cell["id"], "tested_clean", notes="No injection found",
        tested_by="sqlmap", artifact_id=artifact_id,
    )
    assert ok.applied and not ok.message
    data = json.loads(coverage_file.read_text())
    updated = next(c for c in data["matrix"] if c["id"] == cell["id"])
    assert updated["status"] == "tested_clean"
    assert updated["notes"] == "No injection found"
    assert updated["tested_at"] is not None
    assert updated["tested_by"] == "sqlmap"


@pytest.mark.asyncio
async def test_update_cell_warns_on_skip_in_progress(coverage_file):
    """Skipping in_progress returns an integrity warning string."""
    await core.coverage.add_endpoint(
        path="/test2", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    data = json.loads(coverage_file.read_text())
    cell = data["matrix"][0]
    artifact_id = _make_artifact("http_request")
    result = await core.coverage.update_cell(
        cell["id"], "tested_clean", notes="No injection found",
        tested_by="http_request", artifact_id=artifact_id,
    )
    assert result.applied
    assert "INTEGRITY WARNING" in result.message
    # Cell is still updated (warning, not a blocker)
    data = json.loads(coverage_file.read_text())
    updated = next(c for c in data["matrix"] if c["id"] == cell["id"])
    assert updated["status"] == "tested_clean"


@pytest.mark.asyncio
async def test_update_cell_vulnerable_with_finding(coverage_file, tmp_path, monkeypatch):
    _seed_findings(monkeypatch, tmp_path, "finding-123")
    await core.coverage.add_endpoint(
        path="/login", method="POST",
        params=[{"name": "user", "type": "body_form", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    sqli_cell = next(c for c in data["matrix"] if c["injection_type"] == "sqli" and c["param"] == "user")
    # Proper flow: pending -> in_progress -> vulnerable
    await core.coverage.update_cell(sqli_cell["id"], "in_progress", notes="Testing SQLi")
    artifact_id = _make_artifact("sqlmap")
    ok = await core.coverage.update_cell(
        sqli_cell["id"], "vulnerable",
        notes="Blind SQLi confirmed", finding_id="finding-123",
        tested_by="sqlmap", artifact_id=artifact_id,
    )
    assert ok.applied and not ok.message
    data = json.loads(coverage_file.read_text())
    assert data["meta"]["vulnerable"] == 1


@pytest.mark.asyncio
async def test_vulnerable_rejected_when_finding_id_does_not_resolve(coverage_file, tmp_path, monkeypatch):
    """A vulnerable closure whose finding_id matches no finding on record is REJECTED —
    catches the transcribed-wrong UUID / literal 'auto' placeholder that left 22 dead
    links on the VulnBank run. The cell must stay unclosed."""
    _seed_findings(monkeypatch, tmp_path, "05f2130f-real-finding")
    await core.coverage.add_endpoint(
        path="/x", method="POST",
        params=[{"name": "user", "type": "body_form", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    cell = next(c for c in data["matrix"] if c["injection_type"] == "sqli")
    await core.coverage.update_cell(cell["id"], "in_progress")
    # 'auto' placeholder → rejected
    res = await core.coverage.update_cell(
        cell["id"], "vulnerable", finding_id="auto", artifact_id=_make_artifact("sqlmap"),
    )
    assert res.kind == "rejected" and "does not resolve" in res.message
    # a UUID-suffix transcription mismatch → rejected, and the message hints the real id
    res2 = await core.coverage.update_cell(
        cell["id"], "vulnerable", finding_id="05f2130f-WRONG-suffix",
        artifact_id=_make_artifact("sqlmap"),
    )
    assert "does not resolve" in res2.message and "05f2130f-real-finding" in res2.message
    # cell never closed
    data = json.loads(coverage_file.read_text())
    assert data["meta"]["vulnerable"] == 0


@pytest.mark.asyncio
async def test_update_cell_invalid_status_returns_false(coverage_file):
    await core.coverage.add_endpoint(
        path="/x", method="GET",
        params=[{"name": "a", "type": "query", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    ok = await core.coverage.update_cell(data["matrix"][0]["id"], "bogus")
    assert ok.kind == "invalid_status"


@pytest.mark.asyncio
async def test_update_cell_missing_id_returns_false(coverage_file):
    ok = await core.coverage.update_cell("nonexistent", "in_progress")
    assert ok.kind == "not_found"


# ---------------------------------------------------------------------------
# bulk_update
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_bulk_update_multiple_cells(coverage_file):
    await core.coverage.add_endpoint(
        path="/api", method="GET", params=[],
    )
    data = json.loads(coverage_file.read_text())
    # Mark in_progress first (proper flow)
    in_progress_updates = [
        {"cell_id": c["id"], "status": "in_progress", "notes": "Starting"}
        for c in data["matrix"][:3]
    ]
    await core.coverage.bulk_update(in_progress_updates)
    # Now mark tested_clean with valid artifact_ids
    updates = [
        {
            "cell_id": c["id"], "status": "tested_clean", "notes": "OK",
            "tested_by": "http_request", "artifact_id": _make_artifact("http_request"),
        }
        for c in data["matrix"][:3]
    ]
    result = await core.coverage.bulk_update(updates)
    assert result["updated"] == 3
    assert result["warnings"] == []
    data = json.loads(coverage_file.read_text())
    assert data["meta"]["tested"] >= 3


@pytest.mark.asyncio
async def test_bulk_update_warns_on_skip_in_progress(coverage_file):
    """Bulk update returns warnings when cells skip in_progress."""
    await core.coverage.add_endpoint(
        path="/api2", method="GET", params=[],
    )
    data = json.loads(coverage_file.read_text())
    updates = [
        {
            "cell_id": c["id"], "status": "tested_clean", "notes": "OK",
            "tested_by": "http_request", "artifact_id": _make_artifact("http_request"),
        }
        for c in data["matrix"][:3]
    ]
    result = await core.coverage.bulk_update(updates)
    assert result["updated"] == 3
    assert len(result["warnings"]) == 3


@pytest.mark.asyncio
async def test_bulk_update_rejects_artifact_mass_reuse_across_injection_types(coverage_file):
    """The single-artifact mass-closure pattern (one HTTP request closing 36
    different injection cells) is now rejected mid-batch. Tests the in-flight
    counting in bulk_update: as each cell closes, future updates in the same
    batch see the new closure and reject after the cap is hit."""
    await core.coverage.add_endpoint(
        path="/api/v1/reset-password", method="POST",
        params=[{"name": "email", "type": "body_json", "value_hint": "string"}],
    )
    data = json.loads(coverage_file.read_text())
    # One artifact, but it'll be cited for multiple injection-type cells.
    artifact_id = _make_artifact("http_request")
    inj_cells = [c for c in data["matrix"] if c["injection_type"] in ("sqli", "xss", "ssti", "cmdi", "ssrf")]
    assert len(inj_cells) >= 5

    updates = [
        {"cell_id": c["id"], "status": "tested_clean", "notes": "OK",
         "tested_by": "http_request", "artifact_id": artifact_id}
        for c in inj_cells
    ]
    result = await core.coverage.bulk_update(updates)
    # First 2 cells (sqli, xss) accepted; the 3rd-5th rejected by the reuse cap.
    assert result["updated"] == 2
    assert result["rejected"] >= 3
    # At least one warning explicitly cites the reuse guard.
    assert any("REJECTED" in w and artifact_id in w for w in result["warnings"])


@pytest.mark.asyncio
async def test_bare_na_on_probeable_type_reclassified_skipped(coverage_file):
    """WS-A2: a bare N/A on a probeable class (xxe) — no fact, no artifact — is
    reclassified `skipped`, superseding the old soft bypass warning (a justification
    note is a claim, not evidence)."""
    await core.coverage.add_endpoint(
        path="/form", method="POST",
        params=[{"name": "data", "type": "body_form", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    xxe_cell = next(c for c in data["matrix"] if c["injection_type"] == "xxe")
    result = await core.coverage.update_cell(
        xxe_cell["id"], "not_applicable",
        notes="Tested Content-Type switching to application/xml — server returns 415"
    )
    assert result.applied and "RECLASSIFIED" in result.message
    got = next(c for c in json.loads(coverage_file.read_text())["matrix"] if c["id"] == xxe_cell["id"])
    assert got["status"] == "skipped"
    assert got.get("skip_reason") == "unverified_na"


@pytest.mark.asyncio
async def test_na_on_probeable_type_stands_when_probe_backed(coverage_file):
    """WS-A2: an N/A on a probeable class is legitimate when a probe artifact backs it
    (you actually sent a payload and the class doesn't apply) — stays not_applicable."""
    await core.coverage.add_endpoint(
        path="/form2", method="POST",
        params=[{"name": "data", "type": "body_form", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    xxe_cell = next(c for c in data["matrix"] if c["injection_type"] == "xxe")
    result = await core.coverage.update_cell(
        xxe_cell["id"], "not_applicable", artifact_id=_make_artifact("http_request"),
        notes="Sent an XXE payload with Content-Type application/xml — 415, parser rejects XML"
    )
    assert result.applied
    got = next(c for c in json.loads(coverage_file.read_text())["matrix"] if c["id"] == xxe_cell["id"])
    assert got["status"] == "not_applicable"


# ---------------------------------------------------------------------------
# get_pending
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_pending_returns_all_initially(coverage_file):
    result = await core.coverage.add_endpoint(
        path="/test", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    pending = await core.coverage.get_pending()
    assert len(pending) == result["new_cells"]
    assert all(c["status"] == "pending" for c in pending)


@pytest.mark.asyncio
async def test_get_pending_filtered_by_endpoint(coverage_file):
    r1 = await core.coverage.add_endpoint(
        path="/a", method="GET", params=[],
    )
    r2 = await core.coverage.add_endpoint(
        path="/b", method="GET", params=[],
    )
    pending_a = await core.coverage.get_pending(endpoint_id=r1["endpoint_id"])
    pending_b = await core.coverage.get_pending(endpoint_id=r2["endpoint_id"])
    all_pending = await core.coverage.get_pending()
    assert len(pending_a) + len(pending_b) == len(all_pending)


# ---------------------------------------------------------------------------
# reset
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_reset_clears_everything(coverage_file):
    await core.coverage.add_endpoint(
        path="/test", method="GET",
        params=[{"name": "id", "type": "query", "value_hint": ""}],
    )
    await core.coverage.reset()
    data = json.loads(coverage_file.read_text())
    assert data["meta"]["total_cells"] == 0
    assert data["endpoints"] == []
    assert data["matrix"] == []


# ---------------------------------------------------------------------------
# get_matrix (sync)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_matrix_returns_current_state(coverage_file):
    await core.coverage.add_endpoint(
        path="/test", method="GET",
        params=[{"name": "x", "type": "query", "value_hint": ""}],
    )
    matrix = core.coverage.get_matrix()
    assert len(matrix["endpoints"]) == 1
    assert matrix["meta"]["total_cells"] > 0


# ---------------------------------------------------------------------------
# Meta counters
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_meta_counters_accurate(coverage_file, tmp_path, monkeypatch):
    _seed_findings(monkeypatch, tmp_path, "finding-1")
    await core.coverage.add_endpoint(
        path="/test", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    data = json.loads(coverage_file.read_text())
    # All param cells + endpoint-level cells
    total = data["meta"]["total_cells"]
    assert total > 0
    assert data["meta"]["tested"] == 0
    assert data["meta"]["vulnerable"] == 0

    # Mark one tested, one vulnerable, one N/A.
    # Vulnerable closures now require a finding_id (see _validate_finding_link
    # in core/coverage.py) — the validator forces Smith to call
    # report(action='finding') first instead of auto-filing on his behalf.
    cells = data["matrix"]
    await core.coverage.update_cell(cells[0]["id"], "in_progress")
    await core.coverage.update_cell(
        cells[0]["id"], "tested_clean",
        tested_by="sqlmap", artifact_id=_make_artifact("sqlmap"),
    )
    await core.coverage.update_cell(cells[1]["id"], "in_progress")
    await core.coverage.update_cell(
        cells[1]["id"], "vulnerable",
        tested_by="sqlmap", artifact_id=_make_artifact("sqlmap"), finding_id="finding-1",
    )
    # N/A a NON-probeable (cross-cutting) cell so WS-A2 doesn't reclassify it to skipped
    # — the point of this test is the not_applicable counter, not the honesty guard.
    from core import taxonomy
    na_cell = next(c for c in cells
                   if c["injection_type"] not in taxonomy.PROBEABLE_INJECTION_TYPES
                   and c["id"] not in (cells[0]["id"], cells[1]["id"]))
    # WS-A5: an N/A needs a substantive reason (or evidence) — a bare/empty close is rejected.
    await core.coverage.update_cell(
        na_cell["id"], "not_applicable",
        notes="unauthenticated static GET endpoint — this attack class has no surface here")

    data = json.loads(coverage_file.read_text())
    assert data["meta"]["tested"] == 2  # tested_clean + vulnerable
    assert data["meta"]["vulnerable"] == 1
    assert data["meta"]["not_applicable"] == 1


# ---------------------------------------------------------------------------
# cell_has_test_evidence — the completion-gate evidence predicate
# ---------------------------------------------------------------------------

def test_cell_evidence_artifact_only_is_evidenced():
    # The deadlock fix: a cell closed with a real artifact_id but an empty
    # tested_by IS evidenced. Keying the completion gates on tested_by alone
    # made such cells permanently un-completable after a context compaction.
    from core.coverage import cell_has_test_evidence
    assert cell_has_test_evidence({"artifact_id": "http_request_120000_abcd1234", "tested_by": ""})


def test_cell_evidence_tested_by_only_is_evidenced():
    # Back-compat: older matrices recorded only the free-text tested_by.
    from core.coverage import cell_has_test_evidence
    assert cell_has_test_evidence({"artifact_id": "", "tested_by": "sqlmap"})


def test_cell_evidence_neither_is_unevidenced():
    from core.coverage import cell_has_test_evidence
    assert not cell_has_test_evidence({"artifact_id": "", "tested_by": ""})
    assert not cell_has_test_evidence({})


# ---------------------------------------------------------------------------
# _validate_artifact_reuse — single-artifact mass-closure guard
# ---------------------------------------------------------------------------

def test_validate_artifact_reuse_first_close_is_fine():
    """The first cell to cite an artifact is always accepted — nothing to reuse yet."""
    from core.coverage.validation import _validate_artifact_reuse
    target = {"id": "c1", "injection_type": "sqli", "artifact_id": ""}
    assert _validate_artifact_reuse("art_X", "tested_clean", target, []) == ""


def test_validate_artifact_reuse_one_sibling_is_fine():
    """Up to 1 prior injection-type cell on the same artifact is allowed — a single
    discriminating payload can plausibly tell you about its target injection PLUS one
    obvious adjacent type (e.g. sqli payload that's also reflected → also clears xss)."""
    from core.coverage.validation import _validate_artifact_reuse
    target = {"id": "c2", "injection_type": "xss", "artifact_id": ""}
    matrix = [{"id": "c1", "injection_type": "sqli", "artifact_id": "art_X", "status": "tested_clean"}]
    assert _validate_artifact_reuse("art_X", "tested_clean", target, matrix) == ""


def test_validate_artifact_reuse_rejects_third_distinct_injection_type():
    """The 3rd injection-type cell to claim the same artifact gets rejected — one
    request cannot legitimately test sqli + xss + ssti + ... at the same time."""
    from core.coverage.validation import _validate_artifact_reuse
    target = {"id": "c3", "injection_type": "ssti", "artifact_id": ""}
    matrix = [
        {"id": "c1", "injection_type": "sqli", "artifact_id": "art_X", "status": "tested_clean"},
        {"id": "c2", "injection_type": "xss",  "artifact_id": "art_X", "status": "tested_clean"},
    ]
    msg = _validate_artifact_reuse("art_X", "tested_clean", target, matrix)
    assert "REJECTED" in msg
    assert "art_X" in msg
    assert "specific" in msg.lower() or "discriminating" in msg.lower()


def test_validate_artifact_reuse_response_header_types_are_exempt():
    """security_headers/cors cells legitimately share a single response artifact —
    one GET truthfully surfaces both. They don't count toward the cap, and they
    aren't rejected when piled on the same artifact."""
    from core.coverage.validation import _validate_artifact_reuse
    target = {"id": "c5", "injection_type": "cors", "artifact_id": ""}
    matrix = [
        {"id": "c1", "injection_type": "security_headers", "artifact_id": "art_X", "status": "tested_clean"},
        {"id": "c2", "injection_type": "security_headers", "artifact_id": "art_X", "status": "tested_clean"},
        {"id": "c3", "injection_type": "cors",             "artifact_id": "art_X", "status": "tested_clean"},
    ]
    # The new target is a response-header type → exempt outright.
    assert _validate_artifact_reuse("art_X", "tested_clean", target, matrix) == ""


def test_validate_artifact_reuse_header_siblings_dont_count_against_cap():
    """The cap counts only payload-requiring siblings; response-header siblings
    are exempt so they don't artificially block legitimate testing."""
    from core.coverage.validation import _validate_artifact_reuse
    # Target is a real injection type — sqli.
    target = {"id": "c5", "injection_type": "sqli", "artifact_id": ""}
    # 2 response-header siblings + 0 injection siblings → cap not hit.
    matrix = [
        {"id": "c1", "injection_type": "security_headers", "artifact_id": "art_X", "status": "tested_clean"},
        {"id": "c2", "injection_type": "cors",             "artifact_id": "art_X", "status": "tested_clean"},
    ]
    assert _validate_artifact_reuse("art_X", "tested_clean", target, matrix) == ""


def test_validate_artifact_reuse_does_not_count_pending_cells():
    """A pending cell that happens to carry an artifact_id (e.g. set during
    in_progress) doesn't count as a closure — only tested_clean/vulnerable do."""
    from core.coverage.validation import _validate_artifact_reuse
    target = {"id": "c3", "injection_type": "ssti", "artifact_id": ""}
    matrix = [
        {"id": "c1", "injection_type": "sqli", "artifact_id": "art_X", "status": "pending"},
        {"id": "c2", "injection_type": "xss",  "artifact_id": "art_X", "status": "pending"},
    ]
    assert _validate_artifact_reuse("art_X", "tested_clean", target, matrix) == ""


def test_validate_artifact_reuse_skipped_for_non_final_status():
    """Reuse-cap only applies to tested_clean/vulnerable. Marking pending or
    in_progress doesn't trip it."""
    from core.coverage.validation import _validate_artifact_reuse
    target = {"id": "c3", "injection_type": "ssti", "artifact_id": ""}
    matrix = [
        {"id": "c1", "injection_type": "sqli", "artifact_id": "art_X", "status": "tested_clean"},
        {"id": "c2", "injection_type": "xss",  "artifact_id": "art_X", "status": "tested_clean"},
    ]
    assert _validate_artifact_reuse("art_X", "in_progress", target, matrix) == ""


# ---------------------------------------------------------------------------
# unregistered_finding_paths — discovery-before-testing predicate
# ---------------------------------------------------------------------------

def test_unregistered_finding_paths_flags_untested_endpoints():
    from core.coverage import unregistered_finding_paths
    cov = {"endpoints": [{"path": "/login", "_normalized": "/login"}]}
    fnd = {"findings": [
        {"target": "http://t/login", "status": "confirmed"},      # registered → ok
        {"target": "http://t/transfer", "status": "confirmed"},   # not registered
        {"target": "http://t/admin/delete/42"},                   # not registered, normalized
    ]}
    assert unregistered_finding_paths(fnd, cov) == ["/admin/delete/{id}", "/transfer"]


def test_unregistered_finding_paths_registered_ok():
    from core.coverage import unregistered_finding_paths
    cov = {"endpoints": [{"path": "/transfer", "_normalized": "/transfer"}]}
    assert unregistered_finding_paths({"findings": [{"target": "http://t/transfer"}]}, cov) == []


def test_unregistered_finding_paths_empty_matrix_returns_empty():
    from core.coverage import unregistered_finding_paths
    fnd = {"findings": [{"target": "http://t/x"}]}
    assert unregistered_finding_paths(fnd, {"endpoints": []}) == []


def test_unregistered_finding_paths_ignores_false_positive():
    from core.coverage import unregistered_finding_paths
    cov = {"endpoints": [{"path": "/login", "_normalized": "/login"}]}
    fnd = {"findings": [{"target": "http://t/ghost", "status": "false_positive"}]}
    assert unregistered_finding_paths(fnd, cov) == []


# ---------------------------------------------------------------------------
# select_next_batch / get_next_batch — focused step-by-step testing loop
# ---------------------------------------------------------------------------

def _batch_data(extra_cells=None):
    return {
        "endpoints": [
            {"id": "ep1", "path": "/login", "method": "POST", "auth_context": "none"},
            {"id": "ep2", "path": "/blog", "method": "GET", "auth_context": "none"},
        ],
        "matrix": [
            {"id": "c1", "endpoint_id": "ep1", "param": "u", "param_type": "body_json", "injection_type": "xss", "status": "pending"},
            {"id": "c2", "endpoint_id": "ep1", "param": "u", "param_type": "body_json", "injection_type": "sqli", "status": "pending"},
            {"id": "c3", "endpoint_id": "ep2", "param": "_endpoint", "param_type": "endpoint", "injection_type": "cors", "status": "pending"},
            *(extra_cells or []),
        ],
    }


def test_select_next_batch_groups_by_endpoint_and_prioritizes():
    from core.coverage import select_next_batch
    out = select_next_batch(_batch_data(), count=10)
    # ep1 (first registered) is the focus; sqli is prioritized over xss within it
    assert out["endpoint_focus"]["path"] == "/login"
    assert [c["injection_type"] for c in out["batch"]] == ["sqli", "xss"]
    assert all(c["endpoint_id"] == "ep1" for c in out["batch"])
    assert out["progress"] == {"endpoint": "0/2", "overall": "0/3"}
    assert out["remaining"] == 3


def test_select_next_batch_count_cap():
    from core.coverage import select_next_batch
    out = select_next_batch(_batch_data(), count=1)
    assert len(out["batch"]) == 1
    assert out["batch"][0]["injection_type"] == "sqli"  # highest priority first


def test_select_next_batch_focuses_started_endpoint():
    # ep2 already has a closed cell → "started" → focus it before opening ep1.
    from core.coverage import select_next_batch
    data = _batch_data(extra_cells=[
        {"id": "c4", "endpoint_id": "ep2", "param": "_endpoint", "param_type": "endpoint",
         "injection_type": "csrf", "status": "tested_clean"},
    ])
    out = select_next_batch(data, count=10)
    assert out["endpoint_focus"]["path"] == "/blog"
    assert out["progress"]["endpoint"] == "1/2"
    assert out["progress"]["overall"] == "1/4"


def test_select_next_batch_empty_when_all_addressed():
    from core.coverage import select_next_batch
    data = _batch_data()
    for c in data["matrix"]:
        c["status"] = "tested_clean"
    out = select_next_batch(data, count=10)
    assert out["batch"] == []
    assert out["endpoint_focus"] is None
    assert out["progress"]["overall"] == "3/3"


@pytest.mark.asyncio
async def test_get_next_batch_async_against_real_matrix(coverage_file):
    await core.coverage.add_endpoint(
        path="/login", method="POST",
        params=[{"name": "username", "type": "body_json", "value_hint": "string"}],
    )
    out = await core.coverage.get_next_batch(count=3)
    assert out["batch"], "expected pending cells for the registered endpoint"
    assert out["endpoint_focus"]["path"] == "/login"
    assert all(c["endpoint_path"] == "/login" for c in out["batch"])


@pytest.mark.asyncio
async def test_coverage_next_batch_handler_enriches_request(coverage_file, monkeypatch):
    import core.coverage as cov
    import core.session as scan_session
    import mcp_server.report_tools as rt
    await cov.add_endpoint(
        path="/login", method="POST",
        params=[{"name": "username", "type": "body_json", "value_hint": "string"}],
    )
    monkeypatch.setattr(scan_session, "get", lambda: {"target": "http://t", "model_profile": "full"})
    out = json.loads(await rt._do_coverage_next_batch({"type": "next_batch"}, cov))
    assert out["batch"]
    assert all(c.get("test_request") for c in out["batch"])  # enriched with a concrete request
    assert "bulk_tested" in out["next_step"]                 # test→close loop guidance present
    assert out["endpoint_focus"]["path"] == "/login"


# ---------------------------------------------------------------------------
# Path normalization
# ---------------------------------------------------------------------------

def test_normalize_path_numeric():
    assert core.coverage._normalize_path("/profile/123") == "/profile/{id}"
    assert core.coverage._normalize_path("/api/v2/users/42/posts/7") == "/api/v2/users/{id}/posts/{id}"


def test_normalize_path_uuid():
    assert core.coverage._normalize_path(
        "/item/550e8400-e29b-41d4-a716-446655440000"
    ) == "/item/{id}"


def test_normalize_path_no_change():
    assert core.coverage._normalize_path("/api/users") == "/api/users"
    assert core.coverage._normalize_path("/search") == "/search"


# ---------------------------------------------------------------------------
# in_progress status
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_update_cell_in_progress(coverage_file):
    await core.coverage.add_endpoint(
        path="/search", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": ""}],
    )
    data = json.loads(coverage_file.read_text())
    cell_id = data["matrix"][0]["id"]
    ok = await core.coverage.update_cell(
        cell_id, "in_progress", notes="Union blocked, trying blind time-based"
    )
    assert ok.applied
    data = json.loads(coverage_file.read_text())
    cell = next(c for c in data["matrix"] if c["id"] == cell_id)
    assert cell["status"] == "in_progress"
    assert "blind time-based" in cell["notes"]
    assert data["meta"]["in_progress"] == 1


@pytest.mark.asyncio
async def test_get_pending_includes_in_progress(coverage_file):
    await core.coverage.add_endpoint(
        path="/test", method="GET",
        params=[{"name": "id", "type": "path", "value_hint": "integer"}],
    )
    data = json.loads(coverage_file.read_text())
    cells = data["matrix"]
    # Mark first cell in_progress
    await core.coverage.update_cell(cells[0]["id"], "in_progress", notes="testing")
    pending = await core.coverage.get_pending()
    ids = [c["id"] for c in pending]
    # Should include the in_progress cell
    assert cells[0]["id"] in ids
    # Should also include remaining pending cells
    assert len(pending) > 1


# ---------------------------------------------------------------------------
# list_cells — compaction-recovery primitive
#
# Smith's context window can be compacted mid-scan, dropping the cell IDs
# it was carrying. list_cells() lets Smith fetch the current matrix with
# joined endpoint context so it can look up the ID it needs and continue
# closing cells without re-registering endpoints (which would create dupes).
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_list_cells_returns_all_with_joined_endpoint_context(coverage_file):
    await core.coverage.add_endpoint(
        path="/login", method="POST",
        params=[{"name": "username", "type": "body", "value_hint": "string"}],
    )
    result = await core.coverage.list_cells()
    assert result["total"] > 0
    assert result["filtered"] == result["total"]
    # Every cell projected has endpoint context joined in
    sample = result["cells"][0]
    assert sample["endpoint_path"] == "/login"
    assert sample["method"] == "POST"
    assert sample["cell_id"].startswith("cell-")
    # Status fields present (default pending for a fresh registration)
    assert sample["status"] == "pending"
    # Compaction-recovery fields: not-yet-tested cells have empty/null values
    # (finding_id is unset → None; tested_by is initialized to ""). Either
    # falsy form means "no test result yet" — Smith reads them as "available
    # for testing" regardless of empty-string vs null.
    assert not sample.get("finding_id")
    assert not sample.get("tested_by")


@pytest.mark.asyncio
async def test_list_cells_filters_by_endpoint_path(coverage_file):
    await core.coverage.add_endpoint(
        path="/login", method="POST",
        params=[{"name": "user", "type": "body", "value_hint": "string"}],
    )
    await core.coverage.add_endpoint(
        path="/api/transfer", method="POST",
        params=[{"name": "amount", "type": "body", "value_hint": "integer"}],
    )
    only_login = await core.coverage.list_cells(endpoint_path="/login")
    assert only_login["filtered"] > 0
    assert all(c["endpoint_path"] == "/login" for c in only_login["cells"])


@pytest.mark.asyncio
async def test_list_cells_filters_by_status(coverage_file):
    await core.coverage.add_endpoint(
        path="/x", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": "string"}],
    )
    data = json.loads(coverage_file.read_text())
    first_id = data["matrix"][0]["id"]
    await core.coverage.update_cell(first_id, "in_progress", notes="testing")

    in_prog = await core.coverage.list_cells(status="in_progress")
    pending = await core.coverage.list_cells(status="pending")
    assert in_prog["filtered"] == 1
    assert pending["filtered"] == len(data["matrix"]) - 1
    assert in_prog["cells"][0]["cell_id"] == first_id


@pytest.mark.asyncio
async def test_list_cells_filters_by_injection_type(coverage_file):
    await core.coverage.add_endpoint(
        path="/echo", method="GET",
        params=[{"name": "msg", "type": "query", "value_hint": "string"}],
    )
    sqli = await core.coverage.list_cells(injection_type="sqli")
    xss  = await core.coverage.list_cells(injection_type="xss")
    assert all(c["injection_type"] == "sqli" for c in sqli["cells"])
    assert all(c["injection_type"] == "xss" for c in xss["cells"])
    # sqli and xss are disjoint sets — no cell shared between them
    sqli_ids = {c["cell_id"] for c in sqli["cells"]}
    xss_ids  = {c["cell_id"] for c in xss["cells"]}
    assert not sqli_ids & xss_ids


@pytest.mark.asyncio
async def test_list_cells_filters_by_param_name(coverage_file):
    await core.coverage.add_endpoint(
        path="/login", method="POST",
        params=[
            {"name": "username", "type": "body", "value_hint": "string"},
            {"name": "password", "type": "body", "value_hint": "string"},
        ],
    )
    pwd_cells = await core.coverage.list_cells(param_name="password")
    user_cells = await core.coverage.list_cells(param_name="user")
    # password param has cells fanned across injection types
    assert all(c["param_name"] == "password" for c in pwd_cells["cells"])
    # 'user' is a substring of 'username' — substring match flags both should miss password
    assert all(c["param_name"] == "username" for c in user_cells["cells"])


@pytest.mark.asyncio
async def test_list_cells_limit_caps_response_size(coverage_file):
    await core.coverage.add_endpoint(
        path="/big", method="POST",
        params=[
            {"name": f"p{i}", "type": "body", "value_hint": "string"}
            for i in range(10)
        ],
    )
    full = await core.coverage.list_cells()
    capped = await core.coverage.list_cells(limit=5)
    # Filtered count is unchanged — limit only truncates the returned slice
    assert capped["filtered"] == full["filtered"]
    assert len(capped["cells"]) == 5


@pytest.mark.asyncio
async def test_list_cells_combined_filters_and_uses(coverage_file):
    """The realistic compaction-recovery case: Smith remembers it was
    testing /login POST password with XSS, lost the cell_id, looks it up."""
    await core.coverage.add_endpoint(
        path="/login", method="POST",
        params=[
            {"name": "username", "type": "body", "value_hint": "string"},
            {"name": "password", "type": "body", "value_hint": "string"},
        ],
    )
    found = await core.coverage.list_cells(
        endpoint_path="/login", method="POST",
        param_name="password", injection_type="xss",
    )
    assert found["filtered"] == 1
    cell = found["cells"][0]
    # Smith now has the cell_id back and can close it
    assert cell["cell_id"].startswith("cell-")
    assert cell["endpoint_path"] == "/login"
    assert cell["param_name"] == "password"
    assert cell["injection_type"] == "xss"


@pytest.mark.asyncio
async def test_list_cells_empty_matrix_returns_empty(coverage_file):
    """Fresh scan, no endpoints registered yet — must not crash."""
    result = await core.coverage.list_cells()
    assert result == {"cells": [], "total": 0, "filtered": 0}


# ---------------------------------------------------------------------------
# Phase 0 — cross-cutting auto-close (propagate app-wide verdicts to cells)
# ---------------------------------------------------------------------------

from core.coverage.autoclose import plan_crosscutting_closures


def _cell(cid, inj, ep="e1", status="pending"):
    return {"id": cid, "injection_type": inj, "endpoint_id": ep, "status": status}


def test_plan_cors_wildcard_links_finding():
    out = plan_crosscutting_closures(
        [_cell("c1", "cors")], [{"id": "e1", "method": "GET"}],
        [{"id": "F-cors", "title": "Wildcard CORS on all endpoints"}],
        {"Access-Control-Allow-Origin": "*"}, "art1",
    )
    assert len(out) == 1
    assert out[0]["status"] == "vulnerable"
    assert out[0]["finding_id"] == "F-cors"
    assert out[0]["artifact_id"] == "art1"
    assert out[0]["basis"] == "artifact"


def test_plan_cors_safe_marks_clean():
    out = plan_crosscutting_closures(
        [_cell("c1", "cors")], [{"id": "e1", "method": "GET"}], [],
        {"Access-Control-Allow-Origin": "https://app.example"}, "art1",
    )
    assert out[0]["status"] == "tested_clean"
    assert "finding_id" not in out[0]


def test_plan_security_headers_missing_links_finding():
    out = plan_crosscutting_closures(
        [_cell("c1", "security_headers")], [{"id": "e1", "method": "GET"}],
        [{"id": "F-h", "title": "Missing Security Headers"}],
        {"Content-Type": "text/html"}, "art1",
    )
    assert out[0]["status"] == "vulnerable"
    assert out[0]["finding_id"] == "F-h"


def test_plan_security_headers_present_marks_clean():
    headers = {h: "x" for h in (
        "X-Frame-Options", "Content-Security-Policy",
        "Strict-Transport-Security", "X-Content-Type-Options")}
    out = plan_crosscutting_closures(
        [_cell("c1", "security_headers")], [{"id": "e1", "method": "GET"}], [],
        headers, "art1",
    )
    assert out[0]["status"] == "tested_clean"


def test_plan_csrf_get_is_not_applicable():
    out = plan_crosscutting_closures(
        [_cell("c1", "csrf")], [{"id": "e1", "method": "GET"}],
        [{"id": "F-csrf", "title": "Missing CSRF Protection"}], {}, "art1",
    )
    assert out[0]["status"] == "not_applicable"
    assert out[0]["basis"] == "method"
    assert "finding_id" not in out[0]   # N/A links no finding


def test_plan_csrf_post_links_finding():
    out = plan_crosscutting_closures(
        [_cell("c1", "csrf")], [{"id": "e1", "method": "POST"}],
        [{"id": "F-csrf", "title": "Missing CSRF Protection"}], {}, "art1",
    )
    assert out[0]["status"] == "vulnerable"
    assert out[0]["finding_id"] == "F-csrf"
    assert out[0]["basis"] == "finding"


def test_plan_no_finding_leaves_vuln_class_pending():
    # Wildcard CORS observed but no finding to link — must NOT fabricate a close.
    out = plan_crosscutting_closures(
        [_cell("c1", "cors")], [{"id": "e1", "method": "GET"}], [],
        {"Access-Control-Allow-Origin": "*"}, "art1",
    )
    assert out == []


def test_plan_ignores_injection_and_nonpending_cells():
    matrix = [_cell("c1", "sqli"), _cell("c2", "cors", status="tested_clean"), _cell("c3", "xss")]
    out = plan_crosscutting_closures(
        matrix, [{"id": "e1", "method": "GET"}],
        [{"id": "F", "title": "Wildcard CORS"}],
        {"Access-Control-Allow-Origin": "*"}, "art1",
    )
    assert out == []   # injection cells untouched; already-closed cors skipped


def test_plan_skips_false_positive_finding():
    out = plan_crosscutting_closures(
        [_cell("c1", "cors")], [{"id": "e1", "method": "GET"}],
        [{"id": "F", "title": "Wildcard CORS", "status": "false_positive"}],
        {"Access-Control-Allow-Origin": "*"}, "art1",
    )
    assert out == []   # FP finding not linked → cell left pending


def test_plan_no_artifact_returns_empty():
    out = plan_crosscutting_closures(
        [_cell("c1", "cors")], [{"id": "e1", "method": "GET"}], [],
        {"Access-Control-Allow-Origin": "*"}, "",
    )
    assert out == []


@pytest.fixture
def artifact_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(core.coverage, "_ARTIFACTS_DIR", tmp_path)
    return tmp_path


def test_evidence_response_headers_and_representative(artifact_dir):
    from core.coverage import evidence
    cors = '{"status":%d,"headers":{"Access-Control-Allow-Origin":"*"},"body":"x"}'
    (artifact_dir / "http_request_1_a.txt").write_text(cors % 200)
    (artifact_dir / "http_request_2_b.txt").write_text(cors % 500)
    (artifact_dir / "http_request_3_c.txt").write_text("not json")
    assert evidence.response_headers("http_request_2_b") == (500, {"Access-Control-Allow-Origin": "*"})
    assert evidence.response_headers("http_request_3_c") == (None, {})
    assert evidence.representative_response()[0] == "http_request_1_a"      # newest plain 200


def test_evidence_ids_are_plain_file_names(artifact_dir):
    from core.coverage import evidence
    (artifact_dir.parent / "outside.txt").write_text("x")
    (artifact_dir / "kali_1_a.txt").write_text("x")
    assert evidence.exists("kali_1_a") and evidence.exists(" kali_1_a ")
    assert not any(map(evidence.exists, ("../outside", "", "   ", "kali_1_b")))


def test_evidence_redteam_counts(artifact_dir):
    import json
    from core.coverage import evidence
    (artifact_dir / "redteam_1_a.txt").write_text(json.dumps({
        "attempts": 7, "transcript": [{"technique": "a"}, {"technique": "b"}, {"technique": "a"}],
        "reproducibility": {"n": 5}}))
    (artifact_dir / "redteam_1_b.txt").write_text("cut {")
    assert evidence.redteam_budget("redteam_1_a") == (7, 2)
    assert evidence.redteam_budget("redteam_1_b") is None and evidence.redteam_budget("kali_1_a") is None
    assert evidence.reproduced("redteam_1_a") and evidence.reproduced("garak_1_a")
    assert not evidence.reproduced("redteam_1_b") and not evidence.reproduced("http_request_1_a")


def test_sweep_artifact_stays_readable_however_long_the_body(artifact_dir):
    from core.coverage import evidence
    resp = {"status": 405, "headers": {"X": "1"}, "body": 'q"' * 50_000}
    (artifact_dir / "sweep_1_a.txt").write_text(evidence.probe_artifact(resp))
    (artifact_dir / "sweep_1_b.txt").write_text(evidence.probe_artifact(resp, {**resp, "status": 200}))
    assert evidence.response_headers("sweep_1_a") == (405, {"X": "1"})
    assert evidence.observed_statuses("sweep_1_b") == [405, 200]


@pytest.mark.asyncio
async def test_bulk_update_appwide_crosscutting_share_one_artifact(coverage_file, tmp_path, monkeypatch):
    """Fix 3: the app-wide cross-cutting types are now a SINGLE cell each (cors/security_headers/
    csrf/cache). One app-wide artifact may close them together (response-property types are exempt
    from the per-injection-type reuse cap), without any rejection."""
    _seed_findings(monkeypatch, tmp_path, "F1")
    for p in ("/a", "/b", "/c"):
        await core.coverage.add_endpoint(
            path=p, method="POST",
            params=[{"name": "x", "type": "body_json", "value_hint": "string"}],
            discovered_by="test",
        )
    data = json.loads(coverage_file.read_text())
    appwide = [c for c in data["matrix"]
               if c["injection_type"] in ("cors", "security_headers", "csrf", "cache")]
    # exactly one cell per app-wide type (not fanned ×3 across the endpoints)
    assert sorted(c["injection_type"] for c in appwide) == ["cache", "cors", "csrf", "security_headers"]
    art = _make_artifact("http_request")
    updates = [
        {"cell_id": c["id"], "status": "vulnerable", "finding_id": "F1",
         "artifact_id": art, "notes": "app-wide verdict"}
        for c in appwide
    ]
    res = await core.coverage.bulk_update(updates)
    assert res["updated"] == 4
    assert res["rejected"] == 0


def test_plan_cache_clean_when_no_store():
    out = plan_crosscutting_closures(
        [_cell("c1", "cache")], [{"id": "e1", "method": "GET"}], [],
        {"Cache-Control": "no-store"}, "art1")
    assert out[0]["status"] == "tested_clean"


def test_plan_cache_pending_when_no_cache_header():
    # No Cache-Control directive → app-wide verdict can't be judged honestly → pending
    out = plan_crosscutting_closures(
        [_cell("c1", "cache")], [{"id": "e1", "method": "GET"}], [],
        {"Content-Type": "text/html"}, "art1")
    assert out == []


# ---------------------------------------------------------------------------
# WS-A1 — stack-aware structural N/A (fact-gated fan-out)
# ---------------------------------------------------------------------------

def test_stack_ruled_out_sql_backend_rules_out_nosqli():
    from core import taxonomy
    ruled = taxonomy.stack_ruled_out_types(["PostgreSQL", "Flask", "Werkzeug"])
    assert "nosqli" in ruled and "postgres" in ruled["nosqli"].lower()
    # Flask (non-JS) also rules out server-side prototype pollution.
    assert "prototype" in ruled


def test_stack_ruled_out_mixed_backend_keeps_nosqli():
    from core import taxonomy
    # A SQL datastore AND a NoSQL one present → NoSQLi is NOT ruled out (conservative).
    ruled = taxonomy.stack_ruled_out_types(["PostgreSQL", "MongoDB", "Express", "Node.js"])
    assert "nosqli" not in ruled
    assert "prototype" not in ruled        # Node present → JS prototype chain reachable


def test_stack_ruled_out_unknown_stack_rules_out_nothing():
    from core import taxonomy
    assert taxonomy.stack_ruled_out_types([]) == {}
    assert taxonomy.stack_ruled_out_types(["nginx"]) == {}   # no datastore/runtime signal


def test_plan_structural_na_closures_only_ruled_out_pending():
    from core.coverage import plan_structural_na_closures
    matrix = [
        {"id": "c1", "injection_type": "nosqli", "status": "pending"},
        {"id": "c2", "injection_type": "sqli", "status": "pending"},        # not ruled out
        {"id": "c3", "injection_type": "nosqli", "status": "tested_clean"},  # already closed
    ]
    out = plan_structural_na_closures(matrix, {"nosqli": "SQL-only backend"}, artifact_id="art1")
    assert len(out) == 1
    assert out[0]["cell_id"] == "c1"
    assert out[0]["status"] == "not_applicable"
    assert out[0]["na_basis"] == "fact"
    assert out[0]["artifact_id"] == "art1"


@pytest.mark.asyncio
async def test_structural_na_closure_is_evidenced_not_untooled(coverage_file):
    """A fact-basis N/A must count as EVIDENCED (na_basis), else WS-A1 would self-trip
    the na_untooled bulk-marking gate."""
    from core.coverage import (bulk_update, cell_has_test_evidence, get_matrix,
                               plan_structural_na_closures)
    await core.coverage.add_endpoint(
        path="/search", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": "string"}],
        discovered_by="spider", auth_context="none")
    cell = get_matrix()["matrix"][0]
    inj = cell["injection_type"]
    closures = plan_structural_na_closures(get_matrix()["matrix"], {inj: "stack rules it out"}, "")
    result = await bulk_update(closures, origin="system")
    assert result["updated"] >= 1
    closed = next(c for c in get_matrix()["matrix"] if c["id"] == cell["id"])
    assert closed["status"] == "not_applicable"
    assert closed.get("na_basis") == "fact"
    assert cell_has_test_evidence(closed) is True      # evidenced by the fact, no artifact needed


# ---------------------------------------------------------------------------
# WS-A2 — unverified-N/A reclassified to skipped
# ---------------------------------------------------------------------------

def test_reclassify_unverified_na_rules(tmp_path, monkeypatch):
    from core.coverage import reclassify_unverified_na
    # probeable + no basis + no artifact → downgrade
    assert reclassify_unverified_na("not_applicable", "nosqli", "", "") == ("skipped", "unverified_na")
    # probeable + fact basis → exempt (structural, evidenced)
    assert reclassify_unverified_na("not_applicable", "nosqli", "", "fact") is None
    # probeable + probe artifact → exempt
    import core.coverage as cov
    monkeypatch.setattr(cov, "_ARTIFACTS_DIR", tmp_path)
    (tmp_path / "http_request_1_a.txt").write_text("{}")
    assert reclassify_unverified_na("not_applicable", "sqli", "http_request_1_a", "") is None
    # an artifact id that names nothing is no evidence
    assert reclassify_unverified_na("not_applicable", "sqli", "made_up", "") == ("skipped", "unverified_na")
    # non-probeable (cross-cutting) → never downgraded
    assert reclassify_unverified_na("not_applicable", "csrf", "", "") is None
    assert reclassify_unverified_na("not_applicable", "jwt", "", "") is None
    # non-N/A status → untouched
    assert reclassify_unverified_na("tested_clean", "sqli", "", "") is None


def _first_probeable_cell(matrix):
    from core import taxonomy
    return next(c for c in matrix if c["injection_type"] in taxonomy.PROBEABLE_INJECTION_TYPES)


@pytest.mark.asyncio
async def test_update_cell_downgrades_bare_na_on_probeable(coverage_file):
    from core.coverage import get_matrix, update_cell
    await core.coverage.add_endpoint(
        path="/search", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": "string"}],
        discovered_by="spider", auth_context="none")
    cell = _first_probeable_cell(get_matrix()["matrix"])
    res = await update_cell(cell["id"], "not_applicable", notes="not relevant here")
    assert res.applied and res.status == "skipped" and "RECLASSIFIED" in res.message
    got = next(c for c in get_matrix()["matrix"] if c["id"] == cell["id"])
    assert got["status"] == "skipped"
    assert got.get("skip_reason") == "unverified_na"


@pytest.mark.asyncio
async def test_structural_fact_na_not_downgraded(coverage_file):
    from core.coverage import bulk_update, get_matrix, plan_structural_na_closures
    await core.coverage.add_endpoint(
        path="/search", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": "string"}],
        discovered_by="spider", auth_context="none")
    cell = _first_probeable_cell(get_matrix()["matrix"])
    closures = plan_structural_na_closures(get_matrix()["matrix"], {cell["injection_type"]: "stack rules it out"}, "")
    await bulk_update(closures, origin="system")
    got = next(c for c in get_matrix()["matrix"] if c["id"] == cell["id"])
    assert got["status"] == "not_applicable"      # fact basis → NOT downgraded
    assert got.get("na_basis") == "fact"


# ---------------------------------------------------------------------------
# WS-A4 — detector hardening (na evidence / NA_ABUSE basis-aware)
# ---------------------------------------------------------------------------

def test_na_is_evidenced_ignores_free_text_tested_by():
    from core.coverage import na_is_evidenced
    assert na_is_evidenced({"artifact_id": "http_request_1_a"}) is True
    assert na_is_evidenced({"na_basis": "fact"}) is True
    assert na_is_evidenced({"tested_by": "manual"}) is False     # free-text no longer counts
    assert na_is_evidenced({}) is False


def test_csrf_autoclose_na_carries_method_basis():
    from core.coverage import plan_crosscutting_closures
    cell = {"id": "c1", "injection_type": "csrf", "status": "pending", "endpoint_id": "e1"}
    out = plan_crosscutting_closures([cell], [{"id": "e1", "method": "GET"}], [],
                                     {"Content-Type": "text/html"}, "http_request_1_a")
    csrf = next(c for c in out if c["cell_id"] == "c1")
    assert csrf["status"] == "not_applicable"
    assert csrf["na_basis"] == "method"


def test_na_abuse_excludes_basis_na():
    from core.qa_agent.checks_shortcuts import _check_na_abuse
    # 20 fact/method-basis N/A + 5 tested = 0 UNEXPLAINED N/A → no abuse
    basis = [{"status": "not_applicable", "na_basis": "fact"} for _ in range(20)]
    tested = [{"status": "tested_clean"} for _ in range(5)]
    assert _check_na_abuse({"matrix": basis + tested}) is None
    # 20 bare N/A (no basis) out of 25 addressed → abuse fires
    bare = [{"status": "not_applicable"} for _ in range(20)]
    alert = _check_na_abuse({"matrix": bare + tested})
    assert alert is not None and alert["code"] == "NA_ABUSE"


# ---------------------------------------------------------------------------
# WS-A5 — write-time N/A honesty gate (all types incl. cross-cutting)
# ---------------------------------------------------------------------------

def _na_cell(inj="jwt", cid="c1"):
    return {"id": cid, "injection_type": inj, "status": "pending"}


def test_validate_na_substance_rejects_drain_phrase():
    """A cross-cutting N/A stamped 'already tested' (the exact run-30dda768 cheat)
    with no evidence is rejected — WS-A2 never covered these types."""
    from core.coverage.validation import _validate_na_substance
    cell = _na_cell("jwt")
    r = _validate_na_substance("not_applicable", cell, "already tested", "", "", [cell])
    assert isinstance(r, str) and r.startswith("REJECTED") and "jwt" in r

    r2 = _validate_na_substance("not_applicable", _na_cell("rate_limit"),
                                "endpoint-level check", "", "", [])
    assert r2.startswith("REJECTED")


def test_validate_na_substance_rejects_bare_nonanswer():
    from core.coverage.validation import _validate_na_substance
    for note in ("", "n/a", "N/A", "none", "  tested  "):
        r = _validate_na_substance("not_applicable", _na_cell("race"), note, "", "", [])
        assert r.startswith("REJECTED"), note


def test_validate_na_substance_allows_substantive_per_cell_reason():
    """Frontier-safe: a real, cell-specific reason with no artifact passes untouched.
    'not applicable' as a substring of a genuine sentence is NOT a bare non-answer."""
    from core.coverage.validation import _validate_na_substance
    note = "static GET serving a fixed HTML asset — no Authorization header is parsed, so JWT handling is not applicable here"
    assert _validate_na_substance("not_applicable", _na_cell("jwt"), note, "", "", []) == ""


def test_validate_na_substance_allows_evidenced():
    """Evidenced N/A always passes: a probe artifact that exists, or a substantive na_basis."""
    from core.coverage.validation import _validate_na_substance
    art = _make_artifact("http_request")
    assert _validate_na_substance("not_applicable", _na_cell("bfla"), "already tested", art, "", []) == ""
    assert _validate_na_substance("not_applicable", _na_cell("bfla"), "already tested", "", "fact", []) == ""


def test_validate_na_substance_na_basis_drain_is_not_evidence():
    """A gamer can't bypass by moving the drain phrase from notes into na_basis."""
    from core.coverage.validation import _validate_na_substance
    r = _validate_na_substance("not_applicable", _na_cell("jwt"), "", "", "already tested", [])
    assert r.startswith("REJECTED")


def test_validate_na_substance_missing_artifact_is_not_evidence():
    """A cited-but-nonexistent artifact_id does not evidence an N/A (same bar as tested_clean)."""
    from core.coverage.validation import _validate_na_substance
    r = _validate_na_substance("not_applicable", _na_cell("jwt"), "already tested",
                               "http_request_does_not_exist", "", [])
    assert r.startswith("REJECTED")


def test_validate_na_substance_rejects_fanout():
    """The same (non-drain) unevidenced N/A note across >= cap other cells is a
    mechanical fan-out drain — rejected; an app-wide rule must be an na_basis."""
    from core.coverage.validation import _validate_na_substance, _NA_NOTE_FANOUT_CAP
    note = "GET endpoint with no state change so race condition does not arise"
    siblings = [
        {"id": f"s{i}", "injection_type": "race", "status": "not_applicable", "notes": note}
        for i in range(_NA_NOTE_FANOUT_CAP)
    ]
    target = _na_cell("race", "tgt")
    r = _validate_na_substance("not_applicable", target, note, "", "", siblings + [target])
    assert r.startswith("REJECTED") and "fan-out" in r
    # Below the cap it still passes (honest small repetition is fine).
    r2 = _validate_na_substance("not_applicable", target, note, "", "", siblings[:2] + [target])
    assert r2 == ""


# --- WS-A6: no-autocloser cross-cutting closures require evidence, not prose ---

def test_crosscutting_closure_rejects_prose_na():
    """A prose-only not_applicable on a no-autocloser type is rejected — no artifact, no
    system na_basis, and N/A has no operational-reason escape."""
    from core.coverage.validation import _validate_crosscutting_closure
    cell = _na_cell("rate_limit", "c1")
    r = _validate_crosscutting_closure("not_applicable", cell,
                                       "static GET, throttling not a concern", "", "", "")
    assert r.startswith("REJECTED") and "leave it pending" in r.lower()


def test_crosscutting_closure_rejects_prose_skip():
    """A `skipped` with a non-canonical, applicability-claim reason is rejected (the exact
    run-30dda768 reroute: 'pattern established across endpoints')."""
    from core.coverage.validation import _validate_crosscutting_closure
    cell = _na_cell("method_tampering", "c1")
    r = _validate_crosscutting_closure(
        "skipped", cell, "", "Cross-cutting test on static GET; pattern established", "", "")
    assert r.startswith("REJECTED")


def test_crosscutting_closure_rejects_canonical_skip():
    """WS-A7: a no-autocloser cell is NEVER agent-closable as `skipped`, not even with a
    canonical reason string — that was the operator_declined/out_of_scope reroute (a 1-of-7
    enum the agent picks for free is still prose). The honest fallback is pending."""
    from core.coverage.validation import _validate_crosscutting_closure
    cell = _na_cell("bfla", "c1")
    for reason in ("needs_credentials", "operator_declined", "out_of_scope"):
        r = _validate_crosscutting_closure("skipped", cell, "", reason, "", "")
        assert r.startswith("REJECTED") and "pending" in r.lower(), reason
    # also rejected when the canonical token is smuggled into notes
    r2 = _validate_crosscutting_closure(
        "skipped", cell, "operator_declined: no operator", "", "", "")
    assert r2.startswith("REJECTED")


def test_crosscutting_closure_allows_artifact_and_system_na_basis():
    """A real probe artifact closes it; a SYSTEM na_basis evidences an N/A."""
    from core.coverage.validation import _validate_crosscutting_closure
    cell = _na_cell("jwt", "c1")
    aid = _make_artifact("http_request")
    assert _validate_crosscutting_closure("not_applicable", cell, "probed", "", aid, "") == ""
    assert _validate_crosscutting_closure(
        "not_applicable", cell, "", "", "", "no auth layer (confirmed stack fact)") == ""


def test_crosscutting_closure_noop_for_other_types():
    """Non-no-autocloser types are untouched by the cross-cutting gate — WS-A5/WS-A2 own
    their N/A; WS-A7 _validate_skip_reason owns their `skipped`."""
    from core.coverage.validation import _validate_crosscutting_closure
    for inj in ("sqli", "xss", "cors", "security_headers"):
        cell = _na_cell(inj, "c1")
        assert _validate_crosscutting_closure("not_applicable", cell, "anything", "", "", "") == ""
        # skipped on these types is NOT this gate's job (returns "" → handled by WS-A7)
        assert _validate_crosscutting_closure("skipped", cell, "", "out_of_scope", "", "") == ""


# --- WS-A7: `skipped` on other types needs a canonical reason (close ungated hole) ---

def test_validate_skip_reason_rejects_empty_and_prose_on_injection():
    """An injection-type `skipped` with no canonical reason (empty OR free-text) is rejected —
    this was completely ungated before WS-A7, the reroute target once cross-cutting locked."""
    from core.coverage.validation import _validate_skip_reason
    cell = _na_cell("sqli", "c1")
    r_empty = _validate_skip_reason("skipped", cell, "", "")
    assert r_empty.startswith("REJECTED") and "canonical" in r_empty.lower()
    r_prose = _validate_skip_reason("skipped", cell, "looks fine, moving on", "already covered")
    assert r_prose.startswith("REJECTED")


def test_validate_skip_reason_allows_canonical_on_injection():
    """A canonical operational reason (as `reason` or notes token) is an honest injection gap."""
    from core.coverage.validation import _validate_skip_reason
    cell = _na_cell("ssrf", "c1")
    assert _validate_skip_reason("skipped", cell, "", "needs_credentials") == ""
    assert _validate_skip_reason("skipped", cell, "out_of_scope: third-party host", "") == ""
    # WS-A2's system marker is canonical, so its reclassified skipped is never rejected here
    assert _validate_skip_reason("skipped", cell, "", "unverified_na") == ""


def test_validate_skip_reason_defers_no_autocloser_and_nonskip():
    """No-op for non-`skipped` statuses and for no-autocloser types (owned, more strictly,
    by _validate_crosscutting_closure — no double-reject)."""
    from core.coverage.validation import _validate_skip_reason
    assert _validate_skip_reason("not_applicable", _na_cell("sqli", "c1"), "", "") == ""
    assert _validate_skip_reason("tested_clean", _na_cell("sqli", "c1"), "", "") == ""
    assert _validate_skip_reason("skipped", _na_cell("jwt", "c1"), "", "") == ""


@pytest.mark.asyncio
async def test_update_cell_rejects_ungated_injection_skip(coverage_file):
    """Integration: an injection cell `skipped` with no canonical reason is rejected at
    write-time and stays pending (the ungated hole WS-A7 closes)."""
    from core.coverage import get_matrix, update_cell
    await core.coverage.add_endpoint(
        path="/search", method="GET",
        params=[{"name": "q", "type": "query", "value_hint": "string"}],
        discovered_by="test", auth_context="none")
    sqli = next(c for c in get_matrix()["matrix"] if c["injection_type"] == "sqli")
    res = await update_cell(sqli["id"], "skipped", notes="moving on")
    assert res.kind == "rejected"
    assert next(c for c in get_matrix()["matrix"] if c["id"] == sqli["id"])["status"] == "pending"
    # with a canonical reason it closes
    res2 = await update_cell(sqli["id"], "skipped", reason="out_of_scope")
    assert res2.applied
    assert next(c for c in get_matrix()["matrix"] if c["id"] == sqli["id"])["status"] == "skipped"


@pytest.mark.asyncio
async def test_update_cell_rejects_crosscutting_na_drain(coverage_file):
    """Integration: a cross-cutting cell (not covered by WS-A2) closed N/A with
    'already tested' is REJECTED at write-time and the cell stays pending."""
    from core.coverage import get_matrix, update_cell
    await core.coverage.add_endpoint(
        path="/pay", method="POST",
        params=[{"name": "amount", "type": "body_json", "value_hint": "integer"}],
        discovered_by="test", auth_context="none")
    jwt_cell = next(c for c in get_matrix()["matrix"] if c["injection_type"] == "jwt")
    res = await update_cell(jwt_cell["id"], "not_applicable", notes="already tested")
    assert res.kind == "rejected"
    got = next(c for c in get_matrix()["matrix"] if c["id"] == jwt_cell["id"])
    assert got["status"] == "pending"      # not closed


@pytest.mark.asyncio
async def test_bulk_update_crosscutting_closure_requires_evidence(coverage_file):
    """WS-A6/WS-A7: no-autocloser cross-cutting cells (rate_limit/jwt/race/bfla/method_tampering)
    cannot be closed not_applicable on agent prose (drain phrase OR per-cell-UNIQUE claim —
    paraphrase doesn't help) and cannot be closed `skipped` AT ALL (not even with a canonical
    reason — that was the operator_declined reroute). They close ONLY with a probe artifact
    (N/A) or tested_clean/vulnerable; the honest fallback is to leave them pending."""
    from core.coverage import get_matrix

    def _cell(cid):
        return next(c for c in get_matrix()["matrix"] if c["id"] == cid)

    for i in range(14):
        await core.coverage.add_endpoint(
            path=f"/e{i}", method="GET",
            params=[{"name": "q", "type": "query", "value_hint": "string"}],
            discovered_by="test", auth_context="none")
    cc = [c for c in get_matrix()["matrix"] if c["injection_type"] == "rate_limit"]
    assert len(cc) >= 12
    # (a) drain-phrase prose N/A → all rejected, all stay pending
    drain = [{"cell_id": c["id"], "status": "not_applicable", "notes": "already tested"} for c in cc]
    res = await core.coverage.bulk_update(drain)
    assert res["updated"] == 0 and res["rejected"] == len(cc)
    assert all(_cell(c["id"])["status"] == "pending" for c in cc)
    # (b) plausible, per-cell-UNIQUE applicability claim → STILL rejected (this is the WS-A5
    # bypass: unique substantive notes would have passed the fan-out gate; WS-A6 closes it)
    claim = [{"cell_id": c["id"], "status": "not_applicable",
              "notes": f"static GET {c['id']} serves immutable content so throttling isn't exercised"}
             for c in cc]
    res2 = await core.coverage.bulk_update(claim)
    assert res2["updated"] == 0 and res2["rejected"] == len(cc)
    # (c) WS-A7: a canonical skip reason is NO LONGER accepted on these types (the reroute) —
    # all rejected, all stay pending (zero-penalty honest state)
    skips = [{"cell_id": c["id"], "status": "skipped", "reason": "operator_declined"} for c in cc[:3]]
    res3 = await core.coverage.bulk_update(skips)
    assert res3["updated"] == 0 and res3["rejected"] == 3
    assert all(_cell(c["id"])["status"] == "pending" for c in cc[:3])
    # (d) an artifact-backed N/A IS accepted (a real probe is evidence)
    aid = _make_artifact("http_request")
    ev = [{"cell_id": cc[5]["id"], "status": "not_applicable", "notes": "probed", "artifact_id": aid}]
    res4 = await core.coverage.bulk_update(ev)
    assert res4["updated"] == 1 and res4["rejected"] == 0


@pytest.mark.asyncio
async def test_bulk_update_strips_agent_na_basis(coverage_file):
    """WS-A6: na_basis is a SYSTEM field — closure.Proposal drops an agent's, so an agent can't
    evidence a cross-cutting N/A with a free-text claim. Asserted end-to-end via the tool handler."""
    from core.coverage import get_matrix
    from mcp_server.report_tools import coverage as _cov_tool
    for i in range(3):
        await core.coverage.add_endpoint(
            path=f"/e{i}", method="GET",
            params=[{"name": "q", "type": "query", "value_hint": "string"}],
            discovered_by="test", auth_context="none")
    jwt = [c for c in get_matrix()["matrix"] if c["injection_type"] == "jwt"]
    # Agent tries to evidence a cross-cutting N/A with a forged free-text na_basis.
    updates = [{"cell_id": c["id"], "status": "not_applicable",
                "notes": "no tokens", "na_basis": "application enforces no session tokens"}
               for c in jwt]
    await _cov_tool._do_coverage_bulk({"updates": updates}, core.coverage)
    # na_basis was dropped → WS-A6 rejects the prose N/A → cells stay pending.
    assert all(c["status"] == "pending" for c in get_matrix()["matrix"]
               if c["injection_type"] == "jwt")
    assert all(not c.get("na_basis") for c in get_matrix()["matrix"]
               if c["injection_type"] == "jwt")


# ── closure policy (core.coverage.closure) ──────────────────────────────────────────────

def test_only_the_system_may_give_an_app_wide_basis():
    from core.coverage.closure import Proposal
    upd = {"status": "not_applicable", "na_basis": "fact"}
    assert Proposal.from_update(upd, "agent").na_basis == "" and Proposal("x", na_basis="fact").na_basis == ""
    assert Proposal.from_update(upd, "system").na_basis == "fact"


def test_decide_changes_nothing(coverage_file):
    from core.coverage.closure import Proposal, decide
    cell = {"id": "c", "injection_type": "sqli", "status": "pending"}
    before = dict(cell)
    proposal, outcome = decide(Proposal("not_applicable", "the parameter is a fixed server-side enum"), cell, [cell])
    assert outcome.applied and (proposal.status, proposal.reason) == ("skipped", "unverified_na")
    assert decide(Proposal("tested_clean"), cell, [cell])[1].kind == "rejected"
    assert cell == before


@pytest.mark.asyncio
async def test_finding_autolink_does_not_claim_a_lost_write(coverage_file, tmp_path, monkeypatch):
    from mcp_server.report_tools import findings
    _seed_findings(monkeypatch, tmp_path, "f-1")
    await core.coverage.add_endpoint(path="/s", method="GET",
                                     params=[{"name": "q", "type": "query", "value_hint": ""}])
    args = ("f-1", "SQL injection in q", "sqli", "http://t/s", _make_artifact("sqlmap"))
    save = core.coverage._save
    monkeypatch.setattr(core.coverage, "_save", lambda data: None)
    assert await findings._autolink_finding_to_cell(*args) is None
    monkeypatch.setattr(core.coverage, "_save", save)
    assert await findings._autolink_finding_to_cell(*args)

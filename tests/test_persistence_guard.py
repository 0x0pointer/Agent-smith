"""Read-back durability guards for the coverage + findings write paths.

Regression cover for the coverage-write-persistence post-mortem: a control-plane
worker's report() writes were silently dropped (sent to a stale run-store binding)
while bulk_update returned "N cell(s) updated" and add_finding returned normally.
The agent therefore looped re-testing the same cells for hours and lost a confirmed
critical finding. These guards turn a silent drop into a loud, self-identifying
failure so the agent escalates instead of re-doing lost work.
"""
import json

import pytest

import core.coverage
import core.findings
import core.store


# --------------------------------------------------------------------------
# coverage: read-back verify
# --------------------------------------------------------------------------

async def _one_cell() -> str:
    await core.coverage.add_endpoint(
        path="/pay", method="POST",
        params=[{"name": "amount", "type": "body_form", "value_hint": ""}],
    )
    return core.coverage._load()["matrix"][0]["id"]


@pytest.mark.asyncio
async def test_bulk_update_healthy_has_no_persistence_fault(coverage_file):
    cid = await _one_cell()
    res = await core.coverage.bulk_update([{"cell_id": cid, "status": "in_progress"}])
    assert res["updated"] == 1
    assert not res.get("persistence_fault")
    assert not any("PERSISTENCE FAULT" in w for w in res["warnings"])


@pytest.mark.asyncio
async def test_bulk_update_flags_fault_when_write_is_dropped(coverage_file, monkeypatch):
    cid = await _one_cell()
    # Simulate the live failure: the write is silently dropped (stale run-store
    # binding / cross-process revert) so the store never advances.
    monkeypatch.setattr(core.coverage, "_save", lambda data: None)
    res = await core.coverage.bulk_update([{"cell_id": cid, "status": "in_progress"}])
    assert res.get("persistence_fault") is True
    assert cid in res.get("unpersisted", [])
    assert res["updated"] == 0  # not reported as a successful update
    assert any("PERSISTENCE FAULT" in w for w in res["warnings"])


@pytest.mark.asyncio
async def test_update_cell_returns_fault_string_when_write_dropped(coverage_file, monkeypatch):
    cid = await _one_cell()
    monkeypatch.setattr(core.coverage, "_save", lambda data: None)
    res = await core.coverage.update_cell(cell_id=cid, status="in_progress")
    assert res.kind == "persistence_fault" and not res.applied
    assert "PERSISTENCE FAULT" in res.message


@pytest.mark.asyncio
async def test_verify_is_conservative_on_read_error(coverage_file, monkeypatch):
    # A transient read error must never raise a FALSE fault.
    def _boom():
        raise RuntimeError("db connection dropped")
    monkeypatch.setattr(core.coverage, "_load", _boom)
    assert core.coverage._verify_cells_persisted({"cell-x": "tested_clean"}) == []


@pytest.mark.asyncio
async def test_load_survives_db_snapshot_error(coverage_file, monkeypatch):
    # _load() must not propagate a DB-snapshot read error (it runs inside a
    # write path; a raise there would roll back the write). File has no matching
    # run_id row, forcing the DB branch.
    import core.db as _db
    monkeypatch.setattr(_db, "get_repository", lambda: object())
    def _boom(*a, **k):
        raise RuntimeError("SSL connection closed")
    monkeypatch.setattr(_db, "load_snapshot", _boom)
    # no file yet -> empty store, but crucially no exception
    data = core.coverage._load()
    assert isinstance(data, dict)
    assert "matrix" in data


# --------------------------------------------------------------------------
# report-tool surfacing: the model sees a loud error, not "N cells updated"
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_do_coverage_bulk_surfaces_persistence_fault(monkeypatch):
    from mcp_server.report_tools import coverage as cov_rt

    async def _noop(*a, **k):
        return None
    monkeypatch.setattr(cov_rt, "_emit_coverage_event", _noop)

    class FakeCov:
        async def bulk_update(self, updates):
            return {
                "updated": 0, "rejected": 0,
                "warnings": ["PERSISTENCE FAULT: 2 cell update(s) did NOT persist"],
                "persistence_fault": True, "unpersisted": ["cell-a", "cell-b"],
            }

    msg = await cov_rt._do_coverage_bulk({"updates": []}, FakeCov())
    assert "PERSISTENCE FAULT" in msg
    assert "intervene" in msg
    assert "cell(s) updated" not in msg.split("\n")[0]  # not framed as success


# --------------------------------------------------------------------------
# findings: a dropped finding write raises instead of returning success
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_add_finding_healthy_persists(findings_file):
    await core.findings.add_finding(
        title="T", severity="high", target="http://x",
        description="d", evidence="e",
    )
    data = json.loads(findings_file.read_text())
    assert len(data["findings"]) == 1


@pytest.mark.asyncio
async def test_add_finding_raises_when_write_dropped(findings_file, monkeypatch):
    # first finding lands normally (creates the file)
    await core.findings.add_finding(
        title="T1", severity="high", target="http://x",
        description="d", evidence="e",
    )
    # now the store silently drops writes — the next finding must NOT be reported saved
    monkeypatch.setattr(core.store, "save", lambda *a, **k: None)
    with pytest.raises(core.findings.FindingsPersistError):
        await core.findings.add_finding(
            title="T2", severity="high", target="http://x",
            description="d", evidence="e",
        )

"""What report(action='coverage') does with a closure's outcome."""
import asyncio

import pytest

import core.coverage as cov
from mcp_server.report_tools import coverage as report_cov


@pytest.fixture
def cells(monkeypatch, tmp_path):
    monkeypatch.setattr(cov, "COVERAGE_FILE", tmp_path / "coverage_matrix.json")
    events = []
    monkeypatch.setattr("mcp_server.scan_engine.smith_events.emit_coverage_transition", events.append)
    asyncio.run(cov.add_endpoint("/a", "GET", [{"name": "id", "type": "query"}], "spider"))
    return [c["id"] for c in cov.get_matrix()["matrix"] if c["injection_type"] == "sqli"], events


def _stored(cell_id):
    return next(c for c in cov.get_matrix()["matrix"] if c["id"] == cell_id)


def test_an_explicit_null_reason_is_an_empty_one(cells):
    (cell_id, *_), _ = cells
    asyncio.run(report_cov._do_coverage_tested(
        {"cell_id": cell_id, "status": "skipped", "reason": None, "notes": "needs_tooling: no oob"}, cov))
    assert (_stored(cell_id)["status"], _stored(cell_id)["skip_reason"]) == ("skipped", "needs_tooling")


@pytest.mark.parametrize("bulk", [False, True])
def test_the_event_carries_the_stored_status(cells, bulk):
    (cell_id, *_), events = cells
    upd = {"cell_id": cell_id, "status": "not_applicable",
           "notes": "the id parameter is cast to an integer before the query is built"}
    asyncio.run(report_cov._do_coverage_bulk({"updates": [upd, {"cell_id": "gone", "status": "skipped"}]}, cov)
                if bulk else report_cov._do_coverage_tested(upd, cov))
    assert [e["status"] for e in events] == [_stored(cell_id)["status"]] == ["skipped"]

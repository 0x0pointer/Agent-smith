"""
Tests for the per-run QA companion (control_plane/qa_companion.py): terminal detection, the poll
loop's exit conditions and the SMITH_WORKDIR guardrail. Starting and stopping it with its run is
covered in test_worker_lifecycle.py.
"""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from control_plane import qa_companion
import core.qa_agent as _qa


# ── _is_terminal / _session_status ────────────────────────────────────────────

@pytest.mark.parametrize("status,expected", [
    ("complete", True), ("stopped", True), ("failed", True),
    ("limit_reached", True), ("cancelled", True),
    ("running", False), ("intervention_required", False),
    ("starting", False), (None, False), ("", False),
])
def test_is_terminal(status, expected):
    assert qa_companion._is_terminal(status) is expected


def test_session_status_reads_run_status(tmp_path, monkeypatch):
    f = tmp_path / "session.json"
    f.write_text(json.dumps({"status": "running"}), encoding="utf-8")
    monkeypatch.setattr(qa_companion, "_session_status", qa_companion._session_status)
    monkeypatch.setattr("core.paths.SESSION_FILE", f)
    assert qa_companion._session_status() == "running"


def test_session_status_none_when_missing_or_corrupt(tmp_path, monkeypatch):
    missing = tmp_path / "nope.json"
    monkeypatch.setattr("core.paths.SESSION_FILE", missing)
    assert qa_companion._session_status() is None
    bad = tmp_path / "session.json"
    bad.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr("core.paths.SESSION_FILE", bad)
    assert qa_companion._session_status() is None


# ── main() guardrail ──────────────────────────────────────────────────────────

def test_main_refuses_without_workdir(monkeypatch):
    monkeypatch.delenv("SMITH_WORKDIR", raising=False)
    assert qa_companion.main([]) == 2


def test_main_runs_when_workdir_set(monkeypatch, tmp_path):
    monkeypatch.setenv("SMITH_WORKDIR", str(tmp_path))
    ran = {}

    async def _fake_run(interval_s):
        ran["interval"] = interval_s

    monkeypatch.setattr(qa_companion, "run", _fake_run)
    monkeypatch.setenv("SMITH_QA_INTERVAL_S", "7")
    assert qa_companion.main([]) == 0
    assert ran["interval"] == 7


# ── run() loop exit conditions ────────────────────────────────────────────────

def _patch_cycle(monkeypatch):
    cycle = AsyncMock()
    monkeypatch.setattr(_qa.qa_daemon, "_cycle", cycle)
    return cycle


def test_run_exits_immediately_on_terminal_without_cycling(monkeypatch):
    cycle = _patch_cycle(monkeypatch)
    monkeypatch.setattr(qa_companion, "_session_status", MagicMock(return_value="complete"))
    asyncio.run(qa_companion.run(interval_s=0))
    cycle.assert_not_called()


def test_run_cycles_while_running_then_exits_on_terminal(monkeypatch):
    cycle = _patch_cycle(monkeypatch)
    monkeypatch.setattr(
        qa_companion, "_session_status",
        MagicMock(side_effect=["running", "running", "complete"]),
    )
    asyncio.run(qa_companion.run(interval_s=0))
    assert cycle.await_count == 2


def test_run_exits_when_session_disappears_after_active(monkeypatch):
    _patch_cycle(monkeypatch)
    # running once, then gone for _MISSING_EXIT_THRESHOLD consecutive reads
    seq = ["running"] + [None] * qa_companion._MISSING_EXIT_THRESHOLD
    status = MagicMock(side_effect=seq)
    monkeypatch.setattr(qa_companion, "_session_status", status)
    asyncio.run(qa_companion.run(interval_s=0))
    assert status.call_count == len(seq)


def test_run_exits_after_startup_grace_if_never_active(monkeypatch):
    cycle = _patch_cycle(monkeypatch)
    monkeypatch.setattr(qa_companion, "_STARTUP_GRACE_S", -1)  # grace already elapsed
    monkeypatch.setattr(qa_companion, "_session_status", MagicMock(return_value=None))
    asyncio.run(qa_companion.run(interval_s=0))
    cycle.assert_not_called()


def test_run_survives_a_cycle_exception(monkeypatch):
    # A raising cycle must not kill the loop; the run still exits cleanly on terminal.
    cycle = AsyncMock(side_effect=RuntimeError("boom"))
    monkeypatch.setattr(_qa.qa_daemon, "_cycle", cycle)
    monkeypatch.setattr(
        qa_companion, "_session_status",
        MagicMock(side_effect=["running", "complete"]),
    )
    asyncio.run(qa_companion.run(interval_s=0))
    assert cycle.await_count == 1

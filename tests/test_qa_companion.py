"""
Tests for the per-run QA companion (control_plane/qa_companion.py) and its
orchestrator lifecycle (_start_run_qa_companion / _stop_run_qa_companion).

The companion restores the depth/stall/stuck HIRs (HINT/SKIP/DEEPER/ABORT_TARGET)
for control-plane runs by running the single-run QA code in a process rooted at
the run's SMITH_WORKDIR. These tests cover: terminal detection, the poll loop's
exit conditions, the SMITH_WORKDIR guardrail, and the orchestrator spawn/stop
(enabled, disabled, pid-file teardown, and the _stop_run_tooling wiring).
"""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from control_plane import qa_companion
import core.qa_agent as _qa
import control_plane.orchestrator as orchestrator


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


# ── orchestrator: _start_run_qa_companion ─────────────────────────────────────

def test_start_companion_enabled_writes_pidfile_and_tracks(tmp_path, monkeypatch):
    monkeypatch.delenv("SMITH_QA_COMPANION_DISABLED", raising=False)
    workdir = tmp_path / "runs" / "run-qa1"
    workdir.mkdir(parents=True)
    orchestrator._RUN_QA_PROCS.pop("run-qa1", None)
    with patch("subprocess.Popen", return_value=MagicMock(pid=777)) as popen:
        orchestrator._start_run_qa_companion("run-qa1", workdir, {"SMITH_WORKDIR": str(workdir)})
    # spawned the companion module
    args = list(popen.call_args.args[0])
    assert args[1:] == ["-m", "control_plane.qa_companion"]
    assert (workdir / "qa.pid").read_text(encoding="utf-8").strip() == "777"
    assert orchestrator._RUN_QA_PROCS["run-qa1"].pid == 777
    orchestrator._RUN_QA_PROCS.pop("run-qa1", None)


def test_start_companion_disabled_is_a_noop(tmp_path, monkeypatch):
    monkeypatch.setenv("SMITH_QA_COMPANION_DISABLED", "1")
    workdir = tmp_path / "runs" / "run-qa2"
    workdir.mkdir(parents=True)
    with patch("subprocess.Popen") as popen:
        orchestrator._start_run_qa_companion("run-qa2", workdir, {})
    popen.assert_not_called()
    assert not (workdir / "qa.pid").exists()
    assert "run-qa2" not in orchestrator._RUN_QA_PROCS


# ── orchestrator: _stop_run_qa_companion ──────────────────────────────────────

def test_stop_companion_via_pidfile(tmp_path, monkeypatch):
    monkeypatch.setattr(orchestrator._paths, "RUNTIME_ROOT", tmp_path)
    workdir = tmp_path / "runs" / "run-qa3"
    workdir.mkdir(parents=True)
    (workdir / "qa.pid").write_text("4242", encoding="utf-8")
    orchestrator._RUN_QA_PROCS.pop("run-qa3", None)
    with patch.object(orchestrator, "_terminate_pid", return_value=True) as term:
        orchestrator._stop_run_qa_companion("run-qa3")
    term.assert_called_once_with(4242)


def test_stop_companion_via_tracked_handle(monkeypatch):
    orchestrator._RUN_QA_PROCS["run-qa4"] = MagicMock(pid=555)
    with patch.object(orchestrator, "_terminate_pid", return_value=True) as term:
        orchestrator._stop_run_qa_companion("run-qa4")
    term.assert_called_once_with(555)
    assert "run-qa4" not in orchestrator._RUN_QA_PROCS


def test_stop_companion_noop_when_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(orchestrator._paths, "RUNTIME_ROOT", tmp_path)
    (tmp_path / "runs").mkdir(parents=True, exist_ok=True)
    with patch.object(orchestrator, "_terminate_pid", return_value=True) as term:
        orchestrator._stop_run_qa_companion("run-absent")
    term.assert_not_called()


# ── orchestrator wiring: _stop_run_tooling stops the companion ────────────────

def test_stop_run_tooling_stops_the_companion(monkeypatch):
    monkeypatch.setattr(orchestrator, "_stop_run_sse_server", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "subprocess",
                        MagicMock(run=MagicMock(return_value=MagicMock(returncode=0, stderr=""))))
    monkeypatch.setattr(orchestrator, "docker_executable", lambda: "docker")
    with patch.object(orchestrator, "_stop_run_qa_companion") as stop_qa:
        orchestrator._stop_run_tooling("run-wire")
    stop_qa.assert_called_once_with("run-wire")

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from control_plane import orchestrator
from core.api_server import app
from core import dashboard_auth


def _configure_db(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    return db_path


def _configure_authenticated_multi_run(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)


def test_create_run_inserts_row_and_starts_worker(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    with patch.object(orchestrator, "_worker_alive", return_value=True):
        listed = orchestrator.list_runs()
    assert created["run_id"].startswith("run-")
    assert listed[0]["run_id"] == created["run_id"]
    assert listed[0]["status"] == "running"


def test_concurrent_create_two_runs(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    with patch("subprocess.Popen", side_effect=[MagicMock(pid=1), MagicMock(pid=2)]):
        run_a = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
        run_b = orchestrator.create_run({"target": "https://b.example", "depth": "recon"})

    rows = orchestrator.list_runs()
    assert run_a["run_id"] != run_b["run_id"]
    assert {row["run_id"] for row in rows} == {run_a["run_id"], run_b["run_id"]}


def test_concurrent_source_runs_seed_their_own_source_instance(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    registry = tmp_path / "sources.yaml"
    registry.write_text(
        "sources:\n"
        "  team-kb:\n"
        "    url: http://127.0.0.1:8900\n"
        "  team-notes:\n"
        "    url: http://127.0.0.1:8901\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SOURCE_REGISTRY", str(registry))
    repo = orchestrator._db.get_repository()

    with patch("subprocess.Popen", side_effect=[MagicMock(pid=1), MagicMock(pid=2)]):
        run_a = orchestrator.create_run({"target": "https://a.example", "depth": "recon", "source": "team-kb"})
        run_b = orchestrator.create_run({"target": "https://b.example", "depth": "recon", "source": "team-notes"})

    assert repo.load_snapshot(run_a["run_id"], "session")["source_instance"] == {
        "name": "team-kb",
        "url": "http://127.0.0.1:8900",
    }
    assert repo.load_snapshot(run_b["run_id"], "session")["source_instance"] == {
        "name": "team-notes",
        "url": "http://127.0.0.1:8901",
    }


def test_create_run_validation_400(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    with pytest.raises(ValueError):
        orchestrator.create_run({"target": "", "depth": "bogus"})


def test_create_run_rejects_non_dict_without_side_effects(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    with patch("subprocess.Popen") as popen:
        with pytest.raises(ValueError, match="object"):
            orchestrator.create_run([])

    assert popen.call_count == 0
    assert orchestrator.list_runs() == []


def test_create_run_rejects_oversized_scope_without_side_effects(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    payload = {
        "target": "https://valid.example",
        "depth": "recon",
        "scope": ["a" * 600 for _ in range(130)],
    }
    with patch("subprocess.Popen") as popen:
        with pytest.raises(ValueError, match="scope"):
            orchestrator.create_run(payload)

    assert popen.call_count == 0
    assert orchestrator.list_runs() == []


def test_api_create_run_malformed_body_400_without_side_effects(monkeypatch, tmp_path):
    _configure_authenticated_multi_run(monkeypatch, tmp_path)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()

    with patch("subprocess.Popen") as popen:
        response = client.post(
            "/api/runs",
            content="[",
            headers={**{"Content-Type": "application/json"}, "Authorization": f"Bearer {operator_token}"},
        )

    assert response.status_code == 400
    assert popen.call_count == 0
    assert orchestrator.list_runs() == []


def test_docker_failure_marks_failed_and_cleans(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    # A launch failure is reported as a WorkerStartError with a fixed public reason.
    with patch("subprocess.Popen", side_effect=OSError("docker failed")):
        with pytest.raises(orchestrator.WorkerStartError) as err:
            orchestrator.create_run({"target": "https://broken.example", "depth": "recon"})
    assert "docker failed" not in err.value.public

    rows = orchestrator.list_runs()
    assert rows[0]["status"] == "failed"


def test_create_run_retries_generated_id_collision_before_side_effects(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    new_run_id = MagicMock(return_value="run-same")
    monkeypatch.setattr(orchestrator, "_new_run_id", new_run_id)

    with patch("subprocess.Popen", return_value=MagicMock(pid=1111)):
        original = orchestrator.create_run({"target": "https://original.example", "depth": "recon"})

    with patch("subprocess.Popen") as popen:
        with pytest.raises(orchestrator.RunIdCollisionError):
            orchestrator.create_run({"target": "https://collision.example", "depth": "danger"})

    rows = orchestrator.list_runs()
    assert original["run_id"] == "run-same"
    assert popen.call_count == 0
    assert len(rows) == 1
    assert rows[0]["run_id"] == "run-same"
    assert rows[0]["target"] == "https://original.example"
    assert rows[0]["depth"] == "recon"
    assert new_run_id.call_count > 2


def test_create_run_spawns_agent_driver_with_run_start_context(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator, "_new_run_id", lambda: "run-context")

    captured = {}

    def _capture_popen(args, **kwargs):
        captured["args"] = list(args)
        captured["kwargs"] = kwargs
        return MagicMock(pid=2222)

    with patch("subprocess.Popen", side_effect=_capture_popen):
        orchestrator.create_run({
            "target": "https://target.example",
            "depth": "thorough",
            "scope": ["https://target.example/app"],
            "out_of_scope": ["https://target.example/admin"],
        })

    env = captured["kwargs"]["env"]
    argv_text = "\n".join(str(part) for part in captured["args"])
    options_path = Path(env["SMITH_WORKDIR"]) / orchestrator._RUN_START_OPTIONS_FILENAME
    assert captured["args"][:3] != [orchestrator.sys.executable, "-m", "mcp_server"]
    assert env["SMITH_RUN_ID"] == "run-context"
    assert Path(env["SMITH_WORKDIR"]).parts[-2:] == ("runs", "run-context")
    assert env["SMITH_RUN_TARGET"] == "https://target.example"
    assert env["SMITH_RUN_DEPTH"] == "thorough"
    assert "https://target.example/app" in env["SMITH_RUN_SCOPE"]
    assert "https://target.example/admin" in env["SMITH_RUN_OUT_OF_SCOPE"]
    assert "session(action='start'" in argv_text
    assert str(options_path) in argv_text
    assert "https://target.example" not in argv_text
    assert json.loads(options_path.read_text(encoding="utf-8")) == {
        "target": "https://target.example",
        "depth": "thorough",
        "scope": ["https://target.example/app"],
        "out_of_scope": ["https://target.example/admin"],
    }


def test_run_mcp_env_marks_run_operator_attended(tmp_path):
    # The per-run MCP server env carries SMITH_OPERATOR_RESUME_ONLY so the gate + resume
    # handler (which run in THAT process) know the worker must not self-resume an HIR.
    env = orchestrator._run_mcp_env("run-x", tmp_path / "runs" / "run-x")
    assert env["SMITH_OPERATOR_RESUME_ONLY"] == "1"
    assert env["SMITH_RUN_ID"] == "run-x"


def test_raise_run_intervention_writes_hir_into_run_session(monkeypatch, tmp_path):
    from core import db, paths as core_paths
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(core_paths, "RUNTIME_ROOT", tmp_path)
    repo = db.get_repository()
    run_id = "run-raise"
    workdir = tmp_path / "runs" / run_id
    workdir.mkdir(parents=True)
    (workdir / "session.json").write_text(json.dumps({"id": run_id, "status": "running"}), encoding="utf-8")
    repo.upsert_run(run_id, {"run_id": run_id, "status": "running"}, str(workdir))
    repo.save_snapshot(run_id, "session", {"id": run_id, "status": "running"})

    assert orchestrator.run_record.raise_intervention(
        run_id, "HIR_STALLED_DEPTH", "stuck", ["GO_DEEPER — x", "ABORT — y"]) is True
    doc = json.loads((workdir / "session.json").read_text())
    assert doc["status"] == "intervention_required"
    assert doc["intervention"]["code"] == "HIR_STALLED_DEPTH"
    assert repo.get_run(run_id)["status"] == "intervention_required"          # row flipped too
    # A DIFFERENT HIR already waiting is never overwritten.
    assert orchestrator.run_record.raise_intervention(run_id, "HIR_OTHER", "x", ["A — a"]) is False
    assert json.loads((workdir / "session.json").read_text())["intervention"]["code"] == "HIR_STALLED_DEPTH"


def test_stop_run_cleans_only_targeted_resources(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    with (
        patch("control_plane.orchestrator._stop_worker", return_value=[] ) as stop_worker,
        patch("control_plane.orchestrator._stop_run_tooling", return_value=[] ) as stop_tools,
    ):
        stopped = orchestrator.stop_run(created["run_id"])

    assert stopped["status"] == "stopped"
    assert stop_worker.call_args.args == (created["run_id"], 4321)
    assert stop_tools.call_args.args == (created["run_id"],)


def test_delete_run_tears_down_and_removes_workdir_and_rows(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator._paths, "RUNTIME_ROOT", tmp_path)
    workdir = tmp_path / "runs" / "run-del123"
    workdir.mkdir(parents=True)
    (workdir / "findings.json").write_text("{}")

    from core import db as _db

    repo = _db.get_repository()
    repo.upsert_run("run-del123", {"target": "https://x.example", "status": "stopped"}, str(workdir))
    repo.save_snapshot("run-del123", "coverage", {"endpoints": [1, 2]})

    with (
        patch("control_plane.orchestrator._stop_worker", return_value=[]) as stop_worker,
        patch("control_plane.orchestrator._stop_run_tooling", return_value=[]) as stop_tools,
    ):
        result = orchestrator.delete_run("run-del123")

    assert result["ok"] is True
    assert stop_worker.call_args.args[0] == "run-del123"   # agent stopped
    assert stop_tools.call_args.args == ("run-del123",)    # tooling torn down
    assert not workdir.exists()                            # workdir deleted
    assert repo.get_run("run-del123") is None              # run row gone
    assert _db.load_snapshot("coverage", run_id="run-del123") is None  # snapshot gone


def test_resume_run_revives_a_stopped_run(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator._paths, "RUNTIME_ROOT", tmp_path)

    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    run_id = created["run_id"]

    with (
        patch("control_plane.orchestrator._stop_worker", return_value=[]),
        patch("control_plane.orchestrator._stop_run_tooling", return_value=[]),
    ):
        orchestrator.stop_run(run_id)

    from core import db as _db

    assert (_db.load_snapshot("session", run_id=run_id) or {}).get("status") == "stopped"

    with (
        patch("control_plane.orchestrator._worker_alive", return_value=False),
        patch("control_plane.orchestrator._spawn_worker", return_value=9999) as spawn,
    ):
        res = orchestrator.resume_run(run_id)

    assert res["resumed"] is True and res["pid"] == 9999
    spawn.assert_called_once()
    assert (_db.load_snapshot("session", run_id=run_id) or {}).get("status") == "running"


def test_pause_run_stops_the_run_but_leaves_it_resumable(monkeypatch, tmp_path):
    """Pause lands the run in the resumable 'stopped' state with the operator_pause
    reason (so it's distinguishable from a hard stop), and resume_run revives it."""
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator._paths, "RUNTIME_ROOT", tmp_path)

    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    run_id = created["run_id"]

    with (
        patch("control_plane.orchestrator._stop_worker", return_value=[]) as stop_worker,
        patch("control_plane.orchestrator._stop_run_tooling", return_value=[]) as stop_tools,
    ):
        paused = orchestrator.pause_run(run_id)

    # Reversible: 'stopped' is a resumable terminal, NOT 'complete'.
    assert paused["status"] == "stopped"
    # The agent and its tooling were actually torn down.
    stop_worker.assert_called_once()
    stop_tools.assert_called_once()

    from core import db as _db

    snap = _db.load_snapshot("session", run_id=run_id) or {}
    assert snap.get("status") == "stopped"
    assert snap.get("stop_reason") == "operator_pause"   # distinct from stop_run's operator_stop

    # Resume picks it straight back up.
    with (
        patch("control_plane.orchestrator._worker_alive", return_value=False),
        patch("control_plane.orchestrator._spawn_worker", return_value=9999) as spawn,
    ):
        res = orchestrator.resume_run(run_id)
    assert res["resumed"] is True and res["pid"] == 9999
    spawn.assert_called_once()
    assert (_db.load_snapshot("session", run_id=run_id) or {}).get("status") == "running"


def test_resume_run_clears_the_supervisor_recovery_cap(monkeypatch, tmp_path):
    """An operator resume grants a FRESH auto-recovery budget. A run whose
    supervisor restart counters hit the lifetime ceiling would otherwise be
    re-capped on the next tick (Resume spawns a worker, the supervisor instantly
    re-stops it with supervisor_recovery_cap), so it could never be picked up."""
    import control_plane.supervisor as supervisor
    from core import db as _db

    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator._paths, "RUNTIME_ROOT", tmp_path)

    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    run_id = created["run_id"]
    with (
        patch("control_plane.orchestrator._stop_worker", return_value=[]),
        patch("control_plane.orchestrator._stop_run_tooling", return_value=[]),
    ):
        orchestrator.stop_run(run_id)

    repo = _db.get_repository()
    # Simulate a run that exhausted its recovery budget before the operator paused it.
    repo.save_snapshot(run_id, supervisor._SUP_SNAPSHOT, {
        "restarts": 12, "total_restarts": 12,
        "last_action": "supervisor_recovery_cap", "last_restart_ts": 123.0,
        "last_progress_ts": 123.0,   # a non-reset key — must survive
    })

    with (
        patch("control_plane.orchestrator._worker_alive", return_value=False),
        patch("control_plane.orchestrator._spawn_worker", return_value=9999),
    ):
        res = orchestrator.resume_run(run_id)
    assert res["resumed"] is True

    st = repo.load_snapshot(run_id, supervisor._SUP_SNAPSHOT) or {}
    # Cap counters + markers cleared → fresh budget.
    for gone in ("restarts", "total_restarts", "last_action", "last_restart_ts"):
        assert gone not in st, f"{gone} should have been cleared on resume"
    # Progress baseline is left intact (not a recovery counter).
    assert st.get("last_progress_ts") == 123.0


def test_reset_recovery_state_is_a_noop_when_there_is_nothing_to_clear(monkeypatch, tmp_path):
    import control_plane.supervisor as supervisor
    from core import db as _db

    _configure_db(monkeypatch, tmp_path)
    repo = _db.get_repository()
    # No supervisor snapshot at all, and one with only non-recovery keys.
    assert supervisor.reset_recovery_state(repo, "run-absent") is False
    repo.save_snapshot("run-x", supervisor._SUP_SNAPSHOT, {"last_progress_ts": 1.0})
    assert supervisor.reset_recovery_state(repo, "run-x") is False
    assert (repo.load_snapshot("run-x", supervisor._SUP_SNAPSHOT) or {}).get("last_progress_ts") == 1.0


def test_start_control_plane_starts_services_and_returns_operator_token(monkeypatch):
    monkeypatch.setattr("control_plane.orchestrator._start_database", lambda: {"database": "healthy"})
    monkeypatch.setattr("control_plane.orchestrator._wait_for_database", lambda timeout_s=15.0: True)
    monkeypatch.setattr("control_plane.orchestrator._start_dashboard", lambda: 101)
    monkeypatch.setattr("control_plane.orchestrator._wait_for_dashboard", lambda timeout_s=5.0: True)
    monkeypatch.setattr("control_plane.orchestrator._wait_for_orchestrator", lambda timeout_s=5.0: True)
    monkeypatch.setattr("core.dashboard_auth.mint_operator_token", lambda: "operator-token")

    started = orchestrator.start_control_plane()

    assert started == {
        "status": "started",
        "database": "healthy",
        "dashboard": "running",
        "orchestrator": "running",
        "dashboard_url": "http://127.0.0.1:7777",
        "operator_token": "operator-token",
    }


def test_start_control_plane_reports_unhealthy_without_minting_when_database_not_ready(monkeypatch):
    monkeypatch.setattr("control_plane.orchestrator._start_database", lambda: {"database": "healthy"})
    monkeypatch.setattr("control_plane.orchestrator._wait_for_database", lambda timeout_s=15.0: False)
    mint = MagicMock(return_value="operator-token")
    monkeypatch.setattr("core.dashboard_auth.mint_operator_token", mint)

    started = orchestrator.start_control_plane()

    assert started["status"] == "unhealthy"
    assert started["database"] == "unavailable"
    assert "operator_token" not in started
    assert mint.call_count == 0


def test_control_plane_status_reflects_real_health(monkeypatch):
    monkeypatch.setattr("core.db.get_repository", lambda: object())
    monkeypatch.setattr("control_plane.orchestrator._read_pid_file", lambda path: 123)
    monkeypatch.setattr("control_plane.orchestrator._pid_alive", lambda pid: pid == 123)
    monkeypatch.setattr("control_plane.orchestrator._dashboard_healthy", lambda: True)
    monkeypatch.setattr("control_plane.orchestrator._orchestrator_healthy", lambda: True)

    status = orchestrator.control_plane_status()

    assert status == {
        "database": "healthy",
        "dashboard": "running",
        "orchestrator": "running",
        "api": "healthy",
    }


def test_control_plane_status_does_not_report_orchestrator_running_from_marker_pid(monkeypatch):
    monkeypatch.setattr("core.db.get_repository", lambda: object())
    monkeypatch.setattr("control_plane.orchestrator._read_pid_file", lambda path: 456)
    monkeypatch.setattr("control_plane.orchestrator._pid_alive", lambda pid: True)
    monkeypatch.setattr("control_plane.orchestrator._dashboard_healthy", lambda: False)
    monkeypatch.setattr("control_plane.orchestrator._orchestrator_healthy", lambda: False)

    status = orchestrator.control_plane_status()

    assert status["orchestrator"] == "stopped"
    assert status["api"] == "unavailable"


def test_pid_alive_probes_without_signalling():
    """Liveness must not go through os.kill(pid, 0): on Windows signal 0 is
    CTRL_C_EVENT, so the probe failed for a live dashboard (and could interrupt it)."""
    import os
    with patch("os.kill", side_effect=AssertionError("os.kill must not be used")):
        assert orchestrator._pid_alive(os.getpid()) is True
        assert orchestrator._pid_alive(2**22 + 12345) is False
        assert orchestrator._pid_alive(None) is False
        assert orchestrator._pid_alive(0) is False


def test_worker_alive_works_without_waitpid_nohang(monkeypatch):
    """Windows has no os.WNOHANG; the liveness check must not crash there."""
    import os
    monkeypatch.delattr(os, "WNOHANG", raising=False)
    assert orchestrator._worker_alive(os.getpid()) is True
    assert orchestrator._worker_alive(2**22 + 12345) is False
    assert orchestrator._worker_alive(None) is False


def test_pid_alive_treats_a_zombie_as_gone():
    import psutil
    proc = MagicMock()
    proc.status.return_value = psutil.STATUS_ZOMBIE
    with patch("psutil.Process", return_value=proc):
        assert orchestrator._pid_alive(4321) is False


def test_terminate_pid_uses_psutil_and_reports_missing_process():
    import psutil
    proc = MagicMock()
    with patch("psutil.Process", return_value=proc) as ctor:
        assert orchestrator._terminate_pid(4321) is True
    ctor.assert_called_once_with(4321)
    proc.terminate.assert_called_once_with()

    with patch("psutil.Process", side_effect=psutil.NoSuchProcess(4321)):
        assert orchestrator._terminate_pid(4321) is False
    assert orchestrator._terminate_pid(None) is False


def test_stop_worker_force_kills_a_worker_that_ignores_terminate(monkeypatch):
    """The escalation must not reference signal.SIGKILL, which Windows lacks."""
    import psutil
    proc = MagicMock()
    proc.status.return_value = psutil.STATUS_RUNNING
    monkeypatch.setattr(orchestrator.time, "sleep", lambda s: None)
    clock = iter([0.0, 10.0, 10.0, 10.0])
    monkeypatch.setattr(orchestrator.time, "time", lambda: next(clock, 10.0))
    with patch("psutil.Process", return_value=proc):
        errors = orchestrator._stop_worker("run-abc", 4321)

    assert errors == []
    proc.terminate.assert_called_once_with()
    proc.kill.assert_called_once_with()


def test_stop_worker_reports_a_kill_that_is_refused(monkeypatch):
    import psutil
    proc = MagicMock()
    proc.status.return_value = psutil.STATUS_RUNNING
    proc.kill.side_effect = psutil.AccessDenied(4321)
    monkeypatch.setattr(orchestrator.time, "sleep", lambda s: None)
    clock = iter([0.0, 10.0, 10.0, 10.0])
    monkeypatch.setattr(orchestrator.time, "time", lambda: next(clock, 10.0))
    with patch("psutil.Process", return_value=proc):
        errors = orchestrator._stop_worker("run-abc", 4321)

    assert len(errors) == 1 and errors[0].startswith("worker run-abc:")


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
def test_dashboard_is_spawned_detached_from_the_starting_terminal(monkeypatch, tmp_path, platform):
    monkeypatch.setattr(orchestrator.sys, "platform", platform)
    monkeypatch.setattr(orchestrator._paths, "DASHBOARD_PID_FILE", tmp_path / "dashboard.pid")
    captured = {}

    def _capture(args, **kwargs):
        captured.update(kwargs)
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        assert orchestrator._start_dashboard() == 4321

    assert captured["stdin"] is orchestrator.subprocess.DEVNULL
    if platform == "win32":
        assert "start_new_session" not in captured
        assert captured["creationflags"] & 0x00000200  # CREATE_NEW_PROCESS_GROUP
        assert captured["creationflags"] & 0x00000008  # DETACHED_PROCESS
    else:
        assert captured["start_new_session"] is True
        assert "creationflags" not in captured


def test_create_run_passes_limits_and_notes_to_the_agent(monkeypatch, tmp_path):
    """Limits are session(start) options; notes go in their own file the prompt points at."""
    _configure_db(monkeypatch, tmp_path)
    captured = {}

    def _capture(args, **kwargs):
        captured["args"] = [str(a) for a in args]
        captured["env"] = kwargs["env"]
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        orchestrator.create_run({
            "target": "https://a.example", "depth": "thorough",
            "notes": "  Test account: demo  ", "max_time_minutes": "240", "max_cost_usd": 12.5,
        })

    workdir = Path(captured["env"]["SMITH_WORKDIR"])
    options = json.loads((workdir / orchestrator._RUN_START_OPTIONS_FILENAME).read_text(encoding="utf-8"))
    assert options["max_time_minutes"] == 240 and options["max_cost_usd"] == 12.5
    assert "notes" not in options
    notes_file = workdir / orchestrator._RUN_NOTES_FILENAME
    assert notes_file.read_text(encoding="utf-8") == "Test account: demo\n"
    prompt = " ".join(captured["args"])
    assert str(notes_file) in prompt and "does not widen the scope" in prompt


def test_create_run_without_extras_keeps_the_plain_start(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    captured = {}

    def _capture(args, **kwargs):
        captured["args"] = [str(a) for a in args]
        captured["env"] = kwargs["env"]
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    workdir = Path(captured["env"]["SMITH_WORKDIR"])
    options = json.loads((workdir / orchestrator._RUN_START_OPTIONS_FILENAME).read_text(encoding="utf-8"))
    assert set(options) == {"target", "depth", "scope", "out_of_scope"}
    assert not (workdir / orchestrator._RUN_NOTES_FILENAME).exists()
    assert "operator left notes" not in " ".join(captured["args"])


@pytest.mark.parametrize("extra, message", [
    ({"notes": "x" * 4001}, "notes too long"),
    ({"max_time_minutes": 1}, "invalid limit"),
    ({"max_time_minutes": float("nan")}, "invalid limit"),
    ({"max_cost_usd": "abc"}, "invalid limit"),
    ({"max_cost_usd": True}, "invalid limit"),
    ({"max_cost_usd": 1e9}, "invalid limit"),
])
def test_create_run_rejects_bad_extras_before_any_side_effect(monkeypatch, tmp_path, extra, message):
    _configure_db(monkeypatch, tmp_path)

    with patch("subprocess.Popen") as popen, pytest.raises(ValueError) as err:
        orchestrator.create_run({"target": "https://a.example", "depth": "recon", **extra})

    assert orchestrator.public_validation_error(err.value) == message
    assert popen.call_count == 0
    assert orchestrator.list_runs() == []


def test_create_run_with_a_code_folder_starts_a_white_box_scan(monkeypatch, tmp_path):
    """The folder goes in a file the prompt points at, never on the agent's command line."""
    _configure_db(monkeypatch, tmp_path)
    code = tmp_path / "my app & code"
    code.mkdir()
    captured = {}

    def _capture(args, **kwargs):
        captured["args"] = [str(a) for a in args]
        captured["env"] = kwargs["env"]
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        orchestrator.create_run({"target": "https://a.example", "depth": "standard", "codebase": f'  "{code}"  '})

    workdir = Path(captured["env"]["SMITH_WORKDIR"])
    recorded = workdir / orchestrator._RUN_CODEBASE_FILENAME
    real = orchestrator.os.path.realpath(str(code))
    assert json.loads(recorded.read_text(encoding="utf-8")) == {"path": real}
    assert orchestrator.run_codebase(workdir) == real
    prompt = " ".join(captured["args"])
    assert str(recorded) in prompt and "set_codebase" in prompt and "/codebase" in prompt
    assert "my app & code" not in prompt
    # session(start) options stay exactly what session(start) understands.
    options = json.loads((workdir / orchestrator._RUN_START_OPTIONS_FILENAME).read_text(encoding="utf-8"))
    assert "codebase" not in options


def test_create_run_code_folder_only_no_target_starts_white_box(monkeypatch, tmp_path):
    """Target is OPTIONAL: a code folder with no live target starts a white-box scan,
    with the folder as the effective target."""
    _configure_db(monkeypatch, tmp_path)
    code = tmp_path / "app code"
    code.mkdir()
    real = orchestrator.os.path.realpath(str(code))
    captured = {}

    def _capture(args, **kwargs):
        captured["args"] = [str(a) for a in args]
        captured["env"] = kwargs["env"]
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        created = orchestrator.create_run({"depth": "standard", "codebase": str(code)})

    assert created["status"] == "running"
    workdir = Path(captured["env"]["SMITH_WORKDIR"])
    # The code folder became the effective target (env + start options) and is recorded.
    assert captured["env"]["SMITH_RUN_TARGET"] == real
    assert orchestrator.run_codebase(workdir) == real
    options = json.loads((workdir / orchestrator._RUN_START_OPTIONS_FILENAME).read_text(encoding="utf-8"))
    assert options["target"] == real
    prompt = " ".join(captured["args"])
    assert "set_codebase" in prompt and "/codebase" in prompt


def test_create_run_without_target_or_code_folder_is_rejected(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen") as popen, pytest.raises(ValueError) as err:
        orchestrator.create_run({"depth": "recon"})
    assert orchestrator.public_validation_error(err.value) == "target or code folder required"
    assert popen.call_count == 0
    assert orchestrator.list_runs() == []


def test_a_black_box_run_records_no_code_folder(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    captured = {}

    def _capture(args, **kwargs):
        captured["args"] = [str(a) for a in args]
        captured["env"] = kwargs["env"]
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    workdir = Path(captured["env"]["SMITH_WORKDIR"])
    assert orchestrator.run_codebase(workdir) == "" and orchestrator.run_codebase(None) == ""
    assert "white-box" not in " ".join(captured["args"])


def test_code_folder_must_be_an_existing_project_folder(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    a_file = tmp_path / "notes.txt"
    a_file.write_text("x", encoding="utf-8")
    drive_root = orchestrator.os.path.abspath(orchestrator.os.sep)
    cases = [
        (str(tmp_path / "missing"), "code folder not found"),
        (str(a_file), "code folder not found"),
        ("relative/folder", "code folder must be a full path"),
        (drive_root, "code folder cannot be a whole drive"),
        ("x" * 2000, "code folder not found"),
    ]
    for value, message in cases:
        with patch("subprocess.Popen") as popen, pytest.raises(ValueError) as err:
            orchestrator.create_run({"target": "https://a.example", "depth": "recon", "codebase": value})
        assert orchestrator.public_validation_error(err.value) == message, value
        assert popen.call_count == 0
    assert orchestrator.list_runs() == []
    assert orchestrator.validate_codebase("") == "" and orchestrator.validate_codebase(None) == ""


def test_any_folder_is_allowed_unless_code_roots_are_set(monkeypatch, tmp_path):
    """SMITH_CODE_ROOTS is opt-in: unset, the operator may pick any project folder."""
    inside, outside = tmp_path / "projects" / "shop", tmp_path / "elsewhere"
    inside.mkdir(parents=True)
    outside.mkdir()
    real = orchestrator.os.path.realpath

    monkeypatch.delenv("SMITH_CODE_ROOTS", raising=False)
    assert orchestrator.validate_codebase(str(inside)) == real(str(inside))
    assert orchestrator.validate_codebase(str(outside)) == real(str(outside))

    roots = orchestrator.os.pathsep.join([str(tmp_path / "projects"), str(tmp_path / "not-there")])
    monkeypatch.setenv("SMITH_CODE_ROOTS", roots)
    assert orchestrator.validate_codebase(str(inside)) == real(str(inside))
    assert orchestrator.validate_codebase(str(tmp_path / "projects")) == real(str(tmp_path / "projects"))
    with pytest.raises(ValueError) as err:
        orchestrator.validate_codebase(str(outside))
    assert orchestrator.public_validation_error(err.value) == "code folder is outside the allowed folders"
    # A sibling whose name merely starts with an allowed root is not inside it.
    sibling = tmp_path / "projects-private"
    sibling.mkdir()
    with pytest.raises(ValueError):
        orchestrator.validate_codebase(str(sibling))


class _FakeWorker:
    """A worker process handle: exits with ``code`` at once, or keeps running (None)."""

    def __init__(self, code=None, pid=4321):
        self.pid, self._code = pid, code

    def wait(self, timeout=None):
        if self._code is None:
            raise orchestrator.subprocess.TimeoutExpired("claude", timeout)
        return self._code

    def poll(self):
        return self._code


def test_worker_is_launched_by_its_full_path(monkeypatch, tmp_path):
    """On Windows the client is claude.CMD; a bare 'claude' is not found by subprocess."""
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator.shutil, "which", lambda name: f"C:/npm/{name}.CMD")
    captured = {}

    def _capture(args, **kwargs):
        captured["args"] = [str(a) for a in args]
        return _FakeWorker()

    with patch("subprocess.Popen", side_effect=_capture):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    assert captured["args"][0] == "C:/npm/claude.CMD"
    assert created["status"] == "running"


def test_a_client_that_cannot_be_launched_is_reported_plainly(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    with patch("subprocess.Popen", side_effect=FileNotFoundError(2, "No such file")), \
            pytest.raises(orchestrator.WorkerStartError) as err:
        orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    assert "could not be started" in err.value.public and "No such file" not in err.value.public
    assert [r["status"] for r in orchestrator.list_runs()] == ["failed"]


@pytest.mark.parametrize("log_line, expected", [
    ('Failed to authenticate. API Error: 401 {"message":"OAuth access token is invalid."}', "not signed in"),
    ("Credit balance is too low", "no credit left"),
    ("something else broke", "stopped right after starting"),
])
def test_a_worker_that_dies_at_once_fails_the_scan_with_the_reason(monkeypatch, tmp_path, log_line, expected):
    """A scan must not be reported as running when its agent never began."""
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator, "_stop_run_tooling", lambda run_id: [])    # no Docker in this test
    seen = {}

    def _spawn(args, **kwargs):
        seen["workdir"] = Path(kwargs["env"]["SMITH_WORKDIR"])
        kwargs["stdout"].write(log_line + "\n")
        kwargs["stdout"].flush()
        return _FakeWorker(code=1)

    with patch("subprocess.Popen", side_effect=_spawn), \
            pytest.raises(orchestrator.WorkerStartError) as err:
        orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    assert expected in err.value.public
    assert "401" not in err.value.public and "OAuth" not in err.value.public      # fixed text, not the log
    assert [r["status"] for r in orchestrator.list_runs()] == ["failed"]
    assert (seen["workdir"] / "logs" / "worker.log").exists()                     # kept as evidence


def test_stop_worker_also_stops_what_the_worker_started(monkeypatch):
    """On Windows the worker pid is the client's .cmd shim; the agent is its child."""
    import psutil

    procs = {}

    def _process(pid):
        proc = procs.setdefault(pid, MagicMock(pid=pid))
        proc.status.return_value = psutil.STATUS_RUNNING if not proc.terminate.called else psutil.STATUS_ZOMBIE
        if pid == 100:
            proc.children.return_value = [MagicMock(pid=101), MagicMock(pid=102)]
        return proc

    monkeypatch.setattr(orchestrator.time, "sleep", lambda s: None)
    with patch("psutil.Process", side_effect=_process):
        errors = orchestrator._stop_worker("run-abc", 100)

    assert errors == []
    assert all(procs[pid].terminate.called for pid in (100, 101, 102))


def test_stop_control_plane_terminates_services(monkeypatch):
    monkeypatch.setattr("control_plane.orchestrator._read_pid_file", lambda path: 123)
    with (
        patch("control_plane.orchestrator._terminate_pid") as terminate,
        patch("control_plane.orchestrator._stop_database") as stop_db,
        patch("pathlib.Path.unlink") as unlink,
    ):
        stopped = orchestrator.stop_control_plane()

    assert stopped == {"status": "stopped"}
    assert terminate.call_args_list[0].args == (123,)
    assert stop_db.call_count == 1
    assert unlink.call_count == 1


def test_list_runs_exposes_timestamps_for_dashboard_sorting(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)

    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    row = orchestrator.list_runs()[0]
    assert row["created_at"]
    assert row["updated_at"] >= row["created_at"]


def test_worker_gets_a_private_tool_server_carrying_the_run_identity(monkeypatch, tmp_path):
    """Run identity is process-wide, so each worker must NOT share the installed
    MCP server: it gets its own stdio server started with the run's environment."""
    _configure_db(monkeypatch, tmp_path)
    captured = {}

    def _capture(args, **kwargs):
        captured["args"] = list(args)
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})

    args = captured["args"]
    assert "--strict-mcp-config" in args
    config_path = Path(args[args.index("--mcp-config") + 1])
    # Flags must precede the prompt.
    assert args.index("--mcp-config") < args.index("-p")

    server = json.loads(config_path.read_text())["mcpServers"]["pentest-agent"]
    assert server["args"] == ["-m", "mcp_server", "--transport", "stdio"]
    assert server["env"]["SMITH_RUN_ID"] == created["run_id"]
    assert Path(server["env"]["SMITH_WORKDIR"]) == config_path.parent
    assert server["env"]["SMITH_DATABASE_URL"].startswith("sqlite:///")
    # Holds the database URL: owner-only. (POSIX mode bits; Windows has no
    # group/other bits to check — the file inherits the profile's ACL.)
    if orchestrator.sys.platform != "win32":
        assert (config_path.stat().st_mode & 0o077) == 0


def test_two_runs_get_different_tool_server_configs(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    seen = []

    def _capture(args, **kwargs):
        seen.append(list(args))
        return MagicMock(pid=len(seen))

    with patch("subprocess.Popen", side_effect=_capture):
        orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
        orchestrator.create_run({"target": "https://b.example", "depth": "recon"})

    configs = [json.loads(Path(a[a.index("--mcp-config") + 1]).read_text()) for a in seen]
    ids = [c["mcpServers"]["pentest-agent"]["env"]["SMITH_RUN_ID"] for c in configs]
    dirs = [c["mcpServers"]["pentest-agent"]["env"]["SMITH_WORKDIR"] for c in configs]
    assert len(set(ids)) == 2 and len(set(dirs)) == 2


def test_every_client_gets_a_private_per_run_tool_server(monkeypatch, tmp_path):
    # Each client reaches its OWN pentest-agent server — claude/codex via stdio,
    # opencode via a per-run SSE server (claude via --mcp-config, opencode/codex via
    # an env override). (Previously non-claude fell back to the shared :7778 server.)
    monkeypatch.setattr(orchestrator, "_start_run_sse_server", lambda *a, **k: 9191)
    run_dir = tmp_path / "runs" / "run-x"
    run_dir.mkdir(parents=True)

    oc_env, oc_args = orchestrator._run_agent_mcp("opencode", "run-x", run_dir)
    assert oc_args == [] and "OPENCODE_CONFIG" in oc_env

    cx_env, cx_args = orchestrator._run_agent_mcp("codex", "run-x", run_dir)
    assert cx_args == [] and "CODEX_HOME" in cx_env

    cl_env, cl_args = orchestrator._run_agent_mcp("claude", "run-x", run_dir)
    assert cl_env == {} and "--mcp-config" in cl_args and "--strict-mcp-config" in cl_args


def test_run_whose_agent_stopped_is_idle_and_can_be_resumed(monkeypatch, tmp_path):
    """Nothing respawns a stopped worker: the run shows as idle until the operator
    resumes it, and resuming never starts a second agent next to a live one."""
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    run_id = created["run_id"]

    with patch.object(orchestrator, "_worker_alive", return_value=False):
        assert orchestrator.list_runs()[0]["status"] == "idle"
        assert orchestrator.run_agent_state(run_id)["idle"] is True

        spawned = {}

        def _capture(args, **kwargs):
            spawned["args"] = list(args)
            return MagicMock(pid=5555)

        with patch("subprocess.Popen", side_effect=_capture):
            result = orchestrator.resume_run(run_id)

    assert result == {"run_id": run_id, "resumed": True, "pid": 5555}
    prompt = spawned["args"][spawned["args"].index("-p") + 1]
    assert "session(action='recovery')" in prompt
    assert "--strict-mcp-config" in spawned["args"]          # same private tool server
    # The new worker is what stop/idle now track.
    assert orchestrator._worker_pid(orchestrator._db.get_repository(), run_id) == 5555

    with patch.object(orchestrator, "_worker_alive", return_value=True), patch("subprocess.Popen") as popen:
        assert orchestrator.resume_run(run_id)["resumed"] is False
    popen.assert_not_called()


def test_resume_run_updates_session_worker_pid(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    run_id = created["run_id"]
    repo = orchestrator._db.get_repository()
    row = repo.get_run(run_id)
    workdir = Path(row["workdir"])
    session_doc = repo.load_snapshot(run_id, "session") or {}
    session_doc["kept"] = {"from": "snapshot"}
    repo.save_snapshot(run_id, "session", session_doc)
    session_path = workdir / "session.json"
    session_path.write_text(json.dumps({"id": run_id, "status": "running"}), encoding="utf-8")
    session_file = json.loads(session_path.read_text(encoding="utf-8"))
    session_file["kept"] = {"from": "file"}
    session_path.write_text(json.dumps(session_file), encoding="utf-8")

    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_spawn_worker", return_value=5555):
        result = orchestrator.resume_run(run_id)

    assert result == {"run_id": run_id, "resumed": True, "pid": 5555}
    saved = repo.load_snapshot(run_id, "session") or {}
    assert saved["worker_pid"] == 5555
    assert saved["kept"] == {"from": "file"}      # the worker's file is the truth; the snapshot follows
    written = json.loads(session_path.read_text(encoding="utf-8"))
    assert written["worker_pid"] == 5555
    assert written["kept"] == {"from": "file"}
    assert orchestrator._worker_pid(repo, run_id) == 5555


def test_worker_pid_survives_the_tool_server_rewriting_the_session(monkeypatch, tmp_path):
    """The run's tool server persists its own session document, which has no
    worker pid. Stop and idle detection must keep working after that."""
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    repo = orchestrator._db.get_repository()
    repo.save_snapshot(created["run_id"], "session", {"status": "running", "target": "https://a.example"})

    assert orchestrator._worker_pid(repo, created["run_id"]) == 4321
    with patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "_stop_run_tooling", return_value=[]):
        orchestrator.stop_run(created["run_id"])
    stop.assert_called_once_with(created["run_id"], 4321)


def test_failed_run_cannot_be_resumed(monkeypatch, tmp_path):
    # A stopped run can be picked back up (see test_resume_run_revives_*),
    # but a genuinely failed run stays dead — resume must not respawn it.
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    run_id = created["run_id"]

    from core import db as _db

    repo = _db.get_repository()
    row = repo.get_run(run_id) or {}
    doc = _db.load_snapshot("session", run_id=run_id) or {}
    doc["status"] = "failed"
    repo.upsert_run(run_id, doc, str(row.get("workdir") or ""))
    repo.save_snapshot(run_id, "session", doc)

    with patch.object(orchestrator, "_worker_alive", return_value=False), patch("subprocess.Popen") as popen:
        assert orchestrator.resume_run(run_id)["resumed"] is False
    popen.assert_not_called()


def test_source_is_validated_against_the_registry_and_passed_to_the_run(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    registry = tmp_path / "sources.yaml"
    registry.write_text("sources:\n  team-kb:\n    url: http://127.0.0.1:8900\n")
    monkeypatch.setenv("SOURCE_REGISTRY", str(registry))
    captured = {}
    repo = orchestrator._db.get_repository()

    def _capture(args, **kwargs):
        captured["workdir"] = Path(kwargs["env"]["SMITH_WORKDIR"])
        return MagicMock(pid=4321)

    with patch("subprocess.Popen", side_effect=_capture):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon", "source": "team-kb"})
    seeded = repo.load_snapshot(created["run_id"], "session")
    assert seeded["source_instance"] == {"name": "team-kb", "url": "http://127.0.0.1:8900"}
    options = json.loads((captured["workdir"] / "control_plane_start.json").read_text())
    assert options["source"] == "team-kb"

    # No source chosen: the key is simply absent.
    with patch("subprocess.Popen", side_effect=_capture):
        created = orchestrator.create_run({"target": "https://b.example", "depth": "recon"})
    seeded = repo.load_snapshot(created["run_id"], "session")
    assert seeded["source_instance"] is None
    assert "source" not in json.loads((captured["workdir"] / "control_plane_start.json").read_text())

    # A typo fails the request instead of silently starting without the Source.
    before = len(orchestrator.list_runs())
    with patch("subprocess.Popen") as popen, pytest.raises(ValueError, match="unknown source"):
        orchestrator.create_run({"target": "https://c.example", "depth": "recon", "source": "nope"})
    popen.assert_not_called()
    assert len(orchestrator.list_runs()) == before


def test_run_workdir_is_always_inside_the_runs_root(monkeypatch, tmp_path):
    """A run id reaches the orchestrator from URLs; it must never become a path
    outside <runtime>/runs, whatever it contains or whatever was recorded."""
    _configure_db(monkeypatch, tmp_path)
    root = Path(orchestrator.os.path.realpath(Path(orchestrator._paths.RUNTIME_ROOT) / "runs"))

    for hostile in ("../../etc", "..", "run-1/../../x", "/abs/path", "a\x00b", ""):
        path = orchestrator.run_record.contained_workdir(hostile)
        assert path.parent == root, hostile

    # A recorded directory outside the root is ignored in favour of the derived one.
    assert orchestrator.run_record.contained_workdir("run-abc", "/etc").parent == root
    inside = root / "run-abc"
    assert orchestrator.run_record.contained_workdir("run-abc", str(inside)) == inside


def test_resume_uses_the_stored_run_and_rejects_unknown_ids(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen") as popen:
        for hostile in ("../../etc/passwd", "run-does-not-exist"):
            with pytest.raises(KeyError):
                orchestrator.resume_run(hostile)
    popen.assert_not_called()


def test_validation_failures_map_to_fixed_public_messages():
    public = orchestrator.public_validation_error
    assert public(ValueError("target required")) == "target required"
    assert public(ValueError("unknown source '<script>alert(1)</script>'")) == "unknown source"
    assert public(ValueError("scope exceeds 128 entries")) == "too many scope entries"
    assert public(ValueError("/secret/path/leaked in a traceback")) == "invalid request"


def test_stop_keeps_the_recorded_workdir(monkeypatch, tmp_path):
    """The tool server rewrites the session snapshot without a workdir; stopping
    must not blank the run's recorded directory."""
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "recon"})
    repo = orchestrator._db.get_repository()
    before = repo.get_run(created["run_id"])["workdir"]
    repo.save_snapshot(created["run_id"], "session", {"status": "running", "target": "https://a.example"})

    with patch.object(orchestrator, "_stop_worker", return_value=[]), \
         patch.object(orchestrator, "_stop_run_tooling", return_value=[]):
        orchestrator.stop_run(created["run_id"])

    assert before and repo.get_run(created["run_id"])["workdir"] == before


# ── Per-scan agent (client + model) picker ───────────────────────────────────

def test_validate_agent_accepts_known_defaults_and_rejects_unknown():
    assert orchestrator._validate_agent({"client": "opencode", "model": "p/m"}) == ("opencode", "p/m")
    assert orchestrator._validate_agent({"client": "", "model": ""}) == ("", "")
    assert orchestrator._validate_agent({}) == ("", "")
    assert orchestrator._validate_agent("nope") == ("", "")
    with pytest.raises(ValueError, match="invalid client"):
        orchestrator._validate_agent({"client": "bogus"})
    with pytest.raises(ValueError, match="model too long"):
        orchestrator._validate_agent({"model": "x" * 500})


def test_validate_operator_gated():
    assert orchestrator._validate_operator_gated({"operator_gated": True}) is True
    assert orchestrator._validate_operator_gated({"operator_gated": False}) is False
    assert orchestrator._validate_operator_gated({}) is False
    assert orchestrator._validate_operator_gated("nope") is False


def test_create_run_stores_operator_gated(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4322)):
        gated = orchestrator.create_run({
            "target": "https://g.example", "depth": "recon", "operator_gated": True,
        })
        plain = orchestrator.create_run({
            "target": "https://p.example", "depth": "recon",
        })
    repo = orchestrator._db.get_repository()
    assert repo.load_snapshot(gated["run_id"], "session")["operator_gated"] is True
    assert repo.load_snapshot(plain["run_id"], "session")["operator_gated"] is False


def test_create_run_stores_and_surfaces_client_and_model(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({
            "target": "https://a.example", "depth": "recon",
            "client": "opencode", "model": "agent-smith-vllm/agent-smith",
        })
    with patch.object(orchestrator, "_worker_alive", return_value=True):
        row = orchestrator.list_runs()[0]
    assert row["client"] == "opencode"
    assert row["model"] == "agent-smith-vllm/agent-smith"
    doc = orchestrator._db.get_repository().load_snapshot(created["run_id"], "session")
    assert doc["client"] == "opencode" and doc["model"] == "agent-smith-vllm/agent-smith"


def _capture_spawn(monkeypatch, tmp_path, payload, run_id="run-agent"):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setattr(orchestrator, "_new_run_id", lambda: run_id)
    captured: dict = {}

    def _popen(args, **kwargs):
        captured["args"] = [str(a) for a in args]
        captured["env"] = kwargs.get("env", {})
        return MagicMock(pid=2222)

    with patch("subprocess.Popen", side_effect=_popen):
        orchestrator.create_run(payload)
    return captured


def test_opencode_run_is_isolated_with_per_run_sse_config(monkeypatch, tmp_path):
    # opencode points at a per-run SSE server, NOT stdio (it deadlocks on a stdio pipe
    # when a tool response is large). The server is stubbed so no real process starts.
    monkeypatch.setattr(orchestrator, "_start_run_sse_server", lambda *a, **k: 9191)
    cap = _capture_spawn(monkeypatch, tmp_path, {
        "target": "https://t.example", "depth": "recon",
        "client": "opencode", "model": "prov/mdl",
    })
    assert cap["args"][1] == "run"
    assert "--model" in cap["args"] and "prov/mdl" in cap["args"]
    server = json.loads(Path(cap["env"]["OPENCODE_CONFIG"]).read_text(encoding="utf-8"))["mcp"]["pentest-agent"]
    assert server["type"] == "remote"
    assert server["url"] == "http://127.0.0.1:9191/sse"
    assert "--mcp-config" not in cap["args"]  # claude's flag is not used for opencode


def test_claude_run_uses_strict_mcp_config_flags(monkeypatch, tmp_path):
    cap = _capture_spawn(monkeypatch, tmp_path, {
        "target": "https://t.example", "depth": "recon",
        "client": "claude", "model": "claude-opus-5-5",
    })
    assert "--mcp-config" in cap["args"] and "--strict-mcp-config" in cap["args"]
    assert "--model" in cap["args"] and "claude-opus-5-5" in cap["args"]
    assert "OPENCODE_CONFIG" not in cap["env"]
    assert cap["args"].index("--mcp-config") < cap["args"].index("-p")  # flags before the prompt


def test_codex_run_sets_codex_home(monkeypatch, tmp_path):
    cap = _capture_spawn(monkeypatch, tmp_path, {
        "target": "https://t.example", "depth": "recon",
        "client": "codex", "model": "gpt-6-sol",
    })
    assert "exec" in cap["args"] and "-m" in cap["args"] and "gpt-6-sol" in cap["args"]
    home = cap["env"]["CODEX_HOME"]
    toml = Path(home, "config.toml")
    assert toml.exists() and "mcp_servers.pentest-agent" in toml.read_text(encoding="utf-8")


def test_build_spawn_args_model_override_per_client():
    from core.api_server.smith.spawn import _build_spawn_args
    claude = _build_spawn_args("claude", "claude", None, "GO", model="claude-opus-5-5")
    assert "--model" in claude and "claude-opus-5-5" in claude and claude[-2:] == ["-p", "GO"]
    oc = _build_spawn_args("opencode", "opencode", None, "GO", model="prov/mdl")
    assert oc[:2] == ["opencode", "run"] and "--model" in oc and "prov/mdl" in oc
    codex = _build_spawn_args("codex", "codex", None, "GO", model="gpt-6-sol")
    assert codex[:2] == ["codex", "exec"] and "-m" in codex and "gpt-6-sol" in codex and codex[-1] == "GO"


def test_opencode_models_grouped_local_remote(monkeypatch, tmp_path):
    from control_plane import agents
    cfg = tmp_path / "opencode.json"
    cfg.write_text(json.dumps({"provider": {
        "spark": {"options": {"baseURL": "http://100.73.4.119:8000/v1"}, "models": {"m1": {"name": "M1"}}},
        "cloud": {"options": {"baseURL": "https://api.vendor.com/v1"}, "models": {"big": {}}},
    }}), encoding="utf-8")
    monkeypatch.setenv("OPENCODE_CONFIG", str(cfg))
    models = agents._opencode_models()
    by_id = {m["id"]: m for m in models}
    assert by_id["spark/m1"]["group"] == "local"
    assert by_id["cloud/big"]["group"] == "remote"
    assert models[0]["group"] == "local"  # local models sort first


def test_recent_models_by_client_from_history(monkeypatch):
    from control_plane import agents
    monkeypatch.setattr(agents, "_list_runs", lambda: [
        {"payload_json": json.dumps({"client": "opencode", "model": "spark/m1"}), "updated_at": "2026-12-08T03:00:00"},
        {"payload_json": json.dumps({"client": "opencode", "model": "cloud/big"}), "updated_at": "2026-12-07T03:00:00"},
        {"payload_json": json.dumps({"client": "opencode", "model": "spark/m1"}), "updated_at": "2026-12-06T03:00:00"},  # dup, older
        {"payload_json": json.dumps({"client": "claude", "model": "claude-opus-5-5"}), "updated_at": "2026-12-05T03:00:00"},
        {"payload_json": "{bad json", "updated_at": "2026-12-04T03:00:00"},           # unreadable → skipped
        {"payload_json": json.dumps(42), "updated_at": "2026-12-04T02:00:00"},        # valid JSON but not an object → skipped
        {"payload_json": json.dumps({"client": "opencode"}), "updated_at": "2026-12-03T03:00:00"},  # no model → skipped
    ])
    recent = agents._recent_models_by_client()
    assert recent["opencode"] == ["spark/m1", "cloud/big"]   # newest first, de-duped
    assert recent["claude"] == ["claude-opus-5-5"]
    assert recent["codex"] == []


def test_recent_models_fail_soft_without_db(monkeypatch):
    from control_plane import agents
    monkeypatch.setattr(agents, "_list_runs", lambda: [])
    assert agents._recent_models_by_client() == {"opencode": [], "claude": [], "codex": []}


def test_opencode_all_models_merges_catalog(monkeypatch, tmp_path):
    from control_plane import agents
    cfg = tmp_path / "opencode.json"
    cfg.write_text(json.dumps({"provider": {
        "spark": {"options": {"baseURL": "http://100.73.4.119:8000/v1"}, "models": {"m1": {"name": "M1"}}},
    }}), encoding="utf-8")
    monkeypatch.setenv("OPENCODE_CONFIG", str(cfg))
    # catalog: a dup of the configured model, a remote cloud model, and another
    # model from the SAME local provider (should inherit local).
    monkeypatch.setattr(agents, "_opencode_catalog_ids",
                        lambda: ["spark/m1", "anthropic/claude-haiku-5-5", "spark/m2"])
    by_id = {m["id"]: m for m in agents._opencode_all_models()}
    assert by_id["spark/m1"]["group"] == "local"              # configured, kept once
    assert by_id["spark/m2"]["group"] == "local"              # same local provider → local
    assert by_id["anthropic/claude-haiku-5-5"]["group"] == "remote"   # cloud catalog → remote
    assert sum(1 for m in agents._opencode_all_models() if m["id"] == "spark/m1") == 1  # de-duped


def test_opencode_catalog_ids_fail_soft_without_binary(monkeypatch):
    from control_plane import agents
    agents._catalog_cache.update(ts=0.0, ids=[])   # bypass any cached value
    monkeypatch.setattr(agents.shutil, "which", lambda _b: None)
    assert agents._opencode_catalog_ids() == []


def test_opencode_catalog_ids_parses_filters_and_caches(monkeypatch):
    from control_plane import agents
    agents._catalog_cache.update(ts=0.0, ids=[])
    monkeypatch.setattr(agents.shutil, "which", lambda _b: "/usr/bin/opencode")

    class _Proc:  # stand-in for subprocess.CompletedProcess
        returncode = 0
        stdout = "anthropic/claude-haiku-5-5\nspark/m1\n\nhas space/x\nbad/\n/leading\na/b/c\n"

    monkeypatch.setattr(agents.subprocess, "run", lambda *a, **k: _Proc())
    ids = agents._opencode_catalog_ids()
    assert ids == ["anthropic/claude-haiku-5-5", "spark/m1"]   # blanks/spaces/multi-slash/edges filtered
    # second call is served from cache — subprocess must NOT run again
    monkeypatch.setattr(agents.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("cache miss")))
    assert agents._opencode_catalog_ids() == ids
    agents._catalog_cache.update(ts=0.0, ids=[])               # don't leak the fake cache


def test_opencode_catalog_ids_nonzero_and_error_are_empty(monkeypatch):
    from control_plane import agents
    agents._catalog_cache.update(ts=0.0, ids=[])
    monkeypatch.setattr(agents.shutil, "which", lambda _b: "/usr/bin/opencode")

    class _Fail:
        returncode = 1
        stdout = "x/y"
    monkeypatch.setattr(agents.subprocess, "run", lambda *a, **k: _Fail())
    assert agents._opencode_catalog_ids() == []                # non-zero exit → empty

    def _boom(*a, **k):
        raise OSError("cannot exec")
    monkeypatch.setattr(agents.subprocess, "run", _boom)
    assert agents._opencode_catalog_ids() == []                # spawn error → empty


def test_list_runs_reads_db_and_fails_soft(monkeypatch):
    from control_plane import agents
    import core.db as _db
    monkeypatch.setattr(_db, "list_runs", lambda: [{"run_id": "r1"}])
    assert agents._list_runs() == [{"run_id": "r1"}]
    def _boom():
        raise RuntimeError("db unavailable")
    monkeypatch.setattr(_db, "list_runs", _boom)
    assert agents._list_runs() == []                           # DB error → [] (never raises)


def test_list_agents_prepends_recent_group_and_dedupes(monkeypatch, tmp_path):
    from control_plane import agents
    cfg = tmp_path / "opencode.json"
    cfg.write_text(json.dumps({"provider": {
        "spark": {"options": {"baseURL": "http://100.73.4.119:8000/v1"}, "models": {"m1": {"name": "M1"}}},
        "cloud": {"options": {"baseURL": "https://api.vendor.com/v1"}, "models": {"big": {}}},
    }}), encoding="utf-8")
    monkeypatch.setenv("OPENCODE_CONFIG", str(cfg))
    # one recent opencode pick that is ALSO a configured (local) model
    monkeypatch.setattr(agents, "_list_runs", lambda: [
        {"payload_json": json.dumps({"client": "opencode", "model": "spark/m1"}), "updated_at": "2026-12-08T03:00:00"},
    ])
    oc = next(c for c in agents.list_agents()["clients"] if c["id"] == "opencode")
    ids = [m["id"] for m in oc["models"]]
    assert oc["models"][0] == {"id": "spark/m1", "label": "M1", "group": "recent"}  # recent, first, named
    assert ids.count("spark/m1") == 1                                              # de-duped out of Local
    assert {"id": "cloud/big", "label": "big", "group": "remote"} in oc["models"]  # others untouched


def test_claude_catalog_models_from_cache(monkeypatch, tmp_path):
    from control_plane import agents
    cat = tmp_path / "model-catalog"
    cat.mkdir()
    (cat / "abc-cc.json").write_text(json.dumps({"catalog": {"config": {"models": [
        {"id": "claude-opus-4-8", "name": "Opus 4.8"},
        {"id": "claude-mythos-5-2", "name": "Mythos 5.2"},
    ]}}}), encoding="utf-8")
    # a sibling badges file repeats the ids WITHOUT names — must be ignored, not win
    (cat / "abc-cc.badges.json").write_text(json.dumps({"catalog": {"config": {"models": [
        {"id": "claude-opus-4-8"}, {"id": "claude-mythos-5-2"},
    ]}}}), encoding="utf-8")
    monkeypatch.setattr(agents, "_CLAUDE_CATALOG_DIR", cat)
    assert agents._claude_catalog_models() == [
        {"id": "claude-opus-4-8", "label": "Opus 4.8", "group": "remote"},
        {"id": "claude-mythos-5-2", "label": "Mythos 5.2", "group": "remote"},
    ]


def test_claude_catalog_models_fallback_when_cache_missing(monkeypatch, tmp_path):
    from control_plane import agents
    monkeypatch.setattr(agents, "_CLAUDE_CATALOG_DIR", tmp_path / "missing")
    assert agents._claude_catalog_models() == agents._static_models(agents._CLAUDE_MODELS, "remote")


def test_codex_catalog_models_from_cache_filters_hidden(monkeypatch, tmp_path):
    from control_plane import agents
    cache = tmp_path / "models_cache.json"
    cache.write_text(json.dumps({"models": [
        {"slug": "gpt-6-sol", "display_name": "GPT-6 Sol", "visibility": "list"},
        {"slug": "gpt-reserve", "display_name": "GPT-Reserve", "visibility": "hide"},
        {"slug": "gpt-6-luna", "display_name": "GPT-6 Luna", "visibility": "list"},
    ]}), encoding="utf-8")
    monkeypatch.setattr(agents, "_CODEX_MODELS_CACHE", cache)
    assert agents._codex_catalog_models() == [
        {"id": "gpt-6-sol", "label": "GPT-6 Sol", "group": "remote"},
        {"id": "gpt-6-luna", "label": "GPT-6 Luna", "group": "remote"},
    ]  # gpt-reserve (hidden) excluded


def test_codex_catalog_models_fallback_when_cache_missing(monkeypatch, tmp_path):
    from control_plane import agents
    monkeypatch.setattr(agents, "_CODEX_MODELS_CACHE", tmp_path / "nope.json")
    assert agents._codex_catalog_models() == agents._static_models(agents._CODEX_MODELS, "remote")


def test_list_agents_uses_catalog_discovery_with_fallback(monkeypatch, tmp_path):
    # With both caches absent, list_agents falls back to the curated lists (deterministic).
    from control_plane import agents
    monkeypatch.setattr(agents, "_list_runs", lambda: [])  # no recent group
    monkeypatch.setattr(agents, "_CLAUDE_CATALOG_DIR", tmp_path / "no-claude")
    monkeypatch.setattr(agents, "_CODEX_MODELS_CACHE", tmp_path / "no-codex.json")
    clients = {c["id"]: c for c in agents.list_agents()["clients"]}
    assert clients["claude"]["models"] == agents._static_models(agents._CLAUDE_MODELS, "remote")
    assert clients["codex"]["models"] == agents._static_models(agents._CODEX_MODELS, "remote")


def test_api_agents_operator_only(monkeypatch, tmp_path):
    _configure_authenticated_multi_run(monkeypatch, tmp_path)
    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    r = client.get("/api/agents", headers={"Authorization": f"Bearer {operator_token}"})
    assert r.status_code == 200
    data = r.json()
    assert {c["id"] for c in data["clients"]} == {"opencode", "claude", "codex"}
    assert "default_client" in data
    assert client.get("/api/agents").status_code in (401, 403)


# ── Unlimited limits for thorough/danger/benchmark + no-crash before start() ──

def test_compute_limits_unlimited_for_thorough_danger_benchmark():
    from core.session import compute_limits
    unlimited = {"max_cost_usd": None, "max_time_minutes": None, "max_tool_calls": 0}
    for depth, mode in [("thorough", "pentest"), ("danger", "pentest"),
                        ("standard", "benchmark"), ("recon", "benchmark")]:
        assert compute_limits(depth, mode)[0] == unlimited, (depth, mode)
    # capped depths keep finite limits
    assert compute_limits("standard", "pentest")[0]["max_tool_calls"] == 25
    assert compute_limits("recon", "pentest")[0]["max_time_minutes"] == 15
    # force_limits lets an operator deliberately bound even a danger run
    assert compute_limits("danger", "pentest", max_time_minutes=30, force_limits=True)[0]["max_time_minutes"] == 30


def test_compute_limits_zero_is_per_field_unlimited(_=None):
    """#2: the dashboard's 'Unlimited' option sends 0 → uncapped for THAT field on
    ANY depth (None cost/time, 0 tool_calls), while None keeps the depth preset."""
    from core.session import compute_limits
    lim = compute_limits("standard", "pentest", max_cost_usd=0, max_time_minutes=0)[0]
    assert lim["max_cost_usd"] is None and lim["max_time_minutes"] is None   # uncapped
    assert lim["max_tool_calls"] == 25                                       # untouched preset
    # a positive explicit cap is still honoured; None still means "depth default"
    assert compute_limits("standard", "pentest", max_cost_usd=100)[0]["max_cost_usd"] == 100
    assert compute_limits("standard", "pentest")[0]["max_cost_usd"] == 0.5


def test_validate_scan_mode_and_extras_unlimited():
    from control_plane import orchestrator as o
    # #1 autonomous → benchmark
    assert o._validate_scan_mode({"autonomous": True}) == "benchmark"
    assert o._validate_scan_mode({"autonomous": False}) == "pentest"
    assert o._validate_scan_mode({}) == "pentest"
    # #2 _validate_extras accepts 0 (the Unlimited sentinel) as a bypass of the bounds
    assert o._validate_extras({"max_cost_usd": 0})["max_cost_usd"] == 0
    assert o._validate_extras({"max_time_minutes": 0})["max_time_minutes"] == 0
    assert o._validate_extras({"max_cost_usd": 100, "max_time_minutes": 240}) == \
        {"max_cost_usd": 100.0, "max_time_minutes": 240}


def test_write_run_start_options_carries_benchmark_scan_mode(tmp_path):
    """#1: benchmark mode rides in the run start options so the worker's session(start)
    runs autonomously; the default pentest mode leaves the options file unchanged."""
    import json
    from control_plane import orchestrator as o
    bench = json.loads(o._write_run_start_options(
        tmp_path, "http://t", "danger", ["http://t"], [], scan_mode="benchmark").read_text())
    assert bench["scan_mode"] == "benchmark"
    plain = json.loads(o._write_run_start_options(
        tmp_path, "http://t", "standard", ["http://t"], []).read_text())
    assert "scan_mode" not in plain


def test_create_run_seeds_unlimited_limits_for_danger(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "danger"})
    doc = orchestrator._db.get_repository().load_snapshot(created["run_id"], "session")
    assert doc["limits"] == {"max_cost_usd": None, "max_time_minutes": None, "max_tool_calls": 0}
    assert doc.get("started")  # seeded so the limit / remaining checks never KeyError


def test_check_limits_does_not_crash_without_a_limits_block(monkeypatch):
    # The exact failure we hit live: a control-plane session before session(start) has
    # status=running but (historically) no "limits" — the tool must not KeyError.
    from core.session import limits as _limits
    from core import session as _sess
    monkeypatch.setattr(_sess, "_current", {"status": "running", "target": "x"})
    assert _limits.check_limits({"est_cost_usd": 99.0, "tool_calls_total": 9999}) is None
    assert _limits.remaining({"est_cost_usd": 1.0, "tool_calls_total": 5}) == {}


def test_create_run_seeds_a_complete_session_doc(monkeypatch, tmp_path):
    # run-042a2030's live crash: set_skill hard-read session["skill_history"], which the
    # partial control-plane seed lacked. create_run now seeds the FULL doc.
    _configure_db(monkeypatch, tmp_path)
    with patch("subprocess.Popen", return_value=MagicMock(pid=4321)):
        created = orchestrator.create_run({"target": "https://a.example", "depth": "danger"})
    doc = orchestrator._db.get_repository().load_snapshot(created["run_id"], "session")
    for key in ("skill_history", "tools_called", "known_assets", "scan_phase",
                "gates", "limits", "surface_coverage", "completion"):
        assert key in doc, key
    assert doc["skill_history"] == []
    assert doc["known_assets"]["auth_tokens"] == []


def test_set_skill_does_not_crash_without_skill_history(monkeypatch):
    from core.session import gates as _gates
    from core import session as _sess
    monkeypatch.setattr(_sess, "_reconcile_if_external_write", lambda: None)
    monkeypatch.setattr(_sess, "_current", {"status": "running", "target": "x"})  # no skill_history
    _gates.set_skill("pentester", "t")
    assert _sess._current["skill_history"][-1]["skill"] == "pentester"


def test_opencode_config_is_remote_sse_and_stop_is_safe(tmp_path):
    p = orchestrator._write_opencode_mcp_config(tmp_path, 8123)
    server = json.loads(Path(p).read_text(encoding="utf-8"))["mcp"]["pentest-agent"]
    assert server["type"] == "remote"
    assert server["url"] == "http://127.0.0.1:8123/sse"
    # stopping a run that has no SSE server is a safe no-op (dashboard-restart path)
    orchestrator._stop_run_sse_server("run-does-not-exist")

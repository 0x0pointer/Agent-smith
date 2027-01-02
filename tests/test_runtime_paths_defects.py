"""Control-plane workers run with SMITH_WORKDIR pointing at a per-run directory.
Every runtime state file a worker READS must resolve there (via core.paths), not
at the repo root — otherwise a worker picks up the local scan's session/QA state.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _run_in_worker(workdir: Path, code: str) -> dict:
    env = dict(os.environ, SMITH_WORKDIR=str(workdir))
    out = subprocess.run(
        [sys.executable, "-c", code], cwd=str(REPO), env=env,
        capture_output=True, text=True, timeout=120,
    )
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_rehydrate_reads_session_from_smith_workdir(tmp_path):
    (tmp_path / "session.json").write_text(json.dumps(
        {"status": "running", "tools_called": ["worker_only_tool_xyz"]}))
    res = _run_in_worker(tmp_path, (
        "import json, mcp_server._app as a;"
        "print(json.dumps(sorted(a._session_tools_called)))"))
    assert "worker_only_tool_xyz" in res


def test_rehydrate_follows_core_paths_session_file(tmp_path, monkeypatch):
    import core.paths as _paths
    import mcp_server._app as _app
    sf = tmp_path / "session.json"
    sf.write_text(json.dumps({"status": "running", "tools_called": ["from_core_paths"]}))
    monkeypatch.setattr(_paths, "SESSION_FILE", sf)
    saved = set(_app._session_tools_called)
    _app._session_tools_called.clear()
    try:
        _app._rehydrate_tools()
        assert "from_core_paths" in _app._session_tools_called
    finally:
        _app._session_tools_called.clear()
        _app._session_tools_called.update(saved)


def test_envelope_state_files_resolve_to_smith_workdir(tmp_path):
    res = _run_in_worker(tmp_path, (
        "import json, mcp_server.scan_engine.envelope as e;"
        "print(json.dumps({'qa': str(e._QA_STATE_FILE), 'st': str(e._STEERING_FILE),"
        " 'rec': str(e._RECOVERY_SNAP_FILE)}))"))
    wd = tmp_path.resolve()
    assert Path(res["qa"]) == wd / "qa_state.json"
    assert Path(res["st"]) == wd / "steering_queue.json"
    assert Path(res["rec"]) == wd / "recovery_latest.json"


def test_worker_qa_injection_reads_worker_qa_state(tmp_path):
    (tmp_path / "qa_state.json").write_text(json.dumps({
        "ts": "2099-01-01T00:00:00+00:00",
        "alerts": [{"urgency": "high", "code": "X", "message": "WORKER_ALERT_123"}],
    }))
    res = _run_in_worker(tmp_path, (
        "import json, mcp_server.scan_engine.envelope as e;"
        "env = e.Envelope(summary='s');"
        "e._inject_qa_alerts_into_envelope(env);"
        "print(json.dumps(env.warnings))"))
    assert any("WORKER_ALERT_123" in w for w in res)


def test_qa_reader_and_writer_agree(tmp_path):
    res = _run_in_worker(tmp_path, (
        "import json, core.qa_agent as q, core.steering as s,"
        " mcp_server.scan_engine.envelope as e;"
        "print(json.dumps([str(q._QA_STATE_FILE) == str(e._QA_STATE_FILE),"
        " str(s._STEERING_FILE) == str(e._STEERING_FILE)]))"))
    assert res == [True, True]


def test_dead_qa_helpers_removed_from_app():
    import mcp_server._app as _app
    for name in ("_QA_STATE_FILE", "_inject_qa_alerts", "_append_quick_log", "_last_qa_shown_ts"):
        assert not hasattr(_app, name), name


def test_session_qa_readers_use_worker_qa_state(tmp_path):
    (tmp_path / "qa_state.json").write_text(json.dumps({
        "ts": "2099-01-01T00:00:00+00:00",
        "alerts": [{"code": "WORKER_ONLY", "message": "m", "blocking": True, "urgency": "high"}]}))
    res = _run_in_worker(tmp_path, (
        "import json, mcp_server.session_tools as st;"
        "from mcp_server.session_tools import completion_gates as cg;"
        "from core.session import completion_gates as G;"
        "from mcp_server.session_tools.status import _add_status_qa_alerts;"
        "r = {}; _add_status_qa_alerts(r);"
        "print(json.dumps({'status': [a.get('code') for a in r['qa_alerts']],"
        " 'gate': [b.qualifier for b in G.qa_rows(cg._read_qa_alerts(cg._qa_state_path()))]}))"))
    assert res["status"] == ["WORKER_ONLY"]
    assert any("WORKER_ONLY" in b for b in res["gate"])


def test_planner_reads_only_this_scans_directives(tmp_path, monkeypatch):
    """It read <repo root>/steering_queue.json, so the local scan's directive silenced the
    planner of every control-plane worker, which never saw its own."""
    import core.steering as steering
    from core import db as db_store
    from mcp_server.scan_engine import planner

    local = tmp_path / "steering_queue.json"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(steering, "_STEERING_FILE", local)
    add = lambda run_id=None: steering.steering_queue.add_directive(
        code="X", message="m", priority="high", skill=None, trigger="HUMAN_STEER", force=True,
        run_id=run_id)
    assert db_store.get_repository() is not None

    monkeypatch.delenv("SMITH_RUN_ID", raising=False)
    add()
    assert planner._has_pending_directives() is True
    monkeypatch.setenv("SMITH_RUN_ID", "run-other")
    assert planner._has_pending_directives() is False
    add("run-other")
    assert planner._has_pending_directives() is True

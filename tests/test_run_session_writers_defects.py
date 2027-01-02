"""Control-plane run-session writes from dashboard routes (triage, phase advance).

A platform run's worker reads its WORKDIR session.json; the supervisor reads the runs
table row; the dashboard reads the DB snapshot. Every route that mutates a run's
session must write all three, keep the runs row's workdir, and stay contained.
"""
import json
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from control_plane import orchestrator
from core import dashboard_auth
from core import db as db_store
from core import paths as core_paths
from core.api_server import app


@pytest.fixture(autouse=True)
def spawned(monkeypatch):
    """Never start a real agent; records the (run_id, prompt) of each start."""
    calls = []

    def _spawn(run_id, *args, prompt=None, **kw):
        calls.append((run_id, prompt))
        return 4242
    monkeypatch.setattr(orchestrator, "_spawn_worker", _spawn)
    monkeypatch.setattr(orchestrator, "_worker_alive", lambda pid: False)
    return calls


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _setup_run(monkeypatch, tmp_path, run_id: str, session_doc: dict):
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.setattr(core_paths, "RUNTIME_ROOT", tmp_path)
    workdir = tmp_path / "runs" / run_id
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "session.json").write_text(json.dumps(session_doc), encoding="utf-8")
    repo = db_store.get_repository()
    repo.upsert_run(run_id, {"run_id": run_id, "target": session_doc.get("target", ""),
                             "status": session_doc.get("status", "running")}, str(workdir))
    repo.save_snapshot(run_id, "session", session_doc)
    repo.save_snapshot(run_id, "findings", {"findings": [
        {"id": "F1", "title": "SQLi", "severity": "high", "target": "https://t.example"},
    ]})
    return workdir


def _run_token(run_id: str) -> str:
    return orchestrator.mint_existing_run_token(run_id)["token"]


# ── (a) triage ────────────────────────────────────────────────────────────────

def test_run_triage_reaches_the_workers_session_json(monkeypatch, tmp_path):
    doc = {"id": "s", "target": "https://t.example", "status": "complete", "worker_only": "keep"}
    workdir = _setup_run(monkeypatch, tmp_path, "run-tri1", doc)
    r = TestClient(app).post("/api/triage", json={}, headers=_headers(_run_token("run-tri1")))
    assert r.status_code == 200 and r.json()["status"] == "triaging"
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    # The worker's terminal-scan gate reads triage_requested from THIS file.
    assert on_disk["triage_requested"] is True
    assert on_disk["worker_only"] == "keep"
    repo = db_store.get_repository()
    assert repo.load_snapshot("run-tri1", "session")["triage_requested"] is True


def test_run_triage_does_not_blank_the_runs_row_workdir(monkeypatch, tmp_path):
    workdir = _setup_run(monkeypatch, tmp_path, "run-tri2",
                         {"id": "s", "target": "https://t.example", "status": "complete"})
    TestClient(app).post("/api/triage", json={}, headers=_headers(_run_token("run-tri2")))
    row = db_store.get_repository().get_run("run-tri2")
    assert row["workdir"] == str(workdir)


def test_run_triage_cancel_clears_flag_in_session_json(monkeypatch, tmp_path):
    workdir = _setup_run(monkeypatch, tmp_path, "run-tri3",
                         {"id": "s", "target": "https://t.example", "status": "complete",
                          "triage_requested": True})
    r = TestClient(app).post("/api/triage-cancel", json={}, headers=_headers(_run_token("run-tri3")))
    assert r.status_code == 200 and r.json()["ok"] is True
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert on_disk["triage_requested"] is False
    assert db_store.get_repository().get_run("run-tri3")["workdir"] == str(workdir)


# ── (b) phase advance ─────────────────────────────────────────────────────────

def test_run_phase_advance_writes_all_three_stores(monkeypatch, tmp_path):
    doc = {"id": "s", "target": "https://t.example", "status": "running", "scan_phase": "exploit"}
    workdir = _setup_run(monkeypatch, tmp_path, "run-ph1", doc)
    r = TestClient(app).post("/api/phase/advance", json={"target": "coverage"},
                             headers=_headers(_run_token("run-ph1")))
    assert r.status_code == 200
    assert r.json()["from"] == "exploit" and r.json()["to"] == "coverage"
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert on_disk["scan_phase"] == "coverage" and on_disk["target"] == "https://t.example"
    repo = db_store.get_repository()
    assert repo.load_snapshot("run-ph1", "session")["scan_phase"] == "coverage"
    row = repo.get_run("run-ph1")
    assert json.loads(row["payload_json"])["scan_phase"] == "coverage"
    assert row["workdir"] == str(workdir)


def test_run_phase_advance_never_writes_outside_the_runs_root(monkeypatch, tmp_path):
    doc = {"id": "s", "target": "https://t.example", "status": "running", "scan_phase": "exploit"}
    _setup_run(monkeypatch, tmp_path, "run-ph2", doc)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    # A recorded workdir that escapes the runs root must not be written to.
    repo = db_store.get_repository()
    repo.upsert_run("run-ph2", {"run_id": "run-ph2", "target": "https://t.example",
                                "status": "running"}, str(outside))
    r = TestClient(app).post("/api/phase/advance", json={"target": "coverage"},
                             headers=_headers(_run_token("run-ph2")))
    assert r.status_code == 200
    assert not (outside / "session.json").exists()
    contained = tmp_path / "runs" / "run-ph2" / "session.json"
    assert json.loads(contained.read_text(encoding="utf-8"))["scan_phase"] == "coverage"


def test_run_phase_advance_404_on_unsafe_run_path(monkeypatch, tmp_path):
    _setup_run(monkeypatch, tmp_path, "run-ph3",
               {"id": "s", "target": "https://t.example", "status": "running"})
    token = _run_token("run-ph3")
    with patch("control_plane.orchestrator._contained_workdir",
               side_effect=orchestrator.UnsafeRunPath("crafted")):
        r = TestClient(app).post("/api/phase/advance", json={}, headers=_headers(token))
    assert r.status_code == 404


def test_run_session_write_is_atomic(monkeypatch, tmp_path):
    from core.api_server.routes import _run_session

    workdir = _setup_run(monkeypatch, tmp_path, "run-ph4",
                         {"id": "s", "target": "https://t.example", "status": "running"})
    doc, path = _run_session.load_run_session("run-ph4")
    doc["scan_phase"] = "coverage"
    with patch("core.store.os.replace", side_effect=OSError("disk full")):
        _run_session.write_run_session("run-ph4", doc, path)
    # The original file is intact, never a truncated half-write: the new key is absent
    # and the failed write left no temp file behind.
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert on_disk["status"] == "running"
    assert "scan_phase" not in on_disk
    assert sorted(p.name for p in workdir.iterdir()) == ["session.json"]


def test_run_session_write_survives_unserialisable_doc(monkeypatch, tmp_path):
    from core.api_server.routes import _run_session

    workdir = _setup_run(monkeypatch, tmp_path, "run-ph5",
                         {"id": "s", "target": "https://t.example", "status": "running"})
    doc, path = _run_session.load_run_session("run-ph5")
    doc["bad"] = object()  # json.dumps -> TypeError; must not escape the writer
    _run_session.write_run_session("run-ph5", doc, path)
    assert "bad" not in json.loads((workdir / "session.json").read_text(encoding="utf-8"))


def test_sparse_run_session_doc_never_blanks_the_run_row(monkeypatch, tmp_path):
    from core.api_server.routes import _run_session

    workdir = _setup_run(monkeypatch, tmp_path, "run-ph6",
                         {"id": "s", "target": "https://t.example", "status": "running",
                          "depth": "standard"})
    path = workdir / "session.json"
    _run_session.write_run_session("run-ph6", {}, path)
    _run_session.write_run_session("run-ph6", {"triage_requested": False}, path)
    row = db_store.get_repository().get_run("run-ph6")
    assert row["target"] == "https://t.example" and row["status"] == "running"
    assert row["workdir"] == str(workdir)
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk["target"] == "https://t.example" and on_disk["status"] == "running"


# ── (c) triage lifecycle end-to-end (GET /api/session self-heal) ─────────────

def test_run_triage_completion_clears_flag_in_all_three_stores(monkeypatch, tmp_path):
    doc = {"id": "s", "target": "https://t.example", "status": "complete", "worker_only": "keep"}
    workdir = _setup_run(monkeypatch, tmp_path, "run-tri4", doc)
    client = TestClient(app)
    headers = _headers(_run_token("run-tri4"))
    assert client.post("/api/triage", json={}, headers=headers).json()["status"] == "triaging"

    repo = db_store.get_repository()
    # Mid-pass: still pending -> progress counter reaches the worker's session.json.
    r = client.get("/api/session", headers=headers)
    assert r.status_code == 200 and r.json()["pending_adjudication"] == 1
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert on_disk["triage_requested"] is True and on_disk["triage_pending_last"] == 1

    # Every finding gets a verdict.
    repo.save_snapshot("run-tri4", "findings", {"findings": [
        {"id": "F1", "title": "SQLi", "severity": "high", "target": "https://t.example",
         "adjudication": {"reproducible": False, "rationale": "not reproducible"}},
    ]})
    r = client.get("/api/session", headers=headers)
    assert r.status_code == 200
    assert not r.json().get("triage_requested")

    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert not on_disk.get("triage_requested")
    assert "triage_pending_last" not in on_disk
    assert on_disk["worker_only"] == "keep" and on_disk["target"] == "https://t.example"
    assert not repo.load_snapshot("run-tri4", "session").get("triage_requested")
    row = repo.get_run("run-tri4")
    assert not json.loads(row["payload_json"]).get("triage_requested")
    assert row["workdir"] == str(workdir)
    assert row["target"] == "https://t.example" and row["status"] == "complete"


# ── (d) /api/clear resolves runtime snapshots via core.paths ──────────────────

def test_api_clear_removes_recovery_snapshot_and_metrics_from_runtime_root(monkeypatch, tmp_path):
    from unittest.mock import AsyncMock

    import core.api_server as api_mod

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    recovery = runtime / "recovery_latest.json"
    metrics = runtime / "pentest_metrics.jsonl"
    recovery.write_text("{}", encoding="utf-8")
    metrics.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(core_paths, "RECOVERY_SNAP_FILE", recovery)
    monkeypatch.setattr(api_mod, "_METRICS_FILE", metrics)
    # _REPO_ROOT is NOT where these live (SMITH_WORKDIR split) — must not be consulted.
    decoy = api_mod._REPO_ROOT / "recovery_latest.json"
    decoy.write_text("{}", encoding="utf-8")
    with patch("core.api_server._cleanup_tunnels", new_callable=AsyncMock, return_value="x"):
        r = TestClient(app).delete("/api/clear")
    assert r.status_code == 200
    assert not recovery.exists() and not metrics.exists()
    assert decoy.exists()


# ── F9: the control-plane phase writer uses readiness.apply_transition ────────────────────

def test_F9_run_phase_advance_clears_phase_advice_and_logs(monkeypatch, tmp_path):
    doc = {"id": "s", "target": "https://t.example", "status": "running",
           "scan_phase": "exploit", "phase_advice": "coverage"}
    workdir = _setup_run(monkeypatch, tmp_path, "run-f9a", doc)
    r = TestClient(app).post("/api/phase/advance", json={},
                             headers=_headers(_run_token("run-f9a")))
    assert r.status_code == 200 and r.json()["to"] == "coverage"
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    # The stale advisory hint is cleared exactly as the in-process transition clears it.
    assert on_disk["scan_phase"] == "coverage" and on_disk["phase_advice"] is None
    snap = db_store.get_repository().load_snapshot("run-f9a", "session")
    assert snap["phase_advice"] is None
    log = (workdir / "logs" / "pentest.log").read_text(encoding="utf-8")
    assert "NOTE         PHASE_ADVANCE exploit → coverage (operator): " in log
    assert "[run-f9a]" in log


def test_F9_run_phase_advance_goes_through_apply_transition(monkeypatch, tmp_path):
    from core.session import readiness

    doc = {"id": "s", "target": "https://t.example", "status": "running", "scan_phase": "coverage"}
    _setup_run(monkeypatch, tmp_path, "run-f9b", doc)
    calls = []
    real = readiness.apply_transition
    monkeypatch.setattr(readiness, "apply_transition",
                        lambda d, nxt: calls.append(nxt) or real(d, nxt))
    r = TestClient(app).post("/api/phase/advance", json={"target": "c"},
                             headers=_headers(_run_token("run-f9b")))
    assert r.status_code == 200 and calls == ["synthesis"]


def test_F9_rejected_advance_writes_no_log(monkeypatch, tmp_path):
    doc = {"id": "s", "target": "https://t.example", "status": "running", "scan_phase": "coverage"}
    workdir = _setup_run(monkeypatch, tmp_path, "run-f9c", doc)
    r = TestClient(app).post("/api/phase/advance", json={"target": "exploit"},
                             headers=_headers(_run_token("run-f9c")))
    assert r.status_code == 400
    assert not (workdir / "logs" / "pentest.log").exists()
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert on_disk["scan_phase"] == "coverage" and "phase_advice" not in on_disk


@pytest.mark.parametrize("status", ["complete", "limit_reached", "incomplete_with_unresolved_blockers"])
def test_triage_on_an_ended_run_starts_an_agent_and_leaves_it_ended(monkeypatch, tmp_path, spawned, status):
    """The flag alone did nothing: the run's agent is gone, so it stayed 'triaging' forever."""
    workdir = _setup_run(monkeypatch, tmp_path, "run-wake",
                         {"id": "s", "target": "https://t.example", "status": status})
    r = TestClient(app).post("/api/triage", json={}, headers=_headers(_run_token("run-wake")))
    assert r.json()["smith_spawned"] is True
    (run_id, prompt), = spawned
    assert run_id == "run-wake" and "triage" in prompt and "Do not resume testing" in prompt
    assert json.loads((workdir / "session.json").read_text())["status"] == status
    assert db_store.get_repository().get_run("run-wake")["status"] == status


def test_triage_with_a_live_agent_starts_no_second_one(monkeypatch, tmp_path, spawned):
    _setup_run(monkeypatch, tmp_path, "run-live",
               {"id": "s", "target": "https://t.example", "status": "complete"})
    monkeypatch.setattr(orchestrator, "_worker_alive", lambda pid: True)
    r = TestClient(app).post("/api/triage", json={}, headers=_headers(_run_token("run-live")))
    assert r.json()["status"] == "triaging" and r.json()["smith_spawned"] is False
    assert spawned == []


def test_triage_is_undone_when_the_agent_cannot_start(monkeypatch, tmp_path):
    workdir = _setup_run(monkeypatch, tmp_path, "run-fail",
                         {"id": "s", "target": "https://t.example", "status": "complete"})

    def _boom(*a, **k):
        raise orchestrator.WorkerStartError("not signed in")
    monkeypatch.setattr(orchestrator, "_spawn_worker", _boom)
    r = TestClient(app).post("/api/triage", json={}, headers=_headers(_run_token("run-fail")))
    assert r.status_code == 503 and r.json()["error"] == "not signed in"
    assert json.loads((workdir / "session.json").read_text())["triage_requested"] is False


def test_triage_on_a_stopped_run_asks_to_resume_first(monkeypatch, tmp_path, spawned):
    workdir = _setup_run(monkeypatch, tmp_path, "run-stop",
                         {"id": "s", "target": "https://t.example", "status": "stopped"})
    r = TestClient(app).post("/api/triage", json={}, headers=_headers(_run_token("run-stop")))
    assert r.status_code == 409 and "resume" in r.json()["error"]
    assert spawned == []
    assert "triage_requested" not in json.loads((workdir / "session.json").read_text())


def test_two_triage_requests_start_one_agent(monkeypatch, tmp_path):
    import threading
    import time
    _setup_run(monkeypatch, tmp_path, "run-two",
               {"id": "s", "target": "https://t.example", "status": "complete"})
    started = []

    def _slow_spawn(*a, **k):
        time.sleep(0.2)
        started.append(1)
        return 4242
    monkeypatch.setattr(orchestrator, "_spawn_worker", _slow_spawn)
    monkeypatch.setattr(orchestrator, "_worker_startup_problem", lambda *a: "")
    monkeypatch.setattr(orchestrator, "_worker_alive", lambda pid: pid == 4242)
    threads = [threading.Thread(target=orchestrator.wake_for_triage, args=("run-two",)) for _ in range(3)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert started == [1]


def test_triage_retires_automatic_orders_to_resume_testing(monkeypatch, tmp_path, spawned):
    from core.steering import steering_queue
    _setup_run(monkeypatch, tmp_path, "run-auto",
               {"id": "s", "target": "https://t.example", "status": "complete"})
    for trigger, msg in (("STUCK", "RESUME TESTING NOW: run sqlmap"), ("HUMAN_STEER", "check F1 twice")):
        steering_queue.add_directive(code="X", message=msg, priority="high", skill=None,
                                     trigger=trigger, force=True, run_id="run-auto")
    TestClient(app).post("/api/triage", json={}, headers=_headers(_run_token("run-auto")))
    (_, prompt), = spawned
    assert "RESUME TESTING NOW" not in prompt and "check F1 twice" in prompt
    assert {d.trigger for d in steering_queue.get_active(run_id="run-auto")} == {
        "TRIAGE_ADJUDICATION", "HUMAN_STEER"}

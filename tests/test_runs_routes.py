import json
import pytest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

import core.api_server as api_server
from core import paths as core_paths
import core.steering as steering_store
import core.wishlist as wishlist_store
from core.api_server import app
from core import dashboard_auth
from core import db as db_store


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_run(client: TestClient, operator_token: str, target: str) -> dict:
    with patch("subprocess.Popen", return_value=MagicMock(pid=1234)):
        response = client.post(
            "/api/runs",
            json={"target": target, "depth": "recon"},
            headers=_headers(operator_token),
        )
    assert response.status_code == 200
    return response.json()


def _write_event_stream(events_dir, session_id: str, target: str, message: str) -> None:
    events_dir.mkdir(parents=True, exist_ok=True)
    (events_dir / f"{session_id}.jsonl").write_text(
        json.dumps({
            "event_id": f"evt-{session_id}",
            "event_type": "note",
            "sequence": 1,
            "occurred_at": "2026-01-01T00:00:00Z",
            "note": {"message": message},
        }) + "\n",
        encoding="utf-8",
    )
    bundle = events_dir / session_id
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / "meta.json").write_text(
        json.dumps({"target": target, "started": "2026-01-01T00:00:00Z"}),
        encoding="utf-8",
    )


def test_operator_token_can_create_and_stop(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()

    created = _create_run(client, operator_token, "https://a.example")
    listed = client.get("/api/runs", headers=_headers(operator_token))
    stopped = client.post(f"/api/runs/{created['run_id']}/stop", headers=_headers(operator_token))

    assert created["status"] == "running"
    assert created["token"]
    assert "#k=" in created["dashboard_url"]
    assert listed.status_code == 200
    assert listed.json()[0]["run_id"] == created["run_id"]
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "stopped"


def test_run_token_scopes_sessions_and_session_log_to_run_workdir(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    global_events = tmp_path / "global" / "logs" / "smith-events"
    _write_event_stream(global_events, "sess-a", "https://global-a.example", "GLOBAL A LEAK")
    _write_event_stream(global_events, "sess-b", "https://global-b.example", "GLOBAL B LEAK")
    monkeypatch.setattr(core_paths, "SMITH_EVENTS_DIR", global_events)
    monkeypatch.setattr(core_paths, "SESSION_FILE", tmp_path / "global" / "session.json")
    core_paths.SESSION_FILE.parent.mkdir(parents=True, exist_ok=True)
    core_paths.SESSION_FILE.write_text(json.dumps({"id": "sess-b", "status": "running"}))

    run_a_workdir = tmp_path / "runs" / "run-a"
    run_b_workdir = tmp_path / "runs" / "run-b"
    _write_event_stream(run_a_workdir / "logs" / "smith-events", "sess-a", "https://a.example", "RUN A ONLY")
    _write_event_stream(run_b_workdir / "logs" / "smith-events", "sess-b", "https://b.example", "RUN B ONLY")
    (run_a_workdir / "session.json").write_text(json.dumps({"id": "sess-a", "status": "running"}))
    (run_b_workdir / "session.json").write_text(json.dumps({"id": "sess-b", "status": "running"}))

    repo = db_store.get_repository()
    repo.upsert_run("run-a", {"run_id": "run-a", "target": "https://a.example", "status": "running"}, str(run_a_workdir))
    repo.upsert_run("run-b", {"run_id": "run-b", "target": "https://b.example", "status": "running"}, str(run_b_workdir))
    token_a = dashboard_auth.mint_run_token("run-a")
    client = TestClient(app)

    sessions = client.get("/api/sessions", headers=_headers(token_a))
    log_a = client.get("/api/session-log", headers=_headers(token_a))
    log_b = client.get("/api/session-log?session=sess-b", headers=_headers(token_a))

    assert sessions.status_code == 200
    assert [row["id"] for row in sessions.json()["sessions"]] == ["sess-a"]
    assert log_a.status_code == 200
    assert [row["id"] for row in log_a.json()["sessions"]] == ["sess-a"]
    assert log_a.json()["events"][0]["payload"]["message"] == "RUN A ONLY"
    assert log_b.status_code == 403


def test_api_runs_list_persists_after_restart(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    operator_token = dashboard_auth.mint_operator_token()
    first_client = TestClient(app)
    created = _create_run(first_client, operator_token, "https://persist.example")

    second_client = TestClient(app)
    listed = second_client.get("/api/runs", headers=_headers(operator_token))

    assert listed.status_code == 200
    assert [row["run_id"] for row in listed.json()] == [created["run_id"]]


def test_run_token_scopes_existing_tabs(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    run_a = _create_run(client, operator_token, "https://a.example")
    run_b = _create_run(client, operator_token, "https://b.example")

    repo = db_store.get_repository()
    repo.save_snapshot(run_a["run_id"], "findings", {"findings": [{"title": "SQLi A"}]})
    repo.save_snapshot(run_a["run_id"], "session", {"target": "https://a.example", "status": "running"})
    repo.save_snapshot(run_b["run_id"], "findings", {"findings": [{"title": "XSS B"}]})
    repo.save_snapshot(run_b["run_id"], "session", {"target": "https://b.example", "status": "running"})

    findings_a = client.get("/api/findings", headers=_headers(run_a["token"]))
    session_b = client.get("/api/session", headers=_headers(run_b["token"]))

    assert findings_a.json()["findings"][0]["title"] == "SQLi A"
    assert session_b.json()["target"] == "https://b.example"


def test_operator_can_mint_persisted_run_token_that_scopes_existing_tabs(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    global_findings = tmp_path / "findings.json"
    global_session = tmp_path / "session.json"
    global_cost = tmp_path / "session_cost.json"
    global_coverage = tmp_path / "coverage.json"
    global_findings.write_text(json.dumps({"findings": [{"title": "GLOBAL"}]}))
    global_session.write_text(json.dumps({"target": "https://global.example"}))
    global_cost.write_text(json.dumps({"total_usd": 99}))
    global_coverage.write_text(json.dumps({"endpoints": [{"path": "/global"}], "cells": []}))
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(api_server, "_FINDINGS_FILE", global_findings)
    monkeypatch.setattr(api_server, "_SESSION_FILE", global_session)
    monkeypatch.setattr(api_server, "_COST_FILE", global_cost)
    monkeypatch.setattr(api_server, "_COVERAGE_FILE", global_coverage)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    repo = db_store.get_repository()
    repo.upsert_run("run-a", {"run_id": "run-a", "target": "https://a.example", "status": "running"}, str(tmp_path / "run-a"))
    repo.upsert_run("run-b", {"run_id": "run-b", "target": "https://b.example", "status": "running"}, str(tmp_path / "run-b"))
    repo.save_snapshot("run-a", "findings", {"findings": [{"title": "SQLi A"}]})
    repo.save_snapshot("run-a", "session", {"target": "https://a.example", "status": "running"})
    repo.save_snapshot("run-a", "coverage", {"endpoints": [{"path": "/a"}], "cells": []})
    repo.save_snapshot("run-a", "cost", {"total_usd": 1})
    repo.save_snapshot("run-b", "findings", {"findings": [{"title": "XSS B"}]})
    repo.save_snapshot("run-b", "session", {"target": "https://b.example", "status": "running"})
    repo.save_snapshot("run-b", "coverage", {"endpoints": [{"path": "/b"}], "cells": []})
    repo.save_snapshot("run-b", "cost", {"total_usd": 2})

    minted = client.post("/api/runs/run-a/token", headers=_headers(operator_token))
    assert minted.status_code == 200
    selected_token = minted.json()["token"]
    cross_mint = client.post("/api/runs/run-b/token", headers=_headers(selected_token))
    missing = client.post("/api/runs/missing/token", headers=_headers(operator_token))

    findings = client.get("/api/findings", headers=_headers(selected_token))
    session = client.get("/api/session", headers=_headers(selected_token))
    coverage = client.get("/api/coverage", headers=_headers(selected_token))
    cost = client.get("/api/cost", headers=_headers(selected_token))

    assert cross_mint.status_code == 403
    assert missing.status_code == 404
    assert findings.json()["findings"][0]["title"] == "SQLi A"
    assert session.json()["target"] == "https://a.example"
    assert coverage.json()["endpoints"] == [{"path": "/a"}]
    assert cost.json()["total_usd"] == 1


def test_cross_run_token_rejected(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    run_a = _create_run(client, operator_token, "https://a.example")
    run_b = _create_run(client, operator_token, "https://b.example")

    response = client.post(f"/api/runs/{run_b['run_id']}/stop", headers=_headers(run_a["token"]))

    assert response.status_code == 403


def test_create_run_masks_runtime_errors(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator.create_run", side_effect=RuntimeError("traceback details")):
        response = client.post(
            "/api/runs",
            json={"target": "https://a.example", "depth": "recon"},
            headers=_headers(operator_token),
        )

    assert response.status_code == 503
    assert response.json() == {"error": "service unavailable"}


def test_mint_run_token_masks_runtime_errors(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator.mint_existing_run_token", side_effect=RuntimeError("traceback details")):
        response = client.post("/api/runs/run-a/token", headers=_headers(operator_token))

    assert response.status_code == 503
    assert response.json() == {"error": "service unavailable"}


def test_stop_run_masks_runtime_errors(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator.stop_run", side_effect=RuntimeError("traceback details")):
        response = client.post("/api/runs/run-a/stop", headers=_headers(operator_token))

    assert response.status_code == 503
    assert response.json() == {"error": "service unavailable"}


def test_run_token_scopes_finding_detail_patch_and_delete(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    run_a = _create_run(client, operator_token, "https://a.example")
    run_b = _create_run(client, operator_token, "https://b.example")

    finding_a = {"id": "finding-a", "title": "SQLi A", "severity": "high"}
    finding_b = {"id": "finding-a", "title": "SQLi B", "severity": "medium"}
    repo = db_store.get_repository()
    repo.save_snapshot(run_a["run_id"], "findings", {"findings": [finding_a], "archived": [], "chains": [], "meta": {}})
    repo.save_snapshot(run_b["run_id"], "findings", {"findings": [finding_b], "archived": [], "chains": [], "meta": {}})

    detail = client.get(f"/api/findings/{finding_a['id']}", headers=_headers(run_a["token"]))
    patched = client.patch(
        f"/api/findings/{finding_a['id']}",
        json={"title": "SQLi A fixed scope"},
        headers=_headers(run_a["token"]),
    )
    deleted = client.delete(f"/api/findings/{finding_a['id']}", headers=_headers(run_a["token"]))

    run_a_snapshot = repo.load_snapshot(run_a["run_id"], "findings")
    run_b_snapshot = repo.load_snapshot(run_b["run_id"], "findings")

    assert detail.status_code == 200
    assert detail.json()["finding"]["title"] == "SQLi A"
    assert patched.status_code == 200
    assert patched.json() == {"ok": True}
    assert deleted.status_code == 200
    assert deleted.json() == {"ok": True}
    assert run_a_snapshot["findings"] == []
    assert run_a_snapshot["archived"][0]["title"] == "SQLi A fixed scope"
    assert run_b_snapshot["findings"][0]["title"] == "SQLi B"


def test_run_token_without_snapshot_does_not_fallback_to_global_findings(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    global_findings = tmp_path / "findings.json"
    global_findings.write_text(json.dumps({
        "findings": [{"id": "global", "title": "GLOBAL LEAK"}],
        "diagrams": [],
        "chains": [],
        "meta": {},
    }))
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(api_server, "_FINDINGS_FILE", global_findings)

    token = dashboard_auth.mint_run_token("run-a")
    response = TestClient(app).get("/api/findings", headers=_headers(token))

    assert response.status_code == 200
    assert response.json().get("findings") == []


def test_run_token_scopes_wishlist_qa_and_steering_reads(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(wishlist_store, "_WISHLIST_FILE", tmp_path / "wishlist_queue.json")
    monkeypatch.setattr(steering_store, "_STEERING_FILE", tmp_path / "steering_queue.json")
    monkeypatch.setattr(api_server, "_QA_STATE_FILE", tmp_path / "qa_state.json")
    monkeypatch.setattr(api_server, "_STEERING_FILE", tmp_path / "steering_queue.json")
    wishlist_store._WISHLIST_FILE.write_text(json.dumps({"items": [{"need": "GLOBAL"}]}))
    steering_store._STEERING_FILE.write_text(json.dumps({"directives": [{"message": "GLOBAL"}]}))
    api_server._QA_STATE_FILE.write_text(json.dumps({"alerts": [{"message": "GLOBAL"}]}))

    token_a = dashboard_auth.mint_run_token("run-a")
    repo = db_store.get_repository()
    repo.save_snapshot("run-a", "wishlist", {"items": [{"id": "wish-a", "need": "A"}]})
    repo.save_snapshot("run-a", "qa", {"alerts": [{"message": "QA A"}]})
    repo.save_snapshot("run-a", "steering", {"directives": [{"id": "steer-a", "message": "STEER A"}]})
    repo.save_snapshot("run-b", "wishlist", {"items": [{"id": "wish-b", "need": "B"}]})
    repo.save_snapshot("run-b", "qa", {"alerts": [{"message": "QA B"}]})
    repo.save_snapshot("run-b", "steering", {"directives": [{"id": "steer-b", "message": "STEER B"}]})

    client = TestClient(app)
    wishlist = client.get("/api/wishlist", headers=_headers(token_a))
    qa = client.get("/api/qa", headers=_headers(token_a))
    steering = client.get("/api/steering", headers=_headers(token_a))

    assert wishlist.json()["items"] == [{"id": "wish-a", "need": "A"}]
    assert qa.json()["alerts"] == [{"message": "QA A"}]
    assert steering.json()["directives"] == [{"id": "steer-a", "message": "STEER A"}]


def test_run_token_steer_writes_only_authenticated_run(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(steering_store, "_STEERING_FILE", tmp_path / "steering_queue.json")

    token_a = dashboard_auth.mint_run_token("run-a")
    response = TestClient(app).post(
        "/api/steer",
        json={"message": "stay in run a"},
        headers=_headers(token_a),
    )

    repo = db_store.get_repository()
    run_a = repo.load_snapshot("run-a", "steering")
    run_b = repo.load_snapshot("run-b", "steering")
    assert response.status_code == 200
    assert run_a["directives"][0]["message"] == "HUMAN INSTRUCTION: stay in run a"
    assert run_b is None
    assert not steering_store._STEERING_FILE.exists()


def test_run_token_wishlist_fulfill_updates_only_authenticated_run(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(wishlist_store, "_WISHLIST_FILE", tmp_path / "wishlist_queue.json")
    monkeypatch.setattr(steering_store, "_STEERING_FILE", tmp_path / "steering_queue.json")

    token_a = dashboard_auth.mint_run_token("run-a")
    repo = db_store.get_repository()
    open_item = {
        "id": "wish-shared",
        "need": "creds",
        "status": "open",
        "blocking_cell_ids": ["cell-a"],
    }
    repo.save_snapshot("run-a", "wishlist", {"items": [dict(open_item)]})
    repo.save_snapshot("run-b", "wishlist", {"items": [dict(open_item)]})

    response = TestClient(app).post(
        "/api/wishlist/wish-shared/fulfill",
        json={"note": "use creds"},
        headers=_headers(token_a),
    )

    run_a_wishlist = repo.load_snapshot("run-a", "wishlist")
    run_b_wishlist = repo.load_snapshot("run-b", "wishlist")
    run_a_steering = repo.load_snapshot("run-a", "steering")
    assert response.status_code == 200
    assert run_a_wishlist["items"][0]["status"] == "fulfilled"
    assert run_b_wishlist["items"][0]["status"] == "open"
    assert "WISHLIST FULFILLED" in run_a_steering["directives"][0]["message"]


def test_run_token_triage_start_and_cancel_update_only_authenticated_run(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(steering_store, "_STEERING_FILE", tmp_path / "steering_queue.json")

    token_a = dashboard_auth.mint_run_token("run-a")
    repo = db_store.get_repository()
    repo.save_snapshot("run-a", "session", {"run_id": "run-a", "target": "https://a.example", "status": "running"})
    repo.save_snapshot("run-b", "session", {"run_id": "run-b", "target": "https://b.example", "status": "running"})
    repo.save_snapshot("run-a", "findings", {"findings": [{"id": "finding-a"}]})
    repo.save_snapshot("run-b", "findings", {"findings": [{"id": "finding-b"}]})

    client = TestClient(app)
    with (
        patch("core.adjunction.pending_findings", return_value=[{"id": "finding-a"}]),
        patch("core.adjunction.directive.build_adjudication_directive", return_value="ADJUDICATE A"),
        patch("core.adjunction.log.log_directive"),
    ):
        started = client.post("/api/triage", headers=_headers(token_a))
    cancelled = client.post("/api/triage-cancel", headers=_headers(token_a))

    run_a_session = repo.load_snapshot("run-a", "session")
    run_b_session = repo.load_snapshot("run-b", "session")
    run_a_steering = repo.load_snapshot("run-a", "steering")
    run_b_steering = repo.load_snapshot("run-b", "steering")
    assert started.status_code == 200
    assert started.json()["status"] == "triaging"
    assert cancelled.status_code == 200
    assert run_a_session["triage_requested"] is False
    assert "triage_requested" not in run_b_session
    assert run_a_steering["directives"][0]["status"] == "acknowledged"
    assert run_b_steering is None
    assert not steering_store._STEERING_FILE.exists()


def test_run_token_session_triage_self_heal_uses_run_snapshots_only(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    global_findings = tmp_path / "findings.json"
    global_findings.write_text(json.dumps({
        "findings": [{"id": "global", "severity": "high", "title": "GLOBAL PENDING"}],
        "diagrams": [],
        "chains": [],
        "meta": {},
    }))
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    import core.findings as findings_store

    monkeypatch.setattr(findings_store, "FINDINGS_FILE", global_findings)
    monkeypatch.setattr(steering_store, "_STEERING_FILE", tmp_path / "steering_queue.json")

    token_a = dashboard_auth.mint_run_token("run-a")
    repo = db_store.get_repository()
    repo.save_snapshot("run-a", "session", {
        "run_id": "run-a",
        "target": "https://a.example",
        "status": "running",
        "triage_requested": True,
    })
    repo.save_snapshot("run-a", "findings", {
        "findings": [{
            "id": "finding-a",
            "severity": "high",
            "adjudication": {"reproducible": False, "rationale": "reviewed"},
        }],
    })
    repo.save_snapshot("run-a", "steering", {
        "directives": [{
            "id": "steer-a",
            "ts": "now",
            "code": "RESUME_REQUIRED",
            "priority": "high",
            "message": "triage",
            "skill": None,
            "trigger": "TRIAGE_ADJUDICATION",
            "status": "pending",
        }]
    })
    repo.save_snapshot("run-b", "session", {
        "run_id": "run-b",
        "target": "https://b.example",
        "status": "running",
        "triage_requested": True,
    })

    response = TestClient(app).get("/api/session", headers=_headers(token_a))

    run_a_session = repo.load_snapshot("run-a", "session")
    run_b_session = repo.load_snapshot("run-b", "session")
    run_a_steering = repo.load_snapshot("run-a", "steering")
    assert response.status_code == 200
    assert response.json()["target"] == "https://a.example"
    assert response.json()["pending_adjudication"] == 0
    assert "triage_requested" not in run_a_session
    assert run_b_session["triage_requested"] is True
    assert run_a_steering["directives"][0]["status"] == "acknowledged"
    assert not steering_store._STEERING_FILE.exists()


def test_control_plane_reports_mode_and_caller_role(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    created = _create_run(client, operator_token, "https://a.example")

    as_operator = client.get("/api/control-plane", headers=_headers(operator_token))
    as_run = client.get("/api/control-plane", headers=_headers(created["token"]))
    anonymous = client.get("/api/control-plane")

    assert as_operator.json() == {"enabled": True, "role": "operator", "run_id": ""}
    assert as_run.json() == {"enabled": True, "role": "run", "run_id": created["run_id"]}
    assert anonymous.status_code == 401


def test_control_plane_is_off_in_classic_single_run_mode(monkeypatch):
    # No database: the dashboard must not gate its tabs behind scan selection.
    monkeypatch.delenv("SMITH_DATABASE_URL", raising=False)
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "0")

    response = TestClient(app).get("/api/control-plane")

    assert response.status_code == 200
    assert response.json()["enabled"] is False


def test_log_routes_follow_the_selected_run(monkeypatch, tmp_path):
    """A run-scoped token must read that run's own log files, never the shared ones
    and never another run's."""
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)

    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    run_a = _create_run(client, operator_token, "https://a.example")
    run_b = _create_run(client, operator_token, "https://b.example")

    repo = db_store.get_repository()
    for run, marker in ((run_a, "alpha"), (run_b, "bravo")):
        root = Path(repo.get_run(run["run_id"])["workdir"])
        (root / "logs").mkdir(parents=True, exist_ok=True)
        (root / "logs" / "pentest.log").write_text(f"2026-01-01T00:00:00Z  INFO      [{run['run_id']}]  TOOL_CALL {marker}\n")
        (root / "quick_log.json").write_text(json.dumps({"type": "TOOL", "name": marker, "run_id": run["run_id"]}) + "\n")
        (root / "adjudication_log.jsonl").write_text(json.dumps({"type": "complete", "n_adjudicated": 1, "marker": marker}) + "\n")

    def read(token):
        h = _headers(token)
        return (
            client.get("/api/logs", headers=h).json()["lines"],
            client.get("/api/quicklog", headers=h).json(),
            client.get("/api/adjudication-log", headers=h).json(),
        )

    logs_a, quick_a, adj_a = read(run_a["token"])
    logs_b, quick_b, adj_b = read(run_b["token"])

    assert len(logs_a) == 1 and "alpha" in logs_a[0] and run_a["run_id"] in logs_a[0]
    assert len(logs_b) == 1 and "bravo" in logs_b[0]
    assert [e["name"] for e in quick_a] == ["alpha"] and [e["name"] for e in quick_b] == ["bravo"]
    assert adj_a[0]["marker"] == "alpha" and adj_b[0]["marker"] == "bravo"


def test_sources_endpoint_lists_the_registry(monkeypatch, tmp_path):
    registry = tmp_path / "sources.yaml"
    registry.write_text("sources:\n  team-kb:\n    url: http://127.0.0.1:8900\n  remote:\n    url: http://evil.example:80\n")
    monkeypatch.setenv("SOURCE_REGISTRY", str(registry))
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "0")

    body = TestClient(app).get("/api/sources").json()

    # Only localhost Sources are valid registry entries.
    assert body == {"sources": [{"name": "team-kb", "url": "http://127.0.0.1:8900"}]}


def test_error_responses_never_carry_exception_or_process_text(monkeypatch, tmp_path):
    db_path = tmp_path / "runs.db"
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    h = _headers(operator_token)

    # Validation: a fixed message, not the caller's own string echoed back.
    bad = client.post("/api/runs", json={"target": "https://a.example", "depth": "recon",
                                         "source": "<img src=x onerror=1>"}, headers=h)
    assert bad.status_code == 400 and bad.json() == {"error": "unknown source"}

    created = _create_run(client, operator_token, "https://a.example")
    secret = "docker: permission denied /var/run/docker.sock token=abc123"
    with patch("control_plane.orchestrator._stop_worker", return_value=[secret]), \
         patch("control_plane.orchestrator._stop_run_tooling", return_value=[]):
        stopped = client.post(f"/api/runs/{created['run_id']}/stop", headers=h)
    assert stopped.json() == {"run_id": created["run_id"], "status": "stopped", "cleanup_incomplete": True}
    assert "docker" not in stopped.text

    # Resume failures are generic too.
    created2 = _create_run(client, operator_token, "https://b.example")
    with patch("control_plane.orchestrator.resume_run", side_effect=Exception("/Users/x/.ssh/id_rsa boom")):
        r = client.post("/api/restart-smith", headers=_headers(created2["token"]))
    assert r.status_code == 500 and r.json() == {"ok": False, "error": "could not resume the scan"}


def test_create_run_tells_the_operator_why_the_agent_did_not_start(monkeypatch, tmp_path):
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()

    with patch("subprocess.Popen", side_effect=FileNotFoundError(2, "No such file or directory: 'claude'")):
        response = client.post("/api/runs", json={"target": "https://a.example", "depth": "recon"},
                               headers=_headers(operator_token))

    assert response.status_code == 502
    error = response.json()["error"]
    assert "could not be started" in error and "No such file" not in error
    listed = client.get("/api/runs", headers=_headers(operator_token)).json()
    assert [r["status"] for r in listed] == ["failed"]


def _platform_with_one_scan(monkeypatch, tmp_path):
    """A platform with one running scan; its agent and tooling are never really touched."""
    from control_plane import orchestrator

    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr(core_paths, "RUNTIME_ROOT", tmp_path)
    stop_worker = MagicMock(return_value=[])
    monkeypatch.setattr(orchestrator, "_stop_worker", stop_worker)
    monkeypatch.setattr(orchestrator, "_stop_run_tooling", lambda run_id: [])
    client = TestClient(app)
    operator_token = dashboard_auth.mint_operator_token()
    created = _create_run(client, operator_token, "https://a.example")
    workdir = Path(client.get("/api/runs", headers=_headers(operator_token)).json()[0]["workdir"])
    # What the run's own tool server keeps on disk while the scan is open.
    (workdir / "session.json").write_text(json.dumps({"id": "sess-a", "status": "running"}), encoding="utf-8")
    return client, operator_token, created, workdir, stop_worker


def _run_statuses(client, operator_token):
    return [(r["run_id"], r["status"]) for r in client.get("/api/runs", headers=_headers(operator_token)).json()]


def test_complete_on_a_platform_scan_ends_that_scan(monkeypatch, tmp_path):
    """The Complete button on a platform scan used to finalise the platform's own
    (repo-root) session: the scan stayed open and came back as idle on refresh."""
    client, operator_token, created, workdir, stop_worker = _platform_with_one_scan(monkeypatch, tmp_path)
    run_id = created["run_id"]

    with patch("core.session.complete") as root_complete:
        response = client.post("/api/complete", json={"notes": "done for today"}, headers=_headers(created["token"]))

    assert response.status_code == 200
    assert response.json() == {"ok": True, "status": "complete", "run_id": run_id}
    root_complete.assert_not_called()                      # the repo-root scan is left alone
    assert stop_worker.call_count == 1                     # this scan's agent is stopped
    assert _run_statuses(client, operator_token) == [(run_id, "complete")]
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert (on_disk["status"], on_disk["stop_reason"], on_disk["notes"]) == (
        "complete", "operator_complete", "done for today")
    assert on_disk["id"] == "sess-a" and on_disk["finished"]
    # It stays ended: a completed scan is not resumed.
    resumed = client.post(f"/api/runs/{run_id}/resume", headers=_headers(created["token"])).json()
    assert resumed["resumed"] is False
    assert _run_statuses(client, operator_token) == [(run_id, "complete")]


def test_force_stop_on_a_platform_scan_stops_that_scans_agent(monkeypatch, tmp_path):
    client, operator_token, created, workdir, stop_worker = _platform_with_one_scan(monkeypatch, tmp_path)
    run_id = created["run_id"]

    # The single-scan force stop looks for ANY agent process on the machine.
    with patch("core.session.complete") as root_complete, \
            patch.object(api_server, "_live_pid_from_process_scan") as process_scan, \
            patch.object(api_server, "_kill_hung_smith") as kill:
        response = client.post("/api/force-stop", headers=_headers(created["token"]))

    assert response.status_code == 200
    assert response.json() == {"ok": True, "status": "stopped", "run_id": run_id}
    root_complete.assert_not_called()
    process_scan.assert_not_called()
    kill.assert_not_called()
    assert stop_worker.call_count == 1
    assert _run_statuses(client, operator_token) == [(run_id, "stopped")]
    assert json.loads((workdir / "session.json").read_text(encoding="utf-8"))["status"] == "stopped"


def test_pause_on_a_platform_scan_stops_its_agent_but_keeps_it_resumable(monkeypatch, tmp_path):
    """Pause is the reversible counterpart to Force stop: it stops this scan's
    agent and lands it in the resumable 'stopped' state (reason operator_pause),
    NOT a terminal 'complete'. The repo-root single scan is left untouched."""
    client, operator_token, created, workdir, stop_worker = _platform_with_one_scan(monkeypatch, tmp_path)
    run_id = created["run_id"]

    with patch("core.session.complete") as root_complete, \
            patch.object(api_server, "_live_pid_from_process_scan") as process_scan, \
            patch.object(api_server, "_kill_hung_smith") as kill:
        response = client.post("/api/pause", headers=_headers(created["token"]))

    assert response.status_code == 200
    assert response.json() == {"ok": True, "paused": True, "status": "stopped", "run_id": run_id}
    root_complete.assert_not_called()          # the repo-root single scan is left alone
    process_scan.assert_not_called()           # a run-scoped pause never scans for other agents
    kill.assert_not_called()
    assert stop_worker.call_count == 1         # this run's agent is stopped
    # 'stopped' (resumable), with the pause reason distinguishing it from a hard stop.
    assert _run_statuses(client, operator_token) == [(run_id, "stopped")]
    on_disk = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert on_disk["status"] == "stopped"
    assert on_disk["stop_reason"] == "operator_pause"


def test_pause_platform_scan_reports_incomplete_cleanup_and_db_errors(monkeypatch, tmp_path):
    """The two defensive branches of the platform-run pause: a teardown that
    left stragglers surfaces cleanup_incomplete, and a DB-unavailable orchestrator
    returns 503."""
    import control_plane.orchestrator as orch

    client, operator_token, created, workdir, stop_worker = _platform_with_one_scan(monkeypatch, tmp_path)
    run_id = created["run_id"]

    # Teardown left stragglers → cleanup_incomplete flag, still a 200 pause.
    with patch.object(orch, "pause_run",
                      return_value={"run_id": run_id, "status": "stopped", "cleanup_errors": ["docker rm failed"]}):
        r = client.post("/api/pause", headers=_headers(created["token"]))
    assert r.status_code == 200
    body = r.json()
    assert body["paused"] is True and body["status"] == "stopped" and body["cleanup_incomplete"] is True

    # Orchestrator DB down → 503, not a 500.
    with patch.object(orch, "pause_run", side_effect=RuntimeError("database unavailable")):
        r2 = client.post("/api/pause", headers=_headers(created["token"]))
    assert r2.status_code == 503
    assert r2.json()["ok"] is False


def test_complete_without_a_run_still_completes_the_single_scan(monkeypatch, tmp_path):
    """No run token (classic single-scan dashboard): the old behaviour is unchanged."""
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "0")
    client = TestClient(app)

    with patch("core.session.load_from_disk"), \
            patch("core.session.complete", return_value={"status": "complete"}) as root_complete:
        response = client.post("/api/complete", json={"notes": "done"})

    assert response.json() == {"ok": True, "status": "complete"}
    root_complete.assert_called_once_with("done")


def test_operator_can_delete_a_run_and_it_disappears(monkeypatch, tmp_path):
    """DELETE /api/runs/<id> tears the run down and drops it from the list."""
    client, operator_token, created, workdir, stop_worker = _platform_with_one_scan(monkeypatch, tmp_path)
    run_id = created["run_id"]

    deleted = client.delete(f"/api/runs/{run_id}", headers=_headers(operator_token))

    assert deleted.status_code == 200
    assert deleted.json() == {"ok": True, "run_id": run_id}
    assert stop_worker.call_count == 1                   # the run's agent is torn down
    assert _run_statuses(client, operator_token) == []  # gone from the list
    assert not workdir.exists()                          # working directory removed


def test_delete_run_rejects_a_foreign_run_token(monkeypatch, tmp_path):
    """A run-scoped token can delete its OWN run but not another's."""
    client, operator_token, created, _workdir, _stop = _platform_with_one_scan(monkeypatch, tmp_path)
    other = _create_run(client, operator_token, "https://b.example")

    forbidden = client.delete(f"/api/runs/{created['run_id']}", headers=_headers(other["token"]))

    assert forbidden.status_code == 403
    assert len(_run_statuses(client, operator_token)) == 2   # nothing was deleted


def test_delete_run_masks_runtime_errors(monkeypatch, tmp_path):
    """A teardown failure is reported as 503 without leaking the traceback."""
    client, operator_token, created, _workdir, _stop = _platform_with_one_scan(monkeypatch, tmp_path)
    with patch("control_plane.orchestrator.delete_run", side_effect=RuntimeError("db down")):
        response = client.delete(f"/api/runs/{created['run_id']}", headers=_headers(operator_token))
    assert response.status_code == 503
    assert response.json() == {"error": "service unavailable"}


def test_ending_a_run_survives_a_tunnel_cleanup_failure(monkeypatch, tmp_path):
    """Ending a run auto-cleans tunnels; if that cleanup raises it is swallowed so
    the scan still ends cleanly."""
    client, operator_token, created, _workdir, _stop = _platform_with_one_scan(monkeypatch, tmp_path)
    run_id = created["run_id"]
    with (
        patch("core.session.complete"),
        patch("core.api_server._cleanup_tunnels", new_callable=AsyncMock,
              side_effect=RuntimeError("tunnel boom")),
    ):
        response = client.post("/api/complete", json={"notes": "done"}, headers=_headers(created["token"]))
    assert response.status_code == 200
    assert response.json()["status"] == "complete"
    assert _run_statuses(client, operator_token) == [(run_id, "complete")]


# ── Per-run HIR render + respond (control-plane GO-DEEPER/SKIP dialog) ─────────

def _setup_run_with_session(monkeypatch, tmp_path, run_id: str, session_doc: dict):
    """A control-plane run whose workdir + DB snapshot both hold session_doc."""
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.setattr(core_paths, "RUNTIME_ROOT", tmp_path)
    workdir = tmp_path / "runs" / run_id
    (workdir / "logs").mkdir(parents=True, exist_ok=True)
    (workdir / "session.json").write_text(json.dumps(session_doc), encoding="utf-8")
    repo = db_store.get_repository()
    repo.upsert_run(run_id, {"run_id": run_id, "target": "https://t.example", "status": session_doc.get("status", "running")}, str(workdir))
    repo.save_snapshot(run_id, "session", session_doc)
    return workdir


_HIR_DOC = {
    "id": "sess-hir", "status": "intervention_required",
    "intervention": {
        "code": "HIR_STUCK_ON_TARGET",
        "situation": "Smith is stuck on http://t.example with no finding.",
        "options": ["HINT: give a payload", "SKIP: document and move on",
                    "DEEPER: approve going further", "ABORT_TARGET: drop this target"],
        "tried": ["ran 30 tools, no result"],
    },
}


def test_run_intervention_get_returns_the_hir(monkeypatch, tmp_path):
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir1", _HIR_DOC)
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    r = client.get("/api/runs/run-hir1/intervention", headers=_headers(token))
    assert r.status_code == 200
    body = r.json()
    assert body["active"] is True
    assert body["code"] == "HIR_STUCK_ON_TARGET"
    assert any("DEEPER" in o for o in body["options"])


def test_run_intervention_get_inactive_when_running(monkeypatch, tmp_path):
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir2", {"id": "s", "status": "running"})
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    r = client.get("/api/runs/run-hir2/intervention", headers=_headers(token))
    assert r.json() == {"active": False}


def test_run_intervention_get_active_on_unresolved_prompt_despite_running_status(monkeypatch, tmp_path):
    # The desync half-state: the worker/supervisor race flipped status back to 'running'
    # while an UNRESOLVED prompt is still waiting. The dialog must still render (keyed on the
    # prompt, not the status field) — otherwise the badge shows "paused" over an empty panel.
    half_state = {**_HIR_DOC, "status": "running"}
    assert half_state["intervention"].get("resolved_at") is None
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir-split", half_state)
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    r = client.get("/api/runs/run-hir-split/intervention", headers=_headers(token))
    body = r.json()
    assert body["active"] is True
    assert body["code"] == "HIR_STUCK_ON_TARGET"


def test_run_intervention_get_inactive_when_prompt_resolved(monkeypatch, tmp_path):
    # A RESOLVED prompt (resolved_at set) must NOT reactivate the dialog even if a stale
    # dict lingers — intervention_pending is False once resolved_at is populated.
    resolved = {"id": "s", "status": "running",
                "intervention": {**_HIR_DOC["intervention"], "resolved_at": "2026-01-01T00:00:00+00:00"}}
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir-resolved", resolved)
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    r = client.get("/api/runs/run-hir-resolved/intervention", headers=_headers(token))
    assert r.json() == {"active": False}


def test_run_intervention_respond_nonterminal_resumes_and_steers(monkeypatch, tmp_path):
    workdir = _setup_run_with_session(monkeypatch, tmp_path, "run-hir3", dict(_HIR_DOC))
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator.resume_run", return_value={"resumed": True, "pid": 1}) as rr:
        r = client.post("/api/runs/run-hir3/intervention/respond",
                        json={"choice": "DEEPER", "message": "try sqlmap with --risk 3"},
                        headers=_headers(token))
    assert r.status_code == 200 and r.json()["resumed"] is True
    # the worker is respawned immediately (not left for the supervisor's ~90s min-gap)
    assert rr.called and rr.call_args.args[0] == "run-hir3"
    assert r.json()["respawned"] is True
    # the run's own session.json is back to running with the intervention cleared + recorded
    doc = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    assert doc["status"] == "running" and doc["intervention"] is None
    assert doc["intervention_history"][-1]["resolution"]["choice"] == "DEEPER"
    # AND the runs-table row the supervisor keys on is updated too — otherwise the supervisor
    # sees a stale 'intervention_required' and never respawns the resolved run's dead worker.
    assert db_store.get_repository().get_run("run-hir3")["status"] == "running"
    # a RUN-SCOPED steering directive was queued for the worker
    directives = (db_store.get_repository().load_snapshot("run-hir3", "steering") or {}).get("directives", [])
    assert any("HUMAN RESPONSE" in d.get("message", "") and "DEEPER" in d.get("message", "") for d in directives)


def test_run_intervention_respond_terminal_ends_the_run(monkeypatch, tmp_path):
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir4", dict(_HIR_DOC))
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator._end_run", return_value={"status": "stopped"}) as end:
        r = client.post("/api/runs/run-hir4/intervention/respond",
                        json={"choice": "ABORT"}, headers=_headers(token))
    assert r.status_code == 200 and r.json()["completed"] is True
    end.assert_called_once()
    assert end.call_args.args[1:3] == ("stopped", "operator_abort")


def test_run_intervention_respond_colon_accept_partial_is_terminal(monkeypatch, tmp_path):
    """C3b: 'ACCEPT_PARTIAL:' (a colon-format option's derived choice) ends the run."""
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir-c3b", dict(_HIR_DOC))
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator._end_run", return_value={"status": "complete"}) as end:
        r = client.post("/api/runs/run-hir-c3b/intervention/respond",
                        json={"choice": "ACCEPT_PARTIAL:"}, headers=_headers(token))
    assert r.json()["completed"] is True
    assert end.call_args.args[1:3] == ("complete", "operator_accept_partial")


def test_run_intervention_respond_colon_accept_partial_flag_off_resumes(monkeypatch, tmp_path):
    from core.session import completion as C
    monkeypatch.setitem(C.FIX_FLAGS, "hir_emdash", False)
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir-c3b-off", dict(_HIR_DOC))
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator._end_run") as end, \
            patch("control_plane.orchestrator.resume_run", return_value={"resumed": False}):
        r = client.post("/api/runs/run-hir-c3b-off/intervention/respond",
                        json={"choice": "ACCEPT_PARTIAL:"}, headers=_headers(token))
    assert r.json()["resumed"] is True and not end.called


_SIGNOFF_DOC = {"id": "sess-so", "status": "intervention_required",
                "intervention": {"code": "HIR_COMPLETION_SIGNOFF", "situation": "ready",
                                 "options": ["COMPLETE — finalize", "KEEP_GOING — resume"]}}


@pytest.mark.parametrize("on", [True, False])
def test_run_intervention_respond_signoff_complete_label(monkeypatch, tmp_path, on):
    """C3c: COMPLETE on the sign-off HIR ends the run passed / operator_signoff (flag off: the
    S0 failed-force-complete label)."""
    from core.session import completion as C
    monkeypatch.setitem(C.FIX_FLAGS, "signoff_passed", on)
    run_id = f"run-so-{int(on)}"
    workdir = _setup_run_with_session(monkeypatch, tmp_path, run_id, json.loads(
        json.dumps(_SIGNOFF_DOC)))
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator._end_run", return_value={"status": "complete"}) as end:
        r = client.post(f"/api/runs/{run_id}/intervention/respond",
                        json={"choice": "COMPLETE"}, headers=_headers(token))
    assert r.json()["completed"] is True
    doc = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
    if on:
        assert end.call_args.args[1:3] == ("complete", "operator_signoff")
        assert doc.get("quality_gate") == "passed"
    else:
        assert end.call_args.args[1:3] == ("complete", "operator_accept_partial")
        assert "quality_gate" not in doc


def test_run_intervention_respond_requires_choice_or_message(monkeypatch, tmp_path):
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir5", dict(_HIR_DOC))
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    r = client.post("/api/runs/run-hir5/intervention/respond", json={}, headers=_headers(token))
    assert r.status_code == 400


def test_run_intervention_forbidden_for_a_different_runs_token(monkeypatch, tmp_path):
    _setup_run_with_session(monkeypatch, tmp_path, "run-hir6", dict(_HIR_DOC))
    # mint a token scoped to a DIFFERENT run
    from control_plane import orchestrator
    other_wd = tmp_path / "runs" / "run-other"
    other_wd.mkdir(parents=True, exist_ok=True)
    db_store.get_repository().upsert_run("run-other", {"run_id": "run-other", "target": "x", "status": "running"}, str(other_wd))
    other_token = orchestrator.mint_existing_run_token("run-other")["token"]
    client = TestClient(app)
    r = client.get("/api/runs/run-hir6/intervention", headers=_headers(other_token))
    assert r.status_code == 403


# ── Instant HTML report (GET /api/runs/<id>/report) ───────────────────────────

def _run_with_findings(monkeypatch, tmp_path, run_id: str) -> Path:
    workdir = _setup_run_with_session(
        monkeypatch, tmp_path, run_id,
        {"id": "s", "status": "complete", "target": "https://rep.example", "depth": "thorough"},
    )
    (workdir / "findings.json").write_text(json.dumps({"findings": [
        {"title": "SQL injection", "severity": "critical", "target": "https://rep.example/x"},
    ]}), encoding="utf-8")
    return workdir


def test_run_report_renders_html_for_operator(monkeypatch, tmp_path):
    _run_with_findings(monkeypatch, tmp_path, "run-rep1")
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    r = client.get("/api/runs/run-rep1/report", headers=_headers(token))
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert "Penetration Test Report" in r.text
    assert "SQL injection" in r.text
    assert "content-disposition" not in {k.lower() for k in r.headers}


def test_run_report_download_sets_attachment_header(monkeypatch, tmp_path):
    _run_with_findings(monkeypatch, tmp_path, "run-rep2")
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    r = client.get("/api/runs/run-rep2/report?download=1", headers=_headers(token))
    assert r.status_code == 200
    assert r.headers["content-disposition"].startswith("attachment; filename=")
    assert ".html" in r.headers["content-disposition"]


def test_run_report_forbidden_for_a_different_runs_token(monkeypatch, tmp_path):
    _run_with_findings(monkeypatch, tmp_path, "run-rep3")
    from control_plane import orchestrator
    other_wd = tmp_path / "runs" / "run-rep-other"
    other_wd.mkdir(parents=True, exist_ok=True)
    db_store.get_repository().upsert_run(
        "run-rep-other", {"run_id": "run-rep-other", "target": "x", "status": "running"}, str(other_wd))
    other_token = orchestrator.mint_existing_run_token("run-rep-other")["token"]
    r = TestClient(app).get("/api/runs/run-rep3/report", headers=_headers(other_token))
    assert r.status_code == 403


def test_run_report_404_on_unsafe_run_path(monkeypatch, tmp_path):
    _run_with_findings(monkeypatch, tmp_path, "run-rep4")
    from control_plane import orchestrator
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    with patch("control_plane.orchestrator._contained_workdir",
               side_effect=orchestrator.UnsafeRunPath("crafted")):
        r = client.get("/api/runs/run-rep4/report", headers=_headers(token))
    assert r.status_code == 404
    assert r.json() == {"error": "run not found"}


def test_run_report_masks_generation_failure(monkeypatch, tmp_path):
    # A broken report must 500 cleanly (and the log path sanitises the run id) —
    # never leak a traceback to the browser.
    _run_with_findings(monkeypatch, tmp_path, "run-rep5")
    client = TestClient(app)
    token = dashboard_auth.mint_operator_token()
    with patch("core.reporting.build_report_html", side_effect=RuntimeError("boom /etc/passwd")):
        r = client.get("/api/runs/run-rep5/report", headers=_headers(token))
    assert r.status_code == 500
    assert r.json() == {"error": "report generation failed"}
    assert "boom" not in r.text

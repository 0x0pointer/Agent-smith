"""Run-now / reschedule must go through the scheduler's single launch path:
claim -> create_run -> mark launched/failed, and stamp last_fired_at. A run-now
occurrence must never be left behind as a due 'scheduled' row that the tick fires
a second time."""
import threading

import pytest
from fastapi.testclient import TestClient

from control_plane import orchestrator
from control_plane import scheduler as S
from core import dashboard_auth
from core import db as db_store
from core.api_server import app


def _h(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.delenv("SMITH_SINGLE_RUN", raising=False)
    monkeypatch.setattr("control_plane.orchestrator.count_active_runs", lambda: 0)
    client = TestClient(app)
    return {"client": client, "token": dashboard_auth.mint_operator_token(),
            "repo": db_store.get_repository()}


# A one-shot schedule far in the future: its own occurrence is never due, so the
# only thing a real-clock tick() can fire is the run-now occurrence — the tests are
# independent of the wall clock (no weekly window that happens to be open).
_NEVER_DUE = {"target": "https://a.test", "depth": "standard", "schedule_kind": "once",
              "run_at": "2099-01-05T02:00:00+00:00"}


def _new_schedule(api):
    r = api["client"].post("/api/schedules", headers=_h(api["token"]), json=_NEVER_DUE)
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def _run_now(api, sid):
    return api["client"].post(f"/api/schedules/{sid}/run-now", headers=_h(api["token"]))


def test_concurrent_tick_does_not_double_launch_a_run_now(api, monkeypatch):
    """While run-now's create_run is in flight, a scheduler tick must not see the
    occurrence as due (nor recover it as an orphan) and launch it again."""
    sid = _new_schedule(api)
    calls = []

    def create_run(payload, **_kw):
        calls.append(payload)
        if len(calls) == 1:
            t = threading.Thread(target=S.tick)          # a tick lands mid-launch
            t.start()
            t.join()
        return {"run_id": f"run-{len(calls)}"}

    monkeypatch.setattr("control_plane.orchestrator.create_run", create_run)
    r = _run_now(api, sid)
    assert r.status_code == 201
    occ_id = r.json()["occurrence_id"]
    assert [c["scheduled_occurrence_id"] for c in calls].count(occ_id) == 1
    assert len(calls) == 1


@pytest.mark.parametrize("exc", [orchestrator.AtCapacityError("full"), RuntimeError("boom")])
def test_failed_run_now_leaves_no_due_occurrence(api, monkeypatch, exc):
    sid = _new_schedule(api)

    def create_run(payload, **_kw):
        raise exc

    monkeypatch.setattr("control_plane.orchestrator.create_run", create_run)
    r = _run_now(api, sid)
    assert r.status_code == 503
    repo = api["repo"]
    occs = repo.list_occurrences(schedule_id=sid)
    assert occs, "the run-now attempt is recorded"
    assert all(o["status"] != "scheduled" for o in occs if o["scheduled_for"] <= S.datetime.now(S.UTC).isoformat())

    # A later tick must not launch the operator's failed run-now behind their back.
    later = []
    monkeypatch.setattr("control_plane.orchestrator.create_run",
                        lambda p, **_kw: later.append(p) or {"run_id": "run-late"})
    S.tick()
    assert later == []


def test_run_now_stamps_last_fired_at(api, monkeypatch):
    sid = _new_schedule(api)
    monkeypatch.setattr("control_plane.orchestrator.create_run", lambda p, **_kw: {"run_id": "run-1"})
    assert api["repo"].get_schedule(sid).get("last_fired_at") in (None, "")
    r = _run_now(api, sid)
    assert r.status_code == 201
    assert api["repo"].get_schedule(sid)["last_fired_at"]
    occ = api["repo"].get_occurrence(r.json()["occurrence_id"])
    assert occ["status"] == "running" and occ["run_id"] == "run-1"


def test_capacity_error_message_is_surfaced_on_run_now(api, monkeypatch):
    """AtCapacityError carries an operator-safe message — return it (still 503)
    instead of the generic launch error."""
    sid = _new_schedule(api)

    def create_run(payload, **_kw):
        raise orchestrator.AtCapacityError("max parallel scans (2) reached")

    monkeypatch.setattr("control_plane.orchestrator.create_run", create_run)
    r = _run_now(api, sid)
    assert r.status_code == 503
    assert r.json()["error"] == "max parallel scans (2) reached"


def test_capacity_error_message_is_surfaced_on_reschedule(api, monkeypatch):
    sid = _new_schedule(api)
    monkeypatch.setattr("control_plane.orchestrator.create_run",
                        lambda p, **_kw: (_ for _ in ()).throw(RuntimeError("boom")))
    occ_id = _run_now(api, sid).json().get("occurrence_id")
    occ_id = occ_id or api["repo"].list_occurrences(schedule_id=sid)[0]["id"]

    def create_run(payload, **_kw):
        raise orchestrator.AtCapacityError("max parallel scans (2) reached")

    monkeypatch.setattr("control_plane.orchestrator.create_run", create_run)
    r = api["client"].post(f"/api/occurrences/{occ_id}/reschedule", headers=_h(api["token"]))
    assert r.status_code == 503
    assert r.json()["error"] == "max parallel scans (2) reached"


@pytest.mark.parametrize("status", ["limit_reached", "incomplete_with_unresolved_blockers"])
def test_occurrence_ends_when_its_run_ends_short_of_complete(api, monkeypatch, status):
    """These two end states were unmapped, so the occurrence stayed 'running' forever."""
    sid = _new_schedule(api)
    monkeypatch.setattr("control_plane.orchestrator.create_run", lambda p, **_kw: {"run_id": "run-end"})
    occ_id = _run_now(api, sid).json()["occurrence_id"]
    repo = api["repo"]
    repo.upsert_run("run-end", {"run_id": "run-end", "status": status}, "")
    S._reconcile(repo, S.datetime.now(S.UTC))
    assert repo.get_occurrence(occ_id)["status"] == "completed"

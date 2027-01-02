"""Scheduler HTTP API — operator CRUD, planner, producer enqueue + scoping."""
import pytest
from fastapi.testclient import TestClient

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
    client = TestClient(app)
    return {"client": client, "token": dashboard_auth.mint_operator_token(),
            "repo": db_store.get_repository(), "tmp": tmp_path}


def _once_body(**over):
    body = {"target": "https://a.test", "depth": "standard",
            "schedule_kind": "once", "run_at": "2027-03-21T02:00:00Z", "label": "release scan"}
    body.update(over)
    return body


def _weekly_body(**over):
    body = {"target": "https://a.test", "depth": "standard", "schedule_kind": "recurring",
            "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "02:00", "tz": "UTC"}}
    body.update(over)
    return body


# ── create / list / get ───────────────────────────────────────────────────────

def test_create_and_list_schedule(api):
    client, token = api["client"], api["token"]
    created = client.post("/api/schedules", headers=_h(token), json=_once_body()).json()
    assert created["id"].startswith("sch_")
    assert created["payload"]["target"] == "https://a.test" and created["producer"] == "operator"
    assert created["next_fire_at"].startswith("2027-03-21T02:00")
    assert "payload_json" not in created                       # raw columns are hidden

    listing = client.get("/api/schedules", headers=_h(token)).json()["schedules"]
    assert [s["id"] for s in listing] == [created["id"]]


def test_create_rejects_bad_scan_payload_and_bad_timing(api):
    client, token = api["client"], api["token"]
    assert client.post("/api/schedules", headers=_h(token),
                       json=_once_body(target="")).status_code == 400          # no target
    assert client.post("/api/schedules", headers=_h(token),
                       json={"target": "https://a.test", "schedule_kind": "recurring",
                             "recurrence": {"kind": "weekly"}}).status_code == 400   # no weekdays
    assert client.post("/api/schedules", headers=_h(token),
                       json=_once_body(run_at="not-a-date")).status_code == 400


def test_operator_can_schedule_codebase_only_scan(api):
    """An operator schedule may omit the target and give a codebase (white-box),
    exactly like New Scan; the codebase is persisted for fire time. Neither target
    nor codebase is still rejected."""
    client, token = api["client"], api["token"]
    code = api["tmp"] / "repo"
    code.mkdir()
    created = client.post("/api/schedules", headers=_h(token),
                          json=_once_body(target="", codebase=str(code)))
    assert created.status_code == 201
    assert created.json()["payload"]["codebase"]                               # persisted for fire time
    assert client.post("/api/schedules", headers=_h(token),
                       json=_once_body(target="")).status_code == 400          # neither given


def test_producer_proposal_cannot_schedule_codebase(api):
    """A producer proposal may not carry a codebase (an enqueuer must not make the
    scheduler probe the host filesystem): it is stripped, and a codebase-only proposal
    has no target left and is rejected."""
    client, token, repo = api["client"], api["token"], api["repo"]
    src = client.post("/api/producer-tokens", headers=_h(token), json={"producer": "source"}).json()["token"]
    # codebase-only proposal → no live target after strip → rejected
    assert client.post("/api/schedule", headers=_h(src),
                       json=_once_body(target="", codebase="/srv/app")).status_code == 400
    # a proposal WITH a target is accepted, but the codebase is stripped from the stored payload
    created = client.post("/api/schedule", headers=_h(src), json=_once_body(codebase="/srv/app"))
    assert created.status_code == 201
    assert "codebase" not in (repo.get_schedule(created.json()["id"])["payload"] or {})


def test_get_schedule_includes_occurrences(api):
    client, token, repo = api["client"], api["token"], api["repo"]
    sid = client.post("/api/schedules", headers=_h(token), json=_weekly_body()).json()["id"]
    repo.upsert_occurrence(sid, "2027-01-04T02:00:00+00:00")
    body = client.get(f"/api/schedules/{sid}", headers=_h(token)).json()
    assert body["schedule"]["id"] == sid
    assert body["occurrences"][0]["scheduled_for"] == "2027-01-04T02:00:00+00:00"
    assert client.get("/api/schedules/nope", headers=_h(token)).status_code == 404


# ── patch / delete ─────────────────────────────────────────────────────────────

def test_patch_pause_resume_and_grace(api):
    client, token = api["client"], api["token"]
    sid = client.post("/api/schedules", headers=_h(token), json=_weekly_body()).json()["id"]
    r = client.patch(f"/api/schedules/{sid}", headers=_h(token), json={"status": "paused", "grace_seconds": 3600})
    assert r.status_code == 200 and r.json()["schedule"]["status"] == "paused"
    assert r.json()["schedule"]["grace_seconds"] == 3600
    assert client.patch(f"/api/schedules/{sid}", headers=_h(token), json={"status": "bogus"}).status_code == 400
    assert client.patch(f"/api/schedules/{sid}", headers=_h(token), json={}).status_code == 400


def test_delete_archives_the_schedule(api):
    client, token, repo = api["client"], api["token"], api["repo"]
    sid = client.post("/api/schedules", headers=_h(token), json=_weekly_body()).json()["id"]
    assert client.delete(f"/api/schedules/{sid}", headers=_h(token)).json() == {"ok": True}
    assert repo.get_schedule(sid)["status"] == "archived"


# ── planner ─────────────────────────────────────────────────────────────────────

def test_planner_projects_and_overlays_persisted_status(api):
    client, token, repo = api["client"], api["token"], api["repo"]
    sid = client.post("/api/schedules", headers=_h(token), json=_weekly_body()).json()["id"]
    # mark one 2027 Monday as completed; the projection should show that status
    occ = repo.upsert_occurrence(sid, "2027-01-04T02:00:00+00:00")
    repo.set_occurrence(occ, status="completed", run_id="run-1")

    occ_list = client.get("/api/planner?year=2027", headers=_h(token)).json()["occurrences"]
    by_date = {o["scheduled_for"]: o for o in occ_list}
    assert by_date["2027-01-04T02:00:00+00:00"]["status"] == "completed"       # overlay wins
    assert by_date["2027-01-04T02:00:00+00:00"]["run_id"] == "run-1"
    # a future Monday with no persisted row is a projected 'scheduled'
    assert by_date["2027-01-11T02:00:00+00:00"]["status"] == "scheduled"
    assert all(o["target"] == "https://a.test" for o in occ_list)


# ── auth ────────────────────────────────────────────────────────────────────────

def test_operator_endpoints_are_operator_only(api):
    client = api["client"]
    run_token = dashboard_auth.mint_run_token("run-x")
    prod_token = dashboard_auth.mint_producer_token("source")
    for method, path in [("get", "/api/schedules"), ("post", "/api/schedules"),
                         ("get", "/api/planner"), ("get", "/api/proposals"),
                         ("post", "/api/producer-tokens")]:
        assert getattr(client, method)(path).status_code == 401               # no token
        assert getattr(client, method)(path, headers=_h(run_token)).status_code == 403
        assert getattr(client, method)(path, headers=_h(prod_token)).status_code == 403


# ── producer enqueue + scoping ───────────────────────────────────────────────────

def test_producer_can_enqueue_but_not_read_operator_schedules(api):
    client, token = api["client"], api["token"]
    mint = client.post("/api/producer-tokens", headers=_h(token), json={"producer": "source"})
    assert mint.status_code == 201
    src = mint.json()["token"]

    created = client.post("/api/schedule", headers=_h(src),
                          json=_once_body(dedupe_key="source:a.test:weekly"))
    assert created.status_code == 201 and created.json()["id"].startswith("sch_")

    # idempotent: same dedupe_key -> same row
    again = client.post("/api/schedule", headers=_h(src),
                        json=_once_body(dedupe_key="source:a.test:weekly"))
    assert again.json()["id"] == created.json()["id"]

    # the producer cannot read the operator's full list
    assert client.get("/api/schedules", headers=_h(src)).status_code == 403
    # but the operator sees exactly one source schedule
    srclist = [s for s in client.get("/api/schedules", headers=_h(token)).json()["schedules"]
               if s["producer"] == "source"]
    assert len(srclist) == 1 and srclist[0]["created_by"] == "source"


def test_producer_cannot_delete(api):
    """Deletion is operator-only (the dashboard); a producer token is refused."""
    client, token = api["client"], api["token"]
    src = client.post("/api/producer-tokens", headers=_h(token), json={"producer": "source"}).json()["token"]
    mine = client.post("/api/schedule", headers=_h(src), json=_once_body(dedupe_key="k")).json()["id"]
    # the producer cannot delete, even its own
    assert client.delete(f"/api/schedule/{mine}", headers=_h(src)).status_code == 403
    assert api["repo"].get_schedule(mine)["status"] == "proposed"          # untouched
    # the operator can
    assert client.delete(f"/api/schedules/{mine}", headers=_h(token)).json() == {"ok": True}
    assert api["repo"].get_schedule(mine)["status"] == "archived"


def test_revoke_producer_token_blocks_further_use(api):
    client, token = api["client"], api["token"]
    src = client.post("/api/producer-tokens", headers=_h(token), json={"producer": "source"}).json()["token"]
    assert client.post("/api/schedule", headers=_h(src), json=_once_body(dedupe_key="k")).status_code == 201
    assert client.delete("/api/producer-tokens/source", headers=_h(token)).json()["revoked"] == 1
    assert client.post("/api/schedule", headers=_h(src), json=_once_body(dedupe_key="k2")).status_code == 401


# ── run-now / reschedule (create_run mocked) ─────────────────────────────────────

def test_run_now_launches_immediately(api, monkeypatch):
    client, token, repo = api["client"], api["token"], api["repo"]
    calls = []
    monkeypatch.setattr("control_plane.orchestrator.create_run",
                        lambda payload, **_kw: calls.append(payload) or {"run_id": "run-9"})
    sid = client.post("/api/schedules", headers=_h(token), json=_weekly_body()).json()["id"]
    r = client.post(f"/api/schedules/{sid}/run-now", headers=_h(token))
    assert r.status_code == 201 and r.json()["run_id"] == "run-9"
    assert calls[0]["producer"] == "scheduler" and calls[0]["scheduled_occurrence_id"]
    occ = repo.get_occurrence(r.json()["occurrence_id"])
    assert occ["status"] == "running" and occ["run_id"] == "run-9"


def test_reschedule_relaunches_a_skipped_occurrence(api, monkeypatch):
    client, token, repo = api["client"], api["token"], api["repo"]
    monkeypatch.setattr("control_plane.orchestrator.create_run", lambda payload, **_kw: {"run_id": "run-10"})
    sid = client.post("/api/schedules", headers=_h(token), json=_weekly_body()).json()["id"]
    occ = repo.upsert_occurrence(sid, "2026-01-05T02:00:00+00:00")
    repo.set_occurrence(occ, status="skipped", skip_reason="missed window (> grace)")
    r = client.post(f"/api/occurrences/{occ}/reschedule", headers=_h(token))
    assert r.status_code == 201 and r.json()["run_id"] == "run-10"


def test_planner_does_not_project_before_a_schedule_existed(api):
    # A recurring schedule created now must not back-fill the past as "skipped".
    import datetime
    client, token = api["client"], api["token"]
    client.post("/api/schedules", headers=_h(token), json=_weekly_body())
    last_year = datetime.datetime.now(datetime.timezone.utc).year - 1
    next_year = datetime.datetime.now(datetime.timezone.utc).year + 1
    assert client.get(f"/api/planner?year={last_year}", headers=_h(token)).json()["occurrences"] == []
    assert len(client.get(f"/api/planner?year={next_year}", headers=_h(token)).json()["occurrences"]) > 0


# ── proposals: producer proposes → operator reviews / accepts ────────────────────

def _next_year():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).year + 1


def test_producer_post_creates_a_proposal_not_an_active_schedule(api):
    client, token = api["client"], api["token"]
    src = client.post("/api/producer-tokens", headers=_h(token), json={"producer": "source"}).json()["token"]
    r = client.post("/api/schedule", headers=_h(src),
                    json=_weekly_body(dedupe_key="src:a", reason="notes changed on a.test"))
    assert r.status_code == 201 and r.json()["status"] == "proposed"
    sid = r.json()["id"]
    assert api["repo"].get_schedule(sid)["status"] == "proposed"
    # a proposal is NOT on the planner (it lives in the Proposals tab until accepted)
    planner = client.get(f"/api/planner?year={_next_year()}", headers=_h(token)).json()["occurrences"]
    assert all(o["schedule_id"] != sid for o in planner)
    # the operator sees it under /api/proposals with its reason
    props = client.get("/api/proposals", headers=_h(token)).json()["proposals"]
    assert [p["id"] for p in props] == [sid]
    assert props[0]["reason"] == "notes changed on a.test" and props[0]["producer"] == "source"


def test_operator_accepts_a_proposal(api):
    client, token = api["client"], api["token"]
    src = client.post("/api/producer-tokens", headers=_h(token), json={"producer": "source"}).json()["token"]
    sid = client.post("/api/schedule", headers=_h(src), json=_weekly_body(dedupe_key="src:b")).json()["id"]
    acc = client.post(f"/api/schedules/{sid}/accept", headers=_h(token))
    assert acc.status_code == 200 and acc.json()["schedule"]["status"] == "active"
    assert api["repo"].get_schedule(sid)["status"] == "active"
    # no longer pending; it now projects onto the planner; a second accept is 409
    assert client.get("/api/proposals", headers=_h(token)).json()["proposals"] == []
    planner = client.get(f"/api/planner?year={_next_year()}", headers=_h(token)).json()["occurrences"]
    assert any(o["schedule_id"] == sid for o in planner)
    assert client.post(f"/api/schedules/{sid}/accept", headers=_h(token)).status_code == 409


def test_producer_can_read_minimal_plan(api):
    client, token = api["client"], api["token"]
    src = client.post("/api/producer-tokens", headers=_h(token), json={"producer": "source"}).json()["token"]
    client.post("/api/schedules", headers=_h(token),
                json=_weekly_body(max_cost_usd=15, label="op weekly"))     # operator's active schedule
    client.post("/api/schedule", headers=_h(src), json=_once_body(dedupe_key="src:c"))  # producer's proposal
    view = client.get("/api/schedule", headers=_h(src))
    assert view.status_code == 200
    data = view.json()
    # the committed plan is visible, but ONLY minimal fields (no budgets/scope/secrets)
    assert data["plan"]
    assert all(set(item) == {"scheduled_for", "target", "depth", "label", "status"} for item in data["plan"])
    # and the producer sees its own pending proposal
    assert data["proposals"] and data["proposals"][0]["producer"] == "source"


def test_patch_moves_a_one_off_and_edits_target(api):
    client, token = api["client"], api["token"]
    sid = client.post("/api/schedules", headers=_h(token), json=_once_body()).json()["id"]
    # "move" = change the date; next_fire_at follows
    r = client.patch(f"/api/schedules/{sid}", headers=_h(token), json={"run_at": "2027-06-15T03:00:00Z"})
    assert r.status_code == 200
    sched = r.json()["schedule"]
    assert sched["run_at"].startswith("2027-06-15T03:00")
    assert sched["next_fire_at"].startswith("2027-06-15T03:00")
    # edit a scan param in place
    r2 = client.patch(f"/api/schedules/{sid}", headers=_h(token), json={"target": "https://b.test"})
    assert r2.json()["schedule"]["payload"]["target"] == "https://b.test"


# ── duration-aware per-day capacity cap ───────────────────────────────────────

def test_day_cap_is_duration_aware(api, monkeypatch):
    """The per-day cap reserves a slot on EVERY day a scan spans, not just its start
    day. With cap=1 and no history, a thorough scan (3-day floor) started on the 20th
    fills the 20th–22nd, so a 1-day scan on the 21st is refused but the 23rd is free."""
    monkeypatch.setenv("SMITH_MAX_PARALLEL_SCANS", "1")
    client, token = api["client"], api["token"]
    # thorough has no history in a fresh DB -> 3-day floor span (20th, 21st, 22nd)
    r1 = client.post("/api/schedules", headers=_h(token),
                     json=_once_body(depth="thorough", run_at="2027-03-20T02:00:00Z"))
    assert r1.status_code == 201
    # a continuation day (21st) is full for a cap of 1
    r2 = client.post("/api/schedules", headers=_h(token),
                     json=_once_body(depth="standard", run_at="2027-03-21T02:00:00Z"))
    assert r2.status_code == 409 and "full" in r2.json()["error"].lower()
    # the day after the 3-day span (23rd) is free
    r3 = client.post("/api/schedules", headers=_h(token),
                     json=_once_body(depth="standard", run_at="2027-03-23T02:00:00Z"))
    assert r3.status_code == 201


def test_day_cap_counts_overlap_up_to_cap(api, monkeypatch):
    """With cap=2, two one-off scans may share a day; a third on that day is refused."""
    monkeypatch.setenv("SMITH_MAX_PARALLEL_SCANS", "2")
    client, token = api["client"], api["token"]
    day = "2027-04-10T02:00:00Z"
    assert client.post("/api/schedules", headers=_h(token),
                       json=_once_body(depth="standard", run_at=day)).status_code == 201
    assert client.post("/api/schedules", headers=_h(token),
                       json=_once_body(depth="standard", run_at=day)).status_code == 201
    third = client.post("/api/schedules", headers=_h(token),
                        json=_once_body(depth="standard", run_at=day))
    assert third.status_code == 409


def test_patch_move_respects_day_cap(api, monkeypatch):
    """Moving/editing a schedule onto a full day is refused; its own slot is excluded."""
    monkeypatch.setenv("SMITH_MAX_PARALLEL_SCANS", "1")
    client, token = api["client"], api["token"]
    a = client.post("/api/schedules", headers=_h(token),
                    json=_once_body(run_at="2027-05-01T02:00:00Z")).json()["id"]
    b = client.post("/api/schedules", headers=_h(token),
                    json=_once_body(run_at="2027-05-02T02:00:00Z")).json()["id"]
    # moving b onto the 1st collides with a -> 409
    assert client.patch(f"/api/schedules/{b}", headers=_h(token),
                        json={"run_at": "2027-05-01T02:00:00Z"}).status_code == 409
    # editing a in place on its own day is fine (self is excluded from the tally)
    assert client.patch(f"/api/schedules/{a}", headers=_h(token),
                        json={"label": "renamed", "run_at": "2027-05-01T02:00:00Z"}).status_code == 200


def test_recurring_schedules_are_not_day_capped(api, monkeypatch):
    monkeypatch.setenv("SMITH_MAX_PARALLEL_SCANS", "1")
    client, token = api["client"], api["token"]
    assert client.post("/api/schedules", headers=_h(token), json=_weekly_body()).status_code == 201
    assert client.post("/api/schedules", headers=_h(token), json=_weekly_body()).status_code == 201


def test_duration_estimates_endpoint(api):
    client, token = api["client"], api["token"]
    r = client.get("/api/scan-duration-estimates", headers=_h(token))
    assert r.status_code == 200
    data = r.json()
    est = data["estimates"]
    # known depths present, with per-depth floors on a fresh DB (no history)
    assert est["thorough"]["days"] == 3 and est["thorough"]["source"] == "default"
    assert est["danger"]["days"] == 3
    assert est["standard"]["days"] == 1 and est["recon"]["days"] == 1
    assert isinstance(data["max_parallel_scans"], int)


def test_duration_estimate_in_planner_item(api):
    client, token = api["client"], api["token"]
    client.post("/api/schedules", headers=_h(token),
                json=_once_body(depth="danger", run_at="2027-07-04T02:00:00Z"))
    occ = client.get("/api/planner?year=2027", headers=_h(token)).json()["occurrences"]
    danger = [o for o in occ if o["depth"] == "danger"]
    assert danger and danger[0]["est_days"] == 3


# ── notes + knowledge-vault (source) carried on a schedule ────────────────────

def test_schedule_persists_notes(api):
    client, token = api["client"], api["token"]
    created = client.post("/api/schedules", headers=_h(token),
                          json=_once_body(notes="test acct bob@a.test; focus checkout")).json()
    assert created["payload"]["notes"] == "test acct bob@a.test; focus checkout"
    # edit the notes in place
    r = client.patch(f"/api/schedules/{created['id']}", headers=_h(token),
                     json={"notes": "new notes"})
    assert r.status_code == 200
    assert r.json()["schedule"]["payload"]["notes"] == "new notes"
    # clearing the notes (empty) drops them
    r2 = client.patch(f"/api/schedules/{created['id']}", headers=_h(token), json={"notes": ""})
    assert "notes" not in r2.json()["schedule"]["payload"]


def test_schedule_rejects_overlong_notes(api):
    client, token = api["client"], api["token"]
    assert client.post("/api/schedules", headers=_h(token),
                       json=_once_body(notes="x" * 100000)).status_code == 400


def test_an_edit_with_an_invalid_status_stores_nothing(api):
    client, token = api["client"], api["token"]
    sid = client.post("/api/schedules", headers=_h(token), json=_once_body()).json()["id"]
    r = client.patch(f"/api/schedules/{sid}", headers=_h(token), json={"target": "https://b.test", "status": "bogus"})
    assert r.status_code == 400
    sched = client.get(f"/api/schedules/{sid}", headers=_h(token)).json()["schedule"]
    assert sched["payload"]["target"] != "https://b.test"

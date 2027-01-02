"""The scheduler tick: materialise, reconcile, fire — with a fake clock + fake create_run."""
import pytest

from control_plane import scheduler as S
from core.db.repository import DatabaseRepository
from core.scheduling.recurrence import parse_dt as dt


@pytest.fixture
def repo(tmp_path, monkeypatch):
    r = DatabaseRepository(f"sqlite:///{tmp_path / 's.db'}")
    monkeypatch.setattr("core.db.get_repository", lambda: r)
    return r


@pytest.fixture
def fired(repo, monkeypatch):
    """Capture create_run calls and register a 'running' run row for reconcile."""
    calls = []

    def fake_create_run(payload, **_kw):
        rid = f"run-{len(calls) + 1}"
        calls.append(payload)
        repo.create_run(rid, {"target": payload.get("target"), "status": "running",
                              "depth": payload.get("depth")}, f"/tmp/{rid}")
        return {"run_id": rid}

    monkeypatch.setattr("control_plane.orchestrator.create_run", fake_create_run)
    return calls


def _once(repo, target="https://a.test", run_at="2026-03-02T02:00:00+00:00", **over):
    return repo.create_schedule({"payload": {"target": target, "depth": "standard"},
                                 "schedule_kind": "once", "run_at": run_at, **over})


def _weekly(repo, target="https://a.test", **over):
    return repo.create_schedule({"payload": {"target": target, "depth": "standard"},
                                 "schedule_kind": "recurring",
                                 "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "02:00", "tz": "UTC"},
                                 **over})


# ── fire ────────────────────────────────────────────────────────────────────

def test_due_occurrence_fires_create_run(repo, fired):
    s = _once(repo)
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))
    occ = repo.list_occurrences(schedule_id=s["id"])[0]
    assert occ["status"] == "running" and occ["run_id"] == "run-1"
    assert len(fired) == 1
    assert fired[0]["producer"] == "scheduler" and fired[0]["scheduled_occurrence_id"] == occ["id"]
    assert repo.get_schedule(s["id"])["last_fired_at"]


def test_capacity_caps_concurrent_fires(repo, fired, monkeypatch):
    monkeypatch.setenv("SMITH_SCHEDULER_MAX_CONCURRENT", "1")
    _once(repo, target="https://a0.test")
    _once(repo, target="https://a1.test")
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))
    statuses = sorted(o["status"] for o in repo.list_occurrences())
    assert statuses == ["running", "scheduled"]      # one fired, one held for next tick
    assert len(fired) == 1


def test_past_grace_is_skipped_not_fired(repo, fired, monkeypatch):
    monkeypatch.setenv("SMITH_SCHEDULER_GRACE_SECONDS", "3600")   # 1h
    s = _once(repo)
    occ = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    S.tick(now=dt("2026-03-02T05:00:00+00:00"))        # 3h late
    row = repo.get_occurrence(occ)
    assert row["status"] == "skipped" and "missed window" in row["skip_reason"]
    assert len(fired) == 0


def test_paused_schedule_due_occurrence_is_canceled(repo, fired):
    s = _once(repo)
    occ = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    repo.update_schedule(s["id"], status="paused")
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))
    assert repo.get_occurrence(occ)["status"] == "canceled"
    assert len(fired) == 0


# ── reconcile ─────────────────────────────────────────────────────────────────

def test_reconcile_marks_completed(repo, fired):
    s = _once(repo)
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))        # fires run-1
    occ = repo.list_occurrences(schedule_id=s["id"])[0]
    repo.upsert_run("run-1", {"target": "https://a.test", "status": "completed", "depth": "standard"}, "/tmp/run-1")
    S.tick(now=dt("2026-03-02T03:00:00+00:00"))
    assert repo.get_occurrence(occ["id"])["status"] == "completed"


def test_reconcile_missing_run_marks_failed(repo, fired):
    s = _once(repo)
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))
    occ = repo.list_occurrences(schedule_id=s["id"])[0]
    repo.delete_run("run-1")
    S.tick(now=dt("2026-03-02T03:00:00+00:00"))
    row = repo.get_occurrence(occ["id"])
    assert row["status"] == "failed" and row["skip_reason"] == "run not found"


def test_queued_orphan_is_recovered(repo, fired):
    s = _once(repo)
    occ = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    repo.claim_occurrence(occ)                          # queued, no run_id (simulated crash)
    S.tick(now=dt("2026-03-02T01:00:00+00:00"))         # before the fire time, so it only resets
    assert repo.get_occurrence(occ)["status"] == "scheduled"
    assert len(fired) == 0


# ── materialise ───────────────────────────────────────────────────────────────

def test_materialise_fills_upcoming_recurring_occurrences(repo, fired):
    s = _weekly(repo)
    S.tick(now=dt("2026-03-01T00:00:00+00:00"))         # a Sunday
    days = {o["scheduled_for"][:10] for o in repo.list_occurrences(schedule_id=s["id"])}
    assert {"2026-03-02", "2026-03-09", "2026-03-16"} <= days   # upcoming Mondays
    assert repo.get_schedule(s["id"])["next_fire_at"].startswith("2026-03-02T02:00")


def test_invalid_rule_does_not_break_the_tick(repo, fired):
    # a recurring schedule with a broken recurrence must not stall materialise
    repo.create_schedule({"payload": {"target": "https://a.test", "depth": "standard"},
                          "schedule_kind": "recurring", "recurrence": {"kind": "weekly"}})  # no weekdays
    good = _once(repo)
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))          # must still fire the good one
    assert repo.list_occurrences(schedule_id=good["id"])[0]["status"] == "running"


def test_in_flight_claim_is_not_recovered_but_a_stale_one_is(repo, fired):
    """A claim stamped moments ago is a launch in flight (e.g. run-now's create_run
    in a worker thread) — resetting it would let fire launch it twice. Only a claim
    older than the stale threshold is a crash orphan."""
    s = _once(repo)
    occ = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    repo.claim_occurrence(occ, started_at="2026-03-02T02:00:00+00:00")
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))           # 30s later: in flight
    assert repo.get_occurrence(occ)["status"] == "queued" and len(fired) == 0
    S.tick(now=dt("2026-03-02T02:20:00+00:00"))           # 20 min later: stale -> recovered, fired
    assert repo.get_occurrence(occ)["status"] == "running" and len(fired) == 1


def test_crash_orphan_is_retried_within_a_short_grace(repo, fired):
    """A crash between claim and create_run must be retried inside the grace window,
    not sit 'queued' until the window has passed and then be skipped. With
    grace=300 the orphan must be recovered and fired well before 300s."""
    s = _once(repo, grace_seconds=300)
    occ = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    repo.claim_occurrence(occ, started_at="2026-03-02T02:00:00+00:00")   # then the process died
    S.tick(now=dt("2026-03-02T02:03:00+00:00"))           # 180s: stale, still inside grace
    o = repo.get_occurrence(occ)
    assert o["status"] == "running" and len(fired) == 1


def test_claim_stale_threshold_is_bounded_by_grace():
    assert S._claim_stale_seconds({"grace_seconds": 7200}, 7200) == S._CLAIM_STALE_SECONDS
    assert S._claim_stale_seconds({"grace_seconds": 100}, 7200) == 50
    assert S._claim_stale_seconds({"grace_seconds": 10}, 7200) == S._CLAIM_STALE_FLOOR_SECONDS


def test_capacity_defer_clears_the_claim_stamp(repo, monkeypatch):
    """When create_run reports capacity full the occurrence goes back to 'scheduled'
    — with no stale claim timestamp left on it."""
    from control_plane import orchestrator

    def full(payload, **_kw):
        raise orchestrator.AtCapacityError("full")

    monkeypatch.setattr("control_plane.orchestrator.create_run", full)
    s = _once(repo)
    S.tick(now=dt("2026-03-02T02:00:30+00:00"))
    occ = repo.list_occurrences(schedule_id=s["id"])[0]
    assert occ["status"] == "scheduled" and (occ.get("started_at") or "") == ""


def test_an_occurrence_whose_run_exists_never_launches_again(repo, fired):
    sch = _once(repo)
    now = dt("2026-03-02T02:00:00+00:00")
    occ = repo.upsert_occurrence(sch["id"], now.isoformat(), status="queued", started_at=now.isoformat())
    repo.upsert_run("run-x", {"run_id": "run-x", "status": "starting"}, "/tmp/run-x")
    repo.set_occurrence(occ, run_id="run-x")            # then the dashboard died
    S.tick(now)
    assert repo.get_occurrence(occ)["status"] == "queued"
    repo.upsert_run("run-x", {"run_id": "run-x", "status": "running"}, "/tmp/run-x")
    S.tick(now)
    assert repo.get_occurrence(occ)["status"] == "running"


def test_a_launch_that_died_halfway_is_reported_as_failed(repo, fired, tmp_path, monkeypatch):
    from core import paths
    monkeypatch.setattr(paths, "RUNTIME_ROOT", tmp_path)
    sch = _once(repo)
    occ = repo.upsert_occurrence(sch["id"], "2026-03-02T02:00:00+00:00", status="queued",
                                 started_at="2026-03-02T02:00:00+00:00")
    repo.upsert_run("run-x", {"run_id": "run-x", "target": "https://a.test", "status": "starting"}, "")
    repo.set_occurrence(occ, run_id="run-x")
    S.tick(dt("2026-03-02T02:11:00+00:00"))
    row = repo.get_occurrence(occ)
    assert row["status"] == "failed" and row["skip_reason"] == "launch interrupted"
    assert repo.get_run("run-x")["status"] == "failed" and fired == []

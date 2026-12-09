"""DatabaseRepository methods for the scan scheduler (schedules + occurrences)."""
import pytest

from core.db.repository import DatabaseRepository


@pytest.fixture
def repo(tmp_path):
    return DatabaseRepository(f"sqlite:///{tmp_path / 'sched.db'}")


def _sched(**over):
    base = {
        "producer": "operator", "label": "nightly", "payload": {"target": "https://a.test", "depth": "standard"},
        "schedule_kind": "recurring",
        "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "02:00", "tz": "UTC"},
        "grace_seconds": 7200,
    }
    base.update(over)
    return base


# ── schedules ────────────────────────────────────────────────────────────────

def test_create_and_get_schedule_round_trips_json(repo):
    created = repo.create_schedule(_sched())
    assert created["id"].startswith("sch_")
    got = repo.get_schedule(created["id"])
    assert got["payload"] == {"target": "https://a.test", "depth": "standard"}
    assert got["recurrence"]["weekdays"] == ["mon"]
    assert got["status"] == "active" and got["grace_seconds"] == 7200


def test_dedupe_key_makes_create_idempotent(repo):
    a = repo.create_schedule(_sched(producer="source", dedupe_key="src:a.test:weekly"))
    b = repo.create_schedule(_sched(producer="source", dedupe_key="src:a.test:weekly", label="changed"))
    assert a["id"] == b["id"]                       # same row, updated in place
    assert b["label"] == "changed"
    assert len(repo.list_schedules(producer="source")) == 1


def test_operator_schedules_without_dedupe_do_not_collide(repo):
    repo.create_schedule(_sched())
    repo.create_schedule(_sched())
    assert len(repo.list_schedules()) == 2          # NULL dedupe_key stays distinct


def test_list_schedules_filters_by_status_and_producer(repo):
    repo.create_schedule(_sched(producer="operator"))
    s = repo.create_schedule(_sched(producer="source", dedupe_key="k"))
    repo.update_schedule(s["id"], status="paused")
    assert len(repo.list_schedules(status="active")) == 1
    assert len(repo.list_schedules(producer="source")) == 1
    assert repo.list_schedules(status="paused")[0]["id"] == s["id"]


def test_update_schedule_changes_fields_and_payload(repo):
    s = repo.create_schedule(_sched())
    assert repo.update_schedule(s["id"], status="paused", next_fire_at="2026-03-09T02:00:00+00:00",
                                payload={"target": "https://b.test", "depth": "thorough"})
    got = repo.get_schedule(s["id"])
    assert got["status"] == "paused" and got["next_fire_at"] == "2026-03-09T02:00:00+00:00"
    assert got["payload"]["target"] == "https://b.test"
    assert repo.update_schedule(s["id"]) is False   # nothing to update


def test_delete_schedule_removes_its_occurrences(repo):
    s = repo.create_schedule(_sched())
    repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    repo.delete_schedule(s["id"])
    assert repo.get_schedule(s["id"]) is None
    assert repo.list_occurrences(schedule_id=s["id"]) == []


# ── occurrences ──────────────────────────────────────────────────────────────

def test_upsert_occurrence_is_idempotent(repo):
    s = repo.create_schedule(_sched())
    first = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    again = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    assert isinstance(first, int) and again is None
    assert len(repo.list_occurrences(schedule_id=s["id"])) == 1


def test_due_occurrences_returns_past_scheduled_oldest_first(repo):
    s = repo.create_schedule(_sched())
    repo.upsert_occurrence(s["id"], "2026-03-16T02:00:00+00:00")   # future
    repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")   # past
    repo.upsert_occurrence(s["id"], "2026-03-09T02:00:00+00:00")   # past
    done = repo.upsert_occurrence(s["id"], "2026-02-23T02:00:00+00:00")
    repo.set_occurrence(done, status="completed")                  # terminal, not due

    now = "2026-03-10T00:00:00+00:00"
    due = repo.due_occurrences(now)
    assert [o["scheduled_for"] for o in due] == [
        "2026-03-02T02:00:00+00:00", "2026-03-09T02:00:00+00:00"]


def test_claim_occurrence_is_atomic(repo):
    s = repo.create_schedule(_sched())
    occ = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    assert repo.claim_occurrence(occ) is True         # scheduled -> queued
    assert repo.claim_occurrence(occ) is False        # already claimed
    assert repo.get_occurrence(occ)["status"] == "queued"


def test_set_occurrence_updates_allowed_fields_only(repo):
    s = repo.create_schedule(_sched())
    occ = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    repo.set_occurrence(occ, status="running", run_id="run-x", started_at="2026-03-02T02:00:01+00:00")
    repo.set_occurrence(occ, bogus="ignored")
    row = repo.get_occurrence(occ)
    assert row["status"] == "running" and row["run_id"] == "run-x"
    assert "bogus" not in row


def test_occurrences_between_is_window_bounded(repo):
    s = repo.create_schedule(_sched())
    for d in ("2026-02-28", "2026-03-02", "2026-03-30", "2026-04-02"):
        repo.upsert_occurrence(s["id"], f"{d}T02:00:00+00:00")
    got = repo.occurrences_between("2026-03-01T00:00:00+00:00", "2026-03-31T23:59:59+00:00")
    assert [o["scheduled_for"][:10] for o in got] == ["2026-03-02", "2026-03-30"]


def test_count_scheduler_active_runs(repo):
    s = repo.create_schedule(_sched())
    a = repo.upsert_occurrence(s["id"], "2026-03-02T02:00:00+00:00")
    b = repo.upsert_occurrence(s["id"], "2026-03-09T02:00:00+00:00")
    c = repo.upsert_occurrence(s["id"], "2026-03-16T02:00:00+00:00")
    repo.set_occurrence(a, status="running")
    repo.claim_occurrence(b)                          # -> queued
    repo.set_occurrence(c, status="completed")
    assert repo.count_scheduler_active_runs() == 2     # running + queued, not completed/scheduled

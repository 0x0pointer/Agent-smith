"""control_plane.schedules: the schedule rules, without HTTP."""
from datetime import datetime, timedelta, timezone

import pytest

from control_plane import schedules
from core import db
from core.scheduling.recurrence import RecurrenceError

DAY = datetime(2031, 5, 5, 9, tzinfo=timezone.utc)


@pytest.fixture
def repo(monkeypatch, tmp_path):
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setenv("SMITH_MAX_PARALLEL_SCANS", "1")
    monkeypatch.delenv("SMITH_SCHEDULER_GRACE_SECONDS", raising=False)
    return db.get_repository()


def _once(when, **body):
    return schedules.build({"target": "https://t.example", "depth": "recon", "schedule_kind": "once",
                            "run_at": when.isoformat(), **body}, "operator", "")


def test_a_full_day_refuses_a_new_scan_and_a_move(repo):
    schedules.create(repo, _once(DAY), day_cap=True)
    with pytest.raises(schedules.DayFullError, match="max 1 in parallel"):
        schedules.create(repo, _once(DAY), day_cap=True)
    other = schedules.create(repo, _once(DAY + timedelta(days=20)), day_cap=True)
    with pytest.raises(schedules.DayFullError):
        schedules.edit(repo, other, {"run_at": DAY.isoformat()})
    schedules.edit(repo, other, {"label": "renamed", "depth": "recon"})        # not blocked by itself
    assert repo.get_schedule(other["id"])["label"] == "renamed"


def test_an_invalid_edit_stores_nothing(repo):
    sched = schedules.create(repo, _once(DAY))
    with pytest.raises(ValueError):
        schedules.edit(repo, sched, {"depth": "bogus"})
    assert repo.get_schedule(sched["id"])["payload"]["depth"] == "recon"
    assert issubclass(RecurrenceError, ValueError)          # what the routes catch


def test_the_planner_uses_the_grace_the_tick_uses(repo, monkeypatch):
    """A schedule with no grace of its own gets the configured default in both places."""
    sched = repo.create_schedule({**_once(DAY), "grace_seconds": 0})
    later = DAY + timedelta(hours=3)
    monkeypatch.setattr(repo, "list_schedules", lambda **k: [
        {**_once(DAY), "id": sched["id"], "grace_seconds": 0}])
    assert [o["status"] for o in schedules.planner(repo, 2031, later)] == ["skipped"]
    monkeypatch.setenv("SMITH_SCHEDULER_GRACE_SECONDS", str(6 * 3600))
    assert [o["status"] for o in schedules.planner(repo, 2031, later)] == ["scheduled"]


def test_moving_a_scan_forgets_its_old_time(repo):
    """The tick materialises fires ahead of time; a moved scan must not also run at the old one."""
    sched = schedules.create(repo, _once(DAY))
    repo.upsert_occurrence(sched["id"], DAY.isoformat())
    ran = repo.upsert_occurrence(sched["id"], (DAY - timedelta(days=9)).isoformat(), status="completed")
    schedules.edit(repo, sched, {"label": "renamed", "target": "https://u.example"})
    assert len(repo.list_occurrences(schedule_id=sched["id"])) == 2        # the timing did not change
    schedules.edit(repo, repo.get_schedule(sched["id"]), {"run_at": (DAY + timedelta(days=3)).isoformat()})
    assert [o["id"] for o in repo.list_occurrences(schedule_id=sched["id"])] == [ran]
    assert repo.get_schedule(sched["id"])["run_at"].startswith("2031-05-08")

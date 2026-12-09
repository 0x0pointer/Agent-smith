"""Per-depth scan-duration estimator: floor + p90-from-history capacity model."""
from datetime import datetime, timedelta, timezone

from core.scheduling import duration

UTC = timezone.utc


class _FakeRepo:
    def __init__(self, runs):
        self._runs = runs

    def list_runs(self):
        return self._runs


def _run(depth, hours, status="completed", start=None):
    s = start or datetime(2026, 1, 1, tzinfo=UTC)
    return {"depth": depth, "status": status,
            "created_at": s.isoformat(),
            "updated_at": (s + timedelta(hours=hours)).isoformat()}


def test_no_history_uses_floors():
    stats = duration.duration_stats(_FakeRepo([]))
    assert stats["recon"]["days"] == 1 and stats["recon"]["source"] == "default"
    assert stats["standard"]["days"] == 1
    assert stats["thorough"]["days"] == 3 and stats["thorough"]["source"] == "default"
    assert stats["danger"]["days"] == 3
    assert duration.estimate_days("danger", stats=stats) == 3


def test_short_history_held_to_floor():
    # The real data: four danger scans, two early-aborted. p90 ~1.5 days, under the
    # 3-day floor -> the floor wins and the estimate stays 3 (source 'floor').
    runs = [_run("danger", 5.8, status="stopped"), _run("danger", 6.0, status="stopped"),
            _run("danger", 21.0, status="stopped"), _run("danger", 42.8, status="complete")]
    stats = duration.duration_stats(_FakeRepo(runs))
    d = stats["danger"]
    assert d["days"] == 3 and d["source"] == "floor"
    assert d["samples"] == 4
    assert d["longest_hours"] == 42.8            # surfaced for transparency


def test_long_history_raises_above_floor():
    # Thorough scans that really take ~5 days -> p90 raises the span above the 3 floor.
    runs = [_run("thorough", 24 * 5, status="stopped") for _ in range(5)]
    stats = duration.duration_stats(_FakeRepo(runs))
    assert stats["thorough"]["days"] == 5 and stats["thorough"]["source"] == "observed"


def test_failed_runs_excluded():
    runs = [_run("standard", 2, status="failed") for _ in range(10)]
    stats = duration.duration_stats(_FakeRepo(runs))
    # nothing counted -> stays at the floor, source 'default'
    assert stats["standard"]["days"] == 1 and stats["standard"]["source"] == "default"
    assert stats["standard"]["samples"] == 0


def test_p90_ignores_single_outlier():
    # One freak 20-day run among nine ~1-day runs must not blow the estimate up the way
    # the max would; p90 keeps it bounded near the bulk.
    runs = [_run("standard", 24, status="completed") for _ in range(9)]
    runs.append(_run("standard", 24 * 20, status="completed"))
    stats = duration.duration_stats(_FakeRepo(runs))
    assert stats["standard"]["days"] <= 3        # p90 ~ a couple of days, not 20


def test_clamped_to_max():
    runs = [_run("danger", 24 * 60, status="stopped") for _ in range(5)]
    stats = duration.duration_stats(_FakeRepo(runs))
    assert stats["danger"]["days"] == 14         # _MAX_DAYS clamp


def test_min_samples_threshold():
    # Two long runs is under _MIN_SAMPLES (3) -> floor, but the longest is surfaced.
    runs = [_run("standard", 24 * 4, status="completed") for _ in range(2)]
    stats = duration.duration_stats(_FakeRepo(runs))
    assert stats["standard"]["days"] == 1 and stats["standard"]["source"] == "default"
    assert stats["standard"]["longest_hours"] == 96.0

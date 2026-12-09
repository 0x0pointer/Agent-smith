"""Unit tests for the scheduler's recurrence maths (pure, no DB, no clock)."""
from datetime import datetime, timezone

import pytest

from core.scheduling import recurrence as R

UTC = timezone.utc


def _dt(s):
    return R.parse_dt(s)


# ── once ──────────────────────────────────────────────────────────────────────

def test_once_fires_only_inside_the_window():
    sch = {"schedule_kind": "once", "run_at": "2026-03-21T02:00:00Z"}
    inside = R.occurrences_between(sch, _dt("2026-03-01T00:00:00Z"), _dt("2026-04-01T00:00:00Z"))
    assert [t.isoformat() for t in inside] == ["2026-03-21T02:00:00+00:00"]
    assert R.occurrences_between(sch, _dt("2026-04-02T00:00:00Z"), _dt("2026-05-01T00:00:00Z")) == []


# ── daily ─────────────────────────────────────────────────────────────────────

def test_daily_enumerates_each_day_at_the_wall_time():
    sch = {"schedule_kind": "recurring", "recurrence": {"kind": "daily", "time": "12:00", "tz": "UTC"}}
    occ = R.occurrences_between(sch, _dt("2026-03-10T00:00:00Z"), _dt("2026-03-16T00:00:00Z"))
    assert [t.day for t in occ] == [10, 11, 12, 13, 14, 15]      # 16@12:00 is past the inclusive hi
    assert all(t.hour == 12 for t in occ)


# ── weekly ────────────────────────────────────────────────────────────────────

def test_weekly_matches_the_named_weekdays():
    sch = {"schedule_kind": "recurring",
           "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "01:00", "tz": "UTC"}}
    occ = R.occurrences_between(sch, _dt("2026-03-01T00:00:00Z"), _dt("2026-03-31T23:59:59Z"))
    assert [t.day for t in occ] == [2, 9, 16, 23, 30]           # Mondays in March 2026
    assert all(t.weekday() == 0 and t.hour == 1 for t in occ)


def test_weekly_handles_multiple_days():
    sch = {"schedule_kind": "recurring",
           "recurrence": {"kind": "weekly", "weekdays": ["mon", "thu"], "time": "00:00", "tz": "UTC"}}
    occ = R.occurrences_between(sch, _dt("2026-03-01T00:00:00Z"), _dt("2026-03-14T23:59:59Z"))
    # Mon 2, Thu 5, Mon 9, Thu 12
    assert [t.day for t in occ] == [2, 5, 9, 12]


# ── monthly (with month-end clamp) ──────────────────────────────────────────────

def test_monthly_clamps_day_31_to_the_month_end():
    sch = {"schedule_kind": "recurring",
           "recurrence": {"kind": "monthly", "day_of_month": 31, "time": "00:00", "tz": "UTC"}}
    occ = R.occurrences_between(sch, _dt("2026-01-01T00:00:00Z"), _dt("2026-03-31T23:59:59Z"))
    assert [(t.month, t.day) for t in occ] == [(1, 31), (2, 28), (3, 31)]   # Feb clamps to 28


# ── until bound ─────────────────────────────────────────────────────────────────

def test_until_truncates_the_series():
    sch = {"schedule_kind": "recurring",
           "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "01:00", "tz": "UTC",
                          "until": "2026-03-16T00:00:00Z"}}
    occ = R.occurrences_between(sch, _dt("2026-03-01T00:00:00Z"), _dt("2026-04-30T00:00:00Z"))
    assert [t.day for t in occ] == [2, 9]      # 16@01:00 is after the until bound


# ── timezone / DST ──────────────────────────────────────────────────────────────

def test_weekly_in_a_dst_zone_anchors_to_local_wall_time():
    # 02:00 America/New_York is 07:00 UTC in winter (EST) and 06:00 UTC in summer (EDT).
    sch = {"schedule_kind": "recurring",
           "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "02:00", "tz": "America/New_York"}}
    winter = R.occurrences_between(sch, _dt("2026-01-05T00:00:00Z"), _dt("2026-01-05T23:59:59Z"))
    summer = R.occurrences_between(sch, _dt("2026-07-06T00:00:00Z"), _dt("2026-07-06T23:59:59Z"))
    assert winter[0].isoformat() == "2026-01-05T07:00:00+00:00"   # EST
    assert summer[0].isoformat() == "2026-07-06T06:00:00+00:00"   # EDT


def test_bad_timezone_falls_back_to_utc():
    sch = {"schedule_kind": "recurring",
           "recurrence": {"kind": "daily", "time": "03:00", "tz": "Not/AZone"}}
    occ = R.occurrences_between(sch, _dt("2026-03-10T00:00:00Z"), _dt("2026-03-10T23:59:59Z"))
    assert occ[0].isoformat() == "2026-03-10T03:00:00+00:00"


# ── next_fire_at ────────────────────────────────────────────────────────────────

def test_next_fire_at_returns_the_first_future_occurrence():
    sch = {"schedule_kind": "recurring",
           "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "01:00", "tz": "UTC"}}
    nxt = R.next_fire_at(sch, _dt("2026-03-03T00:00:00Z"))   # a Tuesday
    assert nxt.isoformat() == "2026-03-09T01:00:00+00:00"    # the next Monday


def test_next_fire_at_none_for_a_past_one_off():
    sch = {"schedule_kind": "once", "run_at": "2026-01-01T00:00:00Z"}
    assert R.next_fire_at(sch, _dt("2026-06-01T00:00:00Z")) is None


# ── validation ──────────────────────────────────────────────────────────────────

def test_validate_accepts_good_rules():
    R.validate({"schedule_kind": "once", "run_at": "2026-03-21T02:00:00Z"})
    R.validate({"schedule_kind": "recurring", "recurrence": {"kind": "weekly", "weekdays": ["mon"], "time": "02:00"}})
    R.validate({"schedule_kind": "recurring", "recurrence": {"kind": "monthly", "day_of_month": 15, "time": "00:00"}})
    R.validate({"schedule_kind": "recurring", "recurrence": {"kind": "cron", "cron": "0 2 * * 1"}})


@pytest.mark.parametrize("sch", [
    {"schedule_kind": "once"},                                                      # no run_at
    {"schedule_kind": "once", "run_at": "not-a-date"},
    {"schedule_kind": "nope"},
    {"schedule_kind": "recurring"},                                                 # no recurrence
    {"schedule_kind": "recurring", "recurrence": {"kind": "weekly"}},               # no weekdays
    {"schedule_kind": "recurring", "recurrence": {"kind": "weekly", "weekdays": ["funday"], "time": "02:00"}},
    {"schedule_kind": "recurring", "recurrence": {"kind": "monthly", "day_of_month": 40, "time": "00:00"}},
    {"schedule_kind": "recurring", "recurrence": {"kind": "daily", "time": "99:00"}},
    {"schedule_kind": "recurring", "recurrence": {"kind": "cron", "cron": "0 2 * *"}},   # 4 fields
])
def test_validate_rejects_bad_rules(sch):
    with pytest.raises(R.RecurrenceError):
        R.validate(sch)


# ── cron (best-effort) ───────────────────────────────────────────────────────────

def test_cron_is_accepted_and_materialises_when_croniter_is_present():
    sch = {"schedule_kind": "recurring", "recurrence": {"kind": "cron", "cron": "0 2 * * 1", "tz": "UTC"}}
    R.validate(sch)   # never raises for a well-formed 5-field expression
    occ = R.occurrences_between(sch, _dt("2026-03-01T00:00:00Z"), _dt("2026-03-31T23:59:59Z"))
    try:
        import croniter  # noqa: F401
    except Exception:
        assert occ == []            # deferred without the lib
    else:
        assert [t.day for t in occ] == [2, 9, 16, 23, 30] and all(t.hour == 2 for t in occ)

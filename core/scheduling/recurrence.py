"""Recurrence maths for the scan scheduler.

Pure functions: given a schedule's rule, produce the concrete UTC datetimes it
should fire at within a window. No DB, no clock side effects (``now`` is passed
in), so every path is unit-testable.

A schedule is a plain dict:

    {
      "schedule_kind": "once" | "recurring",
      "run_at":        "2026-03-21T02:00:00Z",         # once
      "recurrence": {                                   # recurring
         "kind":        "daily" | "weekly" | "monthly" | "cron",
         "time":        "02:00",                        # local wall time, HH:MM
         "tz":          "UTC",                          # IANA zone; anchors DST
         "weekdays":    ["mon", "thu"],                 # weekly
         "day_of_month": 1,                             # monthly (clamped to month end)
         "cron":        "0 2 * * 1",                    # cron (best-effort; see below)
         "until":       "2026-12-31T23:59:59Z"          # optional end bound
      }
    }

Timezone policy (approved default): everything is stored and compared in **UTC**.
A recurrence carries a ``tz`` so weekly/monthly/cron anchor to a real local wall
time and stay correct across DST; each local fire is converted to UTC here.

Cron needs ``croniter``; when it is not installed, cron schedules validate (so the
model is ready) but produce no occurrences — the UI exposes cron as a fast-follow.
"""
from __future__ import annotations

import calendar
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

UTC = timezone.utc

# Safety cap so a pathological window / rule can never spin forever.
MAX_OCCURRENCES = 1000

_WEEKDAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
_KINDS = {"daily", "weekly", "monthly", "cron"}


class RecurrenceError(ValueError):
    """A schedule's rule is malformed."""


# ── parsing ───────────────────────────────────────────────────────────────────

def parse_dt(value) -> datetime | None:
    """Parse an ISO-8601 string to an aware UTC datetime. Naive input is assumed
    UTC. Returns None for empty/unparseable input."""
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    s = str(value or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _parse_hm(value) -> tuple[int, int]:
    s = str(value or "00:00").strip()
    try:
        hh, mm = s.split(":")[:2] if ":" in s else (s, "0")
        h, m = int(hh), int(mm)
    except (ValueError, TypeError):
        raise RecurrenceError(f"invalid time {value!r} (want HH:MM)") from None
    if not (0 <= h <= 23 and 0 <= m <= 59):
        raise RecurrenceError(f"time out of range: {value!r}")
    return h, m


def _zone(name) -> ZoneInfo:
    try:
        return ZoneInfo(str(name or "UTC"))
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        return ZoneInfo("UTC")


def _weekday_set(values) -> set[int]:
    if not isinstance(values, (list, tuple)) or not values:
        raise RecurrenceError("weekly recurrence needs a non-empty 'weekdays' list")
    out: set[int] = set()
    for v in values:
        key = str(v or "").strip().lower()[:3]
        if key not in _WEEKDAYS:
            raise RecurrenceError(f"unknown weekday {v!r}")
        out.add(_WEEKDAYS[key])
    return out


# ── validation ─────────────────────────────────────────────────────────────────

def validate(schedule: dict) -> None:
    """Raise RecurrenceError if the schedule's timing is malformed. Called at
    create/edit time so a bad rule never reaches the firing loop."""
    if not isinstance(schedule, dict):
        raise RecurrenceError("schedule must be an object")
    kind = str(schedule.get("schedule_kind") or "once").strip()
    if kind == "once":
        if parse_dt(schedule.get("run_at")) is None:
            raise RecurrenceError("one-off schedule needs a valid 'run_at'")
        return
    if kind != "recurring":
        raise RecurrenceError(f"unknown schedule_kind {kind!r}")
    rec = schedule.get("recurrence")
    if not isinstance(rec, dict):
        raise RecurrenceError("recurring schedule needs a 'recurrence' object")
    rkind = str(rec.get("kind") or "").strip()
    if rkind not in _KINDS:
        raise RecurrenceError(f"unknown recurrence kind {rkind!r}")
    _zone(rec.get("tz"))
    if rec.get("until") is not None and parse_dt(rec.get("until")) is None:
        raise RecurrenceError("invalid 'until'")
    if rkind == "cron":
        _validate_cron(str(rec.get("cron") or ""))
        return
    _parse_hm(rec.get("time"))
    if rkind == "weekly":
        _weekday_set(rec.get("weekdays"))
    elif rkind == "monthly":
        dom = rec.get("day_of_month", 1)
        if not isinstance(dom, int) or isinstance(dom, bool) or not (1 <= dom <= 31):
            raise RecurrenceError("monthly recurrence needs day_of_month in 1..31")


def _validate_cron(expr: str) -> None:
    expr = expr.strip()
    if len(expr.split()) != 5:
        raise RecurrenceError("cron must be a 5-field expression")
    try:
        from croniter import croniter  # noqa: F401
    except Exception:
        return  # croniter not installed: accept the rule, materialise later
    from croniter import croniter as _c
    if not _c.is_valid(expr):
        raise RecurrenceError(f"invalid cron expression: {expr!r}")


# ── occurrence computation ───────────────────────────────────────────────────

def occurrences_between(schedule: dict, lo: datetime, hi: datetime,
                        cap: int = MAX_OCCURRENCES) -> list[datetime]:
    """Every UTC datetime this schedule fires at with ``lo <= t <= hi``, ascending.

    Used by both the firing tick (a narrow window around now) and the planner (a
    whole year). Deterministic; ``now`` never read here.
    """
    lo = lo.astimezone(UTC) if lo.tzinfo else lo.replace(tzinfo=UTC)
    hi = hi.astimezone(UTC) if hi.tzinfo else hi.replace(tzinfo=UTC)
    if hi < lo:
        return []

    kind = str(schedule.get("schedule_kind") or "once").strip()
    if kind == "once":
        dt = parse_dt(schedule.get("run_at"))
        return [dt] if dt is not None and lo <= dt <= hi else []

    rec = schedule.get("recurrence") or {}
    rkind = str(rec.get("kind") or "").strip()
    until = parse_dt(rec.get("until"))
    if until is not None and until < hi:
        hi = until
    if hi < lo:
        return []

    if rkind == "cron":
        return _cron_occurrences(str(rec.get("cron") or ""), _zone(rec.get("tz")), lo, hi, cap)

    tz = _zone(rec.get("tz"))
    h, m = _parse_hm(rec.get("time"))
    weekdays = _weekday_set(rec.get("weekdays")) if rkind == "weekly" else None
    dom = int(rec.get("day_of_month", 1)) if rkind == "monthly" else None

    # Iterate calendar days in the schedule's own tz (pad one day each side so a
    # fire whose UTC lands inside [lo,hi] but whose local date sits just outside
    # is not missed), then convert each candidate's wall time to UTC and filter.
    start = (lo.astimezone(tz).date() - timedelta(days=1))
    end = (hi.astimezone(tz).date() + timedelta(days=1))
    out: list[datetime] = []
    day = start
    while day <= end and len(out) < cap:
        if _day_matches(rkind, day, weekdays, dom):
            local = datetime(day.year, day.month, day.day, h, m, tzinfo=tz)
            t = local.astimezone(UTC)
            if lo <= t <= hi:
                out.append(t)
        day += timedelta(days=1)
    out.sort()
    return out


def _day_matches(rkind: str, day, weekdays, dom) -> bool:
    if rkind == "daily":
        return True
    if rkind == "weekly":
        return day.weekday() in weekdays
    if rkind == "monthly":
        last = calendar.monthrange(day.year, day.month)[1]
        return day.day == min(dom, last)       # clamp 31 -> 28/30 for short months
    return False


def _cron_occurrences(expr: str, tz, lo: datetime, hi: datetime, cap: int) -> list[datetime]:
    try:
        from croniter import croniter
    except Exception:
        return []     # deferred: no croniter installed
    base = lo.astimezone(tz)
    itr = croniter(expr.strip(), base)
    out: list[datetime] = []
    while len(out) < cap:
        nxt = itr.get_next(datetime)          # tz-aware (base is aware)
        t = nxt.astimezone(UTC)
        if t > hi:
            break
        if t >= lo:
            out.append(t)
    return out


def next_fire_at(schedule: dict, after: datetime, horizon_days: int = 400) -> datetime | None:
    """The first occurrence strictly after ``after`` (within a bounded lookahead),
    or None. Powers the ``next_fire_at`` column / the queue's 'what's next'."""
    after = after.astimezone(UTC) if after.tzinfo else after.replace(tzinfo=UTC)
    lo = after + timedelta(seconds=1)
    hi = after + timedelta(days=horizon_days)
    occ = occurrences_between(schedule, lo, hi, cap=1)
    return occ[0] if occ else None

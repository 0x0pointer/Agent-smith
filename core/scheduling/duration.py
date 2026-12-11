"""Estimate how many days a scheduled scan occupies, for capacity planning.

A scan is not a one-day event: a thorough/danger scan of a large asset can run for
days. So the scheduler's per-day planning cap reserves a capacity slot on EVERY day a
scan is expected to span, not only its start day — a 3-day thorough scan started on
Monday counts against Mon/Tue/Wed.

The estimate is the MORE CONSERVATIVE of a per-depth floor and what history shows,
because under-reserving is the costly error (it over-books a day and starves a scan),
while over-reserving only spreads scans out a little.

  * Floor — a static per-depth default (recon/standard 1, thorough/danger 3). The
    open-ended depths (thorough/danger "run until you stop them") get the higher floor.
    This is the "count ~3 days for a danger/thorough scan" baseline.
  * History — for every finished run we take its wall-clock (``updated_at -
    created_at`` on a terminal run — an approximation, since ``updated_at`` is the last
    status write, which for a finished run is effectively its end), group by depth, and
    take a HIGH PERCENTILE (p90), ceil'd to whole days. p90, not the median: capacity
    planning must cover the long scans, not the typical one — a median reserves too
    little half the time, and a couple of early-aborted short runs shouldn't shrink the
    reservation. A single freak outlier can't dominate p90 the way it would the max.

The reported span is ``max(floor, p90_days)``, so history can only RAISE a depth above
its floor, never drop it below. There's no asset-size signal at schedule time, so depth
is the only key — but a fleet of large-asset thorough scans naturally lifts the
thorough p90 as they complete: "big assets take longer", learned rather than guessed.

Pure read + fail-soft: any trouble reaching the DB yields the static floor, so this
never blocks scheduling.
"""
from __future__ import annotations

import logging
import math
from datetime import datetime, timezone

_log = logging.getLogger(__name__)
UTC = timezone.utc

# Static per-depth day FLOORS. History can raise a depth above its floor, never below.
# recon/standard are bounded; thorough/danger "run until you stop them", so they get
# the higher baseline ("count ~3 days for a danger/thorough scan").
_STATIC_DAYS: dict[str, int] = {
    "recon": 1,
    "quick": 1,          # alias some callers use for recon
    "standard": 1,
    "thorough": 3,
    "danger": 3,
}
_DEFAULT_DAYS = 1

# Run statuses whose wall-clock represents "a scan that actually ran". A failed /
# canceled run is excluded — a fast failure would skew the estimate below a real scan's
# footprint. 'stopped' is kept: thorough/danger scans are operator-terminated, so
# 'stopped' is their normal, representative end.
_COUNTED = {"completed", "complete", "ended", "stopped", "done"}

_MIN_SAMPLES = 3         # use observed history only at/above this many finished runs
_PERCENTILE = 0.90       # conservative: reserve for the long scans, not the median one
_MAX_DAYS = 14           # clamp so one pathological run can't block a whole month
_MIN_SECONDS = 60        # ignore sub-minute deltas (clock skew / instant failures)


def _parse(ts: object) -> datetime | None:
    s = str(ts or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _median(values: list[float]) -> float:
    n = len(values)
    if not n:
        return 0.0
    s = sorted(values)
    mid = n // 2
    return s[mid] if n % 2 else (s[mid - 1] + s[mid]) / 2.0


def _percentile(values: list[float], q: float) -> float:
    """Linear-interpolated q-th percentile (q in [0,1])."""
    n = len(values)
    if not n:
        return 0.0
    s = sorted(values)
    if n == 1:
        return s[0]
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, n - 1)
    return s[lo] + (pos - lo) * (s[hi] - s[lo])


def _days_from_seconds(seconds: float) -> int:
    return max(1, min(_MAX_DAYS, int(math.ceil(seconds / 86400.0))))


def _static(depth: str) -> int:
    return _STATIC_DAYS.get(str(depth or "").strip().lower(), _DEFAULT_DAYS)


def duration_stats(repo=None) -> dict[str, dict]:
    """Per-depth capacity estimate. Returns a dict keyed by depth:
    ``{depth: {"days": int, "source": "observed"|"floor"|"default", "samples": int,
               "median_hours": float, "longest_hours": float}}``. ``days`` is
    ``max(floor, ceil(p90))``. ``source``: "observed" when history raised the span above
    the floor, "floor" when history exists but sits at/under the floor, "default" when
    there's no usable history. Always covers the known depths. Fail-soft → all floors."""
    out: dict[str, dict] = {}
    seconds_by_depth: dict[str, list[float]] = {}
    try:
        if repo is None:
            from core import db as _db
            repo = _db.get_repository()
        rows = repo.list_runs() if repo is not None else []
    except Exception:                                   # noqa: BLE001 — never block scheduling
        _log.debug("duration_stats: could not read runs", exc_info=True)
        rows = []

    for row in rows or []:
        depth = str((row or {}).get("depth") or "").strip().lower()
        if not depth:
            continue
        if str((row or {}).get("status") or "").strip().lower() not in _COUNTED:
            continue
        start = _parse(row.get("created_at"))
        end = _parse(row.get("updated_at"))
        if start is None or end is None:
            continue
        secs = (end - start).total_seconds()
        if secs < _MIN_SECONDS:
            continue
        seconds_by_depth.setdefault(depth, []).append(secs)

    depths = set(_STATIC_DAYS) | set(seconds_by_depth)
    depths.discard("quick")                             # fold the alias into recon for display
    for depth in depths:
        floor = _static(depth)
        samples = seconds_by_depth.get(depth, [])
        if len(samples) >= _MIN_SAMPLES:
            p90 = _percentile(samples, _PERCENTILE)
            obs_days = _days_from_seconds(p90)
            days = max(floor, obs_days)
            out[depth] = {
                "days": days,
                "source": "observed" if obs_days > floor else "floor",
                "samples": len(samples),
                "median_hours": round(_median(samples) / 3600.0, 1),
                "longest_hours": round(max(samples) / 3600.0, 1),
            }
        else:
            out[depth] = {
                "days": floor,
                "source": "default",
                "samples": len(samples),
                "median_hours": round(_median(samples) / 3600.0, 1) if samples else 0.0,
                "longest_hours": round(max(samples) / 3600.0, 1) if samples else 0.0,
            }
    return out


def estimate_days(depth: str, repo=None, stats: dict | None = None) -> int:
    """Estimated whole-day span for a scan of this depth. Pass a precomputed
    ``stats`` (from ``duration_stats``) to avoid re-reading the DB in a loop."""
    key = str(depth or "").strip().lower()
    if key == "quick":
        key = "recon"
    try:
        table = stats if stats is not None else duration_stats(repo)
        entry = table.get(key)
        if entry and entry.get("days"):
            return int(entry["days"])
    except Exception:                                   # noqa: BLE001
        _log.debug("estimate_days: falling back to static for %s", key, exc_info=True)
    return _static(key)

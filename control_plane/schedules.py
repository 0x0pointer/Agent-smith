"""Schedules: what a valid schedule is, which days are full, and what the planner shows.

The scheduler (``control_plane.scheduler``) fires what is stored; this module decides what gets
stored. The HTTP routes only check roles, parse bodies and shape JSON.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from control_plane import orchestrator, scheduler
from core.scheduling import duration, recurrence

UTC = timezone.utc

DEFAULT_GRACE = 7200
GRACE_MAX = 7 * 24 * 3600             # a week; stops a typo locking an item "pending" forever
_PLANNER_MAX = 4000
_UPCOMING_DAYS = 180                  # how far ahead a producer's read-only plan view projects
_UPCOMING_MAX = 500

_SCAN_KEYS = ("target", "depth", "scope", "out_of_scope", "client", "model",
              "skills", "max_cost_usd", "max_time_minutes", "source", "notes")


class DayFullError(ValueError):
    """The scan would land on a day that is already full. The message is safe to show."""


def clean_grace(value) -> int:
    try:
        g = int(value)
    except (TypeError, ValueError):
        return DEFAULT_GRACE
    return max(0, min(g, GRACE_MAX))


def build(body: dict, producer: str, subject: str, status: str = "active") -> dict:
    """Validate a create/enqueue body and shape it for the repo. ``status`` is
    'active' for a direct operator schedule and 'proposed' for a producer proposal
    (Source) that awaits operator acceptance. Raises ValueError (RecurrenceError is one)."""
    if not isinstance(body, dict):
        raise ValueError("request body must be an object")
    # An operator schedule (status 'active') may be a white-box codebase scan with no
    # live target, like New Scan; a producer proposal ('proposed') may not — its
    # codebase is stripped and a target is required. ``status`` is server-set per role
    # (not from the producer-supplied body), so this can't be spoofed by a producer.
    payload = orchestrator.validate_scan_request(body, allow_codebase=(status == "active"))  # scan params
    reason = str(body.get("reason") or "").strip()[:500]
    if reason:
        payload["proposal_reason"] = reason                # the producer's "why", shown in the Proposals tab
    recurrence.validate(body)                              # timing
    kind = str(body.get("schedule_kind") or "once").strip()
    sched = {
        "producer": producer,
        "created_by": subject,
        "label": str(body.get("label") or "")[:200],
        "status": status,
        "payload": payload,
        "schedule_kind": kind,
        "grace_seconds": clean_grace(body.get("grace_seconds", 7200)),
        "window": body.get("window") if isinstance(body.get("window"), dict) else {},
    }
    if kind == "once":
        sched["run_at"] = recurrence.parse_dt(body.get("run_at")).isoformat()
        sched["recurrence"] = {}
    else:
        sched["recurrence"] = body.get("recurrence") if isinstance(body.get("recurrence"), dict) else {}
        sched["run_at"] = ""
    dk = str(body.get("dedupe_key") or "").strip()
    if dk:
        sched["dedupe_key"] = dk
    return sched


def _schedule_depth(sched: dict) -> str:
    return str((sched.get("payload") or {}).get("depth") or "standard").strip() or "standard"


def _occupied_days(run_at, est_days: int) -> list:
    """The calendar days a scan starting on ``run_at`` reserves: [day, day+est-1]."""
    day = run_at.date()
    return [day + timedelta(days=i) for i in range(max(1, est_days))]


def _check_day_cap(repo, sched: dict, exclude_id: str = "") -> None:
    """Per-day planning cap, duration-aware. A scan reserves a capacity slot on EVERY
    day it is expected to span (its depth's estimated duration), not just its start
    day — so a 3-day thorough scan on Monday counts against Mon/Tue/Wed. The day is
    "full" when the scans overlapping it reach ``max_parallel_scans``. Raises
    DayFullError when any day in the candidate's span is already full.
    Only one-off ('once') schedules are capped — a recurring rule is one/day by nature.
    """
    if str(sched.get("schedule_kind") or "once") != "once":
        return
    run_at = recurrence.parse_dt(sched.get("run_at"))
    if run_at is None:
        return
    cap = orchestrator.max_parallel_scans()
    stats = duration.duration_stats(repo)
    cand_days = duration.estimate_days(_schedule_depth(sched), stats=stats)
    cand_window = set(_occupied_days(run_at, cand_days))

    # Tally how many existing one-off scans already overlap each day.
    load: dict = {}
    for s in repo.list_schedules(status="active"):
        if str(s.get("id") or "") == exclude_id:
            continue
        if str(s.get("schedule_kind") or "once") != "once":
            continue
        other = recurrence.parse_dt(s.get("run_at"))
        if other is None:
            continue
        for d in _occupied_days(other, duration.estimate_days(_schedule_depth(s), stats=stats)):
            load[d] = load.get(d, 0) + 1

    full = sorted(d for d in cand_window if load.get(d, 0) >= cap)
    if full:
        day = full[0]
        n = load[day]
        span = (f"This {cand_days}-day {_schedule_depth(sched)} scan would overlap it."
                if cand_days > 1 else "")
        raise DayFullError((f"That day is full: {n} scan{'s' if n != 1 else ''} already running on "
                f"{day.isoformat()} (max {cap} in parallel). {span} Pick another day, or raise "
                f"“Max parallel scans” in Settings.").replace("  ", " "))


def _set_next_fire(repo, sched: dict) -> dict:
    """Compute + persist next_fire_at for a freshly created/updated schedule."""
    try:
        nxt = recurrence.next_fire_at(sched, datetime.now(UTC))
    except recurrence.RecurrenceError:
        nxt = None
    nxt_iso = nxt.isoformat() if nxt else ""
    repo.update_schedule(sched["id"], next_fire_at=nxt_iso)
    sched["next_fire_at"] = nxt_iso
    return sched


def create(repo, sched: dict, *, day_cap: bool = False) -> dict:
    """Store a built schedule. ``day_cap`` refuses one that lands on a full day."""
    if day_cap:
        _check_day_cap(repo, sched)
    return _set_next_fire(repo, repo.create_schedule(sched))


def accept(repo, sched_id: str) -> None:
    """Put a producer's proposal on the plan."""
    repo.update_schedule(sched_id, status="active")
    _set_next_fire(repo, repo.get_schedule(sched_id))


def edits_plan(body: dict) -> bool:
    """Does this edit touch the timing or the scan itself, so that it must be re-validated?"""
    return any(k in body for k in ("schedule_kind", "run_at", "recurrence", *_SCAN_KEYS))


def edit(repo, sched: dict, body: dict) -> None:
    """Overlay the edit on the stored schedule, re-validate it, and persist it with its next fire.
    Also how a scan moves to another day, and how a proposal is adjusted before it is accepted."""
    kind = str(body.get("schedule_kind") or sched.get("schedule_kind") or "once")
    existing = dict(sched.get("payload") or {})
    reason = existing.pop("proposal_reason", "")
    _check_day_cap(repo, {"schedule_kind": kind,
                          "run_at": body.get("run_at") or sched.get("run_at") or "",
                          "payload": {"depth": body.get("depth") or existing.get("depth") or "standard"}},
                   exclude_id=sched["id"])
    merged = {**existing, **{k: body[k] for k in _SCAN_KEYS if k in body}, "schedule_kind": kind.strip(),
              "label": body.get("label", sched.get("label", "")),
              "grace_seconds": body.get("grace_seconds", sched.get("grace_seconds", DEFAULT_GRACE))}
    if merged["schedule_kind"] == "once":
        merged["run_at"] = body.get("run_at") or sched.get("run_at") or ""
    else:
        merged["recurrence"] = (body["recurrence"] if isinstance(body.get("recurrence"), dict)
                                else (sched.get("recurrence") or {}))
    if reason and "reason" not in body:
        merged["reason"] = reason
    rebuilt = build(merged, sched.get("producer", "operator"), sched.get("created_by", ""),
                    status=sched.get("status", "active"))
    repo.update_schedule(sched["id"], **{k: rebuilt[k] for k in (
        "payload", "recurrence", "run_at", "schedule_kind", "label", "grace_seconds")})
    _set_next_fire(repo, repo.get_schedule(sched["id"]))


# ── projections ──────────────────────────────────────────────────────────────────

def planner(repo, year: int, now: datetime | None = None) -> list[dict]:
    """A year of occurrences: every live schedule's projection, overlaid with the stored ones so
    real statuses win. A projected fire in the past with no stored row reads as 'skipped'."""
    now = now or datetime.now(UTC)
    lo = datetime(year, 1, 1, tzinfo=UTC)
    hi = datetime(year, 12, 31, 23, 59, 59, tzinfo=UTC)

    persisted = repo.occurrences_between(lo.isoformat(), hi.isoformat())
    by_key = {(o["schedule_id"], o["scheduled_for"]): o for o in persisted}
    emitted: set = set()
    out: list[dict] = []
    dur_stats = duration.duration_stats(repo)

    def _item(sched, when_iso, occ):
        payload = sched.get("payload") or {}
        depth = payload.get("depth", "")
        status = occ["status"] if occ else None
        if status is None:
            when = recurrence.parse_dt(when_iso)
            # The same grace the tick applies, so the planner never shows a fire as missed early.
            late = when and now > when + timedelta(seconds=scheduler.grace_seconds(sched))
            status = "skipped" if late else "scheduled"
        return {
            "occurrence_id": occ["id"] if occ else None,
            "schedule_id": sched["id"],
            "scheduled_for": when_iso,
            "status": status,
            "skip_reason": occ.get("skip_reason", "") if occ else "",
            "run_id": occ.get("run_id", "") if occ else "",
            "producer": sched.get("producer", "operator"),
            "label": sched.get("label", ""),
            "target": payload.get("target", ""),
            "depth": depth,
            "est_days": duration.estimate_days(depth, stats=dur_stats),
            "schedule_kind": sched.get("schedule_kind", "once"),
        }

    for sched in repo.list_schedules():
        if sched.get("status") in ("archived", "proposed"):
            continue   # proposals live in the Proposals tab, not on the planner, until accepted
        # Don't project a schedule BEFORE it existed: those fires never happened, so
        # they must not read as "skipped". Clamp the lower bound to its creation time.
        created = recurrence.parse_dt(sched.get("created_at"))
        sched_lo = created if (created is not None and created > lo) else lo
        try:
            times = recurrence.occurrences_between(sched, sched_lo, hi, cap=_PLANNER_MAX)
        except recurrence.RecurrenceError:
            times = []
        for t in times:
            key = (sched["id"], t.isoformat())
            emitted.add(key)
            out.append(_item(sched, t.isoformat(), by_key.get(key)))
            if len(out) >= _PLANNER_MAX:
                break
        # persisted occurrences not in the projection (run-now, edited rule, …)
        for o in persisted:
            if o["schedule_id"] == sched["id"]:
                key = (sched["id"], o["scheduled_for"])
                if key not in emitted:
                    emitted.add(key)
                    out.append(_item(sched, o["scheduled_for"], o))

    out.sort(key=lambda x: x["scheduled_for"])
    return out[:_PLANNER_MAX]


def upcoming(repo, now: datetime | None = None) -> list[dict]:
    """The committed plan as a producer may see it: no budgets, scope or other internals."""
    now = now or datetime.now(UTC)
    hi = now + timedelta(days=_UPCOMING_DAYS)
    plan: list[dict] = []
    for sched in repo.list_schedules(status="active"):
        payload = sched.get("payload") or {}
        try:
            times = recurrence.occurrences_between(sched, now, hi, cap=200)
        except recurrence.RecurrenceError:
            times = []
        for t in times:
            plan.append({
                "scheduled_for": t.isoformat(),
                "target": payload.get("target", ""),
                "depth": payload.get("depth", ""),
                "label": sched.get("label", ""),
                "status": "scheduled",
            })
            if len(plan) >= _UPCOMING_MAX:
                break
        if len(plan) >= _UPCOMING_MAX:
            break
    plan.sort(key=lambda x: x["scheduled_for"])
    return plan[:_UPCOMING_MAX]

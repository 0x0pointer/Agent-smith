"""The scan scheduler's tick.

Runs as a third pass in the dashboard's background loop (next to work_queue.tick
and supervisor.tick in core/api_server/_work_queue_loop) — no separate process.
Every pass:

  1. materialise  — extend each active schedule's occurrences to the horizon
                    (idempotent via the uq_occ UNIQUE constraint).
  2. reconcile    — finalise occurrences whose run has ended; recover orphans.
  3. fire         — hand due occurrences to orchestrator.create_run, honouring the
                    per-schedule grace window and a global concurrency cap.

All state lives in the DB, so a restart mid-run is safe: the occurrence stays
'running' and the next reconcile reads the run's real status. Firing needs the
control plane, so with no DB this is a no-op.

Config (env):
  SMITH_SCHEDULER_MAX_CONCURRENT  default 2   — capacity cap
  SMITH_SCHEDULER_GRACE_SECONDS   default 7200 — fallback grace (per-schedule wins)
  SMITH_SCHEDULER_HORIZON_DAYS    default 120  — how far ahead to materialise
Cadence is the loop's own SMITH_WORK_POLL_SECONDS (default 30s).
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

from core.scheduling import recurrence

_log = logging.getLogger(__name__)
UTC = timezone.utc

# A run status that means the scheduled occurrence is finished, mapped to the
# occurrence's terminal status. 'stopped' (operator) still counts as "it ran".
_TERMINAL = {
    "completed": "completed", "complete": "completed", "ended": "completed", "stopped": "completed",
    "failed": "failed", "error": "failed", "canceled": "failed", "cancelled": "failed",
}


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except (ValueError, TypeError):
        return default


def _cfg() -> tuple[int, int, int]:
    # The concurrency cap is the GLOBAL max-parallel-scans setting, shared with New
    # Scan — so manual and scheduled runs together never exceed it.
    from control_plane import orchestrator
    return (
        orchestrator._max_parallel_scans(),
        max(0, _int_env("SMITH_SCHEDULER_GRACE_SECONDS", 7200)),
        max(1, _int_env("SMITH_SCHEDULER_HORIZON_DAYS", 120)),
    )


def _grace(sch: dict, default: int) -> int:
    try:
        return int(sch.get("grace_seconds") or default)
    except (ValueError, TypeError):
        return default


def tick(now: datetime | None = None) -> None:
    """One scheduler pass. Fail-soft: each phase is isolated so one bad schedule
    never stalls the rest, and a DB hiccup is a no-op (like supervisor.tick)."""
    from core import db as _db

    repo = _db.get_repository()
    if repo is None:
        return
    now = now or datetime.now(UTC)
    max_conc, grace_default, horizon_days = _cfg()
    try:
        _materialise(repo, now, grace_default, horizon_days)
    except Exception:
        _log.exception("scheduler: materialise failed")
    try:
        _reconcile(repo, now)
    except Exception:
        _log.exception("scheduler: reconcile failed")
    try:
        _fire(repo, now, max_conc, grace_default)
    except Exception:
        _log.exception("scheduler: fire failed")


def _materialise(repo, now: datetime, grace_default: int, horizon_days: int) -> None:
    hi = now + timedelta(days=horizon_days)
    for sch in repo.list_schedules(status="active"):
        lo = now - timedelta(seconds=_grace(sch, grace_default))
        try:
            times = recurrence.occurrences_between(sch, lo, hi)
        except recurrence.RecurrenceError:
            _log.warning("scheduler: schedule %s has an invalid rule; not materialising", sch.get("id"))
            continue
        for t in times:
            repo.upsert_occurrence(sch["id"], t.isoformat())
        # Keep next_fire_at fresh for the queue's "what's next".
        try:
            nxt = recurrence.next_fire_at(sch, now)
        except recurrence.RecurrenceError:
            nxt = None
        nxt_iso = nxt.isoformat() if nxt else ""
        if nxt_iso != (sch.get("next_fire_at") or ""):
            repo.update_schedule(sch["id"], next_fire_at=nxt_iso)


def _reconcile(repo, now: datetime) -> None:
    now_iso = now.isoformat()
    # a) finalise running occurrences whose run has terminated.
    for occ in repo.list_occurrences(status="running"):
        run_id = occ.get("run_id") or ""
        if not run_id:
            continue
        run = repo.get_run(run_id)
        if run is None:
            repo.set_occurrence(occ["id"], status="failed", skip_reason="run not found", finished_at=now_iso)
            continue
        term = _TERMINAL.get(str(run.get("status") or "").lower())
        if term:
            repo.set_occurrence(occ["id"], status=term, finished_at=now_iso)
    # b) crash recovery: an occurrence left 'queued' with no run (claimed, then the
    #    process died before create_run) goes back to 'scheduled' to retry.
    for occ in repo.list_occurrences(status="queued"):
        if not (occ.get("run_id") or ""):
            repo.set_occurrence(occ["id"], status="scheduled")


def _fire(repo, now: datetime, max_conc: int, grace_default: int) -> None:
    from control_plane import orchestrator

    now_iso = now.isoformat()
    active = orchestrator._count_active_runs()   # GLOBAL live runs (manual + scheduled)
    for occ in repo.due_occurrences(now_iso):
        sch = repo.get_schedule(occ["schedule_id"])
        if sch is None or sch.get("status") != "active":
            repo.set_occurrence(occ["id"], status="canceled", skip_reason="schedule not active", finished_at=now_iso)
            continue
        scheduled_for = recurrence.parse_dt(occ["scheduled_for"])
        if scheduled_for is not None and now > scheduled_for + timedelta(seconds=_grace(sch, grace_default)):
            repo.set_occurrence(occ["id"], status="skipped",
                                skip_reason="missed window (> grace)", finished_at=now_iso)
            continue
        if active >= max_conc:
            break                                 # capacity full — leave scheduled, retry next tick
        if not repo.claim_occurrence(occ["id"]):  # atomic scheduled -> queued
            continue
        try:
            payload = dict(sch.get("payload") or {})
            payload["producer"] = "scheduler"
            payload["scheduled_occurrence_id"] = occ["id"]
            run = orchestrator.create_run(payload)
        except orchestrator.AtCapacityError:
            # Capacity filled between the pre-check and create_run — defer, don't fail.
            repo.set_occurrence(occ["id"], status="scheduled")
            break
        except Exception as exc:                  # noqa: BLE001 — never let one bad launch stall the rest
            _log.exception("scheduler: create_run failed for occurrence %s", occ["id"])
            repo.set_occurrence(occ["id"], status="failed",
                                skip_reason=f"launch failed: {exc}"[:400], finished_at=now_iso)
            continue
        repo.set_occurrence(occ["id"], status="running",
                            run_id=str(run.get("run_id") or ""), started_at=now_iso)
        repo.update_schedule(sch["id"], last_fired_at=now_iso)
        active += 1


def summary() -> dict:
    """Lightweight health for the control-plane status: counts + next fire."""
    from core import db as _db

    repo = _db.get_repository()
    if repo is None:
        return {"enabled": False}
    schedules = repo.list_schedules(status="active")
    nexts = sorted(s.get("next_fire_at") or "" for s in schedules if s.get("next_fire_at"))
    return {
        "enabled": True,
        "active_schedules": len(schedules),
        "running": repo.count_scheduler_active_runs(),
        "next_fire_at": nexts[0] if nexts else "",
    }

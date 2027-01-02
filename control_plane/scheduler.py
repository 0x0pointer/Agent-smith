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
  SMITH_MAX_PARALLEL_SCANS        default 3   — capacity cap, shared with New Scan
  SMITH_SCHEDULER_GRACE_SECONDS   default 7200 — fallback grace (per-schedule wins)
  SMITH_SCHEDULER_HORIZON_DAYS    default 120  — how far ahead to materialise
Cadence is the loop's own SMITH_WORK_POLL_SECONDS (default 30s).
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

from core.run_status import ENDED
from core.run_status import normalize as run_status_of
from core.scheduling import recurrence

_log = logging.getLogger(__name__)
UTC = timezone.utc



def _outcome(run_status: str) -> str | None:
    """The occurrence status for a run's status, or None while the run is open. A run that the
    operator stopped still counts as "it ran"."""
    status = run_status_of(run_status)
    if status not in ENDED:
        return None
    return "failed" if status == "failed" else "completed"


# A 'queued' occurrence with no run whose claim is younger than this is a launch in
# flight, not a crash orphan. create_run seeds a workdir + spawns the worker — seconds,
# not minutes — so 120s is a wide margin while still leaving a crash orphan time to be
# retried. It is further capped at half the schedule's grace (see _claim_stale_seconds)
# so a short-grace schedule's orphan is retried inside its window instead of ending
# 'skipped (missed window)'; the floor keeps a tiny grace from racing a live launch.
_CLAIM_STALE_SECONDS = 120
_CLAIM_STALE_FLOOR_SECONDS = 15
# A run still "starting" this long after its launch was claimed lost the process that started it.
_LAUNCH_ABANDONED_SECONDS = 600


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
        orchestrator.max_parallel_scans(),
        max(0, _int_env("SMITH_SCHEDULER_GRACE_SECONDS", 7200)),
        max(1, _int_env("SMITH_SCHEDULER_HORIZON_DAYS", 120)),
    )


def grace_seconds(sch: dict, default: int | None = None) -> int:
    """How long after its time an occurrence may still start."""
    default = _cfg()[1] if default is None else default
    try:
        return int(sch.get("grace_seconds") or default)
    except (ValueError, TypeError):
        return default


def _claim_stale_seconds(sch: dict | None, grace_default: int) -> int:
    """How old a claim must be before orphan recovery resets it: min(threshold,
    grace/2), floored so a launch actually in flight is never reset."""
    grace = grace_seconds(sch or {}, grace_default)
    return max(_CLAIM_STALE_FLOOR_SECONDS, min(_CLAIM_STALE_SECONDS, grace // 2))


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
        _reconcile(repo, now, grace_default)
    except Exception:
        _log.exception("scheduler: reconcile failed")
    try:
        _fire(repo, now, max_conc, grace_default)
    except Exception:
        _log.exception("scheduler: fire failed")


def _materialise(repo, now: datetime, grace_default: int, horizon_days: int) -> None:
    hi = now + timedelta(days=horizon_days)
    for sch in repo.list_schedules(status="active"):
        lo = now - timedelta(seconds=grace_seconds(sch, grace_default))
        try:
            times = recurrence.occurrences_between(sch, lo, hi)
        except recurrence.RecurrenceError:
            _log.warning("scheduler: schedule %s has an invalid rule; not materialising", sch.get("id"))
            continue
        for t in times:
            repo.upsert_occurrence(sch["id"], t.isoformat())
        refresh_next_fire(repo, sch, now)


def refresh_next_fire(repo, sch: dict, now: datetime) -> dict:
    """Keep the schedule's stored ``next_fire_at`` (the queue's "what's next") true."""
    try:
        nxt = recurrence.next_fire_at(sch, now)
    except recurrence.RecurrenceError:
        nxt = None
    nxt_iso = nxt.isoformat() if nxt else ""
    if nxt_iso != (sch.get("next_fire_at") or ""):
        repo.update_schedule(sch["id"], next_fire_at=nxt_iso)
    return {**sch, "next_fire_at": nxt_iso}


def _older_than(stamp: str | None, now: datetime, seconds: int) -> bool:
    at = recurrence.parse_dt(stamp or "")
    return at is None or at < now - timedelta(seconds=seconds)


def _abandon(repo, occ: dict, now_iso: str) -> None:
    """The process that launched this run died halfway. Whether its agent ever started is unknown, so
    stop it and say that the scan failed: launching again could scan the target twice."""
    from control_plane import run_record, worker
    worker.stop(occ["run_id"])
    run_record.end(occ["run_id"], "failed", "start_interrupted")
    repo.set_occurrence(occ["id"], status="failed", skip_reason="launch interrupted", finished_at=now_iso)


def _reconcile(repo, now: datetime, grace_default: int = 7200) -> None:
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
        term = _outcome(run.get("status"))
        if term:
            repo.set_occurrence(occ["id"], status=term, finished_at=now_iso)
    # b) crash recovery: an occurrence left 'queued' with no run (claimed, then the
    #    process died before create_run) goes back to 'scheduled' to retry. A claim
    #    younger than _claim_stale_seconds() is a launch still in flight (e.g. a run-now
    #    whose create_run is running in a worker thread) — resetting it would let the
    #    fire phase launch the same occurrence a second time.
    for occ in repo.list_occurrences(status="queued"):
        if occ.get("run_id") or "":
            # Its run exists, so it must never launch again. Once the run got past "starting", a
            # launch whose process died before saying so is over: phase a) follows the run from here.
            run = repo.get_run(occ["run_id"])
            if run is None or run.get("status") != "starting":
                repo.set_occurrence(occ["id"], status="running")
            elif _older_than(occ.get("started_at"), now, _LAUNCH_ABANDONED_SECONDS):
                _abandon(repo, occ, now_iso)
            continue
        claimed_at = recurrence.parse_dt(occ.get("started_at") or "")
        if claimed_at is not None:
            stale = _claim_stale_seconds(repo.get_schedule(occ["schedule_id"]), grace_default)
            if claimed_at > now - timedelta(seconds=stale):
                continue
        repo.set_occurrence(occ["id"], status="scheduled", started_at="")


def _fire(repo, now: datetime, max_conc: int, grace_default: int) -> None:
    from control_plane import orchestrator

    now_iso = now.isoformat()
    active = orchestrator.count_active_runs()   # GLOBAL live runs (manual + scheduled)
    for occ in repo.due_occurrences(now_iso):
        sch = repo.get_schedule(occ["schedule_id"])
        if sch is None or sch.get("status") != "active":
            repo.set_occurrence(occ["id"], status="canceled", skip_reason="schedule not active", finished_at=now_iso)
            continue
        scheduled_for = recurrence.parse_dt(occ["scheduled_for"])
        if scheduled_for is not None and now > scheduled_for + timedelta(seconds=grace_seconds(sch, grace_default)):
            repo.set_occurrence(occ["id"], status="skipped",
                                skip_reason="missed window (> grace)", finished_at=now_iso)
            continue
        if active >= max_conc:
            break                                 # capacity full — leave scheduled, retry next tick
        if not repo.claim_occurrence(occ["id"], started_at=now_iso):  # atomic scheduled -> queued
            continue
        try:
            launch_occurrence(repo, sch, occ["id"], now, defer_on_capacity=True)
        except orchestrator.AtCapacityError:
            break                                 # deferred (back to 'scheduled') — retry next tick
        except Exception:                         # noqa: BLE001 — never let one bad launch stall the rest
            continue                              # marked 'failed' by launch_occurrence
        active += 1


def launch_occurrence(repo, sch: dict, occ_id: int, now: datetime, *,
                      defer_on_capacity: bool) -> dict:
    """THE launch path for a scheduled occurrence — used by the tick and by the
    operator's run-now / reschedule. The occurrence must already be CLAIMED
    ('queued', so neither the fire phase nor orphan recovery will touch it).

    create_run → on success mark it 'running' with the run id and stamp the
    schedule's ``last_fired_at``; returns the run dict. On failure the occurrence is
    finalised and the exception re-raised for the caller:
      * AtCapacityError + ``defer_on_capacity`` → back to 'scheduled' (the tick
        retries it next pass);
      * AtCapacityError otherwise (an explicit run-now) → 'skipped', so it is not
        silently launched later behind the operator's back;
      * anything else → 'failed'.
    """
    from control_plane import orchestrator

    now_iso = now.isoformat()
    try:
        payload = dict(sch.get("payload") or {})
        payload["producer"] = "scheduler"
        payload["scheduled_occurrence_id"] = occ_id
        run = orchestrator.create_run(
            payload, on_created=lambda run_id: repo.set_occurrence(occ_id, run_id=run_id))
    except orchestrator.AtCapacityError as exc:
        if defer_on_capacity:
            # Capacity filled between the pre-check and create_run — defer, don't fail.
            repo.set_occurrence(occ_id, status="scheduled", started_at="")
        else:
            repo.set_occurrence(occ_id, status="skipped",
                                skip_reason=f"at capacity: {exc}"[:400], finished_at=now_iso)
        raise
    except Exception as exc:
        _log.exception("scheduler: create_run failed for occurrence %s", occ_id)
        repo.set_occurrence(occ_id, status="failed",
                            skip_reason=f"launch failed: {exc}"[:400], finished_at=now_iso)
        raise
    repo.set_occurrence(occ_id, status="running",
                        run_id=str(run.get("run_id") or ""), started_at=now_iso)
    repo.update_schedule(sch["id"], last_fired_at=now_iso)
    return run


def fire_now(repo, sch: dict, now: datetime | None = None) -> dict:
    """Launch a schedule immediately (operator run-now / reschedule). The new
    occurrence is inserted already claimed, then goes through launch_occurrence —
    the same path the tick uses. Returns {occurrence_id, run_id}; a launch failure
    re-raises (AtCapacityError / ValueError / RuntimeError) after the occurrence is
    finalised, so it never lingers as a due 'scheduled' row."""
    now = now or datetime.now(UTC)
    now_iso = now.isoformat()
    occ_id = repo.upsert_occurrence(sch["id"], now_iso, status="queued", started_at=now_iso)
    if occ_id is None:                                   # same-second collision
        occ_id = repo.upsert_occurrence(sch["id"], (now + timedelta(seconds=1)).isoformat(),
                                        status="queued", started_at=now_iso)
    if occ_id is None:
        raise RuntimeError("could not record the run-now occurrence")
    run = launch_occurrence(repo, sch, occ_id, now, defer_on_capacity=False)
    return {"occurrence_id": occ_id, "run_id": run.get("run_id")}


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

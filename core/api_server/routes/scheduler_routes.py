"""Scan scheduler API — operator CRUD + planner + proposal review, and a scoped
producer API.

Operator endpoints need the operator token. The producer API (Source / CI, with a
*producer* token):
  * ``POST /api/schedule`` — PROPOSE a scan (stored ``status='proposed'``); an
    operator reviews it in the Proposals tab and accepts it onto the planner.
  * ``GET  /api/schedule`` — read-only view of the committed plan plus the
    producer's own proposals (minimal fields; no budgets/scope/secrets).
Producers cannot delete — deletion is operator-only (the dashboard). All schedules
live in the control-plane DB, so these routes need it (503 otherwise).
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from fastapi import Request
from fastapi.responses import JSONResponse

from control_plane import orchestrator
from core import dashboard_auth
from core import db as _db
from core.scheduling import duration, recurrence
from core.scheduling.recurrence import RecurrenceError

from ._common import router

_log = logging.getLogger(__name__)
UTC = timezone.utc

_GRACE_MAX = 7 * 24 * 3600            # a week; stops a typo locking an item "pending" forever
_PLANNER_MAX = 4000
_PRODUCER_PLAN_HORIZON_DAYS = 180     # how far ahead a producer's read-only plan view projects

# Fixed client-facing error messages — we log the exception server-side rather than
# echo it back (never expose an exception string to an API caller).
_ERR_BAD_SCHEDULE = "invalid schedule request — check target, depth, scope, budgets, and the schedule timing"
_ERR_BAD_SCAN = "invalid scan request"
_ERR_LAUNCH = "could not launch the scan"


# ── helpers ───────────────────────────────────────────────────────────────────

def _role(request: Request) -> str:
    return getattr(request.state, "role", "") or ""


def _subject(request: Request) -> str:
    return getattr(request.state, "run_id", "") or ""


def _repo():
    return _db.get_repository()


def _unavailable() -> JSONResponse:
    return JSONResponse({"error": "scheduler needs the control plane (smith start)"}, status_code=503)


def _public(sched: dict) -> dict:
    """A schedule row for the client — drop the raw *_json columns, keep the
    decoded payload/recurrence/window."""
    drop = {"payload_json", "recurrence_json", "window_json"}
    return {k: v for k, v in sched.items() if k not in drop}


def _proposal_public(s: dict) -> dict:
    """A producer proposal shaped for the Proposals tab / producer read view."""
    p = s.get("payload") or {}
    return {
        "id": s.get("id", ""),
        "producer": s.get("producer", ""),
        "label": s.get("label", ""),
        "status": s.get("status", ""),
        "target": p.get("target", ""),
        "depth": p.get("depth", ""),
        "client": p.get("client", ""),
        "model": p.get("model", ""),
        "schedule_kind": s.get("schedule_kind", "once"),
        "run_at": s.get("run_at", ""),
        "recurrence": s.get("recurrence") or {},
        "reason": p.get("proposal_reason", ""),
        "next_fire_at": s.get("next_fire_at", ""),
        "created_at": s.get("created_at", ""),
    }


def _clean_grace(value) -> int:
    try:
        g = int(value)
    except (TypeError, ValueError):
        return 7200
    return max(0, min(g, _GRACE_MAX))


def _build_schedule(body: dict, producer: str, subject: str, status: str = "active") -> dict:
    """Validate a create/enqueue body and shape it for the repo. ``status`` is
    'active' for a direct operator schedule and 'proposed' for a producer proposal
    (Source) that awaits operator acceptance. Raises ValueError / RecurrenceError."""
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
        "grace_seconds": _clean_grace(body.get("grace_seconds", 7200)),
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


def _day_cap_error(repo, sched: dict, exclude_id: str = "") -> str:
    """Per-day planning cap, duration-aware. A scan reserves a capacity slot on EVERY
    day it is expected to span (its depth's estimated duration), not just its start
    day — so a 3-day thorough scan on Monday counts against Mon/Tue/Wed. The day is
    "full" when the scans overlapping it reach ``max_parallel_scans``. Returns an
    operator message when any day in the candidate's span is already full, else ''.
    Only one-off ('once') schedules are capped — a recurring rule is one/day by nature.
    """
    if str(sched.get("schedule_kind") or "once") != "once":
        return ""
    run_at = recurrence.parse_dt(sched.get("run_at"))
    if run_at is None:
        return ""
    cap = orchestrator._max_parallel_scans()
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
        return (f"That day is full: {n} scan{'s' if n != 1 else ''} already running on "
                f"{day.isoformat()} (max {cap} in parallel). {span} Pick another day, or raise "
                f"“Max parallel scans” in Settings.").replace("  ", " ")
    return ""


def _set_next_fire(repo, sched: dict) -> dict:
    """Compute + persist next_fire_at for a freshly created/updated schedule."""
    try:
        nxt = recurrence.next_fire_at(sched, datetime.now(UTC))
    except RecurrenceError:
        nxt = None
    nxt_iso = nxt.isoformat() if nxt else ""
    repo.update_schedule(sched["id"], next_fire_at=nxt_iso)
    sched["next_fire_at"] = nxt_iso
    return sched


async def _fire_now(repo, sched: dict) -> dict:
    """Create an immediate occurrence and launch it now. Returns {occurrence_id, run_id}."""
    now = datetime.now(UTC)
    occ_for = now.isoformat()
    occ_id = repo.upsert_occurrence(sched["id"], occ_for)
    if occ_id is None:                                   # same-second collision
        occ_for = (now + timedelta(seconds=1)).isoformat()
        occ_id = repo.upsert_occurrence(sched["id"], occ_for)
    payload = dict(sched.get("payload") or {})
    payload["producer"] = "scheduler"
    payload["scheduled_occurrence_id"] = occ_id
    run = await asyncio.to_thread(orchestrator.create_run, payload)
    repo.set_occurrence(occ_id, status="running", run_id=str(run.get("run_id") or ""),
                        started_at=now.isoformat())
    return {"occurrence_id": occ_id, "run_id": run.get("run_id")}


def _edit_payload_timing(repo, sched: dict, body: dict):
    """Rebuild payload + timing from the existing schedule overlaid with the edit
    fields, re-validate, persist, and recompute next_fire_at. Returns None on
    success or a JSONResponse(400) on bad input. Powers PATCH's full edit and
    'move to another day' (change run_at), and editing a proposal before accepting."""
    scan_keys = ("target", "depth", "scope", "out_of_scope", "client", "model",
                 "skills", "max_cost_usd", "max_time_minutes", "source", "notes")
    existing = dict(sched.get("payload") or {})
    reason = existing.pop("proposal_reason", "")
    merged = dict(existing)
    for k in scan_keys:
        if k in body:
            merged[k] = body[k]
    kind = str(body.get("schedule_kind") or sched.get("schedule_kind") or "once").strip()
    merged["schedule_kind"] = kind
    if kind == "once":
        merged["run_at"] = body.get("run_at") or sched.get("run_at") or ""
    else:
        merged["recurrence"] = (body.get("recurrence") if isinstance(body.get("recurrence"), dict)
                                else (sched.get("recurrence") or {}))
    merged["label"] = body.get("label", sched.get("label", ""))
    merged["grace_seconds"] = body.get("grace_seconds", sched.get("grace_seconds", 7200))
    if reason and "reason" not in body:
        merged["reason"] = reason
    try:
        rebuilt = _build_schedule(merged, sched.get("producer", "operator"),
                                  sched.get("created_by", ""), status=sched.get("status", "active"))
    except (ValueError, RecurrenceError) as exc:
        _log.info("schedule edit rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCHEDULE}, status_code=400)
    repo.update_schedule(
        sched["id"],
        payload=rebuilt["payload"],
        recurrence=rebuilt.get("recurrence") or {},
        run_at=rebuilt.get("run_at", ""),
        schedule_kind=rebuilt["schedule_kind"],
        label=rebuilt["label"],
        grace_seconds=rebuilt["grace_seconds"],
    )
    _set_next_fire(repo, repo.get_schedule(sched["id"]))
    return None


# ── operator: schedules CRUD ────────────────────────────────────────────────────

@router.get("/api/schedules")
async def api_list_schedules(request: Request) -> JSONResponse:
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    return JSONResponse({"schedules": [_public(s) for s in repo.list_schedules()]})


@router.post("/api/schedules")
async def api_create_schedule(request: Request) -> JSONResponse:
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    try:
        body = await request.json()
        sched = _build_schedule(body, "operator", _subject(request))
    except (ValueError, RecurrenceError) as exc:
        _log.info("schedule create rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCHEDULE}, status_code=400)
    day_full = _day_cap_error(repo, sched)
    if day_full:
        return JSONResponse({"error": day_full}, status_code=409)
    created = repo.create_schedule(sched)
    return JSONResponse(_public(_set_next_fire(repo, created)), status_code=201)


@router.get("/api/schedules/{sched_id}")
async def api_get_schedule(sched_id: str, request: Request) -> JSONResponse:
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    sched = repo.get_schedule(sched_id)
    if sched is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    occ = repo.list_occurrences(schedule_id=sched_id, limit=100)
    return JSONResponse({"schedule": _public(sched), "occurrences": occ})


@router.patch("/api/schedules/{sched_id}")
async def api_patch_schedule(sched_id: str, request: Request) -> JSONResponse:
    """Edit a schedule in place. Simple fields: status (active/paused/archived),
    label, grace_seconds. Full edit / 'move to another day': pass timing
    (schedule_kind / run_at / recurrence) and/or scan params (target, depth, scope,
    budgets, client, model, …) — re-validated, next_fire_at recomputed. Also used
    to tweak a Source proposal before accepting it."""
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    sched = repo.get_schedule(sched_id)
    if sched is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    body = await request.json() if request.headers.get("content-length") else {}
    if not isinstance(body, dict):
        return JSONResponse({"error": "request body must be an object"}, status_code=400)

    scan_keys = ("target", "depth", "scope", "out_of_scope", "client", "model",
                 "skills", "max_cost_usd", "max_time_minutes", "source", "notes")
    rebuilt = any(k in body for k in ("schedule_kind", "run_at", "recurrence", *scan_keys))
    if rebuilt:
        # Per-day planning cap on a move/edit: don't let it land this scan on a full
        # day. Carry the effective depth so the span (duration estimate) is right.
        eff_depth = body.get("depth") or (sched.get("payload") or {}).get("depth") or "standard"
        probe = {"schedule_kind": str(body.get("schedule_kind") or sched.get("schedule_kind") or "once"),
                 "run_at": body.get("run_at") or sched.get("run_at") or "",
                 "payload": {"depth": eff_depth}}
        day_full = _day_cap_error(repo, probe, exclude_id=sched_id)
        if day_full:
            return JSONResponse({"error": day_full}, status_code=409)
        err = _edit_payload_timing(repo, sched, body)
        if err is not None:
            return err

    fields: dict = {}
    status = str(body.get("status") or "").strip()
    if status:
        if status not in ("active", "paused", "archived"):
            return JSONResponse({"error": "invalid status"}, status_code=400)
        fields["status"] = status
    if not rebuilt:
        if "label" in body:
            fields["label"] = str(body.get("label") or "")[:200]
        if "grace_seconds" in body:
            fields["grace_seconds"] = _clean_grace(body.get("grace_seconds"))
    if fields:
        repo.update_schedule(sched_id, **fields)

    if not (rebuilt or fields):
        return JSONResponse({"error": "nothing to update"}, status_code=400)
    return JSONResponse({"ok": True, "schedule": _public(repo.get_schedule(sched_id))})


@router.delete("/api/schedules/{sched_id}")
async def api_delete_schedule(sched_id: str, request: Request) -> JSONResponse:
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    if repo.get_schedule(sched_id) is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    repo.update_schedule(sched_id, status="archived")      # soft delete
    return JSONResponse({"ok": True})


@router.post("/api/schedules/{sched_id}/run-now")
async def api_run_now(sched_id: str, request: Request) -> JSONResponse:
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    sched = repo.get_schedule(sched_id)
    if sched is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    if sched.get("status") == "archived":
        return JSONResponse({"error": "schedule is archived"}, status_code=409)
    try:
        result = await _fire_now(repo, sched)
    except ValueError as exc:
        _log.info("run-now rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCAN}, status_code=400)
    except RuntimeError as exc:
        _log.warning("run-now launch failed: %s", exc)
        return JSONResponse({"error": _ERR_LAUNCH}, status_code=503)
    return JSONResponse(result, status_code=201)


@router.post("/api/occurrences/{occ_id}/reschedule")
async def api_reschedule(occ_id: int, request: Request) -> JSONResponse:
    """Re-launch a skipped/failed occurrence now (the red-badge 'Reschedule')."""
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    occ = repo.get_occurrence(occ_id)
    if occ is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    sched = repo.get_schedule(occ["schedule_id"])
    if sched is None or sched.get("status") == "archived":
        return JSONResponse({"error": "schedule is gone or archived"}, status_code=409)
    try:
        result = await _fire_now(repo, sched)
    except ValueError as exc:
        _log.info("reschedule rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCAN}, status_code=400)
    except RuntimeError as exc:
        _log.warning("reschedule launch failed: %s", exc)
        return JSONResponse({"error": _ERR_LAUNCH}, status_code=503)
    return JSONResponse(result, status_code=201)


# ── operator: proposals (Source / producer items awaiting review) ────────────────

@router.get("/api/proposals")
async def api_list_proposals(request: Request) -> JSONResponse:
    """Pending producer proposals — what the Proposals tab lists for review."""
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    props = repo.list_schedules(status="proposed")
    return JSONResponse({"proposals": [_proposal_public(s) for s in props]})


@router.post("/api/schedules/{sched_id}/accept")
async def api_accept_proposal(sched_id: str, request: Request) -> JSONResponse:
    """Accept a producer proposal: flip 'proposed' → 'active' so the control plane
    starts materialising and firing it. Edit it first (PATCH) to adjust before accept."""
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    sched = repo.get_schedule(sched_id)
    if sched is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    if sched.get("status") != "proposed":
        return JSONResponse({"error": "not a proposal"}, status_code=409)
    repo.update_schedule(sched_id, status="active")
    _set_next_fire(repo, repo.get_schedule(sched_id))
    return JSONResponse({"ok": True, "schedule": _public(repo.get_schedule(sched_id))})


# ── operator: planner ───────────────────────────────────────────────────────────

@router.get("/api/planner")
async def api_planner(request: Request) -> JSONResponse:
    """Occurrences for the year/month views: the computed projection for every
    live schedule, overlaid with persisted occurrences so real statuses win. A
    projected fire in the past with no persisted row reads as 'skipped' (missed)."""
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    try:
        year = int(request.query_params.get("year") or datetime.now(UTC).year)
    except ValueError:
        return JSONResponse({"error": "invalid year"}, status_code=400)
    lo = datetime(year, 1, 1, tzinfo=UTC)
    hi = datetime(year, 12, 31, 23, 59, 59, tzinfo=UTC)
    now = datetime.now(UTC)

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
            grace = int(sched.get("grace_seconds") or 7200)
            status = "skipped" if (when and now > when + timedelta(seconds=grace)) else "scheduled"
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
        except RecurrenceError:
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
    return JSONResponse({"year": year, "occurrences": out[:_PLANNER_MAX]})


@router.get("/api/scan-duration-estimates")
async def api_duration_estimates(request: Request) -> JSONResponse:
    """Per-depth estimated scan span (days) used by the planner's capacity cap —
    learned from completed-run wall-clock, with a static fallback. Lets the New
    schedule form show "thorough ≈ 2 days (from 7 past scans)"."""
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    return JSONResponse({
        "estimates": duration.duration_stats(repo),
        "max_parallel_scans": orchestrator._max_parallel_scans(),
    })


# ── producer tokens (operator mints/revokes) ─────────────────────────────────────

@router.post("/api/producer-tokens")
async def api_mint_producer_token(request: Request) -> JSONResponse:
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if _repo() is None:
        return _unavailable()
    body = await request.json() if request.headers.get("content-length") else {}
    producer = str(body.get("producer") or "").strip()
    if not producer:
        return JSONResponse({"error": "producer name required"}, status_code=400)
    try:
        token = dashboard_auth.mint_producer_token(producer)
    except (ValueError, RuntimeError) as exc:
        _log.warning("producer token mint failed: %s", exc)
        return JSONResponse({"error": "could not mint producer token"}, status_code=400)
    return JSONResponse({"producer": producer, "token": token}, status_code=201)


@router.delete("/api/producer-tokens/{producer}")
async def api_revoke_producer_token(producer: str, request: Request) -> JSONResponse:
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if _repo() is None:
        return _unavailable()
    return JSONResponse({"revoked": dashboard_auth.revoke_producer_tokens(producer)})


# ── producer enqueue / read (producer OR operator) ───────────────────────────────

@router.get("/api/schedule")
async def api_producer_plan(request: Request) -> JSONResponse:
    """Read-only plan view for a producer (Source): the committed (active) upcoming
    occurrences — target / day / status / label only, no budgets, scope, or other
    producers' internals — plus this producer's own pending proposals. Lets Source
    see what's already planned before it proposes."""
    role = _role(request)
    if role not in ("producer", "operator"):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    now = datetime.now(UTC)
    hi = now + timedelta(days=_PRODUCER_PLAN_HORIZON_DAYS)
    plan: list[dict] = []
    for sched in repo.list_schedules(status="active"):
        payload = sched.get("payload") or {}
        try:
            times = recurrence.occurrences_between(sched, now, hi, cap=200)
        except RecurrenceError:
            times = []
        for t in times:
            plan.append({
                "scheduled_for": t.isoformat(),
                "target": payload.get("target", ""),
                "depth": payload.get("depth", ""),
                "label": sched.get("label", ""),
                "status": "scheduled",
            })
            if len(plan) >= 500:
                break
        if len(plan) >= 500:
            break
    plan.sort(key=lambda x: x["scheduled_for"])
    out: dict = {"plan": plan[:500]}
    if role == "producer":
        mine = repo.list_schedules(status="proposed", producer=_subject(request))
        out["proposals"] = [_proposal_public(s) for s in mine]
    return JSONResponse(out)


@router.post("/api/schedule")
async def api_enqueue(request: Request) -> JSONResponse:
    """Enqueue a scan onto the shared scheduler. A producer token scopes it to that
    producer; the operator may pass a ``producer`` field. Idempotent on
    (producer, dedupe_key) — safe for Source/CI to re-post."""
    role = _role(request)
    repo = _repo()
    if repo is None:
        return _unavailable()
    try:
        body = await request.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        return JSONResponse({"error": "request body must be an object"}, status_code=400)
    if role == "producer":
        producer = _subject(request) or "producer"
        status = "proposed"           # producers PROPOSE; an operator accepts in the Proposals tab
    elif role == "operator":
        producer = str(body.get("producer") or "api").strip() or "api"
        status = "active"
    else:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        sched = _build_schedule(body, producer, producer, status=status)
    except (ValueError, RecurrenceError) as exc:
        _log.info("enqueue rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCHEDULE}, status_code=400)
    created = repo.create_schedule(sched)
    created = _set_next_fire(repo, created)
    return JSONResponse({"id": created["id"], "status": created["status"],
                         "next_fire_at": created.get("next_fire_at", "")}, status_code=201)


@router.delete("/api/schedule/{sched_id}")
async def api_producer_cancel(sched_id: str, request: Request) -> JSONResponse:
    """Archive a schedule. Deletion is operator-only (the agent-smith dashboard);
    producers propose and cannot delete — a producer token gets 403 here."""
    role = _role(request)
    repo = _repo()
    if repo is None:
        return _unavailable()
    if role == "producer":
        return JSONResponse({"error": "deletion is operator-only"}, status_code=403)
    if role != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if repo.get_schedule(sched_id) is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    repo.update_schedule(sched_id, status="archived")
    return JSONResponse({"ok": True})

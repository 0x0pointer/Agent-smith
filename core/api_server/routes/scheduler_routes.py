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
from datetime import datetime, timezone

from fastapi import Request
from fastapi.responses import JSONResponse

from control_plane import orchestrator, scheduler, schedules
from core import dashboard_auth
from core import db as _db
from core.scheduling import duration

from ._common import router

_log = logging.getLogger(__name__)
UTC = timezone.utc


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


async def _fire_now(repo, sched: dict) -> dict:
    """Create an immediate occurrence and launch it now via the scheduler's single
    launch path (claimed → create_run → running/failed, last_fired_at). Returns
    {occurrence_id, run_id}."""
    return await asyncio.to_thread(scheduler.fire_now, repo, sched)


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
        created = schedules.create(repo, schedules.build(body, "operator", _subject(request)), day_cap=True)
    except schedules.DayFullError as exc:              # operator-safe message by contract
        return JSONResponse({"error": str(exc)}, status_code=409)
    except ValueError as exc:
        _log.info("schedule create rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCHEDULE}, status_code=400)
    return JSONResponse(_public(created), status_code=201)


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

    status = str(body.get("status") or "").strip()
    if status and status not in ("active", "paused", "archived"):
        return JSONResponse({"error": "invalid status"}, status_code=400)   # before anything is stored
    rebuilt = schedules.edits_plan(body)
    if rebuilt:
        try:
            schedules.edit(repo, sched, body)
        except schedules.DayFullError as exc:          # operator-safe message by contract
            return JSONResponse({"error": str(exc)}, status_code=409)
        except ValueError as exc:
            _log.info("schedule edit rejected: %s", exc)
            return JSONResponse({"error": _ERR_BAD_SCHEDULE}, status_code=400)

    fields: dict = {}
    if status:
        fields["status"] = status
    if not rebuilt:
        if "label" in body:
            fields["label"] = str(body.get("label") or "")[:200]
        if "grace_seconds" in body:
            fields["grace_seconds"] = schedules.clean_grace(body.get("grace_seconds"))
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
    except orchestrator.AtCapacityError as exc:        # operator-safe message by contract
        _log.info("run-now deferred: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=503)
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
    except orchestrator.AtCapacityError as exc:        # operator-safe message by contract
        _log.info("reschedule deferred: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=503)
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
    schedules.accept(repo, sched_id)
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
    return JSONResponse({"year": year, "occurrences": schedules.planner(repo, year)})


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
        "max_parallel_scans": orchestrator.max_parallel_scans(),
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
    out: dict = {"plan": schedules.upcoming(repo)}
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
        created = schedules.create(repo, schedules.build(body, producer, producer, status=status))
    except ValueError as exc:
        _log.info("enqueue rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCHEDULE}, status_code=400)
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

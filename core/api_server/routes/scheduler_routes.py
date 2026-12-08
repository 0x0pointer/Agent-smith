"""Scan scheduler API — operator CRUD + planner, and a scoped producer enqueue.

Operator endpoints need the operator token. ``POST /api/schedule`` and
``DELETE /api/schedule/{id}`` also accept a *producer* token (Source / CI): a
producer may enqueue and manage only its own schedules, never read or steer the
operator's. All schedules live in the control-plane DB, so these routes need it
(503 otherwise).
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
from core.scheduling import recurrence
from core.scheduling.recurrence import RecurrenceError

from ._common import router

_log = logging.getLogger(__name__)
UTC = timezone.utc

_GRACE_MAX = 7 * 24 * 3600            # a week; stops a typo locking an item "pending" forever
_PLANNER_MAX = 4000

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


def _clean_grace(value) -> int:
    try:
        g = int(value)
    except (TypeError, ValueError):
        return 7200
    return max(0, min(g, _GRACE_MAX))


def _build_schedule(body: dict, producer: str, subject: str) -> dict:
    """Validate a create/enqueue body and shape it for the repo. Raises
    ValueError / RecurrenceError on bad input."""
    if not isinstance(body, dict):
        raise ValueError("request body must be an object")
    payload = orchestrator.validate_scan_request(body)     # scan params
    recurrence.validate(body)                              # timing
    kind = str(body.get("schedule_kind") or "once").strip()
    sched = {
        "producer": producer,
        "created_by": subject,
        "label": str(body.get("label") or "")[:200],
        "status": "active",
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
    """v1 edits: status (pause/resume/active), label, grace_seconds. Change the
    timing by deleting and recreating — keeps occurrence bookkeeping simple."""
    if _role(request) != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo = _repo()
    if repo is None:
        return _unavailable()
    if repo.get_schedule(sched_id) is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    body = await request.json() if request.headers.get("content-length") else {}
    fields: dict = {}
    status = str(body.get("status") or "").strip()
    if status:
        if status not in ("active", "paused", "archived"):
            return JSONResponse({"error": "invalid status"}, status_code=400)
        fields["status"] = status
    if "label" in body:
        fields["label"] = str(body.get("label") or "")[:200]
    if "grace_seconds" in body:
        fields["grace_seconds"] = _clean_grace(body.get("grace_seconds"))
    if not fields:
        return JSONResponse({"error": "nothing to update"}, status_code=400)
    repo.update_schedule(sched_id, **fields)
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

    def _item(sched, when_iso, occ):
        payload = sched.get("payload") or {}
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
            "depth": payload.get("depth", ""),
            "schedule_kind": sched.get("schedule_kind", "once"),
        }

    for sched in repo.list_schedules():
        if sched.get("status") == "archived":
            continue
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


# ── producer enqueue (producer OR operator) ──────────────────────────────────────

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
    elif role == "operator":
        producer = str(body.get("producer") or "api").strip() or "api"
    else:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        sched = _build_schedule(body, producer, producer)
    except (ValueError, RecurrenceError) as exc:
        _log.info("enqueue rejected: %s", exc)
        return JSONResponse({"error": _ERR_BAD_SCHEDULE}, status_code=400)
    created = repo.create_schedule(sched)
    created = _set_next_fire(repo, created)
    return JSONResponse({"id": created["id"], "status": created["status"],
                         "next_fire_at": created.get("next_fire_at", "")}, status_code=201)


@router.delete("/api/schedule/{sched_id}")
async def api_producer_cancel(sched_id: str, request: Request) -> JSONResponse:
    """Cancel (archive) a schedule. A producer may cancel only its own."""
    role = _role(request)
    repo = _repo()
    if repo is None:
        return _unavailable()
    sched = repo.get_schedule(sched_id)
    if sched is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    if role == "producer":
        if sched.get("producer") != _subject(request):
            return JSONResponse({"error": "forbidden"}, status_code=403)
    elif role != "operator":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    repo.update_schedule(sched_id, status="archived")
    return JSONResponse({"ok": True})

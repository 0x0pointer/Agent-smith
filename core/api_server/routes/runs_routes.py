from __future__ import annotations

import asyncio
import json
import logging

from fastapi import Request
from fastapi.responses import JSONResponse

from control_plane import orchestrator
from core import run_context as _run_context

from ._common import router

_LOG = logging.getLogger(__name__)


def _is_operator(request: Request) -> bool:
    return getattr(request.state, "role", "") == "operator"


def _service_unavailable(action: str, exc: RuntimeError) -> JSONResponse:
    _LOG.warning("runs route %s failed: %s", action, exc)
    return JSONResponse({"error": "service unavailable"}, status_code=503)


@router.get("/api/control-plane")
async def api_control_plane(request: Request) -> JSONResponse:
    """Tell the dashboard which mode it is in.

    ``enabled`` is true when the control-plane database is reachable (multi-run
    platform mode); ``role`` / ``run_id`` describe the caller's token. The UI
    uses this to decide whether to gate the tabs behind selecting a scan — in
    classic single-run mode (no database) nothing is gated.
    """
    from core import db as _db

    return JSONResponse({
        "enabled": _db.get_repository() is not None,
        "role": getattr(request.state, "role", "") or "",
        "run_id": getattr(request.state, "run_id", "") or "",
    })


@router.get("/api/sources")
async def api_sources() -> JSONResponse:
    """Sources (local knowledge bases) a new scan can be bound to.

    Names and localhost URLs from the Source registry (``sources.yaml`` or
    ``SOURCE_REGISTRY``). Read-only; an unreadable registry yields an empty list.
    """
    try:
        from core.sources import list_sources

        sources = [{"name": name, "url": str((meta or {}).get("url") or "")}
                   for name, meta in sorted(list_sources().items())]
    except Exception:
        _LOG.exception("api_sources failed")
        sources = []
    return JSONResponse({"sources": sources})


@router.get("/api/agents")
async def api_agents(request: Request) -> JSONResponse:
    """The agent CLIs + models a new scan can pick (operator only).

    Shape: ``{default_client, clients:[{id,label,installed,models:[{id,label,group}]}]}``
    — the wizard fills the Platform dropdown and, per platform, the Model dropdown.
    """
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    from control_plane import agents

    return JSONResponse(agents.list_agents())


@router.get("/api/runs")
async def api_runs(request: Request) -> JSONResponse:
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return JSONResponse(orchestrator.list_runs())


@router.post("/api/runs")
async def api_create_run(request: Request) -> JSONResponse:
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        body = await request.json()
        # Off the event loop: starting a scan waits a few seconds to see that the
        # agent stays up, and the dashboard must keep answering meanwhile.
        return JSONResponse(await asyncio.to_thread(orchestrator.create_run, body))
    except json.JSONDecodeError:
        return JSONResponse({"error": "malformed json"}, status_code=400)
    except orchestrator.RunIdCollisionError:
        return JSONResponse({"error": "could not allocate a unique run id, try again"}, status_code=409)
    except orchestrator.WorkerStartError as exc:
        # The agent could not be started or died at once; `public` is one of the
        # orchestrator's fixed plain-language reasons (never process output).
        _LOG.warning("runs route create: worker did not start: %s", exc.public)
        return JSONResponse({"error": exc.public}, status_code=502)
    except orchestrator.AtCapacityError as exc:
        # Max-parallel-scans cap reached — a plain operator message, not a failure.
        return JSONResponse({"error": str(exc)}, status_code=429)
    except ValueError as exc:
        # A fixed message per validation rule — never the exception text itself.
        return JSONResponse({"error": orchestrator.public_validation_error(exc)}, status_code=400)
    except RuntimeError as exc:
        return _service_unavailable("create", exc)


@router.post("/api/runs/{run_id}/token")
async def api_mint_run_token(run_id: str, request: Request) -> JSONResponse:
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        return JSONResponse(orchestrator.mint_existing_run_token(run_id))
    except KeyError:
        return JSONResponse({"error": "run not found"}, status_code=404)
    except RuntimeError as exc:
        return _service_unavailable("mint_token", exc)


@router.post("/api/runs/{run_id}/resume")
async def api_resume_run(run_id: str, request: Request) -> JSONResponse:
    """Start an idle run's agent again (operator, or that run's own token)."""
    role = getattr(request.state, "role", "")
    token_run_id = getattr(request.state, "run_id", "")
    if role != "operator" and token_run_id != run_id:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        return JSONResponse(_public_resume_result(orchestrator.resume_run(run_id)))
    except KeyError:
        return JSONResponse({"error": "run not found"}, status_code=404)
    except orchestrator.UnsafeRunPath:
        return JSONResponse({"error": "run not found"}, status_code=404)
    except RuntimeError as exc:
        return _service_unavailable("resume", exc)


def _public_resume_result(result: dict) -> dict:
    """The fields of a resume result that are safe and useful to a client."""
    body = {"run_id": str(result.get("run_id") or ""), "resumed": bool(result.get("resumed"))}
    if result.get("pid"):
        body["pid"] = int(result["pid"])
    if not body["resumed"]:
        body["reason"] = "already running" if result.get("reason") == "already running" else "run is not active"
    return body


def _may_access_run(request: Request, run_id: str) -> bool:
    return getattr(request.state, "role", "") == "operator" or getattr(request.state, "run_id", "") == run_id


def _run_workdir(run_id: str):
    """The run's contained workdir. Raises orchestrator.UnsafeRunPath on a crafted id."""
    from core import db as _db

    repo = _db.get_repository()
    recorded = (repo.get_run(run_id) or {}).get("workdir") if repo else None
    return orchestrator._contained_workdir(run_id, recorded)


# ── Per-run Human-Intervention (HIR) render + respond ─────────────────────────
# The single-run /api/intervention routes read the dashboard process's own
# scan_session (repo root), so they never see a control-plane run's HIR (written
# into runs/<id>/session.json by the worker or the QA companion). These run-scoped
# routes read/write THAT run's session — the worker's own source of truth, which it
# reconciles on its next tool call, exactly like phase-advance (_advance_run_phase).
_RUN_TERMINAL_STATUSES = ("complete", "incomplete_with_unresolved_blockers", "limit_reached", "stopped", "failed")
_TERMINAL_CHOICES = ("ACCEPT_PARTIAL", "FORCE_COMPLETE", "COMPLETE", "ABORT")


def _load_run_session(run_id: str):
    """(session_doc, session_path) for a run. The workdir session.json is the worker's
    live source of truth; the DB snapshot is the fallback. Raises UnsafeRunPath on a
    crafted run_id (the orchestrator's containment check)."""
    from core import db as _db

    repo = _db.get_repository()
    recorded = (repo.get_run(run_id) or {}).get("workdir") if repo else None
    workdir = orchestrator._contained_workdir(run_id, recorded)
    path = workdir / "session.json"
    doc: dict = {}
    try:
        if path.exists():
            doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        doc = {}
    if not isinstance(doc, dict) or not doc:
        snap = _db.load_snapshot("session", run_id=run_id)
        doc = snap if isinstance(snap, dict) else {}
    return doc, path


def _write_run_session(run_id: str, doc: dict, path) -> None:
    """Persist a run's session doc to its workdir (worker reconciles) + the DB snapshot
    AND the runs-table row, best-effort.

    The runs-table row's ``status`` is what list_runs/get_run return — and the
    supervisor keys its WORKING/DEAD/paused classification on exactly that. Writing only
    session.json + the snapshot left the row stale: after an operator resolved an HIR
    here (status → running in the doc), the row still said 'intervention_required', so
    the supervisor routed the run to the paused branch and NEVER respawned its dead
    worker — the resolved scan sat idle with its steering directive unread. upsert_run
    keeps the row in lockstep with the doc so the supervisor sees the resume."""
    from core import db as _db

    # CWE-117 / Sonar S5145: run_id originates from a URL path param. Sanitize it to
    # the run-id charset ([a-z0-9-]) before it reaches any log line or the run store,
    # so a crafted value (encoded CR/LF, path chars) can't forge log entries. A real
    # run-<hex> id is unchanged.
    run_id = _run_context.sanitize_run_id(run_id)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
    except OSError:
        _LOG.exception("run intervention: could not write session.json for %s", run_id)
    repo = _db.get_repository()
    if repo is not None:
        try:
            repo.upsert_run(run_id, doc, str(getattr(path, "parent", "") or ""))
        except Exception:
            _LOG.debug("run intervention: run-row update failed for %s", run_id, exc_info=True)
        try:
            repo.save_snapshot(run_id, "session", doc)
        except Exception:
            _LOG.debug("run intervention: snapshot mirror failed for %s", run_id, exc_info=True)


@router.get("/api/runs/{run_id}/intervention")
async def api_run_intervention(run_id: str, request: Request) -> JSONResponse:
    """The run's current HIR (code/situation/options/tried) if it is paused, else inactive.

    Run-scoped twin of GET /api/intervention — this is what lets the dashboard pop the
    GO-DEEPER/SKIP dialog for a control-plane run (the QA companion's HIR lands here)."""
    if not _may_access_run(request, run_id):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        doc, _ = _load_run_session(run_id)
    except orchestrator.UnsafeRunPath:
        return JSONResponse({"active": False})
    # Keyed on the UNRESOLVED prompt (intervention_pending), NOT status=='intervention_required'.
    # The worker/supervisor race can leave status=='running' with the prompt still waiting, so a
    # status check here returned {active:false} and the dialog went empty while the "paused" badge
    # (which already keys on the dict) still showed — the exact dead-end the operator hit on mobile.
    from core.session import intervention_pending
    if intervention_pending(doc):
        return JSONResponse({"active": True, **doc["intervention"]})
    return JSONResponse({"active": False})


@router.post("/api/runs/{run_id}/intervention/respond")
async def api_run_intervention_respond(run_id: str, request: Request) -> JSONResponse:
    """Human answers a control-plane run's HIR. Body: {"choice": "DEEPER", "message": "..."}.

    Non-terminal choices (HINT/SKIP/DEEPER/ABORT_TARGET/…) resolve the intervention in the
    run's own session (status → running) and queue a RUN-SCOPED steering directive so the
    worker acts on the operator's instruction on its next tool call. Terminal choices
    (ABORT/ACCEPT_PARTIAL/FORCE_COMPLETE) end the run."""
    if not _may_access_run(request, run_id):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    # CWE-117 / Sonar S5145: neutralize the path param before it feeds logs / the run store.
    run_id = _run_context.sanitize_run_id(run_id)
    from datetime import datetime, timezone

    from core.steering import RESUME_REQUIRED, steering_queue

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"ok": False, "error": "malformed json"}, status_code=400)
    choice = str((body or {}).get("choice", "")).strip()
    message = str((body or {}).get("message", "")).strip()
    if not choice and not message:
        return JSONResponse({"ok": False, "error": "choice or message required"}, status_code=400)

    try:
        doc, path = _load_run_session(run_id)
    except orchestrator.UnsafeRunPath:
        return JSONResponse({"error": "run not found"}, status_code=404)
    if not doc:
        return JSONResponse({"error": "run not found"}, status_code=404)

    # Resolve the intervention in the run's own doc (mirrors core.session.resolve_intervention).
    iv = doc.get("intervention")
    history = doc.setdefault("intervention_history", [])
    history[:] = [h for h in history if h is not None]
    if isinstance(iv, dict):
        iv["resolved_at"] = datetime.now(timezone.utc).isoformat()
        iv["resolution"] = {"choice": choice, "message": message}
        history.append(iv)
    doc["intervention"] = None

    choice_u = choice.upper().replace(" ", "_")
    terminal_choice = choice_u in _TERMINAL_CHOICES
    already_terminal = doc.get("status") in _RUN_TERMINAL_STATUSES
    if not terminal_choice and not already_terminal:
        doc["status"] = "running"
    _write_run_session(run_id, doc, path)

    human_instruction = f"Human resolved HIR — choice='{choice}'" + (f": {message}" if message else "")

    if terminal_choice and not already_terminal:
        aborted = choice_u == "ABORT"
        try:
            orchestrator._end_run(
                run_id,
                "stopped" if aborted else "complete",
                "operator_abort" if aborted else "operator_accept_partial",
            )
        except Exception as exc:
            return _service_unavailable("intervention_terminal", exc if isinstance(exc, RuntimeError) else RuntimeError(str(exc)))
        return JSONResponse({"ok": True, "completed": True, "instruction": human_instruction})

    # Non-terminal: a RUN-SCOPED directive (steering_queue is already run-aware).
    steering_queue.add_directive(
        code=RESUME_REQUIRED,
        message=f"HUMAN RESPONSE: {human_instruction}. Act on this instruction now, then continue the scan.",
        priority="high", skill=None, trigger="HIR_RESOLVED", force=True, run_id=run_id,
    )
    # Respawn the worker NOW (after the directive is queued, so it is picked up on recovery)
    # instead of waiting for the supervisor to notice the resolved run — the supervisor's
    # anti-thrash min-gap (~90s) could leave the answered scan showing "idle / agent stopped"
    # for up to a minute+ after the operator answered. Best-effort: resume_run no-ops when a
    # worker is already alive (no double-spawn), and the supervisor stays the backstop.
    respawned = False
    try:
        respawned = bool(orchestrator.resume_run(run_id).get("resumed"))
    except Exception:
        _LOG.debug("run intervention: immediate resume of %s failed; supervisor will retry", run_id, exc_info=True)
    return JSONResponse({"ok": True, "resumed": True, "respawned": respawned, "instruction": human_instruction})


@router.get("/api/runs/{run_id}/work")
async def api_run_work(run_id: str, request: Request) -> JSONResponse:
    """The run's work queue: items waiting, the one in progress, and history."""
    if not _may_access_run(request, run_id):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    from control_plane import work_queue

    return JSONResponse(work_queue.summary(run_id))


@router.post("/api/runs/{run_id}/work")
async def api_enqueue_run_work(run_id: str, request: Request) -> JSONResponse:
    """Queue a work item for the run. Body: {"title": "...", "text": "..."}.

    Operator only. This is also the push entry point for an integration (e.g. a
    PR scanner) that wants Smith to test something specific: the item waits in
    the queue and is handed to the run when it is idle.
    """
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    from control_plane import work_queue

    try:
        body = await request.json()
        if not isinstance(body, dict) or not str(body.get("text") or body.get("title") or "").strip():
            return JSONResponse({"error": "title or text required"}, status_code=400)
        item_id = work_queue.enqueue_manual(run_id, body.get("title", ""), body.get("text", ""))
    except json.JSONDecodeError:
        return JSONResponse({"error": "malformed json"}, status_code=400)
    except KeyError:
        return JSONResponse({"error": "run not found"}, status_code=404)
    except RuntimeError as exc:
        return _service_unavailable("enqueue_work", exc)
    # Start it right away if the run is idle.
    try:
        work_queue.tick()
    except Exception:
        _LOG.exception("work tick after enqueue failed")
    return JSONResponse({"queued": item_id is not None, "id": item_id})


@router.post("/api/runs/{run_id}/stop")
async def api_stop_run(run_id: str, request: Request) -> JSONResponse:
    role = getattr(request.state, "role", "")
    token_run_id = getattr(request.state, "run_id", "")
    if role != "operator" and token_run_id != run_id:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        result = orchestrator.stop_run(run_id)
    except RuntimeError as exc:
        return _service_unavailable("stop", exc)
    # Cleanup failures carry process/docker error text: report only that cleanup
    # was incomplete (the details are in the server log).
    body = {"run_id": str(result.get("run_id") or ""), "status": "stopped"}
    if result.get("cleanup_errors"):
        body["cleanup_incomplete"] = True
    return JSONResponse(body)


@router.delete("/api/runs/{run_id}")
async def api_delete_run(run_id: str, request: Request) -> JSONResponse:
    """Permanently delete a run: stop its agent + tooling, delete its working
    directory and every run-scoped DB row. Operator (or the run's own token)
    only. Irreversible."""
    role = getattr(request.state, "role", "")
    token_run_id = getattr(request.state, "run_id", "")
    if role != "operator" and token_run_id != run_id:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        result = await asyncio.to_thread(orchestrator.delete_run, run_id)
    except RuntimeError as exc:
        return _service_unavailable("delete", exc)
    return JSONResponse({"ok": True, "run_id": str(result.get("run_id") or run_id)})


# ── Report ────────────────────────────────────────────────────────────────────
# A deterministic report for a finished run (no agent, no tokens): a styled,
# self-contained HTML report straight from findings.json — Print-to-PDF in the
# browser makes a PDF. The dashboard shows the button only on a finished run.
@router.get("/api/runs/{run_id}/report")
async def api_run_report(run_id: str, request: Request):
    """Instant, dependency-free HTML pentest report for a run (operator or run token)."""
    if not _may_access_run(request, run_id):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    from fastapi.responses import HTMLResponse
    from core import reporting

    try:
        workdir = _run_workdir(run_id)
    except orchestrator.UnsafeRunPath:
        return JSONResponse({"error": "run not found"}, status_code=404)
    try:
        html = await asyncio.to_thread(reporting.build_report_html, run_id, workdir)
        filename = reporting.report_filename(run_id, workdir)
    except Exception as exc:  # report generation must never 500 the dashboard
        # Sanitise the user-supplied run_id before logging (CWE-117 log injection):
        # sanitize_run_id restricts it to [a-z0-9-], so CR/LF cannot forge log lines.
        _LOG.exception("report generation failed for %s: %s",
                       _run_context.sanitize_run_id(run_id), exc)
        return JSONResponse({"error": "report generation failed"}, status_code=500)
    headers = {}
    if str(request.query_params.get("download") or "").lower() in ("1", "true", "yes"):
        headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return HTMLResponse(content=html, headers=headers)

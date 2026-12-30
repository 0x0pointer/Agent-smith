"""
Load/write a control-plane RUN's session doc from dashboard routes.

A platform run's worker owns ``<runtime>/runs/<id>/session.json`` and reconciles
external writes to it on its next tool call — that file is its source of truth.
The dashboard reads the DB ``session`` snapshot, and the supervisor classifies
runs off the ``runs`` table row. A route that changes a run's session (HIR
respond, triage, phase advance) must therefore write ALL THREE, or one consumer
acts on stale state: a triage flag only in the DB never reaches the worker, a
status only in session.json never reaches the supervisor.

This is the single writer for that. It applies the orchestrator's workdir
containment (a crafted ``run_id`` raises ``orchestrator.UnsafeRunPath``), writes
session.json atomically, and records the contained workdir on the runs row so it
is never blanked.
"""
from __future__ import annotations

import logging

from control_plane import orchestrator
from core import run_context as _run_context
from core import store as _store

_LOG = logging.getLogger(__name__)


def load_run_session(run_id: str):
    """(session_doc, session_path) for a run. The workdir session.json is the worker's
    live source of truth; the DB snapshot is the fallback. Raises UnsafeRunPath on a
    crafted run_id (the orchestrator's containment check)."""
    from core import db as _db

    repo = _db.get_repository()
    recorded = (repo.get_run(run_id) or {}).get("workdir") if repo else None
    workdir = orchestrator._contained_workdir(run_id, recorded)
    path = workdir / "session.json"
    doc = _store.load(path, default={})
    if not isinstance(doc, dict) or not doc:
        snap = _db.load_snapshot("session", run_id=run_id)
        doc = dict(snap) if isinstance(snap, dict) else {}
    return doc, path


def write_run_session(run_id: str, doc: dict, path) -> None:
    """Persist a run's session doc to its workdir session.json (atomically; the worker
    reconciles it), the runs-table row, AND the DB snapshot — each best-effort.

    The runs-table row's ``status`` is what list_runs/get_run return and what the
    supervisor keys its WORKING/DEAD/paused classification on, so it must move in
    lockstep with the doc. Its ``workdir`` is set to the contained directory that
    holds ``path`` — never to a value read from the doc, which would blank it."""
    from core import db as _db

    # CWE-117 / Sonar S5145: run_id may originate from a URL path param. Sanitize it
    # to the run-id charset before it reaches any log line or the run store.
    run_id = _run_context.sanitize_run_id(run_id)
    # The runs row rebuilds target/status/depth from the doc, and the worker treats
    # session.json as its whole state — a sparse/empty doc (a failed load, a partial
    # dict) would blank both. Refuse it rather than wipe a real run.
    if not isinstance(doc, dict) or ("target" not in doc and "status" not in doc):
        _LOG.warning("run session: refusing to persist a sparse session doc for %s", run_id)
        return
    try:
        _store.save(path, doc)
    except (OSError, TypeError, ValueError):
        _LOG.exception("run session: could not write session.json for %s", run_id)
    repo = _db.get_repository()
    if repo is None:
        return
    try:
        repo.upsert_run(run_id, doc, str(getattr(path, "parent", "") or ""))
    except Exception:
        _LOG.debug("run session: run-row update failed for %s", run_id, exc_info=True)
    try:
        repo.save_snapshot(run_id, "session", doc)
    except Exception:
        _LOG.debug("run session: snapshot mirror failed for %s", run_id, exc_info=True)

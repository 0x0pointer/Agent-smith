"""Run record: one owner for a control-plane run's state across its three stores.

* ``<runtime>/runs/<id>/session.json``: the truth. The run's worker owns it and picks up external
  edits on its next tool call.
* the DB ``session`` snapshot: what the dashboard reads.
* the ``runs`` row: what run lists and the supervisor read.

A change that misses one of them leaves a consumer acting on stale state, so routes, orchestrator
and supervisor ask for a transition here instead of editing the stores. The run id may come from a
URL: ``contained_workdir`` keeps every path inside the runs root.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from core import db as _db
from core import paths as _paths
from core import run_context as _run_context
from core import store as _store
from core.run_status import ENDED, RESUMABLE, normalize

_LOG = logging.getLogger(__name__)


class UnsafeRunPath(ValueError):
    """A run's working directory would fall outside the runs root."""


def contained_workdir(run_id: str, recorded: str | None = None) -> Path:
    """The run's working directory, guaranteed to sit inside ``<runtime>/runs``.

    A crafted id such as ``../../x`` must never turn into a path that is created, read or handed
    to a subprocess. The directory recorded for the run is preferred when it passes the check;
    otherwise the path is derived from the id."""
    root = os.path.realpath(os.path.join(str(_paths.RUNTIME_ROOT), "runs"))
    for candidate in (recorded, os.path.join(root, _run_context.sanitize_run_id(run_id))):
        if not candidate:
            continue
        full = os.path.realpath(str(candidate))
        if full.startswith(root + os.sep):
            return Path(full)
    raise UnsafeRunPath("run working directory is outside the runs root")


def read_workdir(workdir) -> dict:
    """The session document in a run's working directory, or {} when there is none."""
    doc = _store.load(Path(workdir) / _paths.SESSION_FILE.name, default={}) if workdir else {}
    return doc if isinstance(doc, dict) else {}


def load(run_id: str) -> tuple[dict, Path]:
    """The run's session document (the snapshot when the file is missing) and its file path."""
    repo = _db.get_repository()
    recorded = (repo.get_run(run_id) or {}).get("workdir") if repo else None
    workdir = contained_workdir(run_id, recorded)
    doc = read_workdir(workdir)
    if not doc:
        snap = _db.load_snapshot("session", run_id=run_id)
        doc = dict(snap) if isinstance(snap, dict) else {}
    return doc, workdir / _paths.SESSION_FILE.name


def mirror(run_id: str, doc: dict, workdir) -> None:
    """Copy the document to the runs row and the snapshot. On its own only for a run whose worker
    has not written its session file yet."""
    repo = _db.get_repository()
    if repo is not None:
        repo.upsert_run(run_id, doc, str(workdir))
        repo.save_snapshot(run_id, "session", doc)


def _save_file(run_id: str, doc: dict, path: Path) -> bool:
    if not path.parent.is_dir():
        return False
    try:
        _store.save(path, doc)
        return True
    except (OSError, TypeError, ValueError):
        _LOG.exception("run record: could not write session.json for %s", run_id)
        return False


def write(run_id: str, doc: dict, path: Path) -> bool:
    """Persist the document to all three stores, each best-effort. True when the file was written.

    A sparse document (a failed load) is refused: it would blank a real run."""
    run_id = _run_context.sanitize_run_id(run_id)       # it also reaches log lines (CWE-117)
    if not isinstance(doc, dict) or ("target" not in doc and "status" not in doc):
        _LOG.warning("run record: refusing to persist a sparse session doc for %s", run_id)
        return False
    written = _save_file(run_id, doc, path)
    try:
        mirror(run_id, doc, path.parent)
    except Exception:
        _LOG.warning("run record: database mirror failed for %s", run_id, exc_info=True)
    return written


# ── transitions ──────────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _update(run_id: str, fields: dict, drop: tuple[str, ...] = ()) -> None:
    doc, path = load(run_id)
    doc = {"run_id": run_id, **doc, **fields}
    for key in drop:
        doc.pop(key, None)
    # The database first, and its errors raise: the supervisor acts on the row, so a caller must
    # not be told that a run ended while the row still says it runs.
    mirror(run_id, doc, path.parent)
    _save_file(run_id, doc, path)


def seed(run_id: str, doc: dict) -> None:
    """Store the document of a run that is being started, for its tooling to read. The row keeps
    saying "starting", so the supervisor leaves the run alone until ``opened``."""
    _db.get_repository().save_snapshot(run_id, "session", doc)


def opened(run_id: str, doc: dict, workdir) -> None:
    """The run's agent was started. Its worker creates session.json itself."""
    mirror(run_id, doc, workdir)


def settle(run_id: str) -> str:
    """How the run finished, or '' while it did not. The run's own document decides; a row that
    missed the end (its worker could not reach the database) is brought in line."""
    repo = _db.get_repository()
    row = (repo.get_run(run_id) if repo is not None else None) or {}
    was = normalize(load(run_id)[0].get("status") or row.get("status"))
    if was not in ENDED - RESUMABLE:
        return ""
    if normalize(row.get("status")) != was:
        _update(run_id, {"status": was})
    return was


def end(run_id: str, status: str, stop_reason: str, **extra) -> str:
    """End the run and return the status it has now. A run that finished or failed keeps how it
    ended; a stopped one may still be completed. Raises KeyError for an unknown run."""
    repo = _db.get_repository()
    row = repo.get_run(run_id) if repo is not None else None
    doc = load(run_id)[0]
    if row is None and not doc:
        raise KeyError(run_id)
    if was := settle(run_id):
        return was
    _update(run_id, {"status": status, "stop_reason": stop_reason, "finished": _now(), **extra})
    return status


def revive(run_id: str) -> None:
    """A stopped run was picked back up. A finished one is never reopened."""
    if normalize(load(run_id)[0].get("status")) in ENDED - RESUMABLE:
        return
    _update(run_id, {"status": "running"}, drop=("stop_reason", "finished", "cleanup_errors"))


def set_worker_pid(run_id: str, pid: int) -> None:
    """Expose the current worker's pid. Leaves the runs row alone: no status changed."""
    doc, path = load(run_id)
    doc = {"run_id": run_id, **doc, "worker_pid": int(pid or 0)}
    _db.get_repository().save_snapshot(run_id, "session", doc)
    try:
        _store.save(path, doc)
    except OSError:
        pass


def raise_intervention(run_id: str, code: str, situation: str, options: list[str],
                       tried: list[str] | None = None) -> bool:
    """Pause the run on a prompt from OUTSIDE its worker (the supervisor; the worker's own prompts
    come from ``core.session``). Never replaces a prompt that is already waiting."""
    from core.session.intervention import new_intervention
    if _db.get_repository() is None:
        return False
    try:
        doc, path = load(run_id)
    except UnsafeRunPath:
        return False
    if is_ended(doc):
        return False                # its worker finished while the supervisor was deciding
    if doc.get("status") == "intervention_required" and isinstance(doc.get("intervention"), dict):
        return False
    return write(run_id, {"run_id": run_id, **doc, "status": "intervention_required",
                          "intervention": new_intervention(code, situation, list(tried or []), list(options))},
                 path)


def _change(run_id: str, mutate) -> tuple[dict, Path]:
    """Apply ``mutate`` to the run's document as it is stored now, and persist it everywhere."""
    doc, path = load(run_id)
    mutate(doc)
    write(run_id, doc, path)
    return doc, path


def answer_intervention(run_id: str, choice: str, message: str, *, resume: bool, quality_gate: str = "") -> None:
    """Record the operator's answer to the run's prompt. ``resume`` is False when the answer ends
    the run; ``quality_gate`` is how the operator signed it off. An ended run stays ended."""
    from core.session.intervention import resolve_on

    def mutate(doc: dict) -> None:
        resolve_on(doc, choice, message, resume=resume)
        if quality_gate and not is_ended(doc):
            doc["quality_gate"] = quality_gate
    _change(run_id, mutate)


def set_triage(run_id: str, requested: bool) -> None:
    """A triage pass was requested, or it is over (done or cancelled)."""
    from core.session.lifecycle import mark_triage
    _change(run_id, lambda doc: mark_triage(doc, requested))


def note_triage(run_id: str, pending: int) -> dict:
    """Keep the triage stall clock up to date. Returns the run's document; writes only on progress."""
    from core.session import lifecycle
    doc, path = load(run_id)
    if lifecycle.note_triage(doc, pending):
        write(run_id, doc, path)
    return doc


def advance_phase(run_id: str, phase: str) -> None:
    """The operator moved the run on to ``phase``."""
    from core.session.phases import current_phase, phase_label
    from core.session.readiness import apply_transition
    before = []

    def mutate(doc: dict) -> None:
        before.append(current_phase(doc))
        apply_transition(doc, phase)
    _, path = _change(run_id, mutate)
    append_note(run_id, path, f"PHASE_ADVANCE {before[0]} → {phase} (operator): {phase_label(phase)}")


def is_ended(doc: dict) -> bool:
    return doc.get("status") in ENDED


def append_note(run_id: str, path: Path, message: str) -> None:
    """Append a NOTE line to the run's OWN ``logs/pentest.log``, in ``core.logger``'s format, so an
    operator action taken in the dashboard process lands beside the worker's entries. ``message``
    must be code-owned text (no target or request data). Never raises."""
    try:
        from core import logger as _logger
        log_file = path.parent / "logs" / "pentest.log"
        log_file.parent.mkdir(parents=True, exist_ok=True)
        record = logging.LogRecord("pentest", logging.INFO, __file__, 0, "NOTE         %s", (message,), None)
        record.run = f"[{_run_context.sanitize_run_id(run_id)}]  "
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(_logger._fmt.format(record) + "\n")
        try:
            os.chmod(log_file, 0o600)   # owner-only, like core.logger (AS-15)
        except OSError:
            pass
    except Exception:
        _LOG.debug("run record: could not append a note", exc_info=True)

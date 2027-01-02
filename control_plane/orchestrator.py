from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib import error as urllib_error
from urllib import request as urllib_request

from control_plane import launch, processes, recovery, run_record, tooling, worker
from core import dashboard_auth
from core import db as _db
from core import paths as _paths
from core.run_status import ACTIVE, FINISHED, RESUMABLE
from tools.docker_cli import docker_executable

_LOG = logging.getLogger(__name__)

_DEPTHS = {"recon", "standard", "thorough", "danger"}
_TARGET_MAX_LENGTH = 2048
_LIST_MAX_ITEMS = 128
_LIST_ENTRY_MAX_LENGTH = 512
_DEFAULT_DATABASE_URL = "postgresql+psycopg://smith:smith@127.0.0.1:55432/agent_smith"
_CONTROL_PLANE_PORT = 7777
_COMPOSE_FILE = _paths.REPO_ROOT / "docker-compose.yml"
_RUN_ID_ATTEMPTS = 5
_NOTES_MAX_LENGTH = 4000
_CODEBASE_MAX_LENGTH = 1024
# Optional per-scan budgets the operator may set when starting a scan. They are
# session(action="start") options, so the run's own tool server enforces them.
_LIMIT_BOUNDS = {"max_time_minutes": (5, 10080), "max_cost_usd": (0.1, 10000)}

class RunIdCollisionError(RuntimeError):
    pass


class AtCapacityError(RuntimeError):
    """create_run was refused because the max-parallel-scans cap is already met.

    The message is plain-language and safe to show the operator; the New Scan POST
    turns it into a 429 and the scheduler defers the occurrence instead of failing it.
    """


def max_parallel_scans() -> int:
    """The global cap on concurrently-running scans (New Scan + scheduler share it).

    ``SMITH_MAX_PARALLEL_SCANS`` is the setting; the legacy
    ``SMITH_SCHEDULER_MAX_CONCURRENT`` is honoured as a fallback. Default 3."""
    for key in ("SMITH_MAX_PARALLEL_SCANS", "SMITH_SCHEDULER_MAX_CONCURRENT"):
        raw = os.environ.get(key, "").strip()
        if raw:
            try:
                return max(1, int(raw))
            except ValueError:
                pass
    return 3


def count_active_runs() -> int:
    """How many scans are live right now (status in ACTIVE) — every run,
    manual or scheduled, so the cap is truly global. Best-effort: a DB hiccup → 0."""
    try:
        return sum(1 for r in (_db.list_runs() or [])
                   if str((r or {}).get("status") or "").lower() in ACTIVE)
    except Exception:
        return 0


def _dashboard_base_url() -> str:
    return f"http://127.0.0.1:{_CONTROL_PLANE_PORT}"


def _new_run_id() -> str:
    return f"run-{uuid.uuid4().hex[:8]}"


def _validate_string_list(name: str, value: object) -> list[str]:
    if value in (None, ""):
        return []
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    if len(value) > _LIST_MAX_ITEMS:
        raise ValueError(f"{name} exceeds {_LIST_MAX_ITEMS} entries")
    cleaned: list[str] = []
    for entry in value:
        text = str(entry or "").strip()
        if not text:
            continue
        if len(text) > _LIST_ENTRY_MAX_LENGTH:
            raise ValueError(f"{name} entry too long")
        cleaned.append(text)
    return cleaned


def _validate(payload: object) -> tuple[str, str, list[str], list[str]]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    target = str(payload.get("target") or "").strip()
    depth = str(payload.get("depth") or "standard").strip() or "standard"
    # target is OPTIONAL here — a codebase-only white-box scan has no live target.
    # create_run() requires EITHER a target OR a code folder, enforced once the
    # codebase has also been validated (so the two are reconciled in one place).
    if len(target) > _TARGET_MAX_LENGTH:
        raise ValueError("target too long")
    if depth not in _DEPTHS:
        raise ValueError("invalid depth")
    scope = _validate_string_list("scope", payload.get("scope"))
    out_of_scope = _validate_string_list("out_of_scope", payload.get("out_of_scope"))
    return target, depth, scope, out_of_scope


_MODEL_MAX_LENGTH = 200


def _validate_agent(payload: object) -> tuple[str, str]:
    """Optional per-scan agent choice: which client CLI and which model.

    ``client`` must be one of the known agent CLIs; empty/absent falls back to the
    server default (``SMITH_WORKER_CLIENT``), resolved at spawn time. ``model`` is a
    free string the chosen client understands (``provider/model`` for opencode, a
    model id for claude/codex); empty means the client's own default.
    """
    if not isinstance(payload, dict):
        return "", ""
    client = str(payload.get("client") or "").strip().lower()
    if client and client not in worker.KNOWN_CLIENTS:
        raise ValueError("invalid client")
    model = str(payload.get("model") or "").strip()
    if len(model) > _MODEL_MAX_LENGTH:
        raise ValueError("model too long")
    return client, model


def _workdir_for(run_id: str) -> Path:
    path = run_record.contained_workdir(run_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _workdir_path_for(run_id: str) -> Path:
    return Path(_paths.RUNTIME_ROOT) / "runs" / run_id


# Messages a client may be shown for a rejected start request. The route answers
# with one of these constants rather than with exception text.
PUBLIC_VALIDATION_ERRORS = (
    "request body must be an object",
    "target required",
    "target or code folder required",
    "target too long",
    "invalid depth",
    "invalid client",
    "invalid model_profile",
    "model too long",
    "scope must be a list",
    "out_of_scope must be a list",
    "scope entry too long",
    "out_of_scope entry too long",
    "unknown source",
    "notes too long",
    "invalid limit",
    "code folder not found",
    "code folder must be a full path",
    "code folder cannot be a whole drive",
    "code folder is outside the allowed folders",
)


def public_validation_error(exc: Exception) -> str:
    """Map a validation failure onto one of the fixed public messages."""
    text = str(exc)
    for known in PUBLIC_VALIDATION_ERRORS:
        if text == known or text.startswith(known):
            return known
    if "exceeds" in text and "entries" in text:
        return "too many scope entries"
    return "invalid request"


def _validate_source(payload: object) -> str:
    """Optional Source (knowledge base) to bind to the run.

    Must be a name from the Source registry (``sources.yaml``). Checked here so a
    typo fails the request instead of silently starting a scan without it.
    """
    name = str((payload or {}).get("source") or "").strip() if isinstance(payload, dict) else ""
    if not name:
        return ""
    from core.sources import list_sources

    if name not in list_sources():
        raise ValueError(f"unknown source '{name[:64]}'")
    return name


def _code_roots() -> list[str]:
    """Folders a white-box code folder must sit inside: ``SMITH_CODE_ROOTS``.

    A list separated like PATH (``;`` on Windows, ``:`` elsewhere). Unset, the
    default, allows any folder on this machine: the operator picks it and only an
    operator can start a scan. Set it on a shared install to keep scans to the
    folders that hold project code.
    """
    raw = os.environ.get("SMITH_CODE_ROOTS", "")
    return [os.path.realpath(os.path.expanduser(part.strip())) for part in raw.split(os.pathsep) if part.strip()]


def _is_inside(path: str, root: str) -> bool:
    """True when the real path ``path`` is ``root`` or lies under it."""
    path, root = os.path.normcase(path), os.path.normcase(root).rstrip(os.sep)
    return path == root or path.startswith(root + os.sep)


def validate_codebase(value: object) -> str:
    """The source-code folder for a white-box scan, as a real absolute path.

    '' when none was given. Raises ``ValueError`` for anything that is not an
    existing folder on this machine, for a folder outside ``SMITH_CODE_ROOTS``
    when that is set, and for a whole drive or filesystem root: the code scanners
    walk the entire tree they are pointed at.
    """
    raw = str(value or "").strip().strip('"')
    if not raw:
        return ""
    if len(raw) > _CODEBASE_MAX_LENGTH or "\x00" in raw:
        raise ValueError("code folder not found")
    expanded = os.path.expanduser(raw)
    if not os.path.isabs(expanded):
        raise ValueError("code folder must be a full path")
    real = os.path.realpath(expanded)
    roots = _code_roots()
    if roots and not any(_is_inside(real, root) for root in roots):
        raise ValueError("code folder is outside the allowed folders")
    if not os.path.isdir(real):
        raise ValueError("code folder not found")
    if os.path.dirname(real) == real:
        raise ValueError("code folder cannot be a whole drive")
    return real


def _validate_extras(payload: object) -> dict:
    """Optional start settings: operator notes, a code folder, time / cost limits.

    Returns only the keys that were set: ``notes`` (free text for the agent —
    context such as test-account details or what to focus on), ``codebase`` (a
    source-code folder, making it a white-box scan) and the limits in
    ``_LIMIT_BOUNDS``.
    """
    if not isinstance(payload, dict):
        return {}
    extras: dict = {}
    notes = str(payload.get("notes") or "").strip()
    if len(notes) > _NOTES_MAX_LENGTH:
        raise ValueError("notes too long")
    if notes:
        extras["notes"] = notes
    codebase = validate_codebase(payload.get("codebase"))
    if codebase:
        extras["codebase"] = codebase
    for key, (low, high) in _LIMIT_BOUNDS.items():
        raw = payload.get(key)
        if raw in (None, ""):
            continue
        if isinstance(raw, bool):
            raise ValueError("invalid limit")
        try:
            value = float(raw)
        except (TypeError, ValueError):
            raise ValueError("invalid limit") from None
        if value == 0:                              # the dashboard's "Unlimited" option
            extras[key] = 0                         # compute_limits maps 0 -> uncapped
            continue
        if not low <= value <= high:                # also false for NaN
            raise ValueError("invalid limit")
        extras[key] = int(value) if key == "max_time_minutes" else round(value, 2)
    return extras


def _validate_scan_mode(payload: object) -> str:
    """'benchmark' when the operator ticked 'Run fully autonomously', else 'pentest'.

    Benchmark mode is fully hands-off: the worker auto-resolves every would-be
    human-intervention pause (core.qa_agent.hir) instead of waiting for the operator.
    """
    autonomous = isinstance(payload, dict) and (
        bool(payload.get("autonomous")) or payload.get("scan_mode") == "benchmark")     # a stored schedule
    return "benchmark" if autonomous else "pentest"


def _validate_model_profile(payload: object) -> str:
    """Optional explicit model profile (full|medium|small) for this run.

    Empty means derive it from the chosen model, as before. When set it is seeded onto
    the session doc, and the run's tool server gets it to the worker as SMITH_MODEL_PROFILE,
    which detect_profile ranks above every model/context-window signal.
    """
    if not isinstance(payload, dict):
        return ""
    raw = str(payload.get("model_profile") or "").strip().lower()
    if not raw:
        return ""
    from core.model_detect import VALID_PROFILES
    if raw not in VALID_PROFILES:
        raise ValueError("invalid model_profile")
    return raw


def _validate_operator_gated(payload: object) -> bool:
    """True when the operator ticked 'Operator-controlled phases' in the New-scan wizard.

    Holds this run at each A→B→C boundary until the operator advances (dashboard 'Advance
    phase' button / typed steer), instead of auto-advancing on saturation. Threaded onto the
    seed session doc and read by gates._phases_operator_gated. Default False = auto-advance.
    """
    return isinstance(payload, dict) and bool(payload.get("operator_gated"))


def run_agent_state(run_id: str) -> dict:
    """Is this run's agent working, or is the run idle (open, nothing running)?"""
    row = _stored_run(run_id)
    return {"run_id": run_id, "alive": worker.alive(run_id), "idle": _is_idle(row),
            "status": row.get("status"), "idle_since": row.get("updated_at")}


def _is_idle(row: dict) -> bool:
    """Open, but its agent is gone: it waits for the operator. Derived on read, never stored. A run
    that is still starting has no agent yet and is not idle."""
    status = str(row.get("status") or "")
    return status in ACTIVE and status != "starting" and not worker.alive(str(row.get("run_id")))


def _stored_run(run_id: str) -> dict:
    """The run's row. Raises KeyError for an unknown run, RuntimeError without a database."""
    repo = _db.get_repository()
    if repo is None:
        raise RuntimeError("database unavailable")
    row = repo.get_run(run_id)
    if not row:
        raise KeyError(run_id)
    return row


_START_LOCKS: dict[str, threading.RLock] = {}
_START_LOCKS_GUARD = threading.Lock()


def _start_lock(run_id: str) -> threading.RLock:
    """Serialises "is an agent alive? if not, start one" per run, so two requests close together
    cannot both start one."""
    with _START_LOCKS_GUARD:
        return _START_LOCKS.setdefault(run_id, threading.RLock())


def resume_run(run_id: str, prompt: str | None = None, *, by_operator: bool = True) -> dict:
    """Start the run's agent again after it went idle.

    No-op when the worker is still running (a second agent on the same run would
    double-write its state) or when the run has ended. The run gets a fresh recovery
    budget, except when ``by_operator`` is False: the supervisor's own recoveries must
    not refill the budget they are spending.
    """
    with _start_lock(run_id):
        return _resume_run(run_id, prompt, by_operator)


def _reset_recovery_budget(run_id: str) -> None:
    try:
        repo = _db.get_repository()
        state = repo.load_snapshot(run_id, recovery.SNAPSHOT) or {}
        fresh = recovery.fresh_budget(state)
        if fresh != state:
            repo.save_snapshot(run_id, recovery.SNAPSHOT, fresh)
    except Exception:
        _LOG.debug("resume: could not reset the recovery budget of %s", run_id, exc_info=True)


def _resume_run(run_id: str, prompt: str | None, by_operator: bool) -> dict:
    row = _stored_run(run_id)
    # From here on use the id as STORED for this run, never the caller's string.
    run_id = str(row["run_id"])
    if worker.alive(run_id):
        return {"run_id": run_id, "resumed": False, "reason": "already running"}
    status = str(row.get("status") or "")
    # An idle/active run resumes in place; a run the operator deliberately ended
    # (stopped) can be picked back up — respawn its agent and revive it.
    if run_record.settle(run_id):
        return {"run_id": run_id, "resumed": False, "reason": "run has ended"}
    resumable_terminal = status in RESUMABLE
    if status not in ACTIVE and not resumable_terminal:
        return {"run_id": run_id, "resumed": False, "reason": "run has ended" if status else "run is not active"}
    workdir = run_record.contained_workdir(run_id, row.get("workdir"))
    workdir.mkdir(parents=True, exist_ok=True)
    pid = worker.start(run_id, workdir, launch.recorded(row, workdir), prompt or launch.resume_prompt())
    run_record.set_worker_pid(run_id, pid)
    if resumable_terminal:
        run_record.revive(run_id)
    if by_operator:
        _reset_recovery_budget(run_id)
    return {"run_id": run_id, "resumed": True, "pid": pid}


def wake_for_triage(run_id: str) -> bool:
    """Make sure an agent is there to run a requested triage pass. True when one was started.

    A live agent picks the queued directive up on its next tool call. An idle running scan is
    resumed. An ended scan gets an agent for the pass only: its status stays as it ended.
    Raises ``WorkerStartError`` when the agent cannot be started."""
    with _start_lock(run_id):
        return _wake_for_triage(run_id)


def _wake_for_triage(run_id: str) -> bool:
    try:
        row = _stored_run(run_id)
    except KeyError:
        return False
    run_id = str(row["run_id"])
    if worker.alive(run_id):
        return False
    status = str(row.get("status") or "")
    if status == "running":
        return bool(resume_run(run_id).get("resumed"))
    if status not in FINISHED:
        return False                      # paused: answering the prompt restarts the agent
    workdir = run_record.contained_workdir(run_id, row.get("workdir"))
    spec = launch.recorded(row, workdir)
    pid = worker.start(run_id, workdir, spec, launch.triage_prompt(run_id))
    run_record.set_worker_pid(run_id, pid)
    problem = worker.startup_problem(run_id, pid, workdir, spec.client)
    if problem:
        raise worker.WorkerStartError(problem)
    return True

def _read_json(url: str, timeout: float = 2.0) -> tuple[int | None, object]:
    try:
        with urllib_request.urlopen(url, timeout=timeout) as response:
            import json

            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib_error.HTTPError as exc:
        return exc.code, None
    except Exception:
        return None, None


def _ensure_database_url() -> str:
    return os.environ.get("SMITH_DATABASE_URL", "").strip() or _DEFAULT_DATABASE_URL


def _write_pid_file(path: Path, pid: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(pid), encoding="utf-8")


def _read_pid_file(path: Path) -> int | None:
    """The pid recorded in ``path``.

    Reads both forms of the dashboard pid file: the plain pid written here, and
    ``pid:code-fingerprint`` written when a tool server starts the dashboard
    (core.api_server.serve). Reading only the first left `smith stop` unable to
    stop a dashboard recorded in the second.
    """
    try:
        return int(path.read_text(encoding="utf-8").strip().split(":", 1)[0])
    except Exception:
        return None


def _start_dashboard() -> int:
    existing = _read_pid_file(_paths.DASHBOARD_PID_FILE)
    if processes.adapter.alive(existing):
        return existing or 0
    # Detached: the dashboard must survive the terminal that ran `smith start`.
    pid = processes.adapter.spawn(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "core.api_server:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(_CONTROL_PLANE_PORT),
            "--no-access-log",
            "--log-level",
            "critical",
        ],
        cwd=str(_paths.REPO_ROOT),
        detached=True,
    )
    _write_pid_file(_paths.DASHBOARD_PID_FILE, pid)
    return pid


def _compose_cmd(*args: str) -> list[str]:
    return [docker_executable(), "compose", "-f", str(_COMPOSE_FILE), *args]


def _start_database() -> dict:
    url = _ensure_database_url()
    os.environ.setdefault("SMITH_DATABASE_URL", url)
    if url.startswith("sqlite:///"):
        return {"database": "healthy", "database_url": url}
    result = subprocess.run(
        _compose_cmd("up", "-d", "postgres"),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "failed to start postgres")
    return {"database": "healthy", "database_url": url}


def _stop_database() -> None:
    url = os.environ.get("SMITH_DATABASE_URL", "").strip()
    if url.startswith("sqlite:///"):
        return
    subprocess.run(
        _compose_cmd("stop", "postgres"),
        capture_output=True,
        text=True,
        check=False,
    )


def _dashboard_healthy() -> bool:
    status, _ = _read_json(f"{_dashboard_base_url()}/healthz")
    return status == 200


def _wait_for_dashboard(timeout_s: float = 5.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if _dashboard_healthy():
            return True
        time.sleep(0.1)
    return _dashboard_healthy()


def _wait_for_database(timeout_s: float = 15.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if _db.get_repository() is not None:
            return True
        time.sleep(0.2)
    return _db.get_repository() is not None


def _orchestrator_healthy() -> bool:
    status, _ = _read_json(f"{_dashboard_base_url()}/api/runs")
    return status in {200, 401, 403}


def _wait_for_orchestrator(timeout_s: float = 5.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if _orchestrator_healthy():
            return True
        time.sleep(0.1)
    return _orchestrator_healthy()


def validate_scan_request(payload: object, allow_codebase: bool = False) -> dict:
    """Validate a scan request exactly as ``create_run`` does, WITHOUT launching
    it, and return a normalised payload safe to persist. Used by the scheduler so
    a bad schedule is rejected at create time, not at fire time. Raises ValueError.

    ``allow_codebase``: an OPERATOR-initiated schedule may schedule a white-box
    ``codebase`` scan, so (as in create_run) target becomes optional when a code
    folder is given, and the folder is preserved in the payload for fire time. A
    PRODUCER proposal keeps it False — the codebase is stripped and a live target is
    required, so an enqueuer (a Source/CI token) can't use the scheduler to probe the
    host's local filesystem.
    """
    target, depth, scope, out_of_scope = _validate(payload)
    source = _validate_source(payload)
    client, model = _validate_agent(payload)
    scan_mode = _validate_scan_mode(payload)
    if allow_codebase:
        # Operator schedule: keep the codebase path; it may stand in for a live target
        # (create_run reconciles target←codebase at fire time), exactly as a manual run.
        extras = _validate_extras(payload)
        if not target and not str(extras.get("codebase") or ""):
            raise ValueError("target or code folder required")
    else:
        # Producer/default: a live target is required, and the codebase is stripped
        # before validating extras (don't let an enqueuer probe the host filesystem).
        if not target:
            raise ValueError("target required")
        extras_payload = {k: v for k, v in payload.items() if k != "codebase"} if isinstance(payload, dict) else {}
        extras = _validate_extras(extras_payload)
    norm: dict = {"target": target, "depth": depth, "client": client,
                  "model": model, "scan_mode": scan_mode}
    if scope:
        norm["scope"] = scope
    if out_of_scope:
        norm["out_of_scope"] = out_of_scope
    if source:
        norm["source"] = source
    norm.update(extras)
    if allow_codebase:                  # how the run behaves is the operator's choice, never a producer's
        if _validate_operator_gated(payload):
            norm["operator_gated"] = True
        if profile := _validate_model_profile(payload):
            norm["model_profile"] = profile
    else:
        norm["scan_mode"] = "pentest"
    if isinstance(payload, dict) and isinstance(payload.get("skills"), list):
        norm["skills"] = [str(s).strip() for s in payload["skills"] if str(s).strip()][:20]
    return norm


def create_run(payload: object, *, on_created=None) -> dict:
    """Start a scan. ``on_created(run_id)`` is called as soon as the run exists, before its agent starts."""
    target, depth, scope, out_of_scope = _validate(payload)
    source = _validate_source(payload)
    source_instance = None
    if source:
        from core.sources import resolve_source
        resolved = resolve_source(source)
        source_instance = resolved.get("source")
        if source_instance is None:
            raise ValueError("unknown source")
    extras = _validate_extras(payload)
    # Target is OPTIONAL: a codebase-only white-box scan has no live target. Require
    # EITHER a target OR a code folder; when only a folder was given, it becomes the
    # effective target, so the seed session doc, start options and dashboard all treat
    # the run as white-box (classify_target returns kind='codebase' for a path, and the
    # worker's session(start) auto-pins it). A live target + a folder stays grey-box.
    if not target:
        codebase = str(extras.get("codebase") or "")
        if not codebase:
            raise ValueError("target or code folder required")
        target = codebase
    client, model = _validate_agent(payload)
    scan_mode = _validate_scan_mode(payload)       # 'benchmark' = autonomous, no human-in-the-loop
    operator_gated = _validate_operator_gated(payload)  # hold A→B→C until the operator advances
    forced_profile = _validate_model_profile(payload)    # optional override of the model-derived profile
    # Seed the run's session with a limits block up front: the worker is supposed to
    # call session(action="start") (which sets limits), but a weak model may run a tool
    # first — and the limit check hard-reads session["limits"]. danger/thorough (and
    # benchmark) seed as unlimited; the worker's later start() recomputes identically.
    from core.session import compute_limits, seed_session_doc
    seed_limits, _ = compute_limits(
        depth, scan_mode,
        extras.get("max_cost_usd"), extras.get("max_time_minutes"), extras.get("max_tool_calls"),
    )
    seed_started = datetime.now(timezone.utc).isoformat()
    repo = _db.get_repository()
    if repo is None:
        raise RuntimeError("database unavailable")

    # Global parallel-scans cap (New Scan + scheduler share it). The scheduler
    # pre-gates and defers, so this mainly stops a manual New Scan from exceeding it.
    cap = max_parallel_scans()
    active = count_active_runs()
    if active >= cap:
        raise AtCapacityError(
            f"At capacity: {active} scan{'s' if active != 1 else ''} already running "
            f"(max {cap}). Stop a running scan, or raise “Max parallel scans” in Settings."
        )

    run_id = ""
    workdir = Path()
    session_doc: dict | None = None
    for _ in range(_RUN_ID_ATTEMPTS):
        candidate = _new_run_id()
        candidate_workdir = _workdir_path_for(candidate)
        candidate_doc = seed_session_doc(
            candidate, target, depth, scope or [target], out_of_scope,
            limits=seed_limits, scan_mode=scan_mode, client=client, model=model,
            workdir=str(candidate_workdir), status="starting", started=seed_started,
            source_instance=source_instance, operator_gated=operator_gated,
        )
        if forced_profile:
            candidate_doc["model_profile"] = forced_profile
            candidate_doc["model_profile_reason"] = "operator-chosen model_profile"
        if repo.create_run(candidate, candidate_doc, str(candidate_workdir)):
            if on_created is not None:
                on_created(candidate)
            run_id = candidate
            workdir = _workdir_for(run_id)
            session_doc = candidate_doc
            break
    if session_doc is None:
        raise RunIdCollisionError("could not allocate unique run id")

    token = dashboard_auth.mint_run_token(run_id)
    session_doc["status"] = "running"
    # Link a scheduler-launched run back to its schedule so the dashboard can show
    # it as "scheduled" and the scheduler loop can reconcile it (see control_plane/
    # scheduler.py). Ignored for a manual run (neither key present in the payload).
    if isinstance(payload, dict):
        producer = str(payload.get("producer") or "").strip()
        if producer:
            session_doc["producer"] = producer
        occ_id = payload.get("scheduled_occurrence_id")
        if occ_id is not None:
            session_doc["scheduled_occurrence_id"] = occ_id
    run_record.seed(run_id, session_doc)
    try:
        spec = launch.LaunchSpec(target, depth, scope or [target], out_of_scope, client=client, model=model,
                                 source=source, scan_mode=scan_mode, extras=extras)
        worker_pid = worker.start(run_id, workdir, spec, spec.record(workdir))
        session_doc["worker_pid"] = worker_pid
        run_record.opened(run_id, session_doc, workdir)
    except Exception:
        run_record.end(run_id, "failed", "start_failed")
        tooling.stop(run_id)
        shutil.rmtree(workdir, ignore_errors=True)
        raise
    problem = worker.startup_problem(run_id, worker_pid, workdir, client)
    if problem:
        # Keep the workdir: its worker.log is the evidence of what went wrong.
        run_record.end(run_id, "failed", "start_failed")
        tooling.stop(run_id)
        raise worker.WorkerStartError(problem)
    return {
        "run_id": run_id,
        "status": "running",
        "dashboard_url": f"{_dashboard_base_url()}/#k={token}",
        "token": token,
    }


def list_runs() -> list[dict]:
    rows = _db.list_runs()
    def _agent(row: dict) -> dict:
        try:
            return json.loads(row.get("payload_json") or "{}")
        except (TypeError, ValueError):
            return {}

    return [
        {
            "run_id": row.get("run_id"),
            "target": row.get("target"),
            "status": "idle" if _is_idle(row) else str(row.get("status") or ""),
            "depth": row.get("depth"),
            "workdir": row.get("workdir"),
            "created_at": row.get("created_at"),
            "updated_at": row.get("updated_at"),
            "client": _agent(row).get("client") or "",
            "model": _agent(row).get("model") or "",
            "scan_mode": _agent(row).get("scan_mode") or "pentest",
        }
        for row in rows
    ]


def mint_existing_run_token(run_id: str) -> dict:
    repo = _db.get_repository()
    if repo is None:
        raise RuntimeError("database unavailable")
    if not repo.get_run(run_id):
        raise KeyError(run_id)
    token = dashboard_auth.mint_run_token(run_id)
    return {
        "run_id": run_id,
        "dashboard_url": f"{_dashboard_base_url()}/#k={token}",
        "token": token,
    }


def stop_run(run_id: str) -> dict:
    """End the run now: stop its agent and tooling and mark it stopped."""
    return end_run(run_id, "stopped", "operator_stop")


def pause_run(run_id: str) -> dict:
    """Pause the run: stop its agent and tooling but leave it RESUMABLE.

    Mechanically a stop — the run lands in the ``stopped`` state, which
    ``resume_run`` picks straight back up (revives the worker, flips it back to
    running). The ONLY difference from ``stop_run`` is the stop_reason: an
    operator pause is a reversible hold ("I'll continue this later"), not an end,
    so the UI and telemetry can tell the two apart. Resume is the existing
    Resume button / POST /api/runs/{id}/resume."""
    return end_run(run_id, "stopped", "operator_pause")


def complete_run(run_id: str, notes: str = "") -> dict:
    """The operator completes the run: its agent stops and it is marked complete.

    The dashboard's Complete button used to finalise the platform process's own
    (repo-root) session instead, so a platform scan stayed open and came back as
    idle on the next refresh.
    """
    return end_run(run_id, "complete", "operator_complete", notes)


def delete_run(run_id: str) -> dict:
    """Permanently remove a run: stop its agent + tooling, delete its working
    directory, and drop every run-scoped DB row. Irreversible.

    The workdir removal is guarded by ``run_record.contained_workdir`` so a crafted run id
    can never delete a path outside ``<runtime>/runs``.
    """
    repo = _db.get_repository()
    if repo is None:
        raise RuntimeError("database unavailable")
    row = repo.get_run(run_id) or {}
    # Best-effort teardown of the live agent + per-run containers / SSE server.
    worker.stop(run_id)
    tooling.stop(run_id)
    try:
        workdir = run_record.contained_workdir(run_id, row.get("workdir"))
        if workdir.is_dir():
            shutil.rmtree(workdir, ignore_errors=True)
    except run_record.UnsafeRunPath:
        pass
    repo.delete_run(run_id)
    return {"ok": True, "run_id": run_id}


def end_run(run_id: str, status: str, stop_reason: str, notes: str = "") -> dict:
    """Stop the run's agent and tooling and record how it ended. A run that had already finished
    keeps its status. Raises KeyError for an unknown run."""
    _stored_run(run_id)
    cleanup_errors = [*worker.stop(run_id), *tooling.stop(run_id)]
    extra = {"notes": notes[:_NOTES_MAX_LENGTH]} if notes else {}
    # Recorded after the agent is gone, so nothing it still wrote is lost.
    status = run_record.end(run_id, status, stop_reason, cleanup_errors=cleanup_errors, **extra)
    result = {"run_id": run_id, "status": status}
    if cleanup_errors:
        # Details (process and docker error text) stay in the stored session and
        # the server log; callers only learn that cleanup was incomplete.
        _LOG.warning("end run %s (%s): cleanup incomplete: %s", run_id, status, cleanup_errors)
        result["cleanup_errors"] = cleanup_errors
    return result


def start_control_plane() -> dict:
    status = _start_database()
    if not _wait_for_database():
        return {
            "status": "unhealthy",
            "database": "unavailable",
            "dashboard": "stopped",
            "orchestrator": "stopped",
            "dashboard_url": _dashboard_base_url(),
        }
    try:
        operator_token = dashboard_auth.mint_operator_token()
    except RuntimeError:
        return {
            "status": "unhealthy",
            "database": "unavailable",
            "dashboard": "stopped",
            "orchestrator": "stopped",
            "dashboard_url": _dashboard_base_url(),
        }
    dashboard_pid = _start_dashboard()
    dashboard_ok = bool(dashboard_pid) and _wait_for_dashboard()
    orchestrator_ok = dashboard_ok and _wait_for_orchestrator()
    return {
        "status": "started" if dashboard_ok and orchestrator_ok else "unhealthy",
        "database": status["database"],
        "dashboard": "running" if dashboard_ok else "failed",
        "orchestrator": "running" if orchestrator_ok else "failed",
        "dashboard_url": _dashboard_base_url(),
        "operator_token": operator_token,
    }


def stop_control_plane() -> dict:
    dashboard_pid = _read_pid_file(_paths.DASHBOARD_PID_FILE)
    processes.adapter.terminate(dashboard_pid)
    _paths.DASHBOARD_PID_FILE.unlink(missing_ok=True)
    _stop_database()
    return {"status": "stopped"}


def apply_database_url_default() -> None:
    """Point this process at the control-plane database `smith start` uses.

    For the `smith` CLI process only: without it, `smith status` in a fresh
    shell (no SMITH_DATABASE_URL exported) reports the database unavailable
    while the Postgres container `smith start` brought up is healthy. Not done
    inside control_plane_status() so reading status never flips the database on
    for a long-lived process (dashboard, MCP server, tests).
    """
    os.environ.setdefault("SMITH_DATABASE_URL", _ensure_database_url())


def control_plane_status() -> dict:
    repo = _db.get_repository()
    dashboard_pid = _read_pid_file(_paths.DASHBOARD_PID_FILE)
    dashboard_ok = processes.adapter.alive(dashboard_pid) and _dashboard_healthy()
    orchestrator_ok = dashboard_ok and _orchestrator_healthy()
    return {
        "database": "healthy" if repo else "unavailable",
        "dashboard": "running" if dashboard_ok else "stopped",
        "orchestrator": "running" if orchestrator_ok else "stopped",
        "api": "healthy" if dashboard_ok and orchestrator_ok else "unavailable",
    }

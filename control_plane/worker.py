"""A run's worker — the agent process that tests the target: start it, tell whether it is working,
say why it died at once, stop it. One live agent per run; its tooling is ``control_plane.tooling``.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import time
from pathlib import Path

from control_plane import processes, tooling
from control_plane.launch import LaunchSpec
from core import db as _db
from core import paths as _paths

_LOG = logging.getLogger(__name__)

KNOWN_CLIENTS = {"claude", "opencode", "codex"}
_LOG_NAME = "worker.log"
_STARTUP_GRACE_S = 6.0
# The worker's pid has its own snapshot kind: the run's tool server persists its session
# document under "session" on every change, which would overwrite a pid stored there — and
# then the run could be neither stopped nor seen as idle.
_SNAPSHOT = "worker"


class WorkerStartError(RuntimeError):
    """The scan's agent could not be started or died at once.

    ``public`` is a fixed, plain-language reason that is safe to show the
    operator (never process output or exception text).
    """

    def __init__(self, public: str):
        super().__init__(public)
        self.public = public


def default_client() -> str:
    client = os.environ.get("SMITH_WORKER_CLIENT", "").strip().lower() or "claude"
    return client if client in KNOWN_CLIENTS else "claude"


def log_path(workdir: str | os.PathLike[str]) -> Path:
    return Path(workdir) / "logs" / _LOG_NAME


def start(run_id: str, workdir: Path, spec: LaunchSpec, prompt: str) -> int:
    """Start the run's agent and record its pid. Raises ``WorkerStartError``."""
    client = spec.client.strip().lower() or default_client()
    run_env = tooling.run_env(run_id, workdir)
    client_env, client_args = tooling.connect_client(client, run_id, workdir, run_env)
    env = {
        "SMITH_SESSION_ORIGIN": "operator",
        **os.environ,
        "SMITH_RUN_ID": run_id,
        "SMITH_WORKDIR": str(workdir),
        "SMITH_RUN_TARGET": spec.target,
        "SMITH_RUN_DEPTH": spec.depth,
        "SMITH_RUN_SCOPE": json.dumps(spec.scope),
        "SMITH_RUN_OUT_OF_SCOPE": json.dumps(spec.out_of_scope),
        **client_env,
    }
    try:
        pid = processes.adapter.spawn(_argv(client, prompt, spec.model, client_args), cwd=str(_paths.REPO_ROOT),
                                  env=env, log=log_path(workdir), own_group=True)
    except OSError as exc:
        _LOG.warning("run %s: could not start %s: %s", run_id, client, exc)
        raise WorkerStartError(
            f"The {client} command could not be started. Check that it is installed on this computer."
        ) from None
    _db.get_repository().save_snapshot(run_id, _SNAPSHOT, {"pid": pid, "started_at": time.time()})
    if pid:
        tooling.start_qa_companion(run_id, workdir, run_env)
    return pid


def _argv(client: str, prompt: str, model: str, client_args: list[str]) -> list[str]:
    from core.api_server.smith.spawn import _build_spawn_args

    # Resolve the client to its full path. On Windows the npm-installed clients
    # are ``.cmd`` shims (claude.CMD), and a bare name is not found by
    # subprocess: every scan started from the dashboard failed at launch.
    args = _build_spawn_args(shutil.which(client) or client, client, None, prompt, model=model or None)
    at = args.index("-p") if client_args and "-p" in args else len(args)     # flags go before the prompt
    return args[:at] + client_args + args[at:]


def startup_problem(run_id: str, pid: int, workdir: Path, client: str = "") -> str | None:
    """Why the worker died right after starting, in plain words; None if it is running.

    A healthy agent runs for minutes. One that exits within the grace period
    never began the scan — most often because the client is not signed in — and
    reporting the scan as "running" would leave the operator watching nothing.
    The reason is chosen from fixed messages; the log itself stays on disk.
    """
    if processes.adapter.exit_code(pid, _STARTUP_GRACE_S) is None:
        return None
    try:
        tail = log_path(workdir).read_text(encoding="utf-8", errors="replace")[-4000:].lower()
    except OSError:
        tail = ""
    client = client.strip().lower() or default_client()
    if "authenticat" in tail or "oauth" in tail or "/login" in tail or "api key" in tail:
        return (f"The {client} command is not signed in. Run it in a terminal, sign in, "
                "then start the scan again.")
    if "credit balance" in tail:
        return "The AI account has no credit left, so the agent stopped at once."
    return f"The agent stopped right after starting. Its log is in runs/{run_id}/logs/{_LOG_NAME}."


def pid_of(run_id: str) -> int | None:
    """The pid recorded for the run's latest worker, running or not."""
    repo = _db.get_repository()
    if repo is None:
        return None
    pid = (repo.load_snapshot(run_id, _SNAPSHOT) or {}).get("pid")
    if not pid:  # runs created before the worker snapshot existed
        pid = (repo.load_snapshot(run_id, "session") or {}).get("worker_pid")
    try:
        return int(pid) if pid else None
    except (TypeError, ValueError):
        return None


def alive(run_id: str) -> bool:
    return processes.adapter.alive(pid_of(run_id))


def stop(run_id: str) -> list[str]:
    """Stop the run's agent and everything it started. Returns what could not be stopped.

    The agent's own children go too. On Windows the worker pid is the client's .cmd shim
    (cmd.exe) and the agent is its child: stopping only the shim would leave the agent testing
    a target the operator just told it to stop."""
    return [f"worker {run_id}: {error}" for error in processes.adapter.stop_tree(pid_of(run_id))]

"""The per-run helpers around an agent: its private tool server, the QA companion and its
containers. Each run gets its own, so concurrent runs never interleave their state.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import time
from pathlib import Path

from control_plane import processes, run_record
from core import db as _db
from core import paths as _paths
from core import run_context as _run_context

_LOG = logging.getLogger(__name__)

_MCP_CONFIG_FILENAME = "mcp.json"
_MCP_SERVER_NAME = "pentest-agent"
_CONTAINER_TOOLS = ("kali", "metasploit", "mobsf")


class _Sidecar:
    """A process that runs beside a run's agent for the run's lifetime. A pid file in the run's
    directory lets a restarted dashboard still find and stop one it did not start itself."""

    def __init__(self, name: str):
        self._pid_file, self._log = f"{name}.pid", f"{name}.log"
        self._pids: dict[str, int] = {}

    def start(self, run_id: str, workdir: Path, module_args: list[str], run_env: dict, note: str = "") -> None:
        self.stop(run_id)                   # never leave an orphan behind on a resume
        pid = processes.adapter.spawn([sys.executable, "-m", *module_args], cwd=str(_paths.REPO_ROOT),
                                  env={**os.environ, **run_env}, log=workdir / "logs" / self._log)
        self._pids[run_id] = pid
        try:
            (workdir / self._pid_file).write_text(f"{pid}{note}", encoding="utf-8")
        except OSError:
            pass

    def stop(self, run_id: str) -> None:
        """Best-effort."""
        pid = self._pids.pop(run_id, 0)
        if not pid:
            try:
                text = (run_record.contained_workdir(run_id) / self._pid_file).read_text(encoding="utf-8")
                pid = int(text.strip().split(":", 1)[0])
            except (OSError, ValueError, run_record.UnsafeRunPath):
                return
        processes.adapter.terminate(pid)


_sse_server = _Sidecar("mcp_sse")       # opencode runs only
# The depth/stall/stuck HIR watcher (control_plane/qa_companion.py): the single in-dashboard QA
# daemon only ever watches the idle repo root.
_qa_companion = _Sidecar("qa")


def _write_owner_only_json(path: Path, config: dict) -> Path:
    """Write ``config`` as owner-only JSON (the per-run configs hold the database URL)."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2, sort_keys=True)
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass
    return path


def run_env(run_id: str, workdir: Path) -> dict:
    """Environment that scopes a per-run tool server to THIS run.

    ``core.run_context`` reads ``SMITH_RUN_ID`` and ``core.paths`` freezes
    ``RUNTIME_ROOT`` from ``SMITH_WORKDIR`` at import, so a server started with this
    environment writes the run's session, findings, coverage and logs into the run's
    own workdir and database rows — never the shared repo-root state.
    """
    env = {
        "SMITH_RUN_ID": run_id,
        "SMITH_WORKDIR": str(workdir),
        "PYTHONPATH": str(_paths.REPO_ROOT),
        # A control-plane run is operator-attended by definition (there is a dashboard
        # and a supervisor). The worker must NOT clear its own human-intervention prompt
        # with session(action='resume') — that steals the GO-DEEPER/SKIP decision from the
        # operator and defeats the pause. The resume handler + scan gate honour this flag
        # (benchmark/autonomous runs, which have no operator, still self-resume).
        "SMITH_OPERATOR_RESUME_ONLY": "1",
    }
    database_url = os.environ.get("SMITH_DATABASE_URL", "").strip()
    if database_url:
        env["SMITH_DATABASE_URL"] = database_url
    # Feed the worker's session(start) -> detect_profile the model's profile DETERMINISTICALLY.
    # seed_session_doc derived it from the operator's chosen model; without this the worker finds
    # no model signal and resolves every control-plane run to 'full'. SMITH_MODEL_PROFILE ranks
    # above the context-window/name signals in detect_profile, so the seeded value wins. This is
    # pure wiring — the detection heuristic is unchanged.
    # At first spawn the run's session.json does not exist yet (the seed doc lives only in the
    # DB snapshot), so fall back to that snapshot; otherwise the profile was silently lost.
    _prof = None
    try:
        _doc = json.loads((workdir / "session.json").read_text())
        _prof = (_doc or {}).get("model_profile")
    except Exception:
        pass
    if not _prof:
        try:
            _repo = _db.get_repository()
            _snap = _repo.load_snapshot(run_id, "session") if _repo is not None else None
            _prof = (_snap or {}).get("model_profile") if isinstance(_snap, dict) else None
        except Exception:
            pass
    if _prof:
        env["SMITH_MODEL_PROFILE"] = str(_prof)
    # The client may start MCP children with a trimmed environment; docker and
    # the scanners must stay on PATH.
    if os.environ.get("PATH"):
        env["PATH"] = os.environ["PATH"]
    return env


def _stdio_server_argv() -> list[str]:
    return ["-m", "mcp_server", "--transport", "stdio"]


def _global_opencode_config_path() -> Path:
    return Path(os.path.expanduser("~/.config/opencode/opencode.json"))


def _write_claude_mcp_config(workdir: Path, run_env: dict) -> Path:
    """Claude's ``--mcp-config`` file: the run's private stdio ``pentest-agent`` server."""
    config = {"mcpServers": {_MCP_SERVER_NAME: {
        "command": sys.executable,
        "args": _stdio_server_argv(),
        "env": run_env,
    }}}
    return _write_owner_only_json(workdir / _MCP_CONFIG_FILENAME, config)


def _write_opencode_mcp_config(workdir: Path, port: int) -> Path:
    """A per-run opencode config: the operator's global config with ``pentest-agent``
    overridden to this run's OWN SSE server on ``127.0.0.1:<port>``.

    opencode wedges on a ``stdio`` MCP server — a large tool response fills the OS
    pipe buffer and both ends block — so each opencode run points at a private SSE
    server instead (framed HTTP, no shared pipe; the transport opencode is proven on,
    e.g. the installed :7778 server). Written as a FULL config (the global copied,
    one key replaced) so the model providers survive whether ``OPENCODE_CONFIG``
    merges or replaces.
    """
    try:
        base = json.loads(_global_opencode_config_path().read_text(encoding="utf-8"))
        if not isinstance(base, dict):
            base = {}
    except (OSError, ValueError):
        base = {}
    mcp = dict(base.get("mcp") or {})
    mcp[_MCP_SERVER_NAME] = {
        "type": "remote",
        "url": f"http://127.0.0.1:{port}/sse",
        "enabled": True,
    }
    base["mcp"] = mcp
    return _write_owner_only_json(workdir / "opencode.json", base)


def _free_port() -> int:
    """A currently-free localhost TCP port (small bind/close race, fine on loopback)."""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def _wait_for_sse(port: int, timeout_s: float = 20.0) -> bool:
    """True once this run's SSE server is accepting connections on ``port``."""
    import socket
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def _start_sse_server(run_id: str, workdir: Path, env: dict) -> int:
    """Start (or restart) this run's private SSE MCP tool server; return its port."""
    port = _free_port()
    _sse_server.start(run_id, workdir, ["mcp_server", "--transport", "sse", "--host", "127.0.0.1",
                                        "--port", str(port)], env, note=f":{port}")
    _wait_for_sse(port)
    return port


def _write_codex_mcp_config(workdir: Path, run_env: dict) -> Path:
    """A per-run ``CODEX_HOME`` holding the operator's codex setup (auth copied, if
    any) plus a ``pentest-agent`` MCP server. UNTESTED — codex is not installed on
    the dev box; the TOML shape follows the documented ``[mcp_servers.<name>]``.
    """
    home = workdir / ".codex"
    home.mkdir(parents=True, exist_ok=True)
    src = Path(os.path.expanduser("~/.codex"))
    if src.is_dir():
        for name in ("auth.json", "config.toml"):
            if (src / name).is_file():
                shutil.copy2(src / name, home / name)
    lines = [
        "",
        f"[mcp_servers.{_MCP_SERVER_NAME}]",
        f"command = {json.dumps(sys.executable)}",
        f"args = {json.dumps(_stdio_server_argv())}",
        f"[mcp_servers.{_MCP_SERVER_NAME}.env]",
        *[f"{key} = {json.dumps(value)}" for key, value in run_env.items()],
    ]
    with (home / "config.toml").open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    try:
        os.chmod(str(home / "config.toml"), 0o600)
    except OSError:
        pass
    return home


def connect_client(client: str, run_id: str, workdir: Path, env: dict) -> tuple[dict, list[str]]:
    """Point the chosen client at ITS OWN per-run tool server.

    Returns ``(extra_env, extra_args)`` to apply to the worker's environment and
    argv. Each client gets a private ``pentest-agent`` server carrying the run's id
    and workdir, so concurrent runs never interleave their state and the per-run
    dashboard view is populated. Transport differs by client: claude/codex use a
    ``stdio`` server (robust in those clients), opencode a per-run ``SSE`` server
    (opencode deadlocks on a stdio pipe when a tool response is large).
    """
    if client == "opencode":
        port = _start_sse_server(run_id, workdir, env)
        path = _write_opencode_mcp_config(workdir, port)
        return {"OPENCODE_CONFIG": str(path)}, []
    if client == "codex":
        home = _write_codex_mcp_config(workdir, env)
        return {"CODEX_HOME": str(home)}, []
    # claude (and any other client that honours --mcp-config): strict private server.
    path = _write_claude_mcp_config(workdir, env)
    return {}, ["--mcp-config", str(path), "--strict-mcp-config"]


def start_qa_companion(run_id: str, workdir: Path, env: dict) -> None:
    """Start (or restart) this run's QA companion, so the GO-DEEPER/SKIP interventions fire.
    Best-effort: a failure here must NEVER block the agent from running.
    ``SMITH_QA_COMPANION_DISABLED`` turns it off."""
    if os.environ.get("SMITH_QA_COMPANION_DISABLED", "").strip().lower() in ("1", "true", "yes"):
        return
    try:
        _qa_companion.start(run_id, workdir, ["control_plane.qa_companion"], env)
    except OSError as exc:
        _LOG.warning("run %s: could not start QA companion: %s", run_id, exc)


def stop(run_id: str) -> list[str]:
    """Stop everything beside the run's agent. Returns what could not be cleaned up."""
    _sse_server.stop(run_id)
    _qa_companion.stop(run_id)
    safe_id = _run_context.sanitize_run_id(run_id)
    containers = [f"smith-{tool}-{safe_id}" for tool in _CONTAINER_TOOLS]
    return [*_docker(["stop", "-t", "3", *containers], "no such container", "failed to stop run containers"),
            *_docker(["network", "rm", f"smith-run-{safe_id}"], "no such network", "failed to remove run network")]


def _docker(args: list[str], harmless: str, failure: str) -> list[str]:
    try:
        code, stderr = processes.adapter.docker(*args)
    except OSError as exc:
        return [f"{failure}: {exc}"]
    return [stderr or failure] if code != 0 and harmless not in stderr.lower() else []

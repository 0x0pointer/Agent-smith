"""Lifecycle for the voice red-team bridge subprocess (``uvicorn bridge:app``).

The dashboard's Settings → "Voice red-team (Twilio)" card can start/stop the
standalone bridge in ``voice_bridge/`` so the operator never needs a terminal. We
spawn the bridge's OWN venv uvicorn, detached into its own process group, track it
by pidfile (so status/stop survive a dashboard restart), and probe ``/health`` for
a live status line.

Local only: the bridge binds ``127.0.0.1:<port>`` — public exposure is a separate,
deliberate ``ngrok http <port>`` step. The bridge reads the repo-root ``.env`` (and
``voice_bridge/.env``) itself at startup, so Start applies whatever is SAVED in
Settings. Importing this module has no side effects (safe under tests).
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import time
import urllib.request
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
_BRIDGE_DIR = _REPO / "voice_bridge"
_PIDFILE = _BRIDGE_DIR / ".bridge.pid"
_LOGFILE = _BRIDGE_DIR / "bridge.log"
_DEFAULT_PORT = 8080
# Upper bound for VOICE_MAX_TURNS, shared by every dashboard validator (Settings
# page + Voice Calls tab, whose input also caps at 1000) so the two can't drift.
# The bridge itself applies whatever integer is saved; the stall guard and
# farewell detection end a stuck call long before a high cap matters.
MAX_TURNS_CAP = 1000


def _port() -> int:
    try:
        return int(os.getenv("VOICE_BRIDGE_PORT", str(_DEFAULT_PORT)))
    except ValueError:
        return _DEFAULT_PORT


def _uvicorn() -> Path | None:
    cand = _BRIDGE_DIR / ".venv" / "bin" / "uvicorn"
    return cand if cand.exists() else None


def _read_pid() -> int | None:
    try:
        return int(_PIDFILE.read_text().strip())
    except (FileNotFoundError, ValueError):
        return None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:  # ProcessLookupError / PermissionError are OSError subclasses
        return False
    return True


def _clear_pidfile() -> None:
    try:
        _PIDFILE.unlink()
    except FileNotFoundError:
        pass


def _log_tail(limit: int = 1500) -> str:
    try:
        return _LOGFILE.read_bytes()[-limit:].decode("utf-8", "replace").strip()
    except FileNotFoundError:
        return ""


def _health(port: int) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def status() -> dict:
    """Current bridge state: running/pid/port, venv availability, and /health."""
    port = _port()
    pid = _read_pid()
    running = bool(pid and _alive(pid))
    if pid and not running:
        _clear_pidfile()  # stale pidfile from a crash
    out: dict = {
        "running": running,
        "pid": pid if running else None,
        "port": port,
        "bridge_available": _uvicorn() is not None,
    }
    if running:
        health = _health(port)
        if health:
            # Bridge /health reports `llm_attacker` + `attacker_model`.
            out["health"] = {
                "backend": health.get("backend"),
                "llm_active": health.get("llm_attacker"),
                "model": health.get("attacker_model"),
            }
    return out


def start() -> dict:
    """Spawn the bridge if it is not already up. Returns the resulting status."""
    current = status()
    if current["running"]:
        current["message"] = "already running"
        return current
    uvicorn = _uvicorn()
    if uvicorn is None:
        return {
            "running": False,
            "port": _port(),
            "bridge_available": False,
            "error": "bridge venv not set up — create it with: python3.12 -m venv "
                     "voice_bridge/.venv && voice_bridge/.venv/bin/pip install "
                     "-r voice_bridge/requirements.txt",
        }
    port = _port()
    _BRIDGE_DIR.mkdir(parents=True, exist_ok=True)
    # Open the log for the child and close it in the parent once Popen has dup'd
    # the fd into the child (a with-block, so no lingering handle in the parent).
    with open(_LOGFILE, "ab") as log:
        proc = subprocess.Popen(
            [str(uvicorn), "bridge:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(_BRIDGE_DIR),
            stdout=log,
            stderr=log,
            stdin=subprocess.DEVNULL,
            start_new_session=True,  # own process group: survives a dashboard restart
        )
    _PIDFILE.write_text(str(proc.pid))
    time.sleep(1.5)  # settle: catch an immediate crash (bad .env, port in use)
    if proc.poll() is not None:
        _clear_pidfile()
        return {
            "running": False,
            "port": port,
            "bridge_available": True,
            "error": "bridge exited immediately — check the log",
            "log_tail": _log_tail(),
        }
    result = status()
    result["message"] = "started"
    return result


def stop() -> dict:
    """Terminate the bridge process group if running."""
    pid = _read_pid()
    if not pid or not _alive(pid):
        _clear_pidfile()
        return {"running": False, "port": _port(), "message": "not running"}
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    for _ in range(30):  # up to ~3s for a graceful exit
        if not _alive(pid):
            break
        time.sleep(0.1)
    if _alive(pid):
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    _clear_pidfile()
    return {"running": False, "port": _port(), "message": "stopped"}

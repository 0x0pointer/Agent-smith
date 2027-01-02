"""Everything the dashboard does to the voice red-team bridge (``uvicorn bridge:app``):
start and stop it, ask how it is doing, and act on a call (hang up, transcribe, judge).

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
import urllib.parse
import urllib.request
from pathlib import Path

from voice_bridge import voice_settings

_REPO = Path(__file__).resolve().parent.parent
_BRIDGE_DIR = _REPO / "voice_bridge"
_PIDFILE = _BRIDGE_DIR / ".bridge.pid"
_LOGFILE = _BRIDGE_DIR / "bridge.log"
_DEFAULT_PORT = 8080
_CONTROL_TOKEN = _BRIDGE_DIR / ".control_token"     # written by the bridge, readable only by this user


class BridgeError(Exception):
    """The bridge is down, or refused the request."""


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


class HttpTransport:
    """Talks to the bridge on this machine, with the token that proves we share it."""

    def request(self, path: str, form: dict | None = None, *, timeout: float) -> dict:
        """GET, or POST when there is a form. Raises BridgeError."""
        try:
            token = _CONTROL_TOKEN.read_text(encoding="utf-8").strip()
        except OSError:
            token = ""
        request = urllib.request.Request(
            f"http://127.0.0.1:{_port()}{path}", headers={"X-Bridge-Token": token},
            data=None if form is None else urllib.parse.urlencode(form).encode())
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (OSError, ValueError) as exc:
            raise BridgeError(f"{path}: {exc}") from exc


transport = HttpTransport()         # tests put a fake here


def hang_up(sid: str) -> dict:
    """End the real call and its record."""
    return transport.request("/hangup", {"CallSid": sid}, timeout=10)


def transcribe(sid: str) -> dict:
    """Whisper transcript of the recorded call. Can take minutes on CPU."""
    return transport.request("/transcribe", {"CallSid": sid}, timeout=240)


def adjudicate(sid: str, *, whisper: bool = False) -> dict:
    """Judge an ended call again, from the live transcript or the more accurate Whisper one."""
    return transport.request("/adjudicate", {"CallSid": sid, "source": "whisper" if whisper else "live"}, timeout=300)


def health() -> dict | None:
    """How the bridge says it is doing, or None when it doesn't answer."""
    try:
        answer = transport.request("/health", timeout=1.5)
    except BridgeError:
        return None
    return {"backend": answer.get("backend"), "llm_active": answer.get("llm_attacker"),
            "model": answer.get("attacker_model")}


def reachable() -> dict:
    """Whether a bridge answers, no matter who started it. ``status`` only knows the one that
    ``start`` launched."""
    found = health()
    return {"running": bool(found), "port": _port(), **({"health": found} if found else {})}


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
        found = health()
        if found:
            out["health"] = found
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
    # The bridge reads the .env files itself. Our own copy of the per-call settings can be older
    # than the file, and a field that was cleared there would come back.
    stale = {voice_settings.SETTINGS[field].key for field in voice_settings.CALL_FIELDS}
    with open(_LOGFILE, "ab") as log:
        proc = subprocess.Popen(
            [str(uvicorn), "bridge:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(_BRIDGE_DIR),
            env={k: v for k, v in os.environ.items() if k not in stale},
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

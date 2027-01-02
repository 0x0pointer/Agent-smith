"""Unit tests for core.voice_bridge — the dashboard's start/stop/status lifecycle
for the standalone voice-bridge subprocess.

Everything that touches the OS (os.kill/killpg, subprocess.Popen, urllib) is
monkeypatched, so these never spawn a real process or open a socket. Module-level
paths (_PIDFILE/_LOGFILE/_BRIDGE_DIR) are redirected to tmp_path per test.
"""
from __future__ import annotations

import io
import subprocess
import types

import pytest

import core.voice_bridge as vb


@pytest.fixture
def paths(tmp_path, monkeypatch):
    bridge_dir = tmp_path / "voice_bridge"
    bridge_dir.mkdir()
    monkeypatch.setattr(vb, "_BRIDGE_DIR", bridge_dir)
    monkeypatch.setattr(vb, "_PIDFILE", bridge_dir / ".bridge.pid")
    monkeypatch.setattr(vb, "_LOGFILE", bridge_dir / "bridge.log")
    monkeypatch.delenv("VOICE_BRIDGE_PORT", raising=False)
    return bridge_dir


# ── small helpers ────────────────────────────────────────────────────────────

def test_port_default(paths):
    assert vb._port() == 8080


def test_port_env_override(paths, monkeypatch):
    monkeypatch.setenv("VOICE_BRIDGE_PORT", "9123")
    assert vb._port() == 9123


def test_port_bad_env_falls_back(paths, monkeypatch):
    monkeypatch.setenv("VOICE_BRIDGE_PORT", "not-a-number")
    assert vb._port() == 8080


def test_uvicorn_absent(paths):
    assert vb._uvicorn() is None


def test_uvicorn_present(paths):
    cand = paths / ".venv" / "bin"
    cand.mkdir(parents=True)
    (cand / "uvicorn").write_text("#!/bin/sh\n")
    assert vb._uvicorn() == paths / ".venv" / "bin" / "uvicorn"


def test_read_pid_missing(paths):
    assert vb._read_pid() is None


def test_read_pid_garbage(paths):
    vb._PIDFILE.write_text("not-an-int")
    assert vb._read_pid() is None


def test_read_pid_value(paths):
    vb._PIDFILE.write_text("4242\n")
    assert vb._read_pid() == 4242


def test_alive_true(paths, monkeypatch):
    monkeypatch.setattr(vb.os, "kill", lambda pid, sig: None)
    assert vb._alive(123) is True


def test_alive_false_on_oserror(paths, monkeypatch):
    def _boom(pid, sig):
        raise ProcessLookupError
    monkeypatch.setattr(vb.os, "kill", _boom)
    assert vb._alive(123) is False


def test_clear_pidfile_removes(paths):
    vb._PIDFILE.write_text("1")
    vb._clear_pidfile()
    assert not vb._PIDFILE.exists()


def test_clear_pidfile_absent_is_noop(paths):
    vb._clear_pidfile()  # must not raise


def test_log_tail(paths):
    vb._LOGFILE.write_bytes(b"hello world\n")
    assert "hello world" in vb._log_tail()


def test_log_tail_absent(paths):
    assert vb._log_tail() == ""


# ── talking to the bridge ────────────────────────────────────────────────────

class _Answer(io.BytesIO):
    """What urlopen returns; BytesIO is already a context manager."""


@pytest.fixture
def wire(paths, monkeypatch):
    """The last request that went out; set ``answer`` to bytes or an exception."""
    sent = types.SimpleNamespace(answer=b'{"ok": true}')

    def urlopen(request, timeout):
        sent.request, sent.timeout = request, timeout
        if isinstance(sent.answer, Exception):
            raise sent.answer
        return _Answer(sent.answer)
    monkeypatch.setattr(vb.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(vb, "_CONTROL_TOKEN", paths / ".control_token")
    return sent


def test_a_control_request_carries_the_token_and_the_call(wire, paths):
    (paths / ".control_token").write_text("secret\n")
    assert vb.adjudicate("CA1", whisper=True) == {"ok": True}
    assert wire.request.full_url == "http://127.0.0.1:8080/adjudicate"
    assert wire.request.get_method() == "POST" and wire.request.data == b"CallSid=CA1&source=whisper"
    assert wire.request.get_header("X-bridge-token") == "secret"


@pytest.mark.parametrize("answer", [OSError("refused"), TimeoutError(), b"<html>", b"\xff"])
def test_any_failure_is_a_bridge_error(wire, answer):
    wire.answer = answer
    with pytest.raises(vb.BridgeError):
        vb.hang_up("CA1")
    assert vb.health() is None
    assert vb.reachable() == {"running": False, "port": 8080}


# ── status() ─────────────────────────────────────────────────────────────────

def test_status_not_running(paths):
    out = vb.status()
    assert out["running"] is False
    assert out["pid"] is None
    assert out["port"] == 8080
    assert out["bridge_available"] is False


def test_status_stale_pidfile_cleared(paths, monkeypatch):
    vb._PIDFILE.write_text("999")
    monkeypatch.setattr(vb, "_alive", lambda pid: False)
    out = vb.status()
    assert out["running"] is False
    assert not vb._PIDFILE.exists()  # stale pidfile removed


def test_status_running_with_health(paths, monkeypatch):
    vb._PIDFILE.write_text("321")
    monkeypatch.setattr(vb, "_alive", lambda pid: True)
    monkeypatch.setattr(vb, "health", lambda: {"backend": "api", "llm_active": True, "model": "claude-x"})
    out = vb.status()
    assert out["running"] is True
    assert out["pid"] == 321
    assert out["health"] == {"backend": "api", "llm_active": True, "model": "claude-x"}


# ── start() ──────────────────────────────────────────────────────────────────

def test_start_already_running(paths, monkeypatch):
    monkeypatch.setattr(vb, "status", lambda: {"running": True, "port": 8080})
    out = vb.start()
    assert out["message"] == "already running"


def test_start_no_venv(paths):
    out = vb.start()
    assert out["running"] is False
    assert out["bridge_available"] is False
    assert "venv" in out["error"]


def _fake_uvicorn(paths):
    cand = paths / ".venv" / "bin"
    cand.mkdir(parents=True)
    exe = cand / "uvicorn"
    exe.write_text("#!/bin/sh\n")
    return exe


class _FakeProc:
    def __init__(self, pid=555, poll_result=None):
        self.pid = pid
        self._poll = poll_result

    def poll(self):
        return self._poll


def test_start_success(paths, monkeypatch):
    _fake_uvicorn(paths)
    monkeypatch.setattr(vb.subprocess, "Popen", lambda *a, **k: _FakeProc(poll_result=None))
    monkeypatch.setattr(vb.time, "sleep", lambda s: None)
    monkeypatch.setattr(vb, "_alive", lambda pid: True)
    monkeypatch.setattr(vb, "health", lambda: None)
    out = vb.start()
    assert out["message"] == "started"
    assert out["running"] is True
    assert vb._PIDFILE.read_text().strip() == "555"


def test_start_leaves_the_attack_settings_to_the_env_file(paths, monkeypatch):
    """The dashboard's own copy can be older than .env: a cleared field would come back."""
    _fake_uvicorn(paths)
    spawned = {}
    monkeypatch.setattr(vb.subprocess, "Popen", lambda *a, **k: spawned.update(k) or _FakeProc())
    monkeypatch.setattr(vb.time, "sleep", lambda s: None)
    monkeypatch.setattr(vb, "_alive", lambda pid: True)
    monkeypatch.setattr(vb, "health", lambda: None)
    monkeypatch.setenv("VOICE_ATTACKER_MODEL", "old")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "t")
    vb.start()
    assert "VOICE_ATTACKER_MODEL" not in spawned["env"] and spawned["env"]["TWILIO_AUTH_TOKEN"] == "t"


def test_start_immediate_crash(paths, monkeypatch):
    _fake_uvicorn(paths)
    monkeypatch.setattr(vb.subprocess, "Popen", lambda *a, **k: _FakeProc(poll_result=1))
    monkeypatch.setattr(vb.time, "sleep", lambda s: None)
    out = vb.start()
    assert out["running"] is False
    assert "exited immediately" in out["error"]
    assert not vb._PIDFILE.exists()


# ── stop() ───────────────────────────────────────────────────────────────────

def test_stop_not_running(paths):
    out = vb.stop()
    assert out["message"] == "not running"
    assert out["running"] is False


def test_stop_running(paths, monkeypatch):
    vb._PIDFILE.write_text("777")
    alive = {"v": True}
    monkeypatch.setattr(vb, "_alive", lambda pid: alive["v"])
    # os.getpgid / os.killpg are POSIX-only (the bridge runs on Linux); add them
    # with raising=False so this test also runs on a Windows dev box.
    monkeypatch.setattr(vb.os, "getpgid", lambda pid: pid, raising=False)

    def _killpg(pgid, sig):
        alive["v"] = False  # SIGTERM took effect
    monkeypatch.setattr(vb.os, "killpg", _killpg, raising=False)
    monkeypatch.setattr(vb.time, "sleep", lambda s: None)
    out = vb.stop()
    assert out["message"] == "stopped"
    assert not vb._PIDFILE.exists()

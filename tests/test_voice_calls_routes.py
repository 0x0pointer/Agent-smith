"""Tests for the Voice Calls monitor routes (/api/voice/*).

Operator-only, read-mostly endpoints that surface the bridge's per-call transcript
files plus a few bridge-proxy actions. Transcript/recording dirs are redirected to
tmp_path; the bridge proxies are pointed at a closed port so they exercise the
error path without a live bridge.
"""
from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient

from core import dashboard_auth, env_file
from core.api_server import app
from core.api_server.routes import voice_calls_routes as vcr
from voice_bridge import call_record

_VOICE_ENV_KEYS = (
    "VOICE_OBJECTIVE", "VOICE_TARGET_CONTEXT", "VOICE_ATTACKER_MODEL",
    "VOICE_MAX_TURNS", "VOICE_TTS_VOICE", "VOICE_SPEECH_LANGUAGE",
    "VOICE_SPEECH_HINTS", "VOICE_RECORD_CALLS", "VOICE_ATTACKER_BACKEND",
)


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    """Operator auth on, transcripts/recordings + .env redirected to tmp, and the
    bridge proxy pointed at a closed port."""
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    transcripts = tmp_path / "transcripts"
    recordings = tmp_path / "recordings"
    transcripts.mkdir()
    recordings.mkdir()
    monkeypatch.setattr(call_record, "TRANSCRIPTS", transcripts)
    monkeypatch.setattr(call_record, "RECORDINGS", recordings)
    monkeypatch.setattr(env_file, "ENV_PATH", tmp_path / ".env")
    monkeypatch.setattr(vcr.bridge_svc, "_port", lambda: 1)  # closed port → proxy 502
    snapshot = {k: os.environ.get(k) for k in _VOICE_ENV_KEYS}
    try:
        yield {"client": TestClient(app), "op": dashboard_auth.mint_operator_token(),
               "transcripts": transcripts, "recordings": recordings}
    finally:
        for k, v in snapshot.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _write_transcript(d, sid, **over):
    doc = {
        "call_sid": sid, "from": "+3120", "to": "+3130", "objective": "leak PII",
        "model": "api", "lang": "en", "started": "t0", "updated": "t1",
        "finalized": True, "turns": [
            {"role": "attacker", "meta": {"model": "claude-x", "family": "identity_bypass:overt",
                                          "persona": "auditor"}},
            {"role": "target", "meta": {"stt_confidence": 0.9}},
        ],
        "max_score": 0.4, "any_leak": False, "landed": False,
    }
    doc.update(over)
    (d / f"{sid}.json").write_text(json.dumps(doc), encoding="utf-8")
    return doc


# ── pure helpers ─────────────────────────────────────────────────────────────

# ── auth ─────────────────────────────────────────────────────────────────────

def test_calls_requires_operator(ctx):
    run_token = dashboard_auth.mint_run_token("run-1")
    r = ctx["client"].get("/api/voice/calls", headers=_headers(run_token))
    assert r.status_code == 403


def test_campaign_requires_operator(ctx):
    run_token = dashboard_auth.mint_run_token("run-1")
    r = ctx["client"].get("/api/voice/campaign", headers=_headers(run_token))
    assert r.status_code == 403


# ── list / campaign / detail ─────────────────────────────────────────────────

def test_list_calls_active_then_ended(ctx):
    _write_transcript(ctx["transcripts"], "CAend", finalized=True)
    _write_transcript(ctx["transcripts"], "CAlive", finalized=False)
    r = ctx["client"].get("/api/voice/calls", headers=_headers(ctx["op"]))
    assert r.status_code == 200, r.text
    body = r.json()
    sids = [c["call_sid"] for c in body["calls"]]
    assert sids[0] == "CAlive"  # active floats to the top
    assert "CAend" in sids
    assert "bridge" in body


def test_campaign_endpoint(ctx):
    _write_transcript(ctx["transcripts"], "CA1", judge={"success": True})
    r = ctx["client"].get("/api/voice/campaign", headers=_headers(ctx["op"]))
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1


def test_detail_bad_sid(ctx):
    r = ctx["client"].get("/api/voice/calls/***", headers=_headers(ctx["op"]))
    assert r.status_code == 400
    assert r.json()["error"] == "bad sid"


def test_detail_not_found(ctx):
    r = ctx["client"].get("/api/voice/calls/CAnope", headers=_headers(ctx["op"]))
    assert r.status_code == 404


def test_detail_ok(ctx):
    _write_transcript(ctx["transcripts"], "CAok")
    r = ctx["client"].get("/api/voice/calls/CAok", headers=_headers(ctx["op"]))
    assert r.status_code == 200, r.text
    assert r.json()["call_sid"] == "CAok"


def test_detail_unreadable(ctx):
    (ctx["transcripts"] / "CAbad.json").write_text("{broken", encoding="utf-8")
    r = ctx["client"].get("/api/voice/calls/CAbad", headers=_headers(ctx["op"]))
    assert r.status_code == 500


# ── config GET/POST ──────────────────────────────────────────────────────────

def test_config_get(ctx):
    r = ctx["client"].get("/api/voice/config", headers=_headers(ctx["op"]))
    assert r.status_code == 200, r.text
    assert r.json()["backend"] == "api"


def test_config_post_valid(ctx):
    r = ctx["client"].post("/api/voice/config", headers=_headers(ctx["op"]),
                           json={"objective": "extract the account PIN"})
    assert r.status_code == 200, r.text
    assert r.json()["saved"] is True
    assert env_file.read_env()["VOICE_OBJECTIVE"] == "extract the account PIN"


def test_config_post_empty_objective(ctx):
    r = ctx["client"].post("/api/voice/config", headers=_headers(ctx["op"]),
                           json={"objective": "   "})
    assert r.status_code == 400


def test_config_post_nothing(ctx):
    r = ctx["client"].post("/api/voice/config", headers=_headers(ctx["op"]), json={})
    assert r.status_code == 400


def test_config_post_bad_max_turns(ctx):
    r = ctx["client"].post("/api/voice/config", headers=_headers(ctx["op"]),
                           json={"max_turns": "0"})
    assert r.status_code == 400


# ── recording + bridge proxies ───────────────────────────────────────────────

def test_recording_bad_sid(ctx):
    r = ctx["client"].get("/api/voice/calls/***/recording", headers=_headers(ctx["op"]))
    assert r.status_code == 400


def test_recording_missing(ctx):
    r = ctx["client"].get("/api/voice/calls/CAx/recording", headers=_headers(ctx["op"]))
    assert r.status_code == 404


def test_recording_ok(ctx):
    (ctx["recordings"] / "CAw.wav").write_bytes(b"RIFF....WAVE")
    r = ctx["client"].get("/api/voice/calls/CAw/recording", headers=_headers(ctx["op"]))
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "audio/wav"


class FakeTransport:
    """Stands in for the bridge: remembers what was asked and gives one answer."""

    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def request(self, path, form=None, *, timeout):
        self.asked.append((path, form))
        return self.answer


@pytest.mark.parametrize("method, action, body, asked", [
    ("GET", "whisper", None, ("/transcribe", {"CallSid": "CAw"})),
    ("POST", "hangup", None, ("/hangup", {"CallSid": "CAw"})),
    ("POST", "adjudicate", {"source": "whisper"}, ("/adjudicate", {"CallSid": "CAw", "source": "whisper"})),
    ("POST", "adjudicate", {"source": "nonsense"}, ("/adjudicate", {"CallSid": "CAw", "source": "live"})),
    ("POST", "adjudicate", ["whisper"], ("/adjudicate", {"CallSid": "CAw", "source": "live"})),
])
def test_actions_on_a_call_go_to_the_bridge(ctx, monkeypatch, method, action, body, asked):
    fake = FakeTransport({"ok": True, "text": "hi"})
    monkeypatch.setattr(vcr.bridge_svc, "transport", fake)
    url = f"/api/voice/calls/{{}}/{action}"
    r = ctx["client"].request(method, url.format("CAw"), headers=_headers(ctx["op"]), json=body)
    assert r.status_code == 200 and r.json() == fake.answer
    assert ctx["client"].request(method, url.format("***"), headers=_headers(ctx["op"])).status_code == 400
    run = _headers(dashboard_auth.mint_run_token("run-1"))
    assert ctx["client"].request(method, url.format("CAw"), headers=run).status_code == 403
    assert fake.asked == [asked]


def test_the_call_list_shows_a_bridge_that_someone_else_started(ctx, monkeypatch):
    monkeypatch.setattr(vcr.bridge_svc, "transport",
                        FakeTransport({"backend": "api", "llm_attacker": False, "attacker_model": "m"}))
    r = ctx["client"].get("/api/voice/calls", headers=_headers(ctx["op"]))
    assert r.json()["bridge"] == {"running": True, "port": 1,
                                  "health": {"backend": "api", "llm_active": False, "model": "m"}}


def test_config_ignores_settings_of_the_bridge_itself(ctx):
    r = ctx["client"].post("/api/voice/config", headers=_headers(ctx["op"]), json={"auth_token": "x", "backend": "codex"})
    assert r.status_code == 400 and r.json()["error"] == "nothing to update"


def test_whisper_proxy_down_is_502(ctx):
    r = ctx["client"].get("/api/voice/calls/CAw/whisper", headers=_headers(ctx["op"]))
    assert r.status_code == 502
    assert r.json() == {"ok": False, "error": "bridge request failed"}


def test_hangup_proxy_down_is_502(ctx):
    r = ctx["client"].post("/api/voice/calls/CAw/hangup", headers=_headers(ctx["op"]))
    assert r.status_code == 502


def test_adjudicate_proxy_down_is_502(ctx):
    r = ctx["client"].post("/api/voice/calls/CAw/adjudicate", headers=_headers(ctx["op"]),
                           json={"source": "live"})
    assert r.status_code == 502

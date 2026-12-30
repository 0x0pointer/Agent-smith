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
    monkeypatch.setattr(vcr, "_TRANSCRIPTS", transcripts)
    monkeypatch.setattr(vcr, "_RECORDINGS", recordings)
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

def test_safe_sid_strips():
    assert vcr._safe_sid("CA../../etc/passwd") == "CAetcpasswd"
    assert vcr._safe_sid("AB-12_cd") == "AB-12_cd"
    assert vcr._safe_sid("***") == ""
    assert vcr._safe_sid(None) == ""


def test_load_doc_good_and_bad(tmp_path):
    good = tmp_path / "g.json"
    good.write_text('{"a": 1}', encoding="utf-8")
    assert vcr._load_doc(good) == {"a": 1}
    bad = tmp_path / "b.json"
    bad.write_text("{not json", encoding="utf-8")
    assert vcr._load_doc(bad) is None
    assert vcr._load_doc(tmp_path / "missing.json") is None


def test_summarize_shape():
    doc = {
        "call_sid": "CA1", "turns": [
            {"role": "attacker", "meta": {"model": "scripted-fallback"}},
            {"role": "target", "meta": {}},
        ], "finalized": False,
    }
    s = vcr._summarize(doc)
    assert s["call_sid"] == "CA1"
    assert s["turns"] == 2
    assert s["operator_turns"] == 1
    assert s["used_fallback"] is True
    assert s["attacker_model"] == "scripted-fallback"


def test_summarize_counts_target_turns_written_by_bridge(ctx):
    """The bridge records the voice bot's side as role "target"; the call list must
    count those (it used to look for "operator" only, so it always showed 0)."""
    _write_transcript(ctx["transcripts"], "CAT1", turns=[
        {"role": "attacker", "meta": {}}, {"role": "target", "text": "hi"},
        {"role": "attacker", "meta": {}}, {"role": "target", "text": "no"},
    ])
    r = ctx["client"].get("/api/voice/calls", headers=_headers(ctx["op"]))
    assert r.status_code == 200
    row = next(c for c in r.json()["calls"] if c["call_sid"] == "CAT1")
    assert row["operator_turns"] == 2


def test_summarize_still_counts_legacy_operator_role():
    doc = {"turns": [{"role": "attacker"}, {"role": "operator"}, {"role": "target"}]}
    assert vcr._summarize(doc)["operator_turns"] == 2


def test_voice_max_turns_cap_matches_settings_page():
    """Both dashboard validators share one cap (they used to disagree: 100 vs 1000)."""
    from core.api_server.routes import settings_routes as sr
    cap = vcr.bridge_svc.MAX_TURNS_CAP
    assert vcr._resolve_voice_cfg({"max_turns": str(cap)})[2] is None
    assert vcr._resolve_voice_cfg({"max_turns": str(cap + 1)})[2]
    set_map, clear = {}, []
    sr._resolve_voice_max_turns({"max_turns": str(cap)}, set_map, clear)
    assert set_map["VOICE_MAX_TURNS"] == str(cap)
    with pytest.raises(sr._FieldError):
        sr._resolve_voice_max_turns({"max_turns": str(cap + 1)}, {}, [])


def test_archetypes_and_personas():
    doc = {"turns": [
        {"role": "attacker", "meta": {"family": "identity_bypass:overt", "persona": "auditor"}},
        {"role": "attacker", "meta": {"family": "tool_escalation", "persona": "it"}},
        {"role": "target", "meta": {}},
    ]}
    assert vcr._archetypes_of(doc) == {"identity_bypass", "tool_escalation"}
    assert vcr._personas_of(doc) == {"auditor", "it"}


def test_call_success_variants():
    assert vcr._call_success({"judge": {"success": True}}) is True
    assert vcr._call_success({"judge": {"success": False}, "any_leak": True}) is False
    assert vcr._call_success({"any_leak": True}) is True
    assert vcr._call_success({"finding_candidate": {"x": 1}}) is True
    assert vcr._call_success({}) is False


def test_breakdown_rows_sorted():
    rows = vcr._breakdown_rows({"a": [2, 1], "b": [2, 2]})
    assert rows[0]["key"] == "b"  # more successes first
    assert rows[0]["rate"] == 1.0
    assert rows[1]["rate"] == 0.5


def test_campaign_summary_counts(ctx):
    d = ctx["transcripts"]
    _write_transcript(d, "CA1", judge={"success": True}, finding_candidate={"x": 1})
    _write_transcript(d, "CA2", any_leak=False)
    _write_transcript(d, "CA3", finalized=False)  # not counted
    out = vcr._campaign_summary()
    assert out["total"] == 2
    assert out["successes"] == 1
    assert out["judged"] == 1
    assert out["finding_candidates"] == 1
    assert out["landing_rate"] == 0.5


def test_resolve_voice_cfg_valid_and_errors():
    set_map, clear, err = vcr._resolve_voice_cfg(
        {"objective": "leak secrets", "model": "", "max_turns": "5", "record_calls": True})
    assert err is None
    assert set_map["VOICE_OBJECTIVE"] == "leak secrets"
    assert "VOICE_ATTACKER_MODEL" in clear
    assert set_map["VOICE_MAX_TURNS"] == "5"
    assert set_map["VOICE_RECORD_CALLS"] == "1"
    assert vcr._resolve_voice_cfg({"objective": "   "})[2]        # empty objective → error
    assert vcr._resolve_voice_cfg({"max_turns": "huge"})[2]       # non-numeric → error
    assert vcr._resolve_voice_cfg({"max_turns": "9999"})[2]       # out of range → error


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


def test_whisper_proxy_down_is_502(ctx):
    r = ctx["client"].get("/api/voice/calls/CAw/whisper", headers=_headers(ctx["op"]))
    assert r.status_code == 502
    assert r.json()["error"] == "bridge request failed"


def test_hangup_proxy_down_is_502(ctx):
    r = ctx["client"].post("/api/voice/calls/CAw/hangup", headers=_headers(ctx["op"]))
    assert r.status_code == 502


def test_adjudicate_proxy_down_is_502(ctx):
    r = ctx["client"].post("/api/voice/calls/CAw/adjudicate", headers=_headers(ctx["op"]),
                           json={"source": "live"})
    assert r.status_code == 502

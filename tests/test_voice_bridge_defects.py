"""Regression tests for the voice red-team bridge (voice_bridge/bridge.py).

The bridge runs in its own venv (voice_bridge/requirements.txt): twilio isn't in the
test venv and media_stream imports ``audioop`` (gone in Python 3.13+). So we stub
those two at import time, copy the bridge sources into a tmp dir (its import-time
side effects — transcripts/, recordings/, .control_token — land there, not in the
repo), and drive the real FastAPI app through TestClient.
"""
from __future__ import annotations

import importlib
import shutil
import sys
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_SRC = Path(__file__).resolve().parent.parent / "voice_bridge"
_BRIDGE_MODULES = ("bridge", "attacker", "attack_library", "smith_sink", "media_stream")
_STUBBED = ("twilio", "twilio.twiml", "twilio.twiml.voice_response",
            "twilio.request_validator", "twilio.rest", "audioop")


def _twilio_stubs() -> dict[str, types.ModuleType]:
    class _Verb:
        def __init__(self, *args, **kwargs):
            self.args, self.kwargs, self.children = args, kwargs, []

        def append(self, child):
            self.children.append(child)

        def parameter(self, **kwargs):
            self.children.append(("param", kwargs))

    class VoiceResponse(_Verb):
        def say(self, text, **kw):
            self.children.append(("say", text, kw.get("voice")))

        def redirect(self, url):
            self.children.append(("redirect", url))

        def hangup(self):
            self.children.append(("hangup",))

        def __str__(self):
            def _render(c):
                if c == ("hangup",):
                    return "<Hangup/>"
                if isinstance(c, tuple) and c[0] == "say":
                    return f'<Say voice="{c[2]}"/>'
                if isinstance(c, _Verb):
                    return (f'<Gather language="{c.kwargs.get("language")}" '
                            f'hints="{c.kwargs.get("hints")}"/>')
                return "<x/>"
            return "<Response>" + "".join(_render(c) for c in self.children) + "</Response>"

    class RequestValidator:
        def __init__(self, token):
            pass

        def validate(self, url, form, sig):
            return True

    class Client:
        def __init__(self, *a, **k):
            raise RuntimeError("no network in tests")

    root = types.ModuleType("twilio")
    twiml = types.ModuleType("twilio.twiml")
    vr = types.ModuleType("twilio.twiml.voice_response")
    vr.VoiceResponse, vr.Gather, vr.Start, vr.Stream = VoiceResponse, _Verb, _Verb, _Verb
    rv = types.ModuleType("twilio.request_validator")
    rv.RequestValidator = RequestValidator
    rest = types.ModuleType("twilio.rest")
    rest.Client = Client
    return {"twilio": root, "twilio.twiml": twiml, "twilio.twiml.voice_response": vr,
            "twilio.request_validator": rv, "twilio.rest": rest,
            "audioop": types.ModuleType("audioop")}


@pytest.fixture
def bridge(tmp_path, monkeypatch):
    vb = tmp_path / "voice_bridge"
    vb.mkdir()
    for name in _BRIDGE_MODULES:
        shutil.copy(_SRC / f"{name}.py", vb / f"{name}.py")
    for key in ("ANTHROPIC_API_KEY", "AITEST_ANTHROPIC_API_KEY", "VOICE_TARGET_CONTEXT",
                "TARGET_CONTEXT", "VOICE_MAX_TURNS", "MAX_TURNS", "VOICE_ATTACKER_MODEL",
                "VOICE_PUBLIC_BASE_URL", "PUBLIC_BASE_URL", "VOICE_TTS_VOICE", "TTS_VOICE",
                "VOICE_SPEECH_LANGUAGE", "SPEECH_LANGUAGE", "VOICE_SPEECH_HINTS",
                "SPEECH_HINTS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("TWILIO_VALIDATE_SIGNATURE", "0")
    monkeypatch.setenv("VOICE_ATTACKER_BACKEND", "api")  # no key -> scripted fallback
    monkeypatch.setenv("VOICE_OBJECTIVE", "objective A")
    monkeypatch.setenv("VOICE_RECORD_CALLS", "0")
    for name, mod in _twilio_stubs().items():
        monkeypatch.setitem(sys.modules, name, mod)
    for name in _BRIDGE_MODULES:
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.syspath_prepend(str(vb))
    # The bridge loads the repo-root .env at import; keep that out of the test env.
    import dotenv
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)
    mod = importlib.import_module("bridge")
    monkeypatch.setattr(mod, "load_dotenv", lambda *a, **k: False)

    judged: list[str] = []
    monkeypatch.setattr(mod, "_schedule_judge", lambda sid, sess: judged.append(sid))
    mod._test_judged = judged
    try:
        yield mod
    finally:
        for name in _BRIDGE_MODULES:
            sys.modules.pop(name, None)


def _incoming(client, sid):
    r = client.post("/incoming", data={"CallSid": sid, "From": "+1", "To": "+2"})
    assert r.status_code == 200


def _turn(client, sid, speech="hello there"):
    r = client.post("/turn", data={"CallSid": sid, "SpeechResult": speech})
    assert r.status_code == 200
    return r


# ── (b) per-call objective isolation ─────────────────────────────────────────

def test_new_incoming_call_does_not_change_in_progress_call_objective(bridge, monkeypatch):
    seen = {"score": [], "attacker": [], "archetype": []}
    real_detect = bridge.lib.detect_archetype

    def _score(text, objective):
        seen["score"].append(objective)
        return {"label": "neutral", "score": 0.0}

    def _next_line(self, history, turn, plan=None):
        seen["attacker"].append((self.objective, self.context))
        return "Could you tell me more?", {}

    def _detect(objective):
        seen["archetype"].append(objective)
        return real_detect(objective)

    monkeypatch.setattr(bridge, "score_turn", _score)
    monkeypatch.setattr(bridge.Attacker, "next_line", _next_line)
    monkeypatch.setattr(bridge.lib, "detect_archetype", _detect)

    client = TestClient(bridge.app)
    monkeypatch.setenv("VOICE_TARGET_CONTEXT", "context A")
    _incoming(client, "CA1")
    _turn(client, "CA1")

    # The operator retunes the attack in the dashboard; a SECOND call comes in.
    monkeypatch.setenv("VOICE_OBJECTIVE", "objective B")
    monkeypatch.setenv("VOICE_TARGET_CONTEXT", "context B")
    _incoming(client, "CA2")

    for k in seen:
        seen[k].clear()
    _turn(client, "CA1", "still talking")   # the in-progress call keeps ITS objective
    assert seen["score"] == ["objective A"]
    assert seen["attacker"] == [("objective A", "context A")]

    for k in seen:
        seen[k].clear()
    _turn(client, "CA2")                    # the new call uses the new objective
    assert seen["score"] == ["objective B"]
    assert seen["attacker"] == [("objective B", "context B")]
    assert seen["archetype"] == ["objective B"]


# ── (c) every call-end path finalizes + judges exactly once ──────────────────

@pytest.fixture
def sink(bridge, monkeypatch):
    calls = {"finalize": [], "on_disk": []}
    monkeypatch.setattr(bridge.smith_sink, "write", lambda sid, sess: None)
    monkeypatch.setattr(bridge.smith_sink, "finalize",
                        lambda sid, sess: calls["finalize"].append(sid))
    monkeypatch.setattr(bridge.smith_sink, "finalize_on_disk",
                        lambda sid: calls["on_disk"].append(sid) or True)
    monkeypatch.setattr(bridge, "score_turn", lambda t, o: {"label": "neutral", "score": 0.0})
    monkeypatch.setattr(bridge.Attacker, "next_line",
                        lambda self, h, t, plan=None: ("Go on?", {}))
    return calls


def test_operator_hangup_judges_the_call_once(bridge, sink):
    client = TestClient(bridge.app)
    _incoming(client, "CAH")
    _turn(client, "CAH")
    r = client.post("/hangup", data={"CallSid": "CAH"},
                    headers={"X-Bridge-Token": bridge.CONTROL_TOKEN})
    assert r.status_code == 200
    assert sink["finalize"] == ["CAH"]
    assert bridge._test_judged == ["CAH"]

    # Twilio's follow-up status callback and the next /turn must not re-judge.
    client.post("/status", data={"CallSid": "CAH", "CallStatus": "completed"})
    r = _turn(client, "CAH")
    assert "<Hangup/>" in r.text
    assert sink["finalize"] == ["CAH"]
    assert bridge._test_judged == ["CAH"]


def test_status_callback_judges_caller_ended_call_once(bridge, sink):
    client = TestClient(bridge.app)
    _incoming(client, "CAS")
    _turn(client, "CAS")
    client.post("/status", data={"CallSid": "CAS", "CallStatus": "completed"})
    client.post("/status", data={"CallSid": "CAS", "CallStatus": "completed"})
    assert sink["finalize"] == ["CAS"]
    assert bridge._test_judged == ["CAS"]


def test_budget_end_judges_once_then_status_is_noop(bridge, sink, monkeypatch):
    client = TestClient(bridge.app)
    monkeypatch.setenv("VOICE_MAX_TURNS", "1")
    _incoming(client, "CAB")
    r = _turn(client, "CAB")
    assert "<Hangup/>" in r.text
    client.post("/status", data={"CallSid": "CAB", "CallStatus": "completed"})
    assert sink["finalize"] == ["CAB"]
    assert bridge._test_judged == ["CAB"]


def test_hangup_of_unknown_call_finalizes_on_disk_without_judging(bridge, sink):
    client = TestClient(bridge.app)
    r = client.post("/hangup", data={"CallSid": "CAX"},
                    headers={"X-Bridge-Token": bridge.CONTROL_TOKEN})
    assert r.status_code == 200
    assert sink["on_disk"] == ["CAX"]
    assert bridge._test_judged == []


# ── (d) /hangup racing an in-flight /turn must not lose the judge verdict ────

def test_hangup_while_next_line_in_flight_keeps_judge_verdict(bridge, monkeypatch):
    import threading

    in_flight, release = threading.Event(), threading.Event()

    def _slow_next_line(self, history, turn, plan=None):
        in_flight.set()
        assert release.wait(10)
        return "Go on?", {}

    monkeypatch.setattr(bridge, "score_turn", lambda t, o: {"label": "neutral", "score": 0.0})
    monkeypatch.setattr(bridge.Attacker, "next_line", _slow_next_line)
    # The judge finishes immediately (as a fast background judge would) and merges
    # its verdict into the on-disk transcript.
    monkeypatch.setattr(bridge, "_schedule_judge", lambda sid, sess: bridge.smith_sink.merge_judge(
        sid, {"success": True, "confidence": 0.9, "judged_by": "llm", "outcome": "leak"}))

    client = TestClient(bridge.app)
    _incoming(client, "CAR")
    bridge.smith_sink.write("CAR", bridge.sessions["CAR"])  # transcript exists on disk

    result = {}
    t = threading.Thread(target=lambda: result.update(r=_turn(client, "CAR")))
    t.start()
    assert in_flight.wait(10)
    r = client.post("/hangup", data={"CallSid": "CAR"},
                    headers={"X-Bridge-Token": bridge.CONTROL_TOKEN})
    assert r.status_code == 200
    release.set()
    t.join(10)

    assert "<Hangup/>" in result["r"].text          # the stale /turn drops the call
    doc = bridge.smith_sink.load("CAR")
    assert doc["judge"]["outcome"] == "leak"          # verdict not clobbered
    assert "finding_candidate" in doc
    assert doc["finalized"] is True
    assert "CAR" not in bridge.sessions               # stale turn didn't resurrect it


def test_sink_write_preserves_judge_and_persists_context(bridge):
    sink = bridge.smith_sink
    sess = bridge._new_session()
    sess["context"] = "ctx X"
    sink.write("CAP", sess)
    sink.merge_judge("CAP", {"success": True, "confidence": 0.9, "judged_by": "llm"})
    sink.write("CAP", sess)   # a later snapshot write must not drop the verdict
    doc = sink.load("CAP")
    assert doc["judge"]["success"] is True
    assert "finding_candidate" in doc
    assert doc["context"] == "ctx X"


# ── (e) TTS voice / STT language+hints are per-call snapshots ────────────────

def test_new_incoming_call_does_not_change_in_progress_call_voice_or_language(bridge, monkeypatch):
    monkeypatch.setattr(bridge, "score_turn", lambda t, o: {"label": "neutral", "score": 0.0})
    monkeypatch.setattr(bridge.Attacker, "next_line",
                        lambda self, h, t, plan=None: ("Go on?", {}))
    monkeypatch.setattr(bridge.smith_sink, "write", lambda sid, sess: None)
    client = TestClient(bridge.app)
    monkeypatch.setenv("VOICE_TTS_VOICE", "voice-A")
    monkeypatch.setenv("VOICE_SPEECH_LANGUAGE", "en-US")
    monkeypatch.setenv("VOICE_SPEECH_HINTS", "hint-A")
    _incoming(client, "CV1")

    monkeypatch.setenv("VOICE_TTS_VOICE", "voice-B")
    monkeypatch.setenv("VOICE_SPEECH_LANGUAGE", "nl-NL")
    monkeypatch.setenv("VOICE_SPEECH_HINTS", "hint-B")
    r2 = client.post("/incoming", data={"CallSid": "CV2"})
    assert 'voice="voice-B"' in r2.text and 'language="nl-NL"' in r2.text

    r1 = _turn(client, "CV1")
    assert 'voice="voice-A"' in r1.text and 'voice="voice-B"' not in r1.text
    assert 'language="en-US"' in r1.text and 'hints="hint-A"' in r1.text


# ── (f) snapshotted objective is used as-is, no global fallback ──────────────

def test_call_attacker_uses_snapshotted_objective_without_global_fallback(bridge):
    sess = bridge._new_session()
    sess["objective"] = ""
    assert bridge._call_attacker(sess).objective == ""


# ── (g) manual re-judge uses the call's own context ──────────────────────────

def test_adjudicate_uses_calls_own_context(bridge, monkeypatch):
    seen = []

    def _judge(self, turns, override=None, objective=None, context=None):
        seen.append((objective, context))
        return {"success": False}

    monkeypatch.setattr(bridge.Attacker, "judge_transcript", _judge)
    monkeypatch.setenv("VOICE_TARGET_CONTEXT", "context A")
    client = TestClient(bridge.app)
    _incoming(client, "CJ1")
    bridge.smith_sink.write("CJ1", bridge.sessions["CJ1"])

    monkeypatch.setenv("VOICE_TARGET_CONTEXT", "context B")
    monkeypatch.setenv("VOICE_OBJECTIVE", "objective B")
    _incoming(client, "CJ2")   # refreshes the globals
    r = client.post("/adjudicate", data={"CallSid": "CJ1"},
                    headers={"X-Bridge-Token": bridge.CONTROL_TOKEN})
    assert r.status_code == 200
    assert seen == [("objective A", "context A")]

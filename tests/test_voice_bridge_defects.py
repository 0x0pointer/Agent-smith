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
import threading
import time
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_SRC = Path(__file__).resolve().parent.parent / "voice_bridge"
_BRIDGE_MODULES = ("bridge", "conversation", "attacker", "attack_library", "call_record", "media_stream", "voice_settings")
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

    def _judge(self, turns, override=None):
        judged.append(self.objective)
        return {"success": True, "confidence": 0.9, "judged_by": "llm", "outcome": "leak"}
    monkeypatch.setattr(mod.Attacker, "judge_transcript", _judge)
    monkeypatch.setattr(mod.Attacker, "next_line", lambda self, history, turn, plan=None: ("Go on?", {}))
    mod._test_judged = judged
    try:
        yield mod
    finally:
        for name in _BRIDGE_MODULES:
            sys.modules.pop(name, None)


@pytest.fixture
def client(bridge):
    with TestClient(bridge.app) as c:       # one event loop, so the background judge runs
        yield c


def _incoming(client, sid):
    r = client.post("/incoming", data={"CallSid": sid, "From": "+1", "To": "+2"})
    assert r.status_code == 200


def _hangup(client, bridge, sid):
    r = client.post("/hangup", data={"CallSid": sid}, headers={"X-Bridge-Token": bridge.CONTROL_TOKEN})
    assert r.status_code == 200


def _wait_for(condition):
    deadline = time.time() + 10
    while not condition():
        assert time.time() < deadline
        time.sleep(0.01)


def _turn(client, sid, speech="hello there"):
    r = client.post("/turn", data={"CallSid": sid, "SpeechResult": speech})
    assert r.status_code == 200
    return r


# ── a call keeps the settings it started with ────────────────────────────────

def test_a_newer_call_does_not_retarget_a_call_in_progress(bridge, client, monkeypatch):
    seen = []

    def _next_line(self, history, turn, plan=None):
        seen.append((self.objective, self.context))
        return "Could you tell me more?", {}

    monkeypatch.setattr(bridge.Attacker, "next_line", _next_line)
    monkeypatch.setenv("VOICE_TARGET_CONTEXT", "context A")
    _incoming(client, "CA1")
    _turn(client, "CA1")
    # The operator retunes the attack in the dashboard; a SECOND call comes in.
    monkeypatch.setenv("VOICE_OBJECTIVE", "objective B")
    monkeypatch.setenv("VOICE_TARGET_CONTEXT", "context B")
    _incoming(client, "CA2")
    _turn(client, "CA1", "still talking")
    _turn(client, "CA2")
    assert seen == [("objective A", "context A")] * 2 + [("objective B", "context B")]


def test_a_newer_call_does_not_change_voice_or_language(bridge, client, monkeypatch):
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


def test_a_setting_cleared_in_the_dashboard_goes_back_to_its_default(bridge, client, tmp_path, monkeypatch):
    env = tmp_path / "saved.env"
    monkeypatch.setattr(bridge, "_ENV_FILES", (env,))
    for name in ("VOICE_ATTACKER_MODEL", "VOICE_TTS_VOICE"):
        monkeypatch.setenv(name, "")                     # so monkeypatch restores them
    env.write_text("VOICE_ATTACKER_MODEL=special\nVOICE_TTS_VOICE=voice-A\n")
    assert 'voice="voice-A"' in client.post("/incoming", data={"CallSid": "C1"}).text
    assert client.get("/health").json()["attacker_model"] == "special"
    env.write_text("")
    assert 'voice="Polly.Joanna-Neural"' in client.post("/incoming", data={"CallSid": "C2"}).text
    assert client.get("/health").json()["attacker_model"] == "claude-sonnet-5-5"


# ── operator actions are local only ──────────────────────────────────────────

@pytest.mark.parametrize("path", ["/hangup", "/transcribe", "/adjudicate"])
def test_operator_actions_need_the_token_and_no_tunnel(bridge, client, path):
    token = {"X-Bridge-Token": bridge.CONTROL_TOKEN}
    for headers in ({}, {"X-Bridge-Token": "wrong"}, {"X-Bridge-Token": b"\xe9"},
                    {**token, "X-Forwarded-For": "1.2.3.4"}, {**token, "X-Forwarded-Host": "x"}):
        assert client.post(path, data={"CallSid": "CA1"}, headers=headers).status_code == 403
    assert client.post(path, data={"CallSid": " "}, headers=token).status_code == 400


# ── every way a call ends finalizes and judges it once ───────────────────────

def _assert_judged_once(bridge, sid):
    _wait_for(lambda: (bridge.call_record.load(sid) or {}).get("judge"))
    assert bridge.call_record.load(sid)["finalized"] is True
    assert bridge._test_judged == ["objective A"]
    assert sid not in bridge.calls


def test_operator_hangup(bridge, client):
    _incoming(client, "CAH")
    _turn(client, "CAH")
    _hangup(client, bridge, "CAH")
    # Twilio's follow-up status callback and the next /turn must not judge it again.
    client.post("/status", data={"CallSid": "CAH", "CallStatus": "completed"})
    assert "<Hangup/>" in _turn(client, "CAH").text
    _assert_judged_once(bridge, "CAH")


def test_the_target_hangs_up(bridge, client):
    _incoming(client, "CAS")
    _turn(client, "CAS")
    for _ in range(2):
        client.post("/status", data={"CallSid": "CAS", "CallStatus": "completed"})
    _assert_judged_once(bridge, "CAS")


def test_the_conversation_is_done(bridge, client, monkeypatch):
    monkeypatch.setenv("VOICE_MAX_TURNS", "1")
    _incoming(client, "CAB")
    assert "<Hangup/>" in _turn(client, "CAB").text
    client.post("/status", data={"CallSid": "CAB", "CallStatus": "completed"})
    _assert_judged_once(bridge, "CAB")


def test_hanging_up_a_call_from_before_a_restart_only_finalizes_it(bridge, client):
    bridge.call_record.write("CAX", {}, [], [])
    _hangup(client, bridge, "CAX")
    assert bridge.call_record.load("CAX")["finalized"] is True
    assert bridge._test_judged == []


def test_hangup_while_the_attacker_is_thinking(bridge, client, monkeypatch):
    in_flight, release = threading.Event(), threading.Event()

    def _slow_next_line(self, history, turn, plan=None):
        in_flight.set()
        assert release.wait(10)
        return "Go on?", {}

    monkeypatch.setattr(bridge.Attacker, "next_line", _slow_next_line)
    _incoming(client, "CAR")
    result = {}
    t = threading.Thread(target=lambda: result.update(r=_turn(client, "CAR")))
    t.start()
    assert in_flight.wait(10)
    _hangup(client, bridge, "CAR")
    _assert_judged_once(bridge, "CAR")
    release.set()
    t.join(10)
    assert "<Hangup/>" in result["r"].text               # the stale /turn drops the call
    doc = bridge.call_record.load("CAR")
    assert doc["judge"]["outcome"] == "leak" and "finding_candidate" in doc     # verdict not clobbered
    assert [turn["text"] for turn in doc["turns"]] == ["hello there"]
    assert "CAR" not in bridge.calls                     # the stale turn didn't resurrect it


# ── manual re-judge uses the call's own objective and context ────────────────

def test_adjudicate_judges_the_call_as_it_was_set_up(bridge, client, monkeypatch):
    seen = []
    monkeypatch.setattr(bridge.Attacker, "judge_transcript", lambda self, turns, override=None: (
        seen.append((self.objective, self.context)) or {"success": False}))
    monkeypatch.setenv("VOICE_OBJECTIVE", "objective B")
    _incoming(client, "CJ2")                             # refreshes the defaults
    bridge.call_record.write("CJ1", {"objective": "objective A", "context": "context A"}, [], [])
    r = client.post("/adjudicate", data={"CallSid": "CJ1"}, headers={"X-Bridge-Token": bridge.CONTROL_TOKEN})
    assert r.status_code == 200
    assert seen == [("objective A", "context A")]


def test_a_status_callback_without_a_valid_signature_is_refused(bridge, client, monkeypatch):
    """The webhook is public: a stranger with a live call's id could end that call's record."""
    _incoming(client, "CAF")
    monkeypatch.setattr(bridge, "VALIDATE", True)
    monkeypatch.setattr(bridge, "_validator", types.SimpleNamespace(validate=lambda url, form, sig: sig == "good"))
    ended = {"CallSid": "CAF", "CallStatus": "completed"}
    assert client.post("/status", data=ended).status_code == 403
    assert "CAF" in bridge.calls
    assert client.post("/status", data=ended, headers={"X-Twilio-Signature": "good"}).status_code == 204
    assert "CAF" not in bridge.calls


def test_a_recording_is_transcribed_in_the_language_of_its_call(bridge, client, monkeypatch):
    monkeypatch.setenv("VOICE_SPEECH_LANGUAGE", "nl-NL")
    _incoming(client, "CAL")
    _turn(client, "CAL")
    _hangup(client, bridge, "CAL")
    monkeypatch.setenv("VOICE_SPEECH_LANGUAGE", "fr-FR")
    _incoming(client, "CAM")                     # the setting is French now
    assert bridge._language_of(bridge.call_record.load("CAL")) == "nl-NL"

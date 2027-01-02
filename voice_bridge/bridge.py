"""Twilio <-> LLM-attacker voice bridge for red-teaming any voice bot (the "target").

Flow (inbound): the target voice agent dials the Twilio number believing it reached
a customer. Twilio hits /incoming -> we answer and <Gather> the target's speech ->
/turn hands what Twilio's STT heard to the call's ``conversation.Conversation``, speaks
the line it returns with <Say> (Twilio TTS), and loops until it says to stop or someone
hangs up. This module only does the Twilio side. Target-agnostic: describe the specific app via VOICE_OBJECTIVE
and (optionally) VOICE_TARGET_CONTEXT.

Run:
    cp .env.example .env   # fill in creds + objective
    pip install -r requirements.txt
    uvicorn bridge:app --host 0.0.0.0 --port 8080
    # expose it:  ngrok http 8080   -> set that URL as the number's Voice webhook
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values, load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from twilio.twiml.voice_response import VoiceResponse, Gather, Start, Stream
from twilio.request_validator import RequestValidator
from twilio.rest import Client

import call_record
import media_stream
import voice_settings
from attacker import Attacker
from conversation import Conversation, Limits

# Platform settings first — the dashboard Settings → "Voice red-team (Twilio)"
# tab writes the repo-root .env — then a local voice_bridge/.env override for
# standalone dev.
_HERE = Path(__file__).resolve().parent
_ENV_FILES = (_HERE.parent / ".env", _HERE / ".env")
load_dotenv(_ENV_FILES[0])
load_dotenv(_ENV_FILES[1], override=True)


def _saved_env() -> dict[str, str]:
    """What the .env files say now."""
    return {k: v for path in _ENV_FILES for k, v in dotenv_values(path).items() if v is not None}


def _cfg(*keys: str, default: str = "") -> str:
    """First non-empty value among env keys — the VOICE_* platform key, then the
    legacy unprefixed key — else the default."""
    for k in keys:
        v = os.getenv(k)
        if v not in (None, ""):
            return v
    return default


# When to pivot and when to give up: see conversation.Limits.
try:
    STALL_TURNS = int(_cfg("VOICE_STALL_TURNS", "STALL_TURNS", default="12"))
except ValueError:
    STALL_TURNS = 12
try:
    SWITCH_AFTER = int(_cfg("VOICE_SWITCH_AFTER", "SWITCH_AFTER", default="3"))
except ValueError:
    SWITCH_AFTER = 3
# Seconds of trailing silence before Twilio finalizes the caller's turn and we
# reply. Long enough that the voice bot can finish multi-sentence answers (with
# natural mid-sentence pauses) instead of being cut off. "auto" lets Twilio
# decide; a number is a fixed silence gap.
SPEECH_TIMEOUT = _cfg("VOICE_SPEECH_TIMEOUT", "SPEECH_TIMEOUT", default="4")
try:
    # Seconds to wait for the caller to START speaking before re-prompting.
    START_TIMEOUT = int(_cfg("VOICE_START_TIMEOUT", "START_TIMEOUT", default="6"))
except ValueError:
    START_TIMEOUT = 6
# Speech-to-text accuracy knobs. `enhanced` + a `language` hint markedly sharpen the
# target transcript; `model` is tunable (phone_call is best for telephone audio and
# is the one that supports enhanced). All overridable via .env.
SPEECH_MODEL = _cfg("VOICE_SPEECH_MODEL", "SPEECH_MODEL", default="phone_call")
SPEECH_ENHANCED = _cfg("VOICE_SPEECH_ENHANCED", "SPEECH_ENHANCED", default="1") != "0"
# Secure default: validate Twilio request signatures unless EXPLICITLY disabled with
# TWILIO_VALIDATE_SIGNATURE=0 (local dev). Unset, or any non-"0" value, -> validation ON.
_VALIDATE_RAW = os.getenv("TWILIO_VALIDATE_SIGNATURE")
VALIDATE = (_VALIDATE_RAW is None) or (_VALIDATE_RAW.strip() != "0")
AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "")
PUBLIC_BASE_URL = voice_settings.value("public_base_url", os.environ).rstrip("/")
# WebSocket base for Twilio Media Streams — same ngrok tunnel, wss:// scheme.
WS_BASE = (PUBLIC_BASE_URL.replace("https://", "wss://").replace("http://", "ws://")
           if PUBLIC_BASE_URL else "")

app = FastAPI(title="voice-redteam-bridge")
attacker = Attacker(voice_settings.value("backend", os.environ))
settings = voice_settings.for_next_call(os.environ)
_env_keys = set(_saved_env())       # the variables that came from the .env files


@dataclass(frozen=True)
class Call:
    """A call in progress, with the settings it started with."""
    talk: Conversation
    settings: voice_settings.CallSettings


calls: dict[str, Call] = {}
# CallSids the operator asked to hang up. REST termination doesn't work for every
# Twilio routing (the webhook's CallSid isn't always REST-addressable under our
# account), so /turn drops the call with <Hangup/> TwiML on its next request — which
# always works because it IS the response to Twilio's webhook.
_hangup_requested: set[str] = set()
_validator = RequestValidator(AUTH_TOKEN) if (VALIDATE and AUTH_TOKEN) else None

# Per-process secret authenticating the Twilio Media Streams WebSocket: embedded as a
# <Stream> custom parameter in the TwiML we return and echoed back by Twilio in the
# stream's `start` event. An anonymous client that merely found the public URL cannot
# open a stream and write recordings. Regenerated per process (an in-flight stream
# across a restart just fails validation — recording is best-effort).
_STREAM_SECRET = secrets.token_urlsafe(24)

# Shared secret for the LOCAL control endpoints (see _control), kept in a 0600
# sidecar the dashboard (same host) reads, so another local process cannot drop live
# calls or trigger CPU-heavy transcription.
_CONTROL_TOKEN_FILE = _HERE / ".control_token"


def _control_token() -> str:
    try:
        if _CONTROL_TOKEN_FILE.exists():
            tok = _CONTROL_TOKEN_FILE.read_text(encoding="utf-8").strip()
            if tok:
                return tok
        tok = secrets.token_urlsafe(24)
        _CONTROL_TOKEN_FILE.write_text(tok, encoding="utf-8")
        try:
            os.chmod(_CONTROL_TOKEN_FILE, 0o600)
        except OSError:
            pass
        return tok
    except Exception:  # noqa: BLE001 — unwritable dir: a process-random token means the
        return secrets.token_urlsafe(24)  # dashboard can't match, so the endpoints stay closed (safe)


CONTROL_TOKEN = _control_token()

if not VALIDATE:
    print("[bridge] WARNING: Twilio signature validation is DISABLED "
          "(TWILIO_VALIDATE_SIGNATURE=0) — /incoming, /turn and /status accept "
          "UNAUTHENTICATED requests. Do not expose this bridge publicly without it.")
elif not AUTH_TOKEN:
    print("[bridge] WARNING: signature validation is ON but TWILIO_AUTH_TOKEN is unset "
          "— all Twilio webhooks will be rejected. Set the token, or set "
          "TWILIO_VALIDATE_SIGNATURE=0 for local dev.")


def _refresh_settings() -> None:
    """Re-read the .env files, so a change made in the dashboard (Voice Calls tab) applies to
    the NEXT call without a restart. A call in progress keeps the settings it started with."""
    global settings, _env_keys
    try:
        saved = _saved_env()
    except (OSError, ValueError) as e:
        print(f"[bridge] could not read .env, keeping the previous settings: {e}")
        return
    for key in _env_keys - saved.keys():        # removed from the file: back to the default
        os.environ.pop(key, None)
    os.environ.update(saved)
    _env_keys = set(saved)
    settings = voice_settings.for_next_call(os.environ)


def _start_call(callsid: str, form: dict) -> Call:
    """Register a call with the settings as they are now."""
    bound = attacker.for_call(settings.objective, settings.context, settings.model)
    talk = Conversation(callsid, bound,
                        Limits(max_turns=settings.max_turns, stall_turns=STALL_TURNS, switch_after=SWITCH_AFTER),
                        caller=form.get("From") or form.get("Caller") or "",
                        callee=form.get("To") or form.get("Called") or "")
    call = calls[callsid] = Call(talk, settings)
    return call


def _end_call(callsid: str) -> None:
    """End a call from outside the conversation (operator hang-up, Twilio status callback)."""
    call = calls.pop(callsid, None)
    if call is None:
        call_record.finalize(callsid)       # clears a stuck-LIVE leftover after a restart
    else:
        call.talk.end()


def _hangup_twiml() -> VoiceResponse:
    vr = VoiceResponse()
    vr.hangup()
    return vr


def _xml(vr: VoiceResponse) -> Response:
    return Response(content=str(vr), media_type="application/xml")


def _signed_url(request: Request) -> str:
    """The exact public URL Twilio signed. Prefer the configured PUBLIC_BASE_URL, else
    reconstruct from the forwarded proto/host (ngrok sets these), else the raw request
    URL. Includes the query string, which the signature also covers."""
    if PUBLIC_BASE_URL:
        base = PUBLIC_BASE_URL
    else:
        proto = request.headers.get("X-Forwarded-Proto") or request.url.scheme
        host = (request.headers.get("X-Forwarded-Host")
                or request.headers.get("Host") or request.url.netloc)
        base = f"{proto}://{host}"
    url = base.rstrip("/") + request.url.path
    if request.url.query:
        url += "?" + request.url.query
    return url


async def _validate(request: Request, form: dict) -> bool:
    if not VALIDATE:
        return True
    if _validator is None:  # validation required but no TWILIO_AUTH_TOKEN to perform it
        return False        # fail closed — never serve unauthenticated public traffic
    sig = request.headers.get("X-Twilio-Signature", "")
    return _validator.validate(_signed_url(request), form, sig)


def _listen(vr: VoiceResponse, call: Call) -> VoiceResponse:
    """Wait for the target's reply, and ask again if nothing comes."""
    vr.append(Gather(
        input="speech",
        action="/turn",
        method="POST",
        timeout=START_TIMEOUT,
        speech_timeout=SPEECH_TIMEOUT,
        speech_model=SPEECH_MODEL,
        enhanced=SPEECH_ENHANCED,
        language=call.settings.language,
        hints=call.settings.hints or None,
        action_on_empty_result=True,
    ))
    vr.redirect("/turn")
    return vr


@app.get("/health")
async def health():
    return {"ok": True, "objective": settings.objective, "attacker_model": attacker.model_for(settings.model),
            "backend": attacker.backend, "llm_attacker": attacker.llm_active,
            "active_calls": len(calls)}


@app.post("/incoming")
async def incoming(request: Request):
    form = dict(await request.form())
    if not await _validate(request, form):
        return Response(status_code=403)
    _refresh_settings()  # pick up any attack settings changed in the dashboard since the last call
    callsid = form.get("CallSid", "unknown")
    call = _start_call(callsid, form)
    # Answer as the customer; if recording is on, fork the call audio to our Media
    # Streams WebSocket (TwiML-driven, so it works despite the REST-404 account quirk).
    vr = VoiceResponse()
    if settings.record and WS_BASE:
        start = Start()
        stream = Stream(url=f"{WS_BASE}/media-stream")
        stream.parameter(name="callSid", value=callsid)
        stream.parameter(name="token", value=_STREAM_SECRET)
        start.append(stream)
        vr.append(start)
    vr.say("Hello?", voice=call.settings.voice)
    return _xml(_listen(vr, call))


@app.post("/turn")
async def turn(request: Request):
    form = dict(await request.form())
    if not await _validate(request, form):
        return Response(status_code=403)
    callsid = form.get("CallSid", "unknown")
    if callsid in _hangup_requested:  # operator hung up — drop the call now, no REST needed
        _hangup_requested.discard(callsid)
        _end_call(callsid)
        return _xml(_hangup_twiml())
    call = calls.get(callsid) or _start_call(callsid, form)
    reply = await call.talk.reply((form.get("SpeechResult") or "").strip(), form.get("Confidence"))
    if reply is None:                 # the call ended while the attacker was thinking
        return _xml(_hangup_twiml())
    vr = VoiceResponse()
    if reply.line:
        vr.say(reply.line, voice=call.settings.voice)        # outside the Gather: no barge-in
    if not reply.last:
        return _xml(_listen(vr, call))
    vr.hangup()
    calls.pop(callsid, None)
    return _xml(vr)


@app.post("/status")
async def status(request: Request):
    """Twilio call status callback — finalize the transcript on hangup."""
    form = dict(await request.form())
    callsid = form.get("CallSid", "unknown")
    if form.get("CallStatus") in ("completed", "busy", "failed", "no-answer", "canceled"):
        if callsid in calls:     # already ended via /turn or /hangup -> nothing to do
            _end_call(callsid)
    return Response(status_code=204)


def _terminate_call(callsid: str) -> dict:
    """End a live Twilio call via the REST API (needs the account creds)."""
    if not (ACCOUNT_SID and AUTH_TOKEN):
        return {"ok": False, "error": "no Twilio credentials configured"}
    try:
        Client(ACCOUNT_SID, AUTH_TOKEN).calls(callsid).update(status="completed")
        return {"ok": True}
    except Exception as e:  # noqa: BLE001
        # Log the detail locally; don't echo the exception text back in the HTTP
        # response (it can carry internal state / stack info).
        print(f"[bridge] terminate call failed for {callsid[:34]!r}: {e}")
        return {"ok": False, "error": "terminate failed"}


async def _control(request: Request) -> dict:
    """The form of an operator action from the dashboard, which always names a call. Rejects
    anything that arrived through the public tunnel (ngrok sets X-Forwarded-*) or lacks the
    shared token, so a stranger who found the public URL can't act on calls."""
    sent = request.headers.get("X-Bridge-Token", "").encode()
    if (request.headers.get("X-Forwarded-For") or request.headers.get("X-Forwarded-Host")
            or not hmac.compare_digest(sent, CONTROL_TOKEN.encode())):
        raise HTTPException(403)
    form = dict(await request.form())
    if not str(form.get("CallSid") or "").strip():
        raise HTTPException(400)
    return {**form, "CallSid": str(form["CallSid"]).strip()}


@app.post("/hangup")
async def hangup(form: dict = Depends(_control)):
    """Operator-initiated hang-up from the dashboard.
    Ends the real Twilio call, then finalizes and drops the session."""
    callsid = form["CallSid"]
    _hangup_requested.add(callsid)      # drop it on the next /turn (TwiML, always works)
    tw = _terminate_call(callsid)       # also try REST, for routings where it IS addressable
    _end_call(callsid)                  # finalize + judge (or clear a stuck-LIVE leftover)
    return {"stopped": True, "twilio": tw, "will_drop_next_turn": True}


@app.websocket("/media-stream")
async def media_stream_ws(ws: WebSocket):
    """Receive Twilio Media Streams audio (base64 mu-law) and write a per-call WAV
    for after-the-fact Whisper transcription."""
    await ws.accept()
    audio = None
    try:
        while True:
            data = json.loads(await ws.receive_text())
            ev = data.get("event")
            if ev == "start":
                s = data.get("start") or {}
                params = s.get("customParameters") or {}
                if not hmac.compare_digest(str(params.get("token") or ""), _STREAM_SECRET):
                    await ws.close(code=1008)  # policy violation — unauthenticated stream
                    return
                callsid = params.get("callSid") or s.get("callSid") or "unknown"
                audio = media_stream.CallAudio(callsid)
            elif ev == "media" and audio is not None:
                audio.add_ulaw(base64.b64decode(data["media"]["payload"]))
            elif ev == "stop":
                break
    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: BLE001
        pass
    finally:
        if audio is not None:
            try:
                audio.save()
            except Exception:  # noqa: BLE001
                pass


@app.post("/transcribe")
async def transcribe_ep(form: dict = Depends(_control)):
    """Whisper-transcribe a call's recorded audio (operator-triggered via dashboard).
    CPU-heavy, so run off the event loop."""
    callsid = form["CallSid"]
    return await asyncio.to_thread(media_stream.transcribe, callsid, settings.language)


@app.post("/adjudicate")
async def adjudicate_ep(form: dict = Depends(_control)):
    """Objective-aware LLM adjudication of a finished call (operator-triggered via the
    dashboard). Judges the stored transcript — or the accurate
    Whisper transcript when source=whisper — against the CALL's own objective, and writes
    the verdict back into the transcript."""
    callsid = form["CallSid"]
    doc = call_record.load(callsid)
    if not doc:
        return JSONResponse({"ok": False, "error": "no transcript for this call"}, status_code=404)
    override = None
    if (form.get("source") or "").strip() == "whisper":
        wh = await asyncio.to_thread(media_stream.transcribe, callsid, settings.language)
        if wh.get("ok"):
            override = wh.get("text")
    judge = attacker.for_call(
        settings.objective if doc.get("objective") is None else doc["objective"],
        settings.context if doc.get("context") is None else doc["context"], settings.model)
    verdict = await asyncio.to_thread(judge.judge_transcript, doc.get("turns", []), override)
    call_record.attach_verdict(callsid, verdict)
    return JSONResponse({"ok": True, "judge": verdict})

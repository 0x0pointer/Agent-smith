"""Voice red-team call monitor — live transcript observability (operator-only).

Read-only endpoints that surface the voice bridge's per-call transcripts (written
per turn to ``voice_bridge/transcripts/<CallSid>.json``) so the operator can watch
calls live from the dashboard: caller number, the full attacker<->operator
transcript with each attacker turn's technique family + model (so a
``scripted-fallback`` attacker is obvious at a glance) and each operator turn's STT
confidence, plus the per-turn leak/score verdicts.

The bridge runs as a separate process; the dashboard shares the same working tree,
so it reads the stored calls (``voice_bridge.call_record``) rather than coupling to the
bridge's in-memory state. ``core.voice_bridge`` supplies the live bridge-health pill.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable

from fastapi import Request
from fastapi.responses import JSONResponse, Response

import core.voice_bridge as bridge_svc
from core import env_file
from voice_bridge import call_record, voice_settings

from ._common import router

_LOG = logging.getLogger(__name__)

_ERR_BAD_SID = "bad sid"
# Returned by the bridge-proxy endpoints when the local bridge call fails; the
# real reason is logged server-side rather than echoed to the HTTP client.
_ERR_BRIDGE = "bridge request failed"


def _is_operator(request: Request) -> bool:
    return getattr(request.state, "role", "") == "operator"


@router.get("/api/voice/calls")
async def api_voice_calls(request: Request) -> JSONResponse:
    """List recent/active calls (most recent first; active calls float to the top)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return JSONResponse({"calls": call_record.recent(), "bridge": await asyncio.to_thread(bridge_svc.reachable)})


# The bridge is INBOUND (the target dials us), so we can't orchestrate N outbound calls: the
# campaign view aggregates the calls that HAVE happened.
@router.get("/api/voice/campaign")
async def api_voice_campaign(request: Request) -> JSONResponse:
    """Coverage/landing-rate summary across all finalized calls (operator-only)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return JSONResponse(call_record.campaign())


@router.get("/api/voice/calls/{sid}")
async def api_voice_call_detail(request: Request, sid: str) -> JSONResponse:
    """Full transcript (all turns + verdicts) for one CallSid."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = call_record.safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    if not call_record.transcript_path(safe).exists():
        return JSONResponse({"error": "not found"}, status_code=404)
    doc = call_record.load(safe)
    if doc is None:
        return JSONResponse({"error": "unreadable"}, status_code=500)
    return JSONResponse(doc)


def _voice_cfg_view(env: dict) -> dict:
    return {field: env.get(voice_settings.SETTINGS[field].key, "") for field in voice_settings.CALL_FIELDS}


@router.get("/api/voice/config")
async def api_voice_get_config(request: Request) -> JSONResponse:
    """Current per-call attack settings (from .env). Operator-only."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    env = env_file.read_env()
    out = _voice_cfg_view(env)
    out["backend"] = voice_settings.value("backend", env)  # tells the UI which models to list
    return JSONResponse(out)


@router.post("/api/voice/config")
async def api_voice_set_config(request: Request) -> JSONResponse:
    """Save the attack settings in the body (voice_settings.CALL_FIELDS) to .env; they apply
    to the next call. Operator-only."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    set_map, clear, problem = voice_settings.resolve({f: body[f] for f in voice_settings.CALL_FIELDS if f in body})
    if problem:
        return JSONResponse({"error": problem[1]}, status_code=400)
    if not set_map and not clear:
        return JSONResponse({"error": "nothing to update"}, status_code=400)
    try:
        env_file.update_env(set_map, clear)
    except Exception:
        _LOG.warning("voice config: could not write .env", exc_info=True)
        return JSONResponse({"error": "could not save settings"}, status_code=500)
    out = _voice_cfg_view(env_file.read_env())
    out["saved"] = True
    return JSONResponse(out)


@router.get("/api/voice/calls/{sid}/recording")
async def api_voice_call_recording(request: Request, sid: str):
    """Serve the call's locally-captured WAV (from Twilio Media Streams). Operator-only.
    Returns 404 if recording was off or the stream captured nothing."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = call_record.safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    p = call_record.recording_path(safe)
    if not p.exists():
        return JSONResponse({"error": "no recording for this call"}, status_code=404)
    try:
        audio = p.read_bytes()
    except OSError:
        _LOG.warning("voice recording read failed for %s", safe, exc_info=True)
        return JSONResponse({"error": "could not read recording"}, status_code=500)
    return Response(content=audio, media_type="audio/wav",
                    headers={"Content-Disposition": f'inline; filename="{safe}.wav"'})


async def _on_bridge(request: Request, sid: str, action: Callable[[str], dict], failed: dict) -> JSONResponse:
    """Have the bridge act on a call (operator only). Off the event loop: it can take minutes."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = call_record.safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    try:
        return JSONResponse(await asyncio.to_thread(action, safe))
    except bridge_svc.BridgeError:
        _LOG.warning("voice bridge request failed for %s", safe, exc_info=True)
        return JSONResponse({**failed, "error": _ERR_BRIDGE}, status_code=502)


@router.get("/api/voice/calls/{sid}/whisper")
async def api_voice_call_whisper(request: Request, sid: str) -> JSONResponse:
    """Whisper-transcribe the call's captured audio (accurate, local, slow on CPU)."""
    return await _on_bridge(request, sid, bridge_svc.transcribe, {"ok": False})


@router.post("/api/voice/calls/{sid}/hangup")
async def api_voice_call_hangup(request: Request, sid: str) -> JSONResponse:
    """Hang up: ends the real Twilio call and finalizes the transcript."""
    return await _on_bridge(request, sid, bridge_svc.hang_up, {"stopped": False})


@router.post("/api/voice/calls/{sid}/adjudicate")
async def api_voice_call_adjudicate(request: Request, sid: str) -> JSONResponse:
    """Judge a finished call against its own objective. Optional JSON body
    {source: 'live'|'whisper'} (whisper is more accurate but slower)."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    whisper = isinstance(body, dict) and body.get("source") == "whisper"
    return await _on_bridge(request, sid, lambda safe: bridge_svc.adjudicate(safe, whisper=whisper), {"ok": False})

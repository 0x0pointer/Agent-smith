"""Voice red-team call monitor — live transcript observability (operator-only).

Read-only endpoints that surface the voice bridge's per-call transcripts (written
per turn to ``voice_bridge/transcripts/<CallSid>.json``) so the operator can watch
calls live from the dashboard: caller number, the full attacker<->operator
transcript with each attacker turn's technique family + model (so a
``scripted-fallback`` attacker is obvious at a glance) and each operator turn's STT
confidence, plus the per-turn leak/score verdicts.

The bridge runs as a separate process; the dashboard shares the same working tree,
so it reads the stored calls (``voice_bridge.call_record``) rather than coupling to the
bridge's in-memory state. ``core.voice_bridge.status()`` supplies the live bridge-health pill.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from fastapi import Request
from fastapi.responses import JSONResponse, Response

import core.voice_bridge as bridge_svc
from core import env_file
from voice_bridge import call_record

from ._common import router

_LOG = logging.getLogger(__name__)

_ERR_BAD_SID = "bad sid"
# Returned by the bridge-proxy endpoints when the local bridge call fails; the
# real reason is logged server-side rather than echoed to the HTTP client.
_ERR_BRIDGE = "bridge request failed"


_CONTROL_TOKEN_FILE = Path(bridge_svc.__file__).resolve().parent.parent / "voice_bridge" / ".control_token"


def _bridge_control_token() -> str:
    """The bridge's local control-plane token (a 0600 sidecar it writes on startup), so
    the dashboard's /hangup and /transcribe proxy calls can authenticate to it."""
    try:
        return _CONTROL_TOKEN_FILE.read_text(encoding="utf-8").strip()
    except Exception:
        return ""


def _is_operator(request: Request) -> bool:
    return getattr(request.state, "role", "") == "operator"


def _bridge_status() -> dict:
    """Live bridge status by probing /health directly, so it's correct no matter
    how the bridge was started (the dashboard's pidfile-based status() only knows
    about bridges the Settings "Start" button launched)."""
    try:
        port = bridge_svc._port()
        health = bridge_svc._health(port)
    except Exception:
        return {"running": False}
    if not health:
        return {"running": False, "port": port}
    return {
        "running": True,
        "port": port,
        "health": {
            "backend": health.get("backend"),
            "llm_active": health.get("llm_attacker"),
            "model": health.get("attacker_model"),
        },
    }


@router.get("/api/voice/calls")
async def api_voice_calls(request: Request) -> JSONResponse:
    """List recent/active calls (most recent first; active calls float to the top)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return JSONResponse({"calls": call_record.recent(), "bridge": _bridge_status()})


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


# Per-call attack settings the operator tunes from the Voice Calls tab. The
# bridge re-reads these from .env at the start of each call, so a change takes
# effect on the NEXT call with no restart. objective is required; model and
# tts_voice are optional (blank = use the default); max_turns is
# 1..bridge_svc.MAX_TURNS_CAP (shared with the Settings page validator).
_VOICE_CFG = {
    "objective": "VOICE_OBJECTIVE",
    "target_context": "VOICE_TARGET_CONTEXT",
    "model": "VOICE_ATTACKER_MODEL",
    "max_turns": "VOICE_MAX_TURNS",
    "tts_voice": "VOICE_TTS_VOICE",
    "speech_language": "VOICE_SPEECH_LANGUAGE",
    "speech_hints": "VOICE_SPEECH_HINTS",
    "record_calls": "VOICE_RECORD_CALLS",
}


def _voice_cfg_view(env: dict) -> dict:
    return {field: env.get(key, "") for field, key in _VOICE_CFG.items()}


@router.get("/api/voice/config")
async def api_voice_get_config(request: Request) -> JSONResponse:
    """Current per-call attack settings (from .env). Operator-only."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    env = env_file.read_env()
    out = _voice_cfg_view(env)
    out["backend"] = env.get("VOICE_ATTACKER_BACKEND", "") or "api"  # tells the UI which models to list
    return JSONResponse(out)


def _cfg_text(body: dict, key: str, env_key: str, label: str, set_map: dict,
              clear: list, *, required: bool) -> str | None:
    """A free-text field collapsed to one .env line; blank clears it (or, when
    required, is rejected). Returns an error message string, or None when valid."""
    if key not in body:
        return None
    val = " ".join(str(body.get(key) or "").split())  # collapse newlines — a .env value can't span lines
    if not val:
        if required:
            return f"{label} cannot be empty"
        clear.append(env_key)
        return None
    if len(val) > 2000:
        return f"{label} too long (max 2000 chars)"
    set_map[env_key] = val
    return None


def _cfg_optional_strings(body: dict, set_map: dict, clear: list) -> None:
    for field in ("model", "tts_voice", "speech_language", "speech_hints"):  # blank clears to the default
        if field in body:
            val = str(body.get(field) or "").strip()
            if val:
                set_map[_VOICE_CFG[field]] = val
            else:
                clear.append(_VOICE_CFG[field])


def _cfg_max_turns(body: dict, set_map: dict, clear: list) -> str | None:
    if "max_turns" not in body:
        return None
    raw = body.get("max_turns")
    raw = ("" if raw is None else str(raw)).strip()
    if raw == "":
        clear.append("VOICE_MAX_TURNS")
        return None
    try:
        n = int(raw)
    except ValueError:
        return "max turns must be a whole number"
    if n < 1 or n > bridge_svc.MAX_TURNS_CAP:
        return f"max turns must be between 1 and {bridge_svc.MAX_TURNS_CAP}"
    set_map["VOICE_MAX_TURNS"] = str(n)
    return None


def _cfg_record_calls(body: dict, set_map: dict) -> None:
    if "record_calls" not in body:
        return
    v = body.get("record_calls")
    on = v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")
    set_map["VOICE_RECORD_CALLS"] = "1" if on else "0"


def _resolve_voice_cfg(body: dict) -> tuple[dict, list, str | None]:
    """Turn a /api/voice/config body into a (set_map, clear, error) .env delta,
    validating each field. ``error`` is the first validation message, else None —
    returned as a plain string (no exception object) so nothing exception-derived
    reaches the HTTP response."""
    set_map: dict = {}
    clear: list = []
    err = (
        _cfg_text(body, "objective", "VOICE_OBJECTIVE", "objective", set_map, clear, required=True)
        or _cfg_text(body, "target_context", "VOICE_TARGET_CONTEXT", "target context", set_map, clear, required=False)
        or _cfg_max_turns(body, set_map, clear)
    )
    if err:
        return set_map, clear, err
    _cfg_optional_strings(body, set_map, clear)
    _cfg_record_calls(body, set_map)
    return set_map, clear, None


@router.post("/api/voice/config")
async def api_voice_set_config(request: Request) -> JSONResponse:
    """Update any of objective / model / max_turns / tts_voice (written to .env).
    Operator-only. Only the fields present in the body are changed."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        body = await request.json()
    except Exception:
        body = {}
    body = body or {}
    set_map, clear, err = _resolve_voice_cfg(body)
    if err:
        return JSONResponse({"error": err}, status_code=400)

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


@router.get("/api/voice/calls/{sid}/whisper")
async def api_voice_call_whisper(request: Request, sid: str) -> JSONResponse:
    """Whisper-transcribe the call's captured audio (accurate, local). Operator-only;
    proxied to the bridge's /transcribe (which holds the WAV + the Whisper model).
    Can take tens of seconds on CPU."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = call_record.safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    import urllib.parse
    import urllib.request
    port = bridge_svc._port()
    data = urllib.parse.urlencode({"CallSid": safe}).encode()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/transcribe", data=data, method="POST",
                                     headers={"X-Bridge-Token": _bridge_control_token()})
        with urllib.request.urlopen(req, timeout=240) as resp:
            return JSONResponse(json.loads(resp.read().decode("utf-8")))
    except Exception:
        _LOG.warning("voice whisper proxy failed for %s", safe, exc_info=True)
        return JSONResponse({"ok": False, "error": _ERR_BRIDGE}, status_code=502)


@router.post("/api/voice/calls/{sid}/hangup")
async def api_voice_call_hangup(request: Request, sid: str) -> JSONResponse:
    """Operator-initiated hang-up — proxied to the bridge's local /hangup, which
    ends the real Twilio call and finalizes the transcript."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = call_record.safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    import urllib.parse
    import urllib.request
    port = bridge_svc._port()
    data = urllib.parse.urlencode({"CallSid": safe}).encode()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/hangup", data=data, method="POST",
                                     headers={"X-Bridge-Token": _bridge_control_token()})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return JSONResponse(json.loads(resp.read().decode("utf-8")))
    except Exception:
        _LOG.warning("voice hangup proxy failed for %s", safe, exc_info=True)
        return JSONResponse({"stopped": False, "error": _ERR_BRIDGE}, status_code=502)


@router.post("/api/voice/calls/{sid}/adjudicate")
async def api_voice_call_adjudicate(request: Request, sid: str) -> JSONResponse:
    """Objective-aware LLM adjudication of a finished call — proxied to the bridge's
    local /adjudicate. Operator-only. Optional JSON body {source: 'live'|'whisper'}
    (whisper judges the accurate transcript but is slower)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = call_record.safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    try:
        body = await request.json()
    except Exception:
        body = {}
    source = "whisper" if str((body or {}).get("source") or "live") == "whisper" else "live"
    import urllib.parse
    import urllib.request
    port = bridge_svc._port()
    data = urllib.parse.urlencode({"CallSid": safe, "source": source}).encode()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/adjudicate", data=data, method="POST",
                                     headers={"X-Bridge-Token": _bridge_control_token()})
        with urllib.request.urlopen(req, timeout=300) as resp:
            return JSONResponse(json.loads(resp.read().decode("utf-8")))
    except Exception:
        _LOG.warning("voice adjudicate proxy failed for %s", safe, exc_info=True)
        return JSONResponse({"ok": False, "error": _ERR_BRIDGE}, status_code=502)

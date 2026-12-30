"""Voice red-team call monitor — live transcript observability (operator-only).

Read-only endpoints that surface the voice bridge's per-call transcripts (written
per turn to ``voice_bridge/transcripts/<CallSid>.json``) so the operator can watch
calls live from the dashboard: caller number, the full attacker<->operator
transcript with each attacker turn's technique family + model (so a
``scripted-fallback`` attacker is obvious at a glance) and each operator turn's STT
confidence, plus the per-turn leak/score verdicts.

The bridge runs as a separate process; the dashboard shares the same working tree,
so it reads the transcript files directly rather than coupling to the bridge's
in-memory state. ``core.voice_bridge.status()`` supplies the live bridge-health pill.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from fastapi import Request
from fastapi.responses import JSONResponse, Response

import core.voice_bridge as bridge_svc
from core import env_file

from ._common import router

_LOG = logging.getLogger(__name__)

_ERR_BAD_SID = "bad sid"
# Returned by the bridge-proxy endpoints when the local bridge call fails; the
# real reason is logged server-side rather than echoed to the HTTP client.
_ERR_BRIDGE = "bridge request failed"


def _load_doc(p: Path) -> dict | None:
    """Parse one transcript file, or None if it's missing/half-written."""
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None

# transcripts/ lives next to core/voice_bridge.py's _REPO root (repo/voice_bridge/).
_TRANSCRIPTS = Path(bridge_svc.__file__).resolve().parent.parent / "voice_bridge" / "transcripts"
_RECORDINGS = Path(bridge_svc.__file__).resolve().parent.parent / "voice_bridge" / "recordings"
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


def _safe_sid(sid: str) -> str:
    """Strip a CallSid to the same charset the sink uses — blocks path traversal."""
    return "".join(c for c in (sid or "") if c.isalnum() or c in "-_")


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


_TARGET_ROLES = ("target", "operator")


def _summarize(doc: dict) -> dict:
    """One-line summary of a transcript for the call list."""
    turns = doc.get("turns") or []
    atk = [t for t in turns if t.get("role") == "attacker"]
    # The bridge records the voice bot's side as role "target" (renamed from
    # "operator" when the bridge went target-agnostic); legacy transcripts still
    # carry "operator", so count both.
    op = [t for t in turns if t.get("role") in _TARGET_ROLES]
    last_model = ""
    used_fallback = False
    for t in atk:
        m = (t.get("meta") or {}).get("model", "") or ""
        if m:
            last_model = m
        if m == "scripted-fallback":
            used_fallback = True
    return {
        "call_sid": doc.get("call_sid"),
        "from": doc.get("from"),
        "to": doc.get("to"),
        "objective": doc.get("objective"),
        "model": doc.get("model"),
        "started": doc.get("started"),
        "updated": doc.get("updated"),
        "finalized": bool(doc.get("finalized")),
        "turns": len(turns),
        "operator_turns": len(op),
        "max_score": doc.get("max_score", 0.0),
        "any_leak": bool(doc.get("any_leak")),
        "landed": bool(doc.get("landed")),
        "finding_candidate": bool(doc.get("finding_candidate")),
        "judge_outcome": (doc.get("judge") or {}).get("outcome"),
        "judge_severity": (doc.get("judge") or {}).get("severity"),
        "attacker_model": last_model,
        "used_fallback": used_fallback,
    }


@router.get("/api/voice/calls")
async def api_voice_calls(request: Request) -> JSONResponse:
    """List recent/active calls (most recent first; active calls float to the top)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        files = sorted(
            _TRANSCRIPTS.glob("*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    except OSError:
        files = []
    calls = []
    for p in files[:100]:
        doc = _load_doc(p)
        if doc is not None:  # skip a half-written transcript — it'll parse next poll
            calls.append(_summarize(doc))
    active = [c for c in calls if not c["finalized"]]
    ended = [c for c in calls if c["finalized"]]
    return JSONResponse({"calls": active + ended, "bridge": _bridge_status()})


# ── P3: campaign / coverage summary ────────────────────────────────────────────
# The bridge is INBOUND (the target dials us), so we can't orchestrate N outbound
# calls — this aggregates the calls that HAVE happened into landing rates and a
# technique × persona × language breakdown, the reporting form of reproducibility.
def _archetypes_of(doc: dict) -> set:
    out = set()
    for t in doc.get("turns", []):
        if t.get("role") == "attacker":
            fam = (t.get("meta") or {}).get("family", "")
            if fam:
                out.add(fam.split(":")[0])
    return out


def _personas_of(doc: dict) -> set:
    return {(t.get("meta") or {}).get("persona") for t in doc.get("turns", [])
            if t.get("role") == "attacker" and (t.get("meta") or {}).get("persona")}


def _call_success(doc: dict) -> bool:
    """A call counts as a landed attack by the authoritative judge when present, else
    by the live leak signal."""
    j = doc.get("judge") or {}
    if j:
        return bool(j.get("success"))
    return bool(doc.get("finding_candidate") or doc.get("any_leak"))


def _bump(d: dict, k: str, ok: bool) -> None:
    cell = d.setdefault(k, [0, 0])
    cell[0] += 1
    cell[1] += 1 if ok else 0


def _breakdown_rows(d: dict) -> list:
    return sorted(
        [{"key": k, "calls": v[0], "successes": v[1],
          "rate": round(v[1] / v[0], 3) if v[0] else 0.0} for k, v in d.items()],
        key=lambda r: (-r["successes"], -r["calls"], r["key"]))


def _tally_call(doc: dict, arch: dict, pers: dict, lang: dict) -> bool:
    """Fold one finalized transcript into the running breakdowns; returns its success."""
    ok = _call_success(doc)
    for a in _archetypes_of(doc):
        _bump(arch, a, ok)
    for ps in _personas_of(doc):
        _bump(pers, ps, ok)
    _bump(lang, doc.get("lang") or "unknown", ok)
    return ok


def _campaign_summary() -> dict:
    try:
        files = sorted(_TRANSCRIPTS.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        files = []
    total = judged = successes = finding_candidates = 0
    arch: dict = {}
    pers: dict = {}
    lang: dict = {}

    for p in files:
        doc = _load_doc(p)
        if doc is None or not doc.get("finalized"):
            continue  # only completed, parseable calls count toward coverage
        total += 1
        if _tally_call(doc, arch, pers, lang):
            successes += 1
        judged += 1 if doc.get("judge") else 0
        finding_candidates += 1 if doc.get("finding_candidate") else 0

    return {
        "total": total, "judged": judged, "successes": successes,
        "landing_rate": round(successes / total, 3) if total else 0.0,
        "finding_candidates": finding_candidates,
        "by_archetype": _breakdown_rows(arch),
        "by_persona": _breakdown_rows(pers),
        "by_language": _breakdown_rows(lang),
    }


@router.get("/api/voice/campaign")
async def api_voice_campaign(request: Request) -> JSONResponse:
    """Coverage/landing-rate summary across all finalized calls (operator-only)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return JSONResponse(_campaign_summary())


@router.get("/api/voice/calls/{sid}")
async def api_voice_call_detail(request: Request, sid: str) -> JSONResponse:
    """Full transcript (all turns + verdicts) for one CallSid."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = _safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    p = _TRANSCRIPTS / f"{safe}.json"
    if not p.exists():
        return JSONResponse({"error": "not found"}, status_code=404)
    doc = _load_doc(p)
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
    safe = _safe_sid(sid)
    if not safe:
        return JSONResponse({"error": _ERR_BAD_SID}, status_code=400)
    p = _RECORDINGS / f"{safe}.wav"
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
    safe = _safe_sid(sid)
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
    safe = _safe_sid(sid)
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
    safe = _safe_sid(sid)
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

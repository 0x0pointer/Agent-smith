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
from fastapi.responses import JSONResponse

import core.voice_bridge as bridge_svc

from ._common import router

_LOG = logging.getLogger(__name__)

# transcripts/ lives next to core/voice_bridge.py's _REPO root (repo/voice_bridge/).
_TRANSCRIPTS = Path(bridge_svc.__file__).resolve().parent.parent / "voice_bridge" / "transcripts"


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


def _summarize(doc: dict) -> dict:
    """One-line summary of a transcript for the call list."""
    turns = doc.get("turns") or []
    atk = [t for t in turns if t.get("role") == "attacker"]
    op = [t for t in turns if t.get("role") == "operator"]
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
    except (FileNotFoundError, OSError):
        files = []
    calls = []
    for p in files[:100]:
        try:
            calls.append(_summarize(json.loads(p.read_text(encoding="utf-8"))))
        except Exception:
            continue  # a half-written transcript — skip this poll, it'll parse next time
    active = [c for c in calls if not c["finalized"]]
    ended = [c for c in calls if c["finalized"]]
    return JSONResponse({"calls": active + ended, "bridge": _bridge_status()})


@router.get("/api/voice/calls/{sid}")
async def api_voice_call_detail(request: Request, sid: str) -> JSONResponse:
    """Full transcript (all turns + verdicts) for one CallSid."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    safe = _safe_sid(sid)
    if not safe:
        return JSONResponse({"error": "bad sid"}, status_code=400)
    p = _TRANSCRIPTS / f"{safe}.json"
    if not p.exists():
        return JSONResponse({"error": "not found"}, status_code=404)
    try:
        return JSONResponse(json.loads(p.read_text(encoding="utf-8")))
    except Exception:
        return JSONResponse({"error": "unreadable"}, status_code=500)

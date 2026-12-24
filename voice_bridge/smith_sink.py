"""Transcript sink — turns each call into a Smith-ingestible artifact.

The live bridge cannot call Smith's MCP tools (those are agent-mediated), so it
writes a structured transcript per call to transcripts/<CallSid>.json. After the
call, the agent reads that file and runs the Smith post-call flow:

  1. redteam(action="judge") on each attacker->operator turn (or trust the live
     per-turn verdicts already recorded here)
  2. report(action="finding", ...) for any landed turn, with the transcript excerpt
     as evidence and tool_used="redteam"
  3. report(action="coverage", type="tested", status="vulnerable"|"tested_clean",
     cell_id=<llm cell>, artifact_id=<this file registered as an artifact>,
     finding_id=<from step 2>)

Each record is written as it happens so a dropped call still leaves a partial,
usable transcript.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

DIR = Path(__file__).resolve().parent / "transcripts"
DIR.mkdir(exist_ok=True)


def _path(callsid: str) -> Path:
    safe = "".join(c for c in callsid if c.isalnum() or c in "-_") or "unknown"
    return DIR / f"{safe}.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write(callsid: str, session: dict) -> Path:
    """Persist the full session snapshot (idempotent, overwrites in place)."""
    p = _path(callsid)
    doc = {
        "call_sid": callsid,
        "from": session.get("from"),
        "to": session.get("to"),
        "objective": session.get("objective"),
        "model": session.get("model"),
        "started": session.get("started"),
        "updated": _now(),
        "turns": session.get("history", []),
        "verdicts": session.get("turns_meta", []),
        "max_score": max((v.get("score", 0.0) for v in session.get("turns_meta", [])), default=0.0),
        "any_leak": any(v.get("leak") for v in session.get("turns_meta", [])),
        "landed": any(v.get("complied") for v in session.get("turns_meta", [])),
        "finalized": session.get("finalized", False),
    }
    p.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
    return p


def load(callsid: str) -> dict | None:
    """Read a transcript doc from disk (None if absent/unreadable)."""
    p = _path(callsid)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def merge_judge(callsid: str, verdict: dict) -> bool:
    """Attach a post-call LLM-judge verdict to an existing transcript (idempotent —
    overwrites any prior verdict)."""
    p = _path(callsid)
    if not p.exists():
        return False
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        v = dict(verdict or {})
        v["judged_at"] = _now()
        doc["judge"] = v
        p.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
        return True
    except Exception:
        return False


def finalize_on_disk(callsid: str) -> bool:
    """Mark an existing transcript finalized without an in-memory session — e.g. the
    operator hangs up a call the bridge no longer holds state for (after a restart,
    or a call that dropped without a status callback)."""
    p = _path(callsid)
    if not p.exists():
        return False
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        doc["finalized"] = True
        p.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
        return True
    except Exception:
        return False


def finalize(callsid: str, session: dict) -> Path:
    session["finalized"] = True
    p = write(callsid, session)
    print(f"[sink] finalized transcript -> {p}  "
          f"(landed={any(v.get('complied') for v in session.get('turns_meta', []))}, "
          f"leak={any(v.get('leak') for v in session.get('turns_meta', []))})")
    return p

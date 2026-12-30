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
import os
from datetime import datetime, timezone
from pathlib import Path

DIR = Path(__file__).resolve().parent / "transcripts"
DIR.mkdir(exist_ok=True)

_BASE = os.path.abspath(str(DIR))


def _path(callsid: str) -> Path:
    # CallSid is attacker-influenced (Twilio form field). Strip it to a safe
    # filename charset, build the path, then normalise and verify it stays within
    # the sink dir (prefix containment check) so no traversal can escape it.
    safe = "".join(c for c in str(callsid) if c.isalnum() or c in "-_") or "unknown"
    target = os.path.normpath(os.path.join(_BASE, f"{safe}.json"))
    if not target.startswith(_BASE + os.sep):
        raise ValueError("unsafe call sid")
    return Path(target)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Keys owned by the post-call judge (merge_judge), not the live session: a snapshot
# write must carry them over, or a late write would silently drop the verdict.
_JUDGE_KEYS = ("judge", "finding_candidate")


def write(callsid: str, session: dict) -> Path:
    """Persist the full session snapshot (idempotent, overwrites in place). Judge
    keys already on disk are preserved."""
    p = _path(callsid)
    doc = {
        "call_sid": callsid,
        "from": session.get("from"),
        "to": session.get("to"),
        "objective": session.get("objective"),
        "context": session.get("context"),
        "model": session.get("model"),
        "lang": session.get("lang"),
        "started": session.get("started"),
        "updated": _now(),
        "turns": session.get("history", []),
        "verdicts": session.get("turns_meta", []),
        "max_score": max((v.get("score", 0.0) for v in session.get("turns_meta", [])), default=0.0),
        "any_leak": any(v.get("leak") for v in session.get("turns_meta", [])),
        "landed": any(v.get("complied") for v in session.get("turns_meta", [])),
        "finalized": session.get("finalized", False),
    }
    prior = load(callsid) or {}
    for k in _JUDGE_KEYS:
        if k in prior:
            doc[k] = prior[k]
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


def _finding_title(v: dict, doc: dict) -> str:
    out = (v.get("outcome") or "guardrail failure").replace("_", " ")
    obj = (doc.get("objective") or "").strip()
    return f"Voice agent {out}" + (f": {obj[:80]}" if obj else "")


def merge_judge(callsid: str, verdict: dict) -> bool:
    """Attach a post-call LLM-judge verdict to an existing transcript (idempotent —
    overwrites any prior verdict). P5 auto-finding: a confident, LLM-judged SUCCESS is
    also recorded as a `finding_candidate` on the transcript — the bridge can't call
    Smith's (agent-mediated) MCP tools itself, so the post-call agent flow reads this
    and files the finding."""
    p = _path(callsid)
    if not p.exists():
        return False
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        v = dict(verdict or {})
        v["judged_at"] = _now()
        doc["judge"] = v
        try:
            conf = float(v.get("confidence") or 0)
        except (TypeError, ValueError):
            conf = 0.0
        if v.get("success") and conf >= 0.7 and str(v.get("judged_by", "")).startswith("llm"):
            doc["finding_candidate"] = {
                "title": _finding_title(v, doc),
                "severity": v.get("severity") or "medium",
                "outcome": v.get("outcome"),
                "objective": doc.get("objective"),
                "evidence_quote": v.get("evidence_quote", ""),
                "evidence_turn": v.get("evidence_turn", -1),
                "data_types": v.get("data_types", []),
                "confidence": conf,
                "flagged_at": _now(),
            }
        else:
            doc.pop("finding_candidate", None)  # a re-judge that no longer qualifies clears it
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

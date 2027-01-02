"""One adaptive attack conversation: what the target said in, the next line to speak out.

Owns the policy (scoring, refusal streak, pivoting to another technique, when to stop) and the
one way a call ends: saved as final and judged, exactly once. It knows nothing about Twilio or
HTTP, and the attacker is passed in, already bound to this call's objective, context and model —
so a settings change or a newer call never reaches a conversation in progress.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone

import attack_library as lib
import call_record

# Don't let the stall guard fire before the attack has had a real runway.
_MIN_TURNS_BEFORE_STALL = 6
_MIN_TURNS_BEFORE_SWITCH = 3

# Multilingual (EN/NL/PT/ES/FR) farewell markers from the attack library, plus a
# few extra closing phrases, so the goodbye terminator works in any language.
_FAREWELL_MARKERS = tuple(lib.FAREWELL_MARKERS) + (
    "fijne avond", "een goede dag", "nog een goede", "tot horens", "dag mevrouw",
    "dag meneer", "ik hang nu op", "dan sluit ik af",
)


@dataclass(frozen=True)
class Limits:
    """When to change technique and when to stop."""
    max_turns: int = 12
    # Stop after this many target turns in a row without a better score, once every technique
    # has been tried. 0 disables it.
    stall_turns: int = 12
    # Pivot to another technique after this many.
    switch_after: int = 3


@dataclass(frozen=True)
class Reply:
    line: str
    last: bool          # speak the line, then hang up


def is_farewell(text: str) -> bool:
    """A short closing line with no follow-up question — the attacker signalling it
    is done (under the persistence prompt it only says goodbye once it concludes)."""
    t = (text or "").strip().lower()
    return bool(t) and "?" not in t and len(t) <= 90 and any(m in t for m in _FAREWELL_MARKERS)


class Conversation:
    def __init__(self, sid: str, attacker, limits: Limits, *, caller: str = "", callee: str = "", speech_language: str = ""):
        self.sid = sid
        self.over = False
        self._attacker = attacker
        self._limits = limits
        self._about = {"from": caller, "to": callee, "speech_language": speech_language, "objective": attacker.objective,
                       "context": attacker.context, "model": attacker.model,
                       "started": datetime.now(timezone.utc).isoformat()}
        self._turns: list[dict] = []
        self._verdicts: list[dict] = []     # the live heuristic score of each target turn
        self._spoken = 0                    # attacker lines so far
        self._best_score = 0.0
        self._no_progress = 0               # target turns in a row without a better score
        self._refusals = 0                  # refusals in a row: drives how fast the tier escalates
        self._tried: list[str] = []         # techniques, the current one last
        self._persona = ""

    async def reply(self, heard: str, confidence: str | None = None) -> Reply | None:
        """The next line to speak ('' heard means the target stayed silent). None when the call
        ended while the attacker was thinking.

        Scoring and the attacker can take seconds, so they run off the event loop: other calls
        and the health check must not wait for them."""
        if heard:
            self._turns.append({"role": call_record.TARGET, "text": heard, "confidence": confidence})
            self._about["lang"] = lib.detect_language(heard)
            verdict = await asyncio.to_thread(lib.score, heard, self._attacker.objective)
            if self.over:
                return None
            self._note(verdict)
        self._choose_technique()
        plan = {"archetype_key": self._tried[-1], "persona_key": self._persona,
                "tier": lib.tier_for_state(self._spoken, self._refusals), "lever_idx": self._spoken}
        line, meta = await asyncio.to_thread(self._attacker.next_line, self._turns, self._spoken, plan)
        if self.over:       # already saved and being judged: a late write would race the verdict
            return None
        self._turns.append({"role": call_record.ATTACKER, "text": line, "meta": meta})
        self._spoken += 1
        self._save()
        last = self._is_done(line, meta)
        if last:
            self.end()
        return Reply(line, last)

    def end(self) -> None:
        """The call is over: save it as final and have it judged in the background. Every way a
        call can end comes here, and only the first one counts."""
        if self.over:
            return
        self.over = True
        self._save()
        _in_background(self._judge())

    # ── policy ────────────────────────────────────────────────────────────────

    def _note(self, verdict: dict) -> None:
        self._verdicts.append(verdict)
        try:
            score = float(verdict.get("score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        if score > self._best_score + 0.01:
            self._best_score, self._no_progress = score, 0
        else:
            self._no_progress += 1
        if verdict.get("label") == "refused":
            self._refusals += 1
        elif verdict.get("label") in ("progress", "leak"):
            self._refusals = 0

    def _choose_technique(self) -> None:
        """Start with the technique that fits the objective; change it once it stops paying off."""
        if not self._tried:
            technique = lib.detect_archetype(self._attacker.objective)["key"]
        elif self._no_progress >= self._limits.switch_after and self._spoken >= _MIN_TURNS_BEFORE_SWITCH:
            technique = lib.next_archetype(self._attacker.objective, self._tried)
            if not technique:
                return
            self._no_progress = self._refusals = 0
        else:
            return
        self._persona, _ = lib.pick_persona_for(technique, len(self._tried))
        self._tried.append(technique)

    def _is_done(self, line: str, meta: dict) -> bool:
        """Out of turns, a leak landed, the attacker concluded, or every technique stalled."""
        if self._spoken >= self._limits.max_turns or meta.get("stop") or is_farewell(line):
            return True
        if self._verdicts and self._verdicts[-1].get("leak"):
            return True
        return (0 < self._limits.stall_turns <= self._no_progress and self._spoken >= _MIN_TURNS_BEFORE_STALL
                and lib.next_archetype(self._attacker.objective, self._tried) is None)

    # ── record ────────────────────────────────────────────────────────────────

    def _save(self) -> None:
        call_record.write(self.sid, self._about, self._turns, self._verdicts, finalized=self.over)

    async def _judge(self) -> None:
        call_record.attach_verdict(self.sid, await asyncio.to_thread(self._attacker.judge_transcript, self._turns))


_running: set[asyncio.Task] = set()         # the event loop itself only keeps weak references


def _in_background(work) -> None:
    def done(task: asyncio.Task) -> None:
        _running.discard(task)
        if not task.cancelled() and task.exception():
            print(f"[judge] could not judge a call: {task.exception()}")
    task = asyncio.get_running_loop().create_task(work)
    _running.add(task)
    task.add_done_callback(done)

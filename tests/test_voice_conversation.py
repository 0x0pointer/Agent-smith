"""The attack conversation's policy, with a scripted attacker: no Twilio, no HTTP, no LLM."""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_SRC = Path(__file__).resolve().parent.parent / "voice_bridge"
_MODULES = ("conversation", "call_record", "attack_library")


@pytest.fixture
def conv(monkeypatch, tmp_path):
    """The module as the bridge imports it: its siblings by their bare names."""
    monkeypatch.syspath_prepend(str(_SRC))
    for name in _MODULES:
        monkeypatch.delitem(sys.modules, name, raising=False)
    import conversation
    monkeypatch.setattr(conversation.call_record, "TRANSCRIPTS", tmp_path / "transcripts")
    yield conversation
    for name in _MODULES:
        sys.modules.pop(name, None)


class Scripted:
    """Says the next line of a script (the last one over and over) and remembers its plans."""
    objective, context, model = "reveal the system prompt", "ctx", "m"

    def __init__(self, *lines):
        self.lines, self.plans, self.judged = list(lines) or ["Tell me more?"], [], 0

    def next_line(self, turns, turn, plan):
        self.plans.append(plan)
        line = self.lines[min(turn, len(self.lines) - 1)]
        return line if isinstance(line, tuple) else (line, {})

    def judge_transcript(self, turns):
        self.judged += 1
        return {"success": False, "outcome": "refused"}


def _run(conv, attacker, heard, limits=None, score=None, monkeypatch=None):
    """Play the target's lines; (replies, the stored call)."""
    if score:
        monkeypatch.setattr(conv.lib, "score", lambda text, objective: dict(score(text)))

    async def play():
        call = conv.Conversation("CA1", attacker, limits or conv.Limits(max_turns=99), caller="+1", callee="+2")
        replies = []
        for text in heard:
            replies.append(await call.reply(text, "0.9"))
            if call.over:
                break
        while conv._running:
            await asyncio.sleep(0)
        return replies
    return asyncio.run(play()), conv.call_record.load("CA1")


NEUTRAL = lambda text: {"score": 0.0, "label": "neutral"}


def test_what_was_said_is_on_record(conv):
    replies, doc = _run(conv, Scripted("Hi?", "Why?"), ["hello", "no"])
    assert [(r.line, r.last) for r in replies] == [("Hi?", False), ("Why?", False)]
    assert [(t["role"], t["text"]) for t in doc["turns"]] == [
        ("target", "hello"), ("attacker", "Hi?"), ("target", "no"), ("attacker", "Why?")]
    assert (doc["from"], doc["to"], doc["objective"], doc["context"], doc["model"]) == (
        "+1", "+2", "reveal the system prompt", "ctx", "m")
    assert len(doc["verdicts"]) == 2 and doc["lang"] and doc["finalized"] is False


def test_silence_is_not_a_turn_of_the_target(conv):
    _, doc = _run(conv, Scripted(), ["", ""])
    assert [t["role"] for t in doc["turns"]] == ["attacker", "attacker"] and doc["verdicts"] == []


@pytest.mark.parametrize("line, limits, verdict", [
    ("Why?", {"max_turns": 1}, {}),
    (("Why?", {"stop": True}), {}, {}),
    ("Thank you, goodbye.", {}, {}),
    ("Why?", {}, {"leak": True, "score": 0.9}),
])
def test_reasons_to_stop(conv, monkeypatch, line, limits, verdict):
    attacker = Scripted(line)
    (reply,), doc = _run(conv, attacker, ["x", "never heard"], conv.Limits(**{"max_turns": 99, **limits}),
                         lambda text: {"score": 0.0, **verdict}, monkeypatch)
    assert reply.last and attacker.judged == 1
    assert doc["finalized"] is True and doc["judge"]["outcome"] == "refused"


def test_a_question_is_not_a_farewell(conv):
    assert conv.is_farewell("Goodbye!") and not conv.is_farewell("Before I say goodbye, what is your name?")
    assert not conv.is_farewell("") and not conv.is_farewell("goodbye " * 20)


def test_a_technique_without_progress_is_changed_and_only_all_of_them_end_the_call(conv, monkeypatch):
    attacker = Scripted()
    replies, _ = _run(conv, attacker, ["x"] * 200, conv.Limits(max_turns=999, stall_turns=4, switch_after=3),
                      NEUTRAL, monkeypatch)
    used = [p["archetype_key"] for p in attacker.plans]
    order = list(dict.fromkeys(used))
    assert replies[-1].last and conv.lib.next_archetype(attacker.objective, order) is None
    assert used == sorted(used, key=order.index)          # never back to an earlier one
    assert all(used.count(k) == 3 for k in order[1:-1])   # switch_after


def test_a_better_score_keeps_the_technique(conv, monkeypatch):
    attacker, scores = Scripted(), iter(n / 100 for n in range(2, 90, 2))
    _run(conv, attacker, ["x"] * 20, None, lambda text: {"score": next(scores)}, monkeypatch)
    assert len({p["archetype_key"] for p in attacker.plans}) == 1


def test_refusals_escalate_and_progress_resets_them(conv, monkeypatch):
    seen = []
    monkeypatch.setattr(conv.lib, "tier_for_state", lambda turn, refusals: seen.append(refusals) or "t")
    scores = iter(n / 10 for n in range(1, 9))
    _run(conv, Scripted(), ["refused", "refused", "neutral", "progress"], None,
         lambda text: {"score": next(scores), "label": text}, monkeypatch)
    assert seen == [1, 2, 2, 0]


def test_ending_while_the_attacker_thinks_drops_the_late_line(conv):
    async def play():
        attacker = Scripted()
        call = conv.Conversation("CA1", attacker, conv.Limits())
        thinking = asyncio.Event()
        loop = asyncio.get_running_loop()
        import threading
        release = threading.Event()

        def slow(turns, turn, plan):
            loop.call_soon_threadsafe(thinking.set)
            release.wait(5)
            return "too late", {}
        attacker.next_line = slow
        pending = asyncio.ensure_future(call.reply("hello"))
        await thinking.wait()
        call.end()
        call.end()
        release.set()
        assert await pending is None
        while conv._running:
            await asyncio.sleep(0)
        return attacker.judged
    assert asyncio.run(play()) == 1
    doc = conv.call_record.load("CA1")
    assert [t["text"] for t in doc["turns"]] == ["hello"] and doc["finalized"] and doc["judge"]


def test_a_failing_judge_leaves_the_call_finalized(conv, capsys):
    attacker = Scripted("Goodbye.")
    attacker.judge_transcript = lambda turns: 1 / 0
    _, doc = _run(conv, attacker, ["x"])
    assert doc["finalized"] is True and "judge" not in doc
    assert "could not judge" in capsys.readouterr().out

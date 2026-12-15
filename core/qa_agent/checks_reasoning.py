"""
QA reasoning-discipline check — self-steering should leave a decision trail.

The smith-event stream captures ``action``/``result`` pairs for every tool call with
zero model cooperation, but the ``decision`` event (the *why* behind the next action —
goal / hypothesis / confidence) is only emitted when the agent itself calls
``report(action='decision', ...)``. The engine deliberately never fabricates one
post-hoc (``smith_events`` docstring §slice-1), so a run whose worker never files
decisions yields a reasoning-less trail — ``action`` → ``result`` with no ``caused_by``
decision linking them. That is exactly what local-model control-plane runs produced:
1000+ actions, 0 decisions.

This check is the **agent-facing affordance** that makes the self-steering directive in
the run prompt stick across a long run: an **advisory, non-blocking, low-urgency** nudge
when the decision rate is ~0 after a warm-up grace. It mirrors ``DISCOVERY_GAP`` — it
never blocks completion and never steers the methodology; it only reminds the agent to
record the reasoning it is already doing. Static per-condition messages so the daemon's
(code, message) de-duplication fires each one once rather than every cycle; it returns
None (clearing the alert) as soon as decisions are being filed at a healthy rate.
"""
from __future__ import annotations

import json
from pathlib import Path

# Warm-up grace: don't nag over the first handful of recon calls.
_MIN_ACTIONS = 12
# Below this decisions-per-action ratio (after a larger sample) the trail is reasoning-thin.
_LOW_RATE = 0.03
_LOW_RATE_MIN_ACTIONS = 60


def _events_dir() -> Path:
    """This run's smith-events dir, resolved from the SAME session-file handle the QA
    agent isolates (``core.qa_agent._SESSION_FILE``) rather than the import-frozen
    ``core.paths.SMITH_EVENTS_DIR`` — so the check reads the run the companion is watching
    (and stays empty/isolated under the test harness, which monkeypatches that handle)."""
    import core.qa_agent as _qa

    return Path(_qa._SESSION_FILE).parent / "logs" / "smith-events"


def _event_type(line: str) -> str | None:
    line = line.strip()
    if not line:
        return None
    try:
        return json.loads(line).get("event_type")
    except Exception:
        return None


def _count_stream(stream: Path) -> tuple[int, int]:
    """(decisions, actions) in one JSONL stream. Fail-soft → (0, 0)."""
    decisions = actions = 0
    try:
        with stream.open(encoding="utf-8") as f:
            for line in f:
                et = _event_type(line)
                if et == "decision":
                    decisions += 1
                elif et == "action":
                    actions += 1
    except OSError:
        pass
    return (decisions, actions)


def _event_counts() -> tuple[int, int]:
    """(decisions, actions) across this run's smith-event stream(s). Fail-soft → (0, 0)."""
    try:
        streams = sorted(_events_dir().glob("*.jsonl"))
    except Exception:
        return (0, 0)
    decisions = actions = 0
    for stream in streams:
        d, a = _count_stream(stream)
        decisions += d
        actions += a
    return (decisions, actions)


def _check_decision_logging(session_data: dict) -> dict | None:
    """Nudge (no steer, no block) when the agent is acting without recording decisions."""
    if (session_data or {}).get("status") != "running":
        return None
    decisions, actions = _event_counts()
    if actions < _MIN_ACTIONS:
        return None

    if decisions == 0:
        return {
            "code": "DECISION_LOGGING_GAP", "urgency": "low", "blocking": False,
            "message": (
                f"Advisory: {actions} tool calls recorded, 0 decisions. Your self-steering is not "
                "being captured. BEFORE your next non-trivial tool call, record the 'why' with "
                "report(action='decision', data={goal, hypothesis, chosen_tool, expected_signals, "
                "confidence, stop_condition}) — it is non-blocking, links the calls that follow to "
                "your reasoning (decision -> action -> result), and does not affect completion. "
                "Supply only the fields you actually reasoned about."
            ),
        }

    if actions >= _LOW_RATE_MIN_ACTIONS and (decisions / actions) < _LOW_RATE:
        return {
            "code": "DECISION_LOGGING_GAP", "urgency": "low", "blocking": False,
            "message": (
                f"Advisory: decision trail is thin ({decisions} decisions over {actions} tool "
                "calls). Keep filing report(action='decision', ...) before each non-trivial call "
                "so the reasoning behind your testing is captured — non-blocking, never a gate."
            ),
        }
    return None

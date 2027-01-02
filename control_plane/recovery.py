"""What to do about a control-plane run that stopped moving: the decision, and nothing else.

``decide`` takes what was observed about a run, the run's recovery state and the time, and returns
an action plus the state to keep. It reads no files, no clock and no database, and starts or stops
nothing: ``control_plane.supervisor`` observes and acts.

A run is in one of these states:

  WORKING  — worker alive and progressing, OR blocked inside one long tool
             (the 40-min thorough spider). Leave it alone. The progress signal
             is the per-run heartbeat (core.run_heartbeat), so a slow-but-working
             run is never mistaken for a wedge. One that works without producing
             output is steered deeper, or paused once nothing is left to test.
  DEAD     — worker process gone, scan not finished, work left to do. Resume it.
  WEDGED   — worker alive but making no progress and not inside a tool (or stuck
             inside one tool past the max-tool ceiling). Kill it, then resume.
  REFUSED  — worker exited on a policy refusal (the model declined the target).
             Re-prompt ONCE with firmer authorization framing; if it refuses
             again, pause for the operator — respawning just refuses again.
  CYBER_BLOCKED — the HOSTED model's content filter (Anthropic "Cyber safeguards")
             refused the request. Unlike REFUSED this is the API declining, not the
             model being cautious, so a firmer re-prompt can't clear it — only an
             operator model change can. Pause the run ONCE (resumable) and surface it,
             instead of respawning into the same block forever.

Recovery is progress-aware and capped (consecutive FUTILE recoveries only, reset
on real progress) so a healthy long scan isn't suppressed while a genuinely dead
end doesn't thrash. An operator's Resume grants a fresh budget (``fresh_budget``).
"""
from __future__ import annotations

import os
from dataclasses import dataclass

WORKING = "working"
DEAD = "dead"
WEDGED = "wedged"
REFUSED = "refused"
CYBER_BLOCKED = "cyber_blocked"
STALLED = "stalled"

# Actions.
LEAVE = "leave"                         # nothing to do
RESUME = "resume"                       # start the agent again (stop it first when it is wedged)
WAIT = "min_gap"                        # recovered too recently
GIVE_UP = "capped"                      # the recovery budget is spent: stop the run
REFUSAL_BLOCKED = "refusal_blocked"     # refused again after the re-prompt: leave it to the operator
PAUSE_BLOCKED = "pause_blocked"         # the hosted content filter: stop the run, resumable
STEER = "steer"                         # working without output: push it deeper
KEEP_ALIVE = "keep_alive"               # steering is spent but work remains: a notice, never a pause
PAUSE_STALLED = "pause_stalled"         # working without output and nothing left to test
STOP_UNANSWERED = "stop_unanswered"     # our stall prompt was never answered

SNAPSHOT = "supervisor"                 # snapshot kind of a run's recovery state
CAP_ACTION = "supervisor_recovery_cap"


def _int_env(name: str, default: int) -> int:
    try:
        return int(str(os.environ.get(name, "")).strip() or default)
    except ValueError:
        return default


# A tool in-flight longer than this is the tool ITSELF stuck, not a slow crawl. Set
# above the thorough spider's ceiling (katana + playwright + ZAP, 40-min per-subtool).
_MAX_TOOL_SECONDS = _int_env("SMITH_SUPERVISOR_MAX_TOOL_SECONDS", 3000)       # 50 min
# An ALIVE worker making no progress and NOT inside a tool for this long is wedged.
_WEDGE_SECONDS = _int_env("SMITH_SUPERVISOR_WEDGE_SECONDS", 3000)             # 50 min
# Minimum seconds between two recoveries of the SAME run (anti-thrash).
_MIN_GAP_SECONDS = _int_env("SMITH_SUPERVISOR_MIN_GAP_SECONDS", 90)
# Consecutive FUTILE recoveries (no progress in between) before pausing for the operator.
_MAX_PER_RUN = _int_env("SMITH_SUPERVISOR_MAX_RESTARTS", 12)
# Total recoveries of the SAME run over its WHOLE life before pausing for operator
# review, even when marginal output progress keeps resetting the consecutive-futile
# counter. Generous on purpose: a legitimate long or multi-day scan (paused and resumed
# across sessions) accumulates many recoveries without being stuck. The consecutive cap
# above (_MAX_PER_RUN, reset on progress) is the real anti-thrash guard; this is only a
# coarse backstop. An operator Resume also resets both counters (orchestrator.resume_run).
_MAX_TOTAL_RESTARTS = _int_env("SMITH_SUPERVISOR_MAX_TOTAL_RESTARTS", 50)
# How many times the TOTAL cap may be EXTENDED for a run that is still productive and
# has coverage left to drain. A weak local model can need many respawns to work through
# a large matrix (1865 cells on the live run), and hard-stopping it at the total ceiling
# with 80% still pending throws the partial matrix away. Each extension grants another
# _MAX_TOTAL_RESTARTS block, but ONLY while the run keeps making real output progress
# (restarts low — the consecutive-futile counter resets on new findings/closed cells)
# and pending cells remain; a wedged or fully-drained run still caps. Bounded, so nothing
# is ever truly unlimited: effective ceiling = (extensions+1) * _MAX_TOTAL_RESTARTS.
_MAX_TOTAL_EXTENSIONS = _int_env("SMITH_SUPERVISOR_MAX_TOTAL_EXTENSIONS", 3)
# A run is "still productive" for the extension decision when its CONSECUTIVE-futile
# count sits below this — real output progress (a closed cell / new finding) resets
# `restarts` to 0, so a low value means it advanced in the recent cycle(s).
_PRODUCTIVE_RESTARTS = _int_env("SMITH_SUPERVISOR_PRODUCTIVE_RESTARTS", max(1, _MAX_PER_RUN // 2))
# How many times to re-prompt a REFUSED run with firmer framing before giving up on it.
_MAX_REFUSAL_REPROMPTS = _int_env("SMITH_SUPERVISOR_MAX_REFUSAL_REPROMPTS", 1)
# A run only counts as REFUSED when it exited having done almost nothing (it declined
# up front). A run that did real work then exited is DEAD (resume it fully), not a
# refusal — so a refusal marker in a summary tail never caps a productive run early.
_REFUSAL_MAX_SEQ = _int_env("SMITH_SUPERVISOR_REFUSAL_MAX_SEQ", 6)
# An ALIVE, churning run that produces NO new findings and closes NO new coverage
# cells for this long is stalled — looping unproductively (e.g. a weak model that
# re-files duplicate chains + hammers session(complete)). The QA companion's
# stuck/premature HIR is the interactive first line; THIS is the coarse backstop
# that pauses the run when that HIR went unanswered, so a wedged run can't burn
# hours of compute unattended. Deliberately generous to avoid pausing a run doing
# slow legitimate deep work. mtime is NOT the signal — a no-op update_finding
# rewrite bumps findings.json's mtime; only the CONTENT (finding count + addressed
# cells) counts as real progress.
_STALL_SECONDS = _int_env("SMITH_SUPERVISOR_STALL_SECONDS", 2700)             # 45 min
# A stall now PAUSES the run on a GO-DEEPER/SKIP/COMPLETE/ABORT operator prompt instead of
# a silent hard stop (the operator decides). This is the backstop behind THAT: a stall HIR
# left UNANSWERED for this long is hard-stopped, so an unattended run can't sit paused forever.
_STALL_HIR_GRACE = _int_env("SMITH_SUPERVISOR_STALL_HIR_GRACE", 3600)         # 60 min
# Capability-honest escalation: when output is frozen but coverage cells are STILL PENDING,
# the answer is obviously "keep going", not an operator decision — so the supervisor first
# STEERS the alive worker back to the open cells (a run-scoped GO_DEEPER directive its MCP
# server injects on the next tool call) and rebases the stall timer, rather than pausing with
# a complete/skip/abort HIR. Only after this many consecutive steers fail to move output — or
# when NO cell is left to test (coverage genuinely exhausted) — does the HIR fire. This removes
# the "why ask me, there are still open cells?" pause the operator kept answering GO_DEEPER to.
_STALL_MAX_STEERS = _int_env("SMITH_SUPERVISOR_STALL_MAX_STEERS", 3)
# When the GO_DEEPER steer budget is spent but coverage still has real pending work, the
# honest state is "the worker (often a weak local model) is LOOPING unproductively", NOT
# "the operator must make a complete/skip/abort decision". The operator keeps answering
# GO_DEEPER to exactly that question — so while cells remain, do NOT pause them. Keep the
# run alive, re-arm the steer budget so the worker keeps getting nudged, and tell the
# operator ONCE per cooldown (a NON-blocking, low-urgency notice) that the run is looping
# with N cells pending, so they can switch the model or Complete at their leisure. The
# blocking HIR is reserved for genuine coverage EXHAUSTION: pending <= this floor (default
# 0 → pause only when there is truly nothing left to test).
_STALL_PENDING_FLOOR = _int_env("SMITH_SUPERVISOR_STALL_PENDING_FLOOR", 0)
# Don't re-notify the operator about a looping-but-alive run more often than this.
_STALL_LOOP_NOTICE_COOLDOWN = _int_env("SMITH_SUPERVISOR_STALL_LOOP_NOTICE_COOLDOWN", 3600)  # 60 min


@dataclass(frozen=True)
class Signals:
    """What was observed about a run."""
    alive: bool                             # the worker process
    tool_age: float | None = None           # seconds the tool in flight has been running
    tool_calls: int = 0                     # heartbeat sequence: bumped on every tool start and end
    log_mtime: int = 0                      # moves while the client thinks between tools
    log_refusal: bool = False               # the worker log ends on the model declining
    log_cyber_block: bool = False           # ... on the hosted content filter
    output: tuple[int, int] | None = None   # (findings, closed cells); None when unreadable
    phase: str = ""
    pending: int = 0                        # open coverage cells
    queue_will_resume: bool = False         # a Source item is queued: work_queue starts the agent


@dataclass
class Decision:
    action: str
    label: str
    state: dict
    frozen_for: float = 0.0                 # stalls: seconds without output
    cap: tuple[str, int, int] = ("", 0, 0)  # GIVE_UP: (kind, count, ceiling)
    notify: bool = False                    # KEEP_ALIVE: the notice is due


def count(state: dict, key: str) -> int:
    """Best-effort integer counter from persisted state."""
    try:
        return int(state.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def decide(state: dict, s: Signals, now: float) -> Decision:
    """What to do about a run that is open and not waiting for the operator."""
    state = dict(state)
    # A content-filter block is checked first and bypasses every counter: re-prompting can't clear
    # it, and the banner's own log writes look like progress. A run that did real work and then
    # exited is DEAD, not blocked; a worker in the middle of a tool was not blocked.
    did_nothing = s.tool_calls < _REFUSAL_MAX_SEQ
    if did_nothing and s.log_cyber_block and (not s.alive or s.tool_age is None):
        state.update(last_action=CYBER_BLOCKED, cyber_blocked=True, last_restart_ts=now)
        return Decision(PAUSE_BLOCKED, CYBER_BLOCKED, state)

    progressed = _note_progress(state, s, now)
    label = _classify(s, progressed, now - float(state.get("last_progress_ts") or now), did_nothing)
    if label == WORKING:
        return _check_output(state, s, now)
    if label == DEAD and s.queue_will_resume:
        return Decision(LEAVE, label, state)
    return _recover(state, s, label, now)


def _classify(s: Signals, progressed: bool, stale_for: float, did_nothing: bool) -> str:
    if not s.alive:
        return REFUSED if did_nothing and s.log_refusal else DEAD
    if s.tool_age is not None:
        return WEDGED if s.tool_age > _MAX_TOOL_SECONDS else WORKING    # a long tool is legitimate
    return WEDGED if not progressed and stale_for > _WEDGE_SECONDS else WORKING


def _note_progress(state: dict, s: Signals, now: float) -> bool:
    """Record the latest signs of life. True when the run moved since the last look.

    The consecutive-futile counters reset ONLY on real output — new findings, newly-closed
    cells, or a genuine A→B→C phase advance — NOT on heartbeat/log churn. A fast-failing respawn
    loop (a weak model that exits in seconds each time) bumps those on every cycle; keyed on them
    the cap never filled and the run was respawned forever producing nothing.
    """
    moving = [s.tool_calls, s.log_mtime]
    first = "last_progress" not in state
    progressed = not first and moving != list(state.get("last_progress") or [])
    if progressed or first:
        state.update(last_progress=moving, last_progress_ts=now)
    if s.output is not None:
        output = [*s.output, s.phase]
        if "cap_out_sig" in state and output != list(state.get("cap_out_sig") or []):
            state.update(restarts=0, refusal_reprompts=0)
        state["cap_out_sig"] = output
    return progressed


def _check_output(state: dict, s: Signals, now: float) -> Decision:
    """A run can look busy (heartbeat and log advancing) while looping on duplicate chains. Only
    new findings and closed cells count here. A tool in flight is not a stall, and a run at (0, 0)
    is a recon problem that other checks own."""
    leave = Decision(LEAVE, WORKING, state)
    if s.output is None:
        return leave
    output = list(s.output)
    first = "last_output_sig" not in state
    if first or output != list(state.get("last_output_sig") or []):
        state.update(last_output_sig=output, last_output_ts=now)
        if not first:
            state.pop("stall_steers", None)     # output moved → the steer worked; fresh budget
        return leave
    frozen_for = now - float(state.get("last_output_ts") or now)
    if s.tool_age is not None or output == [0, 0] or frozen_for < _STALL_SECONDS:
        return leave
    if s.pending <= _STALL_PENDING_FLOOR:
        # Nothing left to test: the operator's call. The output tracker goes, so that a resume
        # gets a fresh window instead of being paused again off the stale timestamp.
        for key in ("last_output_sig", "last_output_ts", "stall_steers", "stall_hir_ts"):
            state.pop(key, None)
        state.update(stalled=True, last_restart_ts=now, last_action=STALLED)
        return Decision(PAUSE_STALLED, STALLED, state, frozen_for=frozen_for)
    if count(state, "stall_steers") < _STALL_MAX_STEERS:
        state.update(stall_steers=count(state, "stall_steers") + 1, last_output_ts=now)
        return Decision(STEER, WORKING, state, frozen_for=frozen_for)
    return keep_alive(state, now)


def keep_alive(state: dict, now: float) -> Decision:
    """Steering is spent (or failed) while cells are still open: keep going with a fresh steer
    budget and tell the operator at most once per cooldown."""
    notify = now - float(state.get("last_loop_notice_ts") or 0.0) >= _STALL_LOOP_NOTICE_COOLDOWN
    state = {**state, "stall_steers": 0, "last_output_ts": now,
             **({"last_loop_notice_ts": now} if notify else {})}
    return Decision(KEEP_ALIVE, WORKING, state, notify=notify)


def _recover(state: dict, s: Signals, label: str, now: float) -> Decision:
    restarts, total = count(state, "restarts"), count(state, "total_restarts")
    if restarts >= _MAX_PER_RUN:
        # That many recoveries in a row with no output between them is a genuine wedge: a hard
        # cap regardless of pending cells (extending would only thrash).
        return _give_up(state, label, now, ("consecutive", restarts, _MAX_PER_RUN))
    if total >= _MAX_TOTAL_RESTARTS:
        extensions = count(state, "total_extensions")
        if not (restarts < _PRODUCTIVE_RESTARTS and extensions < _MAX_TOTAL_EXTENSIONS and s.pending > 0):
            return _give_up(state, label, now, ("total", total, _MAX_TOTAL_RESTARTS))
        state.update(total_restarts=0, total_extensions=extensions + 1)
    if now - float(state.get("last_restart_ts") or 0) < _MIN_GAP_SECONDS:
        return Decision(WAIT, label, state)
    if label == REFUSED:
        if count(state, "refusal_reprompts") >= _MAX_REFUSAL_REPROMPTS:
            return Decision(REFUSAL_BLOCKED, label, state)
        state["refusal_reprompts"] = count(state, "refusal_reprompts") + 1
    return Decision(RESUME, label, state)


def _give_up(state: dict, label: str, now: float, cap: tuple[str, int, int]) -> Decision:
    state.update(last_action=CAP_ACTION, last_recovery_cap_ts=now,
                 restarts=count(state, "restarts"), total_restarts=count(state, "total_restarts"))
    return Decision(GIVE_UP, label, state, cap=cap)


def resumed(state: dict, label: str, now: float) -> dict:
    """The state after a recovery that really started an agent."""
    return {**state, "restarts": count(state, "restarts") + 1,
            "total_restarts": count(state, "total_restarts") + 1,
            "last_restart_ts": now, "last_action": label}


def decide_unanswered(state: dict, our_prompt_is_open: bool, now: float) -> Decision:
    """The backstop behind our own stall prompt, for a run that waits for the operator: stop it
    once the prompt went unanswered past the grace period. Other prompts are left alone."""
    state = dict(state)
    asked = float(state.get("stall_hir_ts") or 0)
    if not asked or now - asked < _STALL_HIR_GRACE:
        return Decision(LEAVE, STALLED, state)
    del state["stall_hir_ts"]
    if not our_prompt_is_open:
        return Decision(LEAVE, STALLED, state)
    state.update(last_action=STALLED, last_restart_ts=now)
    return Decision(STOP_UNANSWERED, STALLED, state, frozen_for=now - asked)


def fresh_budget(state: dict) -> dict:
    """The state after an operator's Resume: a clean slate.

    The ceilings persist across a run's whole life, so without this a run that exhausted its
    budget would be stopped again on the next tick after the operator resumed it. The min-gap
    marker goes too, so the resume isn't throttled; the progress keys stay, so stall detection
    keeps its baseline."""
    spent = {"restarts", "total_restarts", "total_extensions", "refusal_reprompts",
             "last_action", "last_recovery_cap_ts", "last_restart_ts", "cap_out_sig"}
    return {k: v for k, v in state.items() if k not in spent}

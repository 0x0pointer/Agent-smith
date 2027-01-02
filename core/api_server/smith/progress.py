"""
No-progress backoff: fingerprint scan progress across respawns and escalate to
a human once a run of respawns accomplishes nothing.

The mutable counters ``_watchdog_last_progress`` / ``_watchdog_no_progress_count``
live on the package facade (__init__) so tests and the parent re-export see the
same object; the functions here read AND write them through ``_smith.<name>``
(attribute assignment, not ``global``) — identical to the old module-global
mutation because the attributes live on the package.
"""
from __future__ import annotations

import core.api_server as _api
import core.api_server.smith as _smith
from core.coverage.health import is_addressed, is_open

from ._common import _log, _WATCHDOG_MAX_NO_PROGRESS


def _scan_progress_snapshot() -> tuple:
    """(findings, addressed cells, chains) — the watchdog's fingerprint for 'did the
    last respawn accomplish anything SUBSTANTIVE?'.

    Deliberately does NOT include quick_log mtime: a respawned agent that merely
    thrashes (recovery -> list -> exit) still bumps the log, so including mtime made
    the fingerprint change on pure activity and reset the no-progress counter every
    time — the breaker then never fired and the watchdog respawned indefinitely.

    Includes CHAINS because Phase C (synthesis) advances by PROVING chains, not by
    filing new findings or closing cells — without this, every productive synthesis
    respawn looked like 'no progress', tripping the no-progress breaker / per-scan cap
    and stalling the scan in Phase C. Real progress = a new finding, a newly-closed
    cell, OR a newly-proven chain."""
    import json
    findings = addressed = chains = 0
    try:
        f = json.loads(_api._FINDINGS_FILE.read_text())
        findings = len(f.get("findings", []))
        chains = len(f.get("chains", []))
    except Exception:
        pass
    try:
        cov = json.loads(_api._COVERAGE_FILE.read_text())
        addressed = sum(1 for c in cov.get("matrix", [])
                        if is_addressed(c))
    except Exception:
        pass
    return (findings, addressed, chains)


def _watchdog_should_escalate_no_progress() -> bool:
    """Track consecutive futile respawns; True once the cap is hit. A respawn
    that advances findings/cells/heartbeat resets the counter."""
    cur = _smith._scan_progress_snapshot()
    if _smith._watchdog_last_progress is not None and cur == _smith._watchdog_last_progress:
        _smith._watchdog_no_progress_count += 1
    else:
        _smith._watchdog_no_progress_count = 0
    _smith._watchdog_last_progress = cur
    return _smith._watchdog_no_progress_count >= _WATCHDOG_MAX_NO_PROGRESS


def _pending_cell_count() -> int:
    """Number of coverage cells still OPEN to autonomous testing (pending / in_progress).

    >0 means a no-progress respawn run is self-resolvable work, not a dead end that
    needs the operator. Fail-soft: any read error returns 0, which falls back to the
    blocking HIR (the safe / old behaviour) rather than silently looping forever.
    Mirrors _scan_has_pending_cells()'s status set so the two agree on 'work remains'.
    """
    import json
    try:
        cov = json.loads(_api._COVERAGE_FILE.read_text())
    except Exception:
        return 0
    return sum(1 for c in cov.get("matrix", [])
               if is_open(c))


def _classify_spawn_failure(reason: str) -> tuple[str, str] | None:
    """If ``reason`` (a failed respawn's own exit line) indicates a billing / usage /
    auth / disk block rather than a stuck agent, return (kind, operator-facing remedy)."""
    r = (reason or "").lower()
    # Disk FIRST — a "disk quota exceeded" line would otherwise match the broad
    # "quota" usage pattern below and be mislabelled a subscription-usage block.
    if any(p in r for p in ("no space left", "enospc", "disk full", "disk quota",
                            "out of disk", "write error")):
        return ("disk", "The machine is out of disk space, so the agent can't persist "
                "findings/coverage (writes fail or truncate, which looks like 'no progress'). "
                "Free space on the volume holding the run workspace, then resume.")
    if any(p in r for p in ("out of extra usage", "usage limit", "usage_limit",
                            "rate limit", "rate_limit", "429", "quota")):
        return ("usage", "Your Claude subscription hit its usage limit. Wait for the "
                "reset shown in the message, then resume (CONTINUE). The interactive "
                "session shares the same pool, so it may be limited until then too.")
    if any(p in r for p in ("credit balance", "billing", "insufficient", "payment")):
        return ("credit", "The API account is out of credit. Top it up, OR use your "
                "subscription instead (unset ANTHROPIC_API_KEY for the server / leave "
                "SMITH_SPAWN_USE_API_KEY unset), then resume.")
    if any(p in r for p in ("unauthorized", "not logged in", "please run /login",
                            "authentication", "invalid api key", "no api key")):
        return ("auth", "The agent client isn't authenticated. Log it in (or fix the "
                "API key), then resume.")
    return None


def _autoresolve_go_deeper(n: int, pending: int) -> None:
    """Non-blocking GO-DEEPER steer: the no-progress respawn run isn't a dead end, so keep
    going autonomously instead of pausing the operator with a question whose answer is
    obviously 'keep going'. DEPTH-PRIMACY (2026-12-21): push WEAPONIZATION, not cell-closing
    — the old message told the respawn to 'close the pending cells', the escape hatch a
    stalling model games instead of turning a confirmed primitive into RCE. If a confirmed
    foothold is unweaponized, hand back its concrete recipe; else push depth on the best
    finding. Coverage is the last resort, never the headline. Fail-soft."""
    try:
        import json
        from core.weaponization import next_recipe
        data = json.loads(_api._FINDINGS_FILE.read_text())
        if isinstance(data, list):
            data = {"findings": data}
        recipe = next_recipe(data)
    except Exception:
        recipe = None
    if recipe:
        message = (
            f"[AUTONOMOUS] The last {n} respawns filed no new finding — but you have a CONFIRMED "
            "foothold you never weaponized. That is your next move, NOT closing coverage cells:\n\n"
            + recipe + "\n\nCall session(action='recovery') to re-orient, then execute it. If you "
            "truly cannot weaponize it, record the attempt as a dismissed escalation_lead (with "
            "the artifact) and move to the next confirmed finding."
        )
    else:
        message = (
            f"[AUTONOMOUS] The last {n} respawns filed no new finding. Do NOT fall back to closing "
            "coverage cells for 'progress' — go DEEPER: call session(action='recovery'), take the "
            "highest-value confirmed finding and push it to its terminal impact (RCE / data "
            "exfiltration / account takeover), then chain into /post-exploit. Only once every "
            f"confirmed finding is driven to its terminal should you test the {pending} pending "
            "cell(s) with real probes. If something is blocked on operator-only input "
            "(credentials / scope), record session(action='wishlist_add') and call "
            "session(action='intervene') — otherwise keep testing."
        )
    try:
        from core.steering import steering_queue, RESUME_TESTING
        steering_queue.add_directive(
            code=RESUME_TESTING, message=message,
            priority="high", skill=None, trigger="NO_PROGRESS_GO_DEEPER",
        )
    except Exception:
        pass
    # One low-urgency heads-up with a FIXED body so the notifier's (code, body) dedup
    # collapses a burst into a single alert — the operator learns the watchdog is
    # auto-continuing without being pinged on every cycle.
    try:
        from core import notifiers as _nfr
        _nfr.notify(
            title="Smith auto-continuing (coverage still open)",
            body=("Respawns made no new findings/cells, but testable cells remain — the watchdog "
                  "is steering the scan to keep going instead of pausing for you."),
            urgency="low", code="WATCHDOG_NO_PROGRESS_AUTO",
        )
    except Exception:
        pass


def _escalate_no_progress_hir() -> None:
    """Escalate a futile respawn run — but only pause the operator for a genuine
    DECISION. Capability-honest: when the worker launches fine AND testable coverage
    still remains, 'closed no cells' is self-resolvable work, so steer GO_DEEPER and
    let the autonomous respawn loop continue (still bounded by the per-hour / per-scan
    caps). Pause for a complete/guide/abort decision only when the respawn can't launch
    (an infra block — usage/credit/auth/disk) OR there is nothing left to test."""
    n = _smith._watchdog_no_progress_count
    reason = (getattr(_smith, "_last_spawn_failure", "") or "").strip()
    blocked = _classify_spawn_failure(reason)
    pending = _smith._pending_cell_count()
    if not blocked and pending > 0:
        # The worker CAN launch and there is untested coverage — this is not an
        # operator decision. Keep going autonomously; reset the counter so the loop
        # resumes (a true runaway is still caught by the per-scan cap upstream).
        _autoresolve_go_deeper(n, pending)
        _smith._watchdog_no_progress_count = 0
        _smith._watchdog_last_progress = None
        return
    if blocked:
        # A respawn couldn't LAUNCH (billing/usage/auth) — NOT a coverage/logic dead
        # end. Report the real cause + the actual remedy so the operator doesn't chase
        # a phantom "agent keeps exiting without testing".
        _kind, remedy = blocked
        situation = (
            f"The scan is paused because the agent client could not launch: "
            f"“{reason[:200]}”. This is NOT a testing dead-end — {remedy}"
        )
        tried = [f"{n} respawns failed to launch — {reason[:120]}"]
        options = [
            "RESUME: once the limit resets / credit is added / auth is fixed, resume the scan",
            "ACCEPT_PARTIAL: finish now with the current findings + documented gaps",
            "EXTEND: provide working credentials/credit or switch auth, then resume",
            "ABORT: stop the scan",
        ]
    else:
        # Reached only when the worker CAN launch yet nothing is left to steer toward —
        # no pending/in_progress cells remain (coverage exhausted), so the complete /
        # guide / abort decision is genuinely the operator's, not a premature question.
        situation = (
            f"The scan respawned {n}× with no new findings or chains, and no coverage cells "
            "are left to test (all addressed or unconfirmed) — it looks finished rather than "
            "stuck mid-test. Decide how to close it out."
        )
        tried = [f"{n} consecutive respawns with no progress and no pending cells to test"]
        from core.session.completion import last_blocked_by
        blocked_by = last_blocked_by(_api._read_json(_api._SESSION_FILE))
        if blocked_by:
            tried.append(f"the last attempt to finish was blocked by: {'; '.join(blocked_by[:5])}")
        options = [
            "COMPLETE: accept the current findings + documented coverage gaps and finish",
            "GUIDE: point to untested surface (endpoints/findings to focus on) and resume",
            "EXTEND: raise limits / provide credentials, then resume",
            "ABORT: stop the scan",
        ]
    try:
        from core import session as scan_session
        from core.session.completion import hir_options
        # C3b: stored == displayed em-dash options — the dashboard derives the choice from the
        # text before the em-dash, so a colon option's ACCEPT_PARTIAL / COMPLETE never ended it.
        scan_session.trigger_intervention(
            code="HIR_NO_PROGRESS", situation=situation, tried=tried,
            options=list(hir_options(options)),
        )
    except Exception:
        _log.exception("no-progress HIR escalation failed")
    try:
        from core import notifiers as _nfr
        _nfr.notify(
            title="Smith stuck — respawns making no progress",
            body=("The watchdog paused the scan after repeated respawns produced no new findings or "
                  "coverage. Decide on the dashboard: complete, guide, extend, or abort."),
            urgency="high", code="WATCHDOG_NO_PROGRESS",
        )
    except Exception:
        pass
    _smith._watchdog_no_progress_count = 0
    _smith._watchdog_last_progress = None

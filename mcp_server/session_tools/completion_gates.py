"""Completion-blocker leaf gates + the _collect_completion_blockers orchestrator."""
import json
import os

from core import paths as _paths
from core import session as scan_session

import mcp_server.session_tools as _st
from core.session import completion_gates as _rows
from core.session.completion import QaAlert as _QaAlert

# S2 (completion verdict): every leaf below is a STRING SHIM over the typed rows in
# core.session.completion_gates — ``[b.legacy_text for b in row(...)]`` — so the facade names,
# their signatures and every test patch point stay identical while the typed Blockers become the
# real interface.

# Runtime QA state (SMITH_WORKDIR-aware via core.paths) — a control-plane worker must read
# ITS run's qa_state.json, not the repo-root one of the local scan. The filename still comes
# from _st._QA_STATE_FILENAME so tests patching that name keep working.
_QA_STATE_FILE = _paths.QA_STATE_FILE


def _qa_state_path() -> str:
    return os.path.join(os.path.dirname(str(_QA_STATE_FILE)), _st._QA_STATE_FILENAME)


def _read_qa_alerts(qa_path: str) -> tuple:
    """The open blocking, high-urgency QA alerts in ``qa_path`` as typed ``QaAlert``s (read-only,
    fail-soft: a missing / unreadable file is no alerts). ``fresh`` reflects the file's
    ``updated_at`` (mtime fallback) against ``completion.QA_FRESH_S`` — consulted only under the
    C5 ``qa_fresh`` flag."""
    try:
        if not os.path.exists(qa_path):
            return ()
        with open(qa_path) as _fh:
            qa = json.loads(_fh.read())
        fresh = _qa_fresh(qa, qa_path)
        out = []
        for a in qa.get("alerts", []):
            if isinstance(a, dict) and a.get("blocking") and a.get("urgency") == "high":
                refs = a.get("refs") if isinstance(a.get("refs"), (list, tuple)) else ()
                out.append(_QaAlert(code=f"{a.get('code', '?')}", message=f"{a.get('message', '')}",
                                    refs=tuple(str(r) for r in refs), fresh=fresh))
        return tuple(out)
    except Exception:
        return ()


def _qa_fresh(qa: dict, qa_path: str) -> bool:
    import time
    from datetime import datetime
    from core.session.completion import QA_FRESH_S
    try:
        ts = datetime.fromisoformat(str(qa.get("updated_at"))).timestamp()
    except Exception:
        try:
            ts = os.path.getmtime(qa_path)
        except Exception:
            return False
    return (time.time() - ts) <= QA_FRESH_S


def _qa_blockers() -> list[str]:
    """Return completion blockers from open high-urgency, blocking QA alerts."""
    return [b.legacy_text for b in _rows.qa_rows(_read_qa_alerts(_qa_state_path()))]


def _gate_blockers(r=None) -> list[str]:
    """Return completion blockers for unsatisfied gates. The missing skills come from the
    readiness ``skill_owed`` obligations (F4 — the SAME per-skill bar Phase A's exit uses,
    ``gates.skill_worked_in``), grouped per non-deferred gate in session order. ``r`` is the
    ``Readiness`` complete() assessed after its reconcile + advance (assessed live when omitted)."""
    if r is None:
        from core.session import readiness as _readiness
        r = _readiness.assess()
    sess = scan_session.get() or {}
    return [b.legacy_text for b in _rows.skill_gate_rows(sess.get("gates", []), r)]


def _escalation_lead_blockers(data: dict) -> list[str]:
    """Return completion blockers for pending escalation leads. Leads are normalised through
    phases.lead_dicts (a free-text STRING lead is judged like the phase gate judges it); a
    dismissed false positive owes no follow-up; titles + leads are fenced (AR-B9)."""
    return [b.legacy_text for b in _rows.lead_rows(data)]


def _finding_quality_blockers(high_findings: list[dict]) -> str | None:
    """Return a blocker string if any high/critical finding lacks evidence or reproduction."""
    return _rows._first(_rows.quality_rows(high_findings))


def _phase_completion_blocker(r=None) -> str | None:
    """Return a completion blocker while the scan is not yet in SYNTHESIS (Phase C), None once in
    C. Ensures the deep pass (A) → coverage (B) → synthesis (C) all run before completion,
    instead of finishing early in Phase A.

    A pure read: the phase is NOT advanced here — complete() advances once (``readiness.advance``)
    before the blockers are collected and threads the resulting ``Readiness`` in as ``r``; when
    called without one, the live readiness is assessed."""
    from core import session as _sess
    if not _sess.get():
        return None
    if r is None:
        from core.session import readiness as _readiness
        r = _readiness.assess()
    # All wording lives in the renderer (reached by the row for its legacy_text): the leading
    # 'PHASE A/B NOT COMPLETE' tags stay byte-identical, the body names what the phase still owes
    # (fenced evidence, no method), and Phase C returns None.
    return _rows._first(_rows.phase_open_rows(r))


def _deep_pivot_host_blocker() -> str | None:
    """Deep-pivot (depth=danger / scan_mode=benchmark): block completion while internal
    hosts discovered via SSRF/RCE remain unscanned (network-assess not yet run on them).

    Fires on EVERY profile and in EVERY phase (unlike the coverage-matrix gates) — the
    whole point of danger/benchmark is to not finish leaving a discovered internal host
    untouched. Dischargeable by scanning each host (the ledger marks it covered when a
    tool fires against it while /network-assess is active); the operator force-complete
    still bypasses it. No-op for normal scans."""
    try:
        from core.session import surface_ledger as _ledger
        from core import pivot as _pivot
        cur = scan_session.get()
        if not scan_session.deep_pivot_enabled(cur):
            return None
        pend = _ledger.host_scan_pending()   # discovered − covered − documented-unreachable
        if not pend:
            return None
        # Same text the WS-B1 in-flight steer fires at promotion time, so the early
        # driver and the completion wall never drift. (Not reachable → the one-probe
        # dead-end escape hatch leads, so a no-tunnel foothold can't stall here.)
        return _rows._first(_rows.deep_pivot_rows(pend, _pivot.pivot_reachable(cur)))
    except Exception:
        return None


def _collect_completion_blockers(data: dict, effective: set, r=None) -> list[str]:
    """Run all completion gate checks and return the list of blocker strings. ``r`` is the
    ``Readiness`` complete() assessed right after its single phase advance, so every blocker sees
    the same phase state (assessed live when omitted)."""
    blockers: list[str] = []

    # Skill-chain gates HARD-BLOCK completion only on the enforcing (full / capable
    # cloud) profile. On local/weak profiles (medium+small, enforce_coverage=False)
    # they are ADVISORY — still surfaced in recovery/status, but not a completion wall
    # — because a weak model that already exploited the domains shouldn't be wedged for
    # not formally running each skill workflow (the game-then-stall failure).
    from mcp_server.scan_engine.budget import get_profile
    if get_profile().get("enforce_coverage", True):
        blockers.extend(_st._gate_blockers(r))
        # Three-phase: complete() has already advanced the phase on saturation; block completion
        # until SYNTHESIS (Phase C) so all three phases actually run — a run can't finish early in
        # the deep pass (A) and skip breadth (B) + synthesis (C). Dischargeable by progressing
        # (each phase saturates); the operator's force-complete still bypasses it. CTF/benchmark
        # runs are exempt (single-flag goal — phase bookkeeping is overhead, same as coverage).
        if not _st._has_ctf_flag(data):
            phase_blocker = _phase_completion_blocker(r)
            if phase_blocker:
                blockers.append(phase_blocker)
    blockers.extend(_st._qa_blockers())
    blockers.extend(_st._escalation_lead_blockers(data))

    # Deep-pivot (danger/benchmark): unscanned internal hosts block completion on every
    # profile/phase. No-op for normal scans.
    dp_blocker = _deep_pivot_host_blocker()
    if dp_blocker:
        blockers.append(dp_blocker)

    # ── Existing checks ──────────────────────────────────────────────────────

    blockers.extend(b.legacy_text for b in _rows.diagram_rows(data))
    blockers.extend(b.legacy_text for b in _rows.spider_rows(effective))

    # Spider failures are NOT a completion blocker. Phase 7 work-based gates
    # already require ffuf to have run on a web target (tool-class coverage)
    # and finding-saturation to be reached, both of which together cover
    # under-discovery without forcing the model to retry a spider that may
    # be permanently broken on the target (cloudflare interstitials, etc.).

    # A dismissed false positive owes no PoC / evidence — exclude it the same way
    # core/session/phases.py does, so a dismissed FP can't wedge completion.
    high_findings = _rows.high_findings(data)
    blockers.extend(b.legacy_text for b in _rows.poc_rows(high_findings))

    # ── Finding quality blockers ──────────────────────────────────────────────
    quality_blocker = _st._finding_quality_blockers(high_findings)
    if quality_blocker:
        blockers.append(quality_blocker)

    # ── Final-QA adjudication ─────────────────────────────────────────────────
    # Always-on senior-review pass: every high/critical finding must carry a
    # reproducibility + recalibrated-severity verdict before completion. Runs
    # here (at completion) on purpose — never mid-scan, so discovery is not
    # interrupted and findings are judged with full chained context.
    blockers.extend(b.legacy_text for b in _rows.adjudication_rows(
        data, digest=_st._condensed_directives()))

    from core.coverage import get_matrix
    blockers.extend(_st._coverage_blockers(get_matrix(), data=data, ctf_mode=_st._has_ctf_flag(data)))

    return blockers

"""Completion-blocker leaf gates + the _collect_completion_blockers orchestrator."""
import json
import os

from core import paths as _paths
from core import session as scan_session

import mcp_server.session_tools as _st

# Runtime QA state (SMITH_WORKDIR-aware via core.paths) — a control-plane worker must read
# ITS run's qa_state.json, not the repo-root one of the local scan. The filename still comes
# from _st._QA_STATE_FILENAME so tests patching that name keep working.
_QA_STATE_FILE = _paths.QA_STATE_FILE


def _qa_state_path() -> str:
    return os.path.join(os.path.dirname(str(_QA_STATE_FILE)), _st._QA_STATE_FILENAME)


def _qa_blockers() -> list[str]:
    """Return completion blockers from open high-urgency, blocking QA alerts."""
    qa_path = _qa_state_path()
    try:
        if os.path.exists(qa_path):
            with open(qa_path) as _fh:
                qa = json.loads(_fh.read())
            return [
                f"QA BLOCKER [{a.get('code', '?')}]: {a.get('message', '')}"
                for a in qa.get("alerts", [])
                if isinstance(a, dict) and a.get("blocking") and a.get("urgency") == "high"
            ]
    except Exception:
        pass
    return []


def _gate_blockers(r=None) -> list[str]:
    """Return completion blockers for unsatisfied gates. The missing skills come from the
    readiness ``skill_owed`` obligations (F4 — the SAME per-skill bar Phase A's exit uses,
    ``gates.skill_worked_in``), grouped per non-deferred gate in session order. ``r`` is the
    ``Readiness`` complete() assessed after its reconcile + advance (assessed live when omitted)."""
    from core.prompt_fence import fence as _fence
    from mcp_server.session_tools import readiness_render as _render
    if r is None:
        from core.session import readiness as _readiness
        r = _readiness.assess()
    owed = _render.owed_skills_by_gate(r)
    if not owed:
        return []
    sess = scan_session.get() or {}
    blockers: list[str] = []
    for gate in sess.get("gates", []) or []:
        if not isinstance(gate, dict):
            continue
        missing = owed.get(str(gate.get("id", "") or ""))
        if not missing:
            continue
        blockers.append(
            # The trigger is built from target-derived text (URLs, hosts, scanner output): fence
            # it. The gate id is code-owned, so the leading 'GATE [<id>]' tag is unchanged.
            f"GATE [{gate['id']}]: {_fence(gate.get('trigger', ''))} — "
            f"required skill(s) not yet invoked: {', '.join(missing)}. "
            f"Chain into these skills and do their work (a tool firing under the skill clears it). "
            f"If a required skill genuinely CANNOT run on this target — the trigger was a false "
            f"positive or the precondition is absent (e.g. post_exploit_rce with no code-execution, "
            f"so reverse-shell has nothing to launch) — record the dead-end instead of re-chaining "
            f"it forever: session(action='dismiss_gate', options={{gate_id:'{gate['id']}', "
            f"rationale:'<why {', '.join(missing)} is not applicable here>'}})."
        )
    return blockers


def _escalation_lead_blockers(data: dict) -> list[str]:
    """Return completion blockers for pending escalation leads."""
    # Normalise through phases._lead_dicts so a free-text STRING lead (the form models
    # actually emit) is judged by the same rule the phase gate uses — otherwise a
    # string "will try X next" lead is invisible here while phases sees it pending.
    # A dismissed false positive owes no follow-up (same filter as high_findings below).
    from core.session.phases import lead_dicts
    pending_leads: list[str] = []
    for f in data.get("findings", []):
        if f.get("status", "confirmed") == "false_positive":
            continue
        for lead in lead_dicts(f):
            if lead.get("status") == "pending":
                # AR-B9: finding titles + leads are target-derived — fence them
                # so a reflected/crafted string can't inject into this directive.
                from core.prompt_fence import fence as _fence
                pending_leads.append(f"{_fence(f.get('title', ''))}: {_fence(lead.get('lead', ''))}")
    if not pending_leads:
        return []
    sample = "; ".join(pending_leads[:5])
    more = f" (and {len(pending_leads) - 5} more)" if len(pending_leads) > 5 else ""
    return [
        f"PENDING LEADS: {len(pending_leads)} escalation lead(s) not followed up{more}. "
        f"Investigate or dismiss each before completing: {sample}"
    ]


def _finding_quality_blockers(high_findings: list[dict]) -> str | None:
    """Return a blocker string if any high/critical finding lacks evidence or reproduction."""
    quality_issues: list[str] = []
    for f in high_findings:
        missing: list[str] = []
        if not str(f.get("evidence", "")).strip():
            missing.append("evidence")
        if not f.get("reproduction"):
            missing.append("reproduction")
        if missing:
            quality_issues.append(f"[{f['severity'].upper()}] {f['title']}: missing {', '.join(missing)}")
    if not quality_issues:
        return None
    sample = "\n    ".join(quality_issues[:5])
    more   = f"\n    (+{len(quality_issues) - 5} more)" if len(quality_issues) > 5 else ""
    return (
        f"FINDING QUALITY: {len(quality_issues)} high/critical finding(s) missing required fields. "
        f"Add evidence and reproduction steps before completing:\n    {sample}{more}"
    )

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
    # All wording lives in the renderer: the leading 'PHASE A/B NOT COMPLETE' tags stay
    # byte-identical (blocker_response._blocker_priority keys on them), the body names what the
    # phase still owes (fenced evidence, no method), and Phase C returns None.
    from mcp_server.session_tools import readiness_render as _render
    return _render.phase_blocker(r)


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
        return _pivot.deep_pivot_guidance(pend, reachable=_pivot.pivot_reachable(cur))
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

    if not data.get("diagrams"):
        blockers.append(
            "NO DIAGRAM: call report(action='diagram') with a Mermaid diagram of the "
            "application architecture before completing."
        )

    if "httpx" in effective and "spider" not in effective:
        blockers.append(
            "NO SPIDER: httpx confirmed web targets but spider was never called. "
            "Run scan(tool='spider', target=url) to crawl the application before completing."
        )

    # Spider failures are NOT a completion blocker. Phase 7 work-based gates
    # already require ffuf to have run on a web target (tool-class coverage)
    # and finding-saturation to be reached, both of which together cover
    # under-discovery without forcing the model to retry a spider that may
    # be permanently broken on the target (cloudflare interstitials, etc.).
    # The failure is still recorded in the spider_failures registry + the
    # Phase 4 tool_failures registry so it's visible to QA + dashboards.

    # A dismissed false positive owes no PoC / evidence — exclude it the same way
    # core/session/phases.py does, so a dismissed FP can't wedge completion.
    high_findings = [f for f in data.get("findings", [])
                     if f.get("severity") in ("high", "critical")
                     and f.get("status", "confirmed") != "false_positive"]
    missing_poc = [f for f in high_findings if not f.get("poc_files")]
    if missing_poc:
        titles = ", ".join(f["title"] for f in missing_poc[:5])
        if len(missing_poc) > 5:
            titles += f" (+{len(missing_poc) - 5} more)"
        blockers.append(
            f"NO POC FILES: {len(missing_poc)} high/critical finding(s) have no linked PoC. "
            f"Call http(action='save_poc', options={{finding_id: '<id>'}}) for each: {titles}"
        )

    # ── Finding quality blockers ──────────────────────────────────────────────
    quality_blocker = _st._finding_quality_blockers(high_findings)
    if quality_blocker:
        blockers.append(quality_blocker)

    # ── Final-QA adjudication ─────────────────────────────────────────────────
    # Always-on senior-review pass: every high/critical finding must carry a
    # reproducibility + recalibrated-severity verdict before completion. Runs
    # here (at completion) on purpose — never mid-scan, so discovery is not
    # interrupted and findings are judged with full chained context.
    from core.adjunction import adjudication_blockers
    blockers.extend(adjudication_blockers(data, digest=_st._condensed_directives()))

    from core.coverage import get_matrix
    blockers.extend(_st._coverage_blockers(get_matrix(), data=data, ctf_mode=_st._has_ctf_flag(data)))

    return blockers

"""
Session gate tracking + skill/step bookkeeping.

Gates are conditions (RCE confirmed, auth service detected, an endpoint type
discovered) that make certain skills mandatory before completion. Also here:
the active-skill history, the current-step checkpoint, and the tools-called
list. Every mutator reads/writes session ``_current`` and persists it through
``core.session`` (the ``_sess`` alias) so the file path + cache stay canonical.
"""
from __future__ import annotations

from datetime import datetime, timezone

import core.session as _sess
from core.run_status import ACTIVE


def trigger_gate(gate_id: str, trigger: str, required_skills: list[str]) -> dict | None:
    """Register a mandatory gate — required skills must run before completion.

    Idempotent: re-triggering the same gate_id is a no-op. If the gate already
    exists but new required_skills are provided that weren't in the original,
    they are merged in.
    """
    _sess._reconcile_if_external_write()
    if _sess._current is None or _sess._current["status"] != "running":
        return None

    gates = _sess._current.setdefault("gates", [])
    for gate in gates:
        if gate["id"] == gate_id:
            # Merge any new required skills into existing gate
            for skill in required_skills:
                if skill not in gate["required_skills"]:
                    gate["required_skills"].append(skill)
                    gate["status"] = "pending"  # re-open if new skills added
            _sess._flush()
            return _sess._current

    gates.append({
        "id":               gate_id,
        "trigger":          trigger,
        "required_skills":  required_skills,
        "satisfied_skills": [],
        "status":           "pending",   # pending | satisfied
        "triggered_at":     datetime.now(timezone.utc).isoformat(),
    })
    _sess._flush()
    return _sess._current


def satisfy_gate(gate_id: str, skill_name: str) -> dict | None:
    """Mark a skill as satisfied within a gate.

    When all required_skills are satisfied, the gate status flips to 'satisfied'.
    """
    _sess._reconcile_if_external_write()
    if _sess._current is None:
        return None
    for gate in _sess._current.get("gates", []):
        if gate["id"] == gate_id:
            # A deliberately dismissed (not_applicable) gate is terminal — don't let a
            # later tool-call silently resurrect it to satisfied. Re-open it only via
            # trigger_gate (an explicit new trigger).
            if gate.get("status") == "not_applicable":
                return _sess._current
            if skill_name not in gate["satisfied_skills"]:
                gate["satisfied_skills"].append(skill_name)
            if set(gate["required_skills"]).issubset(set(gate["satisfied_skills"])):
                gate["status"] = "satisfied"
            _sess._flush()
            return _sess._current
    return _sess._current


def dismiss_gate(gate_id: str, rationale: str, evidence: str = "") -> dict | None:
    """Close a PENDING skill-chain gate as NOT APPLICABLE, with a documented rationale.

    For a gate that was triggered but whose required skill has no honest work to do on
    THIS target — e.g. a ``post_exploit_rce`` gate opened by a FALSE 'RCE confirmed'
    signal when no code-execution exists, so ``reverse-shell`` can never run. The only
    alternatives were both bad: fire a meaningless tool under the skill just to flip
    ``worked=True`` (the rubber-stamp the gate exists to prevent), or leave it pending —
    which re-chains the agent onto an un-runnable skill forever (the second stall loop,
    after the HTTP-only-skill one). This is the HONEST discharge the phases/gates design
    already anticipated ("the operator can N/A a gate"): status becomes ``not_applicable``
    with the rationale recorded, so it no longer blocks completion or the keep-working
    directive, while staying fully auditable (logged + shown on the dashboard; the
    operator can re-open it by re-triggering).

    Guarded against a silent escape hatch: a non-empty rationale is required, and only a
    gate that currently exists and is ``pending`` can be dismissed (returns None — a
    no-op — otherwise, so the caller can explain why). ``evidence`` optionally references
    a finding_id / artifact that supports 'not applicable'."""
    _sess._reconcile_if_external_write()
    if _sess._current is None or _sess._current.get("status") != "running":
        return None
    if not (rationale or "").strip():
        return None
    for gate in _sess._current.get("gates", []):
        if gate["id"] == gate_id and gate.get("status") == "pending":
            gate["status"] = "not_applicable"
            gate["dismissal"] = {
                "rationale":     rationale.strip(),
                "evidence":      evidence or None,
                "dismissed_at":  datetime.now(timezone.utc).isoformat(),
            }
            _sess._flush()
            try:
                from core import logger as _log
                _log.note(f"GATE DISMISSED (not applicable) [{gate_id}]: {rationale.strip()[:240]}")
            except Exception:
                pass
            return _sess._current
    return None


def reopen_gate_on_evidence(gate_id: str, reason: str, new_trigger: str | None = None) -> dict | None:
    """Re-open a gate dismissed as NOT APPLICABLE when LATER evidence CONTRADICTS the dismissal.

    The gap this closes: ``dismiss_gate`` makes a gate ``not_applicable`` permanently, and
    ``trigger_gate`` re-opens it ONLY if new required_skills are added — so a gate dismissed
    "primitive X absent" (e.g. ``post_exploit_rce`` dismissed 'no code execution', or
    ``internal_network`` dismissed 'no internal network') stays closed even when X is later
    confirmed (a SQLi lands hours after the 'injection clean' dismissal; a real internal host is
    reached). That silently drops the deep-exploitation chain.

    Flips ``not_applicable`` → ``pending`` EXACTLY ONCE per gate (an ``evidence_reopened`` flag
    bounds it, so a later INFORMED re-dismissal is respected and this can't loop), clears the stale
    dismissal, records why, and optionally replaces the gate ``trigger`` text with an escalation
    directive the completion blocker will surface. Returns the session on re-open, else None.
    Fail-soft — never raises into the finding/HTTP hot path."""
    try:
        _sess._reconcile_if_external_write()
        if _sess._current is None or _sess._current.get("status") != "running":
            return None
        for gate in _sess._current.get("gates", []):
            if gate.get("id") != gate_id:
                continue
            if gate.get("status") != "not_applicable" or gate.get("evidence_reopened"):
                return None   # only auto-reopen a dismissal once; respect an informed re-dismissal
            prior = (gate.get("dismissal") or {}).get("rationale", "")
            gate["status"] = "pending"
            gate["evidence_reopened"] = True
            gate["dismissal"] = None
            gate["reopened"] = {
                "reason":          reason[:300],
                "prior_rationale": prior[:240],
                "reopened_at":     datetime.now(timezone.utc).isoformat(),
            }
            if new_trigger:
                gate["trigger"] = new_trigger
            _sess._flush()
            try:
                from core import logger as _log
                _log.note(f"GATE RE-OPENED (evidence contradicts dismissal) [{gate_id}]: {reason[:240]}")
            except Exception:
                pass
            return _sess._current
        return None
    except Exception:
        return None


def pending_gates() -> list[dict]:
    """Return unsatisfied, non-deferred gates. A gate whose required skill still owes
    its MANUAL layer is annotated with ``deep_requirement_hint`` so the model sees WHY
    it can't clear the gate by, e.g., firing garak alone."""
    if _sess._current is None:
        return []
    deferred = set(_sess._current.get("deferred_gates", []))
    out: list[dict] = []
    for g in _sess._current.get("gates", []):
        if g.get("status") != "pending" or g.get("id", "") in deferred:
            continue
        hints = [h for h in (skill_deep_requirement_hint(s)
                             for s in g.get("required_skills", [])) if h]
        out.append({**g, "deep_requirement_hint": " ; ".join(hints)} if hints else g)
    return out


def defer_gates(gate_ids: list[str]) -> None:
    """Suppress the given gate IDs from pending_gates() until restore_gates() is called."""
    _sess._reconcile_if_external_write()
    if _sess._current is None:
        return
    deferred = _sess._current.setdefault("deferred_gates", [])
    for gid in gate_ids:
        if gid and gid not in deferred:
            deferred.append(gid)
    _sess._flush()


def restore_gates() -> None:
    """Clear all deferred gate IDs so they become visible again."""
    _sess._reconcile_if_external_write()
    if _sess._current is None:
        return
    _sess._current["deferred_gates"] = []
    _sess._flush()


def open_trigger_gate(endpoint_type: str, path: str) -> dict | None:
    """Open a mandatory gate based on endpoint type.

    Called by coverage.add_endpoint() after classifying the endpoint.
    Idempotent — re-triggering the same gate_id with the same skills is a no-op.
    Returns the session state or None if no gate is mapped to this type.
    """
    entry = _sess._TRIGGER_MAP.get(endpoint_type)
    if not entry:
        return None
    trigger_msg = f"{endpoint_type} endpoint discovered at {path}"
    return trigger_gate(entry["gate_id"], trigger_msg, entry["required_skills"])


def set_skill(
    skill_name: str,
    reason: str = "",
    chained_from: str = "",
) -> dict | None:
    """Update the active skill (e.g. when chaining skills during a session).

    Each call appends a rich entry to skill_history with the reason for the
    choice and the parent skill when chaining.  Duplicate skill names are
    silently skipped so re-invoking the same skill mid-session is idempotent.
    """
    _sess._reconcile_if_external_write()
    if _sess._current is None or _sess._current.get("status") != "running":
        return None
    _sess._current["skill"] = skill_name
    existing_skills = [e["skill"] for e in (_sess._current.get("skill_history") or [])]
    if skill_name not in existing_skills:
        _sess._current.setdefault("skill_history", []).append({
            "skill":        skill_name,
            "reason":       reason,
            "chained_from": chained_from or None,
            "timestamp":    datetime.now(timezone.utc).isoformat(),
            # A skill-chain gate is satisfied only once the skill has actually DONE
            # WORK (a tool call fired while it was active), not on mere declaration —
            # set by add_tool_called, checked by skill_worked/reconcile_worked_gates.
            "worked":       False,
        })
    _sess._flush()
    return _sess._current


# ── Deep-work requirements ─────────────────────────────────────────────────────
# Skills whose completion gate needs MORE than "any tool fired" — a single automated
# tool is not the assessment. For such a skill the gate clears only when its MANUAL
# layer is attributable to it: the required tool fired under it (A), OR the coverage
# cells that layer produces are actually tested (B). Both paths are dischargeable, so
# the gate always terminates once the manual work is genuinely done.
_SKILL_DEEP_REQUIREMENTS = {
    # ai-redteam's automated half is garak; its manual half is the redteam() attack
    # engine (calibrate/filter_probe/feedback_attack — the k/N reproducibility). Garak
    # alone is NOT the assessment, so the gate needs redteam() to have fired OR the LLM
    # attack cells to be tested — otherwise the agent could fire garak once and leave.
    "ai-redteam": {
        "tool": "redteam",
        "coverage_types": ("jailbreak", "system_prompt_leak", "prompt_injection",
                           "sensitive_info_disclosure"),
        "hint": ("garak is only ai-redteam's automated half — run "
                 "redteam(action='feedback_attack') (the k/N attack engine), or test the "
                 "jailbreak / system_prompt_leak / prompt_injection cells, before this gate clears"),
    },
}


def _skill_did_tool(skill_name: str, tool_name: str, sess: dict | None = None) -> bool:
    """True if ``tool_name`` fired while ``skill_name`` was the active skill. ``sess`` defaults to
    the live session (``_sess._current``)."""
    if sess is None:
        sess = _sess._current
    if not tool_name or sess is None:
        return False
    return any(e.get("skill") == skill_name and tool_name in (e.get("tools") or [])
               for e in sess.get("skill_history", []) or [])


# Fix 4 — the deep hunt skills. On the DEEP/enforcing profile each must have MINED its surface, not
# merely been touched once: a single set_skill + one tool call used to flip ``worked`` and clear the
# gate, so a frontier model could tick every skill shallowly and still skip the BOLA/BFLA/negative-
# amount families that only a real per-skill pass surfaces. WEAK profiles keep the single-touch bar —
# forcing a deep sweep on a small model reproduces the coverage-gate 'game-then-stall' (see the
# coverage-gate-profile-aware memory), so this raise is frontier-only.
_HUNT_MINE_SKILLS = frozenset({
    "web-exploit", "api-security", "business-logic", "param-fuzz", "credential-audit",
})
_HUNT_MINE_MIN_CALLS = 3   # ≥3 attributable tool CALLS — distinguishes a real per-skill pass from a
                           # single set_skill+one-call rubber-stamp. Stall-proof: any genuine hunt
                           # fires many more (an http-only SQLi hunt alone is dozens of calls).


def _hunt_skill_mined(skill_name: str, sess: dict | None = None,
                      enforce_deep: bool | None = None) -> bool:
    """Whether a hunt skill has done enough attributable work to count as a real deep pass (Fix 4).
    True (no extra bar) for non-hunt skills and on weak profiles. On the deep profile a hunt skill
    needs ≥``_HUNT_MINE_MIN_CALLS`` attributable tool CALLS, OR a 2nd re-invocation (its history has
    ≥2 worked entries) — either is evidence it mined the surface rather than rubber-stamping with a
    single call. Keyed on the non-deduped ``tool_calls`` counter (NOT distinct tool names), so a
    deep single-tool hunt (dozens of http_request calls) is NEVER mistaken for a rubber-stamp and
    can't stall. Legacy entries without ``tool_calls`` fall back to 'has ≥1 tool' so an older
    session is not retro-blocked. ``sess`` defaults to the live session and ``enforce_deep`` to
    the global profile (``phases._enforce_deep_skills()``, resolved lazily at call time).
    Fail-safe → True (never wedges a gate on a read error)."""
    try:
        if skill_name not in _HUNT_MINE_SKILLS:
            return True
        if enforce_deep is None:
            from core.session.phases import _enforce_deep_skills
            enforce_deep = _enforce_deep_skills()
        if not enforce_deep:
            return True   # weak profile — single touch counts (avoid game-then-stall)
        if sess is None:
            sess = _sess._current
        if sess is None:
            return True
        entries = [e for e in sess.get("skill_history", []) or []
                   if e.get("skill") == skill_name and e.get("worked")]
        if len(entries) >= 2:
            return True   # the model came back to the skill a second time — a real pass
        calls = sum(int(e.get("tool_calls", 0) or 0) for e in entries)
        if calls == 0:
            # legacy entry (pre tool_calls tracking) — don't retro-block; a recorded tool suffices
            return any(e.get("tools") for e in entries)
        return calls >= _HUNT_MINE_MIN_CALLS
    except Exception:
        return True


def _coverage_types_tested(types, matrix: dict | None = None) -> bool:
    """True if at least one matrix cell of these injection types was TESTED **with the
    attack toolchain** (closed with a redteam/transform/garak artifact, not a bare
    http() probe). Closing an LLM cell off one http() request is the first-try fallacy
    (issue #248) — it must not satisfy the ai-redteam deep requirement. ``matrix`` defaults to
    the on-disk coverage matrix. Deferred import + fail-soft so a coverage read never breaks
    gate evaluation."""
    if not types:
        return False
    try:
        from core import taxonomy as _tax
        from core.coverage.health import is_tested
        if matrix is None:
            import core.coverage as _cov
            matrix = _cov._load()
        cells = (matrix or {}).get("matrix", []) or []
    except Exception:
        return False
    tset = set(types)

    def _toolchain_closed(c: dict) -> bool:
        aid = c.get("artifact_id", "") or ""
        tool = aid.rsplit("_", 2)[0] if aid.count("_") >= 2 else aid
        return tool in _tax.LLM_TOOLCHAIN_ARTIFACT_PREFIXES

    return any(c.get("injection_type") in tset
               and is_tested(c)
               and _toolchain_closed(c)
               for c in cells)


def _deep_requirement_met(skill_name: str, req: dict, sess: dict | None = None,
                          matrix: dict | None = None) -> bool:
    """The skill's MANUAL layer ran: its required tool fired under it (A), OR the
    coverage cells that layer produces are tested (B). ``sess`` / ``matrix`` default to the
    live session and the on-disk matrix."""
    return (_skill_did_tool(skill_name, req.get("tool", ""), sess)
            or _coverage_types_tested(req.get("coverage_types", ()), matrix))


def skill_deep_requirement_hint(skill_name: str) -> str:
    """Why a deep-work skill's gate is still open (for the model/dashboard), or '' if
    the skill has no deep requirement or it is already met."""
    req = _SKILL_DEEP_REQUIREMENTS.get(skill_name)
    if not req or _deep_requirement_met(skill_name, req):
        return ""
    return req.get("hint", "")


def skill_worked(skill_name: str) -> bool:
    """True ONLY when ``skill_name`` was DECLARED (set_skill) AND a tool fired WHILE
    IT WAS THE ACTIVE SKILL — the per-skill ``worked`` flag set by add_tool_called.

    A gate must not clear on bookkeeping. Declaring a skill's name is *not* running
    its workflow: to satisfy the gate the skill has to actually execute (invoke the
    Skill, work its phases, fire tools). Work must be attributable to THIS skill —
    a tool fired while it was active — not "the scan did some work overall".

    Previously this fell back to ``_scan_has_substantive_work()`` — true whenever the
    WHOLE scan had fired >=3 tools total, regardless of whether this skill did
    anything. That let a freshly-declared skill's gate clear instantly as long as
    EARLIER skills had already run tools (recon almost always has), i.e. a pure
    set_skill rubber-stamp cleared the gate. That fallback is removed: each skill now
    earns its own gate by doing its own work.

    A skill in ``_SKILL_DEEP_REQUIREMENTS`` (e.g. ai-redteam) needs MORE than "a tool
    fired": its MANUAL layer must be attributable to it too (see _deep_requirement_met),
    so firing garak once can no longer clear the ai-redteam gate — the redteam() attack
    engine must run, or its LLM attack cells must be tested.

    Thin wrapper over the pure ``skill_worked_in`` evaluated against the live session, the
    on-disk matrix and the global profile."""
    return skill_worked_in(skill_name, _sess._current, None, None)


def skill_worked_in(skill_name: str, sess: dict | None, matrix: dict | None = None,
                    enforce_deep: bool | None = None) -> bool:
    """The pure core of ``skill_worked``: evaluate the per-skill bar against an explicit
    ``sess`` snapshot. ``matrix=None`` reads the on-disk coverage matrix (the ai-redteam deep
    requirement's cell path) and ``enforce_deep=None`` resolves the global profile lazily — so
    ``skill_worked(skill) == skill_worked_in(skill, _sess._current, None, None)`` exactly.
    Never writes."""
    if sess is None:
        return False
    if not any(e.get("skill") == skill_name and e.get("worked")
               for e in sess.get("skill_history", []) or []):
        return False
    req = _SKILL_DEEP_REQUIREMENTS.get(skill_name)
    if req and not _deep_requirement_met(skill_name, req, sess, matrix):
        return False
    if not _hunt_skill_mined(skill_name, sess, enforce_deep):   # Fix 4 — frontier-only bar
        return False
    return True


def reconcile_worked_gates() -> None:
    """Satisfy each gate whose required skills have all done real work (see
    skill_worked). Called at completion-evaluation time so a legitimately-worked
    skill chain closes its gates, while a merely-declared one does not."""
    _sess._reconcile_if_external_write()
    if _sess._current is None:
        return
    for gate in _sess._current.get("gates", []):
        if gate.get("status") == "not_applicable":
            continue  # a documented dead-end gate stays dismissed; don't re-satisfy it
        for skill in gate.get("required_skills", []):
            if skill_worked(skill) and skill not in gate.get("satisfied_skills", []):
                satisfy_gate(gate["id"], skill)


def set_step(step: str) -> dict | None:
    """Update the current workflow step checkpoint (e.g. '5_nuclei_scan')."""
    _sess._reconcile_if_external_write()
    if _sess._current is None or _sess._current["status"] != "running":
        return None
    _sess._current["current_step"] = step
    _sess._flush()
    return _sess._current


def _phases_operator_gated(session: dict | None = None) -> bool:
    """Phases AUTO-ADVANCE A→B→C on GENUINE saturation by default — and this is the behavior PROVEN
    to drive these local models to full matrix coverage (the Dec-2026 runs that reached 100% matrix
    all advanced ``(auto/saturation)``; the operator-gated default that briefly shipped trapped
    autonomous runs in Phase A at ~6% because nothing advanced them and the recovery cap then killed
    them — see the ``operator-gate-autonomous-trap`` finding).

    The thing that keeps Phase A DEEP is NOT operator-gating — it is the STRICT ``depth_saturated``
    predicate (the foothold-weaponization gate: every SQLi/LFI/cmdi/SSTI/deser/upload class driven to
    a PROVEN terminal or a disk-backed dead-end, every applicable hunt skill MINED, every high/crit
    pursued, no bridge left). Auto-advancing on THAT strict signal gives both outcomes at once: a
    long, deep Phase A (it will not advance until depth is genuinely mined out — the ~20% early-exit
    was a WEAKER predicate, since fixed) AND the Phase-B sweep that drains the matrix to ~100%.

    Operator control is preserved: the dashboard 'Advance phase' button / typed steer still advances
    EARLY anytime (``advance_phase``). To HOLD a run past saturation (an interactive engagement where
    the human wants to keep hunting), gate it in EITHER of two ways, checked here in order:
      1. PER-SCAN: the New-scan wizard's "Operator-controlled phases" checkbox sets
         ``session["operator_gated"]`` — gates just this run, threaded by the orchestrator;
      2. GLOBAL: ``SMITH_OPERATOR_GATED_PHASES=1`` in the environment gates every run on the process.
    When either holds, ``maybe_advance_phase()`` becomes an advisory no-op and only the operator
    advances. ``SMITH_AUTO_ADVANCE_PHASES`` is still honoured (now redundant with the default)."""
    if isinstance(session, dict) and session.get("operator_gated"):
        return True   # per-scan opt-in (wizard) — hold this run until the human advances
    import os
    if os.environ.get("SMITH_OPERATOR_GATED_PHASES", "").strip().lower() in ("1", "true", "yes", "on"):
        return True   # global opt-in: purely operator-driven — hold every run until the human advances
    return False  # DEFAULT: auto-advance on the STRICT depth_saturated / coverage_saturated signal


def _apply_phase_transition(cur: str, nxt: str, actor: str) -> None:
    """Move scan_phase forward and log it. ``actor`` is 'operator' (dashboard/steer) or
    'auto/saturation' (saturation-driven). Shared by advance_phase() and readiness.advance();
    the state change itself is ``readiness.apply_transition`` (also used by the control-plane
    writer), so every writer clears ``phase_advice`` the same way."""
    from core.session import phases as _phases
    from core.session.readiness import apply_transition
    apply_transition(_sess._current, nxt)
    _sess._flush()
    try:
        from core import logger as _log
        _log.note(f"PHASE_ADVANCE {cur} → {nxt} ({actor}): {_phases.phase_label(nxt)}")
    except Exception:
        pass


def maybe_advance_phase() -> str | None:
    """AUTO-ADVANCE one step when the CURRENT phase is genuinely SATURATED; return the new phase (or
    None if it did not move). Alias of ``readiness.advance(max_steps=1)`` — the single automatic
    writer of ``scan_phase`` / ``phase_advice``. Saturation is measured by the dischargeable
    obligations in ``core.session.readiness`` (exposed through ``phases.next_phase``): each always
    terminates — a disk-backed dead-end counts as discharged — so this can neither run away nor
    deadlock, and it never cuts a phase short. That strict Phase-A bar is what keeps the deep hunt
    long; advancing on it is what lets the Phase-B sweep drain the matrix — without it an
    autonomous run is trapped in Phase A and the recovery cap eventually kills it (the
    ``operator-gate-autonomous-trap`` finding).

    The hint is ALSO recorded on the session as ``phase_advice`` for the dashboard 'ready to
    advance?' prompt. When the run is operator-gated (``_phases_operator_gated``) the phase is NOT
    moved here (advisory-only) — only the operator advances via ``advance_phase()``."""
    from core.session import readiness as _readiness
    return _readiness.advance(max_steps=1)


def advance_phase(target: str | None = None) -> dict:
    """OPERATOR-gated phase advance (dashboard button / typed steer). Moves scan_phase FORWARD one
    step (exploit → coverage → synthesis), or directly to `target` if it is forward of the current
    phase. Never backward, never past synthesis. IGNORES saturation — the human decides when Phase
    A's deep pass is done, so nothing can cut it short. Persists + logs PHASE_ADVANCE (operator).
    Returns {ok, from, to} (with `error` when it can't advance)."""
    from core.session import phases as _phases
    _sess._reconcile_if_external_write()
    if _sess._current is None or _sess._current.get("status") != "running":
        return {"ok": False, "error": "no running scan"}
    cur = _phases.current_phase(_sess._current)
    if target:
        alias = {"a": _phases.EXPLOIT, "b": _phases.COVERAGE, "c": _phases.SYNTHESIS,
                 "exploit": _phases.EXPLOIT, "coverage": _phases.COVERAGE, "synthesis": _phases.SYNTHESIS}
        target = alias.get(str(target).strip().lower(), str(target).strip().lower())
        if target not in _phases.PHASES:
            return {"ok": False, "error": f"unknown phase '{target}'", "from": cur, "to": cur}
        if _phases.PHASES.index(target) <= _phases.PHASES.index(cur):
            return {"ok": False, "error": f"phase '{target}' is not forward of '{cur}'",
                    "from": cur, "to": cur}
        nxt = target
    else:
        nxt = _phases.forced_next(cur)
    if not nxt:
        return {"ok": False, "error": "already at the final phase (synthesis)", "from": cur, "to": cur}
    _apply_phase_transition(cur, nxt, actor="operator")
    return {"ok": True, "from": cur, "to": nxt}


def _mark_active_skill_worked(tool_name: str = "") -> tuple[bool, bool]:
    """Flag the current active skill's history entry as having done work, and record
    the tool that fired under it (so a deep-work gate can require a SPECIFIC tool, not
    just "any tool").

    Returns ``(changed, newly_worked)``: ``changed`` is whether anything was written
    (so the caller knows to flush); ``newly_worked`` is whether the skill's ``worked``
    flag flipped False→True on THIS call, so the caller can reconcile the skill-chain
    gates the instant a skill first does real work instead of waiting for the next
    completion attempt."""
    active = _sess._current.get("skill")
    if not active:
        return False, False
    for e in reversed(_sess._current.get("skill_history", [])):
        if e.get("skill") == active:
            changed = False
            newly_worked = False
            if not e.get("worked"):
                e["worked"] = True
                changed = True
                newly_worked = True
            if tool_name:
                tools = e.setdefault("tools", [])
                if tool_name not in tools:
                    tools.append(tool_name)
                    changed = True
                # Fix 4 — a NON-deduped attributable-call counter. ``tools`` dedupes by name, so it
                # can't tell a 1-call rubber-stamp from a deep http_request hunt (both have
                # tools==['http_request']); this count can, and it's what the frontier deep-pass bar
                # keys on without stalling a single-tool hunt.
                e["tool_calls"] = int(e.get("tool_calls", 0) or 0) + 1
                changed = True
            return changed, newly_worked
    return False, False


def tools_called() -> set[str]:
    """The tools this scan has called: the only record, so a restarted server sees the same set."""
    return set((_sess.get() or {}).get("tools_called") or [])


def add_tool_called(tool_name: str, target: str = "") -> None:
    """Persist a tool name to the tools_called list in session.json.

    Also marks the ACTIVE skill as having done work (worked=True) — a tool call
    fired while it was current — which is what lets its skill-chain gate be satisfied
    (skill_worked/reconcile_worked_gates), rather than a bare set_skill declaration.

    ``target`` (PR-C, optional): the tool's target (host/URL/CVE arg). Used ONLY by
    the advisory surface-coverage ledger to attribute per-instance coverage to the
    active skill — it never affects the blocking gate flags above."""
    _sess._reconcile_if_external_write()
    if not _sess._current or _sess._current.get("status") not in ACTIVE:
        return
    tools = _sess._current.setdefault("tools_called", [])
    changed = tool_name not in tools
    if changed:
        tools.append(tool_name)
    if _sess._current["status"] != "running":
        # Waiting for the operator: the call still happened, but it earns no skill or gate credit.
        if changed:
            _sess._flush()
        return
    marked_changed, newly_worked = _mark_active_skill_worked(tool_name)
    if marked_changed:
        changed = True
    if changed:
        _sess._flush()
    # When a skill FIRST does real work, reconcile its skill-chain gates immediately
    # rather than waiting for the next session(action='complete') call. Otherwise a gate
    # can stay pending between completion attempts even though its skill just worked —
    # and the keep-working / coverage directives keep naming the already-done skill,
    # which is exactly what loops a local model back onto it. Only runs on the
    # False→True transition (cheap), and fail-soft so gate reconciliation can never
    # break a tool call.
    # Reconcile on the worked False→True flip (weak profiles + non-hunt skills clear on call 1),
    # AND — Fix 4 — the moment a hunt skill crosses its deep-pass bar on the enforcing profile,
    # where ``worked`` flips on call 1 but ``skill_worked`` only turns True at _HUNT_MINE_MIN_CALLS.
    # Without this second trigger the gate would linger until the next complete() even though the
    # skill is now mined — re-opening the HTTP-only-skill stall the eager reconcile was added to fix.
    should_reconcile = newly_worked
    if not should_reconcile:
        active = _sess._current.get("skill")
        if active in _HUNT_MINE_SKILLS:
            calls = sum(int(e.get("tool_calls", 0) or 0)
                        for e in _sess._current.get("skill_history", [])
                        if e.get("skill") == active and e.get("worked"))
            should_reconcile = (calls == _HUNT_MINE_MIN_CALLS)   # fire once, at the crossing
    if should_reconcile:
        try:
            reconcile_worked_gates()
        except Exception:
            pass
    # PR-C: advisory per-instance coverage attribution. add_tool_called already knows
    # the active skill; the ledger maps the tool's target to a discovered instance of
    # that skill's unit and marks it covered. NON-BLOCKING + fail-soft — a ledger error
    # must never break a tool call, and this never touches the worked/gate state above.
    try:
        from core.session import surface_ledger as _ledger
        _ledger.attribute_covered(tool_name, target)
    except Exception:
        pass


_RECALL_RECENT_CAP = 25


def record_recall(query: str, tiers, hits: int, skill: str = "", phase: str = "") -> None:
    """Record a recall() call for the dashboard's KB-usage metric (plan 5.1e #5) — so the
    operator can SEE, live, whether/where the KB is actually being used. Keeps a live
    aggregate in session.json under ``recall_usage``: total calls, total hits, by-tier,
    by-skill, and a bounded ``recent`` list. NON-BLOCKING + fail-soft — never breaks recall,
    and (like the rest of the recall reflex) stays empty when nobody ever calls recall."""
    _sess._reconcile_if_external_write()
    cur = _sess._current
    if not (cur and cur.get("status") == "running"):
        return
    ru = cur.setdefault("recall_usage",
                        {"total": 0, "total_hits": 0, "by_tier": {}, "by_skill": {}, "recent": []})
    ru["total"] = ru.get("total", 0) + 1
    ru["total_hits"] = ru.get("total_hits", 0) + int(hits or 0)
    for t in (tiers or []):
        ru["by_tier"][t] = ru["by_tier"].get(t, 0) + 1
    sk = skill or cur.get("skill") or "(no skill)"
    ru["by_skill"][sk] = ru["by_skill"].get(sk, 0) + 1
    ru.setdefault("recent", []).append({
        "ts": datetime.now(timezone.utc).isoformat(),
        "query": (query or "")[:80],
        "tiers": sorted(tiers or []),
        "hits": int(hits or 0),
        "skill": sk,
        "phase": phase or cur.get("scan_phase", ""),
    })
    ru["recent"] = ru["recent"][-_RECALL_RECENT_CAP:]
    _sess._flush()

"""Completion render — the text session(action='complete') returns for a ``Verdict``.

The decision is made by ``core.session.completion`` (pure) and its effects are applied by
``completion_run``; this module only turns a Verdict into words. Each piece of wording has ONE
home here (the pre-refactor string builders were removed in the S12 cleanup).

C4 (facts, not tools): a blocker line is rendered from ``BLOCKER_SPEC`` alone — the
byte-identical leading tag, the unmet rule (``why``), the discharging STATE (``discharged_by``) —
plus the blocker's evidence with every untrusted value fenced (``core.prompt_fence.fence``) and,
when an operator can (or must) discharge it, the operator path. It never names a tool, an action
or a parameter. An open phase's obligations come from the verdict's readiness through
``readiness_render`` (the one readiness wording). The HIR_FORCE_COMPLETE payload shows the stored
em-dash options (C3b — stored == displayed; flag off, the legacy colon/em-dash pair).

Reads (no writes): the deepen briefs (``_st._deepen_brief*`` — patchable on the facade), the
uncovered-surface advisory line and the readiness renderer. Steering is passed in as
``(id, trigger, priority, message)`` tuples already read (and marked) by the caller.
"""
from __future__ import annotations

import json
import re

from core.session import completion as C

_CODE_RE = re.compile(r"^[A-Z_]+$")

SCAN_OVER_TEXT = (
    "SCAN IS OVER — the operator finalized or cleared this scan from the "
    "dashboard. Do NOT call session(action='complete') again and do NOT "
    "start a new scan. Write one brief final summary of the findings for "
    "the user, then END your turn."
)
HELD_TEXT = (
    "COMPLETION HELD — all three phases are saturated, but this operator-attended run does "
    "NOT self-complete: the final sign-off is the operator's, via the dashboard. The scan is "
    "now PAUSED awaiting that decision. Write ONE brief final summary of the findings for the "
    "operator, then END your turn. Do NOT call session(action='complete') again and do NOT "
    "start a new scan — the operator finalizes it (Complete Scan), or resumes you to keep "
    "hunting, from the dashboard."
)
FINALIZED_TEXT = (
    "SCAN COMPLETE — all three phases saturated (deep exploitation → systematic coverage → "
    "synthesis). Findings, chains and the coverage matrix are persisted. Write ONE brief final "
    "summary of the findings for the user, then END your turn. Do NOT start a new scan."
)
FINALIZE_NOTES = (
    "autonomous completion — all phases saturated (deep exploitation, systematic "
    "coverage, synthesis); every applicable skill ran and every provable chain was pursued"
)
# C10a: every keep_working carries the operator's escape — some owed state (an empty matrix on a
# codebase-only review, a rule that cannot be evaluated) is not dischargeable by testing.
OPERATOR_ESCAPE_LINE = ("If what remains cannot be discharged by testing, the operator can "
                        "complete the scan from the dashboard.")
FINALIZE_NOOP_TEXT = (
    "COMPLETION NOT RECORDED — all three phases are saturated, but the scan is not running, so the "
    "completion could not be recorded. Operator action is needed: the operator completes the scan "
    "from the dashboard (Complete Scan) or answers the pending intervention. Do not call complete "
    "again; write ONE brief summary of the findings, then END your turn."
)
PAUSED_TEXT = ("SCAN PAUSED — an operator decision is pending ({code}). Do not call complete "
               "again; END your turn and wait.")
# C6 on a run that is NOT operator-attended (benchmark / autonomous): nobody answers the
# dashboard, and the tool envelope lets the agent resolve the pause itself — the reply states
# that fact instead of telling the agent to wait for a human who is not there.
PAUSED_SELF_TEXT = ("SCAN PAUSED — an intervention is pending ({code}). This run is not "
                    "operator-attended, so no one answers it from the dashboard: the pending "
                    "intervention may be resolved by you (session resume, as the tool envelope "
                    "states). complete() does not run while it is pending.")
TERMINATED_TEXT = ("SCAN ENDED WITH UNRESOLVED BLOCKERS — benchmark run, no operator to answer: "
                   "{tags}. Write one brief final summary of the findings, then END your turn.")
TERMINATED_NOOP_TEXT = (
    "SCAN END NOT RECORDED — this benchmark run reached the attempt limit (or a progress-less "
    "keep-working streak) with unresolved blockers ({tags}), but the scan is not running, so the end could not be recorded. Operator "
    "action is needed. Do not call complete again; write ONE brief summary of the findings, then "
    "END your turn.")
TERMINATE_NOTES = ("benchmark run ended with unresolved completion blockers after the attempt "
                   "limit or a progress-less keep-working streak (no operator to answer a "
                   "force-complete intervention): {tags}")
# The legacy (flag-off) displayed options; under C3b ('hir_emdash') the payload shows the stored
# HirRequest options instead (stored == displayed).
FORCE_COMPLETE_OPTIONS_SHOWN = (
    "CONTINUE — human gives specific blocker-fix instructions (recommended)",
    "SKIP_CELLS — specify cells/endpoint types to skip",
    "REDUCE_SCOPE — drop specific checks",
    "ACCEPT_PARTIAL — force-complete with documented gaps",
)


# ── blockers ────────────────────────────────────────────────────────────────────────────

OPERATOR_ONLY_LABEL = "Operator-only discharge: this blocker clears only when {state}."
_EVIDENCE_SHOWN = 15            # evidence items per full-profile blocker line, then '+N more'
_EVIDENCE_SHOWN_CONDENSED = 6   # … on the single condensed line
# Kinds whose leading tag is '<TAG> [<code-owned id>]' (the priority prefix is 'GATE [' /
# 'QA BLOCKER'); an id that failed qualifier validation is shown as '?' (its value, if any, is
# fenced evidence).
_BRACKETED = frozenset({"qa_alert", "skill_gate"})


def display_tag(b: C.Blocker) -> str:
    """The leading tag as rendered — byte-identical to the legacy leading tags."""
    tag = b.tag[:-2] if b.tag.endswith(" [") else b.tag
    qual = b.qualifier or ("?" if b.kind in _BRACKETED else "")
    return f"{tag} [{qual}]" if qual else tag


def evidence_text(evidence, *, cap: int = _EVIDENCE_SHOWN) -> str:
    """``label: value; …`` with every untrusted value fenced; '+N more' past ``cap``."""
    from core.prompt_fence import fence
    ev = tuple(evidence or ())
    parts = []
    for e in ev[:cap]:
        val = fence(e.value) if e.untrusted else str(e.value)
        parts.append(f"{e.label}: {val}")
    if len(ev) > cap:
        parts.append(f"+{len(ev) - cap} more")
    return "; ".join(parts)


_NOTHING_OWED_LINE = "  • nothing blocking is owed in this phase any more."


def _phase_lines(b: C.Blocker, readiness, condensed: bool) -> list[str]:
    """What an open phase still owes, from the readiness (readiness_render — fenced, method-free),
    or the fact that nothing blocking is owed (an operator-gated phase, C9). Empty — the owed-rule
    evidence is shown instead — when no readiness is at hand."""
    if readiness is None:
        return []
    try:
        from . import readiness_render as _render
        if readiness.owed(readiness.phase):
            return _render.owed_lines(readiness, readiness.phase, condensed=condensed,
                                      include_advisory=not condensed)
        return [_NOTHING_OWED_LINE] + _render._degraded_lines(readiness)
    except Exception:
        return []


def blocker_text(b: C.Blocker, *, readiness=None, condensed: bool = False) -> str:
    """One blocker line, from the spec and the blocker's facts only (C4):

    ``<TAG>[ [id]]: <why>[ Outstanding: n.] Owed until: <state>.`` (an operator-only blocker
    states its operator discharge instead, C9), then the fenced evidence, then
    ``Operator: <path>.`` when the discharger is not the agent alone, or on the single condensed
    line. Never a tool, an action or a parameter."""
    head = f"{display_tag(b)}: {b.why}"
    if b.count > 1:
        head += f" Outstanding: {b.count}."
    if b.operator_only:
        head += " " + OPERATOR_ONLY_LABEL.format(state=b.discharged_by)
    else:
        head += f" Owed until: {b.discharged_by}."
    lines = [head]
    owed = _phase_lines(b, readiness, condensed) if b.kind == "phase_open" else []
    if owed:
        lines.extend(owed)
    else:
        ev = evidence_text(b.evidence, cap=_EVIDENCE_SHOWN_CONDENSED if condensed
                           else _EVIDENCE_SHOWN)
        if ev:
            lines[0] += f" Evidence: {ev}."
    if b.effective_discharger != "agent" or condensed:
        lines.append(f"{'  ' if owed else ''}Operator: {b.operator_path}.")
    return "\n".join(lines) if owed else " ".join(lines)


def blocked_text(texts: list[str], priorities: list[int], *, attempts: int, max_attempts: int,
                 passes: int, min_passes: int, condensed: bool, thorough: bool
                 ) -> tuple[str, int]:
    """The blocked-completion message (header + numbered lines) and how many lines it shows.
    Condensed profiles with more than one blocker show only the first lowest-priority one.
    Below a thorough scan's pass floor the header is NOT relabelled (C14: it used to claim the
    block was about passes even for a deep-pivot / surface blocker); the pass count is a separate
    fact line."""
    total = len(texts)
    if condensed and total > 1:
        idx = min(range(total), key=lambda i: priorities[i])
        shown = [texts[idx]]
        header = (
            f"complete BLOCKED — {total} blockers remain; fixing them ONE AT A TIME so each "
            f"fits your context. Fix THIS one, then call session(action='complete') again for "
            f"the next:\n"
        )
    else:
        shown = list(texts)
        header = (f"complete BLOCKED (attempt {attempts}/{max_attempts}) — fix the following "
                  f"first:\n")
    if thorough and passes < min_passes:
        header += f"Thorough analysis passes credited so far: {passes}/{min_passes}.\n"
    header += "\n"
    return header + "\n\n".join(f"  [{i + 1}] {b}" for i, b in enumerate(shown)), len(shown)


def blocked_log_line(texts: list[str], *, attempts: int, passes: int, shown: int) -> str:
    return (f"complete blocked (attempt {attempts}, analysis_passes={passes}, "
            f"blockers={len(texts)}, shown={shown}): {'; '.join(b[:80] for b in texts)}")


def hir_log_line(texts: list[str], attempts: int) -> str:
    return (f"HIR triggered after {attempts} blocked complete() attempts. Blockers: "
            f"{'; '.join(b[:80] for b in texts)}")


def escalate_payload(texts: list[str], attempts: int, options=None, situation=None) -> str:
    """The HIR_FORCE_COMPLETE JSON shown to the agent. ``options`` — the stored HirRequest options
    (C3b: stored == displayed); None => the legacy displayed set. ``situation`` — a code-owned
    override (the C10b idle escalation states its own facts); None => the attempts wording."""
    payload = {
        "status": "HUMAN_INTERVENTION_REQUIRED",
        "code": "HIR_FORCE_COMPLETE",
        "situation": situation or (
            f"complete() BLOCKED by {len(texts)} real quality gates after "
            f"{attempts} attempts. DO NOT retry — address the blockers first. "
            "If a pending HUMAN MESSAGE is present, REPLY first via qa_reply."
        ),
        "blockers": list(texts[:5]),
        "options": list(options if options else FORCE_COMPLETE_OPTIONS_SHOWN),
        "how_to_respond": "Use the dashboard 'Send to Smith' panel, or call session(action='resume', options={choice: '...', message: '...'})",
        "scan_paused": True,
    }
    return json.dumps(payload, indent=2)


# ── steering ────────────────────────────────────────────────────────────────────────────

def steering_tuples(active) -> tuple:
    """Directive objects → ``(id, trigger, priority, message)`` (fail-soft per item)."""
    out = []
    for d in active or []:
        try:
            out.append((d.id, d.trigger, str(d.priority), str(d.message)))
        except Exception:
            continue
    return tuple(out)


def blocked_steer_order(steering) -> tuple:
    """HUMAN_STEER first (the human is waiting for a reply), then the other directives."""
    st = tuple(steering or ())
    return tuple(s for s in st if s[1] == "HUMAN_STEER") + tuple(
        s for s in st if s[1] != "HUMAN_STEER")


def steer_block(steering) -> str:
    """The 'PENDING DIRECTIVES' block appended to a blocked / escalate response, or ''."""
    st = blocked_steer_order(steering)
    if not st:
        return ""
    human = [s for s in st if s[1] == "HUMAN_STEER"]
    lines = []
    for _id, trigger, priority, message in st:
        label = "HUMAN MESSAGE" if trigger == "HUMAN_STEER" else "STEERING"
        lines.append(f"  ⚠ {label} [{priority.upper()}]: {message}")
    nag = (
        "REPLY TO THE HUMAN NOW so they see your response on the dashboard: "
        "call session(action='qa_reply', options={message: '<your reply>'}). "
        "Without this call your reply never reaches the human."
    ) if human else (
        "Acknowledge with session(action='qa_reply', options={message: '<your reply>'}) "
        "after acting on these directives."
    )
    return "\n\nPENDING DIRECTIVES (act on these BEFORE retrying complete()):\n" + \
           "\n".join(lines) + "\n" + nag


def keep_working_steer(steering) -> str:
    """The 'PENDING HUMAN INSTRUCTIONS' block appended to a standard keep-working, or ''. Every
    directive listed here is marked injected by the apply step (C14)."""
    st = tuple(steering or ())
    if not st:
        return ""
    lines = "\n".join(f"  ⚠ STEERING [{p.upper()}]: {m}" for _i, _t, p, m in st)
    return "\n\nPENDING HUMAN INSTRUCTIONS — act on these now:\n" + lines


# ── keep working / thorough pass / sign-off ─────────────────────────────────────────────

PASS_NOT_CREDITED_TEXT = (
    "THOROUGH PASS NOT CREDITED — {i}/{m} analysis pass(es) credited so far. No progress has "
    "been recorded since the last credited pass (no tool run, stored artifact, coverage-matrix "
    "change or finding change), so this complete() call does not count as a pass; only recorded "
    "work credits the next one. The work owed for the current pass:\n\n")


def thorough_pass_text(i: int, m: int, whitebox: bool, credited: bool = True) -> str:
    import mcp_server.session_tools as _st
    if not credited:     # C2: facts only — the pass count did not move
        n = max(1, i)
        brief = _st._deepen_brief_whitebox(n) if whitebox else _st._deepen_brief(n)
        return PASS_NOT_CREDITED_TEXT.format(i=i, m=m) + brief
    brief = _st._deepen_brief_whitebox(i) if whitebox else _st._deepen_brief(i)
    return (
        f"THOROUGH PASS {i}/{m} — the scan is NOT done "
        f"({m - i} more mandatory pass(es) after this). "
        "Execute EVERY step below (re-run tools + skills at escalating aggression, "
        "burn down pending coverage, chain confirmed findings), THEN call "
        "session(action='complete') again to advance to the next pass:\n\n" + brief
    )


def keep_working_text(r, phase: str, pending_cells: int, operator_gated: bool = False) -> str:
    """The 'SCAN NOT YET COMPLETE' directive for ``phase``: what the phase still owes (rendered
    from the readiness obligations — fenced evidence, no method) plus, in B and C, the residue an
    earlier phase left behind (F7); prescriptive hints are a separate OPTIONAL block."""
    from core.session import phases as _phases
    from .recovery_build import (_SUGGESTED_HEADING, _exploit_hunt_call, _owed_block,
                                 _residue_block, _synthesis_call)
    if operator_gated:
        # C16: phases are OPERATOR-GATED — they do NOT auto-advance. Telling the agent they
        # auto-advance on saturation made it drain the phase, wait for a move that never came, and
        # idle on complete(). State the truth: keep CYCLING this phase until the operator advances.
        header = (
            "SCAN NOT YET COMPLETE — keep testing the current phase. Phases are OPERATOR-GATED: "
            "they do NOT auto-advance. Only the operator advances A→B→C from the dashboard (or with "
            "a typed 'advance to phase B' / 'complete' steer). A complete() call never moves the "
            "phase, and you must NOT stop, hand off, or idle on complete() waiting for an advance. "
            "Even once this phase's tracked obligations read drained, KEEP CYCLING it — re-run "
            "coverage sweeps, deepen every confirmed finding into a proven exploit chain, re-probe "
            "promoted internal hosts through the foothold, and hunt surface not yet in the matrix — "
            f"until the operator advances you. Current phase: {_phases.phase_label(phase)}."
        )
    else:
        header = (
            "SCAN NOT YET COMPLETE — there is still work owed in the current phase; keep testing. "
            "Phases AUTO-ADVANCE A→B→C on genuine saturation of the current phase (the operator can also "
            "advance early from the dashboard, or with a typed 'advance to phase B' / 'complete' steer). "
            "A complete() call never forces a phase advance; do NOT stop or hand off; keep "
            "doing the current phase's work — it advances on its own once this phase is genuinely drained. "
            f"Current phase: {_phases.phase_label(phase)}."
        )
    # The ADVISORY uncovered per-instance surface (non-blocking). Fail-soft.
    try:
        from core.session import surface_ledger as _ledger
        _adv = _ledger.advisory_line()
        if _adv:
            header += "\n" + _adv
    except Exception:
        pass
    if phase == _phases.EXPLOIT:
        return header + "\n\n" + _exploit_hunt_call(r)
    if phase == _phases.SYNTHESIS:
        return header + "\n\n" + _synthesis_call(r)
    # COVERAGE (Phase B) — what the matrix still owes, plus any Phase-A residue (F7).
    lines = [header]
    lines.extend(_owed_block(r, _phases.COVERAGE, "Phase B still owes:"))
    lines.extend(_residue_block(r))
    # F4: only the ADVISORY owed skills (weak profiles) — the blocking ones are residue above.
    missing: list[str] = []
    if r is not None:
        try:
            from . import readiness_render as _render
            missing = sorted({s for skills in _render.owed_skills_by_gate(
                r, advisory_only=True).values() for s in skills})
        except Exception:
            missing = []
    if missing:
        lines.append(
            f"  • Skills not yet run: {', '.join(missing)} — each APPLICABLE one is owed its "
            "work. A gate whose skill cannot run here (a false-positive trigger or an absent "
            "precondition, e.g. reverse-shell with no RCE) is discharged by dismissing it with a "
            "documented dead-end rationale, not by re-chaining it.")
    lines.append(_SUGGESTED_HEADING)
    if pending_cells:
        lines.append(
            f"  • {pending_cells} coverage cells still pending — burn them down: "
            "report(action='coverage', data={type:'sweep', max_cells:60}) repeatedly, then "
            "report(action='coverage', data={type:'auto_crosscutting'}), then next_batch/bulk_tested.")
    lines.append("  • Adjudicate each high/critical finding, then go DEEPER — chain confirmed findings "
                 "to maximum impact and re-test at escalating aggression.")
    if operator_gated:
        lines.append("Keep going — phases are OPERATOR-GATED, so this does NOT auto-advance to "
                     "synthesis on saturation; keep cycling coverage until the operator advances "
                     "you from the dashboard.")
    else:
        lines.append("Keep going — the scan AUTO-ADVANCES to synthesis once coverage is genuinely drained "
                     "(the operator can also advance early from the dashboard). Once all three phases are "
                     "saturated an operator-attended run HOLDS for the operator's dashboard sign-off (it "
                     "never self-marks complete); a fully-autonomous run self-completes.")
    return "\n".join(lines)


def signoff_facts(r) -> list[str]:
    """Factual one-liners for the sign-off HIR, from the readiness. Fail-soft."""
    try:
        from .readiness_render import signoff_summary
        return signoff_summary(r)
    except Exception:
        return []


# ── the verdict ─────────────────────────────────────────────────────────────────────────

def blocker_texts(v: C.Verdict, policy: C.Policy | None = None) -> list[str]:
    """Every blocker line of ``v`` (condensed when the policy is)."""
    pol = policy or v.policy or C.Policy()
    return [blocker_text(b, readiness=v.readiness, condensed=pol.condensed) for b in v.blockers]


def shown_attempts(v: C.Verdict) -> int:
    """The attempt count a blocking verdict's ladder read: the deep-pivot wall's own budget
    (``wall_attempts``, C11) for a wall verdict, else the quality-gate ``attempts``."""
    counters = v.counters or C.Counters()
    if C.FIX_FLAGS.get("deep_pivot_counts") and v.blockers and \
            all(b.kind == "deep_pivot" for b in v.blockers):
        return counters.wall_attempts
    return counters.attempts


def _blocked_parts(v: C.Verdict, policy: C.Policy) -> tuple[str, int, list[str]]:
    texts = blocker_texts(v, policy)
    counters = v.counters or C.Counters()
    msg, shown = blocked_text(texts, [b.priority for b in v.blockers],
                              attempts=shown_attempts(v), max_attempts=policy.max_attempts,
                              passes=counters.passes, min_passes=policy.min_passes,
                              condensed=policy.condensed, thorough=policy.thorough)
    return msg, shown, texts


def _stalled(v: C.Verdict) -> bool:
    """The C10b idle escalation (its one NO PROGRESS blocker)."""
    return any(b.kind == "keep_working_stalled" for b in v.blockers)


def log_line(v: C.Verdict) -> str | None:
    """The activity note for a blocking verdict (None otherwise)."""
    texts = blocker_texts(v)
    counters = v.counters or C.Counters()
    if _stalled(v):
        return (f"complete() {v.outcome} after {C.IDLE_MAX + 1} keep-working replies with no "
                f"recorded progress in between (C10b). Blocker: {'; '.join(b[:80] for b in texts)}")
    if v.outcome == "escalate":
        return hir_log_line(texts, shown_attempts(v))
    if v.outcome == "terminate_partial":
        return (f"benchmark run terminated after {shown_attempts(v)} blocked complete() attempts "
                f"(no operator to answer). Blockers: {'; '.join(b[:80] for b in texts)}")
    if v.outcome == "blocked":
        _msg, shown, _t = _blocked_parts(v, v.policy or C.Policy())
        return blocked_log_line(texts, attempts=shown_attempts(v), passes=counters.passes,
                                shown=shown)
    return None


QA_STALE_LINE = ("Advisory (not blocking): QA alert(s) {codes} come from a QA state that was not "
                 "refreshed in the last {secs}s, so they no longer hold completion.")
QA_PHANTOM_LINE = ("Advisory (not blocking): QA alert(s) {codes} name no bridge that is still open "
                   "in the current readiness, so they no longer hold completion.")


DEGRADED_LINE = ("Not evaluated: the completion check(s) {families} could not be evaluated "
                 "(an internal error or an unreadable input), so the scan is not recorded as "
                 "complete while they stay unevaluated; the next complete() re-evaluates them.")


def advisory_text(v: C.Verdict) -> str:
    """The C5 advisory lines for QA alerts downgraded to degraded notes ('qa_stale:<code>' /
    'qa_phantom:<code>'), plus the degraded completion-check families (code-owned names), or ''.
    Codes are validated qualifiers (code-owned), never message text."""
    stale, phantom = [], []
    for d in v.degraded or ():
        prefix, _sep, code = str(d).partition(":")
        code = code if C._QUALIFIER_RE.match(code or "") else "?"
        if prefix == "qa_stale":
            stale.append(code)
        elif prefix == "qa_phantom":
            phantom.append(code)
    lines = []
    if stale:
        lines.append(QA_STALE_LINE.format(codes=", ".join(dict.fromkeys(stale)),
                                          secs=C.QA_FRESH_S))
    if phantom:
        lines.append(QA_PHANTOM_LINE.format(codes=", ".join(dict.fromkeys(phantom))))
    families = [f if C._QUALIFIER_RE.match(f) else "?" for f in C.gate_degraded(v.degraded)]
    if families:
        lines.append(DEGRADED_LINE.format(families=", ".join(dict.fromkeys(families))))
    return ("\n\n" + "\n".join(lines)) if lines else ""


THOROUGH_ADVISORY_LINE = (
    "Advisory (not blocking until the {m}-pass floor is met; from then on they block completion): "
    "{tags}.")


def thorough_advisory_text(d: C.Directive) -> str:
    """C1: the quality-gate blockers collected below a thorough run's pass floor, as one advisory
    line of their (code-owned) leading tags, or ''."""
    if not d.advisory or d.thorough_pass is None:
        return ""
    tags = ", ".join(dict.fromkeys(display_tag(b) for b in d.advisory))
    return "\n\n" + THOROUGH_ADVISORY_LINE.format(m=d.thorough_pass[1], tags=tags)


def terminate_tags(v: C.Verdict) -> str:
    """The distinct leading tags of a terminate_partial verdict (code-owned, no untrusted text)."""
    return ", ".join(dict.fromkeys(display_tag(b) for b in v.blockers))


def render_text(v: C.Verdict, policy: C.Policy | None = None, steering=None) -> str:
    """The session(action='complete') reply for ``v``. ``policy`` / ``steering`` default to the
    ones the verdict carries (``steering`` is what apply read and marked)."""
    policy = policy or v.policy or C.Policy()
    steering = v.steering if steering is None else steering
    if v.outcome == "over":
        return SCAN_OVER_TEXT
    if v.outcome == "paused":
        code = v.paused_on if _CODE_RE.match(v.paused_on or "") else "intervention"
        attended = v.policy is None or v.policy.operator_attended
        return (PAUSED_TEXT if attended else PAUSED_SELF_TEXT).format(code=code)
    if v.outcome == "escalate":
        texts = blocker_texts(v, policy)
        options = v.hir.options if (v.hir is not None and C.FIX_FLAGS.get("hir_emdash")) else None
        situation = v.hir.situation if (_stalled(v) and v.hir is not None) else None
        return escalate_payload(texts, shown_attempts(v), options,
                                situation) + steer_block(steering)
    if v.outcome == "blocked":
        return _blocked_parts(v, policy)[0] + advisory_text(v) + steer_block(steering)
    if v.outcome == "terminate_partial":
        # C2b applies here too: never claim an end lifecycle.complete did not record.
        recorded = not ({"finalize_noop", "finalized:failed"} & set(v.applied))
        return (TERMINATED_TEXT if recorded else TERMINATED_NOOP_TEXT).format(
            tags=terminate_tags(v))
    if v.outcome == "hold":
        return HELD_TEXT
    if v.outcome == "finalize":
        # C2b: never claim a completion lifecycle.complete did not record (a no-op or a failure)
        recorded = not ({"finalize_noop", "finalized:failed"} & set(v.applied))
        return FINALIZED_TEXT if recorded else FINALIZE_NOOP_TEXT
    d = v.directive
    if d.thorough_pass is not None:
        return thorough_pass_text(d.thorough_pass[0], d.thorough_pass[1], d.whitebox,
                                  d.pass_credited) + \
            thorough_advisory_text(d) + "\n\n" + OPERATOR_ESCAPE_LINE + advisory_text(v)
    text = keep_working_text(d.readiness, d.phase, d.pending_cells, d.operator_gated) + "\n\n" + \
        OPERATOR_ESCAPE_LINE + advisory_text(v)
    if "steer" in v.effects:
        text += keep_working_steer(steering)
    return text

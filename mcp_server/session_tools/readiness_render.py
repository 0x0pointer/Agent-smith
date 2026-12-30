"""Phase readiness → text. The ONLY place that turns a ``core.session.readiness.Readiness`` into
words for the model / dashboard.

Rules (each pinned by tests/test_readiness_render.py):
  * all wording, no computation — the obligations, their ``blocking`` flag and their order come
    from ``readiness.assess``; this module never re-derives what is owed and never changes
    ``blocking`` (it only labels advisory items as such);
  * every ``untrusted`` Evidence value is fenced with ``core.prompt_fence.fence`` (finding ids and
    titles, bridge ends, endpoint paths are target-derived);
  * no tool, action or recipe is ever named — the obligations state the unmet RULE and the STATE
    that discharges it; the model chooses the method;
  * the phase-blocker leading tags ('PHASE A NOT COMPLETE' / 'PHASE B NOT COMPLETE') and the
    redirect tag ('DEFERRED — ') are byte-identical to the legacy strings, because
    ``blocker_response._blocker_priority`` and the tests match on them.

``condensed`` (medium/small profiles, ``get_profile()['condensed_directives']``) narrows the focus
to ONE obligation plus a '+N more' count — it never hides the backlog size and never prescribes.
"""
from __future__ import annotations

from core.prompt_fence import fence as _fence
from core.session import phases as _ph
from core.session.readiness import FAIL_CLOSED_FAMILIES, Obligation, Readiness

PHASE_A_TAG = "PHASE A NOT COMPLETE"
PHASE_B_TAG = "PHASE B NOT COMPLETE"
REDIRECT_TAG = "DEFERRED"

_PER_KIND_CAP = 5        # full profile: at most this many lines per kind, then '+N more'
_EVIDENCE_CAP = 10       # evidence items shown per obligation line

_KIND_HEADING = {
    "recon_not_run": "recon",
    "hunt_not_started": "deep hunt",
    "skill_owed": "skill-chain gates",
    "foothold_unweaponized": "foothold classes",
    "high_unpursued": "high/critical findings",
    "bridge_open": "exploit bridges",
    "coverage_empty": "coverage matrix",
    "coverage_open": "coverage cells",
    "unevaluated": "unevaluable rules",
}


def _condensed(condensed: bool | None) -> bool:
    if condensed is not None:
        return bool(condensed)
    try:
        from mcp_server.scan_engine.budget import get_profile
        return bool(get_profile().get("condensed_directives", False))
    except Exception:
        return False


# ── single obligation ────────────────────────────────────────────────────────────────────

def _evidence_text(o: Obligation) -> str:
    parts: list[str] = []
    if o.kind == "coverage_open":
        parts.append(f"open cells: {int(o.count)}")
    shown = [e for e in o.evidence if e.label != "deferred"]
    for e in shown[:_EVIDENCE_CAP]:
        val = _fence(e.value) if e.untrusted else str(e.value)
        parts.append(f"{e.label}: {val}")
    if len(shown) > _EVIDENCE_CAP:
        parts.append(f"+{len(shown) - _EVIDENCE_CAP} more")
    if any(e.label == "deferred" for e in o.evidence):
        parts.append("deferred: yes")
    return "; ".join(parts)


def obligation_line(o: Obligation) -> str:
    """``<why> [<fenced evidence>] — discharged by: <discharged_by>``."""
    ev = _evidence_text(o)
    mid = f" [{ev}]" if ev else ""
    return f"{o.why}{mid} — discharged by: {o.discharged_by}"


def owed_skills_by_gate(r: Readiness, *, include_deferred: bool = False,
                        advisory_only: bool = False) -> dict[str, list[str]]:
    """The ``skill_owed`` obligations grouped as ``{gate_id: sorted skills}`` (advisory ones
    included — a weak profile's GATE blocker still names them). Deferred gates are left out unless
    ``include_deferred`` (presentation only: deferral never discharges an obligation).
    ``advisory_only`` keeps just the non-blocking items (the blocking ones are already rendered as
    residue on a later-phase surface). A grouping of the obligations, never a re-derivation."""
    out: dict[str, set] = {}
    for o in r.owed(kind="skill_owed", blocking_only=False):
        if advisory_only and o.blocking:
            continue
        labels = {e.label: e.value for e in o.evidence}
        if "deferred" in labels and not include_deferred:
            continue
        out.setdefault(str(labels.get("gate", "")), set()).add(str(labels.get("skill", "")))
    return {gid: sorted(skills) for gid, skills in out.items()}


# ── lists ────────────────────────────────────────────────────────────────────────────────

def _degraded_note(fam: str) -> str:
    if fam in FAIL_CLOSED_FAMILIES:
        return f"{fam} could not be evaluated, so the phase exit it belongs to is held"
    return f"{fam} could not be evaluated and is treated as clear"


def _degraded_lines(r: Readiness) -> list[str]:
    return [f"  Note: {_degraded_note(fam)}." for fam in r.degraded]


def _grouped(items, bullet: str = "  • ") -> list[str]:
    lines: list[str] = []
    order: list[str] = []
    by_kind: dict[str, list[Obligation]] = {}
    for o in items:
        if o.kind not in by_kind:
            order.append(o.kind)
            by_kind[o.kind] = []
        by_kind[o.kind].append(o)
    for k in order:
        group = by_kind[k]
        for o in group[:_PER_KIND_CAP]:
            lines.append(bullet + obligation_line(o))
        if len(group) > _PER_KIND_CAP:
            lines.append(f"    (+{len(group) - _PER_KIND_CAP} more {_KIND_HEADING.get(k, k)})")
    return lines


def owed_lines(r: Readiness, phase: str | None = None, *, condensed: bool | None = None,
               include_advisory: bool = True) -> list[str]:
    """The owed obligations as bullet lines.

    Condensed: exactly ONE line (the head of ``phase``, or ``r.first()`` when no phase is given)
    followed by '(+N more owed …)' when more remain; advisories are omitted.
    Full: every blocking obligation grouped by kind (capped per kind), then — when
    ``include_advisory`` — an 'advisory (does not hold the phase on this profile)' group.
    ``degraded`` families are always noted."""
    items = r.owed(phase) if phase is not None else r.owed()
    lines: list[str] = []
    if _condensed(condensed):
        head = items[0] if phase is not None else r.first()
        if head is None and items:
            head = items[0]
        if head is not None:
            lines.append("  • " + obligation_line(head))
            rest = len(items) - 1
            if rest > 0:
                scope = "in this phase" if phase is not None else "in total"
                lines.append(f"  (+{rest} more owed {scope})")
        return lines + _degraded_lines(r)
    lines.extend(_grouped(items))
    if include_advisory:
        blocking_keys = {o.key for o in items}
        adv = [o for o in (r.owed(phase, blocking_only=False) if phase is not None
                           else r.owed(blocking_only=False))
               if not o.blocking and o.key not in blocking_keys]
        if adv:
            lines.append("  advisory (does not hold the phase on this profile):")
            lines.extend(_grouped(adv, bullet="    - "))
    return lines + _degraded_lines(r)


def residue_lines(r: Readiness, *, condensed: bool | None = None) -> list[str]:
    """Blocking obligations owned by phases EARLIER than the current one (e.g. left behind by an
    operator early-advance). They still hold finalize, so a later-phase surface must name them."""
    current = {o.key for o in r.owed(r.phase)}
    idx = _ph.phase_index(r.phase)
    items = [o for o in r.owed() if _ph.phase_index(o.phase) < idx and o.key not in current]
    if not items:
        return []
    head = ("Still owed from an earlier phase (these hold the final completion even though the "
            "scan has moved on):")
    if _condensed(condensed):
        lines = [head, "  • " + obligation_line(items[0])]
        if len(items) > 1:
            lines.append(f"  (+{len(items) - 1} more owed from earlier phases)")
        return lines
    return [head] + _grouped(items)


# ── surfaces ─────────────────────────────────────────────────────────────────────────────

def phase_blocker(r: Readiness, *, condensed: bool | None = None) -> str | None:
    """The completion blocker for an unfinished Phase A / B (None in C). ONE string per phase so
    the condensed attempt-refund (blocker COUNT stability) is unaffected. Advisories are left
    out of the condensed form."""
    if r.phase == _ph.EXPLOIT:
        tag, label, nxt = PHASE_A_TAG, "Phase A (deep exploitation)", "Phase B (coverage)"
    elif r.phase == _ph.COVERAGE:
        tag, label, nxt = PHASE_B_TAG, "Phase B (coverage)", "Phase C (synthesis)"
    else:
        return None
    cond = _condensed(condensed)
    if r.owed(r.phase):
        body = owed_lines(r, r.phase, condensed=cond, include_advisory=not cond)
    else:
        body = ["  • nothing blocking is owed in this phase any more; it moves on at the next "
                "saturation check (or when the operator advances, if this run is operator-gated)."
                ] + _degraded_lines(r)
    return (f"{tag} — you can't finish yet. {label} still owes:\n" + "\n".join(body) + "\n"
            f"The scan moves on to {nxt} automatically once nothing blocking is owed here.")


def redirect(r: Readiness, cov_type: str, *, condensed: bool | None = None) -> str:
    """Phase-A refusal of a breadth drain operation: the tag, what Phase A still owes, and one
    factual sentence. The live drain gate only redirects when something blocking IS owed in Phase
    A (it advances instead when nothing is); for any other caller the body still never comes back
    empty."""
    cond = _condensed(condensed)
    body = owed_lines(r, _ph.EXPLOIT, condensed=cond, include_advisory=not cond)
    if not r.owed(_ph.EXPLOIT):
        # Never an empty list: state the fact instead (the live drain gate advances in this case;
        # this only shows for a scan that is not running, or one that could not be evaluated).
        body = ["  • nothing blocking is currently recorded as owed in Phase A; it moves on at the "
                "next saturation check (or when the operator advances, if this run is "
                "operator-gated)."] + body
    return (f"{REDIRECT_TAG} — '{cov_type}' is breadth cell-testing (Phase B work) and you are in "
            "PHASE A (deep exploitation). Phase A still owes:\n" + "\n".join(body) + "\n"
            "Breadth cell-draining runs in Phase B, which the scan enters automatically once "
            "nothing blocking is owed in Phase A (the operator can also advance early).")


def status_block(r: Readiness, *, condensed: bool | None = None) -> dict:
    """The read-only phase-readiness view for session(status). Live, never persisted."""
    nxt = r.next_phase
    blocking = r.owed(r.phase)
    out = {
        "phase": _ph.phase_label(r.phase),
        "ready_to_advance": nxt is not None,
        "next_phase": _ph.phase_label(nxt) if nxt else None,
        "finalize_eligible": r.finalize_eligible,
        "owed_count": len(blocking),
        "owed": [ln.strip() for ln in owed_lines(r, r.phase, condensed=condensed)
                 if not ln.lstrip().startswith("Note:")],
    }
    residue = residue_lines(r, condensed=condensed)
    if residue:
        out["earlier_phase_residue"] = [ln.strip() for ln in residue[1:]]
    if r.degraded:
        out["degraded"] = [ln.strip() for ln in _degraded_lines(r)]
    return out


def signoff_summary(r: Readiness) -> list[str]:
    """Factual one-liners for the operator's completion sign-off prompt."""
    lines = [f"phase reached: {_ph.phase_label(r.phase)}",
             f"blocking obligations still owed: {len(r.owed())}",
             f"advisory obligations (not holding completion on this profile): "
             f"{len(r.owed(blocking_only=False)) - len(r.owed())}"]
    lines.extend(f"note: {_degraded_note(fam)}" for fam in r.degraded)
    return lines

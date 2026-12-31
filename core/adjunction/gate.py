"""
Adjudication completion gate
============================
Selects the findings that must carry a senior-review verdict before a scan may
complete, and emits the adjudication directive as a completion blocker.

Scope defaults to high/critical (matches the completion FINDING QUALITY row,
core.session.completion_gates.quality_rows) — that's where over-estimation and false positives
hurt most. Widen via ADJUDICATION_SEVERITIES if ever needed; no config flag,
adjudication is always on.

Force-complete / limit-hit terminations are handled by NOT mutating findings
here: an un-reviewed finding simply never gains an `adjudication` object, so it
stays explicitly un-adjudicated rather than being silently confirmed.

Pure functions — no I/O.
"""
from __future__ import annotations

from core.adjunction.directive import build_adjudication_directive
from core.adjunction.verdict import is_adjudicated

# Severities the COMPLETION gate requires a verdict for before a scan may finish.
# Kept at high/critical on purpose: that's where over-estimation and false
# positives hurt most, and making medium mandatory at completion is an always-on
# blocker that risks the game-then-stall regression on weaker models. Tuple, so
# it's trivially widened later.
ADJUDICATION_SEVERITIES: tuple[str, ...] = ("critical", "high")

# Severities the OPERATOR-TRIGGERED triage pass reviews. Wider than the
# completion gate: when the operator asks for triage they want the medium
# findings adjudicated too (the dashboard's "run triage to review these" nudge
# shows on them). This is NEVER a completion blocker — it only scopes the
# operator's on-demand review — so widening it adds no stall risk.
TRIAGE_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium")


def _in_scope(finding: dict, severities: tuple[str, ...] = ADJUDICATION_SEVERITIES) -> bool:
    return str(finding.get("severity", "")).strip().lower() in severities


def pending_findings(data: dict, severities: tuple[str, ...] = ADJUDICATION_SEVERITIES) -> list[dict]:
    """In-scope findings that have not yet been adjudicated.

    ``severities`` defaults to the completion-gate scope (high/critical); the
    operator triage path passes ``TRIAGE_SEVERITIES`` to also pull in medium.
    """
    findings = data.get("findings", []) if isinstance(data, dict) else []
    return [f for f in findings if _in_scope(f, severities) and not is_adjudicated(f)]


def adjudication_blockers(data: dict, digest: bool = False) -> list[str]:
    """Return [directive] if any in-scope finding still needs a verdict, else [].

    Completion-gate scope only (ADJUDICATION_SEVERITIES) — never the wider
    triage scope, so a medium finding never blocks completion.
    digest=True emits the compact directive (medium/small profiles).
    """
    pending = pending_findings(data)
    if not pending:
        return []
    return [build_adjudication_directive(pending, digest=digest)]

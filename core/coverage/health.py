"""What a coverage cell's state MEANS: the one classification every consumer reads.

Completion gates, phase readiness, the recovery brief, the QA checks, the dashboard event and the
matrix counters ask these questions here instead of re-reading raw cell fields, so they cannot
disagree. A leaf module: it imports nothing from the project.
"""
from __future__ import annotations

from typing import Iterable

OPEN = frozenset({"pending", "in_progress"})                # work remains
TESTED = frozenset({"tested_clean", "vulnerable"})          # tested-final: a test reached a verdict
ADDRESSED = TESTED | {"not_applicable"}                     # a skip is a deferral, not addressed
CLOSED = ADDRESSED | {"skipped"}                            # no longer pending work

# Generated for every endpoint, but closed by neither the sweep nor the cross-cutting autoclose:
# each needs a bespoke request, so an open one is expected to linger and never pins a phase.
NO_AUTOCLOSER_TYPES = frozenset({"rate_limit", "method_tampering", "jwt", "race", "bfla"})

# Reasons that make a skipped cell an explicit, recorded gap. agent_policy_block: the agent's own
# safety classifier stopped the payload, so nothing reached the target (#249).
DOCUMENTED_SKIP_REASONS = frozenset({"agent_policy_block", "operator_declined", "out_of_scope",
                                     "needs_tooling", "needs_credentials", "rate_limited"})
# Every reason a closure may carry: also the system's own downgrade of an unproven N/A (WS-A2).
SKIP_REASONS = DOCUMENTED_SKIP_REASONS | {"unverified_na"}


def _in(value, known: frozenset) -> bool:
    """Membership that treats a malformed (unhashable) field as unknown."""
    return isinstance(value, str) and value in known


def is_open(cell: dict) -> bool:
    return _in(cell.get("status"), OPEN)


def is_tested(cell: dict) -> bool:
    return _in(cell.get("status"), TESTED)


def is_addressed(cell: dict) -> bool:
    return _in(cell.get("status"), ADDRESSED)


def has_test_evidence(cell: dict) -> bool:
    """A probe artifact (checked on disk when the cell was closed), an app-wide basis, or the
    free-text ``tested_by`` that matrices from before the artifact rule carry."""
    return bool(cell.get("artifact_id") or cell.get("tested_by") or cell.get("na_basis"))


def na_is_evidenced(cell: dict) -> bool:
    """An N/A needs an artifact or an app-wide basis; free-text ``tested_by`` is no proof (WS-A4)."""
    return bool(cell.get("artifact_id") or cell.get("na_basis"))


def is_untooled(cell: dict) -> bool:
    """Claims a test verdict without evidence that a test ran."""
    return is_tested(cell) and not has_test_evidence(cell)


def is_unverified_na(cell: dict) -> bool:
    return cell.get("status") == "not_applicable" and not na_is_evidenced(cell)


def explains_na(notes: str, bypasses: str) -> bool:
    """Does the note say why the class's known bypasses don't apply (or at least say something)?"""
    notes = str(notes or "")
    return len(notes) >= 40 or any(b in notes.lower() for b in bypasses.lower().split(", "))


def is_documented_skip(cell: dict) -> bool:
    return (cell.get("status") == "skipped"
            and str(cell.get("skip_reason") or "").strip().lower() in DOCUMENTED_SKIP_REASONS)


def is_outstanding(cell: dict) -> bool:
    """Open work the pipeline can actually close. Excluded: types without an automated closer, and
    candidate cells, whose endpoint was never confirmed to exist (#180)."""
    return (is_open(cell) and not cell.get("candidate")
            and not _in(cell.get("injection_type"), NO_AUTOCLOSER_TYPES))


def counts(cells: Iterable[dict]) -> dict[str, int]:
    """Aggregate counts over a matrix's cells."""
    cells = [c for c in cells if isinstance(c, dict)]

    def n(pred) -> int:
        return sum(1 for c in cells if pred(c))

    return {
        "total": len(cells),
        **{s: n(lambda c, s=s: c.get("status") == s)
           for s in ("pending", "in_progress", "vulnerable", "not_applicable", "skipped")},
        "tested": n(is_tested),
        "addressed": n(is_addressed),
        "candidate": n(lambda c: c.get("candidate")),
        "addressed_confirmed": n(lambda c: is_addressed(c) and not c.get("candidate")),
        "untooled": n(is_untooled),
        "unverified_na": n(is_unverified_na),
        "outstanding": n(is_outstanding),
    }

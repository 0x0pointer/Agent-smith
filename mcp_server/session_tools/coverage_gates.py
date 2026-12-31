"""Coverage views the completion / recovery / status surfaces share (floor view, findings-rich
test, the cross-cutting / injection-keyword tables).

The coverage completion blockers themselves (findings-mapped, empty matrix, integrity,
under-registered) are typed rows in ``core.session.completion_gates``; C4 removed the string
shims that used to live here."""
from core.session import completion_gates as _rows


# DEPTH-PRIMACY (2026-12-21): the coverage-% FLOOR no longer blocks completion, on ANY
# profile. Measured evidence (same-target old-vs-new, local model): a cell-% completion
# requirement is an ESCAPE HATCH — when the model stalls on the hard weaponization step it
# "makes progress" by closing hundreds of cells (609 distinct probes burned to close 653
# cells in one run) instead of turning a confirmed SQLi/console/SSRF primitive into RCE. The
# matrix is now a REPORT of what was tested (its % stays visible in session(status)/recovery
# via _floor_view below and meta.addressed/total), not a gate the model games to satisfy.
# What STILL gates completion: findings-mapped (completion_gates.findings_unmapped_rows — reflect
# what you exploited), the closure-INTEGRITY guards (integrity_rows — artifact-backed / not
# auth-blocked / no mass-reuse), empty-matrix / under-registered advisories, the depth/foothold
# phase logic, and the operator completion HOLD. The prior 40→85 floor raise was reverted here.

# Cross-cutting cell types that are fanned out for EVERY endpoint (taxonomy.py)
# but have NO automated closer anywhere — not the injection sweep (sweep.py) nor
# the cross-cutting auto-closer (autoclose.py handles only cors/csrf/
# security_headers/cache). Each can only be closed by a bespoke authenticated
# request, so on a 55-endpoint app they alone add 5×55=275 pure-manual cells and
# dominate the matrix. Counting them in the FLOOR denominator makes 40% demand
# hundreds of hand-tests the pipeline can't assist with, so the floor becomes
# practically unreachable and the model rationally abandons it. Exclude them from
# the floor's denominator (they still exist in the matrix and stay visible as
# advisory gaps + are honestly closable by hand) so the floor measures the work
# the automated closers (sweep + auto_crosscutting) CAN actually drive to done.
# The single copy lives in core.session.phases (the Phase-B saturation predicate reads it too);
# this is the SAME object, so the floor view and the phase gate can never drift apart.
from core.session.phases import NO_AUTOCLOSER_TYPES as _NO_AUTOCLOSER_TYPES  # noqa: E402


def _floor_view(cov: dict, total: int, addressed: int) -> tuple[int, int, float]:
    """Recompute (total, addressed, pct) for the coverage FLOOR over only the cells
    the pipeline can help close — i.e. excluding _NO_AUTOCLOSER_TYPES AND candidate
    (unconfirmed wordlist) cells. Falls back to the raw numbers when the matrix list
    isn't materialised (stub/partial matrices), so it never inflates coverage on a
    matrix it can't see.

    Candidate exclusion (issue #180): cells from endpoints whose existence was never
    liveness-confirmed (a wordlist hit that 403'd / matched the not-found baseline /
    went unprobed) can never be legitimately closed, so counting them made the floor
    unreachable and wedged completion. They stay in the matrix as advisory gaps but
    don't count toward the floor. A missing flag means confirmed, so legacy matrices
    are unaffected."""
    matrix = cov.get("matrix", [])
    _addressed_states = ("tested_clean", "vulnerable", "not_applicable")

    def _excluded(c: dict) -> bool:
        return c.get("injection_type") in _NO_AUTOCLOSER_TYPES or bool(c.get("candidate"))

    excl_total = sum(1 for c in matrix if _excluded(c))
    excl_addr = sum(
        1 for c in matrix
        if _excluded(c) and c.get("status") in _addressed_states
    )
    c_total = max(0, total - excl_total)
    c_addr = max(0, addressed - excl_addr)
    c_pct = (c_addr / c_total * 100) if c_total else 100.0
    return c_total, c_addr, c_pct


def _rich_exploitation(data: dict | None) -> bool:
    """True when the scan has found substantial real issues — used to waive the
    coverage floor (a findings-rich scan isn't 'trivially incomplete')."""
    findings = (data or {}).get("findings", []) if isinstance(data, dict) else []
    live = [f for f in findings if f.get("status") != "false_positive"]
    hi_crit = sum(1 for f in live if f.get("severity") in ("high", "critical"))
    return len(live) >= 8 or hi_crit >= 3


# Endpoint-default / cross-cutting cell types and the injection-finding keywords — the SAME
# objects the typed row uses (core.session.completion_gates).
_CROSSCUTTING_CELL_TYPES = _rows.CROSSCUTTING_CELL_TYPES
_INJECTION_FINDING_KEYWORDS = _rows.INJECTION_FINDING_KEYWORDS

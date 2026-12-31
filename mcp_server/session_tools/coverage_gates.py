"""Coverage-completeness completion gates (floor + findings-mapped)."""
import mcp_server.session_tools as _st
from core.session import completion_gates as _rows
from .integrity_gates import _integrity_blockers

# S2 (completion verdict): the findings-mapped / empty-matrix / under-registered gates are STRING
# SHIMS over the typed rows in core.session.completion_gates (same wording, same signatures).


# DEPTH-PRIMACY (2026-12-21): the coverage-% FLOOR no longer blocks completion, on ANY
# profile. Measured evidence (same-target old-vs-new, local model): a cell-% completion
# requirement is an ESCAPE HATCH — when the model stalls on the hard weaponization step it
# "makes progress" by closing hundreds of cells (609 distinct probes burned to close 653
# cells in one run) instead of turning a confirmed SQLi/console/SSRF primitive into RCE. The
# matrix is now a REPORT of what was tested (its % stays visible in session(status)/recovery
# via _floor_view below and meta.addressed/total), not a gate the model games to satisfy.
# What STILL gates completion: findings-mapped (_findings_mapped_blocker — reflect what you
# exploited), the closure-INTEGRITY guards (_integrity_blockers — artifact-backed / not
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


def _findings_mapped_blocker(cov: dict, data: dict | None) -> str | None:
    """Require a findings-rich scan to REFLECT its injection findings in the matrix.

    The % coverage floor is intentionally not enforced for a findings-rich scan
    (we don't grind every cell), but a scan that confirmed SQLi/XSS/… and filed
    findings yet marked ZERO injection cells leaves the matrix not reflecting what
    it actually exploited. This requirement is achievable (close one cell per
    finding) and does NOT re-create the grind stall — it asks only that the
    findings be mapped, not that every cell be tested.
    """
    return _rows._first(_rows.findings_unmapped_rows(cov, data))


def _completeness_blockers(cov: dict, data: dict | None) -> list[str]:
    """Coverage-COMPLETENESS gate: findings-mapped ONLY.

    The low-coverage % FLOOR was removed from completion (2026-12-21, depth-primacy —
    see the module header): a cell-% requirement is an escape hatch a stalling model
    games by closing cells instead of weaponizing a confirmed primitive. What remains
    is findings-mapped — reflect the injection findings you actually confirmed as
    vulnerable cells — which is cheap (one cell per finding) and never drives breadth
    busywork. Still profile-gated + CTF-bypassed by the caller."""
    out: list[str] = []
    mapped = _findings_mapped_blocker(cov, data)
    if mapped:
        out.append(mapped)
    return out


def _coverage_blockers(cov: dict, data: dict | None = None, ctf_mode: bool = False) -> list[str]:
    """Return coverage-related completion blockers for the given matrix state.

    For non-CTF runs, an empty matrix is a hard blocker if web testing happened —
    the agent must register endpoints in the matrix so the methodology is auditable
    and so re-spidering picks up new endpoints later. CTF mode bypasses this because
    benchmarks have a single flag goal where matrix bookkeeping is overhead.
    """
    # Phase A (deep exploitation) is MATRIX-FREE by design — the coverage matrix is built and
    # drained in Phase B. So no coverage pressure while an ACTIVE session is in scan_phase ==
    # exploit; otherwise the empty-matrix gate would wrongly demand matrix bookkeeping during
    # the deep hunt. (No active session → run the normal logic.)
    from core import session as _sess
    from core.session import phases as _phases
    _cur = _sess.get()
    if _cur and _phases.current_phase(_cur) == _phases.EXPLOIT:
        return []

    blockers: list[str] = []
    meta = cov.get("meta", {})
    total = meta.get("total_cells", 0)

    # Empty matrix gate — only enforced for non-CTF runs where web OR AI work happened.
    web_work_done = any(t in _st._effective_tools() for t in ("httpx", "spider", "ffuf", "nuclei"))
    ai_work_done = any(t in _st._effective_tools() for t in ("garak", "transform"))
    if total == 0:
        blockers.extend(b.legacy_text for b in _rows.empty_matrix_rows(
            ctf=bool(ctf_mode), web_work=web_work_done, ai_work=ai_work_done))
        return blockers

    # skipped cells do NOT count toward coverage — they are deferrals, not evidence.
    # Only tested_clean, vulnerable, and not_applicable are real coverage signals.
    # Use the pre-computed "addressed" counter from _recount(); fall back to the sum for
    # matrices written before this field existed.
    addressed = meta.get("addressed", meta.get("tested", 0) + meta.get("not_applicable", 0))

    # Coverage-COMPLETENESS gate (findings-mapped only — the low-coverage % floor was
    # removed from completion, see module header). Still profile-gated via
    # enforce_coverage so CTF/local runs stay findings-driven. The coverage % stays
    # visible in session(status)/recovery as an advisory (meta.addressed/total,
    # _floor_view). The closure-INTEGRITY guards below (artifact-backed, suspect-N/A,
    # skipped-no-evidence) stay on for EVERY profile.
    from mcp_server.scan_engine.budget import get_profile
    enforce_cov = bool(get_profile().get("enforce_coverage", True))

    if enforce_cov and not ctf_mode:
        blockers.extend(_completeness_blockers(cov, data))

    blockers.extend(_integrity_blockers(cov.get("matrix", []), enforce_cov, ctf_mode))
    under_blocker = _underregistered_endpoints_blocker(cov, enforce_cov and not ctf_mode)
    if under_blocker:
        blockers.append(under_blocker)
    return blockers


def _underregistered_endpoints_blocker(cov: dict, coverage_enforced: bool) -> str | None:
    """Flag write endpoints (POST/PUT/PATCH) registered with NO params — they generated
    only cross-cutting cells and ZERO per-parameter injection coverage. A body-bearing
    method with no body params is almost always an under-registration (the params were
    dropped at registration), unlike a static GET page which legitimately has none — so
    this stays high-precision. Advisory: follows enforce_coverage, never deadlocks local."""
    return _rows._first(_rows.underregistered_rows(cov, coverage_enforced))

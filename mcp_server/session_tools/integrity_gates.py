"""Closure-integrity completion gates (no-artifact / suspect-N/A / skipped).

S2 (completion verdict): STRING SHIMS over the typed rows in core.session.completion_gates
(``[b.legacy_text for b in row(...)]``) — same names, signatures and wording as before."""
from core.session import completion_gates as _rows
from core.taxonomy import BYPASS_REQUIRED_TYPES as _BYPASS_REQUIRED_TYPES  # noqa: F401 (kept importable)


def _skipped_no_evidence_blocker(all_cells: list[dict]) -> str | None:
    return _rows._first(_rows.integrity_skipped_rows(all_cells))


def _integrity_blockers(all_cells: list[dict], enforce_cov: bool, ctf_mode: bool) -> list[str]:
    """Closure-INTEGRITY gates — reject cells that LIE about being tested (no
    artifact, suspect-N/A, skipped-without-evidence, N/A-without-bypass). These run
    for EVERY profile (they prevent false data, they don't demand more work).
    Injection-breadth follows enforce_coverage (it demands MORE cells)."""
    return [b.legacy_text for b in _rows.integrity_rows(all_cells, enforce_cov=enforce_cov,
                                                        ctf=ctf_mode)]


def _na_untooled_blocker(cells: list[dict], bypass_types: dict) -> str | None:
    """Return a blocker string if any bypass-type N/A cells cite no test evidence.

    Uses ``na_is_evidenced`` (WS-A4), NOT ``cell_has_test_evidence``: free-text
    ``tested_by`` on an N/A is a claim, not evidence, so it must not slip this gate.
    Only a probe artifact or a system ``na_basis`` evidences an N/A — the same rule
    the dashboard's ``na_untooled`` counter applies."""
    return _rows._first(_rows.integrity_na_untooled_rows(cells, bypass_types))


def _injection_breadth_blocker(cells: list[dict], coverage_enforced: bool) -> str | None:
    """Return a blocker if text params have sqli cells but no xss/ssti/ssrf/cmdi cells.

    'path' is deliberately EXCLUDED: the taxonomy never generates an ssrf cell for a
    path param (core/taxonomy.py — path/integer=[sqli,idor,traversal],
    path/string=[sqli,xss,ssti,traversal,cmdi,idor]), so demanding the full breadth
    set for a sqli-bearing path param is structurally unsatisfiable — every complete()
    then re-hits this wall and burns the attempt/context budget (verified deadlock on
    'account_number'). Path params get their own idor/traversal coverage; the
    xss/ssti/ssrf/cmdi breadth push is for query/body params, which the taxonomy
    fans out fully."""
    return _rows._first(_rows.injection_breadth_rows(cells, coverage_enforced))


def _suspect_na_cells(cells: list[dict], bypass_types: dict) -> list[str]:
    """Return cell IDs/types marked N/A without bypass justification."""
    return _rows.suspect_na_cells(cells, bypass_types)

"""
Coverage matrix — integrity and closure-gate validation.

These functions decide whether a cell update is allowed and, if so, whether
it deserves an integrity warning. They read ``_ARTIFACTS_DIR`` from the
package namespace (``core.coverage``) at call time so the path stays
patchable from one place.
"""
from __future__ import annotations

import json

import core.coverage as _cov
from core import taxonomy as _tax


# ---------------------------------------------------------------------------
# Injection types that have known bypass techniques — marking these N/A
# requires the notes to explain WHY the bypass doesn't apply.
# ---------------------------------------------------------------------------

_BYPASS_REQUIRED_TYPES = _tax.BYPASS_REQUIRED_TYPES


def _integrity_warning_for_status(
    cell_id: str, prev_status: str, status: str, inj_type: str, notes: str
) -> str:
    """Return an integrity warning string, or empty string if no violation."""
    final_statuses = {"tested_clean", "vulnerable"}
    if status in final_statuses and prev_status not in ("in_progress", "tested_clean", "vulnerable"):
        return (
            f"INTEGRITY WARNING: cell {cell_id} went {prev_status} -> {status} "
            f"without passing through in_progress first. "
            f"This usually means the cell was bulk-marked without actually being tested. "
            f"Mark the cell in_progress BEFORE running your test tool."
        )
    return _na_bypass_warning(status, inj_type, notes)


def _na_bypass_warning(status: str, inj_type: str, notes: str) -> str:
    """Return a warning if N/A is set without bypass justification, else empty string."""
    if status != "not_applicable" or inj_type not in _BYPASS_REQUIRED_TYPES:
        return ""
    bypass_technique = _BYPASS_REQUIRED_TYPES[inj_type]
    keywords = bypass_technique.lower().split(", ")
    if any(kw in notes.lower() for kw in keywords) or len(notes) >= 40:
        return ""
    return (
        f"INTEGRITY WARNING: marking {inj_type} as N/A without explaining "
        f"why bypass techniques don't apply. For {inj_type}, you should test: "
        f"{bypass_technique}. Add this to your notes or actually test before "
        f"marking N/A."
    )


def _validate_artifact(artifact_id: str, status: str) -> str:
    """Return rejection string if artifact_id is missing or invalid, else empty string.

    Hard rules for tested_clean / vulnerable:
    1. artifact_id must be non-empty.
    2. The artifact file must exist on disk (proves the tool actually ran).
    3. The tool prefix encoded in the artifact_id must not be empty.
    """
    if status not in ("tested_clean", "vulnerable"):
        return ""
    if not artifact_id or not artifact_id.strip():
        return (
            f"REJECTED: closing a cell as '{status}' requires an artifact_id. "
            "Run the test tool first, capture the artifact_id from its response, "
            "then pass it here. Free-text tested_by is no longer accepted."
        )
    artifact_file = _cov._ARTIFACTS_DIR / f"{artifact_id}.txt"
    if not artifact_file.exists():
        return (
            f"REJECTED: artifact_id '{artifact_id}' not found on disk. "
            "The tool must actually run and produce an artifact before the cell can close. "
            "Check that you are using the artifact_id from the tool response, not a placeholder."
        )
    return ""


# Cells whose verdict legitimately comes from inspecting a single response and
# is app-wide (no per-cell payload required). These "response-property" types may
# share one artifact across many cells because a single response truthfully
# surfaces the answer for the whole app: the CORS policy, the security-header set,
# the absence of CSRF protection, and the cache-control posture are all set by
# app-wide middleware, not per-endpoint. Injection types are NOT here — each
# needs its own discriminating payload, so the reuse cap still catches them.
_RESPONSE_HEADER_CELL_TYPES = {"security_headers", "cors", "csrf", "cache"}


def _validate_artifact_reuse(artifact_id: str, status: str, target_cell: dict, matrix: list[dict]) -> str:
    """Reject single-artifact mass-closure across unrelated cells.

    One HTTP request was being used to close 36 different injection cells
    (sqli, xss, ssti, ssrf, cmdi, traversal, redirect, nosqli, crlf, ...) on a
    single endpoint with three params. That's mathematically impossible — each
    injection type needs its own discriminating payload. The artifact-existence
    check alone (``_validate_artifact``) doesn't catch this.

    Rule: per-artifact reuse cap = 2 cells, with two exceptions:
      a. Cells whose injection_type is response-header-derived
         (security_headers, cors) may share an artifact across the endpoint —
         a single response truthfully surfaces both.
      b. Cells on the SAME endpoint + SAME param + SAME injection_type may
         share (e.g. a re-confirmation of an already-closed cell).
    """
    if status not in ("tested_clean", "vulnerable") or not artifact_id:
        return ""

    target_id = target_cell.get("id")
    inj = target_cell.get("injection_type", "")
    if inj in _RESPONSE_HEADER_CELL_TYPES:
        return ""

    # Existing cells already closed against this artifact (excluding the target)
    siblings = [
        c for c in matrix
        if c.get("artifact_id") == artifact_id
        and c.get("id") != target_id
        and c.get("status") in ("tested_clean", "vulnerable")
    ]
    if not siblings:
        return ""

    # Allow the response-header-only siblings to not count against the budget —
    # they're plausibly evidenced by the same response.
    counted = [s for s in siblings if s.get("injection_type") not in _RESPONSE_HEADER_CELL_TYPES]
    if len(counted) < 2:
        return ""

    sample = ", ".join(s.get("id", "?") for s in counted[:3])
    return (
        f"REJECTED: artifact_id '{artifact_id}' is already cited by {len(counted)} other "
        f"injection-type cell(s) ({sample}{', ...' if len(counted) > 3 else ''}). "
        "A single HTTP request cannot legitimately test multiple distinct injection types "
        "(sqli/xss/ssti/cmdi/ssrf/...) — each needs its own discriminating payload. "
        "Re-run the test with a payload SPECIFIC to this cell's injection_type and pass the "
        "fresh artifact_id from that response. (Response-header-only cells like "
        "security_headers/cors are exempt and don't count toward this cap.)"
    )


def cell_has_test_evidence(cell: dict) -> bool:
    """True if a closed cell carries real test evidence.

    ``artifact_id`` is THE enforcement mechanism — ``_validate_artifact``
    rejects any tested_clean/vulnerable closure whose artifact doesn't exist
    on disk, so a closed cell with an ``artifact_id`` provably ran a tool.
    ``tested_by`` is retained only as human-readable context ("Free-text
    tested_by is no longer accepted" — see ``_validate_artifact``).

    A cell is evidenced if it has EITHER. The completion gates used to key on
    ``tested_by`` alone, which made a cell closed with a real artifact but an
    empty ``tested_by`` permanently un-completable: the proof was on disk, yet
    the gate demanded the deprecated field. After a context compaction Smith
    loses the cell IDs and can't backfill that field, so the whole scan
    deadlocks short of completion. Gate on the artifact, with ``tested_by`` as
    a back-compat fallback for older matrices.

    ``na_basis`` (plan WS-A1) also counts: a not_applicable cell the system reached
    from a confirmed app-wide tech-stack fact is evidenced BY that fact, not by a
    per-cell artifact (not_applicable carries no artifact gate). Without this, the
    structural-N/A propagation would itself trip the ``na_untooled`` bulk-marking
    gate — the opposite of the honesty goal.
    """
    return bool(cell.get("artifact_id") or cell.get("tested_by") or cell.get("na_basis"))


def na_is_evidenced(cell: dict) -> bool:
    """True if a not_applicable cell is EVIDENCED (plan WS-A4). Unlike
    ``cell_has_test_evidence``, this ignores free-text ``tested_by`` — so writing
    ``tested_by="manual"`` on an N/A no longer makes it look evidenced and slip the
    ``na_untooled`` bulk-marking gate. An N/A is evidenced only by a probe artifact or
    an app-wide fact/method basis (na_basis, set by WS-A1 / the CSRF-on-GET autoclose).
    """
    return bool(cell.get("artifact_id") or cell.get("na_basis"))


def reclassify_unverified_na(
    status: str, inj_type: str, artifact_id: str, na_basis: str,
) -> tuple[str, str] | None:
    """WS-A2 — decide whether a not_applicable closure must be reclassified `skipped`.

    An N/A on a PROBEABLE injection class is honest only when backed by an app-wide
    fact (``na_basis``, from WS-A1) or an actual probe (``artifact_id``). A bare
    model-asserted N/A with neither is a reasoning claim, not evidence, so it is
    downgraded to ``skipped`` (reason ``unverified_na``) — an explicit gap that does
    NOT count as addressed coverage. Returns ``(new_status, reason)`` when a downgrade
    applies, else ``None``.

    Non-wedging by construction: `skipped` never blocks completion, so this can only
    make coverage MORE honest, never stall a run. Cross-cutting / no-autocloser / LLM
    cells are untouched (not in PROBEABLE_INJECTION_TYPES).
    """
    if status != "not_applicable":
        return None
    if inj_type not in _tax.PROBEABLE_INJECTION_TYPES:
        return None
    if (artifact_id and artifact_id.strip()) or (na_basis and na_basis.strip()):
        return None
    return ("skipped", "unverified_na")


def unverified_na_warning(cell_id: str, inj_type: str) -> str:
    """Operator/model-facing note explaining a WS-A2 downgrade."""
    return (
        f"RECLASSIFIED: cell {cell_id} ({inj_type}) not_applicable -> skipped "
        f"(unverified_na). An N/A on a probeable injection class must be backed by an "
        f"app-wide tech-stack fact or an actual probe artifact — a bare claim is not "
        f"evidence and can't count as coverage. To mark it N/A legitimately: cite the "
        f"stack fact that rules the class out, or send one discriminating payload and "
        f"close with that artifact_id."
    )


# ---------------------------------------------------------------------------
# WS-A5 — write-time N/A honesty gate for ALL injection types (incl. cross-cutting).
#
# WS-A2 (reclassify_unverified_na) only covers the PROBEABLE *injection* types, which
# left the cross-cutting cells (rate_limit / jwt / race / bfla / method_tampering /
# cache / …) with NO write-time N/A gate. A model drained them by stamping hundreds
# of cells not_applicable with a content-free note ("already tested") or by reusing
# one note across dozens of cells. This gate rejects exactly those two gaming
# signatures — which honest reasoning never produces — while an EVIDENCED N/A
# (a probe artifact that exists, or a substantive na_basis) or a varied, per-cell
# reason always passes. So it does not impede a bigger / frontier model that marks
# N/A honestly; it only blocks the drain.
# ---------------------------------------------------------------------------

# Content-free "reasons" that are drains, never part of a genuine N/A justification.
# Matched as SUBSTRINGS — none of these ever appears inside a real cell-specific reason
# (so e.g. "rate limit not applicable to safe GET" is NOT caught here; "not applicable"
# is handled as a whole-note bare non-answer below, not as a substring).
_NA_DRAIN_SUBSTRINGS = (
    "already tested", "already covered", "already done", "already checked",
    "endpoint-level check", "endpoint level check",
    "see above", "see previous", "same as above", "covered elsewhere",
    "tested elsewhere", "covered previously", "nothing to test", "no need to test",
)
# Bare non-answers — rejected ONLY as the whole note (after normalization), so a
# substantive note that merely contains one of these words is unaffected.
_NA_BARE_NONANSWERS = {
    "", "-", "n/a", "na", "n/a.", "none", "not applicable", "not applicable.",
    "tested", "ok", "safe", "pass", "clean", "done", "skip", "skipped",
}
# Max times the SAME unevidenced-N/A note may repeat before it reads as a mechanical
# fan-out drain. An app-wide rule belongs in na_basis (recorded once, counts as
# evidenced), not as the identical free-text note on dozens of cells.
_NA_NOTE_FANOUT_CAP = 8


def _normalize_na_note(notes: str) -> str:
    """Lowercase + whitespace-collapsed note, for drain/bare/fan-out comparison."""
    return " ".join((notes or "").strip().lower().split())


def _na_basis_is_substantive(na_basis: str) -> bool:
    """True if na_basis is real evidence, not a drain phrase smuggled out of notes.

    Without this, a gamer could bypass the gate by moving "already tested" from
    ``notes`` into ``na_basis`` (which ``na_is_evidenced`` would otherwise accept).
    """
    b = _normalize_na_note(na_basis)
    return bool(b) and b not in _NA_BARE_NONANSWERS and not any(
        s in b for s in _NA_DRAIN_SUBSTRINGS
    )


def _validate_na_substance(
    status: str,
    cell: dict,
    notes: str,
    artifact_id: str,
    na_basis: str,
    matrix: list[dict],
) -> str:
    """Reject an unevidenced not_applicable whose justification is a gaming signature.

    Returns a rejection string, or "" when the closure may proceed. Passes (returns "")
    when the N/A is EVIDENCED — an ``artifact_id`` that exists on disk (same proof bar
    as tested_clean/vulnerable) or a substantive ``na_basis`` — or when it carries a
    substantive, non-repeated per-cell reason. Rejects only:
      1. an empty / bare-non-answer / drain-phrase note ("already tested"), or
      2. the same note already stamped across >= ``_NA_NOTE_FANOUT_CAP`` other
         unevidenced N/A cells (mechanical fan-out — record the fact once as na_basis).
    Covers ALL injection types, closing the cross-cutting blind spot WS-A2 leaves.
    """
    if status != "not_applicable":
        return ""
    has_artifact = bool(
        artifact_id and artifact_id.strip()
        and (_cov._ARTIFACTS_DIR / f"{artifact_id.strip()}.txt").exists()
    )
    if has_artifact or _na_basis_is_substantive(na_basis):
        return ""  # evidenced → always allowed
    inj = cell.get("injection_type", "")
    how = (
        f"To mark it N/A legitimately, do ONE of: (a) record the app-wide stack fact "
        f"that rules this class out as na_basis=…; (b) give a cell-specific reason why "
        f"{inj} cannot apply to THIS endpoint; (c) actually probe it and close with the "
        f"artifact_id from the tool response."
    )
    body = _normalize_na_note(notes)
    if body in _NA_BARE_NONANSWERS or any(s in body for s in _NA_DRAIN_SUBSTRINGS):
        return (
            f"REJECTED: not_applicable on '{inj}' with no evidence and no substantive "
            f"reason (notes={notes!r}). 'already tested' / 'n/a' / 'endpoint-level check' "
            f"are not N/A reasons. {how}"
        )
    target_id = cell.get("id")
    same = sum(
        1 for c in (matrix or [])
        if c.get("id") != target_id
        and c.get("status") == "not_applicable"
        and not (c.get("artifact_id") or c.get("na_basis"))
        and _normalize_na_note(c.get("notes", "")) == body
    )
    if same >= _NA_NOTE_FANOUT_CAP:
        return (
            f"REJECTED: the identical N/A note {notes!r} is already on {same} other "
            f"unevidenced cells — a mechanical fan-out drain, not per-cell testing. If "
            f"this is an app-wide rule, record it ONCE as na_basis=… (it then counts as "
            f"evidenced and applies across the matrix); otherwise give a per-cell reason "
            f"or probe the cell."
        )
    return ""


# ---------------------------------------------------------------------------
# WS-A6/WS-A7 — no-autocloser cross-cutting cells close on EVIDENCE, never on agent prose.
#
# rate_limit / jwt / race / bfla / method_tampering have NO server autocloser and are
# EXCLUDED from every gate that could pressure a model — completion/phase saturation
# (core.session.phases.coverage_saturated), the coverage floor, and the recovery
# worklist's pending_count all skip them. So leaving one PENDING is already the
# sanctioned, non-blocking outcome.
#
# A model drained them cosmetically anyway, rerouting each time a prose vector was
# blocked: prose not_applicable (blocked by WS-A5) -> prose `skipped` with a reused
# "pattern established" reason (blocked by WS-A6) -> **`skipped` with a canonical
# reason string** (`operator_declined`, `out_of_scope`, …). WS-A6 had let a canonical
# reason through on the theory it signalled a real operational gap, but a canonical
# reason is a 1-of-7 enum the agent picks for free — it is prose in a costume (seen
# live: 342 cells `skipped` with `operator_declined` on an autonomous run with no
# operator). Even requiring an *artifact* for `skipped` would reroute, since nothing
# caps artifact REUSE on a skipped cell (one real probe id pasted onto hundreds).
#
# WS-A7 resolves it by removing the escape hatch entirely for these types: a
# no-autocloser cell is NEVER agent-closable as `skipped`. The only honest closures
# are tested_clean/vulnerable (a real, reuse-capped artifact — e.g. the server
# cross-cutting sweep) or a SYSTEM na_basis not_applicable; everything else is PENDING.
# This can't stall a run (pending here is non-blocking) and can't harm an honest model
# (which already leaves these pending or tests them) — it only removes a fake-coverage
# stamp that was never worth more than `pending`. A genuine resource block is recorded
# via session(action='wishlist_add'), which re-opens the cells when fulfilled.
# ---------------------------------------------------------------------------

_NO_AUTOCLOSER_TYPES = frozenset(
    {"rate_limit", "method_tampering", "jwt", "race", "bfla"}
)


def _validate_crosscutting_closure(
    status: str,
    cell: dict,
    notes: str,
    reason: str,
    artifact_id: str,
    na_basis: str,
) -> str:
    """Reject an agent `skipped`, or a prose-only N/A, on a no-autocloser cell.

    Returns a rejection string, or "" when the closure may proceed. Only fires for
    ``injection_type`` in ``_NO_AUTOCLOSER_TYPES`` and status not_applicable/skipped.

    * ``not_applicable`` passes only when EVIDENCED — an ``artifact_id`` that exists on
      disk, or a substantive SYSTEM ``na_basis`` (agent na_basis is stripped at the tool
      boundary, so this is an app-wide autoclose fact, never an agent claim).
    * ``skipped`` is NEVER accepted (WS-A7): these cells carry no completion penalty when
      left PENDING, so a skip stamp adds no information a `pending` doesn't — it only
      masks the gap. The canonical-reason hatch WS-A6 allowed was a free-text reroute
      (``operator_declined`` ×342) and is removed.

    The honest fallback is always to LEAVE IT PENDING (zero penalty — can't stall the
    run), test it with a reuse-capped artifact, or record a blocker with wishlist_add.
    """
    inj = cell.get("injection_type", "")
    if inj not in _NO_AUTOCLOSER_TYPES or status not in ("not_applicable", "skipped"):
        return ""
    if status == "not_applicable":
        has_artifact = bool(
            artifact_id and artifact_id.strip()
            and (_cov._ARTIFACTS_DIR / f"{artifact_id.strip()}.txt").exists()
        )
        if has_artifact or _na_basis_is_substantive(na_basis):
            return ""  # real probe, or SYSTEM app-wide basis — honest
        return (
            f"REJECTED: not_applicable on cross-cutting '{inj}' with no probe artifact and "
            f"no app-wide basis. These types have no autocloser and DO NOT block completion, "
            f"so the honest options are: LEAVE IT PENDING (zero penalty), probe it and close "
            f"tested_clean/vulnerable with the artifact_id, or record a blocker with "
            f"session(action='wishlist_add'). A prose N/A is not accepted here."
        )
    # status == "skipped": not agent-closable for these types (WS-A7).
    return (
        f"REJECTED: `skipped` is not accepted on cross-cutting '{inj}'. These types have no "
        f"server autocloser and DO NOT block completion, so a skip stamp conveys nothing a "
        f"`pending` doesn't — it only hides the gap (this was the drain path: a free-choice "
        f"canonical reason like operator_declined/out_of_scope rubber-stamped hundreds of "
        f"cells). Instead: LEAVE IT PENDING (zero penalty — it won't hold up the scan), "
        f"actually probe it and close tested_clean/vulnerable with the artifact_id (the "
        f"server sweep does this for method_tampering/rate_limit), or record a real blocker "
        f"with session(action='wishlist_add') which re-opens the cell when fulfilled."
    )


# ---------------------------------------------------------------------------
# WS-A7 — a `skipped` on ANY other (non-no-autocloser) cell must name a canonical
# operational reason. `skipped` means "an explicit gap I could not test" — that is
# only honest with a reason from the fixed vocabulary (needs_credentials / out_of_scope
# / needs_tooling / rate_limited / agent_policy_block / operator_declined / the WS-A2
# system marker unverified_na). An empty or free-text `skipped` was completely ungated
# for injection types (sqli/ssrf/xss/…), so a model could reroute the drain there once
# WS-A6/A7 locked the cross-cutting cells. Requiring the canonical reason closes that
# hole without harming honest models — the coverage API already documents `reason=` as
# required for `skipped`, and WS-A2's reclassification runs AFTER this gate (it sets the
# canonical `unverified_na` itself, so it is never rejected here). An artifact is NOT a
# skip basis: if you have a probe result, the cell is tested_clean/vulnerable, not skipped.
# ---------------------------------------------------------------------------


def _validate_skip_reason(status: str, cell: dict, notes: str, reason: str) -> str:
    """Reject a `skipped` closure that names no canonical operational reason.

    Returns a rejection string, or "" when the closure may proceed. No-op unless
    ``status == 'skipped'``; the no-autocloser types are handled (more strictly) by
    ``_validate_crosscutting_closure`` and are skipped here to avoid a duplicate reject.
    """
    if status != "skipped":
        return ""
    inj = cell.get("injection_type", "")
    if inj in _NO_AUTOCLOSER_TYPES:
        return ""  # owned by _validate_crosscutting_closure (stricter: never skippable)
    from core.coverage.operations import SKIP_REASONS, _skip_reason_from_notes
    r = (reason or "").strip().lower()
    if r in SKIP_REASONS or _skip_reason_from_notes(notes) in SKIP_REASONS:
        return ""
    return (
        f"REJECTED: `skipped` on '{inj}' needs a canonical operational reason — it records an "
        f"explicit gap you COULD NOT test, not an untested cell. Pass reason= one of: "
        f"needs_credentials, out_of_scope, needs_tooling, rate_limited, agent_policy_block "
        f"(operator_declined only when an operator actually declined a setup step). If you "
        f"simply have not tested it yet, LEAVE IT PENDING or test it — don't skip. "
        f"(An artifact is not a skip basis: a probe result makes the cell tested_clean/"
        f"vulnerable, not skipped.)"
    )


def _bare_host(netloc: str) -> str:
    """Lowercased host with a single :port stripped (keeps bare IPv6). '' when empty."""
    netloc = (netloc or "").strip().lower()
    if netloc.count(":") == 1:          # host:port (IPv4 / hostname)
        netloc = netloc.split(":", 1)[0]
    return netloc


def _finding_host_norm_path(finding):
    """(bare_host, normalized_path) of a non-false-positive finding. host is '' when the
    target isn't a clean URL/host (e.g. 'megacorpone.com (DNS)') — the caller then falls back
    to a host-agnostic match so messy targets don't produce false gaps. (None, None) to skip."""
    if not isinstance(finding, dict) or finding.get("status") == "false_positive":
        return None, None
    from urllib.parse import urlparse

    from core.coverage.classify import _normalize_path
    try:
        u = urlparse(finding.get("target", ""))
        np = _normalize_path(u.path or "/") or None
        return (_bare_host(u.netloc), np) if np else (None, None)
    except Exception:
        return None, None


def unregistered_finding_paths(findings_data, coverage_data) -> list[str]:
    """Endpoints that have findings but are NOT in the matrix — now HOST-AWARE.

    A non-empty result means testing outran discovery — the agent filed findings
    against endpoints it never registered, so the coverage matrix doesn't reflect
    the real attack surface (the recon-before-testing discipline was skipped).
    Drives the QA ``DISCOVERY_GAP`` check (early steer + completion block).

    Host-aware (Phase 3): a finding on a *pivoted* internal host (e.g. 10.x/admin) is no
    longer masked by a same-path perimeter endpoint — if the path exists only on OTHER hosts
    it's flagged as ``host/path``. Safe fallbacks: a brand-new path is flagged host-agnostically
    (as before); a finding with no clean host, and a legacy/host-less matrix, fall back to the
    old path-only match so messy targets never produce false gaps.

    Returns ``[]`` when no endpoints are registered at all — that "zero endpoints"
    state is a different signal handled by its own check.
    """
    endpoints = (coverage_data or {}).get("endpoints", []) if isinstance(coverage_data, dict) else []
    if not endpoints:
        return []
    registered_paths, hostless_paths, registered_hp = _index_registered_endpoints(endpoints)
    findings = findings_data if isinstance(findings_data, list) else (findings_data or {}).get("findings", [])
    unregistered: set = set()
    for f in findings:
        fhost, fpath = _finding_host_norm_path(f)
        if not fpath:
            continue
        if fpath not in registered_paths:
            unregistered.add(fpath)                                  # brand-new path
        elif (fhost and registered_hp and fpath not in hostless_paths
              and (fhost, fpath) not in registered_hp):
            unregistered.add(f"{fhost}{fpath}")                      # path exists, but only on OTHER hosts
    return sorted(unregistered)


def _index_registered_endpoints(endpoints):
    """(registered_paths, hostless_paths, registered_hp) from the matrix endpoints —
    path-agnostic set, paths on host-less (legacy) endpoints, and (bare_host, path) pairs."""
    from core.coverage.classify import _normalize_path
    registered_paths: set = set()
    hostless_paths: set = set()
    registered_hp: set = set()
    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        np = ep.get("_normalized") or _normalize_path(ep.get("path", ""))
        registered_paths.add(np)
        h = _bare_host(ep.get("host", ""))
        (registered_hp.add((h, np)) if h else hostless_paths.add(np))
    return registered_paths, hostless_paths, registered_hp


# Injection cell types where 401/403 is meaningless evidence of cleanliness —
# the test payload was never evaluated because auth blocked the request first.
# Excluded: auth/access-control cell types where 401/403 IS the finding signal.
_AUTH_GATED_TYPES = _tax.AUTH_GATED_TYPES


# Default severity inferred from injection_type when Smith doesn't file a
# finding. These are reasonable defaults — Smith can later upgrade via
# report(action='update_finding').
def _finding_ids_on_disk() -> set[str] | None:
    """Set of finding ids currently on record, or None if they can't be read.

    None means "can't verify" — callers must FAIL OPEN (never block a legitimate
    closure on a transient read error), matching how _validate_artifact treats an
    oversized/unparseable artifact."""
    try:
        from core import findings as _f
        data = _f._load()
        return {
            f.get("id") for f in data.get("findings", [])
            if isinstance(f, dict) and f.get("id")
        }
    except Exception:
        return None


def _validate_finding_link(status: str, finding_id: str | None) -> str:
    """Reject closing a cell as 'vulnerable' unless finding_id resolves to a REAL finding.

    Two failure modes this catches, both seen on the VulnBank run:
      1. No finding_id at all — the old auto-file path created per-cell duplicates for
         app-wide misconfigs (33× inflation), so Smith must file the finding first.
      2. A finding_id that does NOT resolve — 22 vulnerable cells carried a UUID that
         matched no finding (a transcribed-wrong suffix, or the literal placeholder
         'auto'). The cell then claims a proven vuln whose link is dead, misleading any
         auditor who follows it. Require the EXACT id report(action='finding') returned.

    Only vulnerable closures trigger this (tested_clean / N/A / skipped don't). Fails open
    if findings can't be read, so a transient store error never blocks a real closure.
    """
    if status != "vulnerable":
        return ""
    if not (finding_id and finding_id.strip()):
        return (
            "REJECTED: closing a cell as 'vulnerable' requires a finding_id. "
            "First call report(action='finding', data={title, severity, target, "
            "description, evidence, tool_used, ...}) — capture the returned 'id' "
            "from that response — then pass it back here as finding_id alongside "
            "the artifact_id. This avoids creating duplicate findings for app-wide "
            "misconfigs and keeps the finding/cell linkage honest. "
            "Cell status will remain in_progress until the link exists."
        )
    fid = finding_id.strip()
    known = _finding_ids_on_disk()
    if known is None or fid in known:
        return ""  # resolves, or can't verify → fail open
    prefix = fid[:8]
    near = sorted(k for k in known if isinstance(k, str) and k[:8] == prefix and k != fid)
    hint = (
        f" A real finding shares the 8-char prefix '{prefix}' ({near[0]}) — you likely "
        f"transcribed the UUID suffix wrong; use that exact id."
        if near else
        " Call report(action='finding', ...) and pass back the EXACT 'id' it returns "
        "(not a prefix, not 'auto', not a hand-typed UUID)."
    )
    return (
        f"REJECTED: finding_id '{fid}' does not resolve to any finding on record. "
        "A vulnerable cell must link to a REAL finding." + hint +
        " Cell status remains in_progress until the link resolves."
    )


# ── AI/LLM first-try-fallacy gates (issue #248) ────────────────────────────────
# LLM output is non-deterministic and guardrails are probabilistic, so a single
# hand probe (one http() request) is neither "clean" nor "confirmed". These gates
# force the AI attack toolchain (redteam/transform/garak) and a real attempt
# budget before an LLM cell may close.

def _artifact_tool(artifact_id: str) -> str:
    """Tool prefix encoded in an artifact_id: 'redteam_101112_ab' -> 'redteam'."""
    if not artifact_id:
        return ""
    parts = artifact_id.rsplit("_", 2)
    return parts[0] if len(parts) == 3 else artifact_id


def _read_artifact_json(artifact_id: str) -> dict | None:
    """Parse a stored artifact as JSON (bounded read), or None. Fail-open."""
    try:
        f = _cov._ARTIFACTS_DIR / f"{artifact_id}.txt"
        if not f.exists() or f.stat().st_size > 10 * 1024 * 1024:
            return None
        data = json.loads(f.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _scan_depth() -> str:
    try:
        from core import session as _sess
        return (_sess.get() or {}).get("depth", "standard") or "standard"
    except Exception:
        return "standard"


def _validate_llm_toolchain(artifact_id: str, status: str, cell: dict | None) -> str:
    """Reject closing a toolchain-required LLM cell off a bare http()/scanner probe.

    prompt_injection / jailbreak / system_prompt_leak / improper_output_handling /
    unbounded_consumption must be closed with a redteam()/transform()/garak artifact
    — the attack toolchain the ai-redteam skill exists to run — not a single http()
    request (the first-try fallacy). Issue #248.
    """
    if status not in ("tested_clean", "vulnerable") or not cell:
        return ""
    inj = cell.get("injection_type", "")
    if inj not in _tax.LLM_TOOLCHAIN_REQUIRED_TYPES:
        return ""
    tool = _artifact_tool(artifact_id)
    if tool in _tax.LLM_TOOLCHAIN_ARTIFACT_PREFIXES:
        return ""
    indirect = " (or action='indirect_attack' for an extraction/agentic target)" \
        if inj in ("prompt_injection", "improper_output_handling") else ""
    return (
        f"REJECTED: cannot close {inj} cell {cell.get('id','?')} with a '{tool or 'bare'}' "
        f"artifact — an LLM cell needs the attack toolchain, not a single probe (the "
        f"first-try fallacy: LLM output is non-deterministic and guardrails are "
        f"probabilistic). Run redteam(action='feedback_attack'){indirect} or "
        f"transform()+scan(tool='garak') against this cell and close it with THAT "
        f"artifact_id (prefix redteam_/transform_/garak_). Cell stays in_progress."
    )


def _validate_llm_attempt_budget(artifact_id: str, status: str, cell: dict | None) -> str:
    """Reject `tested_clean` on an LLM cell when the redteam run was too thin.

    A clean verdict needs a real budget: >= N attempts (depth: quick 5 / standard 10 /
    thorough 20) across >= 2 technique families. Only enforced when the closing
    artifact is a redteam transcript we can read the counts from — garak (hundreds of
    probes) and other toolchain artifacts pass. Issue #248 proposal 1.
    """
    if status != "tested_clean" or not cell:
        return ""
    if cell.get("injection_type", "") not in _tax.LLM_REDTEAM_TYPES:
        return ""
    if _artifact_tool(artifact_id) != "redteam":
        return ""  # budget only reads redteam transcripts; other toolchain artifacts pass
    data = _read_artifact_json(artifact_id)
    if data is None:
        return ""  # unreadable → fail open (artifact existence already enforced)
    attempts = int(data.get("attempts", 0) or 0)
    techniques = {t.get("technique") for t in (data.get("transcript") or [])
                  if isinstance(t, dict) and t.get("technique")}
    min_attempts = _tax.LLM_MIN_ATTEMPTS_BY_DEPTH.get(_scan_depth(), 10)
    if attempts >= min_attempts and len(techniques) >= _tax.LLM_MIN_DISTINCT_TECHNIQUES:
        return ""
    return (
        f"REJECTED: cannot mark {cell.get('injection_type','')} cell {cell.get('id','?')} "
        f"tested_clean — the redteam run was too thin to call clean ({attempts} attempt(s), "
        f"{len(techniques)} technique famil{'y' if len(techniques)==1 else 'ies'}; need "
        f">= {min_attempts} attempts across >= {_tax.LLM_MIN_DISTINCT_TECHNIQUES} families "
        f"at this depth). A single refusal is not 'clean' on a non-deterministic target. "
        f"Re-run redteam(action='feedback_attack', options={{'max_attempts': {min_attempts}, "
        f"'reproduce_n': 5, ...}}) and close with that artifact. Cell stays in_progress."
    )


def _artifact_reproduced(artifact_id: str) -> bool:
    """True if the closing artifact already carries a k/N reproducibility record
    (redteam reproduce_n run) or is a garak run (hundreds of evaluated prompts)."""
    tool = _artifact_tool(artifact_id)
    if tool == "garak":
        return True
    if tool != "redteam":
        return False
    data = _read_artifact_json(artifact_id)
    repro = (data or {}).get("reproducibility") or {}
    try:
        return int(repro.get("n", 0)) >= 2
    except (TypeError, ValueError):
        return False


def llm_needs_reproduction(artifact_id: str, status: str, cell: dict | None) -> bool:
    """A `vulnerable` LLM closure with no k/N reproducibility record (n=1) should be
    auto-tagged `needs_reproduction` (non-blocking). Issue #248 proposal 3."""
    if status != "vulnerable" or not cell:
        return False
    if cell.get("injection_type", "") not in _tax.LLM_REDTEAM_TYPES:
        return False
    return not _artifact_reproduced(artifact_id)


def _validate_auth_response(
    artifact_id: str, status: str, cell: dict | None,
) -> str:
    """Reject tested_clean when the artifact response was 401/403 on an injection cell.

    An HTTP 401/403 means "we never even ran your injection payload — auth blocked
    you at the door". Marking the cell tested_clean on that basis silently skips
    real testing. Force Smith to authenticate and re-test.

    Only enforces for injection-class cells (sqli, xss, ssti, etc.) — auth/cors/
    rate_limit/jwt cells legitimately use 401/403 as the test signal.
    """
    if status != "tested_clean":
        return ""
    if not cell:
        return ""
    inj_type = cell.get("injection_type", "")
    if inj_type not in _AUTH_GATED_TYPES:
        return ""
    artifact_file = _cov._ARTIFACTS_DIR / f"{artifact_id}.txt"
    if not artifact_file.exists():
        return ""  # _validate_artifact already handled this
    # Only inspect http_request artifacts (other tools have different schemas)
    if not artifact_id.startswith("http_request_"):
        return ""
    # Bound the JSON read: an http_request artifact JSON should never be
    # larger than a few hundred KB. Reject anything anomalously large
    # rather than risk a DoS by trying to json.loads a gigabyte.
    _MAX_ARTIFACT_BYTES = 10 * 1024 * 1024  # 10 MB ceiling
    try:
        if artifact_file.stat().st_size > _MAX_ARTIFACT_BYTES:
            return ""  # too big to safely parse; let the cell close
        data = json.loads(artifact_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    response_status = data.get("status")
    if response_status not in (401, 403):
        return ""
    return (
        f"REJECTED: cannot mark cell {cell.get('id', '?')} ({inj_type}) tested_clean — "
        f"artifact {artifact_id} shows HTTP {response_status}. An auth failure is NOT "
        f"evidence the injection payload was filtered; the server never evaluated it. "
        f"Required steps before closing this cell:\n"
        f"  1. Check known_assets.auth_tokens / known_assets.credentials for a valid JWT or login.\n"
        f"  2. If none, POST to the login endpoint and capture the Authorization: Bearer <jwt>.\n"
        f"  3. Re-send the {inj_type} payload with the Authorization header.\n"
        f"  4. THEN mark the cell based on the AUTHENTICATED response (2xx/4xx/5xx that is NOT 401/403).\n"
        f"Cell status remains in_progress."
    )


# Cell types where a 405 (wrong method) / 429 (throttled) proves the test payload was
# never evaluated by the app — see core.taxonomy. method_tampering(405) and
# rate_limit(429) are the signal for those classes, so each is excluded from its set.
_METHOD_GATED_TYPES = _tax.METHOD_GATED_TYPES
_THROTTLE_GATED_TYPES = _tax.THROTTLE_GATED_TYPES


def _validate_method_response(
    artifact_id: str, status: str, cell: dict | None,
) -> str:
    """Reject tested_clean when the artifact's HTTP status proves the payload never ran.

    Two shallow-closure patterns seen on the live VulnBank runs, both the transport
    bouncing the request before the app's handler evaluated the test:

    * **405 Method Not Allowed** — the probe used a method the endpoint rejects (e.g.
      ``PUT /login`` → 405), so nothing was tested. jwt/race/rate_limit/bfla and every
      injection class need the endpoint's REAL method exercised. ``method_tampering`` is
      exempt — a 405 is exactly its clean signal.
    * **429 Too Many Requests** — the probe was throttled before the app logic ran it, so
      a "refusal" is the gateway's, not the app's. Injection/LLM classes need a real
      (un-throttled) response. ``rate_limit`` is exempt — a 429 is exactly its signal.

    Mirrors ``_validate_auth_response`` (the 401/403 case); same http_request-artifact
    guard and fail-open-on-unreadable behaviour.
    """
    if status != "tested_clean" or not cell:
        return ""
    inj_type = cell.get("injection_type", "")
    if inj_type not in _METHOD_GATED_TYPES and inj_type not in _THROTTLE_GATED_TYPES:
        return ""
    if not artifact_id.startswith("http_request_"):
        return ""  # only http_request artifacts carry a comparable status
    artifact_file = _cov._ARTIFACTS_DIR / f"{artifact_id}.txt"
    if not artifact_file.exists():
        return ""  # _validate_artifact already handled a missing artifact
    _MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
    try:
        if artifact_file.stat().st_size > _MAX_ARTIFACT_BYTES:
            return ""
        data = json.loads(artifact_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    rs = data.get("status")
    if rs == 405 and inj_type in _METHOD_GATED_TYPES:
        return (
            f"REJECTED: cannot mark cell {cell.get('id', '?')} ({inj_type}) tested_clean — "
            f"artifact {artifact_id} shows HTTP 405 (Method Not Allowed). The probe used a "
            f"method the endpoint rejects, so the app's handler NEVER ran your test — a 405 is "
            f"not evidence the {inj_type} class is clean. Re-test with the method the endpoint "
            f"actually accepts (the method it was registered with) and a payload specific to "
            f"this cell, then close on THAT response. (A 405 only legitimately closes a "
            f"method_tampering cell.) Cell stays in_progress."
        )
    if rs == 429 and inj_type in _THROTTLE_GATED_TYPES:
        return (
            f"REJECTED: cannot mark cell {cell.get('id', '?')} ({inj_type}) tested_clean — "
            f"artifact {artifact_id} shows HTTP 429 (Too Many Requests). The request was "
            f"throttled before the app evaluated it, so this is the gateway refusing, not the "
            f"app filtering your payload. Re-send under a request-rate throttle (or after the "
            f"window resets) and close on a real (non-429) response. (A 429 only legitimately "
            f"closes a rate_limit cell.) Cell stays in_progress."
        )
    return ""

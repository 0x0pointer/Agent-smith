"""Completion gate rows — one typed ``Blocker`` producer per blocker family (pure).

Every row is a pure function of explicit inputs (findings, cells, readiness, policy bits) and
returns ``list[Blocker]``. ``GATES`` adapts the rows to ``CompletionInputs`` in the legacy
collection order of the pre-refactor collector; ``completion.collect`` walks it.

C4 (facts, not tools): a row carries FACTS only — ``kind`` / ``key`` / ``count`` and ``evidence``
with ``untrusted`` flags on every target-derived value. It never carries wording: the rendered
line comes from ``BLOCKER_SPEC`` (the unmet rule and the discharging STATE, never a tool, action
or parameter) plus the fenced evidence, in ``mcp_server.session_tools.completion_render``. Rows
never write and never read live state: the ``mcp_server`` shell gathers. This module never imports
``mcp_server``.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Sequence

from core.session import phases as _ph
from core.session.completion import (FIX_FLAGS, SKIP_REASONS, Blocker, Collected,
                                     CompletionInputs, QaAlert, SurfaceGap, safe_qualifier)
from core.session.readiness import Evidence, Readiness, _is_high, owed_skills_by_gate

# Endpoint-default / cross-cutting cell types — closed by Phase 0 auto-close, NOT by the model
# mapping its exploitation findings. Excluded when checking that injection findings are reflected
# in the matrix. (mcp_server.session_tools.coverage_gates re-exports the SAME objects.)
CROSSCUTTING_CELL_TYPES = {
    "cors", "csrf", "security_headers", "cache",
    "rate_limit", "method_tampering", "jwt", "race", "bfla",
}
# Keywords that mark a finding as an injection-class exploit — one that SHOULD be reflected as a
# vulnerable injection cell in the matrix.
INJECTION_FINDING_KEYWORDS = (
    "sql inject", "sqli", "xss", "cross-site script", "ssti", "template inject",
    "command inject", "cmdi", "os command", "ssrf", "server-side request",
    "traversal", "path travers", "lfi", "rfi", "idor", "insecure direct object",
    "mass assign", "prototype pollut", "xxe", "nosql", "injection",
)
_WAF_KEYWORDS = ("403", "429", "waf", "blocked", "rate limit", "firewall")
_BREADTH_REQUIRED = {"xss", "ssti", "ssrf", "cmdi"}
_TEXT_PARAM_TYPES = {"query", "body_form", "body_json", "header", "cookie"}
_WEB_TOOLS = ("httpx", "spider", "ffuf", "nuclei")
_AI_TOOLS = ("garak", "transform")
_EVIDENCE_CAP = 25


def high_findings(findings_data: Mapping | None) -> list[dict]:
    """Non-false-positive high/critical findings — the readiness ``_is_high`` predicate (shared by
    the PoC / quality / adjudication rows)."""
    fd = findings_data if isinstance(findings_data, Mapping) else {}
    return [f for f in fd.get("findings", []) or [] if _is_high(f)]


def _finding_ev(f: dict) -> tuple[Evidence, ...]:
    return (Evidence("finding", str(f.get("id", "")), True),
            Evidence("title", str(f.get("title", "")), True))


# ── QA / skill gates / phase / deep-pivot / surface ─────────────────────────────────────

def qa_rows(alerts: Iterable[QaAlert]) -> list[Blocker]:
    out = []
    for a in alerts or ():
        ev = (Evidence("message", str(a.message), True),) + tuple(
            Evidence("ref", str(r), True) for r in a.refs)
        out.append(Blocker("qa_alert", f"qa:{a.code}", evidence=ev,
                           qualifier=safe_qualifier(a.code)))
    return out


COMPOSITION_CODE = "COMPOSITION_UNATTEMPTED"
QA_STALE = "qa_stale"        # degraded note prefix: '<prefix>:<code>' (the code is validated)
QA_PHANTOM = "qa_phantom"


def _open_bridge_refs(r: Readiness | None) -> tuple[set, set]:
    """The readiness bridge_open obligation keys and their BLOCKED finding ids. Readiness (whose
    bridges are phantom-filtered by ``phases.bridge_items``) is the authority on what is open."""
    keys: set = set()
    ids: set = set()
    if r is None:
        return keys, ids
    for o in r.owed(kind="bridge_open", blocking_only=False):
        keys.add(o.key)
        ids.update(str(e.value) for e in o.evidence if e.label == "blocked")
    return keys, ids


def _composition_open(a: QaAlert, r: Readiness | None) -> bool:
    """A COMPOSITION_UNATTEMPTED alert is dischargeable only while one of its refs (a bridge key,
    or a finding id) is still an open readiness bridge; an alert without refs (written before
    C5) blocks while ANY bridge is open."""
    keys, ids = _open_bridge_refs(r)
    if not keys:
        return False
    if not a.refs:
        return True
    return any(ref in keys or ref in ids for ref in a.refs)


def qa_gate(alerts: Iterable[QaAlert], r: Readiness | None) -> list[Blocker] | Collected:
    """The qa_alert GATES row. C5 ('qa_fresh'): an alert blocks only when the QA state is FRESH
    (written within ``QA_FRESH_S``) and — for COMPOSITION_UNATTEMPTED — not phantom (a ref is an
    open readiness bridge). A stale or phantom alert is reported as a degraded advisory note, so it
    stays visible but can no longer hold completion forever."""
    alerts = tuple(alerts or ())
    if not FIX_FLAGS.get("qa_fresh"):
        return qa_rows(alerts)
    keep, notes = [], []
    for a in alerts:
        code = safe_qualifier(a.code) or "?"
        if not a.fresh:
            notes.append(f"{QA_STALE}:{code}")
        elif a.code == COMPOSITION_CODE and not _composition_open(a, r):
            notes.append(f"{QA_PHANTOM}:{code}")
        else:
            keep.append(a)
    return Collected(qa_rows(keep), notes)


def skill_gate_rows(gates: Sequence | None, r: Readiness) -> list[Blocker]:
    """One blocker per session gate (session order) whose id has readiness ``skill_owed``
    obligations (non-deferred). The trigger is target-derived (fenced); the gate id is code-owned."""
    owed = owed_skills_by_gate(r)
    if not owed:
        return []
    out = []
    for gate in gates or []:
        if not isinstance(gate, dict):
            continue
        gid = str(gate.get("id", "") or "")
        missing = owed.get(gid)
        if not missing:
            continue
        # The gate id is code-owned but validated: an id that is not a safe qualifier is shown
        # as fenced evidence instead of in the tag.
        ev = (Evidence("gate", gid, not safe_qualifier(gid)),
              Evidence("trigger", str(gate.get("trigger", "")), True),
              *(Evidence("skill owed", s, False) for s in missing))
        out.append(Blocker("skill_gate", f"gate:{gid}", evidence=ev, count=len(missing),
                           qualifier=safe_qualifier(gid)))
    return out


def phase_open_rows(r: Readiness, *, operator_gated: bool = False) -> list[Blocker]:
    """ONE blocker for an unfinished Phase A / B (none in C) — one per phase so the condensed
    refund (blocker COUNT stability) is unaffected. On an operator-gated run only an operator
    advance moves the phase on, so the blocker is labelled operator-only (C9). The evidence names
    the owed obligation kinds; the renderer states the obligations themselves from the verdict's
    readiness (readiness_render, fenced)."""
    if r.phase == _ph.EXPLOIT:
        variant = "A"
    elif r.phase == _ph.COVERAGE:
        variant = "B"
    else:
        return []
    owed = r.owed(r.phase)
    kinds: list[str] = []
    for o in owed:
        if o.kind not in kinds:
            kinds.append(o.kind)
    return [Blocker("phase_open", f"phase:{r.phase}", variant=variant, count=len(owed),
                    evidence=tuple(Evidence("owed rule", k, False) for k in kinds),
                    discharger="operator" if operator_gated else None)]


PHASE_NOTHING_OWED = "phase_open:nothing_owed"


def phase_open_gate(inp: CompletionInputs) -> list[Blocker]:
    """The phase_open GATES row (C9). Operator-gated: the operator-only blocker. Otherwise a phase
    with NOTHING blocking owed is not a blocker — the agent could never discharge it (the phase
    moves on at the next saturation check) — so it is reported as a degraded note instead."""
    r = inp.readiness
    gated = bool(inp.policy.operator_gated)
    rows = phase_open_rows(r, operator_gated=gated)
    if rows and not gated and not r.owed(r.phase):
        return Collected((), (PHASE_NOTHING_OWED,))
    return rows


def deep_pivot_rows(pending: Sequence[str], reachable: bool) -> list[Blocker]:
    pend = [str(h) for h in pending or []]
    if not pend:
        return []
    return [Blocker("deep_pivot", "deep_pivot", count=len(pend),
                    evidence=(Evidence("pivot reachable", "yes" if reachable else "no", False),
                              *(Evidence("host", h, True) for h in pend[:_EVIDENCE_CAP])))]


def surface_rows(gap: SurfaceGap | None, nudged: str | None) -> list[Blocker]:
    """The bounded cover-before-complete nudge: once per distinct uncovered-surface fingerprint."""
    if gap is None or not gap.fingerprint or gap.fingerprint == nudged:
        return []
    if not gap.items:
        return []
    n = 0
    for e in gap.items:
        if e.label == "uncovered" and str(e.value).isdigit():
            n += int(e.value)
    n = n or sum(1 for e in gap.items if e.label == "instance")
    return [Blocker("surface_uncovered", f"surface:{gap.fingerprint}", evidence=gap.items,
                    count=max(1, n))]


# ── findings ────────────────────────────────────────────────────────────────────────────

def lead_rows(findings_data: Mapping | None) -> list[Blocker]:
    pending: list[tuple[dict, dict]] = []
    fd = findings_data if isinstance(findings_data, Mapping) else {}
    for f in fd.get("findings", []) or []:
        if f.get("status", "confirmed") == "false_positive":
            continue
        for lead in _ph.lead_dicts(f):
            if lead.get("status") == "pending":
                pending.append((f, lead))
    if not pending:
        return []
    ev: list[Evidence] = []
    for f, lead in pending[:_EVIDENCE_CAP]:
        ev.extend(_finding_ev(f))
        ev.append(Evidence("lead", str(lead.get("lead", "")), True))
    return [Blocker("lead_pending", "leads", count=len(pending), evidence=tuple(ev))]


def diagram_rows(findings_data: Mapping | None) -> list[Blocker]:
    fd = findings_data if isinstance(findings_data, Mapping) else {}
    if fd.get("diagrams"):
        return []
    return [Blocker("diagram_missing", "diagram")]


def spider_rows(effective_tools) -> list[Blocker]:
    eff = effective_tools or ()
    if not ("httpx" in eff and "spider" not in eff):
        return []
    return [Blocker("spider_missing", "spider")]


def poc_rows(highs: Sequence[dict]) -> list[Blocker]:
    missing = [f for f in highs or [] if not f.get("poc_files")]
    if not missing:
        return []
    ev = tuple(e for f in missing[:_EVIDENCE_CAP] for e in _finding_ev(f))
    return [Blocker("poc_missing", "poc", count=len(missing), evidence=ev)]


def quality_rows(highs: Sequence[dict]) -> list[Blocker]:
    issues = 0
    ev: list[Evidence] = []
    for f in highs or []:
        missing: list[str] = []
        if not str(f.get("evidence", "")).strip():
            missing.append("evidence")
        if not f.get("reproduction"):
            missing.append("reproduction")
        if missing:
            issues += 1
            if len(ev) < 3 * _EVIDENCE_CAP:
                ev.extend(_finding_ev(f))
                ev.append(Evidence("missing", ", ".join(missing), False))
    if not issues:
        return []
    return [Blocker("finding_quality", "quality", count=issues, evidence=tuple(ev))]


def adjudication_rows(findings_data: Mapping | None) -> list[Blocker]:
    from core.adjunction.gate import pending_findings
    pending = pending_findings(findings_data if isinstance(findings_data, dict) else {})
    if not pending:
        return []
    ev = tuple(e for f in pending[:_EVIDENCE_CAP] for e in _finding_ev(f))
    return [Blocker("adjudication_pending", "adjudication", count=len(pending), evidence=ev)]


# ── coverage ────────────────────────────────────────────────────────────────────────────

def empty_matrix_rows(*, ctf: bool, web_work: bool, ai_work: bool) -> list[Blocker]:
    if ctf:
        return []
    if web_work:
        return [Blocker("coverage_empty_matrix", "coverage:empty")]
    if ai_work:
        return [Blocker("coverage_empty_ai_matrix", "coverage:empty_ai")]
    return []


def findings_unmapped_rows(cov: Mapping, findings_data: Mapping | None) -> list[Blocker]:
    fd = findings_data if isinstance(findings_data, Mapping) else {}
    findings = [f for f in fd.get("findings", []) if f.get("status") != "false_positive"]
    inj = [f for f in findings
           if f.get("severity") in ("high", "critical")
           and any(k in (f.get("title", "") + " " + f.get("description", "")).lower()
                   for k in INJECTION_FINDING_KEYWORDS)]
    if not inj:
        return []
    vuln = [c for c in cov.get("matrix", [])
            if c.get("status") == "vulnerable"
            and c.get("injection_type") not in CROSSCUTTING_CELL_TYPES]
    if len(vuln) >= len(inj):
        return []
    ev = (Evidence("injection findings", str(len(inj)), False),
          Evidence("vulnerable injection cells", str(len(vuln)), False),
          *(e for f in inj[:_EVIDENCE_CAP] for e in _finding_ev(f)))
    return [Blocker("findings_unmapped", "findings_unmapped", count=len(inj) - len(vuln),
                    evidence=ev)]


def _cell_ev(cells: Sequence[dict]) -> tuple[Evidence, ...]:
    return tuple(Evidence("cell", str(c.get("id", "")), True) for c in cells[:_EVIDENCE_CAP])


def integrity_untooled_rows(cells: Sequence[dict]) -> list[Blocker]:
    from core.coverage import cell_has_test_evidence
    untooled = [c for c in cells
                if c["status"] in ("tested_clean", "vulnerable") and not cell_has_test_evidence(c)]
    if not untooled:
        return []
    return [Blocker("integrity_untooled", "integrity:untooled", count=len(untooled),
                    evidence=_cell_ev(untooled))]


def suspect_na_cells(cells: Sequence[dict], bypass_types: Mapping) -> list[str]:
    """Cell IDs/types marked N/A without bypass justification."""
    suspect = []
    for c in cells:
        if c["status"] != "not_applicable" or c["injection_type"] not in bypass_types:
            continue
        cell_notes = c.get("notes", "")
        keywords = bypass_types[c["injection_type"]].lower().split(", ")
        if not any(kw in cell_notes.lower() for kw in keywords) and len(cell_notes) < 40:
            suspect.append(f"{c['id']} ({c['injection_type']})")
    return suspect


def integrity_suspect_na_rows(cells: Sequence[dict], bypass_types: Mapping) -> list[Blocker]:
    suspect = suspect_na_cells(cells, bypass_types)
    if not suspect:
        return []
    return [Blocker("integrity_suspect_na", "integrity:suspect_na", count=len(suspect),
                    evidence=tuple(Evidence("cell", s, True) for s in suspect[:_EVIDENCE_CAP]))]


def _documented_skip(c: dict) -> bool:
    """C8 ('skip_reason_ok'): a canonical ``skip_reason`` evidences a skipped cell (an explicit,
    recorded gap — e.g. the agent's own policy block, or credentials it does not hold)."""
    if not FIX_FLAGS.get("skip_reason_ok"):
        return False
    return str(c.get("skip_reason") or "").strip().lower() in SKIP_REASONS


def integrity_skipped_rows(cells: Sequence[dict]) -> list[Blocker]:
    skipped = [c for c in cells
               if c["status"] == "skipped"
               and not any(kw in c.get("notes", "").lower() for kw in _WAF_KEYWORDS)
               and not _documented_skip(c)]
    if not skipped:
        return []
    return [Blocker("integrity_skipped_unevidenced", "integrity:skipped", count=len(skipped),
                    evidence=_cell_ev(skipped))]


def integrity_na_untooled_rows(cells: Sequence[dict], bypass_types: Mapping) -> list[Blocker]:
    from core.coverage import na_is_evidenced
    na = [c for c in cells
          if c["status"] == "not_applicable"
          and not na_is_evidenced(c)
          and c.get("injection_type") in bypass_types]
    if not na:
        return []
    return [Blocker("integrity_na_untooled", "integrity:na_untooled", count=len(na),
                    evidence=tuple(Evidence("cell", f"{c.get('id', '')} ({c.get('injection_type')})",
                                            True) for c in na[:_EVIDENCE_CAP]))]


def injection_breadth_rows(cells: Sequence[dict], coverage_enforced: bool) -> list[Blocker]:
    """Text params with sqli cells but no xss/ssti/ssrf/cmdi cells ('path' params excluded — the
    taxonomy never fans ssrf out for them, so demanding it would be unsatisfiable)."""
    by_param: dict[tuple, set] = defaultdict(set)
    for c in cells:
        if c.get("param_type") in _TEXT_PARAM_TYPES and c.get("param") != "_endpoint":
            by_param[(c["endpoint_id"], c["param"])].add(c["injection_type"])
    gaps: list[tuple[str, list[str]]] = []
    for (_ep_id, param), inj_types in by_param.items():
        if "sqli" not in inj_types:
            continue
        missing = _BREADTH_REQUIRED - inj_types
        if missing:
            gaps.append((param, sorted(missing)))
    if not gaps or not coverage_enforced:
        return []
    ev = tuple(e for p, m in gaps[:_EVIDENCE_CAP]
               for e in (Evidence("param", str(p), True), Evidence("missing", ", ".join(m), False)))
    return [Blocker("injection_breadth", "breadth", count=len(gaps), evidence=ev)]


def underregistered_rows(cov: Mapping, coverage_enforced: bool) -> list[Blocker]:
    if not coverage_enforced:
        return []
    have = {c.get("endpoint_id") for c in cov.get("matrix", [])
            if c.get("param_type") != "endpoint" and c.get("param") != "_endpoint"}
    under = [ep for ep in cov.get("endpoints", [])
             if ep.get("method", "").upper() in {"POST", "PUT", "PATCH"} and ep.get("id") not in have]
    if not under:
        return []
    ev = tuple(Evidence("endpoint", f"{ep.get('method')} {ep.get('path')}", True)
               for ep in under[:_EVIDENCE_CAP])
    return [Blocker("underregistered_endpoints", "underregistered", count=len(under), evidence=ev)]


def integrity_rows(cells: Sequence[dict], *, enforce_cov: bool, ctf: bool) -> list[Blocker]:
    """The closure-INTEGRITY family in legacy order (every profile), then injection breadth
    (follows enforce_coverage, not CTF)."""
    from core.taxonomy import BYPASS_REQUIRED_TYPES as bypass
    return (integrity_untooled_rows(cells) + integrity_suspect_na_rows(cells, bypass)
            + integrity_skipped_rows(cells) + integrity_na_untooled_rows(cells, bypass)
            + injection_breadth_rows(cells, enforce_cov and not ctf))


def coverage_rows(cov: Mapping, findings_data: Mapping | None, *, ctf: bool, enforce_cov: bool,
                  effective_tools) -> list[Blocker]:
    """The coverage family for phases B/C (the caller skips it in Phase A): an empty matrix yields
    only the empty-matrix row; otherwise findings-mapped (enforced, non-CTF), the integrity rows
    and the under-registered row."""
    eff = effective_tools or ()
    total = (cov.get("meta", {}) or {}).get("total_cells", 0)
    if total == 0:
        return empty_matrix_rows(ctf=ctf, web_work=any(t in eff for t in _WEB_TOOLS),
                                 ai_work=any(t in eff for t in _AI_TOOLS))
    out: list[Blocker] = []
    if enforce_cov and not ctf:
        out.extend(findings_unmapped_rows(cov, findings_data))
    out.extend(integrity_rows(cov.get("matrix", []), enforce_cov=enforce_cov, ctf=ctf))
    out.extend(underregistered_rows(cov, enforce_cov and not ctf))
    return out


# ── the registry ────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Gate:
    family: str
    applies: Callable[[CompletionInputs], bool]
    fn: Callable[[CompletionInputs], list[Blocker]]


def _always(_inp: CompletionInputs) -> bool:
    return True


def _enforced(inp: CompletionInputs) -> bool:
    return inp.policy.enforce_coverage


def _past_phase_a(inp: CompletionInputs) -> bool:
    return inp.readiness.phase != _ph.EXPLOIT


# The legacy collection order of the pre-refactor collector. The deep-pivot duplicate that the
# legacy collector evaluated a second time (dead: the precheck wall already returned) is not a row.
GATES: tuple[Gate, ...] = (
    Gate("skill_gate", _enforced,
         lambda inp: skill_gate_rows((inp.session or {}).get("gates"), inp.readiness)),
    Gate("phase_open", lambda inp: inp.policy.enforce_coverage and not inp.policy.ctf,
         phase_open_gate),
    Gate("qa_alert", _always,
         lambda inp: qa_gate(inp.qa_alerts, inp.final_readiness or inp.readiness)),
    Gate("lead_pending", _always, lambda inp: lead_rows(inp.findings)),
    Gate("diagram_missing", _always, lambda inp: diagram_rows(inp.findings)),
    Gate("spider_missing", _always, lambda inp: spider_rows(inp.effective_tools)),
    Gate("poc_missing", _always, lambda inp: poc_rows(high_findings(inp.findings))),
    Gate("finding_quality", _always, lambda inp: quality_rows(high_findings(inp.findings))),
    Gate("adjudication_pending", _always,
         lambda inp: adjudication_rows(inp.findings)),
    Gate("coverage", _past_phase_a,
         lambda inp: coverage_rows(inp.matrix, inp.findings, ctf=inp.policy.ctf,
                                   enforce_cov=inp.policy.enforce_coverage,
                                   effective_tools=inp.effective_tools)),
)

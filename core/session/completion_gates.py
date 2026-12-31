"""Completion gate rows — one typed ``Blocker`` producer per blocker family (pure).

Every row is a pure function of explicit inputs (findings, cells, readiness, policy bits) and
returns ``list[Blocker]``. ``GATES`` adapts the rows to ``CompletionInputs`` in the LEGACY
collection order of ``_collect_completion_blockers``; ``completion.collect`` (S3) walks it, and the
pre-refactor ``mcp_server`` leaf functions are string shims over these rows
(``[b.legacy_text for b in row(...)]``) so every facade name and patch point keeps working.

``Blocker.legacy_text`` is the TRANSITIONAL byte-identical pre-refactor string (dropped at C4);
the typed fields (``kind`` / ``key`` / ``count`` / ``evidence`` with ``untrusted`` flags) are the
real interface. Rows never write and never read live state: the ``mcp_server`` shell gathers.

Two legacy renderers are reached lazily for ``legacy_text`` only (removed with it at C4):
``mcp_server.session_tools.readiness_render.phase_blocker`` (called with an explicit ``condensed``
from the gathered policy, or ``None`` from the legacy shim) — this module never imports
``mcp_server`` at import time.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Sequence

from core.prompt_fence import fence as _fence
from core.session import phases as _ph
from core.session.completion import (Blocker, Collected, CompletionInputs, QaAlert, SurfaceGap,
                                     safe_qualifier)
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


def _first(rows: list[Blocker]) -> str | None:
    return rows[0].legacy_text if rows else None


# ── QA / skill gates / phase / deep-pivot / surface ─────────────────────────────────────

def qa_rows(alerts: Iterable[QaAlert]) -> list[Blocker]:
    out = []
    for a in alerts or ():
        ev = (Evidence("message", str(a.message), True),) + tuple(
            Evidence("ref", str(r), True) for r in a.refs)
        out.append(Blocker("qa_alert", f"qa:{a.code}", evidence=ev,
                           qualifier=safe_qualifier(a.code),
                           legacy_text=f"QA BLOCKER [{a.code}]: {a.message}"))
    return out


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
        text = (
            f"GATE [{gate['id']}]: {_fence(gate.get('trigger', ''))} — "
            f"required skill(s) not yet invoked: {', '.join(missing)}. "
            f"Chain into these skills and do their work (a tool firing under the skill clears it). "
            f"If a required skill genuinely CANNOT run on this target — the trigger was a false "
            f"positive or the precondition is absent (e.g. post_exploit_rce with no code-execution, "
            f"so reverse-shell has nothing to launch) — record the dead-end instead of re-chaining "
            f"it forever: session(action='dismiss_gate', options={{gate_id:'{gate['id']}', "
            f"rationale:'<why {', '.join(missing)} is not applicable here>'}})."
        )
        ev = (Evidence("gate", gid, False),
              *(Evidence("skill", s, False) for s in missing),
              Evidence("trigger", str(gate.get("trigger", "")), True))
        out.append(Blocker("skill_gate", f"gate:{gid}", evidence=ev, count=len(missing),
                           qualifier=safe_qualifier(gid), legacy_text=text))
    return out


def phase_open_rows(r: Readiness, *, condensed: bool | None = None,
                    operator_gated: bool = False) -> list[Blocker]:
    """ONE blocker for an unfinished Phase A / B (none in C) — one per phase so the condensed
    refund (blocker COUNT stability) is unaffected. On an operator-gated run only an operator
    advance moves the phase on, so the blocker is labelled operator-only (C9)."""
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
    try:   # TRANSITIONAL legacy wording (removed at C4)
        from mcp_server.session_tools import readiness_render as _render
        legacy = _render.phase_blocker(r, condensed=condensed)
    except Exception:
        legacy = None
    return [Blocker("phase_open", f"phase:{r.phase}", variant=variant, count=len(owed),
                    evidence=tuple(Evidence("rule", k, False) for k in kinds),
                    discharger="operator" if operator_gated else None,
                    legacy_text=legacy)]


PHASE_NOTHING_OWED = "phase_open:nothing_owed"


def phase_open_gate(inp: CompletionInputs) -> list[Blocker]:
    """The phase_open GATES row (C9). Operator-gated: the operator-only blocker. Otherwise a phase
    with NOTHING blocking owed is not a blocker — the agent could never discharge it (the phase
    moves on at the next saturation check) — so it is reported as a degraded note instead."""
    r = inp.readiness
    gated = bool(inp.policy.operator_gated)
    rows = phase_open_rows(r, condensed=inp.policy.condensed, operator_gated=gated)
    if rows and not gated and not r.owed(r.phase):
        return Collected((), (PHASE_NOTHING_OWED,))
    return rows


def deep_pivot_rows(pending: Sequence[str], reachable: bool) -> list[Blocker]:
    pend = [str(h) for h in pending or []]
    if not pend:
        return []
    from core import pivot as _pivot
    return [Blocker("deep_pivot", "deep_pivot", count=len(pend),
                    evidence=tuple(Evidence("host", h, True) for h in pend[:_EVIDENCE_CAP]),
                    legacy_text=_pivot.deep_pivot_guidance(pend, reachable=bool(reachable)))]


def surface_rows(gap: SurfaceGap | None, nudged: str | None) -> list[Blocker]:
    """The bounded cover-before-complete nudge: once per distinct uncovered-surface fingerprint."""
    if gap is None or not gap.fingerprint or gap.fingerprint == nudged:
        return []
    if not (gap.legacy_text or gap.items):
        return []
    return [Blocker("surface_uncovered", f"surface:{gap.fingerprint}", evidence=gap.items,
                    count=max(1, len(gap.items)), legacy_text=gap.legacy_text)]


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
    items = [f"{_fence(f.get('title', ''))}: {_fence(lead.get('lead', ''))}" for f, lead in pending]
    sample = "; ".join(items[:5])
    more = f" (and {len(items) - 5} more)" if len(items) > 5 else ""
    ev: list[Evidence] = []
    for f, lead in pending[:_EVIDENCE_CAP]:
        ev.extend(_finding_ev(f))
        ev.append(Evidence("lead", str(lead.get("lead", "")), True))
    return [Blocker("lead_pending", "leads", count=len(pending), evidence=tuple(ev), legacy_text=(
        f"PENDING LEADS: {len(items)} escalation lead(s) not followed up{more}. "
        f"Investigate or dismiss each before completing: {sample}"))]


def diagram_rows(findings_data: Mapping | None) -> list[Blocker]:
    fd = findings_data if isinstance(findings_data, Mapping) else {}
    if fd.get("diagrams"):
        return []
    return [Blocker("diagram_missing", "diagram", legacy_text=(
        "NO DIAGRAM: call report(action='diagram') with a Mermaid diagram of the "
        "application architecture before completing."))]


def spider_rows(effective_tools) -> list[Blocker]:
    eff = effective_tools or ()
    if not ("httpx" in eff and "spider" not in eff):
        return []
    return [Blocker("spider_missing", "spider", legacy_text=(
        "NO SPIDER: httpx confirmed web targets but spider was never called. "
        "Run scan(tool='spider', target=url) to crawl the application before completing."))]


def poc_rows(highs: Sequence[dict]) -> list[Blocker]:
    missing = [f for f in highs or [] if not f.get("poc_files")]
    if not missing:
        return []
    titles = ", ".join(f["title"] for f in missing[:5])
    if len(missing) > 5:
        titles += f" (+{len(missing) - 5} more)"
    ev = tuple(e for f in missing[:_EVIDENCE_CAP] for e in _finding_ev(f))
    return [Blocker("poc_missing", "poc", count=len(missing), evidence=ev, legacy_text=(
        f"NO POC FILES: {len(missing)} high/critical finding(s) have no linked PoC. "
        f"Call http(action='save_poc', options={{finding_id: '<id>'}}) for each: {titles}"))]


def quality_rows(highs: Sequence[dict]) -> list[Blocker]:
    issues: list[str] = []
    ev: list[Evidence] = []
    for f in highs or []:
        missing: list[str] = []
        if not str(f.get("evidence", "")).strip():
            missing.append("evidence")
        if not f.get("reproduction"):
            missing.append("reproduction")
        if missing:
            issues.append(f"[{f['severity'].upper()}] {f['title']}: missing {', '.join(missing)}")
            if len(ev) < 3 * _EVIDENCE_CAP:
                ev.extend(_finding_ev(f))
                ev.append(Evidence("missing", ", ".join(missing), False))
    if not issues:
        return []
    sample = "\n    ".join(issues[:5])
    more = f"\n    (+{len(issues) - 5} more)" if len(issues) > 5 else ""
    return [Blocker("finding_quality", "quality", count=len(issues), evidence=tuple(ev),
                    legacy_text=(
                        f"FINDING QUALITY: {len(issues)} high/critical finding(s) missing required "
                        f"fields. Add evidence and reproduction steps before completing:\n    "
                        f"{sample}{more}"))]


def adjudication_rows(findings_data: Mapping | None, *, digest: bool) -> list[Blocker]:
    from core.adjunction.directive import build_adjudication_directive
    from core.adjunction.gate import pending_findings
    pending = pending_findings(findings_data if isinstance(findings_data, dict) else {})
    if not pending:
        return []
    ev = tuple(e for f in pending[:_EVIDENCE_CAP] for e in _finding_ev(f))
    return [Blocker("adjudication_pending", "adjudication", count=len(pending), evidence=ev,
                    legacy_text=build_adjudication_directive(pending, digest=digest))]


# ── coverage ────────────────────────────────────────────────────────────────────────────

def empty_matrix_rows(*, ctf: bool, web_work: bool, ai_work: bool) -> list[Blocker]:
    if ctf:
        return []
    if web_work:
        return [Blocker("coverage_empty_matrix", "coverage:empty", legacy_text=(
            "EMPTY COVERAGE MATRIX: web tools were run (httpx/spider/ffuf/nuclei) "
            "but no endpoints were registered. For non-CTF pentests you MUST register "
            "every discovered endpoint with report(action='coverage', data={'type': 'endpoint', "
            "'path': '/...', 'method': 'GET', 'params': [...], 'discovered_by': 'spider'}). "
            "The matrix is the audit trail of what was tested — without it, coverage gaps "
            "are invisible and re-spider can't deduplicate. See /web-exploit Phase 1 for the "
            "full registration pattern."))]
    if ai_work:
        return [Blocker("coverage_empty_ai_matrix", "coverage:empty_ai", legacy_text=(
            "EMPTY AI COVERAGE MATRIX: AI red-team work happened "
            "(garak and/or the transform() payload tool) but no LLM/MCP endpoint was registered. "
            "Register the chat/LLM (or MCP) endpoint so each OWASP LLM/MCP category becomes a "
            "closable cell: report(action='coverage', data={'type':'endpoint', 'path':'/...', "
            "'method':'POST', 'params':[{'name':'message','type':'llm_prompt'}], "
            "'discovered_by':'ai-redteam'}). For MCP tools add params with type 'mcp_tool_arg'. "
            "Then close each category cell with the scan's artifact_id. See /ai-redteam Phase 0."))]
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
    ev = tuple(e for f in inj[:_EVIDENCE_CAP] for e in _finding_ev(f))
    return [Blocker("findings_unmapped", "findings_unmapped", count=len(inj) - len(vuln),
                    evidence=ev, legacy_text=(
        f"FINDINGS NOT MAPPED TO MATRIX: {len(inj)} confirmed injection finding(s) "
        f"(SQLi/XSS/SSTI/…) but only {len(vuln)} injection cell(s) marked vulnerable. "
        "The matrix must reflect what you exploited. For each injection finding, close its cell — "
        "find it with report(action='coverage', data={type:'list', injection_type:'sqli'}), then "
        "report(action='coverage', data={type:'tested', cell_id:'<id>', status:'vulnerable', "
        "finding_id:'<finding id>', artifact_id:'<proof>'}). Required even for a findings-rich "
        "scan — don't complete with your exploits unrecorded in the matrix."))]


def _cell_ev(cells: Sequence[dict]) -> tuple[Evidence, ...]:
    return tuple(Evidence("cell", str(c.get("id", "")), True) for c in cells[:_EVIDENCE_CAP])


def integrity_untooled_rows(cells: Sequence[dict]) -> list[Blocker]:
    from core.coverage import cell_has_test_evidence
    untooled = [c for c in cells
                if c["status"] in ("tested_clean", "vulnerable") and not cell_has_test_evidence(c)]
    if not untooled:
        return []
    return [Blocker("integrity_untooled", "integrity:untooled", count=len(untooled),
                    evidence=_cell_ev(untooled), legacy_text=(
        f"INTEGRITY: {len(untooled)} cell(s) marked tested/vulnerable but cite no "
        f"artifact_id. Re-test these cells and pass the artifact_id from the tool response."))]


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
    sample = ", ".join(suspect[:5]) + ("..." if len(suspect) > 5 else "")
    return [Blocker("integrity_suspect_na", "integrity:suspect_na", count=len(suspect),
                    evidence=tuple(Evidence("cell", s, True) for s in suspect[:_EVIDENCE_CAP]),
                    legacy_text=(
        f"INTEGRITY: {len(suspect)} cell(s) marked N/A without testing bypass "
        f"techniques: {sample}. Test the bypass before marking N/A."))]


def integrity_skipped_rows(cells: Sequence[dict]) -> list[Blocker]:
    skipped = [c for c in cells
               if c["status"] == "skipped"
               and not any(kw in c.get("notes", "").lower() for kw in _WAF_KEYWORDS)]
    if not skipped:
        return []
    sample = ", ".join(c["id"] for c in skipped[:5])
    if len(skipped) > 5:
        sample += f" ... ({len(skipped) - 5} more)"
    return [Blocker("integrity_skipped_unevidenced", "integrity:skipped", count=len(skipped),
                    evidence=_cell_ev(skipped), legacy_text=(
        f"INTEGRITY: {len(skipped)} cell(s) marked skipped without WAF block "
        f"evidence (403/429/WAF) in notes: {sample}. "
        f"'skipped' is only valid when a WAF blocked the request — add the response evidence or "
        f"re-test."))]


def integrity_na_untooled_rows(cells: Sequence[dict], bypass_types: Mapping) -> list[Blocker]:
    from core.coverage import na_is_evidenced
    na = [c for c in cells
          if c["status"] == "not_applicable"
          and not na_is_evidenced(c)
          and c.get("injection_type") in bypass_types]
    if not na:
        return []
    sample = ", ".join(f"{c['id']} ({c['injection_type']})" for c in na[:5])
    if len(na) > 5:
        sample += f" ... ({len(na) - 5} more)"
    return [Blocker("integrity_na_untooled", "integrity:na_untooled", count=len(na),
                    evidence=_cell_ev(na), legacy_text=(
        f"INTEGRITY: {len(na)} injection-type N/A cell(s) cite no artifact_id "
        f"of a bypass attempt: {sample}. Run the bypass technique and pass its artifact_id before "
        f"marking N/A."))]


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
    texts = [f"'{p}' (missing: {', '.join(m)})" for p, m in gaps]
    sample = "; ".join(texts[:5])
    more = f" (+{len(texts) - 5} more)" if len(texts) > 5 else ""
    ev = tuple(Evidence("param", str(p), True) for p, _m in gaps[:_EVIDENCE_CAP])
    return [Blocker("injection_breadth", "breadth", count=len(gaps), evidence=ev, legacy_text=(
        f"INJECTION BREADTH: {len(texts)} text param(s) have sqli cells but no "
        f"xss/ssti/ssrf/cmdi cells — these injection types were never registered for these "
        f"params. Re-register the endpoint(s) or add the missing cells with "
        f"report(action='coverage'): {sample}{more}"))]


def underregistered_rows(cov: Mapping, coverage_enforced: bool) -> list[Blocker]:
    if not coverage_enforced:
        return []
    have = {c.get("endpoint_id") for c in cov.get("matrix", [])
            if c.get("param_type") != "endpoint" and c.get("param") != "_endpoint"}
    under = [ep for ep in cov.get("endpoints", [])
             if ep.get("method", "").upper() in {"POST", "PUT", "PATCH"} and ep.get("id") not in have]
    if not under:
        return []
    sample = "; ".join(f"{ep.get('method')} {ep.get('path')}" for ep in under[:5])
    more = f" (+{len(under) - 5} more)" if len(under) > 5 else ""
    ev = tuple(Evidence("endpoint", f"{ep.get('method')} {ep.get('path')}", True)
               for ep in under[:_EVIDENCE_CAP])
    return [Blocker("underregistered_endpoints", "underregistered", count=len(under), evidence=ev,
                    legacy_text=(
        f"UNDER-REGISTERED ENDPOINTS: {len(under)} write endpoint(s) (POST/PUT/PATCH) were "
        f"registered with NO params, so they have zero per-parameter injection cells — only the "
        f"generic cross-cutting checks. Re-register each with its body/query params so the "
        f"injection types fan out (report(action='coverage', data={{'type':'endpoint', ...}})): "
        f"{sample}{more}."))]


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


# The LEGACY collection order of _collect_completion_blockers. The deep-pivot duplicate that the
# legacy collector evaluated a second time (dead: the precheck wall already returned) is not a row.
GATES: tuple[Gate, ...] = (
    Gate("skill_gate", _enforced,
         lambda inp: skill_gate_rows((inp.session or {}).get("gates"), inp.readiness)),
    Gate("phase_open", lambda inp: inp.policy.enforce_coverage and not inp.policy.ctf,
         phase_open_gate),
    Gate("qa_alert", _always, lambda inp: qa_rows(inp.qa_alerts)),
    Gate("lead_pending", _always, lambda inp: lead_rows(inp.findings)),
    Gate("diagram_missing", _always, lambda inp: diagram_rows(inp.findings)),
    Gate("spider_missing", _always, lambda inp: spider_rows(inp.effective_tools)),
    Gate("poc_missing", _always, lambda inp: poc_rows(high_findings(inp.findings))),
    Gate("finding_quality", _always, lambda inp: quality_rows(high_findings(inp.findings))),
    Gate("adjudication_pending", _always,
         lambda inp: adjudication_rows(inp.findings, digest=inp.policy.condensed)),
    Gate("coverage", _past_phase_a,
         lambda inp: coverage_rows(inp.matrix, inp.findings, ctf=inp.policy.ctf,
                                   enforce_cov=inp.policy.enforce_coverage,
                                   effective_tools=inp.effective_tools)),
)

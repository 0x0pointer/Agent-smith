"""
Coverage matrix — public operations.

Endpoint registration, cell updates (single + bulk), and the read/query
primitives. All mutations take ``core.coverage._lock`` and persist through
``core.coverage._save``; reads go through ``core.coverage._load``. Those are
reached via ``import core.coverage as _cov`` so the lock and file path stay
patchable from the package namespace.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

import core.coverage as _cov
from .classify import (
    _APPLICABILITY,
    _applicable_types,
    _normalize_param_type,
    _normalize_path,
    classify_endpoint,
    endpoint_value_rank,
)
from . import closure, health

_CTRL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

# Fix 3 — cross-cutting types whose verdict is app-wide (one CORS policy / header set / CSRF
# scheme / cache policy for the whole app), generated ONCE per matrix instead of per endpoint.
# Kept in lock-step with core.coverage.autoclose.CROSSCUTTING_TYPES (which closes them with a
# single app-wide verdict); imported fail-soft so a refactor there can't break registration.
try:
    from .autoclose import CROSSCUTTING_TYPES as _APP_WIDE_CROSSCUTTING
except Exception:  # pragma: no cover - defensive
    _APP_WIDE_CROSSCUTTING = ("cors", "security_headers", "csrf", "cache")


def _sanitize_registered(value: str, maxlen: int = 256) -> str:
    """Neutralize a discovery-derived string (endpoint path / param name) before it
    is stored and later interpolated into the agent's recovery / EXECUTE_NOW prompt.

    Strips control characters + newlines — so an endpoint/param name authored by a
    malicious scan target cannot inject extra instruction lines into the agent's
    authoritative next-action string (AS-08, second-order prompt injection) — and
    caps length. Legitimate URL paths and parameter names never contain control
    characters, so this is behaviour-preserving for real inputs.
    """
    if not isinstance(value, str):
        return value
    return _CTRL_CHARS.sub("", value)[:maxlen]


def _host_of(raw: str) -> str:
    """Host[:port] of a URL/target, lowercased + defanged. Keeps the PORT — a service on
    :5000 is a distinct coverage surface from :80 on the same IP. '' when indeterminable."""
    raw = _sanitize_registered((raw or "").strip(), 256)
    if not raw:
        return ""
    if "://" not in raw:
        raw = "//" + raw          # let urlparse read a bare 'host:port/…' as a netloc
    return urlparse(raw).netloc.lower()


def _default_matrix_host(data: dict) -> str:
    """Host a RELATIVE endpoint path belongs to = the matrix target's host. Falls back to the
    LIVE scan target when ``meta.target`` was never populated (the bug that left every endpoint
    with host='' so the whole matrix looked single-host and pivot hosts could never be told apart).
    Fail-soft → '' (legacy path-only behaviour) if neither is resolvable."""
    h = _host_of((data.get("meta") or {}).get("target", ""))
    if h:
        return h
    try:
        from core import session as _sess
        return _host_of((_sess.get() or {}).get("target", "") or "")
    except Exception:
        return ""


def _resolve_host_path(raw_path: str, host_arg: str | None, default_host: str) -> tuple[str, str]:
    """Resolve a registration's (host, path).

    An explicit ``host`` wins. Otherwise a scheme-qualified URL path
    (``http://10.0.0.5:5000/admin``) splits into its authority + path so the same path
    on a DIFFERENT host is a distinct endpoint; a relative path (``/admin``) keeps the
    scan's default host (= the matrix target). This makes the matrix host-aware while
    staying identical to the old path-only behaviour for ordinary single-host scans.
    """
    if host_arg:
        return _host_of(host_arg) or _sanitize_registered(host_arg, 256), (raw_path or "").strip()
    raw = (raw_path or "").strip()
    if "://" in raw:
        u = urlparse(raw)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        return u.netloc.lower(), path
    return default_host, raw


def _make_cell(ep_id: str, param: str, param_type: str, inj_type: str, candidate: bool) -> dict:
    return {
        "id": f"cell-{uuid.uuid4().hex[:12]}",
        "endpoint_id": ep_id,
        "param": param,
        "param_type": param_type,
        "injection_type": inj_type,
        "status": "pending",
        "notes": "",
        "finding_id": None,
        "tested_at": None,
        "tested_by": "",
        "candidate": bool(candidate),
    }


def _fan_out_cells(data: dict, ep_id: str, path: str, params: list[dict], candidate: bool,
                   include_endpoint_level: bool = True) -> int:
    """Append auto-generated matrix cells for a new endpoint: per-param injection cells
    (type-canonicalized so the right injection set fans out) + endpoint-level cross-cutting
    cells (CORS/CSRF/headers, plus LLM cells for an AI endpoint). Returns the count added.

    ``include_endpoint_level`` (default True): also fan the endpoint-level cross-cutting
    cells. A pivot-stub registration passes ``params=[]`` with it True to get the
    endpoint-level cells ONLY — so a promoted internal host is a VISIBLE, testable block
    instead of a zero-cell ghost. The later re-registration-with-params upgrade passes it
    False so the per-param injection cells are added WITHOUT duplicating the endpoint-level
    cells the stub already fanned."""
    n = 0
    for param in params:
        p_name = _sanitize_registered(param.get("name", ""), 128)  # AS-08
        p_type = _normalize_param_type(param.get("type", "query"))
        p_hint = param.get("value_hint", "")
        for inj_type in _applicable_types(p_type, p_hint, p_name):
            data["matrix"].append(_make_cell(ep_id, p_name, p_type, inj_type, candidate))
            n += 1
    if not include_endpoint_level:
        return n
    endpoint_level_types = list(_APPLICABILITY["endpoint/default"])
    if classify_endpoint(path) == "ai-redteam":
        endpoint_level_types += _APPLICABILITY.get("llm_endpoint/default", [])
    # Fix 3 — the APP-WIDE cross-cutting types (same CORS policy, same security headers, same CSRF
    # scheme / cache policy on every response) are generated ONCE per matrix, not fanned across
    # every endpoint. That per-endpoint fan-out was ~58% of all cells and dominated the 'vulnerable'
    # count (63 cors + 63 security_headers cells = the same two app-wide issues ×63) without a
    # single distinct finding, inflating the drain burden. Mirrors core.coverage.autoclose
    # CROSSCUTTING_TYPES, which already closes these with ONE app-wide verdict. The remaining
    # endpoint/default types (rate_limit/method_tampering/jwt/race/bfla) genuinely vary per endpoint
    # and stay per-endpoint (they're all no-autocloser, so they never pin Phase B regardless).
    existing_appwide = {c.get("injection_type") for c in data["matrix"] if c.get("param") == "_app"}
    for inj_type in endpoint_level_types:
        if inj_type in _APP_WIDE_CROSSCUTTING:
            # Attach the single app-wide cell to a CONFIRMED endpoint only (a candidate cell is
            # gate-excluded, which would wrongly drop the app-wide coverage), and only if one does
            # not already exist for this type anywhere in the matrix.
            if candidate or inj_type in existing_appwide:
                continue
            data["matrix"].append(_make_cell(ep_id, "_app", "endpoint", inj_type, candidate))
            existing_appwide.add(inj_type)
            n += 1
        else:
            data["matrix"].append(_make_cell(ep_id, "_endpoint", "endpoint", inj_type, candidate))
            n += 1
    return n


def _upgrade_candidate_if_confirmed(data: dict, ep: dict, candidate: bool) -> bool:
    """A confirmed re-registration of a candidate endpoint clears the candidate flag on it
    and its cells, so a real discovery isn't gate-excluded behind a stale fuzz hit."""
    if not (ep.get("candidate") and not candidate):
        return False
    ep["candidate"] = False
    for cell in data["matrix"]:
        if cell.get("endpoint_id") == ep["id"]:
            cell["candidate"] = False
    _cov._recount(data)
    _cov._save(data)
    return True


def _register_side_effects(path: str, norm_path: str, params: list[dict]) -> None:
    """Post-registration (outside the lock): open the high-value endpoint-type trigger gate
    and record the endpoint on the advisory per-instance surface ledger so the surfacer can
    flag a 2nd AI endpoint / new auth surface the one-shot gate won't. Ledger is fail-soft."""
    ep_type = classify_endpoint(path)
    if ep_type:
        from core.session import open_trigger_gate
        open_trigger_gate(ep_type, path)
    try:
        from core.session import surface_ledger as _ledger
        if ep_type == "ai-redteam":
            _ledger.record_discovered("ai-redteam", norm_path, "ai_endpoint")
        elif ep_type == "auth":
            _is_fed = any(tok in path.lower() for tok in ("oauth", "openid", "oidc", "sso", "saml"))
            _ledger.record_discovered(
                "credential-audit", f"{'oauth' if _is_fed else 'web'}:{norm_path}", "auth_surface")
        elif ep_type == "financial":
            _ledger.record_discovered(
                "business-logic", f"workflow:{norm_path}", "workflow_or_identity")
        # An LLM/MCP param can live on a non-AI path — mirror the matrix fan-out.
        for _p in params or []:
            if _normalize_param_type(_p.get("type", "")) in ("llm_prompt", "mcp_tool_arg"):
                _ledger.record_discovered("ai-redteam", norm_path, "ai_endpoint")
                break
    except Exception:
        pass


def register_pivot_stub(host: str, path: str = "/", method: str = "GET",
                        discovered_by: str = "deep-pivot") -> dict:
    """Register an ATTRIBUTION-ONLY endpoint stub for a pivot-discovered internal host
    (IMPROVEMENT-PLAN 1.4).

    The host becomes a distinct, host-tagged block in the coverage matrix the moment it is
    promoted, so "which endpoint belongs to which host" is answerable immediately. It is a STUB
    only in the sense that its PARAMS are not known yet (no per-param injection cells) — but it
    is NOT cell-free: the endpoint-level cross-cutting cells are fanned now so the host is a
    VISIBLE, testable block instead of a zero-cell ghost. (A zero-cell endpoint was the
    "no boxes at all for whole endpoints" regression — a promoted internal host, often the
    highest-value surface, silently absent from the matrix and from its coverage %.) Those
    endpoint-level cells are all no-autocloser types (rate_limit/method_tampering/jwt/race/bfla;
    the app-wide cors/headers/csrf/cache dedupe to the existing ones), so they can NEVER pin
    coverage_saturated or the completion floor — the host shows up with zero risk of stalling
    completion while it is still unreachable. The per-param injection cells are fanned LATER,
    when the agent re-registers the endpoint WITH params through add_endpoint once a route
    (tunnel) exists — the dedup path upgrades this stub in place (adding ONLY the param cells).

    Sync + fail-soft (it runs in the promotion hot path, which must never raise). Dedups on
    (host, normalized_path, method). Returns {"endpoint_id", "dedup", "new_cells"} or {} on
    failure."""
    try:
        ep_host = _sanitize_registered(_host_of(host) or host, 256)
        if not ep_host:
            return {}
        path = _sanitize_registered((path or "/").strip() or "/")
        norm_path = _normalize_path(path)
        method_upper = (method or "GET").upper()
        data = _cov._load()
        default_host = _default_matrix_host(data)
        for ep in data["endpoints"]:
            if ((ep.get("host") or default_host) == ep_host
                    and ep["_normalized"] == norm_path and ep["method"] == method_upper):
                return {"endpoint_id": ep["id"], "dedup": True}
        ep_id = f"ep-{uuid.uuid4().hex[:12]}"
        data["endpoints"].append({
            "id": ep_id,
            "host": ep_host,
            "path": path,
            "_normalized": norm_path,
            "method": method_upper,
            "params": [],
            "discovered_by": discovered_by,
            "discovered_at": datetime.now(timezone.utc).isoformat(),
            "auth_context": "unknown",
            "candidate": False,
            "stub": True,     # params unknown yet; upgraded in place by add_endpoint dedup
        })
        # Fan the endpoint-level cross-cutting cells now (params=[] → no per-param injection
        # cells) so the promoted host is a visible, testable block, not a zero-cell ghost.
        new_cells = _fan_out_cells(data, ep_id, path, [], candidate=False)
        _cov._recount(data)
        _cov._save(data)
        return {"endpoint_id": ep_id, "dedup": False, "new_cells": new_cells}
    except Exception:
        return {}


async def add_endpoint(
    path: str,
    method: str,
    params: list[dict],
    discovered_by: str = "spider",
    auth_context: str = "none",
    candidate: bool = False,
    host: str | None = None,
) -> dict:
    """Register an endpoint and auto-generate matrix cells.

    params: [{"name": "id", "type": "path", "value_hint": "integer"}, ...]

    ``host`` (Phase 3 — host-aware matrix): the endpoint's host[:port]. Pass it
    explicitly, or encode it in ``path`` as a scheme-qualified URL
    (``http://10.0.0.5:5000/admin``). A relative path defaults to the matrix target's
    host, so single-host scans behave exactly as before. Endpoint identity is
    (host, normalized_path, method) — the SAME path on a different internal host
    (a pivot discovery) becomes its own endpoint with its own cells.

    ``candidate`` (issue #180): the endpoint's existence is NOT confirmed — a
    wordlist/fuzz hit that liveness-classification could not prove is real
    (403, catch-all/soft-404 baseline match, probe error, or beyond the probe
    budget). It is still recorded so the signal isn't lost, but the flag is
    stamped on the endpoint AND every cell it fans out, so the completion gate
    can exclude it (candidate cells never wedge coverage) and the graph view can
    de-noise. A missing flag means confirmed — legacy matrices read as confirmed.

    Returns {"endpoint_id": ..., "new_cells": N, "dedup": bool}.
    """
    method_upper = method.upper()

    async with _cov._lock:
        data = _cov._load()

        # Host-aware resolution (Phase 3). default_host = the matrix target's host, so a
        # relative path keeps today's single-host behaviour; a URL/host-qualified path
        # or explicit host= makes a pivot-discovered internal host its own endpoint.
        default_host = _default_matrix_host(data)
        ep_host, path = _resolve_host_path(path, host, default_host)
        ep_host = _sanitize_registered(ep_host, 256)
        path = _sanitize_registered(path)  # AS-08: defang target-authored paths before storage
        norm_path = _normalize_path(path)

        # Dedup on (host, normalized_path, method). A legacy endpoint with no stored host
        # is treated as belonging to the default (target) host, so re-registering a
        # relative path still dedups against it.
        for ep in data["endpoints"]:
            if ((ep.get("host") or default_host) == ep_host
                    and ep["_normalized"] == norm_path and ep["method"] == method_upper):
                # A prior pivot-host ATTRIBUTION STUB (registered with no cells; IMPROVEMENT-PLAN
                # 1.4) now registered FOR REAL with params: fan its cells out now and drop the
                # stub flag, so the thin attribution record doesn't suppress real coverage once a
                # route to the host exists.
                stub_cells = 0
                if ep.get("stub") and params:
                    ep["stub"] = False
                    ep["params"] = params
                    ep["discovered_by"] = discovered_by
                    ep["auth_context"] = auth_context
                    # Add the per-param injection cells ONLY — register_pivot_stub already
                    # fanned the endpoint-level cross-cutting cells at promotion time, so
                    # re-fanning them here would duplicate them.
                    stub_cells = _fan_out_cells(data, ep["id"], path, params, candidate,
                                                include_endpoint_level=False)
                    _cov._recount(data)
                    _cov._save(data)
                upgraded = _upgrade_candidate_if_confirmed(data, ep, candidate)
                return {"endpoint_id": ep["id"], "new_cells": stub_cells,
                        "dedup": True, "upgraded_confirmed": upgraded}

        ep_id = f"ep-{uuid.uuid4().hex[:12]}"
        data["endpoints"].append({
            "id": ep_id,
            "host": ep_host,
            "path": path,
            "_normalized": norm_path,
            "method": method_upper,
            "params": params,
            "discovered_by": discovered_by,
            "discovered_at": datetime.now(timezone.utc).isoformat(),
            "auth_context": auth_context,
            "candidate": bool(candidate),
        })
        new_cells = _fan_out_cells(data, ep_id, path, params, candidate)
        _cov._recount(data)
        _cov._save(data)

    # Side-effects outside the lock (pure session state): high-value gate + surface ledger.
    _register_side_effects(path, norm_path, params)

    result = {"endpoint_id": ep_id, "new_cells": new_cells, "dedup": False}
    # An endpoint registered with NO params generates only the cross-cutting cells
    # (cors/csrf/headers/…) and ZERO per-parameter injection cells — the matrix shows
    # the endpoint but you can't close injection coverage on it. Nudge at registration
    # time so the pattern is caught immediately, not at completion.
    if not params:
        result["warning"] = (
            f"registered with 0 params -> only cross-cutting cells generated, NO per-parameter "
            f"injection coverage for {method_upper} {path}. If this endpoint accepts any input "
            f"(query / body / path / header), re-register with params=[{{name, type, value_hint}}] "
            f"so the injection cells fan out (a form login, an id path segment, a JSON body, etc.)."
        )
    return result


def _find_cell(matrix: list[dict], cell_id: str) -> dict | None:
    """Return the first matrix cell whose id matches, or None if none do."""
    for cell in matrix:
        if cell["id"] == cell_id:
            return cell
    return None


async def update_cell(
    cell_id: str,
    status: str,
    notes: str = "",
    finding_id: str | None = None,
    tested_by: str = "",
    artifact_id: str = "",
    reason: str = "",
) -> closure.Outcome:
    """Propose an update of one cell on the agent's behalf. See ``closure`` for the rules."""
    proposal = closure.Proposal(status, notes, tested_by, artifact_id, finding_id or "", reason)
    async with _cov._lock:
        data = _cov._load()
        cell = _find_cell(data["matrix"], cell_id)
        if cell is None:
            return closure.Outcome("not_found")
        outcome = closure.apply(proposal, cell, data["matrix"])
        if not outcome.applied:
            return outcome
        _cov._recount(data)
        _cov._save(data)
        # A silently dropped write must not be reported as a successful close.
        if _cov._verify_cells_persisted({cell_id: outcome.status}):
            return closure.Outcome("persistence_fault", detail=(
                f"PERSISTENCE FAULT: cell {cell_id} was set to '{outcome.status}' but the write did "
                f"NOT land in the run store (confirmed by read-back). The matrix is not "
                f"advancing — this is a store/wiring failure, not the target. Do NOT re-test; "
                f"raise it to the operator via session(action='intervene')."))
        return outcome


async def bulk_update(updates: list[dict], origin: closure.Origin = "agent") -> dict:
    """Propose updates of many cells: {cell_id, status, notes?, finding_id?, tested_by?,
    artifact_id?, reason?, na_basis?}. ``na_basis`` counts only with ``origin="system"``.
    Returns {"updated": N, "rejected": N, "warnings": [str], "applied": {cell_id: status}}; each rejection is a warning."""
    async with _cov._lock:
        data = _cov._load()
        cell_map = {c["id"]: c for c in data["matrix"]}
        rejected = 0
        warnings: list[str] = []
        applied: dict[str, str] = {}
        count = 0
        for upd in updates:
            cell = cell_map.get(upd.get("cell_id", ""))
            if cell is None:
                continue
            outcome = closure.apply(closure.Proposal.from_update(upd, origin), cell, data["matrix"])
            if outcome.applied:
                applied[cell["id"]] = outcome.status
                count += 1
                warnings.extend(outcome.warnings)
            elif outcome.kind == "rejected":
                rejected += 1
                warnings.append(f"REJECTED cell {cell['id']}: {outcome.detail}")
        _cov._recount(data)
        _cov._save(data)
        # Durability check: confirm the write actually landed for the next reader.
        # A silent drop here (wrong run-store binding, cross-process revert) must
        # NEVER be reported as success — that makes the agent loop re-testing and
        # lose findings. See the coverage-write-persistence post-mortem.
        unpersisted = _cov._verify_cells_persisted(applied)
    result = {"updated": count, "rejected": rejected, "warnings": warnings,
              "applied": {cid: st for cid, st in applied.items() if cid not in unpersisted}}
    if unpersisted:
        result["persistence_fault"] = True
        result["unpersisted"] = unpersisted
        result["updated"] = count - len(unpersisted)
        warnings.append(
            f"PERSISTENCE FAULT: {len(unpersisted)} cell update(s) did NOT persist to the "
            f"run store (confirmed by read-back): {', '.join(unpersisted[:8])}"
            f"{'…' if len(unpersisted) > 8 else ''}. The matrix the dashboard and stall "
            f"detector read is NOT advancing — this is a store/wiring failure, not the "
            f"target. Do NOT re-test these cells; raise it to the operator via "
            f"session(action='intervene')."
        )
    return result


def get_matrix() -> dict:
    """Synchronous read for API server."""
    return _cov._load()


async def get_pending(endpoint_id: str | None = None) -> list[dict]:
    """Return pending and in_progress cells, optionally filtered by endpoint."""
    async with _cov._lock:
        data = _cov._load()
    cells = [c for c in data["matrix"] if health.is_open(c)]
    if endpoint_id:
        cells = [c for c in cells if c["endpoint_id"] == endpoint_id]
    return cells


# Injection-type test priority for the focused batch — high-signal types first
# (mirrors the planner's ordering in scan_engine/planner.py).
_BATCH_INJECTION_PRIORITY = [
    "sqli", "xss", "ssti", "cmdi", "ssrf", "xxe", "nosqli", "idor",
    "traversal", "crlf", "mass_assignment", "prototype", "redirect",
]


def _endpoint_closed_count(matrix: list, endpoint_id: str) -> int:
    return sum(1 for c in matrix
              if c.get("endpoint_id") == endpoint_id and health.is_addressed(c))


def _choose_focus_endpoint(pending: list, matrix: list, ep_order: dict,
                           endpoints_by_id: dict | None = None) -> str:
    """Pick the endpoint to focus on: finish one already started (has a closed or
    in_progress cell) before opening new ground; when opening NEW ground, prefer
    the highest-value endpoint (WF-A1) before falling back to registration order."""
    candidates = list({c["endpoint_id"] for c in pending})

    def _started(eid: str) -> bool:
        if _endpoint_closed_count(matrix, eid) > 0:
            return True
        return any(c["endpoint_id"] == eid and c["status"] == "in_progress" for c in pending)

    def _value(eid: str) -> int:
        ep = (endpoints_by_id or {}).get(eid, {})
        return endpoint_value_rank(ep.get("path", ""), ep.get("params"))

    # Depth-first: finish started endpoints first; among unstarted, highest-value
    # first; registration order only as the final tie-break.
    candidates.sort(key=lambda eid: (0 if _started(eid) else 1, _value(eid),
                                     ep_order.get(eid, 1 << 30)))
    return candidates[0]


def select_next_batch(data: dict, count: int = 10, endpoint_id: str | None = None) -> dict:
    """Pure (no-I/O) focused-batch selection over a loaded matrix dict.

    Groups by endpoint (finish one before opening the next), orders by
    high-signal injection type, and returns per-endpoint + overall progress so
    testing is a paced step-by-step loop instead of navigating 700+ cells solo.

    Returns ``{batch, endpoint_focus, progress:{endpoint, overall}, remaining}``;
    each batch cell carries the context to test+close it. Sync so the (sync)
    scan-engine planner can reuse it; ``get_next_batch`` is the async wrapper.
    The mcp_server layer enriches each cell with a concrete test request.
    """
    matrix = data.get("matrix", [])
    endpoints_by_id = {ep["id"]: ep for ep in data.get("endpoints", [])}
    ep_order = {ep["id"]: i for i, ep in enumerate(data.get("endpoints", []))}

    overall_total = len(matrix)
    overall_closed = sum(1 for c in matrix if health.is_addressed(c))
    pending = [c for c in matrix if health.is_open(c)]

    if not pending:
        return {"batch": [], "endpoint_focus": None, "remaining": 0,
                "progress": {"endpoint": "0/0", "overall": f"{overall_closed}/{overall_total}"}}

    focus_id = endpoint_id or _choose_focus_endpoint(pending, matrix, ep_order, endpoints_by_id)
    ep = endpoints_by_id.get(focus_id, {})

    def _prio(cell: dict) -> int:
        it = cell.get("injection_type", "")
        return _BATCH_INJECTION_PRIORITY.index(it) if it in _BATCH_INJECTION_PRIORITY else len(_BATCH_INJECTION_PRIORITY)

    focus_pending = sorted((c for c in pending if c["endpoint_id"] == focus_id), key=_prio)
    chosen = focus_pending[:max(1, count)]

    ep_total = sum(1 for c in matrix if c.get("endpoint_id") == focus_id)
    ep_closed = _endpoint_closed_count(matrix, focus_id)

    batch = [{
        "cell_id":        c.get("id"),
        "endpoint_id":    focus_id,
        "host":           ep.get("host"),
        "endpoint_path":  ep.get("path"),
        "method":         ep.get("method"),
        "param":          c.get("param"),
        "param_type":     c.get("param_type"),
        "injection_type": c.get("injection_type"),
        "auth_context":   ep.get("auth_context"),
    } for c in chosen]

    return {
        "batch": batch,
        "endpoint_focus": {"endpoint_id": focus_id, "path": ep.get("path"), "method": ep.get("method")},
        "progress": {"endpoint": f"{ep_closed}/{ep_total}", "overall": f"{overall_closed}/{overall_total}"},
        "remaining": len(pending),
    }


async def get_next_batch(count: int = 10, endpoint_id: str | None = None) -> dict:
    """Async wrapper around ``select_next_batch`` — loads the matrix under lock."""
    async with _cov._lock:
        data = _cov._load()
    return select_next_batch(data, count, endpoint_id)


def _cell_matches_filters(
    cell: dict,
    ep: dict,
    endpoint_path: str | None,
    method: str | None,
    status: str | None,
    injection_type: str | None,
    param_name: str | None,
    host: str | None = None,
) -> bool:
    """AND-combined filter predicate for list_cells.

    Substring (case-insensitive) match on host, endpoint_path and param_name; exact
    match on method, status, and injection_type. A falsy filter is ignored.
    """
    for val, hay in ((host, ep.get("host")), (endpoint_path, ep.get("path")),
                     (param_name, cell.get("param"))):          # substring, case-insensitive
        if val and val.lower() not in (hay or "").lower():
            return False
    if method and method.upper() != (ep.get("method") or "").upper():
        return False
    if status and status != cell.get("status"):
        return False
    if injection_type and injection_type != cell.get("injection_type"):
        return False
    return True


def _project_cell_with_endpoint(cell: dict, ep: dict) -> dict:
    """Project a matrix cell joined with its endpoint context into the stable
    read-back shape — same keys for every cell, null for fields that aren't set."""
    return {
        "cell_id":         cell.get("id"),
        "host":            ep.get("host"),
        "endpoint_path":   ep.get("path"),
        "method":          ep.get("method"),
        "param_name":      cell.get("param"),
        "param_type":      cell.get("param_type"),
        "injection_type":  cell.get("injection_type"),
        "status":          cell.get("status"),
        "finding_id":      cell.get("finding_id"),
        "tested_by":       cell.get("tested_by"),
        "tested_at":       cell.get("tested_at"),
        "auth_context":    ep.get("auth_context"),
        "notes":           cell.get("notes"),
    }


async def list_cells(
    endpoint_path: str | None = None,
    method:        str | None = None,
    status:        str | None = None,
    injection_type:str | None = None,
    param_name:    str | None = None,
    limit:         int        = 200,
    host:          str | None = None,
) -> dict:
    """Compaction-recovery primitive: return cells with joined endpoint
    context so Smith can rebuild its mental model after context reset.

    Smith's context window can be compacted mid-scan, dropping the cell IDs
    it was carrying. Without a read-back API the only options are (a) re-
    register endpoints (creates duplicates) or (b) guess. This function
    lets Smith fetch the current matrix state and find the cell ID it
    needs by matching against (endpoint_path, method, param_name,
    injection_type).

    Filters are AND-combined. Substring matching on endpoint_path and
    param_name (case-insensitive); exact match on method, status, and
    injection_type. ``limit`` caps the response size — set high for a
    full rebuild, low for a targeted lookup.

    Returns ``{"cells": [...], "total": N, "filtered": M}`` where:
      - cells is the slice of matching cells (each with endpoint context)
      - total is the matrix-wide cell count (for sanity)
      - filtered is the count after filters BEFORE limit truncation
    """
    async with _cov._lock:
        data = _cov._load()

    endpoints_by_id = {ep["id"]: ep for ep in data.get("endpoints", [])}
    all_cells = data.get("matrix", [])

    matched = [
        c for c in all_cells
        if _cell_matches_filters(
            c, endpoints_by_id.get(c.get("endpoint_id"), {}),
            endpoint_path, method, status, injection_type, param_name, host,
        )
    ]

    # Project each cell with its endpoint context so Smith doesn't have to
    # cross-reference two lists. Keep response shape stable: same keys for
    # every cell, null for fields that aren't set.
    out = [
        _project_cell_with_endpoint(cell, endpoints_by_id.get(cell.get("endpoint_id"), {}))
        for cell in matched[:max(0, limit)]
    ]

    return {"cells": out, "total": len(all_cells), "filtered": len(matched)}


async def reset() -> None:
    """Clear the entire coverage matrix (archiving a non-empty one first)."""
    async with _cov._lock:
        # Archive-before-wipe: a target-less re-init through this path previously
        # DESTROYED a live matrix (900+ cells / findings) with no recovery. Copy any
        # non-empty matrix to logs/ before blanking so the forensic record survives.
        try:
            cov_file = _cov.COVERAGE_FILE
            existing = _cov._load()
            if cov_file.exists() and (existing.get("matrix") or existing.get("endpoints")):
                import shutil
                ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                arch_dir = cov_file.parent / "logs"
                arch_dir.mkdir(exist_ok=True)
                shutil.copy2(cov_file, arch_dir / f"coverage_matrix_{ts}.json")
        except Exception:
            pass
        _cov._save({
            "meta": {
                "created": datetime.now(timezone.utc).isoformat(),
                "target": "",
                "total_cells": 0,
                "tested": 0,
                "vulnerable": 0,
                "not_applicable": 0,
                "skipped": 0,
            },
            "endpoints": [],
            "matrix": [],
        })

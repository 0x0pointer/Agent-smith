"""
Coverage matrix actions: endpoint registration, cell updates, dispatch.
"""
import asyncio
import json
from typing import Any

from ._common import log, scan_session
from .coverage_extra import (
    _autofile_crosscutting_findings,
    _do_coverage_auto_crosscutting,
    _do_coverage_next_batch,
    _do_coverage_list,
)
from .sweeps import _do_coverage_id_sweep, _do_coverage_sweep


def _coerce_endpoint_params(raw_params: Any) -> list[dict]:
    """Coerce params from various model formats to a clean list of dicts."""
    if isinstance(raw_params, str):
        try:
            raw_params = json.loads(raw_params)
        except json.JSONDecodeError:
            raw_params = []
    if not isinstance(raw_params, list):
        return []
    clean: list[dict] = []
    for p in raw_params:
        if isinstance(p, str):
            clean.append({"name": p, "type": "query", "value_hint": "string"})
        elif isinstance(p, dict):
            clean.append({
                "name": p.get("name", p.get("param", "")),
                "type": p.get("type", p.get("param_type", "query")),
                "value_hint": p.get("value_hint", p.get("hint", "string")),
            })
    return clean


def _infer_coverage_type(data: dict) -> str:
    """Auto-detect coverage type from data shape when not explicitly provided."""
    if "path" in data:
        return "endpoint"
    if "cell_id" in data:
        return "tested"
    if "updates" in data:
        return "bulk_tested"
    return ""


async def _do_coverage_endpoint(data: dict, cov: Any) -> str:
    """Handle coverage type='endpoint': register an endpoint in the matrix."""
    path = data.get("path", "")
    if not path:
        return (
            "Error: 'path' is required for endpoint registration. "
            "Example: report(action='coverage', data={type:'endpoint', path:'/login', "
            "method:'GET', params:[{name:'q', type:'query', value_hint:'string'}]})"
        )
    clean_params = _coerce_endpoint_params(data.get("params", []))
    result = await cov.add_endpoint(
        path=path,
        method=data.get("method", "GET"),
        params=clean_params,
        discovered_by=data.get("discovered_by", "spider"),
        auth_context=data.get("auth_context", "none"),
        host=data.get("host"),
    )
    if result["dedup"]:
        return f"Endpoint already registered (dedup): {path} {data.get('method', 'GET')}"
    await _emit_coverage_event()
    return (
        f"Endpoint registered: {data.get('method', 'GET')} {path} — "
        f"{result['new_cells']} test cells auto-generated"
    )


async def _do_coverage_tested(data: dict, cov: Any) -> str:
    """Handle coverage type='tested': mark a single cell as tested."""
    result = await cov.update_cell(
        cell_id=data.get("cell_id", ""),
        status=data.get("status", ""),
        notes=data.get("notes", ""),
        finding_id=data.get("finding_id"),
        tested_by=data.get("tested_by", ""),
        artifact_id=data.get("artifact_id", ""),
        reason=data.get("reason", ""),
    )
    if result.kind in ("not_found", "invalid_status"):
        # Common after context compaction: Smith carried the cell ID across a
        # turn boundary, the matrix on disk still has the cell, but the
        # in-context ID was lost OR Smith reconstructed it incorrectly. Point
        # at the recovery primitive instead of leaving Smith to guess (or
        # worse, re-register endpoints, which produces duplicate cells).
        return (
            f"Cell not found: {data.get('cell_id')}. "
            "If your context was recently compacted, fetch the current matrix "
            "via report(action='coverage', type='list') — optionally filter by "
            "endpoint_path, method, param_name, or injection_type to narrow "
            "the response. DO NOT re-register endpoints; the cells are still "
            "on disk."
        )
    if not result.applied:
        return result.message
    # smith-event: coverage transition (training-data Plane A) — fire-and-forget, fail-soft
    try:
        from mcp_server.scan_engine.smith_events import emit_coverage_transition
        emit_coverage_transition({**{k: data.get(k) for k in
                                     ("cell_id", "finding_id", "artifact_id",
                                      "injection_type", "param_name", "endpoint_path", "method")},
                                  "status": result.status})     # as stored, not as proposed
    except Exception:
        pass
    return result.message or f"Cell updated: {data.get('cell_id')}"


async def _do_coverage_bulk(data: dict, cov: Any) -> str:
    """Handle coverage type='bulk_tested': update multiple cells at once."""
    result = await cov.bulk_update([u for u in (data.get("updates") or []) if isinstance(u, dict)])
    await _emit_coverage_event()
    # smith-event: one coverage transition per updated cell — fire-and-forget, fail-soft
    if result.get("updated"):
        try:
            from mcp_server.scan_engine.smith_events import emit_coverage_transition
            for u in (data.get("updates") or []):
                if isinstance(u, dict) and u.get("cell_id") in result.get("applied", {}):
                    emit_coverage_transition({**u, "status": result["applied"][u["cell_id"]]})
        except Exception:
            pass
    if result.get("persistence_fault"):
        lost = len(result.get("unpersisted", []))
        msg = (
            f"⚠️ PERSISTENCE FAULT — {lost} coverage write(s) did NOT land in the run store "
            f"(only {result['updated']} of the attempted updates are durable). This is a "
            f"store/wiring failure, NOT a target or payload problem: re-testing will lose the "
            f"result again. STOP re-running these probes and raise it to the operator via "
            f"session(action='intervene')."
        )
    else:
        msg = f"Bulk update: {result['updated']} cell(s) updated"
    if result["warnings"]:
        msg += f"\n\nINTEGRITY WARNINGS ({len(result['warnings'])}):\n"
        msg += "\n".join(f"  - {w}" for w in result["warnings"])
    return msg


async def _do_coverage_reset(cov: Any) -> str:
    """Handle coverage type='reset': clear the matrix (blocked during active scan)."""
    current = scan_session.get()
    if current and current.get("status") in ("running", "intervention_required"):
        log.note("coverage reset BLOCKED — scan is active. Do NOT reset the matrix mid-scan.")
        return (
            "BLOCKED: Cannot reset coverage matrix while a scan is active. "
            "The matrix tracks your testing progress — resetting it mid-scan destroys that state. "
            "If you need to re-register endpoints, just call coverage(type='endpoint') again — "
            "duplicates are automatically ignored."
        )
    await cov.reset()
    return "Coverage matrix reset."


async def _do_coverage_import(cov_type: str, data):
    """SM-4/SP-3: register EVERY operation of an OpenAPI/Swagger spec (or every
    GraphQL introspected field arg) as coverage cells in ONE call, so the model
    doesn't hand-transcribe a 50-op spec into 50 registrations. Auth is pulled
    from known_assets so an auth-gated schema is fetched under the session."""
    url = (data.get("url") or data.get("spec_url") or "").strip()
    if not url:
        return f"{cov_type} needs a 'url' (the spec URL for import_openapi, the /graphql endpoint for import_graphql)."
    from mcp_server.scan_engine import discovery
    # reuse the spider's auth-assembly so an auth-gated schema is reachable
    from mcp_server.scan_tools.spider import _spider_discovery_auth
    auth = _spider_discovery_auth(None)
    fn = discovery.import_openapi if cov_type == "import_openapi" else discovery.import_graphql
    res = await fn(url, auth=auth)
    if res.get("error"):
        return f"{cov_type} from {url}: {res['error']}"
    extra = res.get("operations") or res.get("fields_args") or 0
    return (f"📥 {cov_type}: registered {res.get('registered', 0)} endpoint(s) / "
            f"{res.get('cells', 0)} coverage cell(s) from {extra} operation(s) at {url}. "
            "The matrix is your test plan — move to per-cell testing (or report(coverage type='sweep')).")


def _prior_norm(s: str) -> str:
    import re
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def _prior_base_domain(host: str) -> str:
    """Crude registrable domain: strip scheme/port/path, keep the last two labels
    (www.foo.bar.com -> bar.com). Good enough to relate a target to a store."""
    import re
    host = re.sub(r"^\w+://", "", (host or "").strip().lower()).split("/")[0].split(":")[0]
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _load_prior_store(path: str):
    """Read+parse a resume.json store; None on any read/parse error (fail-soft)."""
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return None


def _read_json_file(path):
    """Blocking read+parse of a JSON file that RAISES on error. Call via
    asyncio.to_thread from async code so the event loop isn't blocked (S7493)."""
    with open(path) as fh:
        return json.load(fh)


def _store_domain_matches(r: dict, cbd: str) -> bool:
    """True when the target's base domain `cbd` matches the store's target base
    domain or any of its known_assets.domains base domains."""
    if not cbd:
        return False
    if cbd == _prior_base_domain(r.get("target", "")):
        return True
    sdoms = {_prior_base_domain(d) for d in (r.get("known_assets", {}).get("domains") or [])}
    return cbd in sdoms


def _store_ip_matches(r: dict, target: str) -> bool:
    """True when `target` is an IP listed in the store's known_assets.ips."""
    return target.strip() in set(r.get("known_assets", {}).get("ips") or [])


def _score_prior_store(r: dict, target: str, ct: str, cbd: str) -> int:
    """Score one resume.json store `r` against `target`. exact target=100; substring
    either way=80; shared base-domain=70; target IP in known_assets.ips=70; else 0.
    `ct`/`cbd` are the pre-normalized target and its base domain."""
    st = _prior_norm(r.get("target", ""))
    if ct and st:
        if ct == st:
            return 100
        if ct in st or st in ct:
            return 80
    if _store_domain_matches(r, cbd):
        return 70
    if _store_ip_matches(r, target):
        return 70
    return 0


def _find_prior_stores(target: str) -> list:
    """Scan engagements/*/resume.json and score each against `target`. Returns
    candidates sorted by score desc. Scoring: exact target=100; substring either
    way=80; shared base-domain (incl. the store's known_assets.domains)=70; target
    is an IP in the store's known_assets.ips=70; else dropped. Deliberately strict —
    a weak/ambiguous match must NOT be used to auto-skip cells."""
    import glob
    import os
    ct = _prior_norm(target)
    cbd = _prior_base_domain(target)
    cands = []
    for rp in sorted(glob.glob("engagements/*/resume.json")):
        r = _load_prior_store(rp)
        if r is None:
            continue
        score = _score_prior_store(r, target, ct, cbd)
        if not score:
            continue
        cands.append({
            "name": os.path.basename(os.path.dirname(rp)),
            "path": os.path.dirname(rp),
            "store_target": r.get("target", ""),
            "score": score,
            "stats": r.get("stats", {}),
        })
    return sorted(cands, key=lambda c: c["score"], reverse=True)


def _resolve_import_prior_path(data) -> tuple:
    """Resolve the prior-store path for import_prior. When `path` is empty or 'auto',
    auto-select by the CURRENT scan target: use a store ONLY on a confident,
    unambiguous match (best ≥80% and ≥20 ahead of the runner-up); otherwise never
    guess. Returns (path, note_auto, err): on success err is None; when auto-select
    can't pick one, path is '' and err is the operator-facing message to return."""
    path = (data.get("path") or "").strip()
    if path and path.lower() != "auto":
        return path, "", None

    cur = scan_session.get() or {}
    tgt = cur.get("target", "")
    cands = _find_prior_stores(tgt)
    if not cands:
        return "", "", (
            f"import_prior(auto): no engagements/ store matches the current target "
            f"'{tgt}'. See `ls engagements/`, then pass path='engagements/<name>'.")
    top = cands[0]
    runner = cands[1]["score"] if len(cands) > 1 else 0
    if top["score"] >= 80 and (top["score"] - runner) >= 20:
        note_auto = f"auto-matched '{top['name']}' (target='{top['store_target']}', {top['score']}% match)"
        return top["path"], note_auto, None

    lines = [f"  • {c['name']}  target='{c['store_target']}'  match={c['score']}%  "
             f"({c['stats'].get('findings', 0)} findings, {c['stats'].get('pending', '?')} pending)  "
             f"→ path='{c['path']}'" for c in cands[:8]]
    return "", "", ("import_prior(auto): the current target "
                    f"'{tgt}' matches {len(cands)} stores ambiguously — pass an explicit path=:\n"
                    + "\n".join(lines))


def _merge_prior_assets(prior: dict, notes: list) -> int:
    """Merge the prior store's known_assets into the live session (reusing the exact
    accessor the scan uses). Returns the count of merged items; appends a note on
    partial failure. Fail-soft."""
    merged = 0
    try:
        from core.session import assets as _sess_assets
        for atype, items in (prior.get("known_assets") or {}).items():
            if isinstance(items, list) and items:
                _sess_assets.update_known_assets(atype, items)
                merged += len(items)
    except Exception as e:
        notes.append(f"asset merge partial ({e})")
    return merged


def _restore_prior_surface_coverage(prior: dict, notes: list, mode: str = "resume") -> int:
    """Restore the prior store's per-instance surface ledger (deep-pivot network-assess host
    coverage, AI endpoints, etc.) into the live session, set-union per skill, so a resumed
    scan CONTINUES the pivot obligation instead of silently dropping every prior-discovered
    internal host. ``host_reach.carried_over`` decides what a host entry keeps. Fail-soft."""
    sc = prior.get("surface_coverage") or {}
    if not sc:
        return 0
    try:
        import core.session as _sess
        from core.session import host_reach
        if not _sess._current:
            return 0
        live = _sess._current.setdefault("surface_coverage", {})
        restored = 0
        for skill, e in sc.items():
            if not isinstance(e, dict):
                continue
            le = live.setdefault(skill, {"unit": e.get("unit"), "discovered": [], "covered": []})
            if e.get("unit") and not le.get("unit"):
                le["unit"] = e["unit"]
            for key in host_reach.carried_over(skill, e.get("unit"), resuming=mode == "resume"):
                cur = le.setdefault(key, [])
                for v in (e.get(key) or []):
                    if v not in cur:
                        cur.append(v)
                        restored += 1
        _sess._flush()
        return restored
    except Exception as ex:
        notes.append(f"surface-coverage restore partial ({ex})")
        return 0


async def _reregister_prior_endpoints(prior: dict, cov: Any) -> tuple:
    """Re-register the prior store's endpoints (regenerating their cells). Returns
    (old_ep, registered): old_ep maps each prior endpoint id -> (path, method) for
    later cell matching; registered counts the non-dedup registrations."""
    old_ep: dict = {}
    registered = 0
    for ep in (prior.get("endpoints") or []):
        if not isinstance(ep, dict):
            continue
        p = ep.get("path") or ep.get("_normalized")
        m = (ep.get("method") or "GET").upper()
        if not p:
            continue
        old_ep[ep.get("id")] = (p, m)
        try:
            res = await cov.add_endpoint(
                path=p, method=m,
                params=_coerce_endpoint_params(ep.get("params", [])),
                discovered_by="prior-import",
                auth_context=ep.get("auth_context", "none"),
                host=ep.get("host"),   # preserve the host dimension (pivoted endpoints stay distinct)
            )
            if not res.get("dedup"):
                registered += 1
        except Exception:
            continue
    return old_ep, registered


def _index_new_cells_by_key(matrix: dict) -> dict:
    """Index the live matrix cells by (path, method, param, injection_type) -> cell_id."""
    new_eps = {e["id"]: e for e in matrix.get("endpoints", [])}
    idx = {}
    for c in matrix.get("matrix", []):
        e = new_eps.get(c.get("endpoint_id"), {})
        key = ((e.get("path") or "").strip(), (e.get("method") or "GET").upper(),
               c.get("param", ""), c.get("injection_type", ""))
        idx[key] = c.get("id")
    return idx


def _build_prior_skip_updates(prior: dict, old_ep: dict, idx: dict) -> list:
    """Build the 'skipped' bulk-update list for the prior tested_clean + vulnerable
    cells that map onto a live cell (via old_ep -> (path, method) -> idx cell_id)."""
    updates = []
    src = prior.get("generated_from", {}).get("session_id", "prior scan")
    for kind in ("tested_clean_cells", "vulnerable_cells"):
        for pc in (prior.get(kind) or []):
            p, m = old_ep.get(pc.get("endpoint_id"), (None, None))
            if not p:
                continue
            cid = idx.get((p.strip(), m, pc.get("param", ""), pc.get("injection_type", "")))
            if cid:
                was = "vulnerable" if kind.startswith("vuln") else "tested_clean"
                updates.append({"cell_id": cid, "status": "skipped",
                                "notes": f"prior resume: {was} in {src}"})
    return updates


async def _trust_skip_prior_cells(prior: dict, cov: Any, old_ep: dict, mode: str, notes: list) -> int:
    """mode=resume: TRUST & SKIP the prior tested_clean + vulnerable cells so effort
    goes to pending cells only. Returns the count skipped; appends a note on partial
    failure (or in mode=context, that nothing was skipped). Fail-soft."""
    if mode != "resume":
        notes.append("mode=context — prior results loaded as context only, nothing skipped")
        return 0
    skipped = 0
    try:
        matrix = cov.get_matrix()
        idx = _index_new_cells_by_key(matrix)
        updates = _build_prior_skip_updates(prior, old_ep, idx)
        if updates:
            r = await cov.bulk_update(updates)
            skipped = r.get("updated", len(updates)) if isinstance(r, dict) else len(updates)
            await _emit_coverage_event()
    except Exception as e:
        notes.append(f"skip pass partial ({e})")
    return skipped


def _format_import_prior_result(prior: dict, path: str, mode: str, note_auto: str,
                                merged: int, registered: int, skipped: int, notes: list) -> str:
    """Render the operator-facing import_prior summary + the prior-findings brief (so
    the agent knows what's already confirmed and the dedup gate won't re-block it)."""
    findings = prior.get("findings") or []
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(findings, key=lambda f: sev_rank.get(str(f.get("severity", "")).lower(), 5))
    brief_lines = [f"  • [{str(f.get('severity','?')).upper()}] {f.get('title','')}"
                   f"{' ' + f.get('cve') if f.get('cve') else ''}"
                   for f in findings[:20]]
    more = f"\n  … and {len(findings) - 20} more" if len(findings) > 20 else ""
    src_status = prior.get("generated_from", {}).get("source_status")

    return (
        f"📥 import_prior ({mode}) from {path}:\n"
        + (f"  • {note_auto}\n" if note_auto else "")
        + f"  • known_assets merged: {merged} item(s)\n"
        f"  • endpoints registered: {registered}\n"
        f"  • cells trust-skipped (already tested/found): {skipped}\n"
        + (f"  • notes: {'; '.join(notes)}\n" if notes else "")
        + f"  • prior source status: {src_status}\n"
        + (f"\nAlready-confirmed findings ({len(findings)}) — do NOT re-file, build on these:\n"
           + "\n".join(brief_lines) + more if findings else "\nNo prior findings recorded.")
        + "\n\nResume plan: work the PENDING cells (report(action='coverage', type='list', "
          "status='pending')); re-verify a skipped cell only if the app may have changed."
    )


async def _do_coverage_import_prior(data, cov: Any) -> str:
    """Phase 1 of the prior-engagement store: ingest a durable engagements/<name>/
    store (built by scripts/build_engagement_digest.py) into the LIVE scan so a
    stopped scan can resume instead of restarting cold.

    - merges the prior known_assets (creds/tokens/endpoints/tech/ports/domains)
    - re-registers the prior endpoints (regenerating their cells)
    - mode=resume (default): TRUST & SKIP — marks the prior tested_clean AND
      vulnerable cells 'skipped' so the agent spends effort on pending cells only.
      Only sound for an UNCHANGED target; resume.json carries the source timestamp.
    - returns a compact prior-findings brief so the agent knows what's already
      confirmed (and the dedup gate won't re-block it).

    Fail-soft throughout: a malformed/partial store degrades to "assets merged,
    nothing skipped" — it never raises into the scan.
    """
    import os
    mode = (data.get("mode") or "resume").strip().lower()

    path, note_auto, err = _resolve_import_prior_path(data)
    if err is not None:
        return err

    resume_path = path if path.endswith(".json") else os.path.join(path, "resume.json")
    if not os.path.exists(resume_path):
        return (f"import_prior: no resume.json at {resume_path}. Build the store first: "
                f"python3 scripts/build_engagement_digest.py --out {path}")
    try:
        prior = await asyncio.to_thread(_read_json_file, resume_path)
    except Exception as e:
        return f"import_prior: could not read {resume_path}: {e}"

    notes: list[str] = []
    merged = _merge_prior_assets(prior, notes)
    restored_sc = _restore_prior_surface_coverage(prior, notes, mode)
    if restored_sc:
        notes.append(f"restored {restored_sc} prior surface-coverage instance(s) — "
                     "deep-pivot obligation carried forward (resumed scan continues the pivot)")
    old_ep, registered = await _reregister_prior_endpoints(prior, cov)
    skipped = await _trust_skip_prior_cells(prior, cov, old_ep, mode, notes)
    return _format_import_prior_result(
        prior, path, mode, note_auto, merged, registered, skipped, notes)


def _phase_a_drain_gate(cov_type: str) -> str | None:
    """The Phase-A refusal of a breadth DRAIN op, with the wedge guard. Returns the refusal text,
    or None when the drain may proceed.

    Outside Phase A: None (proceed). In Phase A of a RUNNING scan, the live readiness decides:
      * something blocking is still owed in Phase A → the deep-work redirect (never an empty list);
      * nothing is owed → reaching for a drain op means depth is done, so this write path is an
        advance point: ``readiness.advance(max_steps=1)``. Moved → proceed with the drain (now in
        Phase B). Did not move (operator-gated run) → a notice that Phase A is saturated and
        awaits the operator, instead of a refusal that names nothing owed.
    A scan that is not running keeps the legacy redirect (there is no live readiness to read)."""
    from core import session as _sess
    from core.session import phases as _phases
    cur = _sess.get()
    if _phases.current_phase(cur) != _phases.EXPLOIT:
        return None
    r = None
    try:
        from core.session import readiness as _readiness
        if cur and cur.get("status") == "running":
            r = _readiness.assess()
    except Exception:
        r = None
    if r is not None and not r.owed(_phases.EXPLOIT):
        try:
            moved = _readiness.advance(max_steps=1)
        except Exception:
            moved = None
        if moved:
            return None   # Phase A saturated and advanced → the drain is Phase-B work now
        return (
            f"AWAITING OPERATOR — '{cov_type}' is breadth cell-testing (Phase B work). Phase A "
            "(deep exploitation) is saturated: nothing blocking is owed in it any more, but the "
            "phase did not advance automatically (an operator-gated run waits for the operator). "
            "Breadth cell-draining runs once the scan is in Phase B — the operator advances it "
            "from the dashboard.")
    return _phase_a_deepwork_redirect(cov_type, r)


def _redirect_readiness():
    """The readiness the redirect renders when the caller has none: an explicit ``Snapshot`` of
    the in-memory session / findings / matrix, evaluated as given (a scan without a 'running'
    status still gets its obligations named — ``assess()`` with no argument would return none).
    Fail-soft: an unreadable state yields an empty Phase-A readiness (the renderer still never
    returns an empty body)."""
    from core.session import phases as _phases
    from core.session import readiness as _readiness
    try:
        return _readiness.assess(_readiness.snapshot())
    except Exception:
        return _readiness.Readiness(phase=_phases.EXPLOIT, enforce_deep=True)


def _phase_a_deepwork_redirect(cov_type: str, r=None) -> str:
    """Phase A refuses a DRAIN op (sweep / bulk_tested / next_batch / auto_crosscutting) and
    names what Phase A still owes — rendered from the readiness obligations (un-pursued
    high/critical findings, owed skills of PENDING gates only, unweaponized foothold classes —
    advisory on weak profiles — and open exploit bridges), with target text fenced and no tool or
    recipe named: the model chooses the method. ``r`` is the drain gate's live ``Readiness``;
    without one the in-memory state is assessed as given."""
    from mcp_server.session_tools import readiness_render as _render
    if r is None:
        r = _redirect_readiness()
    return _render.redirect(r, cov_type)


async def _do_coverage(data):
    from core import coverage as cov

    cov_type = data.get("type", "")
    log.note(f"coverage({cov_type}): {json.dumps(data)[:300]}")

    if not cov_type:
        cov_type = _infer_coverage_type(data)

    # THREE-PHASE (V1.1.0 restored): Phase A is the slow, manual, UNBOUNDED deep hunt — breadth
    # cell-draining is Phase B and is REFUSED here. That refusal is what keeps the model in the
    # hours-to-days per-cell grind that produced ~90 findings; the earlier "relax Phase A" change
    # (which allowed the server-side ``sweep`` in Phase A) is reverted because it let the model
    # mechanically auto-close the matrix instead of hunting it, collapsing depth. ALL drain ops —
    # the server-side ``sweep`` AND the manual bookkeeping (bulk_tested / next_batch /
    # auto_crosscutting) — are Phase-B-only. Registration and single-cell 'tested' (linking a
    # confirmed exploit to its cell) stay allowed so Phase-A findings are recorded against the matrix.
    if cov_type in ("sweep", "bulk_tested", "next_batch", "auto_crosscutting"):
        refusal = _phase_a_drain_gate(cov_type)
        if refusal is not None:
            return refusal

    if cov_type == "endpoint":
        return await _do_coverage_endpoint(data, cov)
    if cov_type == "tested":
        return await _do_coverage_tested(data, cov)
    if cov_type == "bulk_tested":
        return await _do_coverage_bulk(data, cov)
    if cov_type == "reset":
        return await _do_coverage_reset(cov)
    if cov_type == "list":
        return await _do_coverage_list(data, cov)
    if cov_type == "next_batch":
        return await _do_coverage_next_batch(data, cov)
    if cov_type == "sweep":
        return await _do_coverage_sweep(data, cov)
    if cov_type == "id_sweep":
        return await _do_coverage_id_sweep(data, cov)
    if cov_type in ("import_openapi", "import_graphql"):
        return await _do_coverage_import(cov_type, data)
    if cov_type == "import_prior":
        return await _do_coverage_import_prior(data, cov)
    if cov_type == "auto_crosscutting":
        return await _do_coverage_auto_crosscutting(data, cov)
    return (
        f"Unknown coverage type '{cov_type}'. Use: endpoint, tested, bulk_tested, list, next_batch, "
        f"sweep, id_sweep, import_openapi, import_graphql, import_prior, auto_crosscutting, reset. "
        f"Example: report(action='coverage', data={{type:'endpoint', path:'/login', method:'GET', "
        f"params:[{{name:'user', type:'query', value_hint:'string'}}]}})"
    )


async def _emit_coverage_event() -> None:
    """Append a COVERAGE entry to quick_log with current matrix totals."""
    try:
        from core.quick_log import quick_log as _qlog
        from core import coverage as _cov
        from core.coverage import health
        matrix = _cov.get_matrix()
        n = health.counts(matrix.get("matrix", []))
        await _qlog.append({
            "type":        "COVERAGE",
            "registered":  len(matrix.get("endpoints", [])),
            **{k: n[k] for k in ("pending", "tested", "vulnerable", "not_applicable", "skipped")},
            "na_untooled": n["unverified_na"],
            "untooled":    n["untooled"],
        })
    except Exception:
        pass

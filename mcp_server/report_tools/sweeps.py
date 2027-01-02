"""MCP side of the server-side sweeps: the real probe adapter and the text the model reads.

Which cells are swept, how a probe is retried and what a response earns is decided in
``core.coverage.sweep_run`` and ``core.coverage.id_sweep``.
"""
import hashlib
import json

from ._common import log, scan_session


def _known_assets() -> dict:
    return (scan_session.get() or {}).get("known_assets") or {}


class LiveProbes:
    """The production ``core.coverage.sweep_run.Probes``."""

    async def http(self, url, method, headers=None) -> dict:
        from mcp_server.http_tools import http_probe
        return await http_probe(url, method, headers=headers)

    async def kali(self, command, timeout) -> str:
        from tools import kali_runner
        return await kali_runner.exec_command(command, timeout=timeout)

    def store(self, tool, content) -> str:
        from mcp_server.scan_engine.envelope import store_artifact
        return store_artifact(tool, content)

    def auth_headers(self) -> dict:
        """The freshest captured JWT (``Authorization: Bearer``) and/or session cookies. Empty when
        the scan holds no auth (an unauthenticated run stays unauthenticated)."""
        headers: dict = {}
        try:
            ka = _known_assets()
            toks = ka.get("auth_tokens") or []
            if toks and isinstance(toks[-1], dict) and toks[-1].get("value"):
                headers["Authorization"] = f"Bearer {toks[-1]['value']}"
            pairs = [f"{c['name']}={c.get('value', '')}"
                     for c in (ka.get("session_cookies") or [])
                     if isinstance(c, dict) and c.get("name")]
            if pairs:
                headers["Cookie"] = "; ".join(pairs)
        except Exception:
            pass
        return headers


async def _do_coverage_sweep(data, cov):
    """Probe → evaluate → auto-close-clean / flag-candidates for pending cells, so the model doesn't
    hand-run every probe and thread every artifact_id — the mechanical bookkeeping small models drop."""
    from core.coverage import sweep_run

    target = (scan_session.get() or {}).get("target", "")
    if not target:
        return "Sweep needs a running scan with a target."
    return _format_sweep_report(await sweep_run.run(
        LiveProbes(), target, technologies=_known_assets().get("technologies"),
        max_cells=max(1, min(int(data.get("max_cells", 25) or 25), 60)),
        endpoint_id=data.get("endpoint_id")))


def _sweep_notes(r) -> str:
    """The OOB blind-SSRF outcome and the stack-impossible cells pre-closed, '' when neither ran."""
    notes = []
    if r.oob_fired:
        note = f"OOB blind-SSRF: fired {r.oob_fired} probe(s), {r.oob_confirmed} confirmed via callback"
        if r.oob_fired > r.oob_confirmed:
            note += (f", {r.oob_fired - r.oob_confirmed} awaiting a callback (they lag — re-run the sweep or "
                     "session(action='oob_poll') to re-check; no callback = not reaching an SSRF sink)")
        notes.append(note + ".")
    if r.structural.get("applied"):
        notes.append(f"Pre-closed {r.structural['applied']} stack-impossible cell(s) N/A (fact basis): "
                     f"{', '.join(sorted(r.structural.get('ruled_out', {})))}.")
    return " ".join(notes)


def _format_sweep_report(r) -> str:
    """Render the operator-facing sweep summary + the CANDIDATES to confirm."""
    from core.prompt_fence import fence as _fence
    notes = _sweep_notes(r)
    if not r.probed and not r.oob_fired:
        return ("Sweep: no pending server-side-sweepable cells (injection "
                "ssti/xss/cmdi/traversal/sqli, or cross-cutting method_tampering/rate_limit). "
                "Other types need OOB/diffing/judgment, or just linger pending (they don't "
                "block completion) — test those manually." + (f" {notes}" if notes else ""))
    lines = [
        f"🧹 SWEEP: probed {r.probed} pending cell(s) — "
        f"{r.closed} auto-closed tested_clean, {len(r.candidates)} candidate(s), "
        f"{r.blocked} auth-blocked, {len(r.unevaluated)} not evaluated (405/429), "
        f"{r.inconclusive} inconclusive."
    ]
    if notes:
        lines.append(notes)
    if r.blocked:
        lines.append("Auth-blocked cells stayed pending — re-run the sweep once authenticated.")
    if r.unevaluated:
        lines.append(
            f"{len(r.unevaluated)} cell(s) not evaluated — the probe was bounced with HTTP "
            f"405 (wrong method) / 429 (throttled) before the app ran it, so they stayed "
            f"pending (a bounce is not evidence of clean). Re-test with the endpoint's real "
            f"method / after backing off: "
            + "; ".join(f"cell {u['cell_id']} [{u['injection']}] — {u['basis']}"
                        for u in r.unevaluated[:10])
            + (" …" if len(r.unevaluated) > 10 else ""))
    if not r.candidates:
        lines.append("No exploitable candidates surfaced by the sweep on these cells.")
        return "\n".join(lines)
    lines.append("\nCANDIDATES — confirm each, file a finding, then close the cell vulnerable "
                 "with the linked artifact_id:")
    for cand in r.candidates:
        lines.append(
            f"  • cell {cand['cell_id']} [{cand['injection']}] on {_fence(cand['endpoint'])} "
            f"param {_fence(cand['param'])} — {cand['basis']} (artifact_id={cand['artifact_id']}). "
            f"report(action='finding', …) then report(action='coverage', data={{type:'tested', "
            f"cell_id:'{cand['cell_id']}', status:'vulnerable', finding_id:'<id>', artifact_id:'{cand['artifact_id']}'}})"
        )
    return "\n".join(lines)


async def _do_coverage_id_sweep(data, cov):
    """#4 — bounded, deterministic IDOR/BOLA id enumeration, gated on the request
    that already worked (the confirmed primitive). Fires nearest-first around the
    baseline id, diffs the responses, and surfaces authorization-boundary /
    distinct-object ids as CANDIDATES (never auto-filed — the model confirms + files).
    Deliberate (the model supplies the baseline), bounded (<=100 probes), fail-soft."""
    from core.coverage import id_sweep as _ids

    url = (data.get("url") or "").strip()
    baseline = data.get("baseline")
    if not url or baseline in (None, ""):
        return ("id_sweep needs data.url (the request that worked) and data.baseline (the id in it "
                "to vary). Put a {} placeholder where the id goes, or the literal id value in the url. "
                "Example: report(action='coverage', data={type:'id_sweep', "
                "url:'http://t/order/{}/receipt', baseline:300123, window:50}).")
    if "{}" not in url and str(baseline) not in url:
        return f"id_sweep: baseline '{baseline}' is not in the url and no {{}} placeholder present."
    method = (data.get("method") or "GET").upper()
    window = data.get("window", 40)
    max_probes = min(int(data.get("max_probes", 60) or 60), 100)
    probes = LiveProbes()
    auth = probes.auth_headers() or None

    def mk(idv) -> str:
        return url.replace("{}", str(idv)) if "{}" in url else url.replace(str(baseline), str(idv))

    async def fetch(u) -> dict:
        resp = await probes.http(u, method, auth)
        body = resp.get("body", "") or ""
        return {"status": resp.get("status", 0), "length": len(body),
                "body_hash": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16]}

    try:
        baseline_result = await fetch(mk(baseline))
        ids = _ids.plan_ids(baseline, window, max_probes, data.get("extra_ids"))
        results = []
        for idv in ids:
            try:
                r = await fetch(mk(idv))
                r["id"] = idv
                results.append(r)
            except Exception as exc:  # fail-soft — one dead probe never aborts the sweep
                log.note(f"id_sweep probe error id={idv}: {exc}")
    except Exception as exc:
        return f"id_sweep could not run: {exc}"

    verdict = _ids.evaluate(baseline_result, results)
    artifact_id = probes.store(
        "id_sweep", json.dumps({"baseline_url": mk(baseline), "baseline": baseline_result,
                                "results": results, "verdict": verdict})[:20_000])
    from core.prompt_fence import fence as _fence
    head = (f"🔑 ID-SWEEP: probed {len(results)} id(s) around {_fence(str(baseline))} — "
            f"{verdict['verdict']}. {verdict['basis']} (artifact_id={artifact_id}).")
    if verdict["verdict"] != "candidate":
        return head + "\nNo broken-object-authorization candidate surfaced."
    lines = [head, "\nCANDIDATE ids — confirm each reads another principal's object, then file "
             "an IDOR/BOLA finding citing the artifact_id:"]
    for h in verdict["hits"]:
        lines.append(f"  • id={h['id']} (HTTP {h['status']}) — {h['why']}")
    return "\n".join(lines)

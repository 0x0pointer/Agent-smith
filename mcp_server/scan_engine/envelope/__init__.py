"""
Canonical response envelope — every tool returns this exact shape.

The envelope is the only thing that enters the LLM context window.
Raw output lives in artifacts, referenced by artifact_id.

This package is a facade: `wrap()` (the central entry point) lives here and
every externally-imported name is re-exported so `import mcp_server.scan_engine.envelope`
continues to expose the same surface as the pre-split module, including for
tests that patch attributes on this module.
"""
from __future__ import annotations

import re

from mcp_server.scan_engine.artifacts import store_artifact
from mcp_server.scan_engine.budget import enforce_budget, get_tool_budget, get_profile
from mcp_server.scan_engine.planner import compute_next
from mcp_server.scan_engine.state import get_state
from mcp_server.scan_engine.summarizers import summarize

# --- Shared state, constants, and the Envelope dataclass --------------------
from mcp_server.scan_engine.envelope._common import (
    Envelope,
    _compact_state,
    _log,
    _REPO_ROOT,
    _QA_STATE_FILE,
    _STEERING_FILE,
    _RECOVERY_SNAP_FILE,
    _last_qa_shown_ts,
    _qa_alert_last_shown,
    _QA_ALERT_DEDUP_SECONDS,
)

# --- Scan gate (HIR / SCAN_COMPLETED short-circuit) -------------------------
from mcp_server.scan_engine.envelope.gates import _check_scan_gate

# --- Tool-invocation recording + known-asset extraction ---------------------
from mcp_server.scan_engine.envelope.assets import (
    _record_invocation,
    _persist_httpx_assets,
    _persist_port_scan_assets,
    _JWT_RE,
    _AUTH_PATH_HINTS,
    _update_jwt_tokens,
    _update_credentials,
    _update_session_cookies,
    _persist_http_auth_assets,
    _extract_and_persist_assets,
)

# --- Context-pressure tracking + recovery snapshots -------------------------
from mcp_server.scan_engine.envelope.pressure import (
    _check_context_pressure,
    _maybe_write_recovery_snapshot,
)

# --- Steering / duplicate / QA-alert injection ------------------------------
from mcp_server.scan_engine.envelope.qa_injection import (
    _inject_steering_directives,
    _inject_duplicate_warning,
    _inject_qa_alerts_into_envelope,
    _filter_qa_alerts_by_dedup,
)

# --- HTTP-request auth-signal detectors -------------------------------------
from mcp_server.scan_engine.envelope.auth_detect import (
    _is_zero_status,
    _is_auth_attempt,
    _AUTH_PAYLOAD_FIELDS,
    _AUTH_FIELD_RE,
)

# --- Missing-Authorization warning ------------------------------------------
from mcp_server.scan_engine.envelope.auth_warning import (
    _request_carries_auth,
    _inject_missing_auth_warning,
    _AUTH_HEADER_NAMES_LOWER,
    _AUTH_HEADER_PATTERNS,
    _AUTH_QUERY_PATTERNS,
)

# --- Quick log --------------------------------------------------------------
from mcp_server.scan_engine.envelope.quick_log import (
    _build_quick_log_entry,
    _enrich_http_request_entry,
    _mark_tool_error,
    _quick_log_tool,
)

# --- Broken-scan sentinel ---------------------------------------------------
from tools.base import SCAN_FAILED_SENTINEL


def _check_scan_failed(tool: str, raw_output: str) -> str | None:
    """Return a failure-envelope JSON string when raw_output is a BROKEN-scan
    sentinel (issue #178), else None. Surfacing the failure as an anomaly +
    warning here guarantees it is visible for EVERY tool, regardless of whether
    the tool has a summarizer that would otherwise swallow a plain error line."""
    if not isinstance(raw_output, str) or not raw_output.startswith(SCAN_FAILED_SENTINEL):
        return None
    msg = raw_output[len(SCAN_FAILED_SENTINEL):].strip()
    headline = msg.splitlines()[0] if msg else "scan did not complete"
    try:
        # Store the stripped message (never the NUL-prefixed sentinel) as the proof.
        artifact_id = store_artifact(tool, msg or headline)
    except Exception:
        artifact_id = None
    try:
        state = _compact_state(get_state())
    except Exception:
        state = {}
    env = Envelope(
        summary=f"⚠ SCAN FAILED — {tool}: {headline}",
        facts=[],
        anomalies=[f"{tool} scan did NOT complete — empty findings do NOT mean clean; re-run before trusting the output"],
        evidence={"error": msg[:2_000]},
        next={"required": [], "recommended": []},
        artifact=artifact_id,
        session_state=state,
        warnings=[f"{tool} FAILED ({headline})"],
    )
    return env.to_json()


def _attribute_http_surface_coverage(tool: str, ctx: dict) -> None:
    """PR-C: attribute an http_request to a discovered surface instance of the active
    skill (AI / auth). http_request does NOT flow through _record()/add_tool_called,
    so the per-instance ledger would otherwise never see HTTP probing. The scan/kali/
    redteam tools already attribute via add_tool_called, so only http_request is handled
    here. NON-BLOCKING + fail-soft; idempotent with the add_tool_called path."""
    if tool != "http_request":
        return
    try:
        from core.session import surface_ledger as _ledger
        _ledger.attribute_covered("http_request", ctx.get("url") or ctx.get("target") or "")
    except Exception:
        pass


_REACH_POS = (
    "open port", "http/1", "http/2", "200 ok",
    "status: 2", "status: 3", "status: 4", "status: 5", "banner",
)
_REACH_MAX = 20_000


_REACH_POS_VETO = re.compile(r"\b(?:no|0) open ports?\b", re.IGNORECASE)
_PORT_SCAN_CMD_RE = re.compile(r"^\s*(?:sudo\s+)?(?:proxychains4?\s+(?:-q\s+)?)?(nmap|naabu)\b")
_NMAP_NO_PING_RE = re.compile(r"(?<!\S)-P(?:n|0)\b", re.IGNORECASE)


def _structured_contact(result) -> bool:
    """Positive contact evidence that is NOT attributable per host (structured evidence /
    summary keywords). Only used to credit a scan that targeted exactly ONE host; it never
    marks a host unreachable."""
    ev = getattr(result, "evidence", {}) or {}
    if isinstance(ev, dict) and (ev.get("ports") or ev.get("findings") or ev.get("tech")
                                 or ev.get("status") or ev.get("server")):
        return True
    s = f"{getattr(result, 'summary', '')}".lower()
    if _REACH_POS_VETO.search(s):        # "no open ports found" contains "open port"
        return False
    return any(m in s for m in _REACH_POS)


def _evidence_hosts(result) -> set[str]:
    """Hosts the summarizer's STRUCTURED evidence names as contacted — naabu
    ``evidence['hosts']`` (hosts with an open port) and ``ports`` entries carrying host/ip.
    Attributable per host, so usable however many hosts were targeted."""
    ev = getattr(result, "evidence", {}) or {}
    if not isinstance(ev, dict):
        return set()
    named: set[str] = set()
    for h in ev.get("hosts") or []:
        if isinstance(h, str):
            named.add(h)
        elif isinstance(h, dict):
            named.update(str(h[k]) for k in ("host", "ip") if h.get(k))
    for p in ev.get("ports") or []:
        if isinstance(p, dict):
            named.update(str(p[k]) for k in ("host", "ip") if p.get(k))
    return {n.strip().lower() for n in named if n and n.strip() not in ("?", "")}


def _deep_pivot_host_tracking(tool: str, result, ctx: dict, raw_output: str) -> None:
    """Deep-pivot (danger/benchmark), fail-soft, NON-BLOCKING:
      1) PROMOTE internal hosts from ANY tool's output (not just finding-prose/http_request) —
         closes the gap where nmap/naabu/nuclei/spider/kali output never promoted.
      2) Credit a scan that REACHES a promoted host to the host-unit skills regardless of the
         active skill (mis-attribution fix), or record it unreachable on per-host negative
         evidence. Verdicts are PER HOST (mcp_server.pivot.reach); an unattributable host is
         left pending, never marked unreachable."""
    try:
        from core import session as _sess
        if not _sess.deep_pivot_enabled(_sess.get()):
            return
        from core import pivot as _pivot
        text = f"{getattr(result, 'summary', '')} {getattr(result, 'evidence', '')} {(raw_output or '')[:4000]}"
        _pivot.handle_internal_host_discovery(text, source=tool)
        from core.session import surface_ledger as _ledger
        from mcp_server.pivot.command import describe
        from mcp_server.pivot.reach import reach_verdicts, mentions_host, REACHED, DEAD_END
        na = (_sess.get().get("surface_coverage") or {}).get("network-assess") or {}
        promoted = [h for h in na.get("discovered", []) if h]
        if not promoted:
            return
        out = (raw_output or "")[:_REACH_MAX]
        command = str(ctx.get("command") or "")
        named, probe_out, proxied = describe(tool, ctx, out)
        requested = [h for h in promoted if mentions_host(named, h)]
        ev_hosts = _evidence_hosts(result)
        targeted = [h for h in promoted
                    if h in requested or h.lower() in ev_hosts or mentions_host(probe_out, h)]
        if not targeted:
            return
        cmd_m = _PORT_SCAN_CMD_RE.match(command)
        scanner = tool if tool in ("nmap", "naabu") else (cmd_m.group(1) if cmd_m else "")
        # nmap WITHOUT -Pn prints "Host is up" only for hosts that answered discovery. Only
        # known when we see the command line (kali); scan(tool='nmap') hides its flags.
        if tool == "nmap":
            # scan(tool='nmap'): discovery runs unless the caller's flags disable it.
            host_up = not _NMAP_NO_PING_RE.search(str(ctx.get("flags") or ""))
        else:
            host_up = bool(cmd_m and cmd_m.group(1) == "nmap" and not _NMAP_NO_PING_RE.search(command))
        # Through a SOCKS tunnel the proxy answers connects / pings itself, so closed ports,
        # "Host is up" and silence prove nothing — only open ports count.
        # (``proxied``, from describe().) Hosts are judged on probe output. Only when the call named exactly ONE host is all of
        # its output about that host.
        kw = {"port_scan": bool(scanner), "proxied": proxied, "host_up_is_evidence": host_up}
        verdicts = reach_verdicts(probe_out, targeted, **kw)
        if len(requested) == 1:
            verdicts.update(reach_verdicts(out, requested, **kw))
        for h in targeted:
            if h.lower() in ev_hosts:
                verdicts[h] = REACHED
        # Whole-result contact evidence (a status, an open port) belongs to the ONE host the call
        # was pointed at — never to a host that only appears in the output.
        if (targeted == requested and len(requested) == 1
                and verdicts[requested[0]] != DEAD_END and _structured_contact(result)):
            verdicts[requested[0]] = REACHED
        # Reached first: a NEW reach re-opens earlier dead-ends, so recording a dead-end from
        # this same output before a reach would undo it.
        for h in targeted:
            if verdicts[h] == REACHED:
                _ledger.record_host_scanned(h, True)
        for h in targeted:
            if verdicts[h] == DEAD_END:
                _ledger.record_host_scanned(h, False)
    except Exception:
        pass


# Tools whose output can carry a leaked config / .env / stack-trace body worth parsing for
# backend creds + hosts. http_request fetches /.env etc.; kali covers `cat`/`curl` of a config file.
_CONFIG_LEAK_TOOLS = ("http_request", "kali", "kali_sqlmap")
_CONFIG_LEAK_MAX = 200_000


def _leak_body(raw: str) -> str:
    """The text to scan for a config leak: the HTTP response ``body`` field when the output is our
    JSON envelope (http_request serialises ``{status, headers, body}``), else the raw text.
    JSON-encoding escapes the .env's newlines to ``\\n``; returning the decoded ``body`` (or
    unescaping as a fallback) keeps KEY=VALUE boundaries intact so the parser still matches."""
    s = raw or ""
    if s.lstrip().startswith("{"):
        try:
            import json as _json
            obj = _json.loads(s)
            if isinstance(obj, dict) and isinstance(obj.get("body"), str):
                return obj["body"]
        except Exception:
            pass
    return s.replace("\\n", "\n").replace("\\r", "\n").replace("\\t", " ")


def _fmt_backend_service(e: dict) -> str:
    """A leaked backend endpoint as a flat ``scheme://host:port`` inventory string."""
    scheme = f"{e['scheme']}://" if e.get("scheme") else ""
    port = f":{e['port']}" if e.get("port") else ""
    return f"{scheme}{e.get('host', '')}{port}"


def _persist_config_leak(creds: list, secrets: list, endpoints: list) -> None:
    """Persist the parsed config-leak assets into known_assets (credentials / secrets /
    backend_services). Secrets + backend services ride scalar buckets, so a standalone key never
    trips the distinct-username BOLA gate that keys on credentials."""
    from core import session as _sess
    if creds:
        _sess.update_known_assets("credentials", creds)
    if secrets:
        _sess.update_known_assets("secrets", secrets)
    if endpoints:
        _sess.update_known_assets("backend_services", [_fmt_backend_service(e) for e in endpoints])


def _config_leak_assets(tool: str, raw_output: str, artifact_raw) -> None:
    """Capture reusable creds, standalone secrets, and backend host:port leaked in a config/.env/
    stack-trace body into known_assets — the seeds the credential-pivot chain (a DB/Redis login
    behind the app) needs, which the login-POST-only credential extractor never produced from an
    env-file leak. NON-BLOCKING, fail-soft, and NOT deep-pivot-gated (leaked creds are useful in
    every run; internal backend HOSTS still ride the deep-pivot promoter)."""
    try:
        if tool not in _CONFIG_LEAK_TOOLS:
            return
        body = _leak_body((artifact_raw if artifact_raw is not None else raw_output))[:_CONFIG_LEAK_MAX]
        from core import secretleak
        creds = secretleak.extract_credentials(body)
        secrets = secretleak.extract_secrets(body)
        endpoints = secretleak.extract_backend_endpoints(body)
        if creds or secrets or endpoints:
            _persist_config_leak(creds, secrets, endpoints)
    except Exception:
        pass


def wrap(tool: str, raw_output: str, context: dict | None = None,
         artifact_raw: str | None = None) -> str:
    """Central entry point: raw tool output in, canonical envelope JSON out.

    Args:
        tool: tool name (e.g. "httpx", "http_request", "kali_sqlmap")
        raw_output: the raw string output from the tool — drives the inline
            summary AND the cost meter, so it must stay bounded.
        context: tool-specific context (url, method, params, etc.)
        artifact_raw: when given, the content STORED as the on-disk artifact
            instead of raw_output. Lets a tool keep a large full body (e.g. a
            50 KB OpenAPI spec) retrievable via session(action='artifact')
            without that body inflating context or the cost estimate — the
            inline envelope and cost still come from the bounded raw_output.

    Returns:
        JSON string of the canonical envelope
    """
    blocked = _check_scan_gate(tool)
    if blocked:
        return blocked

    # Broken-scan short-circuit (issue #178): a non-ok container exit / timeout /
    # missing-codebase mount is marked with SCAN_FAILED_SENTINEL by _run(). Emit a
    # visible failure envelope here — BEFORE any tool-specific summarizer — so the
    # failure cannot be swallowed into a clean-looking "0 results" (the net.py
    # summarizers drop "["-prefixed / non-JSON lines). This also fixes the
    # pre-existing timeout-string swallow.
    failed = _check_scan_failed(tool, raw_output)
    if failed:
        return failed

    ctx = context or {}

    # Control-plane progress heartbeat (multi-run only): a tool just completed, so
    # clear the in-flight flag and advance the sequence. This is the forward-progress
    # signal the supervisor keys off to distinguish a working run from a wedged one.
    # Fail-soft; no-op in single-run mode.
    try:
        from core import run_heartbeat
        run_heartbeat.beat("tool_end", tool)
    except Exception:
        pass

    # 1. Store raw output as artifact + remember it as the session's most-recent
    #    proof, so a finding filed right after auto-links it (adjudication can
    #    then reuse it instead of forcing a re-run). artifact_raw (when set) is
    #    the full, un-clipped body — stored but never sent inline / costed.
    artifact_id = store_artifact(tool, artifact_raw if artifact_raw is not None else raw_output)
    try:
        from core import session as _sess
        _sess.set_last_artifact(tool, artifact_id)
    except Exception:
        pass

    # 2. Run tool-specific summarizer
    result = summarize(tool, raw_output, ctx)

    # 2a. Record tool invocation with summary (P1 — dedup + recovery)
    is_duplicate = _record_invocation(tool, ctx, result.summary)

    # 2b. Extract and persist known assets (P2 — auto-accumulation)
    _extract_and_persist_assets(tool, result, ctx)

    # 2c. PR-C: advisory surface-coverage attribution for http_request (bypasses
    # _record/add_tool_called, so attribute it here). NON-BLOCKING + fail-soft.
    _attribute_http_surface_coverage(tool, ctx)

    # 2d. Deep-pivot (danger/benchmark): promote internal hosts from ANY tool output and
    # credit reached-host scans to the host-unit skills regardless of active skill.
    _deep_pivot_host_tracking(tool, result, ctx, raw_output)

    # 2d-bis. Config / secret-leak capture: parse a leaked .env/config/stack-trace body for backend
    # creds + hosts into known_assets so the credential-pivot chain has seeds. Fail-soft, non-blocking.
    _config_leak_assets(tool, raw_output, artifact_raw)

    # 2e. Checkpoint the engagement digest to Source, so a scan that dies before
    # complete() does not take what it learned with it. Spaced out, non-blocking, fail-soft.
    try:
        from core import source_checkpoint
        source_checkpoint.checkpoint()
    except Exception:
        pass

    # 3. Compute server-determined state and planner next-actions
    state = get_state()
    plan = compute_next(tool, state)

    # Merge: planner required/recommended take priority, summarizer adds tool-specific ones
    merged_required = plan["required"] + result.required
    # Cap recommended to 3 — Smith acts on item 1, rarely on 2-3, never on 4+
    merged_recommended = (plan["recommended"] + result.recommended)[:3]
    warnings = plan["warnings"]

    # Cap facts to 5 — full detail lives in the artifact; facts are orientation only
    capped_facts = result.facts[:5]

    # 4. Build envelope — prepend first required action to summary so models see it
    summary = result.summary
    if merged_required:
        # Skip planner "Start scan" directives if session is already running
        actionable = [r for r in merged_required if not r.startswith("Start scan:")]
        if actionable:
            summary += f"\n\nEXECUTE NEXT: {actionable[0]}"
            if len(actionable) > 1:
                summary += f"\n(then {len(actionable) - 1} more required action(s) in next.required)"

    env = Envelope(
        summary=summary,
        facts=capped_facts,
        anomalies=result.anomalies,
        evidence=result.evidence,
        next={"required": merged_required, "recommended": merged_recommended},
        artifact=artifact_id,
        session_state=_compact_state(state),
        warnings=warnings,
    )

    # 5. Enforce budget (profile-aware) — may truncate facts/evidence
    budget = get_tool_budget(tool)
    enforced = enforce_budget(env, budget, artifact_id)

    # 5.5. Steering directives — inject first; return value suppresses QA summary prepend
    directive_injected = _inject_steering_directives(enforced)

    # 5.6. QA alerts — high urgency only; skip summary prepend when directive already owns it
    _inject_qa_alerts_into_envelope(enforced, suppress_summary_prepend=directive_injected)

    # 5.7. Duplicate tool call warning
    if is_duplicate:
        _inject_duplicate_warning(enforced, tool)

    # 5.7b. Missing-Authorization warning. When an http_request returns 401/403
    # and the caller did NOT send an Authorization header, but known_assets has
    # at least one valid JWT, inject a high-pri warning telling Smith to retry
    # with the token. This catches the loop where Smith fires injection payloads
    # at /api/* without auth and accumulates 401s until HIR_AUTH_FAILURE fires.
    if tool == "http_request":
        _inject_missing_auth_warning(enforced, ctx)

    # 5.8. Quick log — fire-and-forget, does not block
    _quick_log_tool(tool, ctx, result.summary, result)

    # 5.9. smith-event capture (training-data Plane A) — fire-and-forget, fail-soft, does not block
    try:
        from mcp_server.scan_engine.smith_events import emit_tool_call
        emit_tool_call(tool, ctx, result, artifact_id)
    except Exception:
        pass

    # 6. Context tracking (P4) — charge, check pressure tiers, periodic snapshot
    json_str = enforced.to_json()
    json_str = _check_context_pressure(enforced, json_str)

    return json_str


__all__ = [
    "wrap",
    "Envelope",
    "store_artifact",
    "enforce_budget",
    "get_tool_budget",
    "get_profile",
    "compute_next",
    "get_state",
    "summarize",
    "_compact_state",
    "_log",
    "_REPO_ROOT",
    "_QA_STATE_FILE",
    "_STEERING_FILE",
    "_RECOVERY_SNAP_FILE",
    "_last_qa_shown_ts",
    "_qa_alert_last_shown",
    "_QA_ALERT_DEDUP_SECONDS",
    "_check_scan_gate",
    "_record_invocation",
    "_persist_httpx_assets",
    "_persist_port_scan_assets",
    "_JWT_RE",
    "_AUTH_PATH_HINTS",
    "_update_jwt_tokens",
    "_update_credentials",
    "_update_session_cookies",
    "_persist_http_auth_assets",
    "_extract_and_persist_assets",
    "_check_context_pressure",
    "_maybe_write_recovery_snapshot",
    "_inject_steering_directives",
    "_inject_duplicate_warning",
    "_inject_qa_alerts_into_envelope",
    "_filter_qa_alerts_by_dedup",
    "_is_zero_status",
    "_is_auth_attempt",
    "_AUTH_PAYLOAD_FIELDS",
    "_AUTH_FIELD_RE",
    "_request_carries_auth",
    "_inject_missing_auth_warning",
    "_AUTH_HEADER_NAMES_LOWER",
    "_AUTH_HEADER_PATTERNS",
    "_AUTH_QUERY_PATTERNS",
    "_build_quick_log_entry",
    "_enrich_http_request_entry",
    "_mark_tool_error",
    "_quick_log_tool",
]

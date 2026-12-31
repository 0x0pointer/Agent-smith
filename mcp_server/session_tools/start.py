"""session(action='start') — scan bootstrap + human-facing start message."""
import os

from core import logger as log
from core import session as scan_session
from core.sources import resolve_source
from mcp_server._app import _session_tools_called

import mcp_server.session_tools as _st
from .start_helpers import (
    _reset_coverage_matrix,
    _prior_findings_brief,
    _start_first_move,
    _norm_target,
)


def _start_response(cfg: dict, classification: dict, target: str, scan_mode: str,
                    depth: str, is_resume: bool, source_note: str = "") -> str:
    """Build the human-facing scan-start message (advisory routing + EXECUTE NOW)."""
    lim = cfg["limits"]
    cost_str = f"${lim['max_cost_usd']:.2f}" if lim['max_cost_usd'] is not None else "unlimited"
    time_str = f"{lim['max_time_minutes']}min" if lim['max_time_minutes'] is not None else "unlimited"
    call_limit_str = f"{lim['max_tool_calls']} tool calls" if lim['max_tool_calls'] > 0 else "unlimited"
    log.note(
        f"Scan started — target={target}  depth={depth}  "
        f"limits: {cost_str} / {time_str} / {call_limit_str}"
    )
    _ignored = cfg.get("ignored_limits")
    if _ignored:
        log.note(
            f"Dropped caller-supplied limit(s) on uncapped depth '{depth}': {_ignored} "
            "(pass force_limits=true to honour them)"
        )
    mode_label = (
        "BENCHMARK (auto-exploit critical findings)" if scan_mode == "benchmark"
        else "Pentest (human-in-the-loop for exploitation decisions)"
    )
    first_move = _start_first_move(classification, target)
    dash_url = _dashboard_url()
    lines = [
        "Scan started.",
        f"  Target: {target} | Depth: {cfg['depth_label']} | Mode: {mode_label} | Limits: {cost_str}/{time_str}/{call_limit_str}",
        f"  Target classification (advisory — override if recon says otherwise): "
        f"kind={classification['kind']} → recommended {classification['skill_prior']} "
        f"({classification['reason']})",
        f"  Model profile: {cfg.get('model_profile', 'full')} "
        f"({cfg.get('model_profile_reason', 'default')}) — scopes context/output budgets. "
        f"Override with options={{model_profile: 'full|medium|small'}} or env SMITH_MODEL_PROFILE.",
        *([source_note] if source_note else []),
        "",
        "  ┌─ DASHBOARD ─────────────────────────────────────────────────────────",
        f"  │  {dash_url}",
        "  │  Open in a browser to watch this scan live. The #k=… token is the",
        "  │  dashboard key — it is REQUIRED to load data, and a new scan mints a",
        "  │  new one. Show this link to the operator before you go silent.",
        "  └─────────────────────────────────────────────────────────────────────",
        "  ⚠ AI-generated content may be incorrect. It should always be validated by a person.",
        "",
    ]
    lines += _optional_start_lines(cfg, depth, scan_mode, target, is_resume)
    lines += [
        "EXECUTE NOW (do not ask questions): first give the operator the DASHBOARD",
        "link shown above, then continue silently from here.",
        "  report(action='dashboard', data={'port': 7777})",
        first_move if not is_resume else "  Continue from recovery state above — follow EXECUTE_NOW field.",
        "",
        *_start_next_steps(classification, target),
        "",
        "Skills available for full workflow automation (invoke instead of improvising):",
        "  /pentester /web-exploit /param-fuzz /business-logic /codebase /ai-redteam",
        "  /cloud-security /ad-assessment /network-assess /lateral-movement /credential-audit",
        "  /post-exploit /container-k8s-security /osint /ssl-tls-audit /email-security",
        "  /metasploit /reverse-shell /analyze-cve /threat-modeling /aikido-triage",
        "  /gh-export /remediate /request-cves",
        "  See CLAUDE.md for full skill descriptions and trigger conditions.",
        "",
        "DEFINITION OF DONE: this scan is complete when the COVERAGE MATRIX is worked —",
        "every endpoint/param tested or justified not_applicable — NOT when you've found",
        "some bugs. Finding vulnerabilities happens WHILE you work the matrix; it is not a",
        "substitute for it. After each tool call you'll be handed the next cells to test;",
        "keep working them. Completion is coverage-gated and will be refused while the",
        "matrix is mostly untested.",
    ]
    return "\n".join(lines)


def _start_next_steps(classification: dict, target: str) -> list[str]:
    """The 'Then in order' boot sequence, tailored to the target kind. A white-box
    codebase review boots with the static analysers, not a web/port sweep — so a
    codebase-only scan isn't greeted with naabu/spider/nuclei steps that make no
    sense against a local path."""
    if classification.get("kind") == "codebase":
        return [
            "Then in order (skip steps already done if this is a resume):",
            f"  scan(tool='semgrep', target='{target}')",
            f"  scan(tool='trufflehog', target='{target}')",
            "  Invoke /codebase for the full OWASP ASVS white-box workflow",
            "  File each issue with report(action='finding', ...) — cite file:line in trace=",
        ]
    return [
        "Then in order (skip steps in tools_already_run if this is a resume):",
        f"  scan(tool='naabu', target='{target}')",
        f"  scan(tool='spider', target='{target}')",
        "  Register endpoints with report(action='coverage', data=...)",
        f"  scan(tool='nuclei', target='{target}')",
        "  Test each coverage cell with http() or kali()",
    ]


def _optional_start_lines(cfg: dict, depth: str, scan_mode: str, target: str, is_resume: bool) -> list[str]:
    lines: list[str] = []
    ignored_limits = _ignored_limits_lines(cfg, depth)
    if ignored_limits:
        lines.extend(ignored_limits)
    if scan_mode == "benchmark":
        lines.extend(_benchmark_mode_lines())
    if depth == "danger" or scan_mode == "benchmark":
        lines.extend(_deep_pivot_lines())
    prior_brief = _prior_findings_brief(target)
    if prior_brief:
        lines.extend([prior_brief, ""])
    if is_resume:
        lines.extend([
            "RESUME DETECTED: existing scan state found for this target.",
            "Recovery state follows — read it before issuing any tool calls:",
            "",
            _st._do_recovery(),
            "",
        ])
    anti_fp_lines = _anti_fp_digest_lines()
    if anti_fp_lines:
        lines.extend(anti_fp_lines)
    return lines


def _ignored_limits_lines(cfg: dict, depth: str) -> list[str]:
    ignored = cfg.get("ignored_limits")
    if not ignored:
        return []
    parts = ", ".join(f"{k}={v}" for k, v in ignored.items())
    return [
        f"  ⓘ IGNORED caller-supplied limit(s) [{parts}] — depth '{depth}' runs until",
        "    complete (no cost/time/call cap) by design, so these were dropped. This scan",
        "    is UNCAPPED; end it with session(action='complete') or the dashboard. To bound",
        "    it deliberately, re-start with options={'force_limits': true, 'max_time_minutes': N}.",
        "",
    ]


def _benchmark_mode_lines() -> list[str]:
    return [
        "BENCHMARK MODE: On critical/high findings, do NOT pause — exploit the chain autonomously.",
        "Demonstrate full impact: RCE → execute commands, SQLi → dump data, SSRF → pivot internally.",
        "Document every step as a finding. Self-resolvable HIR pauses are auto-resolved in this mode.",
        "",
    ]


def _deep_pivot_lines() -> list[str]:
    return [
        "DEEP-PIVOT MODE: when SSRF/RCE/file-read reveals an INTERNAL host (RFC1918 10./172.16-31./",
        "192.168., *.cluster.local, cloud IMDS, a pod IP), it is auto-promoted to known_assets and",
        "becomes a per-host SCAN SURFACE — you CANNOT complete the scan while any discovered internal",
        "host is unscanned. These hosts are NEW SURFACES WITHIN THIS SAME SCAN: do NOT call",
        "session(action='start') for an internal host (that spawns a separate scan and drops the",
        "depth) — register and test them here. For EACH internal host:",
        "  1. tunnel in FIRST — a direct scan from Kali usually can't route to a cluster-internal IP.",
        "     kali('chisel server …')+client, or kali('ssh -D 1080 user@PIVOT -N -f') + proxychains4.",
        "  2. THROUGH the tunnel: naabu/nmap top-ports → httpx → nuclei against the host.",
        "  3. if a web/API service is up: spider it + register endpoints host-qualified",
        "     (report(action='coverage', data={path:'http://<host>:<port>/…', host:'<host>:<port>'})),",
        "     then run /web-exploit · /api-security against them.",
        "If a host is genuinely UNREACHABLE (no pivot foothold / network-isolated), document that as a",
        "dead-end and move on — don't loop on it. Honor out_of_scope.",
        "",
    ]


def _anti_fp_digest_lines() -> list[str]:
    try:
        from core.adjunction import anti_fp_digest
    except Exception:
        return []
    return [anti_fp_digest(), ""]


# Reason string recorded on every steering directive cancelled at scan start.
_CLEARED_ON_START = "cleared on new scan start"


def _purge_stale_steering() -> None:
    """Purge stale adjudication/triage/skill-chain steering directives on scan start.

    These ride get_active() into the spawn prompt (core/api_server/smith.py) and
    the session status/recovery responses, so an un-acknowledged directive left
    over from a prior run (operator triage that never finished, a legacy
    FORCE_COMPLETE_ADJUDICATION, or a MISSING_WEB_EXPLOIT mandate) would otherwise
    replay into — and hijack — this fresh run. Starting a scan is a deliberate
    reset; the operator re-triggers triage via the dashboard button if they want it.
    """
    try:
        from core.steering import steering_queue
        steering_queue.cancel_by_trigger("TRIAGE_ADJUDICATION", _CLEARED_ON_START)
        steering_queue.cancel_by_trigger("FORCE_COMPLETE_ADJUDICATION", _CLEARED_ON_START)
        for _trig in ("MISSING_WEB_EXPLOIT", "MISSING_PARAM_FUZZ", "MISSING_BUSINESS_LOGIC"):
            steering_queue.cancel_by_trigger(_trig, _CLEARED_ON_START)
    except Exception:
        pass


def _archive_qa_state() -> None:
    """Archive + clear the QA daemon's input log and alert state so a prior scan's
    entries don't re-derive stale skill-chain alerts against this run. Archive
    rather than delete."""
    try:
        import shutil
        from datetime import datetime as _dt, timezone as _tz
        from core.coverage import COVERAGE_FILE
        base = COVERAGE_FILE.parent
        arch = base / "logs"; arch.mkdir(exist_ok=True)
        _ts = _dt.now(_tz.utc).strftime("%Y%m%d_%H%M%S")
        for stale in ("quick_log.json", _st._QA_STATE_FILENAME):
            p = base / stale
            if p.exists():
                shutil.copy2(p, arch / f"{p.stem}_{_ts}.json")
                p.unlink()
    except Exception:
        pass


def _prior_progress(existing: dict) -> tuple[int, int, object]:
    """Capture persisted completion progress BEFORE ``scan_session.start()`` writes a fresh doc,
    so a same-target RESUME keeps its attempt/pass progress instead of silently starting the
    thorough passes over. Read through ``Counters.from_doc`` (the epoch reset applies: a
    force-complete the operator already resolved does not carry its count over).

    Returns ``(complete_attempts, analysis_passes, scan_phase)``."""
    from core.session import completion as C
    c = C.Counters.from_doc(existing, resolved_force_count=C.resolved_force_count(existing))
    return (
        c.attempts,
        c.passes,
        existing.get("scan_phase"),   # preserve three-phase progress on resume
    )


def _resolve_scan_mode(opts: dict) -> str:
    """Normalize the requested scan_mode, defaulting anything unknown to 'pentest'."""
    scan_mode = str(opts.get("scan_mode", "pentest")).lower()
    return scan_mode if scan_mode in ("pentest", "benchmark") else "pentest"


def _announce_dashboard_token() -> None:
    """Mint a fresh per-session dashboard token (new session == new dashboard key)
    and print its link to the MCP server's stderr.

    The dashboard URL carries the token in the URL *fragment*; the FastAPI
    middleware requires it as a bearer token on every /api/* call. stderr is the
    operator's own console / `docker logs` — the one channel that does NOT depend
    on the agent choosing to relay the report(action='dashboard') result, which the
    EXECUTE-NOW block otherwise tells it to run silently. A fragment never reaches
    an HTTP access log (see dashboard_auth docstring); stderr is operator-facing."""
    try:
        from core import dashboard_auth
        _tok = dashboard_auth.mint_token()
        import sys as _sys
        print(
            f"\n[agent-smith] Dashboard → http://localhost:7777/#k={_tok}\n"
            "[agent-smith]   open in a browser; the #k=… token is required to load "
            "scan data (a new scan mints a new token).\n"
            "[agent-smith]   ⚠ AI-generated content may be incorrect. It should always be validated by a person.\n",
            file=_sys.stderr, flush=True,
        )
    except Exception:
        pass


def _apply_classification_and_resume(classification: dict, is_resume: bool,
                                     prev_complete_attempts: int,
                                     prev_analysis_passes: int,
                                     prev_scan_phase) -> None:
    """Store the target classification on the live session and, on a same-target
    resume, restore the completion/phase progress ``scan_session.start()`` just
    zeroed (so an MCP restart mid-thorough-scan doesn't lose pass progress)."""
    _cur = scan_session.get()
    if _cur is None:
        return
    _cur["classifier"] = classification
    if is_resume and (prev_complete_attempts or prev_analysis_passes):
        # Only attempts + passes carry over: the epoch is rebased on the NEW doc's history, the
        # tool-invocation marks restart with its empty invocation list, the refund base and the
        # surface fingerprint start fresh (as the legacy in-memory reset did).
        from core.session import completion as C
        C.Counters(attempts=prev_complete_attempts, passes=prev_analysis_passes,
                   force_epoch=C.resolved_force_count(_cur)).to_doc(_cur)
    # Resume keeps its three-phase progress — a scan resumed mid-coverage/synthesis must
    # not snap back to Phase A (which would restart the deep hunt and re-block completion).
    if is_resume and prev_scan_phase:
        _cur["scan_phase"] = prev_scan_phase
    scan_session._flush()


def _clear_adjunction_log() -> None:
    """Clear the adjunction log for the new scan (best-effort)."""
    try:
        from core.adjunction.log import clear as _adj_log_clear
        _adj_log_clear()
    except Exception:
        pass


def _dashboard_url() -> str:
    """Existing dashboard link (read the token, don't mint — a resume must not invalidate
    the operator's already-open tab)."""
    try:
        from core import dashboard_auth
        _tok = dashboard_auth.read_token()
    except Exception:
        _tok = None
    return f"http://localhost:7777/#k={_tok}" if _tok else "http://localhost:7777/"


def _resume_in_place_response(live: dict) -> str:
    """A re-issued start() landed on a scan that is still RUNNING (respawned MCP process,
    or the model re-calling start). Resume it in place — DO NOT re-initialise (that reset
    target/depth and wiped known_assets + the wishlist mid-run; IMPROVEMENT-PLAN 1.1) —
    and hand back the recovery brief so the agent picks up exactly where it left off."""
    return "\n".join([
        "RESUME — a scan on this target is already RUNNING; state preserved (NOT reset).",
        f"  Target: {live.get('target')} | Depth: {live.get('depth')} | "
        f"Mode: {live.get('scan_mode', 'pentest')} | Phase: {live.get('scan_phase', '?')}",
        f"  Dashboard: {_dashboard_url()}",
        "",
        "Recovery state follows — read it, then continue from EXECUTE_NOW (do not re-run "
        "finished steps, do not re-register endpoints; the matrix is on disk):",
        "",
        _st._do_recovery(),
    ])


def _running_scan_refusal(live: dict, requested: str) -> str:
    """A start() for a DIFFERENT target arrived while a scan is still running. Don't
    silently switch targets (that is the mid-run clobber). Tell the operator how to
    proceed instead (IMPROVEMENT-PLAN 1.1)."""
    return "\n".join([
        f"REFUSED: a scan on {live.get('target')!r} (depth={live.get('depth')}, "
        f"phase={live.get('scan_phase', '?')}) is still RUNNING.",
        f"Starting a new scan on {requested!r} would discard that live scan's state "
        "(coverage matrix, known_assets, findings linkage, gates, wishlist).",
        "",
        "If this is an internal host reached via the foothold, do NOT start a new scan — "
        "it is a NEW SURFACE WITHIN THE RUNNING SCAN (register + test it host-qualified "
        "here; see the deep-pivot guidance in the running scan's start output).",
        "",
        "Otherwise finish the current scan first (session(action='complete')), or, to "
        "replace it deliberately, re-issue start with options={..., 'force_restart': true}.",
    ])


def _resolve_start_target(opts: dict) -> tuple[str, str]:
    """Resolve the effective target and codebase path for a start().

    The target is OPTIONAL — a white-box codebase review has no live target. The
    codebase path is taken from an explicit ``codebase`` / ``codebase_path`` /
    ``path`` option, or, when neither a target nor a codebase option is given, from
    an already-pinned ``PENTEST_TARGET_PATH`` (a prior set_codebase). When no live
    target is supplied but a codebase is, the codebase path BECOMES the effective
    target so classification ('codebase'), scope, and the start message all treat
    the run as white-box. Returns ``(effective_target, codebase_path)``; both are
    '' when the caller gave neither.
    """
    target = str(opts.get("target", "") or "").strip()
    codebase = ""
    for key in ("codebase", "codebase_path", "path"):
        v = opts.get(key)
        if v:
            codebase = str(v).strip()
            break
    if not codebase and not target:
        codebase = os.environ.get("PENTEST_TARGET_PATH", "").strip()
    if codebase:
        codebase = os.path.abspath(codebase)
    if not target and codebase:
        target = codebase
    return target, codebase


def _pin_codebase(codebase: str) -> str | None:
    """Pin ``PENTEST_TARGET_PATH`` to the codebase dir (same effect as
    session(action='set_codebase')) so semgrep/trufflehog and white-box finding
    validation resolve against it. Returns an error string if it is not a
    directory, else None."""
    if not os.path.isdir(codebase):
        return (
            f"REFUSED: codebase path {codebase!r} is not a directory. "
            "Pass a valid local path in options={'codebase': '/path/to/repo'}."
        )
    os.environ["PENTEST_TARGET_PATH"] = codebase
    log.note(f"codebase target set to {codebase}")
    return None


def _no_target_response() -> str:
    """No live target AND no codebase — there is nothing to scan."""
    return "\n".join([
        "REFUSED: nothing to scan — give a target or a codebase.",
        "",
        "The target is OPTIONAL (a white-box codebase review needs none), but a scan",
        "needs ONE of:",
        "  • a live target — session(action='start', options={'target': 'https://app.example.com'})",
        "  • a codebase    — session(action='start', options={'codebase': '/path/to/repo'})",
        "",
        "For a grey-box run, pass BOTH (target + codebase), or add source review after",
        "starting with session(action='set_codebase', options={'path': '/path/to/repo'}).",
    ])


def _do_start(opts):
    # Reconcile with disk FIRST (IMPROVEMENT-PLAN 1.1): a RESPAWNED MCP process has an
    # empty in-memory cache, so without this a re-issued start would see no session and
    # re-initialise over the scan that is still running on disk.
    if scan_session.get() is None:
        scan_session.load_from_disk()
    else:
        scan_session._reconcile_if_external_write()
    existing = scan_session.get() or {}
    if existing.get("status") == "intervention_required":
        return (
            "SCAN PAUSED — awaiting human intervention. "
            "Respond via session(action='resume', options={choice: '...', message: '...'}) "
            "before starting a new scan."
        )
    # Target is OPTIONAL — a codebase-only (white-box) scan has no live target. Resolve
    # the effective target from either a live target or a codebase path (option, or an
    # already-pinned PENTEST_TARGET_PATH); when only a codebase is given it becomes the
    # effective target so classification/scope/display treat the run as white-box.
    target, codebase = _resolve_start_target(opts)
    force_restart = bool(opts.get("force_restart"))
    # Live-scan guard: never silently re-initialise over a running scan. Resume it in
    # place when the same target is re-issued (the respawn case); refuse a different
    # target so the operator can't accidentally switch targets mid-run. force_restart
    # bypasses both to replace the scan deliberately.
    if existing.get("status") == "running" and not force_restart:
        live = scan_session.resume_if_running()
        if live is not None:
            if target and _norm_target(live.get("target")) != _norm_target(target):
                return _running_scan_refusal(live, target)
            return _resume_in_place_response(live)
    # Nothing to scan (no live target AND no codebase) → refuse with guidance rather
    # than start an empty-target web scan.
    if not target:
        return _no_target_response()
    # White-box: pin the codebase (if one was given) so semgrep/trufflehog and the
    # finding-validation file:line resolver use it — same effect as a separate
    # session(action='set_codebase'). A non-directory is a hard error here.
    if codebase:
        err = _pin_codebase(codebase)
        if err:
            return err
    _prev_complete_attempts, _prev_analysis_passes, _prev_scan_phase = _prior_progress(existing)
    _session_tools_called.clear()

    # Coverage matrix lifecycle: only reset when the target changes.
    # Same target = keep matrix (resume interrupted scan or view completed results).
    # Different target = archive old matrix, then reset.
    from core.coverage import get_matrix

    prev = scan_session.get()
    prev_target = prev.get("target", "") if prev else ""
    cov = get_matrix()
    has_data = len(cov.get("matrix", [])) > 0
    is_resume = _reset_coverage_matrix(target, prev_target, has_data)
    depth = opts.get("depth", "standard")
    scan_mode = _resolve_scan_mode(opts)
    source_resolution = resolve_source(opts.get("source", "")) if "source" in opts else {
        "source": None, "available": [], "error": None, "errors": [],
    }
    source_note = _source_note(source_resolution, explicit="source" in opts)
    cfg = scan_session.start(
        target=target, depth=depth,
        scope=opts.get("scope"),
        out_of_scope=opts.get("out_of_scope"),
        max_cost_usd=opts.get("max_cost_usd"),
        max_time_minutes=opts.get("max_time_minutes"),
        max_tool_calls=opts.get("max_tool_calls"),
        skill=opts.get("skill"),
        model_profile=opts.get("model_profile"),  # None → auto-detect from env
        scan_mode=scan_mode,
        source_instance=source_resolution.get("source"),
        force_limits=bool(opts.get("force_limits")),  # thorough/danger ignore caps unless set
    )
    _announce_dashboard_token()
    # Deterministic target classification — an advisory PRIOR, never a gate. It
    # never overrides the LLM's own skill routing; it just makes the recommended
    # first move fit the target kind so AUTONOMOUS/CI runs don't greet a codebase
    # path or an IP range with a web scan. Stored for the dashboard too.
    from core.target_class import classify_target
    classification = classify_target(target)
    # White-box convenience: a bare codebase PATH passed as the target pins itself, so
    # semgrep/trufflehog and white-box finding validation resolve against it without a
    # separate set_codebase call. Only when it's a real directory and nothing is pinned
    # yet; fail-soft.
    if (classification.get("kind") == "codebase"
            and not codebase
            and not os.environ.get("PENTEST_TARGET_PATH")
            and os.path.isdir(target)):
        os.environ["PENTEST_TARGET_PATH"] = os.path.abspath(target)
        log.note(f"codebase target auto-pinned to {os.path.abspath(target)}")
    _apply_classification_and_resume(
        classification, is_resume,
        _prev_complete_attempts, _prev_analysis_passes, _prev_scan_phase,
    )
    _clear_adjunction_log()
    _purge_stale_steering()
    # On a NON-resume start, reset the QA daemon's input log + alert state so a
    # prior scan's SPIDER/SKILL/TOOL entries don't re-derive stale skill-chain
    # alerts against this run (the cross-session bleed that hijacked a fresh
    # ai-redteam scan into /web-exploit). Archive rather than delete.
    if not is_resume:
        _archive_qa_state()
    return _start_response(cfg, classification, target, scan_mode, depth, is_resume, source_note)


_PRIOR_MEMORY_K = 5


async def _do_start_async(opts) -> str:
    """start, plus what the client's memory vault holds on this target: digests of earlier
    engagements, so a re-scan opens knowing what was found and tested before. Reads only a
    registered ``memory_<client>`` / ``memory_default`` vault; a miss adds nothing."""
    msg = _do_start(opts)
    try:
        current = scan_session.get() or {}
        target = str(current.get("target") or "").strip()
        if current.get("status") != "running" or not target:
            return msg
        from core import source_client
        memory = source_client.memory_source(target)
        if not memory:
            return msg
        kind = ((current.get("classifier") or {}).get("kind") or "").strip()
        query = " ".join(f"prior engagement {target} {kind} findings tested endpoints".split())
        result = await source_client.search(query, k=_PRIOR_MEMORY_K, tags=["digest"], source=memory)
        if not result.get("items"):
            return msg
        block = source_client.render_search(
            result, heading=f"Prior engagements — Source: {memory['name']}")
        return (f"{msg}\n\n{block}\n"
                "(Digests of earlier runs. They may be out of date: verify before relying on them.)")
    except Exception:
        return msg


def _source_note(source_resolution: dict, explicit: bool) -> str:
    source = source_resolution.get("source")
    if source:
        return f"  Source: {source['name']} ({source['url']})"
    if not explicit:
        return ""
    available = source_resolution.get("available") or []
    suffix = f" Available valid names: {', '.join(available)}." if available else " No valid Source names are configured."
    return f"  Source: none bound. {source_resolution.get('error') or 'No Source was bound.'}{suffix}"

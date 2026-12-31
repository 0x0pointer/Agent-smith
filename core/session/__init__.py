"""
Scan session
============
Defines the target, scope, depth, and hard limits for a pentest run.
A scan ends when Claude calls complete_scan() OR when any hard limit is hit —
whichever comes first.

Depth presets
-------------
  recon    — port scan + subdomains + HTTP probe only
             fast, low-noise, safe to run on most targets
             default limits: $0.10  |  15 min  |  10 tool calls

  standard — recon + nuclei vuln scan + directory fuzzing
             catches the most common issues without being too loud
             default limits: $0.50  |  45 min  |  25 tool calls

  thorough — standard + full Kali toolchain (nikto, sqlmap, testssl, …)
             comprehensive but noisy — confirm authorisation first
             default limits: $100.00  |  8 hours  |  unlimited tool calls

  danger   — thorough + autonomous internal-host pivot: when SSRF/RCE reveals
             internal hosts, promote them to assets and port-scan + re-run
             recon/web/api against each (no cap). Authorized labs only.
             shares the deep-pivot behaviour with scan_mode="benchmark".

Hard limit enforcement
----------------------
Call check_limits(cost_summary) before running any tool.
Returns a stop-message string when a limit is exceeded; None otherwise.
The stop message is returned directly to Claude as the tool result, which
causes it to stop invoking further tools and write the final report.

Output file
-----------
  session.json  (served by core/api_server at GET /api/session)

Layout
------
The implementation is split across focused submodules; import from
``core.session`` exactly as before — every name is re-exported here.

  __init__        this file — mutable state (_current), presets, _TRIGGER_MAP,
                  cross-process reconciliation bookkeeping vars, and the facade
  lifecycle       scan start/complete, get, load_from_disk, triage flags
  limits          hard-limit enforcement (check_limits/_stop), remaining,
                  context-pressure tracking (charge_context/get_context_pressure)
  intervention    Human-Intervention-Required (HIR) trigger/resolve/get
  persistence     session.json flush, cross-process reconcile, stale-PID
                  refresh, and the smith_proc scan-lock helpers
  process_detect  Smith caller detection (_detect_smith_caller + helpers)
  gates           gate tracking + skill/step/tools-called bookkeeping
  assets          known-assets vault, tool-invocation log, spider-failure gate
  setup_gates     manual-setup capability gates (capabilities.yaml)

The mutable ``_current`` cache, paths, and _TRIGGER_MAP live here in the package
namespace so they stay patchable as ``core.session.NAME`` (the suite patches
_SESSION_FILE, _current, _REPO_ROOT, _last_local_write_mtime, _detect_smith_caller).
The submodules read them back via ``import core.session as _sess`` and access
``_sess.<name>`` at call time — reading + mutating ``_current`` in place, and
(for start/complete/load/reconcile) rebinding ``_sess._current`` on the package
itself, so every name stays patchable and no import cycle forms.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from core import paths as _paths

# ── Depth presets ─────────────────────────────────────────────────────────────

PRESETS: dict[str, dict] = {
    "recon": {
        "label":       "Recon only",
        "description": "Port scan · subdomain enum · HTTP probe — no active exploitation",
        "max_cost_usd":     0.10,
        "max_time_minutes": 15,
        "max_tool_calls":   10,
    },
    "standard": {
        "label":       "Standard",
        "description": "Recon + nuclei vulnerability scan + directory fuzzing",
        "max_cost_usd":     0.50,
        "max_time_minutes": 45,
        "max_tool_calls":   25,
    },
    "thorough": {
        "label":       "Thorough",
        "description": "Standard + full Kali toolchain — runs until complete (no cost/time cap)",
        "max_cost_usd":     None,
        "max_time_minutes": None,
        "max_tool_calls":   0,
    },
    "danger": {
        "label":       "Danger (thorough + deep pivot)",
        "description": "Thorough + autonomous internal-host pivot after SSRF/RCE — promote "
                       "discovered hosts, port-scan + re-run recon/web/api per host (no cost/time cap)",
        "max_cost_usd":     None,
        "max_time_minutes": None,
        "max_tool_calls":   0,
    },
}

# ── Depth / scan-mode behaviour predicates ────────────────────────────────────
# Keep the branching logic in ONE place so new depth values don't require hunting
# down scattered ``== "thorough"`` string literals across the codebase.

#: Depth presets that get the full thorough treatment (3 analysis passes, no
#: auto-complete, white-box pass enforcement, deeper checkpoint cadence, …).
#: ``danger`` is ``thorough`` plus the deep-pivot behaviour gated below.
THOROUGH_LIKE: frozenset[str] = frozenset({"thorough", "danger"})


def is_thorough_like(depth: str | None) -> bool:
    """True when `depth` should behave like ``thorough`` (incl. ``danger``)."""
    return (depth or "") in THOROUGH_LIKE


#: The limits of an uncapped run: no cost ceiling, no time ceiling, and
#: ``max_tool_calls == 0`` — the "no call cap" sentinel the limit checks read as
#: unlimited. It is 0, never None: the comparisons are ``max_tool_calls > 0`` and
#: ``None > 0`` would TypeError.
UNLIMITED_LIMITS: dict[str, object] = {
    "max_cost_usd": None, "max_time_minutes": None, "max_tool_calls": 0,
}


def is_uncapped(depth: str | None, scan_mode: str = "pentest",
                force_limits: bool = False) -> bool:
    """True when a run has NO cost/time/call limit by contract.

    thorough and danger depths AND ``benchmark`` scan_mode run until the operator
    stops them — unless the operator deliberately bounds the run with
    ``force_limits``. Keyed in one place so every caller agrees.
    """
    if force_limits:
        return False
    return is_thorough_like(depth) or str(scan_mode or "").lower() == "benchmark"


def compute_limits(depth: str | None, scan_mode: str = "pentest",
                   max_cost_usd: float | None = None,
                   max_time_minutes: int | None = None,
                   max_tool_calls: int | None = None,
                   force_limits: bool = False) -> tuple[dict, dict]:
    """The limits dict for a run, plus any caller-supplied caps that were dropped.

    For an uncapped run (thorough/danger depth or benchmark mode, not force_limits)
    the limits are forced to :data:`UNLIMITED_LIMITS` and any caller ``max_*`` is
    dropped (recorded in the returned ``ignored`` so the start message can say the
    run is uncapped) — a weak model composing start() tends to populate those caps
    with plausible-but-wrong numbers that silently throttle a run meant to run to
    completion. Otherwise explicit caps are honoured, falling back to the depth preset.
    """
    preset = PRESETS.get(depth or "", PRESETS["standard"])
    ignored: dict[str, object] = {}
    if is_uncapped(depth, scan_mode, force_limits):
        for name, val in (("max_cost_usd", max_cost_usd),
                          ("max_time_minutes", max_time_minutes),
                          ("max_tool_calls", max_tool_calls)):
            if val is not None:
                ignored[name] = val
        return dict(UNLIMITED_LIMITS), ignored
    # Resolve each cap: None -> the depth preset; 0 -> explicit "Unlimited"
    # (uncapped for THIS field, on ANY depth — the dashboard's Unlimited option
    # sends 0); any positive value -> that explicit cap. Mapping 0 to the field's
    # uncapped value also avoids a nonsensical "limit 0" that would lock a run at
    # once (check_limits treats None cost/time and 0 tool_calls as uncapped).
    def _cap(value: float | int | None, preset_val: object, uncapped_val: object) -> object:
        if value is None:
            return preset_val
        if value == 0:
            return uncapped_val
        return value
    limits = {
        "max_cost_usd":     _cap(max_cost_usd,     preset["max_cost_usd"],     None),
        "max_time_minutes": _cap(max_time_minutes, preset["max_time_minutes"], None),
        "max_tool_calls":   _cap(max_tool_calls,   preset["max_tool_calls"],   0),
    }
    return limits, ignored


def _fresh_completion_counters() -> dict:
    """Zeroed ``sess['completion']`` (core.session.completion.Counters, lazily imported)."""
    from dataclasses import asdict
    from core.session.completion import Counters
    return asdict(Counters())


def seed_session_doc(run_id: str, target: str, depth: str = "standard",
                     scope: list[str] | None = None, out_of_scope: list[str] | None = None,
                     *, limits: dict | None = None, scan_mode: str = "pentest",
                     client: str = "", model: str = "", workdir: str = "",
                     status: str = "starting", started: str | None = None,
                     source_instance: dict | None = None,
                     operator_gated: bool = False) -> dict:
    """A COMPLETE session document for a control-plane run, seeded BEFORE the worker
    calls ``session(action="start")``.

    The control plane creates a run's session row up front and the worker is then
    meant to call session(start) (which fully initialises the session). But a weak
    model may run a tool first, and several tools hard-read session fields
    (``limits``, ``skill_history``, …) — a partial doc KeyErrors. This seeds every
    field session(start) would, with safe empty defaults, so any tool works before
    start(); the worker's later start() replaces the whole document. Keep the field
    set in sync with ``lifecycle.start``'s ``_sess._current``.
    """
    preset = PRESETS.get(depth or "", PRESETS["standard"])
    now = started or datetime.now(timezone.utc).isoformat()
    if limits is None:
        limits, _ = compute_limits(depth, scan_mode)
    # model_profile from the operator's chosen model (control-plane wiring fix). Previously
    # this was a hardcoded None, so the dashboard/supervisor/companion read None pre-start and
    # the worker then resolved to 'full' regardless of the actual model. We feed detect_profile
    # the model it was always meant to see; the detection heuristic itself is unchanged.
    _prof, _prof_reason = (None, "")
    if model:
        from core.model_detect import classify_model
        _prof, _prof_reason = classify_model(model)
    if not _prof:
        from core.model_detect import detect_profile
        _prof, _prof_reason = detect_profile()
    return {
        "id":            str(uuid.uuid4()),
        "run_id":        run_id,
        "target":        target,
        "depth":         depth,
        "depth_label":   preset["label"],
        "description":   preset["description"],
        "scope":         scope or [target],
        "out_of_scope":  out_of_scope or [],
        "started":       now,
        "finished":      None,
        "status":        status,
        "stop_reason":   None,
        "limits":        limits,
        "ignored_limits": None,
        "skill":         None,
        "skill_history": [],
        "tools_called":  [],
        "current_step":  None,
        "scan_phase":    "exploit",
        "gates":         [],
        "surface_coverage": {},
        "deferred_gates": [],
        "setup_gates":   [],
        "spider_failures": {},
        "model_profile": _prof,
        "model_profile_reason": _prof_reason,
        "scan_mode":     scan_mode,
        "source_instance": source_instance,
        "tool_invocations": [],
        "known_assets": {
            "domains": [], "ips": [], "ports": [], "technologies": [], "endpoints": [],
            "credentials": [], "auth_tokens": [], "auth_endpoints": [],
            "oob_interactions": [], "devices": [],
        },
        "context_chars_sent": 0,
        "completion":         _fresh_completion_counters(),
        "complete_attempts":  0,
        "analysis_passes":    0,
        # Control-plane run metadata (absent from a single-run session.json).
        "workdir": workdir,
        "client":  client,
        "model":   model,
        # Per-scan phase control (New-scan wizard "Operator-controlled phases"): when True,
        # gates._phases_operator_gated holds this run at each A→B→C boundary until the operator
        # advances (instead of auto-advancing on saturation). Carried across session(start) +
        # resume via _adopt_seed_into_current. Default False = auto-advance on strict saturation.
        "operator_gated": bool(operator_gated),
        # Marks this as a control-plane SEED written before the worker called
        # session(action="start"). lifecycle.start ADOPTS a seed (keeps its id +
        # accumulated known_assets/skill_history/tools_called) instead of building a
        # fresh document over it, so the control plane and the worker converge on ONE
        # session document — the single-init-path guarantee. Cleared by start().
        "control_plane_seed": True,
    }


def deep_pivot_enabled(session: dict | None) -> bool:
    """True when a session opts into deep post-exploit pivoting — i.e. auto-promote
    SSRF/RCE-discovered internal hosts to assets and drive per-host scanning.

    Enabled by the ``danger`` depth (pentest, human-in-the-loop) OR ``benchmark``
    scan_mode (fully autonomous). The two session fields are independent; this is
    the single gate every new deep-pivot behaviour keys off, so neither field has
    to know about the other.
    """
    if not session:
        return False
    return session.get("depth") == "danger" or session.get("scan_mode") == "benchmark"

_REPO_ROOT = _paths.REPO_ROOT
_SESSION_FILE = _paths.SESSION_FILE


# ── In-memory state ───────────────────────────────────────────────────────────

_current: dict | None = None


# ── Endpoint-type trigger gates ───────────────────────────────────────────────
# When an endpoint is registered with a recognised type tag, a mandatory gate
# is opened so the model must invoke the appropriate skill before completing.
# (Consumed by gates.open_trigger_gate and qa_agent's missing-skill check.)

_TRIGGER_MAP: dict[str, dict] = {
    "graphql":    {"gate_id": "graphql_coverage",   "required_skills": ["api-security"]},
    "auth":       {"gate_id": "auth_coverage",       "required_skills": ["credential-audit"]},
    # OAuth/OIDC and SAML/SSO are auth surfaces that ALSO need their specialist skill —
    # credential-audit alone never exercises the OAuth redirect_uri / PKCE / state or the
    # SAML signature-wrapping / assertion attack surface. Specialist listed first so the
    # QA missing-skill nudge (required_skills[0]) points at it.
    "oauth":      {"gate_id": "oauth_coverage",      "required_skills": ["oauth-security", "credential-audit"]},
    "saml":       {"gate_id": "saml_coverage",       "required_skills": ["saml-sso", "credential-audit"]},
    "admin":      {"gate_id": "admin_coverage",      "required_skills": ["web-exploit"]},
    "upload":     {"gate_id": "upload_coverage",     "required_skills": ["web-exploit"]},
    "api":        {"gate_id": "api_coverage",        "required_skills": ["api-security"]},
    "financial":  {"gate_id": "financial_coverage",  "required_skills": ["business-logic"]},
    "websocket":  {"gate_id": "websocket_coverage",  "required_skills": ["web-exploit"]},
    "ai-redteam": {"gate_id": "ai_redteam_coverage", "required_skills": ["ai-redteam"]},
}


# ── Cross-process state reconciliation bookkeeping ────────────────────────────
#
# The dashboard and the MCP server are separate Python processes that both
# read/write session.json. Each keeps its own in-memory `_current`. Without
# reconciliation, a write in process A can be silently undone by a stale
# `_flush()` in process B — e.g., the operator clicks Complete Scan on the
# dashboard (status → "complete"), then the MCP's next tool call flushes its
# stale `_current` (status → "running") on top of the dashboard's write.
#
# Strategy: track the mtime of our own last `_flush()` write. Before every
# mutation, compare against the on-disk mtime. If disk is newer than what we
# wrote, another process changed the file — reload it into `_current` before
# touching anything. Read-only callers don't reconcile (cost outweighs the
# benefit; they tolerate stale data fine).
#
# This isn't a real lock — TOCTTOU races between reconcile-read and the next
# write still exist — but it eliminates the common case of "every mutation
# silently undoes the operator's Complete click". The reconcile/flush/refresh
# logic itself lives in ``persistence`` and rebinds these package attributes
# via ``import core.session as _sess``.

# mtime (seconds since epoch) of the last `_flush()` write performed by THIS
# process. 0.0 means we haven't written yet; any disk mtime > this value is
# treated as "external write, reconcile before continuing".
_last_local_write_mtime: float = 0.0

# Epoch-second timestamp of the last lazy smith.pid refresh attempt. Rate-
# limits the psutil scan in _refresh_smith_pid_if_stale() so very high-frequency
# mutations (e.g., add_tool_called on every MCP tool result) don't pay for an
# expensive process_iter on every single call when the PID went stale.
_last_pid_refresh_attempt: float = 0.0
_PID_REFRESH_MIN_INTERVAL_SECONDS = 30.0


# ── Facade re-exports ────────────────────────────────────────────────────────
# Imported after the state + globals above so each submodule's module-level
# ``import core.session as _sess`` binds a package that already exposes
# _current, paths, _TRIGGER_MAP, and the reconcile bookkeeping vars. (Those
# modules only touch package attributes at call time, so this ordering is also
# belt-and-suspenders.) Every name below stays patchable as core.session.NAME.

from .process_detect import (  # noqa: E402
    _MCP_SSE_PORT,
    _connected_pids,
    _detect_smith_caller,
    _persist_smith_caller,
    _resolve_client_for_pid,
)
from .persistence import (  # noqa: E402
    _flush,
    _reconcile_if_external_write,
    _refresh_smith_pid_if_stale,
    get_scan_client,
    get_smith_session_id,
    set_smith_proc,
    set_smith_session_id,
)
from .lifecycle import (  # noqa: E402
    complete,
    get,
    load_from_disk,
    note_triage_progress,
    resume_if_running,
    set_triage_requested,
    start,
)
from .limits import (  # noqa: E402
    _fixed_context_overhead_chars,
    _stop,
    charge_context,
    charge_skill_context,
    check_limits,
    get_context_pressure,
    remaining,
    reset_context_meter,
)
from .intervention import (  # noqa: E402
    get_intervention,
    intervention_pending,
    resolve_intervention,
    trigger_intervention,
)
from .gates import (  # noqa: E402
    add_tool_called,
    advance_phase,
    defer_gates,
    dismiss_gate,
    maybe_advance_phase,
    open_trigger_gate,
    pending_gates,
    reconcile_worked_gates,
    record_recall,
    reopen_gate_on_evidence,
    restore_gates,
    satisfy_gate,
    set_skill,
    set_step,
    skill_deep_requirement_hint,
    skill_worked,
    trigger_gate,
)
from . import phases  # noqa: E402  (three-phase scan model)
from .assets import (  # noqa: E402
    _SPIDER_MAX_RETRIES,
    _update_dict_assets,
    _update_ports_assets,
    _update_scalar_assets,
    add_tool_invocation,
    clear_spider_failure,
    get_spider_failures,
    has_spider_failure,
    record_spider_failure,
    set_last_artifact,
    spider_max_retries,
    update_known_assets,
)
from .setup_gates import (  # noqa: E402
    list_setup_gates,
    open_setup_gate,
    probe_is_fresh,
    record_election,
    record_probe_result,
    setup_gate_by_id,
)
# PR-C: advisory per-instance surface-coverage ledger (non-blocking). Imported as a
# submodule so callers use ``core.session.surface_ledger.<fn>``; it reads/writes
# ``_current`` at call time exactly like the other submodules (no import cycle).
from . import surface_ledger  # noqa: E402,F401

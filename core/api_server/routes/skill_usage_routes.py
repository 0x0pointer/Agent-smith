"""GET /api/skill-usage — per-skill invocation counts + the advisory surface-coverage
ledger (PR-C). Consumed by the dashboard's skill-usage view (PR-E).

Response shape (per skill):
    {
      "<skill>": {
        "invocations": <int>,          # times set_skill recorded it (skill_history)
        "unit":        "<str>",        # the surface unit this skill covers (or "instance")
        "discovered":  [<instance_key>...],
        "covered":     [<instance_key>...],
        "pending":     [<instance_key>...],  # neither covered nor unreachable
        "unreachable": [<instance_key>...]   # hosts that are a documented dead-end
      },
      ...
    }

Auth: gated by the shared ``/api/*`` bearer-token middleware (core.api_server), same
as every other /api route — no per-route auth needed. Read-only; reads session.json
via ``_api._read_json`` so it is patchable/testable exactly like the other routes."""
from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse

import core.api_server as _api
from core.session.surface_ledger import SKILL_UNITS, still_owed

from ._common import router
from .findings_routes import _scoped_data


def _skill_invocation_counts(session: dict) -> dict[str, int]:
    """Count how many times each skill appears in skill_history (set_skill records)."""
    counts: dict[str, int] = {}
    for entry in session.get("skill_history", []) or []:
        if isinstance(entry, dict):
            skill = entry.get("skill")
            if skill:
                counts[skill] = counts.get(skill, 0) + 1
    return counts


@router.get("/api/skill-usage")
async def api_skill_usage(request: Request) -> JSONResponse:
    session = _scoped_data(request, "session", _api._SESSION_FILE)
    invocations = _skill_invocation_counts(session)
    coverage = session.get("surface_coverage", {}) or {}

    # Union of skills that were invoked and skills that have a ledger entry — the
    # skills with any activity this session.
    skills = set(invocations) | {s for s in coverage if isinstance(coverage.get(s), dict)}

    out: dict[str, dict] = {}
    for skill in sorted(skills):
        entry = coverage.get(skill) if isinstance(coverage.get(skill), dict) else {}
        discovered = list(entry.get("discovered", []) or [])
        covered = list(entry.get("covered", []) or [])
        out[skill] = {
            "invocations": invocations.get(skill, 0),
            "unit": entry.get("unit") or SKILL_UNITS.get(skill, "instance"),
            "discovered": discovered,
            "covered": covered,
            "unreachable": list(entry.get("unreachable", []) or []),
            "pending": still_owed(entry),
        }
    return JSONResponse(out)


# ── GET /api/skill-endpoints ─────────────────────────────────────────────────
# WHICH endpoints each skill actually worked, derived from quick_log by
# interleaving SKILL and TOOL events on their timestamps (the active skill at the
# moment of each tool call owns that call's target). This gives, per run:
#   * the TRUE invocation count per skill (quick_log SKILL events are NOT deduped,
#     unlike session.json's skill_history — so this is the honest "ran N×"),
#   * the endpoints each skill touched (+ per-endpoint call counts), and
#   * the inverse endpoint -> skills map, so an operator can SEE a gap (an endpoint
#     a given skill never ran against) and steer it with POST /api/steer.
# Read-only, run-scoped, fail-soft. Works retroactively on any run with a quick_log.

# Bounds so a pathological / attacker-influenced target set can't blow up the payload.
_MAX_ENDPOINTS_PER_SKILL = 300
_MAX_ENDPOINT_ROWS = 600
_RECON = "(recon)"  # tool calls before the first set_skill (recon / orchestration phase)


def _norm_endpoint(target) -> str | None:
    """Normalize a tool target to a stable endpoint key: host+path for URLs
    (query stripped), the raw value (bounded) otherwise. ``None`` = nothing to map."""
    if not target:
        return None
    t = str(target).strip()
    if not t:
        return None
    if t.startswith(("http://", "https://")):
        u = urlsplit(t)
        return f"{u.netloc}{u.path or '/'}"
    return t[:120]


def _derive_skill_endpoints(events: list[dict]) -> dict:
    """Interleave SKILL/TOOL quick_log events by timestamp into skill<->endpoint maps."""
    evs = sorted(
        (e for e in events if isinstance(e, dict) and e.get("type") in ("SKILL", "TOOL")),
        key=lambda e: e.get("ts") or "",
    )
    invocations: dict[str, int] = {}
    tool_calls: dict[str, int] = {}
    skill_ep: dict[str, dict[str, int]] = {}            # skill -> {endpoint: calls}
    ep_skills: dict[str, set[str]] = {}                 # endpoint -> {skills}
    ep_calls: dict[str, int] = {}                       # endpoint -> total calls
    active = _RECON
    for e in evs:
        if e.get("type") == "SKILL":
            name = e.get("name") or _RECON
            active = name
            invocations[name] = invocations.get(name, 0) + 1
            continue
        # TOOL
        tool_calls[active] = tool_calls.get(active, 0) + 1
        ep = _norm_endpoint(e.get("target"))
        if not ep:
            continue
        per = skill_ep.setdefault(active, {})
        per[ep] = per.get(ep, 0) + 1
        ep_skills.setdefault(ep, set()).add(active)
        ep_calls[ep] = ep_calls.get(ep, 0) + 1

    by_skill: dict[str, dict] = {}
    for sk in set(invocations) | set(tool_calls) | set(skill_ep):
        eps = sorted(skill_ep.get(sk, {}).items(), key=lambda kv: -kv[1])
        by_skill[sk] = {
            "invocations": invocations.get(sk, 0),
            "tool_calls": tool_calls.get(sk, 0),
            "endpoint_count": len(eps),
            "endpoints": [{"endpoint": k, "calls": n} for k, n in eps[:_MAX_ENDPOINTS_PER_SKILL]],
        }

    by_endpoint = [
        {"endpoint": ep, "calls": ep_calls[ep], "skills": sorted(ep_skills[ep])}
        for ep in sorted(ep_calls, key=lambda e: -ep_calls[e])
    ][:_MAX_ENDPOINT_ROWS]

    return {"by_skill": by_skill, "by_endpoint": by_endpoint, "recon_label": _RECON}


@router.get("/api/skill-endpoints")
async def api_skill_endpoints(request: Request) -> JSONResponse:
    try:
        from .misc_routes import _run_root, _read_jsonl
        root = _run_root(request)
        path = (root / _api._QUICK_LOG_FILE.name) if root is not None else _api._QUICK_LOG_FILE
        return JSONResponse(_derive_skill_endpoints(_read_jsonl(path)))
    except Exception:  # fail-soft — the Skills page degrades to the ledger-only view
        return JSONResponse({"by_skill": {}, "by_endpoint": [], "recon_label": _RECON})

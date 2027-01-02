"""Host reach: owns the lifecycle of the internal hosts a deep pivot discovers.

    discovered -> reached | dead-end -> reopened (when a new route appears)

Every reader and writer of host state comes here; ``surface_ledger`` keeps only the generic
per-skill tracking. State lives in ``session["surface_coverage"]`` under each host-unit skill as
``discovered`` / ``covered`` (reached) / ``unreachable`` (a documented dead-end). Fail-soft: an
error here never breaks a tool call.
"""
from __future__ import annotations

import core.session as _sess
from core.session import surface_ledger as _ledger

# Verdicts of one probe on one host (given by mcp_server.pivot.reach).
REACHED = "reached"
DEAD_END = "dead_end"
UNKNOWN = "unknown"     # nothing attributable to this host: leave it pending

# The skill whose host coverage the deep-pivot completion wall enforces.
RECON_SKILL = "network-assess"
# Every skill a promoted host is owed to. The ones after the first are advisory.
HOST_SKILLS = (RECON_SKILL, "post-exploit", "lateral-movement", "reverse-shell")


def _entries(sess: dict | None) -> list[dict]:
    sc = (sess or {}).get("surface_coverage") or {}
    return [sc[sk] for sk in HOST_SKILLS if isinstance(sc.get(sk), dict)]


def _recon(sess: dict | None) -> dict:
    e = ((sess or {}).get("surface_coverage") or {}).get(RECON_SKILL)
    return e if isinstance(e, dict) else {}


def promote(hosts) -> None:
    """Record newly discovered internal hosts: each is now owed a scan."""
    for h in hosts:
        for sk in HOST_SKILLS:
            _ledger.record_discovered(sk, h, "host")


def promoted(sess: dict | None = None) -> list[str]:
    return [h for h in _recon(sess or _sess._current).get("discovered", []) if h]


def pending() -> list[str]:
    """Promoted hosts neither reached nor documented as a dead-end, in discovery order. This is
    what blocks completion under deep-pivot."""
    try:
        e = _recon(_sess._current)
        done = {*e.get("covered", []), *e.get("unreachable", [])}
        return [h for h in e.get("discovered", []) if h not in done]
    except Exception:
        return []


def route_exists(sess: dict | None) -> bool:
    """True once any promoted host was reached: a working pivot path (or a direct route) exists.
    Until then internal hosts answer only through the foothold, so guidance is tunnel-first."""
    try:
        return bool(_recon(sess).get("covered"))
    except Exception:
        return False


def credit(verdicts: dict[str, str]) -> None:
    """Apply the verdicts of one probe, whichever skill was active.

    A reach covers ``network-assess`` only: a port scan is not a shell, a pivot or a reused
    credential, so the exploitation skills stay pending. A dead-end counts for every host skill,
    and never downgrades a host that was reached. Reaches are applied first, because a new route
    reopens earlier dead-ends and must not reopen one from this same probe."""
    try:
        if not _sess._current:
            return
        changed = False
        for wanted, apply in ((REACHED, _reach), (DEAD_END, _dead_end)):
            for host in (_ledger.host_key(h) for h, v in verdicts.items() if v == wanted):
                changed = (bool(host) and apply(host)) or changed
        if changed:
            _sess._flush()
    except Exception:
        pass


def _reach(host: str) -> bool:
    entries, recon = _entries(_sess._current), _recon(_sess._current)
    improved = (not route_exists(_sess._current)
                or any(host in e.get("unreachable", []) for e in entries))
    changed = False
    if host in recon.get("discovered", []) and host not in recon.setdefault("covered", []):
        recon["covered"].append(host)
        changed = True
    # Reachability provably improved, so what the old route could not reach deserves a new probe.
    # Only a proven improvement reopens hosts, so a genuinely dead host cannot loop.
    if improved:
        for e in entries:
            if e.get("unreachable"):
                e["unreachable"] = []
                changed = True
    return changed


def _dead_end(host: str) -> bool:
    changed = False
    for e in _entries(_sess._current):
        if host in e.get("discovered", []) and host not in e.get("covered", []):
            if host not in e.setdefault("unreachable", []):
                e["unreachable"].append(host)
                changed = True
    return changed


def carried_over(skill: str, unit: str | None, resuming: bool) -> tuple[str, ...]:
    """Which lists of a prior scan's ledger entry carry over. Importing a prior scan as context
    skips nothing, so its hosts come back owed; only a resume trusts that they were scanned."""
    if not resuming and "host" in (unit, _ledger.SKILL_UNITS.get(skill)):
        return ("discovered",)
    return ("discovered", "covered", "unreachable")

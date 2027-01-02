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


def owe_exploitation(hosts) -> None:
    """Credentials were found: the exploitation skills are owed on the scan's hosts."""
    for h in hosts:
        for sk in HOST_SKILLS[1:]:
            _ledger.record_discovered(sk, h, "host")


def _active(sess: dict | None) -> dict:
    """The ledger entry of the exploitation skill now at work, or {}."""
    skill = (sess or {}).get("skill")
    e = ((sess or {}).get("surface_coverage") or {}).get(skill) if skill in HOST_SKILLS[1:] else None
    return e if isinstance(e, dict) else {}


def tracked() -> list[str]:
    """The hosts a tool call can say something about now: the promoted ones, and those owed to the
    exploitation skill at work."""
    return list(dict.fromkeys([*promoted(), *_active(_sess._current).get("discovered", [])]))


def promoted(sess: dict | None = None) -> list[str]:
    return [h for h in _recon(sess or _sess._current).get("discovered", []) if h]


def pending() -> list[str]:
    """Promoted hosts neither reached nor documented as a dead-end, in discovery order. This is
    what blocks completion under deep-pivot."""
    return _ledger.pending(RECON_SKILL)


def route_exists(sess: dict | None) -> bool:
    """True once any promoted host was reached: a working pivot path (or a direct route) exists.
    Until then internal hosts answer only through the foothold, so guidance is tunnel-first."""
    try:
        return bool(_recon(sess).get("covered"))
    except Exception:
        return False


def credit(verdicts: dict[str, str]) -> None:
    """Apply the verdicts of one probe, whichever skill was active.

    A reach covers ``network-assess``, and the exploitation skill at work when there is one: a port
    scan by itself is not a shell, a pivot or a reused credential, so the others stay pending.
    A dead-end counts for every host skill, and never downgrades a host that was reached. Reaches are applied first, because a new route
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
    # A promoted host reached for the first time: either the first route, or a better one.
    improved = (host in recon.get("discovered", []) and host not in recon.get("covered", [])
                and (not route_exists(_sess._current) or host in recon.get("unreachable", [])))
    changed = False
    for e in entries:
        if host in e.get("unreachable", []):
            e["unreachable"].remove(host)
            changed = True
    for e in (recon, _active(_sess._current)):
        if host in e.get("discovered", []) and host not in e.setdefault("covered", []):
            e["covered"].append(host)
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
    if host in _recon(_sess._current).get("covered", []):
        return False                            # one silent port on a host that did answer
    changed = False
    for e in _entries(_sess._current):
        if host in e.get("discovered", []) and host not in e.get("covered", []):
            if host not in e.setdefault("unreachable", []):
                e["unreachable"].append(host)
                changed = True
    return changed


def _carried_over(skill: str, unit: str | None, resuming: bool) -> tuple[str, ...]:
    """Which lists of a prior scan's ledger entry carry over. Importing a prior scan as context
    skips nothing, so its hosts come back owed; only a resume trusts that they were scanned."""
    if not resuming and "host" in (unit, _ledger.SKILL_UNITS.get(skill)):
        return ("discovered",)
    return ("discovered", "covered", "unreachable")


def restore(prior: dict, *, resuming: bool) -> int:
    """Merge a prior scan's whole surface ledger into this one. Returns how many entries were added."""
    if not prior or not _sess._current:
        return 0
    live = _sess._current.setdefault("surface_coverage", {})
    added = 0
    for skill, e in prior.items():
        if not isinstance(e, dict):
            continue
        entry = live.setdefault(skill, {"unit": e.get("unit"), "discovered": [], "covered": []})
        entry["unit"] = entry.get("unit") or e.get("unit")
        for key in _carried_over(skill, e.get("unit"), resuming):
            have = entry.setdefault(key, [])
            new = [v for v in e.get(key) or [] if v not in have]
            have.extend(new)
            added += len(new)
    _sess._flush()
    return added

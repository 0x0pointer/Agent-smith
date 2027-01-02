"""Phase readiness — WHAT IS STILL OWED before a scan phase may exit (a pure read).

The three-phase model (``core.session.phases``) used to answer "may this phase advance?" with
short-circuiting booleans (``depth_saturated`` / ``coverage_saturated`` / ``synthesis_saturated``)
and every presentation surface re-derived its own idea of *why not*. This module is the single
place that turns the session / findings / coverage state into a list of named **obligations**:

  * an ``Obligation`` is a FACT record — which rule is unmet (``kind``), which phase exit it holds,
    a stable ``key``, whether it is ``blocking`` under the snapshot's profile, a fixed ``why`` /
    ``discharged_by`` sentence, and ``evidence`` (target-derived values flagged ``untrusted`` so a
    renderer fences them with ``core.prompt_fence.fence``);
  * it never names a tool, an action or a recipe — code owns the facts and the rules, the LLM owns
    the choice of method;
  * ``assess()`` never writes: no session flush, no log note, no mutation of the inputs.

``advance()`` is the ONE automatic writer of ``scan_phase`` / ``phase_advice`` (``gates.
maybe_advance_phase`` is its alias); ``apply_transition`` is the I/O-free state change shared by
every writer (the in-process ``gates._apply_phase_transition`` and the control-plane route).

The private engines (``_recon_done``, ``_pursued``, ``unweaponized_foothold_classes``,
``bridge_items`` …) stay in ``core.session.phases`` and are looked up AT CALL TIME through the
module attribute, so a monkeypatched helper or ``core.graph`` stub is honoured here exactly as it
is by the legacy predicates. Two discharge bars are kept deliberately distinct: the LENIENT
``phases._pursued`` (high/critical findings + bridges) and the STRICT artifact-backed foothold bar
(``phases.unweaponized_foothold_classes``).

Polarity matches the legacy predicates. A family that cannot be evaluated is always named in
``Readiness.degraded``. The fail-soft families (bridges / footholds / skills — "never wedge")
then contribute no obligations; the fail-CLOSED families (recon/hunt, high/critical findings,
coverage — the legacy predicates raised and the phase stayed put) contribute one blocking
``unevaluated`` obligation in their phase, so the exit is held, never silently cleared. A raising
artifact checker means "not on disk"; a raising profile lookup means the deep bar.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Callable, Literal, Mapping, Sequence

from core.session import phases as _ph

_log = logging.getLogger(__name__)

Kind = Literal["recon_not_run", "hunt_not_started", "skill_owed", "foothold_unweaponized",
               "high_unpursued", "bridge_open", "coverage_empty", "coverage_open", "unevaluated"]

KINDS: tuple[str, ...] = ("recon_not_run", "hunt_not_started", "skill_owed",
                          "foothold_unweaponized", "high_unpursued", "bridge_open",
                          "coverage_empty", "coverage_open", "unevaluated")

# Evidence labels are fixed by code (never target text).
EVIDENCE_LABELS = frozenset({
    "finding", "title", "severity", "gate", "skill", "class", "provider", "blocked", "primitive",
    "host", "cells", "endpoint", "deferred", "tool_calls", "rule", "leaker", "target",
})

# The ONE place that holds the rule wording. ``why`` states the unmet rule; ``discharged_by``
# states the STATE that discharges it — never a method, a tool or an action. coverage_empty and
# unevaluated name the operator's real escape (C10a): an operator phase ADVANCE does not clear
# them (they stay as residue that still holds finalize, F7) — only completing the scan does.
KIND_TEXT: dict[str, tuple[str, str]] = {
    "recon_not_run": (
        "No recon-class mapping of the target is on record yet, so depth cannot be judged.",
        "at least one recon-class mapping of the target is on record for this scan",
    ),
    "hunt_not_started": (
        "No assessment skill has done attributable work yet, so the deep hunt has not started.",
        "an assessment skill has done attributable work during this scan",
    ),
    "skill_owed": (
        "A mandatory skill-chain gate is pending and one of its required skills has not done "
        "attributable work.",
        "the skill does attributable work meeting its depth bar, or its gate is dismissed as not "
        "applicable with a rationale",
    ),
    "foothold_unweaponized": (
        "A confirmed foothold-class finding has been neither weaponized to code execution nor "
        "written off on the strength of a recorded attempt.",
        "a filed chain whose terminal is code execution covers a finding of this class, or a done "
        "or dismissed escalation lead on one of them cites a weaponization-attempt artifact that "
        "exists on disk (a free-text dead-end alone does not count)",
    ),
    "high_unpursued": (
        "A confirmed high/critical finding has not been driven onward.",
        "the finding is part of a filed chain, carries a done or dismissed escalation lead, or "
        "itself documents a terminal impact",
    ),
    "bridge_open": (
        "A provable bridge between confirmed findings is unattempted.",
        "a filed chain covers every end of the bridge, or its terminal or pivot-source finding is "
        "pursued (part of a filed chain, or carrying a done or dismissed escalation lead)",
    ),
    "coverage_empty": (
        "The coverage matrix has no cells, so breadth cannot be measured.",
        "at least one endpoint is registered in the coverage matrix, or the operator completes "
        "the scan from the dashboard",
    ),
    "coverage_open": (
        "Closeable, confirmed coverage cells are still pending or in progress.",
        "every closeable, confirmed cell has left the pending / in-progress state",
    ),
    "unevaluated": (
        "A phase-exit rule could not be evaluated from the recorded scan state, so the phase exit "
        "is held rather than assumed clear.",
        "the recorded state the rule reads is well-formed again so the rule can be evaluated, or "
        "the operator completes the scan from the dashboard",
    ),
}

# cred_reuse bridges discharge differently from the other kinds (phases.bridge_items): pursuing the
# target by another route does NOT clear them, so they must not show the generic bridge wording.
CRED_REUSE_TEXT: tuple[str, str] = (
    "Leaked credential material has not been tried against a confirmed high/critical finding on "
    "the same host.",
    "both the leaking finding and the target finding are covered by filed chains, or either one "
    "carries a done or dismissed escalation lead",
)

# Rank follows the legacy depth_saturated short-circuit order, so first() names the item the old
# predicate failed on first.
_RANK = {"unevaluated": 0, "recon_not_run": 10, "hunt_not_started": 20, "skill_owed": 30,
         "foothold_unweaponized": 40, "high_unpursued": 50, "bridge_open": 60,
         "coverage_empty": 10, "coverage_open": 20}

_OWNING_PHASE = {"recon_not_run": _ph.EXPLOIT, "hunt_not_started": _ph.EXPLOIT,
                 "skill_owed": _ph.EXPLOIT, "foothold_unweaponized": _ph.EXPLOIT,
                 "high_unpursued": _ph.EXPLOIT, "bridge_open": _ph.EXPLOIT,
                 "coverage_empty": _ph.COVERAGE, "coverage_open": _ph.COVERAGE,
                 "unevaluated": _ph.EXPLOIT}   # per family — see _FAIL_CLOSED

# Families whose evaluation error must HOLD the phase they belong to (the legacy predicates raised
# and the phase stayed put): a malformed entry never makes a high/critical finding, open coverage
# or the recon/hunt facts silently 'clear'. The other families (skills / footholds / bridges) are
# fail-soft by design — "never wedge" (I-4) — and contribute nothing when they raise.
_FAIL_CLOSED = {"recon_hunt": _ph.EXPLOIT, "high_unpursued": _ph.EXPLOIT,
                "coverage": _ph.COVERAGE}
FAIL_CLOSED_FAMILIES = frozenset(_FAIL_CLOSED)

_MAX_ENDPOINT_EVIDENCE = 5


@dataclass(frozen=True)
class Evidence:
    label: str          # one of EVIDENCE_LABELS
    value: str
    untrusted: bool     # True => a renderer MUST fence it with core.prompt_fence.fence


@dataclass(frozen=True)
class Obligation:
    kind: str           # Kind
    phase: str          # the phase whose EXIT it holds (EXPLOIT | COVERAGE)
    key: str            # stable while the state does not change
    blocking: bool      # holds the phase exit / finalize under THIS snapshot's profile
    why: str
    discharged_by: str
    evidence: tuple[Evidence, ...] = ()
    count: int = 1
    rank: int = 0


@dataclass(frozen=True)
class Snapshot:
    sess: dict
    findings_data: dict
    # None => "not supplied": the coverage family sees an empty matrix and the skill family's
    # deep-requirement cell check reads the on-disk matrix (exactly like gates.skill_worked).
    matrix: dict | None
    enforce_deep: bool
    # None => phases.bridge_items resolves core.graph.candidate_chains(core.graph.build_graph())
    # at call time (one positional argument).
    bridges: Sequence[dict] | None = None
    # None => phases._artifact_on_disk (looked up at call time).
    artifact_exists: Callable[[str], bool] | None = None


@dataclass(frozen=True)
class Readiness:
    phase: str
    enforce_deep: bool
    obligations: tuple[Obligation, ...] = ()
    degraded: tuple[str, ...] = field(default=())

    def owed(self, phase: str | None = None, *, kind: str | None = None,
             blocking_only: bool = True) -> tuple[Obligation, ...]:
        """Obligations still owed. ``phase`` filters by owning phase — SYNTHESIS returns the
        bridge_open items (Phase C's exit is 'no open bridge'), mirroring the legacy
        ``synthesis_saturated == (open_bridges == 0)``. ``blocking_only=False`` adds the advisory
        items (those that do not hold the phase on this profile)."""
        out = []
        for o in self.obligations:
            if blocking_only and not o.blocking:
                continue
            if kind is not None and o.kind != kind:
                continue
            if phase is not None:
                if phase == _ph.SYNTHESIS:
                    if not (o.phase == _ph.SYNTHESIS or o.kind == "bridge_open"):
                        continue
                elif o.phase != phase:
                    continue
            out.append(o)
        return tuple(out)

    @property
    def next_phase(self) -> str | None:
        """One step forward iff the current phase is A or B and nothing blocking is owed for it."""
        if self.phase == _ph.EXPLOIT and not self.owed(_ph.EXPLOIT):
            return _ph.COVERAGE
        if self.phase == _ph.COVERAGE and not self.owed(_ph.COVERAGE):
            return _ph.SYNTHESIS
        return None

    @property
    def finalize_eligible(self) -> bool:
        """Phase C reached AND nothing blocking is owed anywhere (A, B or C)."""
        return self.phase == _ph.SYNTHESIS and not self.owed()

    def first(self) -> Obligation | None:
        """The top blocking obligation of the current phase, else the earliest-phase residue."""
        cur = self.owed(self.phase)
        if cur:
            return cur[0]
        rest = self.owed()
        return rest[0] if rest else None


def owed_skills_by_gate(r: Readiness, *, include_deferred: bool = False,
                        advisory_only: bool = False) -> dict[str, list[str]]:
    """The ``skill_owed`` obligations grouped as ``{gate_id: sorted skills}`` (advisory ones
    included — a weak profile's GATE blocker still names them). Deferred gates are left out unless
    ``include_deferred`` (presentation only: deferral never discharges an obligation).
    ``advisory_only`` keeps just the non-blocking items (the blocking ones are already rendered as
    residue on a later-phase surface). A grouping of the obligations, never a re-derivation."""
    out: dict[str, set] = {}
    for o in r.owed(kind="skill_owed", blocking_only=False):
        if advisory_only and o.blocking:
            continue
        labels = {e.label: e.value for e in o.evidence}
        if "deferred" in labels and not include_deferred:
            continue
        out.setdefault(str(labels.get("gate", "")), set()).add(str(labels.get("skill", "")))
    return {gid: sorted(skills) for gid, skills in out.items()}


def owed_gates(sess: dict | None = None) -> list[dict]:
    """The skill-chain gates that still owe work, as ``{gate_id, trigger, missing_skills}``: what
    status, the recovery brief and the planner name. Same bar as completion (a skill counts once it
    did its work, not when it was merely invoked). Deferred gates are left out."""
    if sess is None:
        import core.session as _sess
        sess = _sess.get() or {}
    r = Readiness(phase=_ph.current_phase(sess), enforce_deep=True,
                  obligations=tuple(_skill_obligations(sess, _ph.enforce_deep_safe())))
    owed = owed_skills_by_gate(r)
    return [{"gate_id": g.get("id", ""), "trigger": g.get("trigger", ""), "missing_skills": owed[g.get("id", "")]}
            for g in sess.get("gates", []) or [] if isinstance(g, dict) and owed.get(g.get("id", ""))]


# ── inputs ───────────────────────────────────────────────────────────────────────────────

def snapshot() -> Snapshot:
    """Read the live inputs: the in-memory session, findings, coverage matrix and profile.
    Never flushes, never logs."""
    import core.session as _sess
    try:
        sess = _sess.get() or {}
    except Exception:
        sess = {}
    try:
        from core import findings as _findings
        fd = _findings._load() or {}
    except Exception:
        fd = {}
    try:
        from core import coverage as _cov
        matrix = _cov.get_matrix() or {}
    except Exception:
        matrix = {}
    return Snapshot(sess=sess, findings_data=fd, matrix=matrix,
                    enforce_deep=_ph.enforce_deep_safe())


# The canonical chain-fid helper lives in phases (the engines use it too); re-exported here as
# the public name callers outside core/session use.
chain_finding_ids = _ph.chain_finding_ids


def apply_transition(doc: dict, nxt: str) -> dict:
    """The phase-transition state change, I/O-free: ``scan_phase = nxt`` and the advisory
    ``phase_advice`` cleared. Applied IN PLACE (session documents are shared by identity — the live
    ``_sess._current`` must stay the same object) and the same dict is returned. No flush, no log:
    the caller owns persistence and the PHASE_ADVANCE note."""
    doc["scan_phase"] = nxt
    doc["phase_advice"] = None
    return doc


# ── obligation families ──────────────────────────────────────────────────────────────────

_WARNED: set = set()


def _warn_once(family: str, exc: Exception) -> None:
    if family in _WARNED:
        return
    _WARNED.add(family)
    polarity = "the phase exit is held" if family in _FAIL_CLOSED else "it is treated as clear"
    try:
        _log.warning("readiness: %s could not be evaluated and %s (%s: %s)",
                     family, polarity, type(exc).__name__, exc)
    except Exception:
        pass


def _ob(kind: str, key: str, blocking: bool, evidence=(), count: int = 1,
        text: tuple[str, str] | None = None) -> Obligation:
    why, discharged = text or KIND_TEXT[kind]
    return Obligation(kind=kind, phase=_OWNING_PHASE[kind], key=key, blocking=bool(blocking),
                      why=why, discharged_by=discharged, evidence=tuple(evidence),
                      count=count, rank=_RANK[kind])


def _unevaluated(family: str) -> Obligation:
    """The fail-closed placeholder for a family that raised: blocking in the family's phase."""
    why, discharged = KIND_TEXT["unevaluated"]
    return Obligation(kind="unevaluated", phase=_FAIL_CLOSED[family], key=f"unevaluated:{family}",
                      blocking=True, why=why, discharged_by=discharged,
                      evidence=(Evidence("rule", family, False),), rank=_RANK["unevaluated"])


def _skill_worked(skill: str, sess: dict, matrix: dict | None, enforce_deep: bool) -> bool:
    """F4: the per-skill bar the GATE completion blocker uses — ``gates.skill_worked_in`` (raw
    ``worked`` flag, plus the ai-redteam deep requirement and the frontier-only >=3-call /
    2-entry mined bar for hunt skills), evaluated against the SNAPSHOT, so Phase A and the GATE
    blocker agree. ``gates`` is looked up at call time. ``matrix=None`` lets the deep requirement's
    cell path read the on-disk matrix exactly as ``skill_worked`` does. Fail-soft polarity: a
    raising mined/deep check counts the skill as worked (never wedges the phase on a read error)."""
    try:
        from core.session import gates as _gates
        return bool(_gates.skill_worked_in(skill, sess, matrix, enforce_deep))
    except Exception:
        return True


def _skill_obligations(sess: dict, enforce_deep: bool, matrix: dict | None = None) -> list[Obligation]:
    deferred = set((sess or {}).get("deferred_gates", []) or [])
    worked: dict[str, bool] = {}
    out: list[Obligation] = []
    for g in (sess or {}).get("gates", []) or []:
        if not isinstance(g, dict):
            continue
        # Every gate that is not satisfied and not dismissed (not_applicable) holds; deferral
        # is presentation only, never a discharge.
        if g.get("status") in ("satisfied", "not_applicable"):
            continue
        gid = str(g.get("id", "") or "")
        sat = set(g.get("satisfied_skills", []) or [])
        for skill in g.get("required_skills", []) or []:
            if skill in sat:
                continue
            if skill not in worked:
                worked[skill] = _skill_worked(skill, sess, matrix, enforce_deep)
            if worked[skill]:
                continue
            ev = [Evidence("gate", gid, False), Evidence("skill", str(skill), False)]
            if gid in deferred:
                ev.append(Evidence("deferred", "yes", False))
            out.append(_ob("skill_owed", f"skill:{gid}:{skill}", enforce_deep, ev))
    return out


def _is_high(f: dict) -> bool:
    return (isinstance(f, dict) and f.get("severity") in ("high", "critical")
            and f.get("status", "confirmed") != "false_positive")


def _foothold_obligations(fd: dict, enforce_deep: bool, artifact_exists) -> list[Obligation]:
    classes = _ph.unweaponized_foothold_classes(fd, artifact_exists)
    out: list[Obligation] = []
    for cls in sorted(classes or ()):
        ev = [Evidence("class", str(cls), False)]
        for f in fd.get("findings", []) or []:
            if _is_high(f) and _ph.foothold_class(f) == cls:
                ev.append(Evidence("finding", str(f.get("id", "")), True))
                ev.append(Evidence("title", str(f.get("title", "")), True))
        out.append(_ob("foothold_unweaponized", f"foothold:{cls}", enforce_deep, ev))
    return out


def _high_obligations(fd: dict) -> list[Obligation]:
    chain_fids = _ph._chain_fids(fd)   # the LENIENT bar (= chain_finding_ids), as depth_saturated
    out: list[Obligation] = []
    seen: set = set()
    for f in fd.get("findings", []) or []:
        if not _is_high(f) or _ph._pursued(f, chain_fids):
            continue
        fid = str(f.get("id", ""))
        key = f"finding:{fid}"
        if key in seen:
            continue
        seen.add(key)
        out.append(_ob("high_unpursued", key, True, [
            Evidence("finding", fid, True),
            Evidence("title", str(f.get("title", "")), True),
            Evidence("severity", str(f.get("severity", "")), False),
        ]))
    return out


def bridge_key(b: Mapping) -> str:
    """The stable bridge_open obligation key of a graph bridge item (also the ref a QA
    COMPOSITION_UNATTEMPTED alert carries, so completion can cross-check it — C5)."""
    if b.get("kind") == "primitive_unblock":
        return (f"bridge:primitive_unblock:{str(b.get('provider_id', ''))}>"
                f"{str(b.get('blocked_id', ''))}")
    if b.get("kind") == "cred_reuse":
        return f"bridge:cred_reuse:{str(b.get('leaker_id', ''))}>{str(b.get('target_id', ''))}"
    fids = [str(x) for x in (b.get("finding_ids") or []) if x]
    return f"bridge:lateral_pivot:{'>'.join(fids)}"


def _bridge_obligations(fd: dict, bridges) -> list[Obligation]:
    out: list[Obligation] = []
    seen: set = set()
    for b in _ph.bridge_items(fd, bridges):
        kind = b.get("kind")
        key = bridge_key(b)
        if kind == "primitive_unblock":
            pid, bid = str(b.get("provider_id", "")), str(b.get("blocked_id", ""))
            ev = [Evidence("provider", pid, True), Evidence("blocked", bid, True)]
            if b.get("primitive"):
                ev.append(Evidence("primitive", str(b.get("primitive")), True))
        elif kind == "cred_reuse":
            lid, tid = str(b.get("leaker_id", "")), str(b.get("target_id", ""))
            ev = [Evidence("leaker", lid, True), Evidence("target", tid, True)]
        else:   # lateral_pivot
            fids = [str(x) for x in (b.get("finding_ids") or []) if x]
            ev = [Evidence("finding", x, True) for x in fids]
            if b.get("reached_host"):
                ev.append(Evidence("host", str(b.get("reached_host")), True))
        if key in seen:
            continue
        seen.add(key)
        out.append(_ob("bridge_open", key, True, ev,
                       text=CRED_REUSE_TEXT if kind == "cred_reuse" else None))
    return out


def _coverage_obligations(matrix: dict) -> list[Obligation]:
    cells = matrix.get("matrix", []) if isinstance(matrix, dict) else []
    if not cells:
        return [_ob("coverage_empty", "cells:empty", True)]
    from core.coverage.health import is_outstanding
    open_cells = [c for c in cells if isinstance(c, dict) and is_outstanding(c)]
    if not open_cells:
        return []
    by_type: dict[str, int] = {}
    for c in open_cells:
        t = str(c.get("injection_type") or "unknown")
        by_type[t] = by_type.get(t, 0) + 1
    ev = [Evidence("cells", f"{t}={n}", True) for t, n in sorted(by_type.items())]
    paths = {e.get("id"): e.get("path") for e in (matrix.get("endpoints", []) or [])
             if isinstance(e, dict)}
    shown: list[str] = []
    for c in open_cells:
        p = c.get("endpoint_path") or paths.get(c.get("endpoint_id"))
        if p and p not in shown:
            shown.append(str(p))
        if len(shown) >= _MAX_ENDPOINT_EVIDENCE:
            break
    ev.extend(Evidence("endpoint", p, True) for p in shown)
    return [_ob("coverage_open", "cells:open", True, ev, count=len(open_cells))]


# ── assess ───────────────────────────────────────────────────────────────────────────────

def _live_running() -> bool:
    try:
        import core.session as _sess
        cur = _sess.get()
        return bool(cur) and cur.get("status") == "running"
    except Exception:
        return False


def assess(snap: Snapshot | None = None) -> Readiness:
    """Evaluate what is still owed. PURE (never writes, never mutates the inputs) and NEVER
    raises. With no argument it reads the live state via ``snapshot()``; when no scan is running
    it returns an empty Readiness. An explicit ``Snapshot`` is evaluated as given (its ``sess``
    need not carry a ``status``), which is what the legacy predicate wrappers rely on."""
    if snap is None:
        if not _live_running():
            try:
                import core.session as _sess
                sess = _sess.get() or {}
            except Exception:
                sess = {}
            return Readiness(phase=_ph.current_phase(sess), enforce_deep=_ph.enforce_deep_safe())
        snap = snapshot()
    try:
        sess = snap.sess or {}
        fd = snap.findings_data or {}
        matrix = snap.matrix or {}
        enforce = bool(snap.enforce_deep)
        phase = _ph.current_phase(sess)
    except Exception:
        return Readiness(phase=_ph.EXPLOIT, enforce_deep=True)

    obs: list[Obligation] = []
    degraded: list[str] = []

    def _recon_hunt() -> list[Obligation]:
        out = []
        if not _ph._recon_done(sess):
            out.append(_ob("recon_not_run", "recon", True))
        if not _ph._hunt_attempted(sess):
            out.append(_ob("hunt_not_started", "hunt", True))
        return out

    for family, fn in (
            ("recon_hunt", _recon_hunt),
            ("skills", lambda: _skill_obligations(sess, enforce, snap.matrix)),
            ("footholds", lambda: _foothold_obligations(fd, enforce, snap.artifact_exists)),
            ("high_unpursued", lambda: _high_obligations(fd)),
            ("bridges", lambda: _bridge_obligations(fd, snap.bridges)),
            ("coverage", lambda: _coverage_obligations(matrix))):
        try:
            obs.extend(fn())
        except Exception as exc:
            # Always named in ``degraded``. Fail-closed families hold their phase with an
            # 'unevaluated' obligation; the fail-soft ones contribute nothing (never wedge).
            degraded.append(family)
            _warn_once(family, exc)
            if family in _FAIL_CLOSED:
                obs.append(_unevaluated(family))

    obs.sort(key=lambda o: (_ph.phase_index(o.phase), o.rank, o.key))
    return Readiness(phase=phase, enforce_deep=enforce, obligations=tuple(obs),
                     degraded=tuple(degraded))


# ── advance: the ONE automatic writer of scan_phase / phase_advice ───────────────────────

def advance(*, actor: str = "auto/saturation", max_steps: int = 1) -> str | None:
    """Auto-advance the live scan up to ``max_steps`` phases forward while the current phase's own
    exit is saturated. Returns the last phase moved to, or None when it did not move.

    Each step asks ``phases.next_phase`` (looked up at CALL TIME — a thin wrapper over
    ``assess``) for the forward phase. When one is offered and the run is not operator-gated
    (``gates._phases_operator_gated``), ``gates._apply_phase_transition`` moves it (in-place
    ``apply_transition`` + flush + PHASE_ADVANCE note) and the loop continues; otherwise the
    advisory ``phase_advice`` is recorded — flushed only when it changed — and the loop stops.
    A scan that is not running is never touched (returns None). A ``next_phase`` that raises,
    or that offers anything other than a phase forward of the current one, counts as 'not
    saturated' (fail-soft: never a spurious move)."""
    import core.session as _sess
    from core.session import gates as _gates
    _sess._reconcile_if_external_write()
    cur_doc = _sess._current
    if cur_doc is None or cur_doc.get("status") != "running":
        return None
    moved: str | None = None
    for _ in range(max(1, int(max_steps or 1))):
        cur = _ph.current_phase(cur_doc)
        try:
            from core import findings as _findings, coverage as _cov
            advice = _ph.next_phase(cur, cur_doc, _findings._load(), _cov.get_matrix())
        except Exception:
            advice = None
        if advice not in _ph.PHASES or _ph.phase_index(advice) <= _ph.phase_index(cur):
            advice = None
        if advice and not _gates._phases_operator_gated(cur_doc):
            _gates._apply_phase_transition(cur, advice, actor=actor)
            moved = advice
            continue
        # Operator-gated (opt-in) or nothing saturated: record the advisory hint only.
        if cur_doc.get("phase_advice") != advice:
            cur_doc["phase_advice"] = advice
            _sess._flush()
        break
    return moved

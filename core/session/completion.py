"""Completion verdict — the typed model of WHAT session(action='complete') decides (pure).

This module holds the vocabulary of the completion decision: the blocker kinds and their ONE
wording + priority table (``BLOCKER_SPEC``), the typed ``Blocker``, the persisted ``Counters``,
the resolved ``Policy``, the gathered inputs (``PreInputs`` / ``CompletionInputs``), and the
``Verdict`` whose ``__post_init__`` enforces the deadlock-safety invariants.

Rules:
  * PURE — no I/O, no log, no flush, and never an ``mcp_server`` import at module import time
    (every profile / env / QA-path read is resolved into ``Policy`` / the inputs by the
    ``mcp_server`` shell);
  * readiness is REUSED, never copied: ``Evidence`` and ``Readiness`` come from
    ``core.session.readiness``;
  * code owns facts and rules, the LLM owns choices: ``KindSpec.why`` states the unmet rule,
    ``KindSpec.discharged_by`` states the STATE that discharges it — never a tool, an action or a
    parameter; ``Blocker.legacy_text`` is the TRANSITIONAL byte-identical pre-refactor string
    (removed at C4);
  * leading blocker tags are byte-identical to the legacy strings (condensed priority keys on
    them).

The leaf gate rows (one ``Gate`` per blocker family) live in ``core.session.completion_gates``;
``GATES`` is looked up there at call time so tests can patch it.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Literal, Mapping

from core.session.readiness import Evidence, Readiness

Outcome = Literal["over", "paused", "blocked", "escalate", "terminate_partial", "keep_working",
                  "hold", "finalize"]
OUTCOMES: tuple[str, ...] = ("over", "paused", "blocked", "escalate", "terminate_partial",
                             "keep_working", "hold", "finalize")
Discharger = Literal["agent", "operator", "either", "self"]
DISCHARGERS: tuple[str, ...] = ("agent", "operator", "either", "self")

BlockerKind = Literal[
    "qa_alert", "skill_gate", "deep_pivot", "phase_open", "surface_uncovered",
    "coverage_empty_matrix", "coverage_empty_ai_matrix", "integrity_untooled",
    "integrity_suspect_na", "integrity_skipped_unevidenced", "integrity_na_untooled",
    "injection_breadth", "findings_unmapped", "underregistered_endpoints", "adjudication_pending",
    "poc_missing", "finding_quality", "lead_pending", "spider_missing", "diagram_missing"]

MAX_ATTEMPTS = 4      # blocked complete() calls before the force-complete escalation
IDLE_MAX = 3          # consecutive tool-less keep_working verdicts before escalation (C10b)
QA_FRESH_S = 360      # a QA alert blocks only when qa_state was written this recently (C5)

# One off-switch per isolatable named fix. ALL OFF until each fix lands (S8-S11): with every flag
# off the verdict reproduces the pre-refactor behaviour pinned by
# tests/test_completion_characterization.py.
FIX_FLAGS: dict[str, bool] = {
    "paused_noop": False,          # C6  intervention_required -> 'paused', zero writes
    "hir_emdash": False,           # C3b one 'CHOICE — text' option format, stored == displayed
    "qa_fresh": False,             # C5  QA alerts block only when fresh and non-phantom
    "benchmark_terminate": False,  # C7  benchmark at the ladder top -> terminate_partial
    "skip_reason_ok": False,       # C8  a canonical skip_reason evidences a skipped cell
    "deep_pivot_counts": False,    # C11 the deep-pivot wall counts an attempt
    "pass_requires_work": False,   # C2  a thorough pass is credited only after tool work
    "thorough_collects": False,    # C1  thorough at/after the floor sees the quality gates
    "idle_escalate": False,        # C10b tool-less keep_working streaks escalate
}

OPERATOR_PATH = ("the operator completes the scan from the dashboard (Complete Scan) or answers "
                 "the force-complete intervention")

_QUALIFIER_RE = re.compile(r"^[A-Za-z0-9_:.\-]+$")


class VerdictInvariantError(ValueError):
    """A Verdict violated a deadlock-safety invariant (I1/I2/I5). Raised by __post_init__ so tests
    catch the bug; the decision layer catches it and degrades to keep_working."""


@dataclass(frozen=True)
class KindSpec:
    """BLOCKER_SPEC[kind] — the ONE wording + priority row of a blocker kind."""
    tag: str                 # byte-identical leading tag
    priority: int            # condensed one-at-a-time order (lower = shown first)
    why: str                 # the unmet rule (code-owned)
    discharged_by: str       # the STATE that discharges it; never a tool / action / parameter
    operator_path: str       # never '' (asserted at import)
    discharger: str          # Discharger
    # Kinds with more than one byte-identical leading tag (phase_open: PHASE A / PHASE B) carry
    # {variant: (tag, priority)}; a Blocker selects one with ``variant``.
    variants: Mapping[str, tuple[str, int]] = field(default_factory=dict)


def _spec(tag, priority, why, discharged_by, discharger, variants=None) -> KindSpec:
    return KindSpec(tag=tag, priority=priority, why=why, discharged_by=discharged_by,
                    operator_path=OPERATOR_PATH, discharger=discharger,
                    variants=dict(variants or {}))


# S1 priorities equal the legacy blocker_response._BLOCKER_PRIORITY exactly (tags with no legacy
# entry keep its default 5), so nothing reorders until C13.
BLOCKER_SPEC: Mapping[str, KindSpec] = {
    "qa_alert": _spec(
        "QA BLOCKER", 0,
        "The QA reviewer holds an open blocking, high-urgency alert.",
        "the QA condition no longer holds at the next QA evaluation", "either"),
    "skill_gate": _spec(
        "GATE [", 1,
        "A mandatory skill-chain gate is pending and a required skill has not done attributable "
        "work.",
        "the gate's skill has attributable work meeting its bar, or the gate is dismissed as not "
        "applicable with a rationale", "either"),
    "deep_pivot": _spec(
        "DEEP-PIVOT", 1,
        "Internal hosts discovered through the foothold have been neither reached nor recorded "
        "unreachable.",
        "each internal host is recorded reached, or recorded unreachable on attributable per-host "
        "negative evidence", "either"),
    "phase_open": _spec(
        "PHASE A NOT COMPLETE", 1,
        "The scan has not reached the synthesis phase.",
        "the phase's blocking obligations are discharged and the phase advances", "either",
        variants={"A": ("PHASE A NOT COMPLETE", 1), "B": ("PHASE B NOT COMPLETE", 2)}),
    "surface_uncovered": _spec(
        "COVER UNCOVERED SURFACE BEFORE COMPLETING", 2,
        "Discovered per-skill surface instances have not been covered.",
        "the gap has been shown once; an unchanged gap does not block again", "self"),
    "coverage_empty_matrix": _spec(
        "EMPTY COVERAGE MATRIX", 2,
        "Web testing happened but the coverage matrix has no registered endpoint.",
        "at least one endpoint is registered in the coverage matrix", "agent"),
    "coverage_empty_ai_matrix": _spec(
        "EMPTY AI COVERAGE MATRIX", 5,
        "AI red-team work happened but no LLM/MCP endpoint is registered in the coverage matrix.",
        "at least one LLM/MCP endpoint is registered in the coverage matrix", "agent"),
    "integrity_untooled": _spec(
        "INTEGRITY", 3,
        "Cells are recorded tested or vulnerable without citing test evidence.",
        "every tested or vulnerable cell cites an artifact on disk", "agent"),
    "integrity_suspect_na": _spec(
        "INTEGRITY", 3,
        "Bypass-required cells are recorded not-applicable without bypass notes.",
        "each such not-applicable cell carries bypass notes", "agent"),
    "integrity_skipped_unevidenced": _spec(
        "INTEGRITY", 3,
        "Cells are recorded skipped without block evidence.",
        "each skipped cell records the blocking response (403/429/WAF/rate limit)", "agent"),
    "integrity_na_untooled": _spec(
        "INTEGRITY", 3,
        "Bypass-required not-applicable cells cite no probe evidence.",
        "each such not-applicable cell cites a probe artifact or an app-wide basis", "agent"),
    "injection_breadth": _spec(
        "INJECTION BREADTH", 3,
        "Injectable text parameters carry sqli cells but lack the other injection types.",
        "every injectable parameter with a sqli cell also has xss, ssti, ssrf and cmdi cells",
        "agent"),
    "findings_unmapped": _spec(
        "FINDINGS NOT MAPPED TO MATRIX", 5,
        "Confirmed injection-class findings outnumber the injection cells marked vulnerable.",
        "each injection-class high/critical finding is linked to a vulnerable injection cell, or "
        "reclassified", "agent"),
    "underregistered_endpoints": _spec(
        "UNDER-REGISTERED ENDPOINTS", 5,
        "Write endpoints are registered without parameter cells.",
        "each write endpoint has parameter cells", "agent"),
    "adjudication_pending": _spec(
        "ADJUDICATION REQUIRED", 4,
        "High/critical findings lack a senior-review adjudication.",
        "each high/critical finding carries an adjudication (a rationale, plus an artifact on "
        "disk when reproducible) or is a false positive", "agent"),
    "poc_missing": _spec(
        "NO POC FILES", 5,
        "Confirmed high/critical findings have no linked proof-of-concept file.",
        "each confirmed high/critical finding has a linked PoC file, or is downgraded or a false "
        "positive", "agent"),
    "finding_quality": _spec(
        "FINDING QUALITY", 5,
        "Confirmed high/critical findings lack evidence or reproduction steps.",
        "each confirmed high/critical finding records evidence and reproduction steps", "agent"),
    "lead_pending": _spec(
        "PENDING LEADS", 6,
        "Escalation leads on live findings are still pending.",
        "every escalation lead is done or dismissed, or its finding is a false positive", "agent"),
    "spider_missing": _spec(
        "NO SPIDER", 7,
        "Web targets were confirmed but no crawl is on record.",
        "a crawl of the web target is on record", "agent"),
    "diagram_missing": _spec(
        "NO DIAGRAM", 8,
        "No architecture diagram is on record.",
        "an architecture diagram is on record", "agent"),
}

# Legacy priority tags with no producing kind (removed at C13). Kept so the regenerated
# blocker_response._BLOCKER_PRIORITY tuple is identical to the pre-refactor one.
LEGACY_DEAD_TAGS: Mapping[str, int] = {"LOW COVERAGE": 2, "ITERATION GATE": 9,
                                       "WHITEBOX ITERATION GATE": 9}
# The legacy _BLOCKER_PRIORITY order (prefix matching is first-match, so order is preserved).
_LEGACY_PRIORITY_ORDER: tuple[str, ...] = (
    "QA BLOCKER", "GATE [", "DEEP-PIVOT", "PHASE A NOT COMPLETE", "PHASE B NOT COMPLETE",
    "COVER UNCOVERED SURFACE", "EMPTY COVERAGE MATRIX", "LOW COVERAGE", "INJECTION BREADTH",
    "INTEGRITY", "ADJUDICATION REQUIRED", "NO POC FILES", "FINDING QUALITY", "PENDING LEADS",
    "NO SPIDER", "NO DIAGRAM", "ITERATION GATE", "WHITEBOX ITERATION GATE",
)
LEGACY_DEFAULT_PRIORITY = 5


def _tag_priorities() -> dict[str, int]:
    out: dict[str, int] = {}
    for spec in BLOCKER_SPEC.values():
        out.setdefault(spec.tag, spec.priority)
        for tag, pri in spec.variants.values():
            out.setdefault(tag, pri)
    return out


def legacy_priority_table() -> tuple[tuple[str, int], ...]:
    """The legacy ``(leading-tag-prefix, priority)`` table, generated from BLOCKER_SPEC (+ the
    dead legacy tags) in the legacy order. ``COVER UNCOVERED SURFACE`` is the legacy prefix of the
    surface_uncovered tag."""
    pri = _tag_priorities()
    pri.setdefault("COVER UNCOVERED SURFACE", BLOCKER_SPEC["surface_uncovered"].priority)
    out = []
    for tag in _LEGACY_PRIORITY_ORDER:
        out.append((tag, LEGACY_DEAD_TAGS[tag] if tag in LEGACY_DEAD_TAGS else pri[tag]))
    return tuple(out)


@dataclass(frozen=True)
class Blocker:
    kind: str                       # a BLOCKER_SPEC key
    key: str                        # stable while the state is unchanged ('poc', 'gate:web', …)
    evidence: tuple[Evidence, ...] = ()
    count: int = 1
    qualifier: str = ""             # code-owned id only (QA code, gate id); validated
    discharger: str | None = None   # override (operator-gated phase -> 'operator', C9)
    variant: str = ""               # selects a KindSpec.variants tag (phase_open: 'A' / 'B')
    legacy_text: str | None = None  # TRANSITIONAL: the exact pre-refactor string; removed at C4

    def __post_init__(self):
        if self.kind not in BLOCKER_SPEC:
            raise ValueError(f"unknown blocker kind {self.kind!r}")
        if self.qualifier and not _QUALIFIER_RE.match(self.qualifier):
            raise ValueError(f"blocker qualifier {self.qualifier!r} is not a code-owned id")
        if self.discharger is not None and self.discharger not in DISCHARGERS:
            raise ValueError(f"unknown discharger {self.discharger!r}")
        spec = BLOCKER_SPEC[self.kind]
        if self.variant and self.variant not in spec.variants:
            raise ValueError(f"unknown variant {self.variant!r} for {self.kind}")

    @property
    def spec(self) -> KindSpec:
        return BLOCKER_SPEC[self.kind]

    @property
    def tag(self) -> str:
        if self.variant:
            return self.spec.variants[self.variant][0]
        return self.spec.tag

    @property
    def priority(self) -> int:
        if self.variant:
            return self.spec.variants[self.variant][1]
        return self.spec.priority

    @property
    def why(self) -> str:
        return self.spec.why

    @property
    def discharged_by(self) -> str:
        return self.spec.discharged_by

    @property
    def operator_path(self) -> str:
        return self.spec.operator_path

    @property
    def effective_discharger(self) -> str:
        return self.discharger or self.spec.discharger


def safe_qualifier(value) -> str:
    """``value`` as a qualifier when it is a code-owned id, else '' (never raises)."""
    s = str(value or "")
    return s if _QUALIFIER_RE.match(s) else ""


@dataclass(frozen=True)
class Counters:
    """The completion counters, persisted as ``sess['completion']`` (+ legacy mirrors)."""
    attempts: int = 0
    passes: int = 0
    last_blocker_count: int | None = None
    force_epoch: int = 0                 # RESOLVED HIR_FORCE_COMPLETE entries already honoured
    pass_mark: int = 0                   # len(tool_invocations) at the last credited pass
    stall_mark: int = 0                  # len(tool_invocations) at the previous keep_working
    idle: int = 0                        # consecutive tool-less keep_working verdicts
    surface_fingerprint: str | None = None   # supersedes the top-level surface_nudged

    @classmethod
    def from_doc(cls, doc: dict | None, *, resolved_force_count: int = 0) -> "Counters":
        """Read the counters from a session doc. A legacy doc (no ``completion`` key) migrates
        from ``complete_attempts`` / ``analysis_passes`` / ``surface_nudged`` with the epoch set
        to the CURRENT resolved count, so an old resolved HIR never zeroes a live count on upgrade.
        Passes take the max of the sub-dict and the legacy mirror (Fix 6a). When more
        HIR_FORCE_COMPLETE resolutions are on record than the epoch has honoured (a resolution by
        ANY process), attempts and the refund base reset (C3a epoch). Never raises."""
        d = doc if isinstance(doc, dict) else {}
        n = _nonneg(resolved_force_count)
        legacy_passes = _nonneg(d.get("analysis_passes"))
        legacy_fp = d.get("surface_nudged") or None
        comp = d.get("completion")
        if not isinstance(comp, dict):
            return cls(attempts=_nonneg(d.get("complete_attempts")), passes=legacy_passes,
                       force_epoch=n,
                       surface_fingerprint=str(legacy_fp) if legacy_fp else None)
        last = comp.get("last_blocker_count")
        fp = comp.get("surface_fingerprint") or legacy_fp
        c = cls(attempts=_nonneg(comp.get("attempts")),
                passes=max(_nonneg(comp.get("passes")), legacy_passes),
                last_blocker_count=None if last is None else _nonneg(last),
                force_epoch=_nonneg(comp.get("force_epoch")),
                pass_mark=_nonneg(comp.get("pass_mark")),
                stall_mark=_nonneg(comp.get("stall_mark")),
                idle=_nonneg(comp.get("idle")),
                surface_fingerprint=str(fp) if fp else None)
        if n > c.force_epoch:
            c = c.replace(attempts=0, last_blocker_count=None, force_epoch=n)
        return c

    def to_doc(self, doc: dict) -> None:
        """Write the counters into ``doc`` IN PLACE (+ the legacy mirrors). No flush."""
        doc["completion"] = asdict(self)
        doc["complete_attempts"] = self.attempts
        doc["analysis_passes"] = self.passes
        if self.surface_fingerprint is not None:
            doc["surface_nudged"] = self.surface_fingerprint

    def replace(self, **kw) -> "Counters":
        return Counters(**{**asdict(self), **kw})


def _nonneg(v) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def resolved_force_count(doc: dict | None) -> int:
    """How many HIR_FORCE_COMPLETE interventions carry a resolution in ``doc``'s history."""
    hist = (doc or {}).get("intervention_history") if isinstance(doc, dict) else None
    n = 0
    for iv in hist or []:
        if isinstance(iv, dict) and iv.get("code") == "HIR_FORCE_COMPLETE" and iv.get("resolution"):
            n += 1
    return n


@dataclass(frozen=True)
class Policy:
    """Every profile / env read the decision depends on, resolved ONCE by the mcp_server shell."""
    enforce_coverage: bool = True
    condensed: bool = False
    thorough: bool = False
    min_passes: int = 3
    deep_pivot: bool = False
    benchmark: bool = False
    operator_attended: bool = False
    operator_gated: bool = False
    ctf: bool = False
    max_attempts: int = MAX_ATTEMPTS


@dataclass(frozen=True)
class QaAlert:
    code: str                 # raw QA code (validated into a qualifier when rendered)
    message: str              # untrusted
    refs: tuple[str, ...] = ()
    fresh: bool = True


@dataclass(frozen=True)
class SurfaceGap:
    fingerprint: str | None
    items: tuple[Evidence, ...] = ()      # (skill, instance) — instance untrusted
    legacy_text: str | None = None        # TRANSITIONAL: the ledger's cover directive


@dataclass(frozen=True, kw_only=True)
class PreInputs:
    """Read BEFORE any write (precheck / nudge)."""
    status: str | None
    policy: Policy
    counters: Counters
    deep_pivot_pending: tuple[Evidence, ...] = ()
    deep_pivot_reachable: bool = False
    surface: SurfaceGap | None = None
    tool_invocations: int = 0
    resolved_force_count: int = 0


@dataclass(frozen=True, kw_only=True)
class CompletionInputs(PreInputs):
    """Read AFTER settle() (gates reconciled, the phase advanced once)."""
    readiness: Readiness
    findings: Mapping = field(default_factory=dict)
    matrix: Mapping = field(default_factory=dict)
    effective_tools: frozenset = frozenset()
    qa_alerts: tuple[QaAlert, ...] = ()
    signed_off_complete: bool = False
    intervention_pending: bool = False
    session: Mapping = field(default_factory=dict)   # the doc the skill/phase rows read
    degraded: tuple[str, ...] = ()


@dataclass(frozen=True)
class Directive:
    """keep_working payload: facts only."""
    phase: str
    readiness: Readiness
    pending_cells: int = 0
    thorough_pass: tuple[int, int] | None = None
    whitebox: bool = False
    advisory: tuple[Blocker, ...] = ()    # collected blockers shown below the floor (not gating)


@dataclass(frozen=True)
class HirRequest:
    code: Literal["HIR_FORCE_COMPLETE", "HIR_COMPLETION_SIGNOFF"]
    situation: str
    facts: tuple[str, ...] = ()
    options: tuple[str, ...] = ()


_BLOCKING_OUTCOMES = frozenset({"blocked", "escalate", "terminate_partial"})


@dataclass(frozen=True)
class Verdict:
    outcome: str
    blockers: tuple[Blocker, ...] = ()
    directive: Directive | None = None
    hir: HirRequest | None = None
    finalize: tuple[str, str] | None = None    # (quality_gate, stop_reason)
    counters: Counters | None = None           # None => apply writes nothing
    effects: frozenset = frozenset()           # {'mark_nudged','log_adjudication','digest'}
    readiness: Readiness | None = None
    degraded: tuple[str, ...] = ()
    applied: tuple[str, ...] = ()

    def __post_init__(self):
        _check_invariants(self)

    def top(self) -> Blocker | None:
        """What condensed shows: the blocker with the lowest (priority, collection index)."""
        if not self.blockers:
            return None
        return min(enumerate(self.blockers), key=lambda ib: (ib[1].priority, ib[0]))[1]


def _check_invariants(v: Verdict) -> None:
    if v.outcome not in OUTCOMES:
        raise VerdictInvariantError(f"unknown outcome {v.outcome!r}")
    if not isinstance(v.blockers, tuple) or not all(isinstance(b, Blocker) for b in v.blockers):
        raise VerdictInvariantError("blockers must be a tuple of Blocker")
    # I1 — a blocking outcome is never empty and never undischargeable.
    if v.outcome in _BLOCKING_OUTCOMES:
        if not v.blockers:
            raise VerdictInvariantError(f"{v.outcome} verdict with no blockers")
        for b in v.blockers:
            if not (b.discharged_by.strip() or b.effective_discharger == "operator"):
                raise VerdictInvariantError(f"blocker {b.kind} has no discharge")
            if not b.operator_path.strip():
                raise VerdictInvariantError(f"blocker {b.kind} has no operator path")
    elif v.blockers:
        raise VerdictInvariantError(f"{v.outcome} verdict carries blockers (use the directive)")
    # I2 — over / paused write nothing.
    if v.outcome in ("over", "paused"):
        if v.counters is not None or v.effects or v.hir is not None or v.finalize is not None:
            raise VerdictInvariantError(f"{v.outcome} verdict must carry no writes")
    # I5 — finalize only when eligible, or on a 'failed' terminate path.
    if v.outcome == "finalize" and v.finalize is None:
        raise VerdictInvariantError("finalize verdict without finalize args")
    if v.outcome == "terminate_partial" and (v.finalize is None or v.finalize[0] != "failed"):
        raise VerdictInvariantError("terminate_partial must finalize with quality_gate 'failed'")
    if v.finalize is not None:
        if v.outcome not in ("finalize", "terminate_partial"):
            raise VerdictInvariantError(f"{v.outcome} verdict must not finalize")
        if v.finalize[0] != "failed" and not (v.readiness is not None
                                              and v.readiness.finalize_eligible):
            raise VerdictInvariantError("finalize without a finalize-eligible readiness")
    if v.outcome == "keep_working" and v.directive is None:
        raise VerdictInvariantError("keep_working verdict without a directive")


# Import-time assertion: every kind has a non-empty operator path, tag and discharge state.
for _k, _s in BLOCKER_SPEC.items():
    assert _s.operator_path.strip(), f"{_k}: empty operator_path"
    assert _s.tag.strip() and _s.discharged_by.strip(), f"{_k}: empty tag/discharge"
    assert _s.discharger in DISCHARGERS, f"{_k}: bad discharger"
del _k, _s


def __getattr__(name: str):
    # GATES lives with the rows (core.session.completion_gates) and is looked up at call time so
    # a test can monkeypatch it there.
    if name == "GATES":
        from core.session import completion_gates as _cg
        return _cg.GATES
    raise AttributeError(name)

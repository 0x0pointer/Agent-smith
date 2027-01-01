"""Completion verdict — the typed model of WHAT session(action='complete') decides (pure).

This module holds the vocabulary of the completion decision: the blocker kinds and their ONE
wording + priority table (``BLOCKER_SPEC``), the typed ``Blocker``, the persisted ``Counters``,
the resolved ``Policy``, the gathered inputs (``PreInputs`` / ``CompletionInputs``), and the
``Verdict`` whose ``__post_init__`` enforces the deadlock-safety invariants.

The fix / stage / invariant ids in the comments (C1…C15, S0…S12, I1…I7, H1…H5, B1…) are defined
in the glossary at the end of the "Completion verdict" section of docs/architecture.md.

Rules:
  * PURE apart from one fail-soft warning log (a raising gate row, ``_warn_gate``) — no file I/O,
    no flush, no module state, and never an ``mcp_server`` import at module import time
    (every profile / env / QA-path read is resolved into ``Policy`` / the inputs by the
    ``mcp_server`` shell);
  * readiness is REUSED, never copied: ``Evidence`` and ``Readiness`` come from
    ``core.session.readiness``;
  * code owns facts and rules, the LLM owns choices: ``KindSpec.why`` states the unmet rule,
    ``KindSpec.discharged_by`` states the STATE that discharges it — never a tool, an action or a
    parameter; a rendered blocker line is built from the spec and the blocker's evidence alone
    (C4 — ``mcp_server.session_tools.completion_render.blocker_text``), with every untrusted
    evidence value fenced;
  * leading blocker tags are byte-identical to the legacy strings (condensed priority keys on
    them).

The leaf gate rows (one ``Gate`` per blocker family) live in ``core.session.completion_gates``;
``GATES`` is looked up there at call time so tests can patch it.
"""
from __future__ import annotations

import dataclasses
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
    "poc_missing", "finding_quality", "lead_pending", "spider_missing", "diagram_missing",
    "keep_working_stalled"]

MAX_ATTEMPTS = 4      # blocked complete() calls before the force-complete escalation
IDLE_MAX = 3          # progress-less intervals between keep_working replies that escalate (C10b)
QA_FRESH_S = 360      # a QA alert blocks only when qa_state was written this recently (C5)

# One off-switch per isolatable named fix (all landed, all ON). Turning a flag off restores the
# pre-refactor row pinned by tests/test_completion_characterization.py EXCEPT where an unflagged
# fix (C3a, C4, C9, C13, C14 — they change verdicts / persistence with no flag) also touches that
# row; each flag has a flag-off test.
FIX_FLAGS: dict[str, bool] = {
    "paused_noop": True,           # C6  intervention_required -> 'paused', zero writes
    "hir_emdash": True,            # C3b one 'CHOICE — text' option format, stored == displayed;
                                   #     the dashboard routes strip a trailing ':' off a choice
    "signoff_passed": True,        # C3c a sign-off COMPLETE ends passed / operator_signoff
    "qa_fresh": True,              # C5  QA alerts block only when fresh and non-phantom
    "benchmark_terminate": True,   # C7  benchmark at the ladder top -> terminate_partial
    "skip_reason_ok": True,        # C8  a canonical skip_reason evidences a skipped cell
    "deep_pivot_counts": True,     # C11 the deep-pivot wall counts on its own budget
    "pass_requires_work": True,    # C2  a thorough pass is credited only after recorded work
    "thorough_collects": True,     # C1  thorough at/after the floor sees the quality gates
    "idle_escalate": True,         # C10b progress-less keep_working streaks escalate
    "idle_cycles_gated": True,     # C16 an operator-gated run CYCLES its phase on an idle streak
                                   # instead of escalating to a force-complete HIR (the operator
                                   # advances A->B->C; it must keep hunting until they do)
    "degraded_holds": True,        # a completion check that raised (or an unreadable input it
                                   # needs) never lets the scan finalize / hold as saturated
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
    # The discharge STATE when a Blocker is operator-only (``Blocker.discharger == 'operator'``,
    # C9) — e.g. an operator-gated phase that only an operator advance discharges. '' => the
    # ``discharged_by`` state still applies.
    operator_discharge: str = ""


def _spec(tag, priority, why, discharged_by, discharger, variants=None,
          operator_discharge="") -> KindSpec:
    return KindSpec(tag=tag, priority=priority, why=why, discharged_by=discharged_by,
                    operator_path=OPERATOR_PATH, discharger=discharger,
                    variants=dict(variants or {}), operator_discharge=operator_discharge)


# Priorities: the pre-refactor string-tag priority values, plus C13 (S8) — the three tags
# that had no legacy entry (and silently defaulted to 5, tying NO POC FILES) are ranked with their
# families: EMPTY AI COVERAGE MATRIX 2 (with EMPTY COVERAGE MATRIX), UNDER-REGISTERED ENDPOINTS 3
# (with INJECTION BREADTH / INTEGRITY), FINDINGS NOT MAPPED TO MATRIX 4 (with ADJUDICATION).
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
        variants={"A": ("PHASE A NOT COMPLETE", 1), "B": ("PHASE B NOT COMPLETE", 2)},
        operator_discharge="the operator advances the phase (this run's phase transitions are "
                           "operator-gated, so testing alone never moves it on)"),
    "surface_uncovered": _spec(
        "COVER UNCOVERED SURFACE BEFORE COMPLETING", 2,
        "Discovered per-skill surface instances have not been covered.",
        "the gap has been shown once; an unchanged gap does not block again", "self"),
    "coverage_empty_matrix": _spec(
        "EMPTY COVERAGE MATRIX", 2,
        "Web testing happened but the coverage matrix has no registered endpoint.",
        "at least one endpoint is registered in the coverage matrix", "agent"),
    "coverage_empty_ai_matrix": _spec(
        "EMPTY AI COVERAGE MATRIX", 2,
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
        "each skipped cell records the blocking response (403/429/WAF/rate limit) or a "
        "canonical skip reason", "agent"),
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
        "FINDINGS NOT MAPPED TO MATRIX", 4,
        "Confirmed injection-class findings outnumber the injection cells marked vulnerable.",
        "each injection-class high/critical finding is linked to a vulnerable injection cell, or "
        "reclassified", "agent"),
    "underregistered_endpoints": _spec(
        "UNDER-REGISTERED ENDPOINTS", 3,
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
    # C10b — the idle escalation's one blocker (never collected; only decide's idle rule makes
    # it). Operator-only: the escalation pauses the run, and what remains may not be
    # dischargeable by testing (an empty matrix on a codebase-only review, an unevaluable rule,
    # an operator-gated phase).
    "keep_working_stalled": _spec(
        "NO PROGRESS", 1,
        "complete() was called repeatedly with no recorded progress in between (no tool run, "
        "stored artifact, coverage-matrix change or finding change) while the scan still owes "
        "work.",
        "progress is recorded and the owed work is discharged", "operator",
        operator_discharge="the operator completes the scan from the dashboard or answers the "
                           "force-complete intervention (what remains may not be dischargeable "
                           "by testing)"),
}


@dataclass(frozen=True)
class Blocker:
    kind: str                       # a BLOCKER_SPEC key
    key: str                        # stable while the state is unchanged ('poc', 'gate:web', …)
    evidence: tuple[Evidence, ...] = ()
    count: int = 1
    qualifier: str = ""             # code-owned id only (QA code, gate id); validated
    discharger: str | None = None   # override (operator-gated phase -> 'operator', C9)
    variant: str = ""               # selects a KindSpec.variants tag (phase_open: 'A' / 'B')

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
        if self.effective_discharger == "operator" and self.spec.operator_discharge:
            return self.spec.operator_discharge
        return self.spec.discharged_by

    @property
    def operator_only(self) -> bool:
        """Only an operator action discharges this blocker (C9) — rendered with a label."""
        return self.effective_discharger == "operator"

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


# Pre-C3a top-level counter keys: READ by Counters.from_doc (an old session.json / a resumed
# engagement store), never written; dropped by Counters.to_doc.
LEGACY_COUNTER_KEYS = ("complete_attempts", "analysis_passes", "surface_nudged")


@dataclass(frozen=True)
class Counters:
    """The completion counters, persisted as ``sess['completion']`` (the ONE store)."""
    attempts: int = 0
    passes: int = 0
    last_blocker_count: int | None = None
    force_epoch: int = 0                 # RESOLVED HIR_FORCE_COMPLETE entries already honoured
    pass_mark: int = 0                   # the progress mark at the last credited pass (C2)
    stall_mark: int = 0                  # the progress mark at the previous keep_working (C10b)
    idle: int = 0                        # progress-less intervals between keep_working replies
    surface_fingerprint: str | None = None   # the nudged uncovered-surface set (bounds N0)
    # An HIR_FORCE_COMPLETE was raised from this count and not yet seen resolved. Drives the
    # status-flip fallback of the epoch reset (a resolver that does not append to history).
    force_pending: bool = False
    # The deep-pivot wall's OWN attempt budget (C11) — kept apart from the quality-gate ladder's
    # ``attempts`` so wall hits never pre-spend that ladder. ``wall_fingerprint`` names the
    # pending-host set of the last wall hit: a changed set (a host reached or a new host
    # discovered) is progress and restarts the wall count at 1.
    wall_attempts: int = 0
    wall_fingerprint: str | None = None

    @classmethod
    def from_doc(cls, doc: dict | None, *, resolved_force_count: int = 0) -> "Counters":
        """Read the counters from a session doc — the ONE store (C3a). Never raises.

        * A legacy doc (no ``completion`` key) migrates from ``complete_attempts`` /
          ``analysis_passes`` / ``surface_nudged`` with the epoch set to the CURRENT resolved
          count, so an old resolved HIR never zeroes a live count on upgrade.
        * Passes take the max of the sub-dict and a pre-C3a doc's analysis_passes (Fix 6a).
        * EPOCH RESET: when more HIR_FORCE_COMPLETE resolutions are on record than the epoch has
          honoured (a resolution by ANY process — resolve_intervention, the dashboard route, the
          control-plane route's direct doc edit), attempts and the refund base reset.
        * Fallback: a force-complete HIR raised from this count is no longer pending and the scan
          is running again although no resolution reached the history → the same reset.
        * A history SHORTER than the epoch (a fresh doc) rebases the epoch without a reset."""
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
                surface_fingerprint=str(fp) if fp else None,
                force_pending=bool(comp.get("force_pending")),
                wall_attempts=_nonneg(comp.get("wall_attempts")),
                wall_fingerprint=str(comp.get("wall_fingerprint") or "") or None)
        if n > c.force_epoch:
            return c.replace(attempts=0, last_blocker_count=None, force_epoch=n,
                             force_pending=False, wall_attempts=0)
        if n < c.force_epoch:
            c = c.replace(force_epoch=n)
        if (c.force_pending and d.get("status") == "running" and not d.get("intervention")):
            return c.replace(attempts=0, last_blocker_count=None, force_pending=False,
                             wall_attempts=0)
        return c

    def to_doc(self, doc: dict) -> None:
        """Write the counters into ``doc`` IN PLACE. No flush.

        S12: no legacy mirrors are written, and the legacy top-level keys of a pre-C3a doc
        (``complete_attempts`` / ``analysis_passes`` / ``surface_nudged``) are DROPPED on the first
        write — from_doc has already migrated them into these counters, and a stale
        ``analysis_passes`` left behind would otherwise be max()-ed back in after a reset."""
        doc["completion"] = asdict(self)
        for legacy in LEGACY_COUNTER_KEYS:
            doc.pop(legacy, None)

    def replace(self, **kw) -> "Counters":
        return Counters(**{**asdict(self), **kw})


def _nonneg(v) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def progress_mark(sess: Mapping | None, findings: Mapping | None, matrix: Mapping | None,
                  artifacts: int = 0) -> int:
    """A NON-ZERO fingerprint of the recorded work (C2 / C10b). It changes when any of these
    change: the tool-invocation log (its length and its newest entry — the log is capped at 100
    entries and dedups repeats, so its length alone stops moving), the number of stored
    artifacts (every scan / http / kali / redteam / transform / pivot call and the server-side
    coverage sweeps store one), the coverage matrix (endpoints, cell statuses) and the findings
    (status, severity, adjudication, PoC, evidence, reproduction, leads, diagrams, chains).
    ``session()`` / phase advances do not move it. Compared by inequality only. Pure; never
    raises (an unreadable part contributes nothing)."""
    import json
    import zlib
    parts: list = []
    try:
        inv = (sess or {}).get("tool_invocations") or []
        last = inv[-1] if inv and isinstance(inv[-1], dict) else {}
        parts.append(["tools", len(inv), last.get("seq"), last.get("tool"),
                      last.get("timestamp")])
    except Exception:
        parts.append(["tools", None])
    parts.append(["artifacts", _nonneg(artifacts)])
    try:
        m = matrix if isinstance(matrix, Mapping) else {}
        hist: dict = {}
        for c in m.get("matrix") or []:
            if isinstance(c, dict):
                k = str(c.get("status"))
                hist[k] = hist.get(k, 0) + 1
        parts.append(["matrix", len(m.get("endpoints") or []), sorted(hist.items())])
    except Exception:
        parts.append(["matrix", None])
    try:
        fd = findings if isinstance(findings, Mapping) else {}
        rows = []
        for f in fd.get("findings") or []:
            if not isinstance(f, dict):
                continue
            leads = f.get("escalation_leads") or []
            rows.append([str(f.get("id")), str(f.get("status")), str(f.get("severity")),
                         bool(f.get("adjudication")), len(f.get("poc_files") or []),
                         bool(str(f.get("evidence") or "").strip()), bool(f.get("reproduction")),
                         [str(lead.get("status")) if isinstance(lead, dict) else "?"
                          for lead in (leads if isinstance(leads, list) else [])]])
        parts.append(["findings", rows, len(fd.get("diagrams") or []),
                      len(fd.get("chains") or [])])
    except Exception:
        parts.append(["findings", None])
    raw = json.dumps(parts, sort_keys=True, default=str).encode()
    return zlib.crc32(raw) or 1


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


@dataclass(frozen=True, kw_only=True)
class PreInputs:
    """Read BEFORE any write (precheck / nudge)."""
    status: str | None
    policy: Policy
    counters: Counters
    deep_pivot_pending: tuple[Evidence, ...] = ()
    deep_pivot_reachable: bool = False
    surface: SurfaceGap | None = None
    intervention_code: str = ""       # the pending intervention's code (rendered on 'paused')
    # C6: an UNRESOLVED operator prompt is on record (``core.session.intervention_pending`` — the
    # codebase's authoritative pause predicate, keyed on the prompt, not on ``status``, which can
    # desync from it). None (a hand-built input) => judged on ``status == 'intervention_required'``.
    paused: bool | None = None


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
    whitebox: bool = False                           # the thorough brief's white-box variant
    # The progress mark (``progress_mark``): changes whenever recorded work changed — a tool run,
    # an artifact, a coverage-matrix or finding change. C2 credits a thorough pass and C10b
    # resets the idle streak only when it differs from the persisted mark. 0 = unknown.
    work_mark: int = 0
    # The finalize-eligibility Readiness. Equal to ``readiness`` on a running scan; on a
    # non-running one ``readiness`` is the EMPTY live view (what the blockers and the keep-working
    # text see) while finalize is judged on the full snapshot. With 'paused_noop' on, a paused scan
    # never reaches decide, so this differs from ``readiness`` only with that flag OFF or for a
    # non-running, non-paused doc (e.g. a 'starting' seed). Kept for that off-switch.
    # None => ``readiness``.
    final_readiness: Readiness | None = None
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
    pass_credited: bool = True            # C2: False when this call credited no thorough pass
    operator_gated: bool = False          # C16: phases advance only on operator action, never on
                                          # saturation — the directive must say so and keep cycling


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
    effects: frozenset = frozenset()           # {'steer','log_adjudication','digest'}
    readiness: Readiness | None = None
    degraded: tuple[str, ...] = ()
    applied: tuple[str, ...] = ()
    policy: Policy | None = None                # what the renderer needs (condensed, floor, …)
    steering: tuple = ()                        # filled by apply: (id, trigger, priority, message)
    paused_on: str = ""                         # 'paused': the pending intervention's code (C6)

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


# ── the decision (S3): precheck → nudge → decide, pure and total ───────────────────────────
#
# The steps (flag names in parentheses). With every FIX_FLAGS entry off this follows the
# pre-refactor session(action='complete') flow, modulo the unflagged fixes (C3a, C4, C9, C13, C14)
# — see the FIX_FLAGS comment:
#   P0  no session / terminal status                         -> over (no writes)
#   P1  an unresolved prompt is pending (C6, 'paused_noop')  -> paused (no writes: no attempt, no
#       pass, no HIR re-trigger, no false SCAN COMPLETE)
#   P2  deep-pivot hosts pending                             -> blocked[deep_pivot]; C11
#       ('deep_pivot_counts') counts the hit on the wall's OWN budget (``wall_attempts``; a changed
#       pending-host set restarts it), so the ladder escalates (or, benchmark, terminates) on the
#       4th consecutive hit on an unchanged set; flag off it is uncounted and the ladder reads the
#       CURRENT quality-gate attempts (a carried-over count can escalate)
#   N0  a new uncovered-surface fingerprint                  -> blocked[surface_uncovered] once per
#       fingerprint (uncounted; the fingerprint is persisted in the counters). C11: never
#       escalates; flag off it goes through the ladder on the current count
#   D0  thorough: passes' = passes + 1 (the doc's max, Fix 6a; C2 'pass_requires_work': only
#       when the progress mark moved since the last credited pass); below the floor -> keep_working
#       at/after the floor: C1 ('thorough_collects') collects the quality gates — blockers count
#       an attempt and climb the D1 ladder; below the floor they are advisory only. Then
#       finalize-eligible -> hold | finalize, else keep_working. Flag off the thorough path never
#       collects and never counts an attempt (B1)
#   D1  standard: attempts' = attempts + 1; collected blockers -> refund (condensed) -> escalate
#       at max_attempts (marks force_pending; a benchmark run terminate_partial instead — C7),
#       else blocked
#   D2  standard, clean: finalize-eligible -> hold (attended, not signed off) | finalize; a degraded
#       gate family ('degraded_holds') -> keep_working instead (never a fail-open finalize)
#   D3  C10b ('idle_escalate'): a keep_working (standard or thorough) after IDLE_MAX consecutive
#       keep_working replies with no recorded progress in between -> escalate (benchmark:
#       terminate_partial) with one operator-discharge NO PROGRESS blocker from r.first()
#   D4  otherwise keep_working (attempts reset)
# C3a: every counter transition is PERSISTED in the session doc (``sess['completion']``, the one
# store) by the shell's apply step — the refund and the clean reset included — and a
# HIR_FORCE_COMPLETE resolution by any process resets attempts at the next read (the epoch).
# The verdict keeps the blockers in COLLECTION order (the full wall renders in that order);
# ``Verdict.top()`` picks the condensed one by (priority, collection index).

_TERMINAL_FALLBACK = ("complete", "incomplete_with_unresolved_blockers", "limit_reached")

FORCE_COMPLETE_OPTIONS_STORED: tuple[str, ...] = (
    "CONTINUE: Give Smith specific instructions to resolve the remaining blockers and it will "
    "retry (recommended)",
    "SKIP_CELLS: Tell Smith which specific cells or endpoint types to mark as skipped",
    "REDUCE_SCOPE: Specify which checks to drop (e.g. 'skip all rate_limit cells')",
    "ACCEPT_PARTIAL: Force-complete with current coverage; unresolved items flagged in the report",
)
_OPTION_COLON_RE = re.compile(r"^([A-Z][A-Z0-9_]*):\s*(.*)$", re.S)


def emdash_options(options) -> tuple[str, ...]:
    """C3b: ``'CHOICE: text'`` options in the ONE stored == displayed format ``'CHOICE — text'``
    (an option already in that format, or without a code-shaped choice, is kept as is). The
    dashboard derives the choice as the first word before the em-dash, so a colon-format option
    produced the choice ``'ACCEPT_PARTIAL:'`` — which no terminal-choice check matched."""
    out = []
    for opt in options or ():
        m = _OPTION_COLON_RE.match(str(opt))
        out.append(f"{m.group(1)} — {m.group(2)}" if m else str(opt))
    return tuple(out)


def hir_options(options) -> tuple[str, ...]:
    """The options an HIR producer stores: em-dash format under C3b ('hir_emdash'), else as given
    (the legacy colon format)."""
    return emdash_options(options) if FIX_FLAGS.get("hir_emdash") else tuple(options or ())


def hir_choice(choice) -> str:
    """The normalised operator choice the dashboard routes compare against their terminal set:
    upper-case, spaces as '_', and (C3b, 'hir_emdash') a trailing ':' stripped so a colon-format
    option's choice (``'ACCEPT_PARTIAL:'``) is still recognised."""
    s = str(choice or "").strip()
    if FIX_FLAGS.get("hir_emdash"):
        s = s.rstrip(":").strip()
    return s.upper().replace(" ", "_")


def operator_signoff(code, choice) -> bool:
    """C3c ('signoff_passed'): the operator answered the completion sign-off HIR with COMPLETE —
    the run ends as a PASSED, operator-signed-off completion, not a failed force-complete."""
    return bool(FIX_FLAGS.get("signoff_passed")) and code == "HIR_COMPLETION_SIGNOFF" and \
        hir_choice(choice) == "COMPLETE"


FORCE_COMPLETE_OPTIONS: tuple[str, ...] = emdash_options(FORCE_COMPLETE_OPTIONS_STORED)
FINALIZE_SIGNOFF = ("passed", "operator_signoff")
# C7: a benchmark run at the top of the ladder ends instead of waiting on an operator who is not
# there; lifecycle.complete maps quality_gate 'failed' to incomplete_with_unresolved_blockers.
TERMINATE_PARTIAL = ("failed", "benchmark_unresolved_blockers")


def _c7_terminates(policy: "Policy") -> bool:
    """Whether C7 ends a benchmark run at the ladder top instead of raising an HIR.

    Only a TRULY unattended run self-terminates. An operator-gated run HAS an operator — they
    advance the phases A->B->C from the dashboard — so its force-complete / idle HIR is something
    a human will answer; it must park on the HIR and wait, exactly like an attended run, never
    self-terminate. Gating C7 on ``not operator_gated`` keeps the "no one will answer" premise
    honest: terminate only when nothing advances the phases either.
    """
    return (policy.benchmark and not policy.operator_gated
            and FIX_FLAGS.get("benchmark_terminate", False))


def _idle_cycles_phase(policy: "Policy") -> bool:
    """C16: whether an idle keep_working streak keeps CYCLING the phase instead of escalating to a
    force-complete HIR (C10b). True for an operator-gated run: its phases advance ONLY when the
    operator says so, so a saturated phase is not a dead end to park on — the agent must keep
    working it (re-sweep, deepen, chain, re-probe promoted hosts) until the operator advances. An
    idle HIR would only freeze a danger run that should keep hunting; the PHASE NOT COMPLETE
    obligation already tells the operator to advance. A non-gated run still escalates (C10b), so a
    truly unattended agent spinning on an undischargeable blocker still surfaces.
    """
    return bool(FIX_FLAGS.get("idle_cycles_gated", False) and policy.operator_gated)
# C8: the canonical documented skip reasons (CLAUDE.md coverage 'skipped' reason=) — a skipped
# cell carrying one is an explicit, evidenced gap, not an unevidenced skip.
SKIP_REASONS: frozenset = frozenset({"agent_policy_block", "operator_declined", "out_of_scope",
                                     "needs_tooling", "needs_credentials", "rate_limited"})
SIGNOFF_SITUATION = (
    "All three phases are saturated (deep exploitation → systematic coverage → synthesis). The "
    "scan is READY TO COMPLETE and is holding for your sign-off — this operator-attended run "
    "never self-marks complete. Review the findings and the coverage matrix, then finalize from "
    "the dashboard (Complete Scan), or resume it to keep hunting / widen coverage.")
SIGNOFF_OPTIONS: tuple[str, ...] = (
    "COMPLETE — finalize the scan (dashboard Complete Scan button)",
    "KEEP_GOING — resume and keep hunting / widen coverage",
)
FINALIZE_PASSED = ("passed", "autonomous_saturated")


def _terminal_statuses() -> tuple[str, ...]:
    try:   # the ONE terminal set (core.session.persistence); lazy so this module stays leaf-light
        from core.session.persistence import _TERMINAL_STATUSES
        return tuple(_TERMINAL_STATUSES)
    except Exception:
        return _TERMINAL_FALLBACK


def force_complete_hir(n_blockers: int, attempts: int) -> HirRequest:
    """The HIR_FORCE_COMPLETE request. C3b ('hir_emdash'): the stored options are the em-dash ones
    the agent is shown (stored == displayed); flag off, the legacy colon format."""
    situation = (
        f"{n_blockers} real quality-gate blocker(s) require actual work, "
        f"not retries. Smith called complete() {attempts} times instead of "
        "addressing them. The options below are HUMAN OVERRIDES — Smith "
        "should keep doing blocker work (re-test cells, chain required "
        "skills, file missing artifacts) until you tell it otherwise.")
    tried = tuple(f"complete() attempt {i + 1}/{attempts}" for i in range(min(attempts, 5)))
    options = FORCE_COMPLETE_OPTIONS if FIX_FLAGS.get("hir_emdash") else \
        FORCE_COMPLETE_OPTIONS_STORED
    return HirRequest("HIR_FORCE_COMPLETE", situation, tried, options)


def signoff_hir() -> HirRequest:
    """The one-time completion sign-off request. ``facts`` are rendered from the readiness by the
    shell (``completion_render.signoff_facts``) when it is raised."""
    return HirRequest("HIR_COMPLETION_SIGNOFF", SIGNOFF_SITUATION, (), SIGNOFF_OPTIONS)


def signed_off_complete(doc: Mapping | None) -> bool:
    """True when the MOST RECENT completion-sign-off HIR was resolved with a COMPLETE choice (a
    later KEEP_GOING re-opens the hold). Pure over the doc's intervention history."""
    hist = (doc or {}).get("intervention_history") if isinstance(doc, Mapping) else None
    for iv in reversed(hist or []):
        if not isinstance(iv, dict) or iv.get("code") != "HIR_COMPLETION_SIGNOFF":
            continue
        choice = str((iv.get("resolution") or {}).get("choice") or "").strip().upper()
        return choice.startswith("COMPLETE")
    return False


class Collected(tuple):
    """``collect()``'s result: the blockers (a tuple) plus the families that raised."""
    degraded: tuple[str, ...] = ()

    def __new__(cls, blockers=(), degraded=()):
        obj = super().__new__(cls, blockers)
        obj.degraded = tuple(degraded)
        return obj


def _warn_gate(family: str, exc: Exception) -> None:
    """Warn (Python logging) on EVERY raising row — no once-per-process memory, so a second scan
    on a long-lived MCP server still logs its failures. The shell also records the degraded
    families in the activity log (``completion_run._log``)."""
    import logging
    logging.getLogger(__name__).warning("completion gate %s failed (no blocker): %s", family, exc)


# Gathered inputs whose read failure makes the decision no LESS strict (an unknown progress mark,
# no white-box brief variant, no pending-intervention dedup, no CTF relaxation) — every other
# degraded family (a raising gate row, unreadable findings / matrix / effective tools / QA state)
# may hide a blocker, so it is a GATE degradation.
ADVISORY_READ_FAILURES = frozenset({"work_mark", "whitebox", "intervention", "ctf", "decide"})


def gate_degraded(degraded) -> tuple[str, ...]:
    """The degraded families that may HIDE a blocker (fail-open risk): a raising gate row or an
    unreadable input the rows need. Advisory notes ('qa_stale:…', 'qa_phantom:…',
    'phase_open:nothing_owed' — anything with a ':') and the read failures in
    ``ADVISORY_READ_FAILURES`` are excluded."""
    return tuple(dict.fromkeys(str(d) for d in degraded or ()
                               if ":" not in str(d) and str(d) not in ADVISORY_READ_FAILURES))


def collect(inp: CompletionInputs) -> Collected:
    """Walk ``completion_gates.GATES`` (looked up at call time) in the legacy collection order.
    Each row is fail-soft: a raising row yields no blocker and names its family in
    ``.degraded`` (warned every time). A degraded gate family never lets ``_finish`` finalize or
    hold (``degraded_holds``). A row may also return a ``Collected`` carrying its own
    ``.degraded`` notes (e.g. the C9 'phase_open:nothing_owed' guard); they are merged."""
    from core.session import completion_gates as _cg
    out: list[Blocker] = []
    degraded: list[str] = []
    for gate in _cg.GATES:
        try:
            if not gate.applies(inp):
                continue
            rows = gate.fn(inp)
            if rows is None:     # NOT `or []`: an empty Collected is falsy but carries notes
                rows = ()
            out.extend(b for b in rows if isinstance(b, Blocker))
            degraded.extend(getattr(rows, "degraded", ()) or ())   # a row's own advisory notes
        except Exception as exc:
            degraded.append(gate.family)
            _warn_gate(gate.family, exc)
    return Collected(out, degraded)


def _ladder(blockers: tuple[Blocker, ...], *, counters: Counters, policy: Policy,
            effects: frozenset, degraded: tuple = (), readiness: Readiness | None = None,
            attempts: int | None = None) -> Verdict:
    """A blocking verdict: escalate once the attempt count reached ``policy.max_attempts``
    (the counters remember the raised HIR for the epoch fallback) — on a benchmark run
    terminate_partial instead (C7, 'benchmark_terminate'), else blocked. ``readiness`` is
    carried so the renderer can state what an open phase still owes (C4). ``attempts`` — the
    count the ladder reads (the deep-pivot wall passes its own ``wall_attempts``); None =>
    ``counters.attempts``."""
    if FIX_FLAGS.get("idle_escalate"):
        counters = counters.replace(idle=0)        # C10b: a blocking verdict ends an idle streak
    n = counters.attempts if attempts is None else attempts
    if _idle_cycles_phase(policy):
        # C16 (door 2 & 3): an operator-gated run NEVER parks on the ladder. It stays on the
        # 'blocked' rung and keeps cycling Phase A until the operator advances A->B->C. This one
        # gate covers EVERY caller that funnels here: the quality-gate ladder (_collected, on
        # counters.attempts) AND the deep-pivot wall (precheck, on its own wall_attempts). Reset
        # only the counter THIS caller reads, so it can't climb back to the escalation threshold
        # on the next complete(). No force_pending: no HIR is raised, so the epoch-reset fallback
        # must stay disarmed. 'blocked' (not keep_working): _ladder has no directive in scope and
        # a keep_working without one is invariant-illegal (and would be swallowed on the wall path).
        reset = {"attempts": 0} if attempts is None else {"wall_attempts": 0}
        return Verdict("blocked", blockers=blockers, counters=counters.replace(**reset),
                       effects=effects, degraded=degraded, policy=policy, readiness=readiness)
    if n >= policy.max_attempts:
        if _c7_terminates(policy):
            # C7: nobody answers a truly-unattended benchmark run's HIR — end it, honestly
            # 'failed'. (An operator-gated run never reaches here: it is caught above and cycles.)
            return Verdict("terminate_partial", blockers=blockers, finalize=TERMINATE_PARTIAL,
                           counters=counters, effects=effects, degraded=degraded,
                           policy=policy, readiness=readiness)
        return Verdict("escalate", blockers=blockers, hir=force_complete_hir(len(blockers), n),
                       counters=counters.replace(force_pending=True), effects=effects,
                       degraded=degraded, policy=policy, readiness=readiness)
    return Verdict("blocked", blockers=blockers, counters=counters, effects=effects,
                   degraded=degraded, policy=policy, readiness=readiness)


def wall_fingerprint(pending) -> str:
    """A stable fingerprint of the pending internal-host set (order-insensitive). Pure."""
    import zlib
    hosts = sorted({str(getattr(e, "value", e)) for e in pending or ()})
    return f"{zlib.crc32(chr(10).join(hosts).encode()):08x}"


def precheck(pre: PreInputs) -> Verdict | None:
    """over / paused / the deep-pivot wall / None (continue). Pure; never raises (an internal
    error means 'no wall', like the legacy fail-soft deep-pivot check)."""
    try:
        if pre.status is None or pre.status in _terminal_statuses():
            return Verdict("over", policy=pre.policy)
        paused = pre.paused if pre.paused is not None else \
            pre.status == "intervention_required"
        if paused and FIX_FLAGS.get("paused_noop"):
            return Verdict("paused", policy=pre.policy, paused_on=str(pre.intervention_code or ""))
    except Exception:
        return None
    try:
        if pre.policy.deep_pivot and pre.deep_pivot_pending:
            from core.session.completion_gates import deep_pivot_rows
            rows = tuple(deep_pivot_rows([e.value for e in pre.deep_pivot_pending],
                                         pre.deep_pivot_reachable))
            if rows:
                counters = pre.counters
                if FIX_FLAGS.get("deep_pivot_counts"):
                    # C11: the wall counts on its OWN budget (``wall_attempts``), never the
                    # quality-gate ladder's ``attempts``, so wall hits cannot pre-spend that
                    # ladder. Progress-aware: consecutive hits on an UNCHANGED pending-host set
                    # count up and reach escalate / terminate_partial deterministically; a
                    # changed set (a host reached or a new one discovered) restarts at 1.
                    fp = wall_fingerprint(pre.deep_pivot_pending)
                    n = counters.wall_attempts + 1 if fp == counters.wall_fingerprint else 1
                    counters = counters.replace(wall_attempts=n, wall_fingerprint=fp)
                    return _ladder(rows, counters=counters, policy=pre.policy,
                                   effects=frozenset({"steer"}), attempts=n)
                return _ladder(rows, counters=counters, policy=pre.policy,
                               effects=frozenset({"steer"}))
    except Exception:
        return None
    return None


def nudge(pre: PreInputs) -> Verdict | None:
    """The bounded cover-before-complete nudge: blocked[surface_uncovered] once per distinct
    uncovered-surface fingerprint, else None. Uncounted; the new fingerprint is persisted in the
    counters (``Counters.surface_fingerprint`` — the bound). Pure; never raises."""
    try:
        from core.session.completion_gates import surface_rows
        rows = tuple(surface_rows(pre.surface, pre.counters.surface_fingerprint))
        if not rows:
            return None
        counters = pre.counters.replace(surface_fingerprint=pre.surface.fingerprint)
        if FIX_FLAGS.get("deep_pivot_counts"):
            # C11: the ladder reads COUNTED attempts only. The nudge is uncounted and shown at
            # most once per fingerprint, so it never escalates (a carried-over count used to
            # turn it into a force-complete HIR).
            return Verdict("blocked", blockers=rows, counters=counters,
                           effects=frozenset({"steer"}), policy=pre.policy)
        return _ladder(rows, counters=counters, policy=pre.policy,
                       effects=frozenset({"steer"}))
    except Exception:
        return None


def _pending_cells(matrix: Mapping | None) -> int:
    cells = (matrix or {}).get("matrix", []) if isinstance(matrix, Mapping) else []
    return sum(1 for c in cells or [] if isinstance(c, dict) and c.get("status") == "pending")


def _directive(inp: CompletionInputs, thorough_pass: tuple[int, int] | None = None) -> Directive:
    return Directive(phase=inp.readiness.phase, readiness=inp.readiness,
                     pending_cells=_pending_cells(inp.matrix), thorough_pass=thorough_pass,
                     whitebox=bool(inp.whitebox),
                     operator_gated=bool(inp.policy.operator_gated))


def _finish(inp: CompletionInputs, *, held: Counters, done: Counters, effects: frozenset,
            degraded: tuple) -> Verdict:
    """Finalize-eligible: hold for an attending operator who has not signed off (one sign-off HIR,
    none while an intervention is already pending), else finalize ('passed').

    'degraded_holds': when a completion check raised (or an input the checks need was unreadable)
    the quality gates were NOT evaluated, so the run is not known to be saturated — keep_working
    (the degraded families are rendered and logged) instead of a fail-open 'passed' finalize. The
    next complete() re-evaluates; a persistent failure is bounded by the C10b idle escalation and
    the operator's dashboard path. Flag off: finalize as before."""
    pol = inp.policy
    if FIX_FLAGS.get("degraded_holds") and gate_degraded(degraded):
        return _keep_working(inp, _directive(inp),
                             held.replace(attempts=0, last_blocker_count=None), effects, degraded)
    if FIX_FLAGS.get("idle_escalate"):
        held = held.replace(idle=0)                # C10b: only keep_working continues a streak
    if pol.operator_attended and not inp.signed_off_complete:
        return Verdict("hold", hir=None if inp.intervention_pending else signoff_hir(),
                       counters=held, effects=effects,
                       readiness=inp.readiness, degraded=degraded, policy=pol)
    return Verdict("finalize", finalize=FINALIZE_PASSED, counters=done, effects=effects,
                   readiness=inp.final_readiness or inp.readiness, degraded=degraded, policy=pol)


def idle_hir(calls: int) -> HirRequest:
    """C10b: the force-complete request of an idle keep-working streak (code-owned facts; the
    options are the force-complete ones, so ACCEPT_PARTIAL ends the run)."""
    situation = (
        f"Smith called complete() {calls} times in a row with no recorded progress in between "
        "(no tool run, stored artifact, coverage-matrix change or finding change), while the scan "
        "still owes work. What remains may not be dischargeable by testing (for example an empty "
        "coverage matrix on a codebase-only review, a rule that cannot be evaluated, or an "
        "operator-gated phase). The options below are HUMAN OVERRIDES.")
    tried = tuple(f"complete() call {i + 1}/{calls} without progress" for i in range(min(calls, 5)))
    options = FORCE_COMPLETE_OPTIONS if FIX_FLAGS.get("hir_emdash") else \
        FORCE_COMPLETE_OPTIONS_STORED
    return HirRequest("HIR_FORCE_COMPLETE", situation, tried, options)


def _stalled_blocker(r: Readiness) -> Blocker:
    """The idle escalation's one operator-discharge blocker, from ``r.first()`` (what the scan
    owes first). Keys / evidence from the target are untrusted."""
    ev: list[Evidence] = [Evidence("phase", str(r.phase), False),
                          Evidence("calls without progress", str(IDLE_MAX + 1), False)]
    try:
        ob = r.first()
    except Exception:
        ob = None
    if ob is not None:
        ev.append(Evidence("owed", str(ob.kind), False))
        ev.append(Evidence("item", str(ob.key), True))
        ev.extend(e for e in tuple(ob.evidence or ())[:3] if isinstance(e, Evidence))
    return Blocker("keep_working_stalled", f"stalled:{r.phase}", evidence=tuple(ev))


def _keep_working(inp: CompletionInputs, directive: Directive, counters: Counters,
                  effects: frozenset, degraded: tuple) -> Verdict:
    """A keep_working verdict — or, C10b ('idle_escalate'), the escalation once IDLE_MAX
    consecutive keep_working replies were given with no recorded progress in between (the work
    mark did not move): escalate with one operator-discharge blocker (benchmark:
    terminate_partial, C7). An unknown mark (0) never escalates. Flag off: S0."""
    pol = inp.policy
    if FIX_FLAGS.get("idle_escalate") and inp.work_mark:
        idle = counters.idle + 1 if inp.work_mark == counters.stall_mark else 0
        counters = counters.replace(idle=idle, stall_mark=inp.work_mark)
        if idle >= IDLE_MAX and _idle_cycles_phase(pol):
            # C16: operator-gated — CYCLE the phase instead of parking on a force-complete HIR.
            # Reset the streak so the run keeps working (and keep_working never carries idle>=MAX).
            counters = counters.replace(idle=0)
        elif idle >= IDLE_MAX:
            blk = (_stalled_blocker(inp.readiness),)
            done = counters.replace(idle=0)        # an answered escalation restarts the streak
            if _c7_terminates(pol):
                return Verdict("terminate_partial", blockers=blk, finalize=TERMINATE_PARTIAL,
                               counters=done, effects=frozenset(), degraded=degraded,
                               policy=pol, readiness=inp.readiness)
            return Verdict("escalate", blockers=blk, hir=idle_hir(idle + 1),
                           counters=done.replace(force_pending=True),
                           effects=frozenset({"steer"}), degraded=degraded, policy=pol,
                           readiness=inp.readiness)
    return Verdict("keep_working", directive=directive, counters=counters, effects=effects,
                   readiness=inp.readiness, degraded=degraded, policy=pol)


def _collected(inp: CompletionInputs, blockers: tuple, c: Counters, attempts: int,
               degraded: tuple) -> Verdict:
    """Collected quality-gate blockers: the condensed progress-aware refund, then the ladder."""
    pol = inp.policy
    last = c.last_blocker_count
    if pol.condensed:   # progress-aware refund: one-at-a-time fixing is not stalling
        if last is not None and len(blockers) < last:
            attempts = 1
        last = len(blockers)
    effects = {"steer"}
    if any(b.kind == "adjudication_pending" for b in blockers):
        effects.add("log_adjudication")
    return _ladder(blockers, counters=c.replace(attempts=attempts, last_blocker_count=last),
                   policy=pol, effects=frozenset(effects), degraded=degraded,
                   readiness=inp.readiness)


def _decide(inp: CompletionInputs) -> Verdict:
    pol, c = inp.policy, inp.counters
    final_r = inp.final_readiness or inp.readiness
    degraded = tuple(inp.degraded)
    if pol.thorough:
        # D0 — a thorough complete() credits a pass (Counters.from_doc already took the max of
        # the sub-dict and a pre-C3a doc's analysis_passes, Fix 6a). C2 ('pass_requires_work'):
        # only when progress was recorded since the last credited pass (an unknown mark, 0,
        # credits — the check must never be what stalls a run); flag off, every call credits one.
        credited = True
        if FIX_FLAGS.get("pass_requires_work") and inp.work_mark:
            credited = inp.work_mark != c.pass_mark
        passes = c.passes + (1 if credited else 0)
        held = c.replace(passes=passes)
        if credited and FIX_FLAGS.get("pass_requires_work") and inp.work_mark:
            held = held.replace(pass_mark=inp.work_mark)
        collects = bool(FIX_FLAGS.get("thorough_collects"))
        if passes < pol.min_passes:
            advisory: tuple = ()
            if collects:   # C1: below the floor the quality gates are shown, never gating
                col = collect(inp)
                degraded = degraded + tuple(getattr(col, "degraded", ()) or ())
                advisory = tuple(b for b in col if isinstance(b, Blocker))
            d = dataclasses.replace(_directive(inp, (passes, pol.min_passes)),
                                    pass_credited=credited, advisory=advisory)
            return _keep_working(inp, d, held, frozenset(), degraded)
        if collects:
            # C1 ('thorough_collects'): at/after the floor the quality gates block finalize,
            # count attempts and climb the SAME ladder (escalate attended / terminate_partial
            # benchmark) — relaxing invariant (iii) for post-floor thorough only, so the ladder
            # (not a silent finalize, and not an endless block) ends the run.
            col = collect(inp)
            degraded = degraded + tuple(getattr(col, "degraded", ()) or ())
            blockers = tuple(b for b in col if isinstance(b, Blocker))
            if blockers:
                return _collected(inp, blockers, held, held.attempts + 1, degraded)
            held = held.replace(attempts=0, last_blocker_count=None)
        if final_r.finalize_eligible:
            return _finish(inp, held=held,
                           done=held.replace(attempts=0, passes=0, last_blocker_count=None),
                           effects=frozenset(), degraded=degraded)
        return _keep_working(inp, _directive(inp), held, frozenset(), degraded)
    # D1 — the standard path counts the attempt.
    attempts = c.attempts + 1
    blockers = collect(inp)
    degraded = degraded + tuple(getattr(blockers, "degraded", ()) or ())
    blockers = tuple(b for b in blockers if isinstance(b, Blocker))
    if blockers:
        return _collected(inp, blockers, c, attempts, degraded)
    clean = c.replace(attempts=attempts, last_blocker_count=None)
    if final_r.finalize_eligible:
        return _finish(inp, held=clean, done=clean.replace(attempts=0, passes=0),
                       effects=frozenset({"digest"}), degraded=degraded)
    return _keep_working(inp, _directive(inp), clean.replace(attempts=0),
                         frozenset({"digest", "steer"}), degraded)


def decide(inp: CompletionInputs) -> Verdict:
    """The completion decision over the post-settle inputs. Pure and TOTAL: an internal error
    (including a verdict that would violate an invariant) yields keep_working with
    degraded=('decide',) and no writes — never blocked, never finalize (I3)."""
    try:
        return _decide(inp)
    except Exception:
        return _fallback(inp)


def _fallback(inp) -> Verdict:
    try:
        r = inp.readiness if isinstance(inp.readiness, Readiness) else None
    except Exception:
        r = None
    if r is None:
        from core.session import phases as _ph
        r = Readiness(phase=_ph.EXPLOIT, enforce_deep=True)
    pol = getattr(inp, "policy", None)
    return Verdict("keep_working", directive=Directive(phase=r.phase, readiness=r),
                   readiness=r, degraded=("decide",),
                   policy=pol if isinstance(pol, Policy) else None)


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

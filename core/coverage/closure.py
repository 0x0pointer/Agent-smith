"""Cell-closure policy: the ONE decision on whether a proposed cell update is accepted.

Single and bulk updates are thin loops over ``decide`` and ``apply``; a new honesty gate is one
entry in ``_GATES``. ``Proposal.origin`` says who proposes it: only the system (the structural and
cross-cutting autoclose) may give an app-wide ``na_basis``, an agent's is ignored.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable, Literal

from core.coverage import evidence
from core.coverage import validation as v

STATUSES = frozenset({"pending", "in_progress", "tested_clean", "vulnerable", "not_applicable", "skipped"})

Origin = Literal["agent", "system"]
Kind = Literal["applied", "rejected", "not_found", "invalid_status", "persistence_fault"]


@dataclass(frozen=True)
class Proposal:
    status: str
    notes: str = ""
    tested_by: str = ""
    artifact_id: str = ""
    finding_id: str = ""
    reason: str = ""
    na_basis: str = ""
    origin: Origin = "agent"

    def __post_init__(self):
        for name in ("notes", "tested_by", "artifact_id", "finding_id", "reason", "na_basis"):
            if getattr(self, name) is None:         # an explicit JSON null from the agent
                object.__setattr__(self, name, "")
        # Padding must not turn one artifact into another: the gates compare and parse the id.
        object.__setattr__(self, "artifact_id", str(self.artifact_id).strip())
        if self.origin != "system" and self.na_basis:
            object.__setattr__(self, "na_basis", "")

    @classmethod
    def from_update(cls, upd: dict, origin: Origin) -> Proposal:
        fields = ("status", "notes", "tested_by", "artifact_id", "finding_id", "reason", "na_basis")
        return cls(**{f: upd.get(f) or "" for f in fields}, origin=origin)


@dataclass(frozen=True)
class Outcome:
    """What became of a proposal. ``status`` is the status written, which differs from the
    proposed one when an unproven N/A was reclassified; ``detail`` is the rejection or fault."""
    kind: Kind
    status: str = ""
    detail: str = ""
    warnings: tuple[str, ...] = ()

    @property
    def applied(self) -> bool:
        return self.kind == "applied"

    @property
    def message(self) -> str:
        return self.detail or "; ".join(self.warnings)


# Every gate, in the order its message wins: (proposal, cell, matrix) -> rejection text or "".
# ``matrix`` holds the closures applied earlier in the same batch, so reuse and fan-out count them.
_GATES: tuple[Callable[[Proposal, dict, list[dict]], str], ...] = (
    lambda p, cell, matrix: v._validate_artifact(p.artifact_id, p.status),
    lambda p, cell, matrix: v._validate_auth_response(p.artifact_id, p.status, cell),
    lambda p, cell, matrix: v._validate_method_response(p.artifact_id, p.status, cell),
    lambda p, cell, matrix: v._validate_llm_toolchain(p.artifact_id, p.status, cell),
    lambda p, cell, matrix: v._validate_llm_attempt_budget(p.artifact_id, p.status, cell),
    lambda p, cell, matrix: v._validate_finding_link(p.status, p.finding_id),
    lambda p, cell, matrix: v._validate_artifact_reuse(p.artifact_id, p.status, cell, matrix),
    lambda p, cell, matrix: v._validate_crosscutting_closure(
        p.status, cell, p.notes, p.reason, p.artifact_id, p.na_basis),
    lambda p, cell, matrix: v._validate_skip_reason(p.status, cell, p.notes, p.reason),
    lambda p, cell, matrix: v._validate_na_substance(
        p.status, cell, p.notes, p.artifact_id, p.na_basis, matrix),
)


def decide(proposal: Proposal, cell: dict, matrix: list[dict]) -> tuple[Proposal, Outcome]:
    """Judge a proposal without changing anything. Returns the proposal to write (reclassified
    when needed) and its outcome."""
    if proposal.status not in STATUSES:
        return proposal, Outcome("invalid_status")
    if proposal.status == "not_applicable" and proposal.artifact_id and not evidence.exists(proposal.artifact_id):
        proposal = replace(proposal, artifact_id="")        # an id that names nothing is no evidence
    for gate in _GATES:
        rejection = gate(proposal, cell, matrix)
        if rejection:
            return proposal, Outcome("rejected", cell.get("status", ""), rejection)
    cell_id, inj = cell.get("id", "?"), cell.get("injection_type", "")
    warnings = []
    downgrade = v.reclassify_unverified_na(proposal.status, inj, proposal.artifact_id, proposal.na_basis)
    if downgrade:
        proposal = replace(proposal, status=downgrade[0], reason=downgrade[1])
    integrity = v._integrity_warning_for_status(cell_id, cell["status"], proposal.status, inj, proposal.notes)
    if integrity:
        warnings.append(integrity)
    if downgrade:
        warnings.append(v.unverified_na_warning(cell_id, inj))
    if v.llm_needs_reproduction(proposal.artifact_id, proposal.status, cell):
        warnings.append(v.reproduction_warning(cell))
    return proposal, Outcome("applied", proposal.status, warnings=tuple(warnings))


def apply(proposal: Proposal, cell: dict, matrix: list[dict]) -> Outcome:
    """Decide, and write an accepted proposal onto the cell. The caller persists the matrix."""
    proposal, outcome = decide(proposal, cell, matrix)
    if outcome.applied:
        write(proposal, cell)
    return outcome


def _set(cell: dict, key: str, value) -> None:
    """Set an optional field, or drop a stale one a reused cell still carries."""
    if value:
        cell[key] = value
    else:
        cell.pop(key, None)


def write(p: Proposal, cell: dict) -> None:
    cell["status"] = p.status
    cell["notes"] = p.notes
    cell["tested_by"] = p.tested_by or evidence.tool_of(p.artifact_id)
    cell["artifact_id"] = p.artifact_id
    cell["tested_at"] = datetime.now(timezone.utc).isoformat()
    if p.finding_id:                    # a closure without a link keeps the earlier one
        cell["finding_id"] = p.finding_id
    # The app-wide fact that evidences an N/A, and the reason a skipped cell is an explicit gap.
    _set(cell, "na_basis", p.status == "not_applicable" and p.na_basis)
    _set(cell, "skip_reason", p.status == "skipped" and (p.reason.strip() or v.skip_reason_from_notes(p.notes)))
    # A vulnerable LLM cell proven by one attempt: flagged, not presented as confirmed (#248).
    _set(cell, "needs_reproduction", v.llm_needs_reproduction(p.artifact_id, p.status, cell))

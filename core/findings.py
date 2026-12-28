"""
Findings store
==============
Thread-safe read/write of findings.json.

Schema
------
{
  "meta":     { "created": "<ISO>", "target": "" },
  "findings": [ { id, timestamp, title, severity, target,
                   description, evidence, tool_used, cve,
                   status?, reproduction?, gh_issue?, remediation? } ],
  "diagrams": [ { id, timestamp, title, mermaid } ],
  "archived": [ ... same shape as findings, moved here on delete ... ]
}

Optional fields set via update_finding():
  severity:         "critical" | "high" | "medium" | "low" | "info"
  title:            updated title string
  description:      updated description string
  evidence:         updated evidence string
  status:           "confirmed" | "false_positive" | "draft"
  adjudication:     { reproducible, original_severity, revised_severity, rationale }
                    — audit trail from the final senior-review pass (see adjunction/)
  reproduction:     { type, command, expected, verified }
  gh_issue:         "<markdown block>"
  remediation:      { summary, fix_type, diff, before, after, file, line,
                      language, effort, breaking_change, references, verification }
  escalation_leads: [ { lead, status (pending|done|dismissed), result? } ]

Used exclusively by mcp_server.py; not a Tool registry entry.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from core import db as _db
from core import paths as _paths
from core import run_context as _run_context
from core import store as _store

FINDINGS_FILE = _paths.FINDINGS_FILE

_lock = asyncio.Lock()


class FindingsPersistError(RuntimeError):
    """A finding write was not durable. Raised instead of silently returning so a
    broken run-store binding can never drop a finding while reporting success
    (observed: a confirmed critical filed but never saved). See the
    coverage-write-persistence post-mortem."""


# ---------------------------------------------------------------------------
# Internal I/O
# ---------------------------------------------------------------------------

def _load() -> dict:
    return _load_for_run(None)


def _empty_store() -> dict:
    return {
        "meta":     {"created": datetime.now(timezone.utc).isoformat(), "target": ""},
        "findings": [],
        "diagrams": [],
        "chains":   [],
    }


def _load_findings_file() -> dict | None:
    if not FINDINGS_FILE.exists():
        return None
    try:
        return json.loads(FINDINGS_FILE.read_text())
    except Exception:
        return None


def _load_cached_findings(run_id: str | None, repo) -> dict | None:
    try:
        if run_id:
            return repo.load_snapshot(run_id, "findings") if repo is not None else None
        return _db.load_snapshot("findings")
    except Exception:
        return None


def _load_for_run(run_id: str | None) -> dict:
    file_data = _load_findings_file() if run_id is None else None
    if isinstance(file_data, dict):
        if (file_data.get("meta") or {}).get("run_id") in (None, _run_context.run_id()):
            return file_data
    repo = _db.get_repository()
    cached = _load_cached_findings(run_id, repo)
    if isinstance(cached, dict):
        return cached
    if run_id is None and isinstance(file_data, dict) and repo is None:
        return file_data
    return _empty_store()


def _save(data: dict) -> None:
    _save_for_run(data, None)


def _save_for_run(data: dict, run_id: str | None) -> None:
    data.setdefault("meta", {})
    data["meta"]["run_id"] = run_id or _run_context.run_id()
    if run_id is None:
        _store.save(FINDINGS_FILE, data)
        # Durability check: confirm the file write landed. A silent drop here
        # loses a finding while the agent is told it filed successfully — never
        # report success on a lost write. Conservative: only raise when the
        # read-back SUCCEEDS and positively shows fewer findings than written.
        want = len(data.get("findings", []))
        fresh = _load_findings_file()
        if isinstance(fresh, dict) and len(fresh.get("findings", [])) < want:
            raise FindingsPersistError(
                f"findings write did not persist (wrote {want}, store has "
                f"{len(fresh.get('findings', []))}) — the run-store binding is broken; "
                f"the finding was NOT saved. Raise it to the operator."
            )
    try:
        if run_id:
            repo = _db.get_repository()
            if repo is not None:
                repo.save_snapshot(run_id, "findings", data)
        else:
            _db.persist_snapshot("findings", data)
    except Exception:
        pass
    # AS-REPUD: write a detached HMAC signature so post-hoc edits to the signed
    # deliverable are detectable (verify via core.integrity.verify_file). Best-effort.
    if run_id is None:
        try:
            from core import integrity
            integrity.sign_file(FINDINGS_FILE)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# escalation_leads normalization
# ---------------------------------------------------------------------------
# The canonical escalation_leads shape is a list of {lead, status, result?} dicts
# (see the module docstring). Models — especially smaller local ones — routinely write
# a single free-text STRING instead ("Dead end: sqlmap found no injectable param",
# "Terminal: chained to admin takeover. No further escalation possible."). Every
# consumer (phase gates, graph chains, completion gates, QA depth checks) iterates
# expecting dicts and silently drops a string, so an honestly-documented dead-end never
# registers — and a depth gate that keys on a resolved lead can then wedge forever.
# Coerce at the write boundary so what lands on disk is always canonical.

# Classifying a free-text lead is INVERTED-DEFAULT by design. A keyword whitelist of every way
# to say "dead-end" / "driven home" can never be exhaustive, and when a phrasing isn't listed the
# lead falls to `pending` and a depth gate that keys on resolution WEDGES (the stall trap this
# fixes). But in practice a free-text string written on a finding is an OUTCOME statement — the
# structured {status:"pending"} dict is how an OPEN lead is tracked — so the robust rule is:
#   a bare string is RESOLVED unless it explicitly reads as still-to-do.
# That makes the done/dismissed lists non-load-bearing for the discharge decision (they only pick
# the resolved LABEL for reports/QA); only the small, enumerable OPEN list decides whether a lead
# still blocks. The gate's job is to stop SILENT drift past a foothold, not to police the honesty
# of a documented outcome — adjudication/QA do that. An explicit open marker ("will try X next")
# correctly keeps the lead pending so the model actually follows through.
# Kept PRECISE on purpose: an open marker is the only thing that keeps a lead blocking, so a
# false match here re-creates the wedge. Each phrase is an unambiguous "still-to-do"; short/common
# substrings ("to test", "next:") are deliberately excluded because they also occur in resolved
# prose ("nothing left to test"). A genuinely-open lead worded vaguely instead falls to the
# resolved default — the recoverable error, since the completion gate still blocks on explicit
# status:"pending" dict leads.
_LEAD_OPEN_MARKERS = (
    "todo", "to-do", "will try", "will attempt", "will test", "will check", "will need to",
    "should try", "should attempt", "should test", "need to try", "need to test",
    "needs testing", "needs test", "needs further", "not yet", "not attempted", "not tested",
    "untested", "to be tested", "to be attempted", "to be explored", "left to test",
    "haven't tried", "have not tried", "haven't tested", "have not tested", "not followed up",
    "plan to", "planning to", "follow up", "follow-up", "followup", "in progress",
    "still testing", "still trying", "still investigating", "yet to be", "revisit",
    "come back to", "worth trying", "worth testing", "could try", "may try", "might try",
    "investigate further", "explore further", "pending",
)
_LEAD_DISMISSED_MARKERS = (
    "dead end", "dead-end", "deadend", "dead lead", "not exploitable", "non-exploitable",
    "unexploitable", "not injectable", "no injectable", "not vulnerable", "cannot ", "can't ",
    "could not", "couldn't", "unable", "no further", "not possible", "no path", "no viable",
    "false positive", "no escalation", "not escalat", "ruled out", "blocked", "not reachable",
    "no superuser", "not superuser", "insufficient privilege", "insufficient permission",
    "no impact", "limited to", "only discloses", "disclosure only", "info disclosure only",
    "read-only", "not feasible", "no way to", "rejected", "sanitiz", "parameteri",
    "waf block", "filtered", "no rce", "no code exec", "no shell", "benign",
)


def infer_lead_status(text: str) -> str:
    """Best-effort status for a free-text escalation lead. INVERTED DEFAULT: a non-empty lead is
    treated as RESOLVED (``dismissed`` for a documented dead-end, else ``done``) unless it reads
    as still-to-do (``pending``). An explicit open marker ("will try X next", "untested") wins
    so the model follows through; otherwise a dead-end LABEL comes from dead-end language and
    everything else is ``done``. The resolved default is deliberate — it keeps an un-anticipated
    phrasing from wedging a depth gate (see the marker-list rationale above)."""
    t = (text or "").strip().lower()
    if not t:
        return "pending"          # nothing asserted is not a resolution
    if any(m in t for m in _LEAD_OPEN_MARKERS):
        return "pending"
    if any(m in t for m in _LEAD_DISMISSED_MARKERS):
        return "dismissed"
    return "done"


def normalize_escalation_leads(value) -> list[dict]:
    """Coerce any ``escalation_leads`` value into the canonical ``[{lead, status, ...}]``
    list. A bare string (or a string element inside a list) becomes ``{lead, status}``
    with the status inferred from the prose; an existing dict is kept verbatim; anything
    else is dropped. Fail-soft — never raises into a finding write."""
    try:
        if not value:
            return []
        items = value if isinstance(value, list) else [value]
        out: list[dict] = []
        for it in items:
            if isinstance(it, dict):
                out.append(it)
            elif isinstance(it, str) and it.strip():
                out.append({"lead": it.strip(), "status": infer_lead_status(it)})
        return out
    except Exception:
        return value if isinstance(value, list) else []


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def add_finding(
    title:       str,
    severity:    str,
    target:      str,
    description: str,
    evidence:    str,
    tool_used:   str = "",
    cve:         str = "",
    reproduction: dict | None = None,
    escalation_leads: list[dict] | None = None,
    business_impact: str = "",
    trace: list[dict] | None = None,
    evidence_artifact_id: str = "",
    capabilities: dict | None = None,
) -> dict:
    """Append a vulnerability finding. Returns the stored entry.

    ``trace`` is the optional source-code data flow (entrypoint→propagation→sink
    with file:line:scope) for white-box findings. Its shape and — when a codebase
    is pinned — its file:line resolution are validated at the report_tools
    boundary before this is called, so anything stored here is already sound.
    """
    entry = {
        "id":          str(uuid.uuid4()),
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "title":       title,
        "severity":    severity,
        "target":      target,
        "description": description,
        "evidence":    evidence,
        "tool_used":   tool_used,
        "cve":         cve,
    }
    if business_impact:
        entry["business_impact"] = business_impact
    if reproduction:
        entry["reproduction"] = reproduction
    if escalation_leads:
        entry["escalation_leads"] = normalize_escalation_leads(escalation_leads)
    if trace:
        entry["trace"] = trace
    if capabilities:
        # Compositional-chaining primitives this finding PROVIDES / is blocked REQUIRING.
        # Validated (drop-unknown) at the report_tools boundary; stored flat so
        # core.graph.build reads f["provides"]/f["requires"] directly.
        if capabilities.get("provides"):
            entry["provides"] = list(capabilities["provides"])
        if capabilities.get("requires"):
            entry["requires"] = list(capabilities["requires"])
    if evidence_artifact_id:
        # The proof artifact from the tool call that produced this finding.
        # Adjudication reuses it so the model never re-runs the attack just to
        # regenerate an artifact_id it forgot across context compaction.
        entry["evidence_artifact_id"] = evidence_artifact_id
    async with _lock:
        data = _load()
        data["findings"].append(entry)
        _save(data)
    # PR-C: advisory per-instance surface ledger (NON-BLOCKING, fail-soft). A finding
    # carrying a CVE makes that CVE a DISCOVERED instance for analyze-cve + metasploit,
    # so the surfacer flags a 2nd/3rd CVE the one-shot gate would miss. Never raises
    # into finding storage.
    if cve:
        try:
            from core.session import surface_ledger as _ledger
            for _sk in ("analyze-cve", "metasploit"):
                _ledger.record_discovered(_sk, cve, "cve")
        except Exception:
            pass
    return entry


_UPDATABLE_FIELDS = {
    "severity", "title", "description", "evidence", "status",
    "gh_issue", "remediation", "reproduction", "escalation_leads", "business_impact",
    "poc_files", "adjudication", "trace", "evidence_artifact_id",
    "provides", "requires",  # compositional-chaining primitives (back-fillable at the dead-end)
}


async def update_finding(finding_id: str, run_id: str | None = None, **fields) -> bool:
    """Update fields on an existing finding by id.

    Accepted fields: severity, title, description, evidence, status,
    gh_issue, remediation, reproduction, escalation_leads.
    Returns True if the finding was found and updated, False otherwise.
    """
    updates = {k: v for k, v in fields.items() if k in _UPDATABLE_FIELDS and v is not None}
    if "escalation_leads" in updates:
        updates["escalation_leads"] = normalize_escalation_leads(updates["escalation_leads"])
    if not updates:
        return False
    async with _lock:
        data = _load_for_run(run_id)
        for entry in data["findings"]:
            if entry.get("id") == finding_id:
                entry.update(updates)
                # A stored adjudication verdict drives the dashboard's
                # "Verification" label (verification_status) — derive it from the
                # MERGED entry so a trace[] supplied either in this update or
                # earlier is seen. Keeps the overview in step with triage instead
                # of leaving every finding stuck at 'unverified'.
                if "adjudication" in updates:
                    from core.adjunction import verification_from_adjudication
                    vs = verification_from_adjudication(entry, entry.get("adjudication"))
                    if vs:
                        entry["verification_status"] = vs
                _save_for_run(data, run_id)
                return True
    return False


async def link_poc(finding_id: str, filepath: str) -> bool:
    """Append a PoC file path to finding.poc_files[]. Creates the list if absent.

    Returns True if the finding was found and updated, False otherwise.
    """
    async with _lock:
        data = _load()
        for entry in data["findings"]:
            if entry.get("id") == finding_id:
                if "poc_files" not in entry:
                    entry["poc_files"] = []
                if filepath not in entry["poc_files"]:
                    entry["poc_files"].append(filepath)
                _save(data)
                return True
    return False


async def delete_finding(finding_id: str, run_id: str | None = None) -> bool:
    """Move a finding from findings[] to archived[].

    Returns True if the finding was found and archived, False otherwise.
    """
    async with _lock:
        data = _load_for_run(run_id)
        if "archived" not in data:
            data["archived"] = []
        for i, entry in enumerate(data["findings"]):
            if entry.get("id") == finding_id:
                entry["archived_at"] = datetime.now(timezone.utc).isoformat()
                data["archived"].append(entry)
                data["findings"].pop(i)
                _save_for_run(data, run_id)
                return True
    return False


async def add_diagram(title: str, mermaid: str) -> dict:
    """Append a Mermaid diagram. Returns the stored entry."""
    entry = {
        "id":        str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "title":     title,
        "mermaid":   mermaid,
    }
    async with _lock:
        data = _load()
        data["diagrams"].append(entry)
        _save(data)
    return entry


async def add_chain(
    name: str,
    steps: list[dict],
    terminal_impact: str = "",
    combined_severity: str = "",
    mermaid: str = "",
) -> dict:
    """Append a proven exploit chain. Returns the stored entry.

    steps: [{from_finding_id, to_finding_id, transition_artifact_id, mitre_technique}]
    — each transition is artifact-backed (validated at the report_tools boundary),
    so a stored chain only ever contains proven hand-offs.
    """
    entry = {
        "id":                str(uuid.uuid4()),
        "timestamp":         datetime.now(timezone.utc).isoformat(),
        "name":              name,
        "steps":             steps,
        "terminal_impact":   terminal_impact,
        "combined_severity": combined_severity,
        "mermaid":           mermaid,
    }

    def _path_sig(st):
        # The composition itself — the ordered (from → to) finding-id hand-offs — ignoring the
        # name / artifact-id / technique, so two chains over the SAME finding path are one chain.
        return tuple((s.get("from_finding_id"), s.get("to_finding_id"))
                     for s in (st or []) if isinstance(s, dict))

    async with _lock:
        data = _load()
        chains = data.setdefault("chains", [])
        sig = _path_sig(steps)
        if sig:
            for existing in chains:
                if _path_sig(existing.get("steps")) == sig:
                    # Identical finding path already on record — don't duplicate. Return the
                    # existing entry so the caller can report it without appending a twin.
                    return {**existing, "duplicate": True}
        chains.append(entry)
        _save(data)
    return entry

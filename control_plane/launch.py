"""What a run is launched with: its recorded start options and the prompts its agent receives.

The options live in the run's own working directory, so a later resume, triage pass or Source poll
reads back exactly what the operator asked for.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from core.engagement import AUTHORIZED_ENGAGEMENT_PREAMBLE

START_OPTIONS_FILENAME = "control_plane_start.json"
NOTES_FILENAME = "operator_notes.md"
CODEBASE_FILENAME = "whitebox.json"
_LIMIT_KEYS = ("max_time_minutes", "max_cost_usd")


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


@dataclass
class LaunchSpec:
    target: str
    depth: str
    scope: list[str]
    out_of_scope: list[str] = field(default_factory=list)
    client: str = ""
    model: str = ""
    source: str = ""
    scan_mode: str = "pentest"
    extras: dict = field(default_factory=dict)      # limits, notes, codebase

    def record(self, workdir: Path) -> str:
        """Write the launch files into the run's directory; returns the first agent's prompt."""
        options = {"target": self.target, "depth": self.depth,
                   "scope": self.scope, "out_of_scope": self.out_of_scope}
        if self.scan_mode and self.scan_mode != "pentest":
            # Autonomous (benchmark) mode: the worker's session(start) reads this and
            # runs fully hands-off (HIR auto-resolved). Omitted for the default pentest
            # mode so a normal run's options file is unchanged.
            options["scan_mode"] = self.scan_mode
        if self.source:
            # session(action="start") binds this Source to the engagement.
            options["source"] = self.source
        options.update({k: self.extras[k] for k in _LIMIT_KEYS if self.extras.get(k) is not None})
        (workdir / START_OPTIONS_FILENAME).write_text(json.dumps(options, sort_keys=True), encoding="utf-8")
        notes, codebase = str(self.extras.get("notes") or ""), str(self.extras.get("codebase") or "")
        if notes:
            (workdir / NOTES_FILENAME).write_text(notes + "\n", encoding="utf-8")
        if codebase:
            # The folder path goes in a file, not in the agent's command line: the operator
            # chose it, and on Windows the client is a ``.cmd`` shim whose arguments pass
            # through ``cmd.exe``.
            (workdir / CODEBASE_FILENAME).write_text(json.dumps({"path": codebase}), encoding="utf-8")
        return _start_prompt(workdir, bool(notes), bool(codebase))


def recorded(row: dict, workdir: Path) -> LaunchSpec:
    """The spec a stored run was launched with; the runs row fills in what its files lack."""
    opts = _read_json(workdir / START_OPTIONS_FILENAME)
    try:
        stored = json.loads(row.get("payload_json") or "{}")
    except (TypeError, ValueError):
        stored = {}
    target = str(opts.get("target") or row.get("target") or "")
    return LaunchSpec(
        target=target, depth=str(opts.get("depth") or row.get("depth") or "standard"),
        scope=list(opts.get("scope") or [target]), out_of_scope=list(opts.get("out_of_scope") or []),
        client=str(stored.get("client") or ""), model=str(stored.get("model") or ""))


def source_of(workdir: str | os.PathLike[str] | None) -> str:
    """The name of the Source a run was started with ('' without one)."""
    return str(_read_json(Path(workdir) / START_OPTIONS_FILENAME).get("source") or "").strip() if workdir else ""


def codebase_of(workdir: str | os.PathLike[str] | None) -> str:
    """The source-code folder a run was started with ('' for a black-box scan)."""
    return str(_read_json(Path(workdir) / CODEBASE_FILENAME).get("path") or "") if workdir else ""


# ── prompts ──────────────────────────────────────────────────────────────────────

def _start_prompt(workdir: Path, notes: bool, codebase: bool) -> str:
    # The preamble establishes the authorized-engagement context so a capable model
    # (local or cloud) does not refuse the target as "an external system". Without
    # it, a fresh control-plane worker refuses before any tool runs (the live bug:
    # a local model answered an external target with "I can't verify authorization").
    prompt = (
        AUTHORIZED_ENGAGEMENT_PREAMBLE +
        "Start a new agent-smith pentest run from the dashboard control plane. "
        f"Read the JSON start options from {workdir / START_OPTIONS_FILENAME} and call "
        "session(action='start', options=<that JSON object>). "
        "Then call session(action='status') and continue autonomously with the next recommended "
        "tool call until the scan is complete or genuinely blocked. "
        "Self-steering is required: BEFORE each non-trivial tool call (a scan, an exploit/injection "
        "probe, a skill switch — not a plain status/recovery read), FIRST call "
        "report(action='decision', data={goal, hypothesis, chosen_tool, expected_signals, "
        "confidence, stop_condition, ...}) stating WHY you are about to act. It is non-blocking and "
        "links the tool calls that follow to your reasoning (decision -> action -> result). Supply "
        "only the fields you actually reasoned about — never invent them."
    )
    if notes:
        prompt += (
            f" The operator left notes for this scan in {workdir / NOTES_FILENAME}. Read that file before you "
            "plan: it is context from the operator (for example test-account details or what to "
            "focus on). It does not widen the scope given in the start options."
        )
    if codebase:
        prompt += (
            " This is a white-box scan: the operator supplied the application's source code. "
            f"The folder is the 'path' value in the JSON file {workdir / CODEBASE_FILENAME}. Right after "
            "session start, call session(action='set_codebase', options={'path': <that path>}), "
            "review the code with the /codebase skill, and use what you learn there to guide "
            "and confirm the testing of the live target."
        )
    return prompt


def resume_prompt() -> str:
    return (
        AUTHORIZED_ENGAGEMENT_PREAMBLE +
        "Resume the agent-smith pentest run you are attached to. Call "
        "session(action='recovery') to recover your position, apply any pending operator "
        "instructions it reports FIRST, then continue with the next recommended tool call "
        "until the scan is complete or genuinely blocked. "
        "Before each non-trivial tool call, first record your reasoning with "
        "report(action='decision', data={goal, hypothesis, chosen_tool, expected_signals, ...}) "
        "— non-blocking, links the following calls to the 'why'."
    )


# What may still steer an agent on an ended scan.
_TRIAGE_TRIGGERS = ("TRIAGE_ADJUDICATION", "HUMAN_STEER")


def triage_prompt(run_id: str) -> str:
    from core.steering import steering_queue

    # Automatic orders to keep testing died with the scan; the envelope must not deliver them.
    steering_queue.retire_automatic(_TRIAGE_TRIGGERS, "the scan has ended", run_id=run_id)
    directives = "\n".join(f"- {d.message}" for d in steering_queue.get_active(run_id=run_id)
                           if d.trigger == "TRIAGE_ADJUDICATION" or d.status == "pending")
    return (
        AUTHORIZED_ENGAGEMENT_PREAMBLE +
        "This agent-smith run has ENDED. The operator asked for a triage pass over its findings. "
        "Call session(action='recovery') for the list, record a verdict for every finding, then "
        "stop. Do not resume testing and do not call session(action='start')."
        + (f"\n\nPending operator instructions:\n{directives}" if directives else ""))

# Architecture

How the pieces fit together, the full component diagram, the repository layout, and the
artifacts a scan produces. For the MCP tool reference see [tools.md](tools.md).

---

## How it works

```
You (browser)  http://127.0.0.1:7777/#k=<operator_token>
  └── smith start
        ├── Postgres                — scans, per-scan snapshots, tokens, work queue
        └── Platform (dashboard + orchestrator)
              ├── per scan: one agent (Claude Code / Codex / OpenCode — your choice of model)
              │     └── its own tool server (MCP)   — own workdir, containers, Docker network
              │           ├── Lightweight scanners — docker run --rm (nmap, nuclei, httpx, …)
              │           ├── Kali container       — nikto, sqlmap, ffuf, …
              │           └── Metasploit container — exploit validation
              ├── supervisor   — restarts an agent that died or got stuck
              ├── QA daemon    — depth enforcement, pauses that need you
              └── work queue   — knowledge-vault updates → one queued item at a time

You (terminal, optional)  claude → /pentester scan target.com
  └── shared tool server on 127.0.0.1:7778  → same tools, one scan at a time
```

`smith start` brings up the database and the platform. Starting a scan in the platform's wizard
creates a run: the orchestrator (`control_plane/orchestrator.py`) allocates `runs/<run-id>/`, writes
that run's private MCP configuration, and spawns the chosen client with a start prompt. The client's
tool server carries `SMITH_RUN_ID` and `SMITH_WORKDIR`, so session state, findings, coverage, logs,
containers (`smith-<tool>-<run-id>`) and the Docker network (`smith-run-<run-id>`) belong to that run
alone, and its state is mirrored into the database for the platform pages.

The LLM decides what to run. Each tool's output is aggregated and returned to the model, which interprets the result and chooses the next action — pivoting deeper, skipping dead ends, or finalizing findings. Hard cost / time / call-count limits are enforced server-side. When any limit fires, the tool returns a stop signal and the agent writes the final report.

Two kinds of tool server exist. The installers register a **shared** server over **SSE on `127.0.0.1:7778`** (see `installers/install.sh`, `installers/start-mcp-server.sh`), which serves a scan you drive from a terminal. Each scan started from the platform gets a **private** one: stdio for Claude Code and Codex, SSE on a free port for OpenCode. `poetry run python -m mcp_server` is the stdio path for a custom MCP client.

---

## Component diagram

```mermaid
flowchart TD
    User["You<br/>browser · New scan wizard"]
    Platform["Platform — smith start<br/>dashboard + orchestrator · localhost:7777<br/>supervisor · QA daemon · work queue"]
    DB[("Postgres<br/>127.0.0.1:55432<br/>runs · snapshots · tokens · work queue")]
    Agent["Agent, one per scan<br/>Claude Code · Codex · OpenCode"]
    MCP["mcp_server/, one per scan<br/>7 consolidated tools<br/>scan · kali · http · transform · redteam · report · session"]
    Docker["Docker containers<br/>ephemeral --rm · 2 GB RAM · 1.5 CPU<br/>nmap · nuclei · httpx · ffuf · semgrep · trufflehog"]
    Kali["Kali Linux container<br/>persistent · port 5001<br/>nikto · sqlmap · hydra · testssl · garak"]
    Msf["Metasploit container<br/>persistent · port 5002"]
    Core["core/<br/>session · logger · findings · cost · coverage · api_server"]
    Target["Target<br/>URL · IP range · codebase"]

    User -->|operator token| Platform
    Platform --- DB
    Platform -->|spawns · resumes · stops| Agent
    Agent -->|MCP · private server per scan| MCP
    MCP --> Docker
    MCP --> Kali
    MCP --> Msf
    MCP --> Core
    Core -->|run state| DB
    Docker -->|raw output| Target
    Kali  -->|raw output| Target
    Msf   -->|raw output| Target
    Docker -->|aggregated| Agent
    Kali   -->|aggregated| Agent
    Msf    -->|aggregated| Agent
```

---

## Project layout

```
mcp_server/              MCP tool layer — 7 consolidated tools (LLM-callable)
  __main__.py            entry point  →  python -m mcp_server
  _app.py                FastMCP singleton + shared helpers (_run, _clip)
  scan_tools/            scan()    — nmap · naabu · httpx · nuclei · ffuf · spider
                                     subfinder · semgrep · trufflehog · garak
                                     metasploit · mobsf · mobsfscan
                                     (package; per-tool handlers in handlers_net · handlers_ai ·
                                      handlers_code · handlers_mobile · handlers_exploit)
  kali_tools.py          kali()    — freeform commands in the Kali container
  transform_tools.py     transform() — pure-Python payload crafting (engine in transforms/)
  redteam_tools.py       redteam() — manual-layer AI red-team engine (engine in redteam/)
  http_tools.py          http()    — raw HTTP requests + PoC saving
  report_tools/          report()  — findings · diagrams · notes · dashboard · coverage (package)
  session_tools/         session() — scan lifecycle · Kali infra · codebase target (package)
  scan_engine/           Per-tool response pipeline
    envelope/            Canonical tool-response wrapper (package) — summarise → store → plan → steer → QA
    planner.py           Next-action suggestions (suppressed while a directive is active)
    budget.py            Hard call / cost / time limit enforcement
    summarizers/         Tool-specific output summarisers (package)
    discovery.py         OpenAPI / GraphQL / schema discovery → endpoint registration
    artifacts.py         Raw output storage with artifact_id generation
    state.py             Scan-engine state helpers

control_plane/           The platform behind `smith start`
  orchestrator.py        Starts / stops the database and dashboard; creates, resumes and ends runs;
                         per-run workdir, MCP config and agent spawn
  supervisor.py          Recovers a run whose agent died, got stuck or refused
  work_queue.py          Source updates → queued work items, one at a time per idle run
  agents.py              Which clients and models the wizard offers
smith_cli.py             `smith start | status | stop`
docker-compose.yml       The platform's Postgres

core/                    Server infrastructure (packages)
  session/               Scan scope, depth presets, hard limits, scan_mode, known_assets, setup gates
                         — readiness.py: what is still owed before a scan phase may exit (see below)
  api_server/            FastAPI web server (dashboard + REST API) — serve.py · smith/ · routes/ · mermaid.py
  db/                    Control-plane database (runs, per-run snapshots, dashboard tokens, work items)
  run_context.py         Which run this process belongs to (SMITH_RUN_ID) → container / network names
  run_heartbeat.py       Per-run progress heartbeat read by the supervisor
  dashboard_auth.py      Operator and per-run bearer tokens
  sources.py · source_vaults.py · knowledge_brain.py   Source registry, notes vaults, the Brain
  graph/                 Knowledge-graph world-model (build · chains · model · paths · primitives · views)
                         — backs report(action='chain', type='suggest')
  coverage/              Endpoint × technique coverage matrix (artifact_id enforced)
  qa_agent/              QA daemon — depth enforcement, HIR triggers, steering directives
  adjunction/            Senior-review adjudication gate (rubric · verdict · directive)
  notifiers/             Telegram · Slack · Discord notification backends
  findings.py            findings.json read/write
  logger.py              Structured session log → logs/pentest.log
  quick_log.py           Fast structured log consumed by the QA daemon
  steering.py            Steering directive queue (steering_queue.json)
  cost.py                Cost tracking per tool invocation
  oob.py                 Out-of-band callback server (blind-vuln confirmation)
  wishlist.py            Non-blocking agent→operator resource backlog

tools/                   Docker tool definitions + runners
  base.py · docker_runner.py · kali_runner.py · garak_runner.py · metasploit_runner.py · sandbox_runner.py
  mobsf_runner.py · mobsfscan.py · docker_cli.py
  nmap / naabu / httpx / nuclei / ffuf / subfinder / semgrep / trufflehog
  kali/                  Kali image (Dockerfile + playwright_spider.py)
  metasploit/            Metasploit image (Dockerfile + msfconsole HTTP shim)

skills/                  Slash command definitions (git submodule)
                         35+ skills covering recon → exploit → report → remediate

dashboard/               Platform SPA (index.html + js/ + tabs/)
runs/                    One folder per scan started from the platform (session, findings, logs, artifacts)
threat-model/            Threat model reports (also filed as an informational finding)
tests/                   pytest suite
logs/                    Session logs
pocs/                    Saved proof-of-concept HTTP requests
docs/                    Documentation (+ docs/gifs/ demo gifs)

installers/
  install.sh                     Claude Code installer
  install_codex.sh               Codex installer
  install_opencode.sh            OpenCode installer (BYO LLM)
  install.ps1 · install_*.ps1    Windows / PowerShell installers
  install-smith-cli.sh / .ps1    Puts the `smith` launcher on PATH (called by every installer)
  start-mcp-server.sh            start | stop | restart | status of the shared tool server (:7778)
  uninstall.sh                   Remove MCP config and installed skills
  opencode-pentest-recovery.mjs  Compaction recovery plugin for OpenCode

.codex/                          Codex project hooks
AGENTS.md                        Codex project instructions
```

---

## Phase readiness (`core/session/readiness.py`)

A scan runs in three phases: **A** exploit (depth), **B** coverage (breadth), **C** synthesis.
`core/session/readiness.py` is the one place that decides what is still owed before a phase may
exit. Every surface that needs to know, or show, why a phase cannot move reads from it: the
completion blockers, the `complete()` keep-working text, recovery, `session(status)` and the
Phase-A drain refusal in coverage. The dashboard's `/api/phase` hint ("looks saturated — advance
when ready") is computed live from `assess().next_phase` on an operator-gated single-process run
(a read, never written back); otherwise it shows the persisted `phase_advice`, which only
`advance()` writes.

**What it owns**

- `assess(snap=None) -> Readiness` is a pure read. It never flushes the session, never writes a
  log note, and never changes its inputs. With no argument it reads the live session, findings and
  matrix. It returns an empty `Readiness` when no scan is running.
- `Readiness` exposes `owed(phase, kind=, blocking_only=)`, `next_phase`, `finalize_eligible`,
  `first()` and `degraded`. The last one names every rule family that could not be evaluated.
  Bridges, footholds and skills fail soft: they add no obligations, so an error never wedges a
  phase. Recon/hunt, high/critical findings and coverage fail closed, as the old predicates did:
  they add one blocking `unevaluated` obligation in their phase, so a malformed entry holds the
  exit instead of silently clearing it (the operator can still advance).
- `advance(actor=, max_steps=)` is the only automatic writer of `scan_phase` and `phase_advice`.
  `gates.maybe_advance_phase` is an alias for it. On an operator-gated run it records the advice
  and leaves the phase where it is. `apply_transition` is the shared state change with no I/O;
  the operator path (`gates.advance_phase`) and the control-plane route both use it.
- `chain_finding_ids` returns the set of finding ids that appear in filed chains (malformed
  entries skipped). It is the one canonical helper: it lives in `phases` (the engines use it,
  `_chain_fids` is a mutable copy of it) and is re-exported by `readiness`; the diagrams
  chain-suggest panel uses it.
- The rule engines (`_recon_done`, `_pursued`, `_chain_fids`, `unweaponized_foothold_classes`,
  `bridge_items`, …) live in `core/session/phases.py` and are looked up at call time, so test stubs
  are honoured. A guard test (`tests/test_readiness.py`) keeps `_pursued` / `_chain_fids` out of
  every module outside `core/session`, and the other underscore engines (`_foothold_class`,
  `_recon_done`, `_hunt_attempted`, `_lead_has_proof`, `_resolved_lead_proven`,
  `_artifact_on_disk`, `_code_exec_chain_fids`, `_enforce_deep_safe`, `_phase_index`) out of
  production code outside it; those callers use the public `foothold_class`,
  `unweaponized_foothold_classes`, `enforce_deep_safe` and `phase_index`. The old bool predicates (`depth_saturated`, `coverage_saturated`,
  `synthesis_saturated`, `next_phase`) remain as thin wrappers over `assess`.

**The obligation model**

Each unmet rule becomes one `Obligation`, a fact record with these fields:

- `kind`: one of `recon_not_run`, `hunt_not_started`, `skill_owed`, `foothold_unweaponized`,
  `high_unpursued`, `bridge_open`, `coverage_empty`, `coverage_open`, `unevaluated`.
- `phase`: the phase whose exit it holds.
- `key`: a stable key.
- `blocking`: whether it blocks under the snapshot's profile. On the full profile, skill and
  foothold obligations block. On medium and small profiles they are advisory.
- `why` / `discharged_by`: fixed sentences.
- `evidence`: labelled values. Target-derived values are flagged `untrusted`.

A phase may exit when nothing blocking is owed for that phase. Finalizing also requires the
phases before it to be clear, so an operator who advances early does not leave a silent residue.
There are two discharge bars, and they are kept separate on purpose:

- **Lenient** (high/critical findings and bridges): any filed chain, a done or dismissed lead, or
  terminal-impact text clears the obligation.
- **Strict** (foothold classes): only a code-execution chain, or a lead that cites an on-disk
  artifact, clears the obligation.

**Facts vs choices.** Code owns the facts and the rules. The LLM owns the choice of method. So an
obligation, and the text rendered from it, never names a tool, an MCP action or a recipe. It says
what is unmet and what would discharge it, and nothing more. Rendering lives in
`mcp_server/session_tools/readiness_render.py`, which fences every untrusted evidence value with
`core.prompt_fence.fence` and keeps the leading blocker tags (`PHASE A NOT COMPLETE`,
`PHASE B NOT COMPLETE`, `DEFERRED`) byte-identical. Optional prescriptive hints stay in the caller,
under a separate label that says they are optional (for example in `recovery_build`).

**Where advance happens.** Reads never advance: `session(status)` and the blocker collection are
pure. The phase moves only at these points:

- `complete()`: one `advance(max_steps=2)` per path, before the blockers, so the blockers and the
  finalize decision see one consistent state.
- The thorough gate: one `advance(max_steps=2)` after the gates are restored and reconciled.
- `session(recovery)`: one step.
- The Phase-A drain refusal in coverage: one step, so a saturated Phase A drains instead of being
  refused.

---

## Completion verdict (`core/session/completion.py`)

`session(action='complete')` is one decision made in three layers:

- `core/session/completion.py` decides. It is pure apart from one fail-soft warning log (a gate
  row that raises is logged through Python logging): no file I/O, no flush, no module state,
  and it never imports `mcp_server` at import time.
- `mcp_server/session_tools/completion_run.py` gathers inputs and applies the effects. It is
  the only sequencer.
- `mcp_server/session_tools/completion_render.py` turns a `Verdict` into the reply text.

`complete._do_complete(notes)` is just `render_text(run(notes))`.

**What `completion.py` owns**

- `BLOCKER_SPEC`: one `KindSpec` per blocker kind. Each spec has the leading tag (kept
  byte-identical to the pre-refactor strings), the condensed priority, `why` (the unmet rule),
  `discharged_by` (the state that clears it), the discharger (`agent` / `operator` / `either` /
  `self`) and the operator path. The import-time assertion fails if a kind has an empty operator
  path or discharge. The leaf gate rows that emit `Blocker`s live in
  `core/session/completion_gates.py`. `completion.collect` walks `GATES` in collection order and
  fails soft per row: a raising row adds a `degraded` entry, never a blocker.
- `Counters`: the persisted counters, `attempts`, `passes`, `last_blocker_count`, `force_epoch`,
  `pass_mark`, `stall_mark`, `idle`, `surface_fingerprint`, `force_pending`, `wall_attempts` and
  `wall_fingerprint`. They live only in
  the session doc under `sess['completion']`. Nothing holds them in process memory.
  - `Counters.from_doc` is the only reader. Recovery, `start._prior_progress` and `gather_pre`
    all go through it.
  - `Counters.to_doc` is the only writer of live counters, called from `completion_run.apply`
    and the same-target resume in `start`. The one exception is the zeroed seed:
    `core.session._fresh_completion_counters` writes `asdict(Counters())` into a new session doc
    (seed docs and `lifecycle.start`).
  - A pre-C3a doc still has top-level `complete_attempts` / `analysis_passes` /
    `surface_nudged` keys. `from_doc` migrates them once and the first `to_doc` drops them
    (`LEGACY_COUNTER_KEYS`).
  - The **epoch reset**: when the doc's `intervention_history` holds more resolved
    `HIR_FORCE_COMPLETE` entries than `force_epoch` has honoured, `attempts` (and the wall's
    `wall_attempts`) reset. The resolving process does not matter (MCP resume, dashboard route or
    control-plane route).
- `Policy`, `PreInputs`, `CompletionInputs`: every profile, env and QA read, resolved once by the
  `mcp_server` shell (`gather_pre` reads before any write, `gather` reads after the phase
  settle).
- `precheck` → `nudge` → `decide`: pure and total. An internal error in `precheck` or `nudge`
  means "no wall". In `decide` it becomes a `degraded` keep-working verdict. Neither raises.
- `Verdict`, whose `__post_init__` enforces the deadlock-safety invariants:
  - A blocking outcome always carries at least one blocker, and every blocker has a discharge
    state and an operator path.
  - `over` and `paused` carry no writes.
  - `finalize` needs a finalize-eligible `Readiness`, except the `failed` terminate path.

**Verdict kinds** (`OUTCOMES`)

| Outcome | When | Effect applied |
|---|---|---|
| `over` | no session, or a terminal status | nothing |
| `paused` | an unresolved operator prompt is on record (`intervention_pending`, C6) | nothing (no attempt, no HIR re-trigger); the reply says "wait" only on an operator-attended run, otherwise that the agent may resolve the pause itself |
| `blocked` | blockers present, below the ladder top | counters written; steering shown |
| `escalate` | blockers present at `MAX_ATTEMPTS` (4), or an idle streak (C10b) | `HIR_FORCE_COMPLETE` raised |
| `terminate_partial` | the same, on a benchmark run (C7) | finalized `quality_gate='failed'` |
| `keep_working` | nothing blocks, but the phase is not finalize-eligible (or a thorough pass is below the floor, or a completion check could not be evaluated — `degraded_holds`) | directive rendered from the readiness |
| `hold` | finalize-eligible, operator-attended, not signed off | one `HIR_COMPLETION_SIGNOFF` |
| `finalize` | finalize-eligible | `lifecycle.complete` (`notes` recorded, C15). The status is re-read; a no-op restores the counters (C2b) |

`apply` runs in a fixed order, each step fail-soft:

1. counters, with ONE flush before any HIR or lifecycle call, so attempts are on disk even when
   blocked
2. activity notes
3. HIR
4. the clean-complete digest
5. finalize
6. steering

**The escalation ladder.** The standard path counts every blocked `complete()` as an attempt.
The deep-pivot wall counts on its OWN budget, `wall_attempts` (C11), so wall hits never pre-spend
the quality-gate ladder. That budget is progress-aware: consecutive hits on an unchanged
pending-host set count up to `MAX_ATTEMPTS`; a changed set (a host reached, a new host found)
restarts it at 1. The surface nudge is shown at most once per uncovered-set fingerprint and never
counts.

- On condensed profiles, a call whose blocker count dropped resets attempts to 1. Fixing blockers
  one at a time is not stalling.
- At `MAX_ATTEMPTS` the verdict escalates to `HIR_FORCE_COMPLETE`, whose options include
  `ACCEPT_PARTIAL` (terminal from the dashboard, C3b). A benchmark run terminates
  `terminate_partial` instead, because nobody answers its HIR (C7).
- A thorough run credits one pass per call that follows recorded work (C2). From the floor on it
  climbs the same ladder on the quality gates (C1).
- `IDLE_MAX` (3) progress-less intervals between keep-working replies escalate with one
  operator-discharge `NO PROGRESS` blocker (C10b). "Progress" is `completion.progress_mark`,
  which moves on a tool run, an artifact, a matrix change or a finding change.

So every run ends: the agent discharges the blockers, an operator answers the HIR, or a
benchmark run terminates.

**`FIX_FLAGS`.** Each stricter or semantics-changing fix has one off-switch in
`completion.FIX_FLAGS`:

- `paused_noop` (C6)
- `hir_emdash` (C3b)
- `signoff_passed` (C3c)
- `qa_fresh` (C5)
- `benchmark_terminate` (C7)
- `skip_reason_ok` (C8)
- `deep_pivot_counts` (C11)
- `pass_requires_work` (C2)
- `thorough_collects` (C1)
- `idle_escalate` (C10b)
- `degraded_holds` — a completion check that raised (or an unreadable input it needs) never lets
  the run finalize or hold as saturated; the degraded families are rendered and logged

All are on. Turning a flag off restores the pre-refactor behaviour that
`tests/test_completion_characterization.py` pins for that row, EXCEPT where an unflagged fix
(C3a, C4, C9, C13, C14) also touches the row — e.g. the C6 flag-off row no longer shows the
undischargeable PHASE blocker, because C9 has no flag. Each flag has a flag-off test. The
dashboard's ':'-strip for C3b is JavaScript and does not read the flag.

**Facts vs choices.** The same rule as readiness applies. Code owns the facts and the rules; the
LLM owns the choice of method.

- A rendered blocker line is built from `BLOCKER_SPEC` and the blocker's evidence alone. It
  states the unmet rule, the discharging state and, where an operator can clear it, the operator
  path. It never names a tool, an MCP action or a parameter. A lint in
  `tests/test_completion_c4_wording.py` enforces this.
- Every untrusted (target-derived) evidence value is fenced with `core.prompt_fence.fence`.
- Leading tags stay byte-identical. Condensed profiles show only `Verdict.top()`, which is
  ranked by the typed `Blocker.priority`, so a hostile finding title can never reorder blockers.
- Optional, clearly-labelled hints (the keep-working "Suggested approach" block, the thorough
  briefs) stay outside the blocker lines. The keep-working text ABOVE the "Suggested approach"
  heading is facts-only too (linted in the same test file).

**Glossary of the ids used in code comments.** The completion code and its tests tag rows and
comments with these ids:

| Id | Meaning |
|---|---|
| C1 `thorough_collects` | A thorough run at/after its pass floor sees the quality gates and climbs the ladder; below the floor they are advisory |
| C2 `pass_requires_work` | A thorough pass is credited only when the progress mark moved since the last credited pass |
| C2b | A finalize whose `lifecycle.complete` was a no-op is not claimed and restores the counters |
| C3a | The counters live only in the session doc (`sess['completion']`); a force-complete resolution by any process resets them (the epoch) |
| C3b `hir_emdash` | One `CHOICE — text` HIR option format, stored == displayed, so ACCEPT_PARTIAL is terminal from the dashboard |
| C3c `signoff_passed` | A sign-off COMPLETE ends as `passed` / `operator_signoff` |
| C4 | Blocker lines are facts, not tools: rendered from `BLOCKER_SPEC` + fenced evidence |
| C5 `qa_fresh` | A QA alert blocks only when fresh (age counted from the last resume) and not phantom |
| C6 `paused_noop` | `complete()` on a paused scan is a no-op (`paused`, zero writes) |
| C7 `benchmark_terminate` | A benchmark run at the ladder top ends `terminate_partial` instead of waiting on a human |
| C8 `skip_reason_ok` | A canonical `skip_reason` evidences a skipped cell |
| C9 | An operator-gated phase blocker is labelled operator-only; a phase blocker with nothing owed is dropped (degraded note) |
| C10a | Keep-working / readiness wording names the operator's dashboard escape |
| C10b `idle_escalate` | `IDLE_MAX` progress-less keep-working replies escalate with one operator-discharge `NO PROGRESS` blocker |
| C11 `deep_pivot_counts` | The deep-pivot wall counts on its own progress-aware budget (`wall_attempts`) |
| C12 | The pre-complete cross-cutting autoclose writes cells only on a running scan |
| C13 | Condensed priorities for the three tags that had none |
| C14 | Steering mark-all, header and numbering fixes |
| C15 | `session(complete, notes=…)` reaches `lifecycle.complete` |
| I1–I7 | `Verdict` invariants: I1 a blocking outcome has dischargeable blockers; I2 `over`/`paused` write nothing; I3 the decision never raises (an internal error is keep-working); I4 one phase advance per `run()`; I5 finalize needs an eligible readiness unless `failed`; I6 every blocked streak terminates; I7 blocker text never names a tool and fences untrusted values |
| H1–H5 | Ordering hazards kept by `completion_run.run`: H1 the terminal short-circuit is first and writes nothing; H2 the deep-pivot wall precedes the thorough branch; H3 gates are restored/reconciled before the ONE advance; H4 the surface record happens only after the wall is clear; H5 counters are flushed before any HIR / lifecycle call |
| P0–P2, N0, D0–D4 | The decision steps listed in the comment above `completion.precheck` |
| S0–S12 | The refactor's migration stages (S0 = the characterization baseline; "FLIPPED at Sn" marks the stage that changed a pinned row) |
| B1, B2, … | The pre-refactor defects the fixes address (e.g. B1: thorough runs never saw the quality gates) |
| Fix 6a | Passes take the max of the sub-dict and a pre-C3a doc's `analysis_passes` |

---

## What you get out

Every scan produces a structured set of artifacts you can hand to a developer, a manager, or a vendor on day one. The paths below are relative to the scan's own folder: `runs/<run-id>/` for a scan started from the platform, the repo root for a scan driven from a terminal.

| Artifact | Where | What it's for |
|---|---|---|
| `findings.json` | scan folder | Machine-readable findings + diagrams |
| `pocs/*.http` | scan folder | Raw HTTP PoCs (open in Burp Repeater) |
| Platform | `localhost:7777` | Across scans: Home, Scans, All findings, Apps, Knowledge. Per scan: Findings, Coverage, Tool Results, Operator Actions, Skills, World Model, Timeline, Logs, Session Log. Findings export as Markdown, CSV or JSON. |
| Coverage matrix | Coverage page | Endpoint × technique tracking — proves what you tested |
| Code patches | inline edits | One per finding, generated by `/remediate` |
| Threat model | `threat-model/*.md` + an informational finding | PASTA + STRIDE write-up + diagrams, rendered on the finding's page |
| CVE packages | via `/request-cves` | MITRE form, GHSA draft, vendor email, full disclosure |
| Session log | `logs/pentest.log` | Full audit trail of what the agent decided and why |
| QA state | `qa_state.json` | Live QA alerts, steering directives, and Smith's acknowledgements |
| Steering queue | `steering_queue.json` | Active depth-enforcement directives injected by the QA daemon |
| Training data | `logs/smith-events/` | Redacted, schema-versioned event stream per engagement — decisions → actions → results → findings. Accumulates across scans and distills into a local **LoRA adapter** that runs *as Smith*. See **[training-data.md](training-data.md)**. |

# Dashboard API Reference

The FastAPI server (the `core/api_server/` package — routes live in `core/api_server/routes/*.py`) serves both the dashboard UI and the REST API the frontend uses.

**Default URL:** `http://127.0.0.1:7777`

---

## Starting the dashboard

**As the platform (normal use).** `smith start` brings up Postgres and the dashboard with its
orchestrator, and prints a `dashboard_url` and an `operator_token`. Open
`<dashboard_url>/#k=<operator_token>`. See [installation.md](installation.md#control-plane-smith).

**As a single-scan dashboard.** Without the platform, a scan driven from a terminal client starts
the dashboard itself: the agent calls `report(action="dashboard")` at the start of a pentest.

```
report(action="dashboard", data={"port": 7777})  # default port
```

The call is idempotent. It never starts or replaces the platform: when the platform answers on the
port, or the caller is the tool server of a platform scan, it returns the existing URL.

## Authentication

Every `/api/*` route needs `Authorization: Bearer <token>`. The page shell, static files and
`/healthz` are open. The frontend takes the token from the `#k=` fragment, keeps it in
`sessionStorage`, and removes it from the address bar.

| Token | From | Reaches |
|---|---|---|
| **Operator** | `smith start` (`operator_token`) | Everything: the platform routes, every run. |
| **Run** | `POST /api/runs` (in its `dashboard_url`), or `POST /api/runs/{run_id}/token` | That one run's scan routes. Send it to scope a scan route (`/api/findings`, `/api/session`, `/api/complete`, …) to that run. |

Tokens are stored hashed and do not expire. In single-scan mode (no database) the token is the one
minted per scan in `logs/dashboard.token`.

---

## UI

### `GET /`

Returns `index.html` (a Jinja2 template that `{% include %}`s the per-page partials; CSS/JS load from the `/static` mount) — a single-page app. With an operator token it shows the platform pages; the scan pages appear once a scan is open.

| Platform page | Contents |
|---|---|
| **Home** | Quick start field, counts, running scans, the **Needs you** list and the most serious findings across all scans. |
| **Scans** | Active scans as live cards; the full history as a filterable table with AI platform, model and scan type. |
| **All findings** | Every finding of every scan; filter, group, export CSV. |
| **Apps** | Scans grouped by target host, with **Scan again**. |
| **Knowledge** | Source notes vaults: notes, reader, link map and the Brain. |

| Scan page | Contents |
|---|---|
| **Findings** | All confirmed vulnerabilities by severity, with expandable evidence and Markdown / CSV / JSON export. AI/LLM findings and the threat model appear as normal findings. Findings with an exported GitHub issue show a clipboard button to copy the formatted issue block. |
| **Coverage** | Live coverage matrix — endpoints × params × injection types. Cells colored by status: pending / in_progress / tested_clean / vulnerable / not_applicable / skipped. |
| **Tool Results** | One card per tool: a headline, the de-duplicated results, every run and its raw output (secrets masked), from `/api/tool-results`. |
| **Operator Actions** | The resource wishlist (agent→operator needs, with Fulfill / Dismiss) and manual setup gates. |
| **Skills** | Which skills the agent has run. |
| **World Model** | The knowledge graph of the open scan (`/api/graph`). |
| **Timeline** | One feed of tool calls, instructions, QA alerts, adjudication verdicts and queued work. |
| **Logs** | Structured session log — tool calls, results, notes, findings in real time. |
| **Session Log** | The reasoning trail (notes, decisions) of this and past sessions, replayable. |

The Topology, Components, AI Red Team, Metrics and Threat Model pages no longer exist.

### Command center (top of every scan page)

A persistent panel above the tab nav exposes operator actions:

| Element | Behavior |
|---|---|
| Scan status badge | `running` · `intervention_required` · `complete` · `incomplete_with_unresolved_blockers` · `limit_reached`. Refreshes off `/api/session` every 5 s. |
| Smith status badge | `running` / `stopped` — independent of scan status. Driven by `/api/smith-status`. |
| **Instruct Smith** textarea | Free-form steer that POSTs to `/api/steer`. Becomes a HUMAN_STEER directive nagged on every tool call until Smith acknowledges. |
| **Complete Scan** button | POSTs to `/api/complete`. With a run token the orchestrator stops that run's agent and containers and marks it complete; otherwise it marks the single scan terminal AND triggers a SCAN_COMPLETED envelope on Smith's next tool call so the process exits cleanly. |
| **Force stop** button | POSTs to `/api/force-stop`. Kills the agent now and ends the scan; run-scoped in the same way. |
| **Pause** button | Appears only while a scan is actively running (Smith alive). POSTs to `/api/pause` — the reversible counterpart to Force stop: it stops the agent (and, for a platform run, its tooling/containers) but keeps the scan resumable and does **not** finalize it. A platform run lands in the `stopped` state (reason `operator_pause`) and is revived by **Resume scan**; a single scan is killed and marked idle (reason `paused`) so the watchdog holds instead of respawning, and **Resume scan** continues it. |
| **Advance** button | POSTs to `/api/phase/advance` to unlock the next phase of the open scan. |
| **Resume scan** button | Appears when the scan is `running` / `intervention_required` but its agent is stopped. For a platform scan it POSTs to `/api/runs/{run_id}/resume` (same client and model as the scan was started with); for the single scan to `/api/restart-smith`, which auto-detects `opencode run` or `claude -p`. |
| HIR panel | Appears when `/api/intervention` returns `active: true`. Renders one button per option in the HIR — clicking calls `/api/intervention/respond` with that choice. |

### Other UI / static routes

| Route | Returns |
|---|---|
| `GET /finding/{id}` | Standalone per-finding "dossier" page (`finding.html`); `finding.js` fetches `/api/findings/{id}`. Falls back to the archived list so a deleted finding's URL still resolves. |
| `GET /healthz` | `{"ok": true}` — unauthenticated liveness probe used by `serve()`; returns no scan data so it stays reachable when the `/api/*` control plane requires the per-session bearer token. |
| `GET /logo.png` | The dashboard logo PNG. |
| `GET /favicon.ico` | The `.ico` favicon (also `GET /favicon-32x32.png` for the sized PNG). |

---

## REST API

All endpoints return JSON.

---

### `GET /api/findings`

Current-session findings and diagrams (read from `findings.json`).

**Response:**
```json
{
  "findings": [
    {
      "id": "abc123",
      "title": "SQL Injection in /search",
      "severity": "high",
      "target": "example.com",
      "description": "...",
      "evidence": "...",
      "tool_used": "sqlmap",
      "cve": "",
      "timestamp": "2026-03-14T12:00:00Z",
      "gh_issue": "**Summary:** ...  (present after /gh-export runs)"
    }
  ],
  "diagrams": [
    {
      "id": "def456",
      "title": "Network topology",
      "mermaid": "graph TD\n  Internet --> WAF\n  ...",
      "timestamp": "2026-03-14T12:00:00Z"
    }
  ]
}
```

---

### `GET /api/findings/{id}`

One finding plus any exploit chains that reference it — feeds the standalone `/finding/{id}` detail page. Chain Mermaid is pre-rendered to SVG server-side. Falls back to the `archived[]` list so a deleted finding still resolves.

**Response:** `{ "finding": {...}, "chains": [...], "archived": true|false, "meta": {...} }` — or `{"error": "not found"}` with a `404` if the id is unknown.

---

### `GET /api/session`

Current scan session state (read from `session.json`).

**Response:**
```json
{
  "id": "uuid",
  "target": "example.com",
  "depth": "standard",
  "depth_label": "Standard",
  "description": "recon + nuclei + dir fuzzing",
  "scope": ["example.com"],
  "out_of_scope": [],
  "limits": {
    "max_cost_usd": 0.5,
    "max_time_minutes": 45,
    "max_tool_calls": 25
  },
  "started": "2026-03-14T12:00:00Z",
  "status": "running"
}
```

---

### `GET /api/cost`

Per-tool cost breakdown for the current session (read from `session_cost.json`).

**Response:**
```json
{
  "tool_calls_total": 12,
  "est_cost_usd": 0.14,
  "tools": {
    "run_nuclei": {
      "calls": 1,
      "input_tokens": 450,
      "output_tokens": 1200,
      "est_cost_usd": 0.04
    }
  }
}
```

---

### `PATCH /api/findings/{id}`

Update fields on an existing finding. Called by `/gh-export` (to attach the `gh_issue` block) and by the dashboard's inline finding editor. Every field is optional — only the keys present in the body are applied.

**Request body (any subset):**
```json
{
  "severity": "high",
  "title": "...",
  "description": "...",
  "evidence": "...",
  "status": "confirmed",
  "gh_issue": "**Summary:** ...",
  "remediation": "...",
  "reproduction": { "type": "http", "command": "...", "expected": "..." },
  "escalation_leads": [ ... ]
}
```

**Response:** `{ "ok": true }` (`ok` reflects whether the finding was updated). Returns `400` on error.

---

### `DELETE /api/findings/{id}`

Archive a finding — moves it to the `archived[]` array in `findings.json` (not a hard delete, so the `/finding/{id}` page still resolves).

**Response:** `{ "ok": true|false }` (`ok` reflects whether the finding was archived). Returns `400` on error.

---

### `GET /api/graph`

The knowledge-graph world-model for the dashboard's World Model tab: nodes/edges (each carrying its full property bag), graph-derived candidate chains, ranked findings, and value-ranked next targets. Worklist panels ("proposed kill-chains", "deepen next", "next targets") drain to empty as work is proven.

**Response:** `{ "stats": {nodes, edges, by_kind}, "nodes": [...], "edges": [...], "candidate_chains": [...], "ranked_findings": [...], "next_targets": [...] }`.

---

### `GET /api/threat-model`

Lists all `*.md` files in `threat-model/` and returns the content of the selected file. Mermaid code blocks are pre-rendered to SVG server-side via `npx @mermaid-js/mermaid-cli`.

**Query params:** `file=<filename>` (optional — defaults to the most recently modified file)

**Response:**
```json
{
  "files": ["threat-model-app.md", "threat-model-api.md"],
  "file": "threat-model-app.md",
  "content": "# Threat Model: ...",
  "svgs": {
    "0": "<svg>...</svg>",
    "1": "<svg>...</svg>"
  }
}
```

SVGs are cached by file mtime — only re-rendered when the file changes.

---

### `GET /api/logs`

Current session log lines (read from `logs/session_*.log`).

**Query params:** `file=<filename>` (optional — select a previous session log)

**Response:**
```json
{
  "lines": ["2026-03-14T12:00:01Z TOOL_CALL run_nmap ...", "..."],
  "file": "session_20260314.log",
  "files": ["session_20260314.log", "session_20260313.log"]
}
```

---

### `GET /api/coverage`

Current coverage matrix (read from `coverage_matrix.json`). Same shape as the file: `{meta, endpoints, matrix}`.

---

### `GET /api/quicklog`

Flat list of every quick-log entry — TOOL calls, SKILL transitions, SPIDER results, FINDING creations, COVERAGE updates, and QA_REPLY acknowledgments. Newest last.

The dashboard renders only the newest **500** entries to keep the Activity tab snappy on multi-day scans — a header line shows the omission count.

---

### `GET /api/qa`

QA-daemon state: most recent cycle's `alerts[]`, the daemon's `ts`, and a `history[]` of recent cycles for the QA ↔ Smith conversation view.

---

### `GET /api/steering`

Full steering-queue dump — every directive ever injected with its status (`pending` / `injected` / `acknowledged` / `auto_satisfied`).

---

### `GET /api/adjudication-log`

The senior-review verdict log — the Adjudication ↔ Smith conversation feed. Returns an array of verdict entries (empty `[]` when nothing has been adjudicated yet).

---

### `GET /api/intervention`

Current HIR state. **Force-reloads `session.json` from disk on every call** so the dashboard process never serves stale in-memory data while the MCP process is writing.

**Response when active:**
```json
{
  "active": true,
  "code": "HIR_AUTH_FAILURE",
  "situation": "7/10 recent HTTP requests returned 401/403 ...",
  "options": ["RECREDENTIAL: ...", "REAUTH: ...", "SKIP_AUTH: ...", "ABORT: ..."],
  "triggered_at": "2026-06-07T08:00:00Z"
}
```

**Response when idle:** `{"active": false}`.

---

### `POST /api/intervention/respond`

Human resolves an HIR via the dashboard.

- **Non-terminal choices** (CONTINUE / GUIDE / EXTEND / REDUCE_SCOPE / SKIP_CELLS / REAUTH / …) transition the session back to `running` and inject a high-priority `RESUME_REQUIRED` steering directive so Smith acts on the choice on its next tool call. Returns `{ "ok": true, "resumed": true, "instruction": "..." }`.
- **Terminal choices** (`ACCEPT_PARTIAL` / `FORCE_COMPLETE` / `COMPLETE` / `ABORT`) actually **complete the scan** (so the agent isn't bounced back into the same blockers) — `ABORT` records `stop_reason=operator_abort`, the rest `operator_accept_partial`, both with `quality_gate=failed`. Returns `{ "ok": true, "completed": true, "instruction": "..." }`.

**Request body:**
```json
{ "choice": "REAUTH", "message": "Use admin2/admin123" }
```

---

### `POST /api/steer`

Free-form HUMAN_STEER from the operator. Always queues (no dedup) so the operator can fire the same instruction twice if they want. The resulting directive is nagged on every tool call until Smith calls `session(action="qa_reply")`.

**Request body:** `{ "message": "stop /admin/approve_loan — dead endpoint" }`

A typed steer that reads as a phase-advance instruction ("advance to phase B", "next phase") is parsed server-side and routed to `advance_phase` deterministically instead of the model.

---

### `GET /api/phase`

Current scan phase + advisory hint for the dashboard's phase control. Phases are `exploit` → `coverage` → `synthesis` and never auto-advance.

**Response:** `{ "phase": "exploit", "label": "...", "advice": null, "next": "coverage", "phases": ["exploit","coverage","synthesis"], "running": true }`

---

### `POST /api/phase/advance`

Operator advances the scan phase **forward** (the dashboard button). Body (optional): `{ "target": "coverage" | "synthesis" | "b" | "c" }`; omit `target` to advance to the next phase. Force-reloads session state before mutating (the MCP process owns `session.json`).

**Response:** the `advance_phase` result (`{ "ok": true, ... }`), or `400` when the transition is rejected.

---

### `GET /api/wishlist`

The agent→operator **resource backlog** (open + resolved), newest first. Smith appends needs it can't satisfy itself (creds, scope, rate-limit relief, tooling) via `session(action="wishlist_add")` instead of marking a coverage cell `not_applicable`.

**Response:** `{ "items": [{ "id", "ts", "need", "category", "rationale", "blocking_cell_ids": [...], "status": "open"|"fulfilled"|"dismissed", "resolution_note" }, ...] }`

---

### `POST /api/wishlist/{id}/fulfill`

Operator supplies a wished-for resource. Marks the item `fulfilled` **and injects a high-priority steering directive** telling Smith to reopen the blocked cells and use the new resource — closing the loop without an HIR pause.

**Request body:** `{ "note": "creds: analyst / Pw123 — sent to Smith" }`

---

### `POST /api/wishlist/{id}/dismiss`

Operator declines a wishlist item (won't/can't supply it). **Request body:** `{ "note": "out of scope for this engagement" }`

---

### `POST /api/complete`

Terminate the scan. Sets `session.status = "complete"`, records the `finished` timestamp, and stores operator notes. Smith's next tool call returns a `SCAN_COMPLETED` envelope so the `opencode run` / `claude -p` process exits naturally instead of grinding on.

**Request body:** `{ "notes": "Completed by human operator via dashboard" }`

Completion is unconditional — it does **not** run the adjudication pass (that's a separate operator choice via `POST /api/triage`). It preserves deliverables (findings, coverage, artifacts, PoCs) and only wipes scan-tied operational pointers (`smith.pid`, `smith.client`, `quick_log`) so the dashboard immediately reflects "smith stopped".

**Response:** `{ "ok": true, "status": "complete" }`

---

### `POST /api/triage`

Operator-triggered adjudication (triage) pass — does **not** complete the scan. Injects the senior-review directive for every un-adjudicated in-scope finding and wakes Smith if it has gone idle. On a terminal scan the directive tells Smith to stop after adjudicating; on a running scan it resumes testing afterwards.

**Response:** `{ "ok": true, "status": "triaging", "pending_adjudication": N, "smith_spawned": true|false }` (or `status: "nothing_to_triage"` when no findings await a verdict).

---

### `POST /api/triage-cancel`

Operator escape hatch for the triage banner. Drops the `triage_requested` flag and removes un-consumed `TRIAGE_ADJUDICATION` (and legacy force-complete) steering directives. Does **not** touch findings or verdicts already recorded.

**Response:** `{ "ok": true, "removed_directives": N }`

---

### `POST /api/force-stop`

Hard stop — the "just stop it now" control. Flips the session terminal from **any** non-terminal state (clearing an open HIR first), cancels any triage pass, AND kills the running Smith process so it can neither keep working nor be respawned by the watchdog. Deliverables are preserved. *No request body.*

**Response:** `{ "ok": true, "status": "complete", "killed": true|false, "pid": <pid|null>, "removed_directives": N }`

---

### `DELETE /api/clear`

Wipe all scan state — resets `findings.json` and the coverage matrix, and deletes `session.json`, `quick_log`, `qa_state`, cost, steering, metrics, log files, `pocs/*.http`, `artifacts/`, `threat-model/`, `gh-issues.md`, and the Smith PID/client pointers. Also tears down chisel tunnels.

**Response:** `{ "ok": true }`

---

### `DELETE /api/tunnels`

Kill chisel tunnels in the Kali container (remote clients disconnect automatically).

**Response:** `{ "ok": true, "message": "..." }`

---

### `POST /api/setup-gates/{id}/elect`

Operator elects a manual-setup gate: `now` | `defer` | `skip`. Non-blocking — election just records the operator's decision; it never completes or blocks the scan.

**Request body:** `{ "choice": "now" }` → **Response:** `{ "ok": true, "gate": {...} }` (or `404` if the gate isn't found).

---

### `POST /api/setup-gates/{id}/recheck`

Operator re-runs a gate's readiness probe (the "I've set it up — verify" button). On a pass that clears a deferred gate, wakes Smith so it resumes the gated work. Raw probe stdout/stderr is scrubbed from the response.

**Response:** `{ "ok": true, "status": "ok"|..., "gate": {...}, "probe": {...}, "smith_woken": true|false }`

---

### `GET /api/smith-status`

Smith liveness + activity heartbeat.

**Response:**
```json
{
  "running": true,
  "adjudicating": false,
  "heartbeat_age_s": 12,
  "idle": false
}
```

- `running` — true when any Smith process exists (including an idle interactive one sitting at a prompt).
- `heartbeat_age_s` — seconds since the last MCP tool call (`quick_log` mtime), the true *activity* signal (`null` if no heartbeat yet).
- `idle` — true when `heartbeat_age_s` exceeds the 120 s heartbeat window. A live-but-idle Smith (`running: true, idle: true`) has stopped working and is likely awaiting input.
- `adjudicating` — true when a post-complete triage relaunch is in progress (`triage_requested`), so the UI can label it "adjudicating" instead of mistaking it for a hung scan.

---

### `GET /api/smith-clients`

Reports which LLM clients are installed and which one will be used on the next restart:

```json
{ "claude": true, "opencode": true, "codex": false, "active": "opencode" }
```

`active` resolution order: last-used client (persisted in `logs/smith.client`) → whichever client process is currently running → `opencode` if installed → `claude` as fallback.

---

### `POST /api/restart-smith`

Spawn a fresh Smith process. Auto-detects client unless overridden. **Force-reloads session state** before mutating to avoid acting on stale in-memory data.

**Request body (all optional):**
```json
{ "client": "opencode" | "claude", "force": true }
```

`force: true` bypasses the "Smith is already running" check — useful when the activity heartbeat is misleading (e.g. dashboard endpoints just touched session.json themselves).

**Response:** `{ "ok": true, "pid": 17080, "client": "opencode" }`

---

### `GET /api/watchdog`

Returns the auto-restart watchdog config + recent activity:

```json
{
  "enabled": true,
  "last_restart_ago_s": null,
  "restarts_in_last_hour": 0,
  "max_per_hour": 20,
  "poll_seconds": 60,
  "min_gap_seconds": 90
}
```

The watchdog polls every `poll_seconds`. It auto-restarts when: session is `running`, no HIR is active, Smith's process is dead, the per-hour cap isn't exceeded, AND the MCP SSE server (port 7778) is reachable. The MCP-health gate prevents tight respawn loops against a dead backend.

---

## Platform (all scans)

Operator token only (the link printed by `smith start`). These aggregate the control-plane database
across every run; the scan driven from the client without the control plane is included as run
`local`.

### `GET /api/platform/overview`

```json
{
  "runs": [{
    "run_id": "run-1a2b3c4d", "target": "https://shop.example.com", "app": "shop.example.com",
    "status": "running", "active": true, "depth": "standard",
    "created_at": "…", "updated_at": "…", "skill": "web-exploit", "source": "",
    "findings": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0, "total": 2},
    "coverage": {"total": 136, "done": 57, "pct": 42},
    "cost_usd": 0.42, "needs_you": [], "local": false
  }],
  "apps": [{
    "app": "shop.example.com", "targets": ["https://shop.example.com"], "scans": 2, "active": 1,
    "findings": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0, "total": 2},
    "last_run_id": "run-1a2b3c4d", "last_target": "…", "last_depth": "standard",
    "last_status": "running", "last_scan_at": "…"
  }],
  "totals": {"scans": 6, "active": 1, "needs_you": 1, "apps": 5, "findings": {"…": 0}}
}
```

- `status` is `idle` for an open scan whose agent has stopped; `needs_you` lists plain-language
  reasons the scan is waiting for the operator (paused, idle, resource requests).
- `app` groups targets by host (plus a non-default port). An app's `findings` are those of its most
  recent scan that produced any, so a re-scan does not double-count. False positives are excluded.

### `GET /api/platform/findings`

`{"findings": [{id, title, severity, status, target, timestamp, cve, tool_used, summary, run_id,
run_target, run_status, app}]}` — every finding of every scan, worst first. The full finding
(evidence, reproduction) is read from `/api/findings/{id}` with that scan's token.

### Runs

| Route | Who | What |
|---|---|---|
| `GET /api/control-plane` | any token | `{"enabled", "role", "run_id"}` — whether the database is up (platform mode) and what the caller's token is. |
| `GET /api/agents` | operator | `{"default_client", "clients": [{id, label, installed, models: [{id, label, group}]}]}` — the clients and models the wizard offers. OpenCode models come from your OpenCode config, grouped `local` / `remote`. |
| `GET /api/sources` | any token | `{"sources": [{name, url}]}` — Sources a scan can be bound to. |
| `GET /api/runs` | operator | Every run, with target, status, depth, client, model and scan mode. |
| `POST /api/runs` | operator | Start a scan. Returns `{"run_id", "status": "running", "dashboard_url", "token"}`. `400` invalid field, `409` no free run id, `502` the agent could not be started, `503` database unavailable. |
| `POST /api/runs/{run_id}/token` | operator | Mint a new run token for an existing run. |
| `POST /api/runs/{run_id}/resume` | operator or that run | Start the run's agent again. `{"run_id", "resumed", "pid"}`, or `"resumed": false` with `"reason"` (`already running` / `run is not active`). |
| `POST /api/runs/{run_id}/stop` | operator or that run | Stop the run's agent and containers. `{"run_id", "status": "stopped"}`, plus `"cleanup_incomplete": true` when something could not be removed. |
| `GET /api/runs/{run_id}/work` | operator or that run | The run's work queue: waiting, in progress, history. |
| `POST /api/runs/{run_id}/work` | operator | Queue an item: `{"title", "text"}` → `{"queued", "id"}`. Handed to the run when it is idle. |

### `POST /api/runs` — start options

`target` is required. `depth` is `recon` \| `standard` \| `thorough` \| `danger` (default `standard`).
`scope` and `out_of_scope` are lists of strings; `source` is a registered Source name.

| Field | Meaning |
|---|---|
| `client` | `claude` \| `opencode` \| `codex`. Empty uses `SMITH_WORKER_CLIENT`. |
| `model` | A model id the chosen client understands (`provider/model` for OpenCode). Empty uses the client's default. |
| `autonomous` | `true` starts the scan in `benchmark` mode: no human-in-the-loop pauses. See [operating.md](operating.md#scan-modes). |

| Field | Meaning |
|---|---|
| `notes` | Up to 4000 characters of context for the agent (a test account, what to focus on). Saved to `operator_notes.md` in the run's workdir; the start prompt points the agent at it. Never widens the scope. |
| `max_time_minutes` | 5 – 10080, or `0` for unlimited. Passed to `session(action="start")`. |
| `max_cost_usd` | 0.1 – 10000, or `0` for unlimited. Passed to `session(action="start")`. |
| `codebase` | Full path of a source-code folder on the platform's machine: a white-box scan. Must be an existing folder and not a whole drive; when `SMITH_CODE_ROOTS` is set it must also sit inside one of those folders. Saved to `whitebox.json` in the run's workdir; the start prompt tells the agent to call `session(action="set_codebase")` with it and to review the code with `/codebase`. The path is never placed on the agent's command line. `GET /api/platform/overview` reports such a run with `"whitebox": true`. |

### `GET /api/fs/folders` — folder picker for the wizard

Operator token only. A browser's own folder dialog cannot give a web page the folder's path, so the
wizard's **Browse** walks folders on the platform's machine through this endpoint.

- Without `path`: `{"roots": [{name, path}], "path": "", "folders": []}` — the home folder, then
  drives (Windows) or `/`.
- With `path`: `{"roots", "path", "parent", "is_root", "folders": [{name, path}], "files": <count>,
  "markers": ["Git repository", "Python", …]}`. `404` when it is not a readable folder.

It returns **folder names only**: never file names or contents. Hidden, system and dependency
folders (`.git`, `node_modules`, …) are left out of the list, and `markers` come from a fixed list of
well-known project files checked by name.

## Knowledge (Source vaults)

Operator token only. Only Sources in the registry (`sources.yaml` / `SOURCE_REGISTRY`) are
reachable, and the registry only admits `http://localhost` URLs.

| Route | Returns |
|---|---|
| `GET /api/knowledge` | `{"sources": [{name, url, reachable, ready, instance, notes, startable}], "can_create"}` — `notes` is the note count, `null` when the Source is down or still indexing. `can_create` is true when Source is installed on this machine (a sibling `Source` folder, or `SMITH_SOURCE_DIR`); `startable` is true for a vault whose `sources.yaml` entry also records its folder (`vault:`). |
| `POST /api/knowledge/vaults` | Create a notes vault (the page's **New vault**). Body `{"name"}`: 1 – 32 lowercase letters, digits or hyphens. Creates `<SMITH_VAULTS_DIR>/<name>` (default `~/smith-vaults`) with a first note, builds its index, starts a Source for it on the first free port from 7801, and adds it to `sources.yaml` with its `vault` and `db` paths. Answers `{"ok", "name", "status": "running" \| "starting"}`; can take a minute. Source itself is run as installed and never changed. |
| `POST /api/knowledge/{name}/start` | Start the Source of a registered vault that is not running (the page's **Start this vault**). Works for vaults whose registry entry has `vault:`; a vault already answering is left alone. |
| `GET /api/knowledge/{name}/notes` | `{"notes": [{path, chunks}]}` from the Source's `/list`. |
| `GET /api/knowledge/{name}/search?q=&mode=&k=` | `{"results": [{rank, path, heading, score, text, tags}]}`. `mode` is `hybrid` (default), `vector` or `keyword`; `k` is clamped to 1 – 20. |
| `GET /api/knowledge/{name}/note?path=` | `{"path", "content", "truncated"}` — the note's Markdown. Source has no HTTP "read note" call, so the file is read from the vault folder the Source reports, only if the Source lists that exact path and it resolves inside the vault. |

| `GET /api/knowledge/{name}/graph` | `{"nodes": [{id, kind, label, folder, tags}], "edges": [{source, target, kind}], "truncated"}` for the Map. Note nodes are linked by `[[wikilinks]]` and relative Markdown links (`kind: "link"`); each frontmatter tag is a `tag:<name>` node joined to its notes (`kind: "tag"`). At most 400 notes. |
| `POST /api/knowledge/{name}/ask` | The Brain. Body `{"question", "history": [{"role", "text"}], "note": "<open note path>"}`. Returns `{"answer", "sources": [{n, path, heading, text}], "client"}`; `answer` cites sources as `[1]`, `[2]`. When nothing matches or the AI client cannot answer, `answer` is `null` with a plain `message` and `reason` (`no_matches`, `no_client`, `unsupported_client`, `signed_out`, `timeout`, `client_error`) and the passages are still returned. One answer at a time (`429` while busy). |
| `POST /api/knowledge/{name}/notes` | Save a note (the page's **Save to vault**). Body `{"title", "text", "tags"}`; written through the Source's `/ingest` to `brain/<date>-<slug>.md`. |

A Source that is not running answers `502`; one still building its index answers `503`.

**How the Brain answers.** Source only retrieves; it has no generative model. `ask` takes the top
passages from the Source's hybrid search (plus the open note, in full, when `note` is given) and
hands them with the question to the AI client that runs scans (`SMITH_WORKER_CLIENT`; the Claude
Code CLI is the one supported today). That process runs with **every tool off, no MCP servers and
an empty working directory**, and the prompt goes in on stdin: vault notes contain scan-derived
text, so a poisoned note can at worst produce a wrong answer on screen. Set `SMITH_BRAIN_MODEL`
(for example `haiku`) to answer with a smaller, faster model than the client's default. The
passages are sent to that AI provider, like everything else Smith reads during a scan.

## Polling

The dashboard polls in the background:

- `/api/findings`, `/api/session`, `/api/coverage`, `/api/qa`, `/api/steering` — every 5 s
- `/api/intervention` — every 3 s (HIR needs fast surface)
- `/api/smith-status`, `/api/smith-clients` — every 10 s / 30 s
- `/api/quicklog`, `/api/wishlist`, `/api/adjudication-log` — only while a page that shows them is open
- Logs (`/api/logs`) — every 3 s when the Logs tab is active

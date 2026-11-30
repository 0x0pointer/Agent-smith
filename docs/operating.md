# Operating Smith

How Smith runs an engagement and the controls you have over it: scan modes, the Human
Intervention system, the Smith process lifecycle, the QA depth-enforcement daemon, and the
known-assets vault. For the dashboard REST API see [dashboard-api.md](dashboard-api.md).

---

## Scan modes

The scan mode decides whether Smith waits for you. In the New scan wizard it is the **Run fully
autonomously** checkbox; from a client it is `scan_mode` on `session(action="start")`.

| Mode | How to start | Behaviour |
|---|---|---|
| `pentest` *(default)* | Wizard with the checkbox off, or `session(action="start", options={target, scan_mode: "pentest"})` | Pauses for a human decision in ambiguous situations (see HIR below), and asks before exploiting a critical/high finding further (RCE, SQLi extraction, etc.). |
| `benchmark` | Wizard with **Run fully autonomously** ticked, or `session(action="start", options={target, scan_mode: "benchmark"})` | Fully autonomous. The pauses Smith can resolve itself (auth failure, budget, zero endpoints, unreachable target, repeated tool failure, stuck) become a steering note instead of a pause, and Smith pushes exploitation through the full chain without asking. Runs without a cost / time / call ceiling, like the Thorough and Danger depths. |

In benchmark mode only two pauses remain: no progress at all, and a policy refusal by the model.
Depth-enforcement rules apply in both modes. The dashboard shows a **BENCHMARK** badge in the
command center and an **AUTO** badge on the Scans page.

---

## Human Intervention Required (HIR)

Certain conditions pause the scan and block every tool call until you respond from the dashboard. While paused, the envelope returns a `HUMAN_INTERVENTION_REQUIRED` payload on every tool attempt so Smith cannot accidentally keep working in the dark.

| Trigger | Condition |
|---|---|
| Auth failure | >60 % of recent HTTP calls return 401/403 after prior successful 2xx responses. **Credential-validation attempts are excluded** — login requests carrying `password` / `api_key` / `secret` / `otp` fields or hitting a known auth endpoint don't count toward the threshold, so login-flow noise doesn't trip a false HIR. |
| Budget limit | >90 % of tool-call budget used with <80 % coverage |
| Zero endpoints | Spider finished, matrix is empty, 10+ min elapsed — target may be SPA/JS-heavy |
| Target unreachable | 3+ consecutive errors against the same target |
| Repeated tool failure | Same tool fails 3+ consecutive times within 20 min. **Tool-aware messaging**: Docker-backed tools (kali, nuclei, metasploit, …) get a container/infrastructure framing; in-process tools (`http_request`, `spider`) get a target-reachability framing (DNS / SSL / proxy block / target down). |
| Stuck on target | 5+ tool calls against the same target with no new finding — first cycle injects a steering directive; second cycle escalates to HIR |
| Force-complete blocked | Smith tried to mark the scan complete with unresolved quality blockers and exhausted its retry budget — the human chooses to skip cells, reduce scope, accept partial, or continue |

The dashboard surfaces the HIR reason in the notification with one-tap option buttons. Resolution flows back through `/api/intervention/respond`, which injects a high-priority steering directive into Smith's next tool call.

> **Polite note:** resolving an HIR after the scan was already marked **complete** / **incomplete\_with\_unresolved\_blockers** / **limit\_reached** no longer reopens the scan — the terminal status wins.

---

## Smith lifecycle and resilience

The command center exposes the operator actions tied to the scan lifecycle:

| Action | What it does |
|---|---|
| **Complete Scan** button | Ends the scan as `complete`. On a scan started from the platform, that scan's own agent and containers are stopped and the run is marked complete in the database and in its `session.json`; other scans are untouched. On a terminal-driven scan it **soft-stops Smith**: the next tool envelope returns `SCAN_COMPLETED`, Smith writes a final summary, and `opencode run` / `claude -p` exits naturally. Resolving any stale HIR after this keeps the terminal status. |
| **Force stop** button | Kills the scan's agent now and ends the scan, skipping the adjudication relaunch. Findings are kept. Scoped to the scan it is clicked on, like Complete Scan. |
| **Resume scan** button | Shown when the scan is open but its agent is not running. Starts a fresh non-interactive agent with the same client and model the scan was started with (`claude -p`, `opencode run`, …), which recovers its position and continues. |
| **Advance** button | Unlocks the next phase (Exploitation → Coverage sweep → Synthesis) for the open scan. |

What restarts a stopped agent depends on how the scan was started:

| Scan started from | Watched by | Behaviour |
|---|---|---|
| The platform (`smith start` → New scan) | **Supervisor** (`control_plane/supervisor.py`), every `SMITH_WORK_POLL_SECONDS` | Classifies each scan as working, dead, wedged or refused. A dead agent with work left is resumed; a wedged one (alive but no progress for 50 min, or one tool running that long) is killed and resumed; a refusal is re-prompted once, then left for you. A slow tool that is still reporting a heartbeat is left alone. At least 90 s between restarts; after 12 restarts in a row without progress it stops and notifies you. A scan bound to a Source is not restarted when it simply stops; it rests until its work queue has an item. Disable with `SMITH_SUPERVISOR_DISABLED=1`. |
| Your terminal | **Watchdog** (single-scan), every 60 s | By default a stopped scan goes **idle** and waits: nothing is respawned. With `SMITH_AUTO_RESUME=1` the watchdog restarts Smith, capped at 20 restarts/hour, and never while the MCP SSE server (port 7778) is unreachable. Disable the watchdog with `SMITH_WATCHDOG_DISABLED=1` for interactive-terminal runs so it doesn't ghost-spawn a second Smith while you drive `claude` yourself. |

**Container teardown on terminal state.** Reaching any terminal state — a human **Complete Scan**, a force-complete, or an auto `limit_reached` — now **automatically stops the Kali / Metasploit / MobSF containers** so a finished scan leaves no running command-execution (RCE) endpoint behind. This is `stop_pentest_containers()` in `core/session/lifecycle.py`, invoked from `complete()`; it's best-effort and never blocks completion. Opt out with **`SMITH_KEEP_CONTAINERS=1`** (e.g. to inspect a container after the scan).

If the human leaves a free-form note via the **Instruct Smith** panel, it becomes a HUMAN_STEER directive that is **nagged on every tool call** until Smith acknowledges via `session(action="qa_reply", options={message: …})` — the dashboard shows that reply directly in the QA ↔ Smith conversation view.

---

## QA depth enforcement

A background QA daemon runs every 2 minutes alongside Smith. Its sole job is to ensure the scan goes deep and doesn't cut corners. It never fires mid-tool; it reads the quick-log between tool calls and injects steering directives or HIR events as needed.

### What it enforces

| Check | What it catches |
|---|---|
| **Vulnerable cells need a finding_id** | Marking a coverage cell `vulnerable` without a `finding_id` is rejected at the server. Smith must `report(action='finding', …)`, capture the returned `id`, and pass it back — guarantees every vulnerable cell has a formal finding entry and prevents the per-cell-granularity duplicates we used to see for app-wide misconfigs. |
| **Artifact required to close** | `tested_clean` and `vulnerable` closures require an `artifact_id` whose file exists on disk — no closing cells from memory. |
| **Auth-failure block** | Closing an injection cell as `tested_clean` while the artifact shows HTTP 401/403 is rejected — that's a missing-auth signal, not evidence the payload was filtered. The reject message tells Smith to retry with the JWT from `known_assets.auth_tokens`. |
| **Bulk N/A marking** | >10 coverage cells marked N/A with no tested_by tool — blocks completion |
| **Coverage integrity** | Cells marked tested but no artifact on disk — blocks completion |
| **Premature completion** | Thorough scan tries to complete before 3 semgrep passes — blocked |
| **Suspicious speed** | >20 cells closed in <10 min — likely rubber-stamping, not real testing |
| **N/A abuse** | N/A rate >35 % of all cells — injects a directive to re-examine skipped tests |
| **Depth after finding** | Critical/high finding logged >20 min ago with no follow-up tool — pushes Smith to go deeper |
| **Whitebox passes** | Thorough codebase scans must complete 3 real semgrep passes, not one |
| **Tool inactivity** | No tool call for >15 min — injects a recovery directive |
| **Core skill chain** | Enforces the universal spider → /web-exploit → /param-fuzz → /business-logic progression |
| **Missing skills** | Endpoint types (SQLi-eligible, financial logic, auth flows) with no matching skill invoked |

### Directive priority + alert dedup

When the QA agent injects a steering directive it takes over Smith's next action completely — the planner suppresses all `required`/`recommended` suggestions while a directive is active. QA alerts at medium/low urgency go to the dashboard only; only `high` urgency alerts surface in Smith's tool envelope to keep the model context lean.

**Content-based dedup** — an identical `(code, message)` alert is suppressed for 30 minutes after the first injection. Without this, persistent state (e.g. "553 cells lack tested_by") would re-surface every 2-minute cycle and Smith would burn turns acknowledging the same message it just answered. The cooldown resets the moment the message text changes (counts grow, condition flips), so escalations still land immediately.

**HUMAN_STEER nag** — free-form instructions from the operator are nagged on every tool call until Smith calls `session(action="qa_reply")` to acknowledge. This prevents Smith reading the steer once, deciding to act on the substance, and never closing the loop with a reply the human can see on the dashboard.

---

## Known assets vault

The MCP server auto-extracts authentication context into `session.json → known_assets`:

| Key | Populated from |
|---|---|
| `credentials` | A 2xx POST to an auth-looking URL with a `username + password` body is recorded as a working credential pair. |
| `auth_tokens` | Any JWT-shaped string (`eyJ…`) found in response bodies or request `Authorization` headers is captured with timestamp + source URL. |
| `auth_endpoints` | Login endpoints discovered above are stored with their method + body template. |

`session(action='recovery')` surfaces an `auth_context` block at the top of the recovery brief listing the most recent credentials, tokens, and endpoints — Smith uses these instead of marking auth-protected injection cells as `tested_clean` on 401 (which is now rejected at the server).

**Missing-auth warning** — every `http_request` returning 401/403 with **no auth** in the request (no `Authorization`, no `Cookie`, no `X-Api-Key` / `X-Auth-*` / `X-Session-*` header, no `?token=`-style query parameter) gets an `AUTH_MISSING` envelope warning telling Smith exactly which JWT to attach on retry.

> ⚠️ **Note:** `known_assets` stores harvested credentials and JWTs in cleartext in `session.json`, which the dashboard serves. Treat `session.json` — and the dashboard — as sensitive, and see [production-isolation.md](production-isolation.md) for how to contain that exposure.

---

## Resume & recall a prior engagement

A stopped or finished scan is reusable work. Snapshot it into a durable **engagement store**, then pick up where you left off instead of re-testing from scratch:

```bash
python3 scripts/build_engagement_digest.py     # → engagements/<name>/ : digest.md + resume.json + assets/coverage/findings
```

- **Resume** — start a new scan and ingest the store: it merges the prior creds / tokens / endpoints, re-registers the endpoints, and **trust-skips the already-tested cells** so effort goes to what's left.
  `/pentester scan target.com resume=engagements/<name>`  (or `resume=auto` to match the store by target)
- **Recall** — `report(action="recall", data={query:"…"})` keyword-searches the prior corpus mid-scan: findings, saved PoCs, raw tool outputs, **and the agent's own prior notes and decisions** — *"have I reasoned about this endpoint / tech / error before?"* — each hit tagged with its source. Pass `path:"engagements/<name>"` to search one store.

Trust-and-skip assumes an unchanged target; use `mode=context` to load prior results as advisory context without skipping. Both build on the per-engagement event stream (see [training-data.md](training-data.md)), so the more you scan, the more prior context each new engagement can draw on.

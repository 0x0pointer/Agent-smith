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

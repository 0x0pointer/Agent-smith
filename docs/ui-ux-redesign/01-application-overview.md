# 01 — Application Overview

> Phase 1 deliverable. AS-IS understanding of the product before any redesign. No source was changed to produce this.

## What Agent-Smith is

Agent-Smith is an **autonomous penetration-testing platform**. An operator points it at an authorized
target (a website, API, host, or local codebase); an AI agent ("Smith") plans and runs the test —
recon, scanning, exploitation, coverage tracking, triage — and reports what it finds. The dashboard
is the **operator's cockpit**: it is where a human launches scans, watches the agent work in
real time, reviews and adjudicates findings, approves the actions the agent is not allowed to take
alone, and reads the audit trail afterward.

This is a **security operations tool for professionals** (pentesters, AppSec engineers, red teams).
That framing drives every design decision: high information density, restraint, semantic colour used
sparingly, and trust/auditability over flash. It is explicitly **not** a consumer product and must not
read as a "hacker/Matrix/neon" toy.

## Who uses it, and what they need from the UI

| User | Primary job on the dashboard | What they need |
|------|------------------------------|----------------|
| **Operator / pentester** | Launch a scan, watch it, steer it, approve gated actions, end it | Fast situational awareness; a clear "what needs me now" surface; low-friction launch |
| **Reviewer / AppSec** | Triage findings, read evidence, adjudicate severity, export | Dense but scannable findings; full evidence + PoC per finding; trustworthy severity |
| **Lead / stakeholder** | See posture across scans and apps; read the report | Cross-scan overview; app grouping; headline risk numbers |

The UI already reflects a real insight: it separates a **platform scope** (cross-scan: Home, Scans,
All findings, Apps, Knowledge) from an **open-scan scope** (one run: Findings, Coverage, Tool Results,
Operator Actions, Skills, World Model, Timeline, Logs, Session Log). Preserving that two-level model is
a hard constraint for the redesign.

## Architecture & tech stack (and why)

- **Backend:** Python, **FastAPI**. `core/api_server/` exposes **67 routes** across
  `routes/*.py` (findings, coverage, scan state, platform/runs, graph, etc.).
- **Control plane (multi-run):** `control_plane/` — the dashboard POSTs `/api/runs`; an
  **orchestrator** spawns a per-run worker (an AI client: opencode / claude / codex) that drives the
  scan through the MCP tool server. Per-run state is persisted to a DB snapshot and read back
  **run-scoped** by a bearer token (operator token → platform scope; run token → that run).
- **Frontend:** **server-rendered Jinja2** (`index.html` includes `tabs/*.html` partials) +
  **vanilla JavaScript, no framework** (**19 JS modules** in `dashboard/js/`, hand-wired, each tab a
  module) + a **mature CSS-variable design system** (`dashboard/css/dashboard.css`, **3245 lines**,
  one file). Assets are cache-busted with `?v=N`.
- **Live updates:** pages poll (the open-scan header shows "Live · refreshes every 5 s"). There is no
  SPA router — `switchTab(name)` shows/hides server-rendered partials client-side.
- **Diagrams:** the force-directed World-Model graph is rendered client-side; Mermaid kill-chain
  flowcharts were deliberately **removed** from the findings/detail views (replaced by a lightweight
  linear step renderer) to kill a server-side headless-Chrome render hang.

### Why it's built this way (respect the constraints)

The no-framework, server-rendered choice is deliberate and appropriate: the tool ships inside a
security product, runs locally, and must stay dependency-light and auditable. **The redesign must not
propose a React/Vue/Svelte rewrite or a heavy component library** without compelling justification —
evolution over revolution. The existing design-token system is good raw material (see
`04-design-system-analysis.md`); the work is to extend and tighten it, not replace it.

## The redesign's job in one line

Keep everything that makes Agent-Smith a trustworthy operator cockpit on desktop, and fix the places
where it **breaks below 560px, overflows horizontally, or fails accessibility** — without adding a
framework or diluting the information density professionals rely on.

# 03 — Functional Inventory (the baseline to preserve)

> The functional contract. Every item here must survive the redesign at functional parity or better.
> Derived from the live dashboard, `dashboard/tabs/*.html` (16 partials), `dashboard/js/*.js`
> (19 modules), and `core/api_server/routes/*.py` (67 routes).

## Two navigation scopes (preserve this model)

The left rail has two groups:

- **PLATFORM** (cross-scan, operator token): Home · Scans · All findings · Apps · Knowledge
- **OPEN SCAN** (one run, run token): Findings · Coverage · Tool Results · Operator Actions · Skills ·
  World Model · Timeline · Logs · Session Log

A persistent top bar carries the **SCAN switcher** (active runs only) and **+ New Scan**. The open-scan
tabs only populate once a scan is opened; the rail explains this ("Open a scan to see its findings,
coverage and logs here.").

## Page-by-page functional contract

### Home (platform)
- Hero: **"What do you want to test?"** → target input + **Start a scan** (the primary entry point).
- Authorization reminder ("Only test systems you are authorized to test.").
- 4 KPI tiles: **Active scans**, **Need you**, **Open findings** (with critical/high split), **Apps tested**.
- **Running now** panel (live) + **Needs you** panel (operator-action queue).
- **Most serious findings** list (severity badge, title, target, relative time) → links to detail.

### Scans (platform)
- **Active** section (running runs) + **History** table.
- Filter by target/scan-ID; depth + sort selectors; status chips (all / complete / stopped).
- Table columns: **Target · Status · Findings** (severity-count chips) **· Platform · Model · Scan type ·
  Started · Scan ID · Open**. (Platform/Model/Scan-type were added recently — preserve them.)

### All findings (platform) & Findings (open-scan)
- KPI row: total + per-severity counts (Critical/High/Medium/Low/Info) + a severity-proportion bar.
- **Group by** (severity / …) and **Sort** (Confirmed first / …) selectors; **Export**.
- **Verification** filter ("ALL 21") + a "What do the verification labels mean?" disclosure.
- Findings rendered as **cards grouped by severity**, each: severity badge, verification badge
  ("NOT YET RE-TESTED"), **NEW** tag, title, summary, target URL, tool chip, timestamp, CWE chip.
- Card → **finding detail** (`/finding/{id}`).

### Finding detail / dossier (`/finding/{id}`)
- Header: severity + verification + triage state; title; target; tool; CVE/CWE; first-seen.
- **Business impact** callout.
- **Description**, **Evidence** (with Copy evidence), **Escalation leads**.
- **Exploit chain(s)**: linear step renderer — ordered finding-name boxes → MITRE technique labels →
  terminal impact. (Replaced the removed Mermaid flowchart; preserve the linear form.)
- Right rail: Severity · Verification · Target · Tool · CVE · First seen · **Finding ID (copy)**;
  **Senior review** (reproducible, severity adjudication old→new, artifact, rationale); **PoC files**.
- "← All findings" back link; live refresh.

### Coverage (open-scan)
- Scan status header (shared across open-scan tabs): **Target · Coverage N/M · Cost · Scan status ·
  Agent status**; a **phase stepper** (Exploitation → Coverage sweep → Synthesis → Done);
  **Instruct Smith · Complete Scan · Force stop**; plain-language status line.
- **Coverage matrix**: endpoint × parameter × injection-type cells. Status chips: **Tested · Vulnerable ·
  N/A · Skipped · Pending** + "N endpoints · M confirmed cells". Empty state explains when it fills.

### World Model (open-scan)
- Graph header: node/edge counts + type legend (finding, primitive, host, endpoint, param, credential,
  token, tech).
- **Force-directed labeled-property-graph** canvas: layout toggles (Tree/Radial/Force), source filter,
  Untested/Bridges toggles, Fit; click a node/edge to inspect properties.
- **Proposed kill-chains** (graph-derived): per candidate, severity + ordered step boxes + terminal +
  rationale.
- **Deepen next** (highest-value findings) + **High-value untested** (value-ranked endpoints).

### Apps (platform)
- Targets grouped by host/app, each with a findings summary and a **Scan history** entry point.

### Knowledge, Tool Results, Operator Actions, Skills, Timeline, Logs, Session Log
- **Operator Actions**: the human-in-the-loop queue — gated approvals, setup gates, wishlist. The count
  badge ("Operator Actions (1)") and the "Needs you" surfaces must stay in sync.
- **Skills**: coverage of the skill workflows run for this scan ("16/36").
- **Tool Results / Logs / Session Log / Timeline**: the audit trail — raw tool output, chronological
  agent activity, decision log. Non-negotiable for a security tool.
- **Knowledge**: cross-engagement notes/recall.

## Cross-cutting states that must be designed for (not just the happy path)

- **Empty** ("No active scans", "Nothing mapped yet", "Nothing needs you right now").
- **Running / live** (polling, "refreshes every 5 s", progress).
- **Stopped / complete** (terminal; triage runs after stop).
- **Needs-you / intervention** (HIR: the agent is paused waiting on a human; must be unmissable).
- **Error / auth-missing** (401/403, token expired).

## Critical interactions to preserve

Launch a scan · switch the active scan · open a scan into the open-scan scope · **Instruct Smith**
(steering) · advance phase (A/B/C) · **Complete / Force stop** · approve an operator action · adjudicate
a finding's severity · copy evidence / finding ID / PoC path · export findings. Every one of these is a
load-bearing workflow; parity is mandatory.

# 05 — UI/UX Audit

> Page-by-page, framed as **Preserve / Refine / Restructure / Replace**. Every claim is grounded in a
> screenshot under `screenshots/` or a token in `dashboard/css/dashboard.css`. Regression risks are
> called out because functional parity is mandatory.

## How to read this

- **Preserve** — works; do not touch beyond token hygiene.
- **Refine** — right structure, fix the details (spacing, contrast, truncation, state).
- **Restructure** — layout/flow needs rework to hold up (esp. responsive).
- **Replace** — the current approach doesn't serve the job; rethink.

## What's genuinely good (preserve first — the redesign protects these)

- **Findings page** (`findings__1440x900`): severity-grouped cards, a strong KPI row
  (21 / 14 crit / 3 high / 3 med / 1 low / 0 info) + a severity-proportion bar, Group/Sort/Export,
  a Verification filter. This is a **model security-findings view** — dense, scannable, honest. Preserve.
- **Finding dossier** (`finding-detail__1440x900`): Business impact → Description → Evidence (with copy)
  → Escalation leads → linear Exploit chains, plus a right rail with metadata, **Senior review**
  (severity adjudication old→new with rationale + artifact) and **PoC file paths**. Exactly what a
  reviewer needs. Preserve the structure.
- **World-Model graph** (`world-model__1440x900`): a real force-directed labeled-property-graph
  (172 nodes / 1256 edges, typed legend, layout toggles) with **graph-derived Proposed kill-chains** and
  **Deepen next / High-value untested**. Genuinely differentiating. Preserve the capability (fix the
  layout — see below).
- **Home hero** (`home__1440x900`): "What do you want to test?" + target input is an unambiguous primary
  action; KPI tiles + "Running now"/"Needs you"/"Most serious findings" give fast situational awareness.
- **Scans table** (`sessions__1440x900`): clean, with the new **Platform / Model / Scan type** columns.
- **The design-token system** itself (see `04`).

## Page-by-page

### Home — Refine
- **Preserve:** hero, KPI tiles, the three panels, most-serious-findings list.
- **Refine:** the "Open findings" KPI tile has a red left-accent while its neighbors don't — inconsistent
  emphasis; make accent rules systematic. On mobile, the single-column reflow is good **except the
  non-collapsing rail** (see `06`).
- **Regression risk:** "Need you" count must match Operator Actions and the open-scan "Needs you" badge —
  these have drifted before; keep them from one source.

### Scans — Refine
- **Preserve:** active/history split, filters, status chips, the new columns.
- **Refine:** the **Model** column still shows the raw id `agent-smith` for historical runs — opaque to a
  human (it's a local vLLM alias). Show a friendly label + the raw id on hover/secondary line.
- **Restructure (mobile only):** the history table is wide; below the tablet tier it needs a card/stacked
  row layout, not a squeezed table.

### Findings / All findings — Refine
- **Preserve:** the whole severity-grouped card model.
- **Refine:** **color-contrast (85 axe nodes, serious)** — the muted summary text and some chips fail AA
  on the card surface; fix at the token tier. The **"Confirmed first" / "By severity"** native selects
  are unstyled vs. the rest of the system — align them. **Low severity renders in the accent green**
  (`--sev-low == --green`) — give Low its own token so severity colour stays meaningful.
- **Restructure (mobile):** 3-col → **1-col** at the phone tier (currently 2-col at 390px — too tight).

### Finding detail — Refine
- **Preserve:** the dossier structure and the **linear exploit-chain** renderer (correct call replacing
  the Mermaid flowchart).
- **Refine:** in the chain step boxes the **finding-name is clipped with no ellipsis**
  ("Werkzeug Debug Console Exposed with Secret Toke…" just hits the edge) — add `text-overflow: ellipsis`
  + a title tooltip, or let it wrap. The **right-rail Target URL breaks mid-word** ("cons␣ole") — use
  `overflow-wrap: anywhere` on URL fields. When a finding has **7 stacked chains**, the page is very long
  — consider collapsing all but the first, or a chain count with expand.
- **Regression risk:** the Senior-review adjudication block and PoC paths are load-bearing evidence —
  keep them verbatim and copyable.

### Coverage — Refine
- **Preserve:** the matrix model, status chips, phase stepper, the Skills-vs-matrix explainer.
- **Refine:** the shared **scan-status header** crams 5 stats + a stepper + 3 buttons on one row; on
  mobile the Target truncates and buttons crowd (see `06`). Make it wrap into labeled rows with a
  full-width action group. Clamp the oversized headings at the phone tier.
- **Restructure:** when the matrix is **populated**, verify it scrolls within its own container (a
  horizontally-scrollable table region) rather than pushing the page wide like World-Model does.

### World Model — Restructure (highest-impact)
- **Preserve:** the graph, the typed legend, layout toggles, Proposed kill-chains, Deepen-next.
- **Restructure:** this page **overflows horizontally at every viewport** (1629px at 1440; see `06`). The
  **kill-chain node boxes are fixed-width monospace and don't wrap**; the bottom **two-column panel never
  stacks**. Make node boxes wrap/truncate-with-title, give the graph a fluid/responsive canvas, and stack
  the bottom panels below the tablet tier. This is the single biggest layout defect in the product.

### Apps / Knowledge / Tool Results / Operator Actions / Skills / Timeline / Logs / Session Log — Refine
- **Preserve:** all audit-trail and human-in-the-loop surfaces (non-negotiable for a security tool).
- **Refine:** apply the same mobile-nav + contrast + table-to-card treatment uniformly; ensure
  **Operator Actions** (the HIR/approval queue) is the most visually prominent "needs-you" state
  everywhere it surfaces.

## Cross-cutting issues (fix once, everywhere)

| Issue | Severity | Where | Fix tier |
|-------|:--------:|-------|---------|
| No mobile navigation (rail never collapses) | High | all pages < 560px | Restructure |
| World-Model horizontal overflow | High | World Model (all widths) | Restructure |
| color-contrast fails AA (axe 85 nodes; impeccable 38 + 6 gray-on-color — two tools agree) | High (a11y) | Findings + sitewide muted text (`#9b98b8`) | Refine (token) |
| **HIR panel text fails AA (2.8–3.8:1)** — the most safety-critical state | High (a11y) | `#hir-panel` (intervention-required) | Refine |
| Cramped padding (70) + tiny 11px text (43) — density overshoot | Medium | chips/pills/metadata, mobile | Refine |
| `--sev-low == --green` collision | Medium | severity everywhere | Refine (token) |
| Duplicate `--danger` / `--sev-critical` | Low | finding cards | Refine (token) |
| Chain-box text clipping, URL mid-word breaks | Medium | finding detail | Refine |
| Status-header cram on mobile | Medium | open-scan pages | Refine |
| Fixed top-end type on narrow screens | Low–Med | all | Refine (token) |
| Native selects unstyled | Low | findings/scans controls | Refine |
| 4.2MB first-paint payload (~2.9MB unused JS, 182KiB unused CSS, unminified) | Medium | all pages | Refine (build) |

**Performance (Lighthouse 13.6.0):** desktop Perf **61** — FCP 3.6s / LCP 4.0s / TTI 4.1s on a 10ms
server, so the cost is **client payload, not the backend**. All 19 JS modules + the full 3245-line
stylesheet load on first paint regardless of the active tab (~2,952 KiB unused JS, 182 KiB unused CSS).
Fix without a framework: minify assets, purge unused CSS, and defer/lazy-load per-tab JS modules. a11y
on the home shell is 100 (Lighthouse) — the contrast failures live on the authenticated data pages the
axe-via-Playwright run reached.

## Regression guardrails for later phases

- Keep the **two-scope nav model** (platform vs. open-scan) and the **run-token scoping**.
- Keep **no framework** — extend the Jinja partials + vanilla JS + the token system.
- Preserve **every audit-trail and HIR surface** and every interaction in `03`'s "critical interactions".
- Any new radius/colour must be a **token** (the stylesheet has a token-only test that will fail on
  hard-coded values).

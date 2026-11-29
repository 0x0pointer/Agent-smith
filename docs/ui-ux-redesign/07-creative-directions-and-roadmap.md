# 07 — Creative Directions & Roadmap

> Candidate directions for Phase 2 (concepts + human selection) and a prioritized, evidence-backed
> opportunity backlog. **No production source is changed in Phase 1.** These are proposals to choose
> from, not decisions.

## Guiding principle (unchanged)

**Evolution over revolution.** Agent-Smith is a trustworthy operator cockpit with a real design system
and a strong findings/dossier/graph core. The redesign protects that and fixes the edges — mobile,
overflow, contrast — without a framework swap or a density downgrade.

## Three candidate directions for Phase 2

Each keeps the server-rendered Jinja + vanilla-JS + token architecture. They differ in *how far* the
visual language moves.

### Direction A — "Tighten" (lowest risk)
Keep the current look; fix only the audited defects. Collapse the rail to a drawer below 560px; fix
World-Model overflow; pass AA contrast; Low gets its own token; findings go 1-col on phones. No new
visual language.
- **Pros:** fastest, zero regression surface, ships the real fixes. **Cons:** doesn't elevate the
  product's feel; "good enterprise tool" stays "good enterprise tool".

### Direction B — "Operator Console" (recommended)
Direction A **plus** a deliberate pass on the flat-enterprise language the code is already moving toward
(the `--surface` flat-theme block, glow killed). Systematize elevation (border-led), make accent rules
consistent (reserve green for CTA/success, severity hues for severity only), introduce a proper mobile
nav pattern (drawer + a compact "needs-you" bar), and give the open-scan status header a real responsive
layout. Polishes the cockpit into something that reads as a premium security console without changing
what anything *is*.
- **Pros:** meaningfully better feel + all fixes; still low regression. **Cons:** more design review.

### Direction C — "Workbench" (highest ambition)
Direction B **plus** structural moves: a persistent "needs-you" action bar across scopes, a collapsible
right-rail inspector pattern reused by Findings/World-Model/Coverage, and a responsive data-table
component (table→cards) used everywhere. Larger surface, larger payoff, more to get wrong.
- **Pros:** most coherent long-term system. **Cons:** biggest scope; needs careful parity testing.

**Recommendation:** present all three in Phase 2; **lead with B**. It captures every must-fix and raises
the ceiling without betting the product on a restructure.

## Prioritized opportunity backlog (P0 → P2)

Ranked by (user impact × evidence) ÷ risk. P0 = must fix; all are evidence-backed.

### P0 — correctness / accessibility / broken layout
1. **World-Model horizontal overflow** (1629px @ 1440, broken at every width). Wrap/truncate kill-chain
   node boxes; stack the bottom two-column panel; fluid graph canvas. *Evidence: `_capture-report.json`
   `horizontalOverflow`; `world-model__*`.*
2. **Mobile navigation** (rail never collapses < 560px; labels clipped to "Hor/Sca/…"). Add a sub-560px
   tier + drawer/hamburger; reclaim ~50px. *Evidence: every `*__390x844` / `*__320x568`.*
3. **Color-contrast AA** — **two tools agree** (axe: 85 serious nodes; impeccable: 38 low-contrast + 6
   gray-on-color). Raise muted/dim text + chip contrast at the token tier (`#9b98b8`/`#8683ad`).
   *Evidence: `_capture-report.json`, `impeccable-rendered.json`; detail in `08`.*
   - **3a. HIR panel contrast (important sub-item):** the Human-Intervention-Required panel — the most
     safety-critical state — has text at **2.8–3.8:1** (`#hir-panel`). Fix its text/gradient to clear AA.

### P1 — clarity / polish with clear evidence
4. **Findings 1-column on phones** (currently 2-col @ 390px). *Evidence: `findings__390x844`.*
5. **Open-scan status header responsive** (Target truncates; buttons crowd on mobile). Wrap into rows +
   full-width action group. *Evidence: `coverage__390x844`, `findings__390x844`.*
6. **Finding-detail text handling**: ellipsis + tooltip on clipped chain-box titles; `overflow-wrap`
   on URL fields (the "cons ole" break); collapse all-but-first chain when many. *Evidence:
   `finding-detail__1440x900`.*
7. **Severity-token hygiene**: give Low its own token (free the green); collapse `--danger` /
   `--sev-critical`. *Evidence: `dashboard.css` lines 10, 19–22, 639.*
8. **Model-name legibility** in Scans (`agent-smith` raw alias → friendly label + raw on hover).
   *Evidence: `sessions__1440x900`.*

### P2 — systemic consistency
9. **Clamp top-end type** at the phone tier (oversized headings on narrow screens).
10. **Style native selects** to match the system (Group/Sort/Depth controls).
11. **Responsive table→card** pattern for Scans history (and reuse for other wide tables).
12. **Consistent KPI-tile accent** rules (Home's lone red-accented tile).
13. **Shrink first-paint payload** — Lighthouse desktop Perf **61**; 4.2MB first paint, ~2.9MB unused JS,
    182KiB unused CSS, assets unminified (all 19 JS modules + full CSS load upfront). No framework needed:
    minify + purge unused CSS + defer/lazy-load per-tab JS. *Evidence: `screenshots/lighthouse-home*.report.json`.*

## Optional tooling to add for Phase 2 (operator decision)

All verified to exist on npm; none installed into the agent's config yet:
- **Context7 MCP** (`@upstash/context7-mcp` 4.9.1) — live library docs; useful during implementation.
  Needs MCP-config registration + a session reconnect.
- **Chrome DevTools MCP** (`chrome-devtools-mcp` 1.14.0) — overlaps the Playwright harness already built;
  optional.
- **Design skills** (`ui-ux-pro-max-cli`, `impeccable`, `taste-skill`) — third-party; their installers run
  on the user's machine and their content becomes agent instructions, so they need operator consent and
  load only at the **next session start** (i.e. install as Phase-2 prep, ideally after inspection).

## Phased delivery outline (for later authorization — not started)

| Phase | Scope | Gate |
|-------|-------|------|
| **2** | Build 2–3 interactive concepts (Directions A/B/C) on a **copy** of the dashboard; human selects one | human selection |
| **3** | Implement the chosen direction in production (`dashboard/`), P0→P1→P2, with parity tests green | all `03` interactions pass; axe clean; no overflow at any viewport |
| **4** | Independent QA audit (re-run `capture.js`; diff screenshots + axe; verify every `03` workflow) | zero functional regressions |
| **5** | Design governance: fold the tokens + breakpoint tiers + a responsive-table/nav pattern into documented, reusable rules | stylesheet token-test + a responsive smoke test in CI |

## Acceptance criteria the redesign must meet (carry into Phase 3 QA)

- **Zero horizontal overflow** at all 9 viewports (re-run `capture.js`; `horizontalOverflow` empty).
- **axe: zero serious/critical violations** on Home, Findings, Finding-detail, Coverage, World-Model at
  desktop **and** mobile.
- **Usable navigation at 320px** (a real mobile nav, no clipped labels).
- **Functional parity**: every interaction in `03-functional-inventory.md` still works; every audit-trail
  and HIR surface preserved.
- **No framework added**; all new colours/radii are tokens; the stylesheet token-test stays green.

## STOP

Phase 1 ends here. Await human review and explicit authorization before building Phase 2 concepts or
touching production dashboard source.

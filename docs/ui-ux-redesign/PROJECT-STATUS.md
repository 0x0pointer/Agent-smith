# UI/UX Redesign — Project Status

> Living status doc. A fresh Claude session should read this first to resume without losing context.

**Application:** Agent-Smith — autonomous penetration-testing platform (dashboard at `http://127.0.0.1:7777`).
**Repo:** `/Users/gibson/agent-smith` (branch `main`).
**Guiding principle:** evolution over revolution. Preserve & improve the existing product; functional parity or better; desktop→mobile all mandatory.

## Phase tracker

| Phase | Scope | Status |
|------|-------|--------|
| **1** | Discovery, tooling, AS-IS analysis (no production source changes) | **COMPLETE** |
| **2** | Interactive design concepts + human selection | **COMPLETE — Concept E approved** |
| **3** | Production implementation (Concept E) | **IN PROGRESS** — on branch `redesign/phase3-concept-e` |
| 4 | Independent QA audit + refinement | not started |
| 5 | Permanent design governance | not started |

## Phase 3 — production implementation (Concept E), in progress

**Approved concept:** **E — NullPointer Command** (C's command-console layout in the real
nullpointer.studio brand: site palette, brand fonts Chakra Petch/Outfit/IBM Plex Mono, logo, dark +
light). Documented in `09-concept-comparison.md`. No hybrid. **Branch:** `redesign/phase3-concept-e`
(never main; no merge without explicit authorization).

**Launch the dashboard to review progress:** the control plane / dashboard runs at
`http://127.0.0.1:7777` (operator token required for data). Static CSS/JS/fonts are read live from
`dashboard/`; CSS changes need the `?v=NN` cache-buster bumped (template `dashboard/index.html`).

**Operator chose (a) Full structural restructure** to the command layout. Full implementation detail in
`10-phase3-implementation.md`.

### Milestones — all implemented, committed & browser-verified (branch not merged)

| Milestone | Commit |
|-----------|--------|
| **Identity foundation** — brand fonts vendored (air-gapped/CSP-safe), gradient canvas, Low-severity/contrast token fixes | `92f0839d` |
| **Findings → dense table** (the E signature; preserves all behaviour) | `d6ec982c` |
| **World-Model overflow fix** (Phase-1 P0) | `3adb374e` |
| **Viewport meta** → real mobile responsiveness (the true root cause of the Phase-1 mobile failures) | `b9308233` |
| **HIR-panel contrast** (Phase-1 P0 — the most safety-critical state) | `5b07be2f` |
| **Mobile nav hamburger drawer** (<=720px) | `361fe068` |
| **Production light mode + theme toggle** (dark brand rail + light workspace, persisted) | `2cec8698` |

**Verified:** `✓ zero horizontal overflow` across **2 themes × 9 viewports × 6 pages (108 combinations)**;
findings table filters/sort/group intact; theme toggle flips + persists; mobile drawer opens/closes; HIR
legible; all three brand fonts load under the page CSP.

**Deferred / follow-ups (documented in `10`):** persistent right inspector (the `/finding/<id>` dossier
page already serves drill-down); all-findings platform table consistency; full hardcoded-colour light
audit; pre-existing template a11y items; cross-engine (Firefox/WebKit) + a formal final polish pass.

**Verification artifacts:** `screenshots/phase3/<label>/` (git-ignored — real scan data).
Re-capture: `OP_TOKEN=<token> node docs/ui-ux-redesign/tooling/phase3-capture.js <label> <WxH>`.

---

**Phase 2 (reference, complete):** interactive concepts only — **no production app source modified**. **Approval gate is OPEN:** awaiting the operator to pick A / B / C / a hybrid / further refinement before Phase 3 (production implementation). Do **not** modify `dashboard/` or `core/` until a direction is approved.

## Phase 2 — delivered (await selection)

Three high-fidelity **interactive** prototypes + a comparison app, all dev-only under `concepts/` (never shipped):

- **Concept A — Evolution** (sidebar · cards · refined indigo · light+dark) — the current product with every Phase-1 fix.
- **Concept B — Modern** (top bar + ⌘K · issue list · near-black premium · light+dark) — Linear/Vercel/Raycast.
- **Concept C — Command** (icon rail + status strip + inspector · dense table + coverage heatmap · slate-navy · dark) — Grafana/Datadog.
- **Concept D — Command (current theme)** (C's exact layout, but in the current indigo/green identity + a light mode) — added at the operator's request.
- **Concept E — NullPointer Command** (C's layout in the real nullpointer.studio brand: exact site palette, brand fonts Chakra Petch/Outfit/IBM Plex Mono, the NullPointer logo; dark-only) — added at the operator's request.

All three render the **same 6 pages + workflows + sanitized data** (fair comparison): Overview, Scans, Findings, Finding detail, Coverage, World Model + the app shell + a New-scan dialog. Built on the real stack (HTML + CSS tokens + vanilla JS, no framework). Verified: **zero horizontal overflow** at 1440/768/390/320; impeccable `detect` gate A:4 / B:0 / C:3 (residual = intentional severity rails + one 11px label); 2 refinement passes each.

**Launch:** `python3 docs/ui-ux-redesign/concepts/serve.py` → review app at **http://127.0.0.1:8900/review/** (full commands + URLs in `concepts/README.md`).

**Deliverables:** `concepts/review/` (Single + Compare A/B/C, viewport + theme switch, rationale, open-in-window) · `concepts/prototype/` (the 3 concepts) · `concepts/screenshots/` (66 concept PNGs + AS-IS baselines + review + interactive states) · `09-concept-comparison.md` (scored matrix + recommendation) · `concepts/README.md`.

**Recommendation (see `09`):** a **hybrid anchored on A** (A's structure + Phase-1 fixes, B's surface craft + typography + ⌘K, C's opt-in dense views: findings table toggle, coverage heatmap, persistent inspector). Pure picks: B for premium reposition, C for a power-operator console, A for lowest-risk ship.

**Your choice unlocks Phase 3:** reply with A / B / C / a hybrid (name the elements) / or refinements, and I'll document the approved concept as the authoritative visual reference. A hybrid request → I build it as a 4th interactive concept first.

## Deliverables (this folder)

- `PROJECT-STATUS.md` — this file.
- `01-application-overview.md` — purpose, users, architecture, tech stack, why it's built this way.
- `02-tooling-and-capabilities.md` — design/test tooling that's actually available vs. requested (honest).
- `03-functional-inventory.md` — pages, routes, workflows, states (the baseline to preserve).
- `04-design-system-analysis.md` — tokens, type, color, spacing, elevation, motion.
- `05-uiux-audit.md` — Preserve / Refine / Restructure / Replace, page-by-page opportunities, regression risks.
- `06-responsive-audit.md` — the 9-viewport audit + evidence.
- `07-creative-directions-and-roadmap.md` — candidate directions, prioritized opportunities, acceptance criteria.
- `08-design-linter-findings.md` — impeccable `detect` results, adjudicated (real / corroborated / context-FP / brand).
- `screenshots/` — baseline captures (desktop/tablet/mobile) + axe results.
- `tooling/` — project-scoped Playwright + axe harness (NOT an app dependency).

## Installed / activated capabilities

- **node** v25.8.1, **npx** 11.11.0 (present).
- **Playwright** 1.49.1 + **@axe-core/playwright** 4.10.1 — installed project-scoped under `tooling/` (chromium). Screenshots, the responsive viewport matrix, automated accessibility (the session's Chrome MCP proved unreliable on this origin — stale cache + stripped Authorization header).
- **Lighthouse** 13.6.0 + **pa11y** 10.0.0 — installed project-scoped. Lighthouse run → desktop Perf **61**, a11y **100** (shell), Best-Practices 96, SEO 90; surfaced a real 4.2MB/2.9MB-unused-JS payload finding. (Reports in `screenshots/lighthouse-home*.report.json`.)
- **Anthropic design skills available in this environment:** `artifact-design`, `dataviz`, `artifact-diagramming`, `artifact-capabilities`.
- **Design skills (Group C) — INSTALLED into `~/.claude/` (inspected first; repo untouched):** `ui-ux-pro-max-cli` (7 skills), `taste-skill` (7 flattened `taste-*` variants), `impeccable` (skill + 5 agents + deterministic offline 62-rule `detect` linter + global hooks, kept per operator). **All loaded in-session** (design, ui-styling, ui-ux-pro-max, design-system, brand, slides, banner-design, impeccable, taste-*). Full detail + the hooks decision in `02-tooling-and-capabilities.md`.
- **MCP servers (verified to exist, not yet wired):** `chrome-devtools-mcp` 1.14.0 + `@upstash/context7-mcp` 4.9.1 — need MCP-config registration + session reconnect; recommended as Phase-2 prep.

## Hard constraints carried into every phase

- The platform is a **security operations tool** — enterprise/financial-institution appropriate. No hacker/Matrix/neon aesthetics. Restrained, high information density, semantic colour used sparingly.
- Preserve: real-time agent status, findings + severity + evidence, coverage matrix, attack chains, cost/budget, human-approval (HIR) + operator-action workflows, scope/authorization, audit trail.
- Server-rendered Jinja + **vanilla JS (no framework)** + a mature CSS-variable design system. Do **not** propose a framework/large library swap without compelling justification.

## Phase 1 — done

All seven analysis docs written (`01`–`07`), backed by machine-checked evidence:

- **66 screenshots** across 9 viewports + 3 finding-detail sizes → `screenshots/`.
- **`screenshots/_capture-report.json`** — overflow measurements + axe results.
- Harness: `tooling/capture.js` (Playwright 1.49.1 + axe 4.10.1, project-scoped). Re-runnable.

### Top findings (full detail in `05`/`06`)

- **P0** World-Model overflows horizontally at **every** viewport (1629px @ 1440) — fixed-width
  kill-chain boxes + a non-stacking two-column panel.
- **P0** No mobile nav — the sidebar never collapses below 560px (labels clip to "Hor/Sca/…"); there is
  no breakpoint under 560px at all.
- **P0** Color-contrast fails WCAG AA — **two tools agree**: axe **85 serious nodes** + impeccable **38
  low-contrast / 6 gray-on-color**, systemic in the muted-text tokens. New sharp sub-finding: the
  **HIR (intervention-required) panel — the most safety-critical state — fails AA at 2.8–3.8:1**.
  (Design-linter detail in `08-design-linter-findings.md`.)
- **P1** Findings is 2-col at 390px (should be 1-col); open-scan status header crams/truncates on mobile;
  finding-detail chain boxes clip and URLs break mid-word; `--sev-low == --green` collides with the CTA.
- **Preserve:** the token system, the severity-grouped Findings view, the finding dossier, the
  World-Model graph + kill-chains, the two-scope nav, no-framework architecture.

## Next steps (await authorization)

1. **Human review** of `01`–`07` + screenshots.
2. On approval → **Phase 2**: build 2–3 interactive concepts (Directions A/B/C in `07`) on a copy; pick one.
3. **STOP is in effect** — no production dashboard source changes until Phase 2 is authorized.

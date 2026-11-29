# 08 — Design-Linter Findings (impeccable `detect`)

> A second, **independent, deterministic** evidence layer, added in the same non-invasive spirit as the
> Playwright/axe/Lighthouse work. Tool: `impeccable` 4.12.0 `detect` (62 offline rules — AI-slop tells,
> WCAG contrast, typography, spacing, motion). **Findings are adjudicated**, not dumped — a generic
> linter flags conventions that are correct in a dense security-ops tool, so each class is marked
> **Real / New / Context-FP / Brand-judgment**. Raw JSON: `screenshots/impeccable-{static,rendered}.json`.

## How it was run

- **Static** (`dashboard/css/dashboard.css` + `dashboard/tabs/`): 33 findings.
- **Rendered-DOM** (real rendered home + findings, CSS inlined via `tooling/snapshot.js` to avoid the
  live-poll navigation timeout that also defeated Lighthouse's URL mode): **214 findings**.
- A direct live-URL scan timed out (same 5s-poll/never-idle cause as Lighthouse) — the rendered-DOM
  snapshot is the higher-fidelity substitute.

## Headline new finding (Real — important)

**The HIR (Human-Intervention-Required) panel fails WCAG AA contrast.** `div#hir-panel` uses an orange
gradient with low-contrast text: **`#f97316` on `#81391c` = 3.0:1**, **`#8683ad` on `#6c2f1d` = 2.8:1**,
`#8683ad` on `#4d201f` = 3.8:1 (need 4.5:1). This is the **most safety-critical state in the product** —
the agent is paused waiting for a human decision — and its text is the hardest to read. Fix the panel's
text colours (or darken the gradient) to clear AA. *Not clearly surfaced by the axe node-count; the
linter gave exact ratios.* → promote to **P0** alongside the general contrast fix.

## Corroborates the existing audit (Real)

| Linter rule | Count | Confirms (from `05`/`06`) |
|-------------|------:|---------------------------|
| `low-contrast` | 38 | the **axe 85-node WCAG-AA contrast** finding — now with exact ratios + the HIR panel |
| `gray-on-color` | 6 | the muted-text token problem: **`#9b98b8` on `#2d2b55` / `#1a1840`** (i.e. `--text-muted` on raised/card surfaces) |
| `dark-glow` | 6 (+2 static) | "**finish the flat-theme direction**" — residual colored glow shadows (e.g. `setup-gates.html`) contradict the flat-enterprise block that already killed `--green-glow` |

Two independent tools (axe + impeccable) agreeing on the contrast problem makes it the most defensible
fix in the whole audit.

## New, worth a targeted pass (Real-ish — adjudicate per instance)

- **`cramped-padding` (70)** — the largest class. Specific hits: `cmd-phase-pill` (phase-stepper pills),
  `pf-empty` (empty-state panels) with content flush to the border. Some tightness is intentional density
  in an ops tool; 70 instances says a chunk are genuinely too tight (matches the "squeezed metadata" seen
  in the mobile screenshots). Do a padding pass on chips/pills/metadata, especially at the phone tier.
- **`tiny-text` (43)** — 11px body text (the `--fs-2xs` token). Defensible for dense table heads/badges,
  but 43 instances below the 12px readability floor is overuse — keep 11px for true labels, lift
  body/metadata to ≥12–14px.

## Adjudicated context false-positives (document the reasoning — do NOT "fix")

- **`side-tab` (25 rendered / 31 static)** — the severity **left-rails** (`.finding-card.sev-*`,
  `.dossier-sev-*`). A generic linter reads a left accent bar as AI-slop, but in a findings UI the
  severity rail is an **established convention** (GitHub/Linear/Sentry) and a functional affordance. Keep
  it. (It does, however, re-flag line 639's `--danger` vs `--sev-critical` token duplication already in
  `04` — tidy the token, keep the rail.)
- **`pulsing-dot` (10)** — `#status .dot` (live-refresh), `.activity-dot`, `.qa-dot`. impeccable's own
  rule says reserve pulse for **real liveness** — which these are tied to. Correct usage, not decoration.
  (Minor: verify they stop animating when a scan is not live, so they don't imply motion while idle.)
- **`shape-assembled-illustration` (8)** — large multi-colour inline SVGs (~937×752, 15 fills). These are
  the **World-Model force-directed graph** (functional data-viz), not placeholder art. FP.

## Brand judgment call (not a defect — Phase-2 decision)

- **`ai-color-palette` (2)** — purple/violet-on-dark flagged as a "generic AI UI" tell. The product's
  identity **is** indigo/purple (`--bg #13112e`, `--purple #7b78ff`). Not a bug, but a legitimate
  question for Phase 2: does the palette read as a distinctive security console, or as the default-AI
  look? Pairs with the `04` note that `--sev-low` collides with the accent green. Operator's call.
- Minor copy-tone advisories (`em-dash-overuse` 1, `aphoristic-cadence` 1, `all-caps-body` 2 — short
  eyebrow labels, borderline) — noted, low value.

## Net effect on the roadmap

- **Promotes contrast to unambiguous P0** (two tools agree) and **adds the HIR panel** as a specific,
  important P0 target.
- **Adds a padding/type-density pass** (cramped-padding + tiny-text) as P1/P2.
- **Reinforces** finishing the flat-theme direction (dark-glow).
- Everything else is adjudicated as context-appropriate or a Phase-2 brand decision — i.e. the linter did
  **not** expand the defect list with noise; it sharpened the fixes already identified.

> Still Phase 1: this is analysis only. No production source changed.

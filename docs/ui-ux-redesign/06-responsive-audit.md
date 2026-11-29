# 06 — Responsive Audit (9-viewport evidence)

> Machine-measured, not eyeballed. Source: `tooling/capture.js` →
> `screenshots/*.png` + `screenshots/_capture-report.json`. Run against the live dashboard
> (run `run-bf21a170`, target `http://104.248.201.7:30081`).

## Viewport matrix

| Class | Viewports tested |
|-------|------------------|
| Desktop | 1920×1080, 1440×900, 1280×800 |
| Tablet | 1024×768 (landscape), 768×1024 (portrait) |
| Phone | 430×932, 390×844, 360×800, 320×568 |

## Headline results

### 1. Horizontal overflow on the open-scan workspace — EVERY viewport (serious)

`_capture-report.json` `horizontalOverflow` (document scrollWidth vs. viewport):

| Viewport | scrollWidth | Overflow |
|----------|-------------|----------|
| 1440×900 | **1629px** | +189px |
| 1280×800 | **1629px** | +349px |
| 1024×768 | **1473px** | +449px |
| 768×1024 | **1096px** | +328px |
| 360×800 | **1473px** | huge |
| 320×568 | **1473px** | huge |

**Source:** the **World-Model** page. Two culprits, both confirmed in the screenshots
(`world-model__*.png`):
- **Proposed kill-chain rows** use fixed-width **monospace node boxes** (full finding titles +
  "authenticate with the leaked credentials/token →") that **do not wrap or truncate** — they set a
  floor on page width (~1629px) regardless of viewport.
- The bottom **"Deepen next" / "High-value untested" two-column** layout **never stacks**; the
  right column is pushed into dead space on narrow screens.

Even at desktop widths (1440/1280) the page overflows — this is not only a mobile bug. **Highest-impact
responsive fix.**

### 2. The sidebar never collapses — no mobile navigation (critical)

Across **all** phone and small-tablet captures (`home__390x844`, `coverage__390x844`,
`findings__390x844`, …) the left rail stays a **fixed ~50px strip with the labels clipped** to "Hor",
"Sca", "All fin", "Ap", "Knowl", "World", "Time", "Lo", "Sessio". It is unusable as navigation and it
steals ~50px of an already-narrow content column. Root cause: **no breakpoint below 560px** and no
hamburger/drawer/bottom-nav pattern (see `04-design-system-analysis.md`).

### 3. Findings grid: 3 → 2 columns on phones, never 1 (moderate)

`findings__390x844` shows the card grid at **2 columns on a 390px phone**. Two finding cards side-by-side
at 390px force 3-line title wraps and squeezed metadata. It should collapse to **1 column** at the phone
tier. Desktop (3-col) and the KPI row are good — the grid just needs a final breakpoint.

### 4. Open-scan status header crams onto one line (moderate)

The shared scan-status header (**Target · Coverage · Cost · Scan · Agent**) stays a single row on
mobile; the **Target URL truncates** ("http://104.248.201.7:3…") and the phase stepper + action buttons
(Instruct Smith / Complete Scan / Force stop) crowd together (`coverage__390x844`, `findings__390x844`).
Needs to wrap into stacked rows and let the actions become a full-width button group.

### 5. Fixed-size hero/heading type on narrow screens (minor–moderate)

With no clamp at the top of the type scale, the 24–32px headings and body copy on Coverage render very
large relative to a 390px column (`coverage__390x844` — "Coverage" + the matrix description fill the
screen). Clamp `--fs-2xl`/`--fs-3xl` and section intros at the phone tier.

## Per-page responsive scorecard

| Page | Desktop | Tablet | Phone | Worst issue |
|------|:-------:|:------:|:-----:|-------------|
| Home | ✅ | ✅ | ⚠️ | non-collapsing rail; otherwise reflows well (single column) |
| Scans | ✅ | ✅ | ⚠️ | wide history table; rail |
| Apps | ✅ | ✅ | ⚠️ | rail |
| All findings / Findings | ✅ | ✅ | ⚠️ | 2-col at 390px should be 1-col; rail |
| Coverage | ✅ | ✅ | ⚠️ | status-header cram; heading scale; rail |
| Finding detail | ✅ | ✅ | ⚠️ | chain-box clipping (see audit); rail |
| **World Model** | ⚠️ | ❌ | ❌ | **horizontal overflow at every width**; graph + kill-chains don't reflow |

✅ good · ⚠️ usable but flawed · ❌ broken

## Accessibility (axe, WCAG 2.0 A/AA)

| Page | Viewport | Violations |
|------|----------|-----------|
| Home | 1440 / 390 | **0** |
| Findings | 1440 | **1 serious — color-contrast, 85 nodes** |
| Findings | 390 | **1 serious — color-contrast, 85 nodes** |

The contrast failure is **systemic** (muted/dim text tokens + chips on card surfaces), identical at
desktop and mobile → fix at the token level, not per-card.

## Fix priority (responsive)

1. **World-Model overflow** — wrap/truncate kill-chain node boxes; stack the bottom two-column panel;
   make the graph canvas fluid. (Fixes overflow at all widths.)
2. **Mobile navigation** — add a sub-560px tier; collapse the rail into a drawer/hamburger (or bottom
   nav), reclaim the ~50px.
3. **Color-contrast token fix** — raise muted/dim text + chip contrast to AA.
4. **Findings 1-col** at the phone tier.
5. **Scan-status header** wrap + full-width action group on mobile.
6. **Clamp top-end type** at the phone tier.

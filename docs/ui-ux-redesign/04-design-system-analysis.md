# 04 — Design System Analysis

> The existing tokens, type, colour, spacing, and motion — extracted verbatim from
> `dashboard/css/dashboard.css` (3245 lines, single stylesheet). This is good raw material; the
> redesign extends and tightens it rather than replacing it.

## Verdict up front

Agent-Smith already has a **real, coherent design-token system** — not ad-hoc CSS. Colours, type scale,
spacing, and radii are all tokenised on `:root`, a flat dark theme overrides a subset lower down, and
severity has dedicated semantic tokens. The system is the project's biggest UI asset. The problems are
at the **edges**: a severity/accent colour collision, duplicate tokens for one semantic, a contrast
failure, and **no tokens or breakpoints for small screens**.

## Colour

### Core palette (from `:root`)

| Token | Value | Role |
|-------|-------|------|
| `--bg` | `#13112e` | app background (deep indigo) |
| `--bg-card` | `#1a1840` | card surface |
| `--bg-raised` | `#2d2b55` | raised surface |
| `--bg-deep` | `#0d0b20` | deepest wells (inputs, code) |
| `--text` | `#e8e6f0` | primary text |
| `--text-muted` | `#9b98b8` | secondary text |
| `--text-dim` | `#8683ad` | tertiary/eyebrow text |
| `--green` | `#5bf29b` | accent / success / primary CTA |
| `--purple` | `#7b78ff` | links, info, secondary accent |
| `--border` | `rgba(123,120,255,0.22)` | hairlines |

A **flat theme block** (line ~1466) overrides `--surface #191735`, `--surface-2 #211f45`, tightens the
border alpha, and kills the logo glow (`--green-glow: transparent`) — a deliberate move away from glow
toward a flatter, more enterprise look. Good direction; finish it (see audit).

### Severity semantics

| Token | Value |
|-------|-------|
| `--sev-critical` | `#ff4d4f` |
| `--sev-high` | `#fa8c16` |
| `--sev-medium` | `#faad14` |
| `--sev-low` | `var(--green)` → `#5bf29b` |
| `--sev-info` | `var(--purple)` → `#7b78ff` |

**Two issues flagged here, fixed in the audit:**
1. **`--sev-low` == `--green` == the primary-CTA/success colour.** Low-severity findings render in the
   exact green used for "Start a scan" and success states. Severity colour should be reserved; this
   dilutes it. Low deserves its own muted token (e.g. a desaturated teal/slate).
2. **Duplicate red tokens.** `.finding-card.sev-critical` uses `var(--danger)` while dossier/rail use
   `var(--sev-critical)`. Two tokens for one semantic → drift risk. Collapse to `--sev-critical`.

## Typography

- **Stack:** `--font-display` / `--font-body` = `ui-sans-serif, system-ui, -apple-system, "Segoe UI",
  Roboto, …` (system sans — fast, no web-font load); `--font-mono` = `ui-monospace, "SF Mono", Menlo,
  Consolas, …` (used heavily for targets, IDs, payloads, chain boxes — appropriate for a security tool).
- **Scale (rem):** 11 / 12 / 13 / 14 / 16 / 20 / 24 / 32px via `--fs-2xs … --fs-3xl`, with semantic
  aliases (`--fs-page`, `--fs-section`, `--fs-title`, `--fs-body`, `--fs-label`, `--fs-data`). Clean,
  restrained, well-commented. **Preserve as-is.**
- Gap: the scale is **fixed** — headings don't step down on small screens, so a 24–32px hero at 390px
  eats the viewport (visible on the mobile Coverage capture). Add fluid/clamped sizes at the top end.

## Spacing, radius, elevation

- **Spacing:** `--sp-1…6` = 4 / 8 / 12 / 16 / 20 / 24px. Consistent 4px base. Good.
- **Radius:** `--r-sm 4` · `--r-md 6` · `--r-lg 10` · `--r-pill 999`. (Note: the token system is strict —
  a prior change that hard-coded `3px` broke a stylesheet-token test. Any new radius must use a token.)
- **Elevation:** primarily borders + flat surfaces rather than shadows — consistent with the enterprise
  intent. Keep elevation border-led; avoid reintroducing glow.

## Motion

Minimal and restrained (live-poll content swaps, hover states). Appropriate — a security cockpit should
not animate gratuitously. Any motion added in the redesign should respect `prefers-reduced-motion` and
stay functional (state transitions, not decoration).

## Breakpoints — the structural gap

Media queries exist at **560 / 720 / 820 / 860 / 900 / 1100 / 1200 / 1350px**. Everything is
`max-width` (desktop-first). **There is nothing below 560px** — no phone tier. This single fact explains
most of the responsive failures in `06-responsive-audit.md`: below 560px the layout is just the 560px
layout squeezed, and the sidebar never becomes a mobile nav.

## Accessibility baseline (axe, machine-checked)

- **Home:** 0 violations at desktop and mobile. Clean.
- **Findings:** **1 serious violation — `color-contrast`, 85 nodes**, at both 1440px and 390px. The
  muted/dim text tiers (`#9b98b8`, `#8683ad`) and some chips/badges fall below WCAG AA 4.5:1 on the card
  surfaces. This is the highest-priority a11y fix and is systemic (token-level), not per-component.

## What to preserve vs. change (design-system scope)

**Preserve:** the token architecture, the type scale, spacing/radius scale, system-font stack, mono for
data, border-led elevation, the flat-theme direction, severity hues for critical/high/medium.

**Change:** give Low its own token (free the green); collapse `--danger`/`--sev-critical` duplication;
raise muted-text contrast to pass AA; add a **sub-560px breakpoint tier** and clamp the top of the type
scale; tokenise a mobile-nav pattern.

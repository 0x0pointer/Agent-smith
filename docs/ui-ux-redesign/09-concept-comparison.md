# 09 — Concept Comparison, Recommendation & Hybrid Guidance (Phase 2)

> Evaluation of the three high-fidelity prototypes. All three render the **same pages, workflows and
> sanitized data** (`prototype/data/fixtures.js`) so the comparison is fair. Evidence: the interactive
> review app (`review/`), the screenshot set under `concepts/screenshots/`, zero-overflow capture report,
> and the impeccable design-linter gate (A:4, B:0, C:3 residual — all adjudicated below).

## The directions in one line

| | A — **Evolution** | B — **Modern** | C — **Command** | D — **Command (current theme)** |
|---|---|---|---|---|
| Reference | today's dashboard, refined | Linear / Vercel / Raycast | Grafana / Datadog | C's layout, current identity |
| Navigation | left sidebar → drawer | top bar + ⌘K → drawer | icon rail + status strip + inspector | same as C |
| Findings view | severity **cards** | refined **issue list** | dense **table** | dense **table** |
| Density | comfortable | cozy / airy | compact (max) | compact (max) |
| Identity | refined indigo/dark | near-black premium, 1 accent | slate-navy ops, cyan signal | **current indigo + green** |
| Themes | dark + light | dark + light | dark only | **dark + light** |

> **Concept D** was added after the first three at the operator's request: it is **Concept C's exact
> ops-console layout** (rail + status strip + right inspector + dense table + coverage heatmap) but in
> **Agent-Smith's current indigo/green identity instead of C's slate-navy/cyan**, and it adds the
> **light mode C doesn't have**. So the density/workflow scores mirror C; it differs only in palette
> (no new identity to adopt) and in offering a light theme. Both themes pass the AA + impeccable gate.
>
> **Concept E — NullPointer Command** was added next: Concept C's layout rendered in the **real
> NullPointer Studio brand pulled from nullpointer.studio** — the exact site palette (`#13112e` /
> `#5bf29b` / `#7b78ff`), the brand type system (**Chakra Petch** display, **Outfit** body, **IBM Plex
> Mono** data), the NullPointer logo in the rail, and a subtle starfield. Dark-only (the brand is).
> Where D approximates the current colours with system fonts, **E is the genuine on-brand article** —
> the strongest pick if the goal is "ship the power console looking unmistakably like a NullPointer
> product with zero identity work." C / D / E are the same direction; the choice among them is purely
> identity: C = new slate-navy/cyan, D = current colours + light mode, **E = the real brand, dark.**

## Scored matrix (5 = best for this product)

| Criterion | A · Evolution | B · Modern | C · Command |
|---|:---:|:---:|:---:|
| Preserves existing functionality | **5** | 4 | 4 |
| Visual quality | 4 | **5** | 4 |
| Information hierarchy | 4 | **5** | 4 |
| Workflow efficiency (power users) | 4 | 3 | **5** |
| Information density | 4 | 3 | **5** |
| Mobile usability | 4 | **5** | 3 |
| Accessibility (AA, verified) | 4 | **5** | 4* |
| Component consistency | 4 | **5** | 4 |
| Implementation complexity (5 = easiest) | **5** | 3 | 2 |
| Performance | 5 | 5 | 5 |
| Maintainability | **5** | 4 | 3 |
| Regression risk (5 = lowest) | **5** | 3 | 2 |
| Suitability for the audience | 4 | 4 | **5** (power) / 3 (new users) |
| **Total (of 65)** | **57** | **52** | **50** |

\*C is AA-clean but **dark-only** — it drops the light theme the other two offer. All three cleared the
automated gate: axe/Lighthouse + impeccable `detect` (A 4, B 0, C 3; residual = the severity left-rail
convention + one 11px label, adjudicated as intentional, matching the Phase-1 production audit).

## Reading the matrix (honest trade-offs, not a popularity contest)

- **A wins on the operational criteria** — preservation, implementation cost, maintainability, regression
  risk — because it is the current product with every Phase-1 defect fixed. It is the **safe, high-confidence
  path**: all the P0/P1 wins (AA contrast incl. the HIR panel, collapsing mobile nav, no overflow, 44px
  targets, Low-severity token, flat theme) with the least to re-learn or re-test.
- **B wins on craft** — visual quality, hierarchy, consistency, mobile, accessibility. It is the **brand
  statement**: it makes Agent-Smith feel like a premium, distinctive product. The cost is a larger build
  and the airy centered layout trades some raw desktop density on the busiest pages.
- **C wins on power** — density, workflow efficiency, situational awareness. It is the **operator's
  console**: the persistent status strip + inspector + dense table/heatmap put the most signal on screen.
  The cost is the steepest learning curve, dark-only, and the highest implementation + regression risk
  (persistent inspector, new table/heatmap components).

The scores are close on purpose — none is strictly dominant. The right pick is a **strategy choice**:
lowest-risk improvement (A), premium repositioning (B), or power-operator console (C).

## Recommendation

**Primary recommendation: a hybrid anchored on Concept A**, i.e. ship A's structure and low-risk path,
upgraded with B's surface craft and C's power views:

1. **Base = A (Evolution).** Keep the two-scope sidebar→drawer nav, severity-grouped findings, the
   dossier, and the full Phase-1 fix set. This honours the project's "evolution over revolution"
   principle and keeps regression risk low.
2. **Adopt B's visual language.** Pull in B's refined surfaces (near-black option, hairline borders, soft
   **neutral** elevation), precise negative-tracking typography, the single-accent discipline (green =
   CTA only; severity hues reserved), and the ⌘K command affordance. This raises the ceiling without
   changing what anything *is*.
3. **Offer C's power views as opt-in.** Add a **findings density toggle** (cards ⇄ dense table), the
   **coverage heatmap**, and an **optional persistent inspector** on the open-scan pages — available to
   power operators, not forced on everyone. Keep the always-visible status strip idea from C for the
   open-scan header.

This hybrid captures A's safety, B's craft, and C's density, and it stays a no-framework,
token-driven evolution of the real codebase.

**If a single pure concept is preferred instead:**
- Choose **B** for the strongest first impression and broadest appeal (premium reposition).
- Choose **C** if the near-exclusive audience is power operators running long engagements and density
  trumps approachability.
- Choose **A** for the fastest, lowest-risk ship with no repositioning.

## Elements worth stealing from each (for any hybrid you request)

| From | Take |
|---|---|
| **A** | sidebar two-scope nav, card findings for scannability, the dossier layout, the whole Phase-1 fix set |
| **B** | surface/elevation language, typography, accent discipline, ⌘K, the clean issue-list for dense sets, light theme |
| **C** | persistent status strip, right inspector, dense findings table, coverage heatmap, real-time-monitoring framing of the graph |

Tell me any combination (e.g. "A nav + B type/colour + C inspector + C coverage heatmap") and I will build
that hybrid as a 4th interactive concept, refine it, screenshot it, and bring it back for approval.

## Implementation-complexity estimate (rough, for planning)

| | New CSS | New components | Backend/JS | Relative effort |
|---|---|---|---|---|
| A | token + responsive refactor of existing CSS | none new | minimal (nav drawer) | **S** |
| B | new surface system, top-bar + ⌘K, list view | command palette, list | small | **M** |
| C | dense table, heatmap, inspector, status strip | table, heatmap, inspector | moderate (inspector state) | **L** |
| **Hybrid (recommended)** | A refactor + B surfaces | density toggle, optional inspector, heatmap | small–moderate, incremental | **M**, shippable in stages |

## Known prototype limitations (see also README)

- Prototypes are **front-end only**, rendering sanitized fixtures — no real backend, auth, or live data.
- Interactions marked **`demo`** (Instruct Smith, Export, Start scan, Review) are simulated; navigation,
  findings filter/group, scans search, the new-scan dialog, theme toggle and mobile drawer are **real**.
- The World-Model graph is a representative static force-layout (deterministic), not the live D3 graph.
- C is dark-only; AS-IS in the review tool is shown via Phase-1 baseline screenshots (the live
  authenticated dashboard cannot be safely embedded), with a link to the live instance.

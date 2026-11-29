# Phase 2 — Interactive Design Concepts

Three high-fidelity, **interactive** design concepts for the Agent-Smith dashboard, plus a review app to
compare them. **Dev-only** — this folder is served by a throwaway static server and is never part of the
production app (nothing here is imported by `dashboard/` or `core/`).

## Launch (exact commands)

```bash
# from the repo root
python3 docs/ui-ux-redesign/concepts/serve.py        # serves on http://127.0.0.1:8900 (pass a port to change)
```

Then open:

| What | URL |
|---|---|
| **Design review app** (start here) | http://127.0.0.1:8900/review/ |
| Concept A — Evolution | http://127.0.0.1:8900/prototype/?concept=a#/overview |
| Concept B — Modern | http://127.0.0.1:8900/prototype/?concept=b#/overview |
| Concept C — Command | http://127.0.0.1:8900/prototype/?concept=c#/overview |
| Concept D — Command (current theme) | http://127.0.0.1:8900/prototype/?concept=d#/overview |
| Concept E — NullPointer Command | http://127.0.0.1:8900/prototype/?concept=e#/overview |

**Shared online version (for the group):** published as a private, link-shareable Claude artifact —
https://claude.ai/artifact/JZ1ecLMWjRRpo9pi87Xfpz (the self-contained bundle lives in `online/`).

Routes (append to any prototype URL): `#/overview` · `#/scans` · `#/findings` · `#/finding/f-03` ·
`#/coverage` · `#/world`. Theme: add `&theme=light` (A and B only). Example:
`…/prototype/?concept=b&theme=light#/finding/f-03`.

## The review app lets you

- Switch **AS-IS (current) / A / B / C**, and **Single** vs **Compare A/B/C** (side-by-side).
- Switch **page** and **viewport** (Desktop 1440 / Tablet 768 / Mobile 390 / 320) at **true breakpoints**
  (iframes are set to the real CSS width and scaled to fit — not a shrunk desktop screenshot).
- Toggle **Dark / Light** (A, B).
- Read each concept's **Rationale**, and **Open ↗** any prototype in its own full browser window.
- AS-IS is shown via Phase-1 baseline screenshots (the live authenticated dashboard can't be safely
  embedded) with a link to the live instance at `127.0.0.1:7777`.

## What's real vs simulated

**Real / interactive:** page navigation, findings severity-filter + group, scans search, the New-scan
dialog (open/close/fields), theme toggle, mobile hamburger drawer, responsive reflow, hover/focus states.

**Simulated (marked `demo` in the UI):** Instruct Smith, Export, Start scan, Review/approve, Complete /
Force stop — these do not perform real actions. The data is sanitized fixtures; there is no backend, auth,
or live scan. The World-Model graph is a representative deterministic layout, not the live graph.

## Layout

```
concepts/
  serve.py                 dev-only static server (documented above)
  review/                  the comparison app (index.html, review.css, review.js)
  prototype/
    index.html             shell — injects the chosen concept's assets from ?concept=
    app.js                 shared render engine (router + pages + interactions)
    base/base.css          concept-agnostic reset, icons, severity mapping, a11y floors
    data/fixtures.js       shared sanitized data (same for all concepts)
    concept-a|b|c/         tokens.css + layout.css + concept.js (the design system per concept)
  screenshots/             rendered captures: <concept>/<page>/<viewport[-theme]>.png, asis/, review
  capture-concepts.js      Playwright capture harness (re-runnable)
  README.md                this file
```

## Re-capture screenshots

```bash
# server must be running
cd docs/ui-ux-redesign/concepts && node capture-concepts.js a,b,c     # 66 PNGs + _concepts-report.json
```

## Status

Phase 2 awaiting selection. See `../09-concept-comparison.md` for the comparison matrix + recommendation,
and `../PROJECT-STATUS.md` for the approval gate. No production source has been modified.

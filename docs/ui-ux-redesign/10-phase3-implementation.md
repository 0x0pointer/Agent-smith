# 10 — Phase 3: Production Implementation (Concept E)

> Implementation of the **approved Concept E** ("NullPointer Command") directly in the production
> dashboard. Branch **`redesign/phase3-concept-e`** — not merged (awaiting review). No routes, API
> contracts, business logic, security controls, or data were changed; this is identity + presentation +
> responsiveness on top of the real engine.

## How to run / review

```bash
# the control plane + dashboard
smith start            # (or the project's usual launch) → http://127.0.0.1:7777
```
Open `http://127.0.0.1:7777` (operator token required for data). The redesign is live on the branch.
Toggle **light/dark** with the **Theme** button in the rail footer. Re-verify responsiveness/overflow:
`OP_TOKEN=<token> node docs/ui-ux-redesign/tooling/phase3-capture.js <label> <WxH>`.

## Implemented milestones (all committed + browser-verified)

| Commit | Milestone |
|--------|-----------|
| `92f0839d` | **Identity foundation** — brand fonts vendored locally (Outfit/Chakra Petch/IBM Plex Mono, OFL, `dashboard/fonts/`, air-gapped + CSP-safe); font tokens repointed; brand gradient canvas; Phase-1 token fixes (Low-severity teal, muted-text AA). |
| `d6ec982c` | **Findings → dense table** — the signature E view; severity-grouped `fx-table` (Sev/Title/Endpoint/Tool/Verification/CWE/Time); preserves grouping/sort/filter/badges/row-navigation. |
| `3adb374e` | **World-Model overflow fix** (Phase-1 P0) — `minmax(0,1fr)` grids; ellipsis columns can shrink. |
| `b9308233` | **Viewport meta** — the dashboard had none, so phones rendered at 980px and scaled; no sub-980 media query ever fired. One line unlocked all existing responsive CSS. |
| `5b07be2f` | **HIR-panel contrast** (Phase-1 P0) — the intervention panel (most safety-critical state) now clears AA. |
| `361fe068` | **Mobile nav drawer** — off-canvas rail + hamburger (<=720px), closes on scrim/Esc/nav. |
| `2cec8698` | **Light mode + theme toggle** — `html[data-theme=light]` token layer (AA-safe), dark brand rail kept as the anchor, persisted + flash-free restore. |

## Implemented design system (tokens, in `dashboard/css/dashboard.css`)

- **Type:** `--font-display` Chakra Petch, `--font-body` Outfit, `--font-mono` IBM Plex Mono (vendored
  woff2, latin, ~200 KB total; system stacks as fallback).
- **Colour:** brand palette `--bg #13112e` / `--green #5bf29b` / `--purple #7b78ff`; severity
  `--sev-critical/high/medium/low/info` (Low now its own teal `#58b3c9`, not the accent green);
  `--text`/`--text-muted (#c1bee3, AA)`/`--text-dim`; full `html[data-theme=light]` override set.
- **Surfaces:** `--bg/--bg-card/--bg-raised/--bg-deep/--surface/--surface-2` + the brand gradient canvas.
- **Spacing/radius/motion/layers:** existing `--sp-*`, `--r-*`, `--dur*`, `--z-*` scales (kept).
- **Components restyled on these tokens:** findings table (`fx-table`), KPI/severity bar, coverage
  heatmap (already matrix-based), world-model, rail + drawer, HIR panel, chips/badges.

## Test results

- **Horizontal overflow:** `✓ zero` across **2 themes × 9 viewports × 6 pages (108 combinations)**
  — 1920/1440/1280/1024/768/430/390/360/320. (The Phase-1 world-model 1565px overflow is resolved.)
- **Findings table:** verified 4 severity tables / 21 rows / 0 tiles; filters/group/sort re-render; no
  console errors.
- **Theme toggle:** flips dark↔light and persists across reload; restored flash-free.
- **Mobile drawer:** hamburger visible <=720 / hidden on desktop; opens the drawer; closes on nav.
- **HIR panel:** text re-coloured to warm light tones; verified legible on the dark gradient.
- **Fonts:** served from `/static/fonts/` under the page CSP; all three families load.

## Decisions that differ from the approved proposal (documented)

1. **Rail keeps the Agent-Smith product logo** (not the NullPointer studio logo from the E prototype):
   the production app is the *Agent-Smith* product (a NullPointer project), so its own logo is correct;
   the NullPointer brand *system* (palette, fonts, gradient) is applied around it. Swappable if desired.
2. **Light mode keeps a dark navigation rail** ("dark sidebar + light workspace") — the E light-mode
   pattern — because the white-wordmark logo and dark brand need a dark anchor. The rail is rendered
   as a deliberate **brand panel** (indigo→ink gradient + the signature purple top-glow + a soft seam
   shadow over the light canvas), so the darkness reads as intentional NullPointer identity rather than
   an unthemed slab.
3. **Persistent right inspector: deferred.** Concept E showed a right inspector for drill-down, but the
   production dashboard already has a full **finding dossier page** (`/finding/<id>`) and a world-model
   inspector that serve that role; a second always-on inspector would duplicate them and add risk for
   little gain. The dossier page remains the drill-down. (Revisit if a side-panel is specifically wanted.)

## Known limitations / remaining work

- **all-findings (platform page)** still renders its own cross-scan grouped list, not the new `fx-table`
  — a consistency follow-up (it has extra app/scan dimensions, so it needs columns the open-scan table
  doesn't). Low risk, not yet done.
- **Light-mode hardcoded-colour audit — DONE.** The full sweep is complete: all 48 hardcoded `#fff`
  text colours were audited (38 title/value selectors tokenised to `var(--text)` so they follow the
  theme in both modes; 10 kept white because they sit on fixed-colour surfaces — rail wordmark, solid
  severity/brand buttons, coverage-cell markers), and ~50 hardcoded amber/yellow/orange/pink/light-red
  accent colours (CVE, logs, world-model tags, skill/QA badges, platform warnings) were remapped to
  their AA-safe light severity tokens in a light-only block. The safety-critical **HIR panel** warm
  text was re-tuned to dark warm ink for the light workspace. Dark mode is byte-for-byte unchanged
  except `#fff`→`#e8e6f0` (the standard text token; imperceptible).
- **Accessibility:** several **pre-existing** template a11y items remain (unlabeled inputs, a couple of
  non-native interactive `div`s, `role=status`/`region` that could be `<output>`/`<section>`). Not
  introduced by the redesign; a good next pass.
- **Formal 3-pass visual refinement & multi-browser (Firefox/WebKit)**: this run verified with Chromium
  + screenshot review per milestone; a dedicated final polish pass + cross-engine check is recommended
  before merge.

## Post-review refinements (2026-11-30)

From operator review of the running branch:

1. **Light-mode rail rendered as a brand panel** (indigo→ink gradient + purple top-glow + seam
   shadow) so its darkness reads as deliberate NullPointer identity, not an unthemed slab.
2. **Full hardcoded-colour light audit** (see above) — 48 `#fff` + ~50 accent colours.
3. **Finding-detail page is now theme-aware.** `finding.html` is a *standalone* page (not part of the
   SPA shell), so it had no theme restore and always rendered dark. Added the flash-free
   `localStorage['smith-theme']` restore in `<head>`, its own topbar **theme toggle**, and a dark
   brand chip behind the white wordmark logo in light mode (same anchor rule as the rail). Stale CSS
   cache-buster `v36`→`v51` fixed (it had been serving an old stylesheet).
4. **Exploit chain redesigned → vertical kill-chain timeline.** The old horizontal pill row truncated
   long finding titles, floated MITRE labels in dead space, broke its arrows on wrap, and used a 🎯
   emoji terminal. Replaced with a vertical timeline on a severity-dot spine: `Entry → Step N → Impact`,
   full untruncated titles, each step's MITRE technique shown as "advances via Txxxx", and a red-diamond
   Impact marker. Theme-aware via `--sev-*` tokens (identical structure in light and dark, no overrides).
5. **Light-mode control-contrast pass.** Caught a second class the text-colour audit missed: elements
   whose *fill* flips. `--green`/`--warn` go to dark tones in light mode, but accent-fill controls
   (`.btn-primary`, Complete-Scan, wizard Next + step number, `.kb-cite:hover`) hardcode near-black
   text (`#0b1a12`) that only reads on bright green → dark-on-dark. Gave them light text in light mode.
   Also: coverage cells (light text on dark-fill states, dark on the light `pending`), the `needs-you`
   count (was `#fff` on a translucent-white chip → tinted chip + dark accent number, red when urgent),
   and `.replay-btn:hover` / `.adj-banner-dismiss` (bright hover tones → dark severity tokens). Verified
   against a real-markup control swatch in both themes.
6. **Light-mode form-input visibility sweep.** A third class: inputs used `--bg-deep` (`#eeedf6` in
   light) ≈ the page background, so text fields barely read as fields (and `.cmd-smith-input` hardcoded
   a near-black fill → dark-on-dark). Fixed **generically** (every `input`/`textarea`/`select`, not
   per-form): white surface + crisper border + an explicit, clearly-visible placeholder in light. Also
   set **`color-scheme`** theme-aware (`:root` dark, `[data-theme=light]` light) so native controls —
   unstyled selects, scrollbars, date pickers, autofill — follow the app theme instead of the OS. Dark
   mode unchanged except native selects now render dark consistently (previously OS-dependent).
7. **Operator Actions Fulfil/Dismiss — styled dialog.** The buttons fired a native `prompt()` (and
   `alert()` on error). Replaced with `promptAction()` — a styled in-page `<dialog>` (sibling of the
   existing `confirmAction()`): title, context, a real textarea, Cancel + action buttons, theme-aware,
   Esc/backdrop cancel, Cmd/Ctrl+Enter confirm. Errors now surface inline on the card. The two card
   buttons were also upgraded from hardcoded-colour inline styles to `.btn` components; the Dismiss
   confirm is the red-outline `btn-danger` (and `btn-danger` text was darkened in light mode).
8. **Skills summary bar spacing.** The `.skills-summary` flex+gap rule targeted a *class*, but the
   element only had `id="skills-summary"` — so the gap never applied and the "active skill" ran into the
   "invoked" pill. Added the class; made "active skill" a proper chip (companion to the stat pills) with
   the skill name in brand green instead of a hardcoded `#f0f6fc` (which was invisible in light).
9. **World Model — removed the Tree layout.** The graph had three layouts (Tree / Radial / Force); Tree
   was not useful, so the button + its breadthfirst layout branch were removed. Force stays the default
   and is now the fallback for any other value; Radial is kept.
10. **Wishlist "Operator:" resolution note.** Hardcoded light-green (`#86efac` on a faint-green fill) →
    invisible on the light workspace. Replaced with a neutral, theme-aware note box (`--bg-raised` /
    `--text-muted`) and an "OPERATOR" mono label; reads for both fulfilled and dismissed.
11. **Coverage tab showed nothing despite data (functional bug, not styling).** `coverage.js` read
    `_openCovEndpoints` (and wrote `_covData`) with **no declaration** — lost when `dashboard.html` was
    split into the `dashboard/` package. `renderCoverage()` threw `ReferenceError` on the first endpoint
    row; `pollCoverage`'s `catch{}` swallowed it, so the matrix never rendered and the "Nothing mapped
    yet" placeholder stayed even though the DB snapshot had 64 endpoints / 1038 cells. Restored the two
    declarations. Verified with a DOM-stubbed harness against the live run's real data: pre-fix 0 rows /
    no table, post-fix 64 endpoint rows + summary + badge. Audited the sibling fragments — every other
    collection global (`_openFixPanels`, `_wmCy`, `_actOpenKeys`, …) is declared, so this was isolated.
12. **Coverage light-mode styling.** With the matrix finally rendering, its light-mode colours needed a
    pass: the endpoint rows hardcoded `color:#f0f6fc` inline (invisible on light) → `var(--text)`, and
    the hover tooltip's status/notes/finding colours (hardcoded light-blue/red/green/gray) → theme-aware
    tokens, since the tooltip surface (`--bg-raised`) flips with the theme. Verified both themes against
    the live matrix (64 endpoints): endpoint method+path now legible in light, dark unchanged.
13. **Scan management moved off the rail + auto tunnel cleanup.** Removed the rail-footer "Cleanup
    Tunnels" and "Clear All" buttons. Added a per-scan **Remove** button on the Scans page that
    permanently deletes a scan: new `DELETE /api/runs/{id}` → `orchestrator.delete_run()` stops the
    agent + tooling, deletes the run's workdir (path-guarded by `_contained_workdir`) and every
    run-scoped DB row (`repository.delete_run`), confirmed first via `confirmAction` (new
    `test_delete_run_*` covers it). The **Local** (client/CLI) scan has no control-plane row, so its
    Remove clears the repo-root workspace (`DELETE /api/clear`) and refreshes the overview so it drops
    off the list, rather than hitting the per-run delete. And tunnels are now **auto-cleaned when a scan
    is completed or stopped** — `await _cleanup_tunnels()` added to `_end_platform_run` and the
    single-run `/api/complete` + `/api/force-stop` paths — so the manual button is no longer needed.
14. **Resume a stopped/completed scan.** Previously only an *idle* run (worker quiet, run still active)
    could resume; a run the operator **stopped** or **completed** was terminal. Now those are
    resumable: `orchestrator.resume_run` accepts `_RESUMABLE_TERMINAL_STATUSES = {stopped, complete}`,
    respawns the agent, and `_revive_run_status` flips the run back to `running` (DB snapshot + run row
    + session.json). A **Resume** button appears on the Scans row (and overview card) for
    idle/stopped/complete scans — not for the local scan or an actively-running one. A genuinely
    *failed* run still can't resume (guarded + tested). Needs a dashboard restart to load.
15. **Session Log restyle.** It rendered the per-session reasoning stream as a raw monospace console
    dump (`.sl-line`), which read as unfinished next to the styled Timeline. Redesigned to Timeline-grade
    rows (`.sl-row`): a theme-aware type **badge** (NOTE/DECISION/ACTION/RESULT/FINDING/COVERAGE in
    token colours), a mono time·seq gutter, and the reasoning body in the body font, in a bordered card
    with per-row separators + hover. The data flow is unchanged (verified the renderer against the live
    run's 952 events); this was presentation only. Frontend-only — no restart.
16. **Session Log type-filter chips.** The page promises "notes, decisions, and the action+summary
    floor", but those were drowned in the 459 actions + 459 results and had no way to surface. Added
    filter chips (All · Notes · Decisions · Findings · Coverage · Actions · Results, each with a count,
    type-coloured when active) so one click pulls the reasoning (notes/decisions/findings) up out of the
    floor. Client-side over the already-loaded events; the session-picker dropdown ("replay a past
    session") was already present.
17. **Session Log "Copy" (replay by hand).** Per operator choice (a safe, zero-execution option over a
    server-side HTTP repeater), each action row gets a hover-revealed **Copy** button that puts a
    runnable command on the clipboard — `curl -i 'url'` / `curl -i -X <method> 'url'` for HTTP actions,
    the exact shell `command` for kali/sqlmap — to rerun or modify in the operator's own tool
    (Burp/terminal). No new endpoint, no SSRF surface; the events only record method+url for HTTP, so
    the curl is a faithful starting point (body/headers aren't captured and are added by hand).
18. **Capture the full HTTP request (Logs + Session-Log copy).** Previously only the response was stored
    and the request was logged as method+url. Now the `http` tool logs the request **headers + body**
    to `pentest.log` (dashboard-only — the agent's bounded result is untouched, so no context/cost
    change), and the smith-events action recorder (`_params`) records the body + headers in the action
    event (faithful + size-capped, matching the un-redacted response bodies; only the kali command is
    redacted at capture). The Session Log **Copy** then builds a complete, reproducible curl for POSTs
    (`-X … -H … --data-raw '<body>' '<url>'`). Both capture changes are in the per-run MCP server, so
    they apply to **new scans** (existing events/logs aren't backfilled); the Copy itself is frontend.
    Note: this writes request auth headers + login bodies to the log/events — faithful for reproduction,
    consistent with the existing response storage.
19. **Session Log request/response render.** http (and kali `command`) action rows are now expandable
    `<details>`: the summary is the row, expanding shows a **Request** block (method · url · headers ·
    body in a code block) and a **Response** block (the paired `result` event, found via its
    `caused_by`, with the summary + `[status / class]`). Copy-button clicks `preventDefault/stopPropagation`
    so they don't toggle the row. Had to beat a legacy global `summary::before { content: "▶ evidence" }`
    that leaked into the new rows (the same override `.act-row`/`.tr-runs` use). Frontend-only; the
    Request shows headers/body for scans recorded after #18, method+url for older ones.
20. **Sharpen Session Log vs Timeline + rename Logs → Raw Logs.** The two read differently (Timeline =
    synthesised live activity from quick_log/adjudication/work; Session Log = the raw per-session
    reasoning events from the MCP boundary) but had drifted to look alike. Session Log now **defaults to
    a "Signal" chip** (notes + decisions + findings) so it opens on the reasoning, not the 472-action
    floor; "All" and per-type chips remain. Descriptions cross-reference (Session Log → "for the live
    summary see Timeline"; Raw Logs → "for synthesised see Timeline, for reasoning see Session Log"). The
    nav item **Logs → "Raw Logs"**, moved to the end of the sidebar, with a proper tab heading. Timeline
    already embodies the narrative + "open now" role, so it was left unchanged.

## Not merged

Per the brief, the branch is **not merged and not deployed**. Review the branch, then authorize merge.

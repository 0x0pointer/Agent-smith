# 02 — Tooling & Capabilities (honest inventory)

> What was actually available in this environment vs. what the brief named. Nothing here is fabricated;
> where a requested capability does not exist, it is marked as such and a real substitute is named.

## Present and used

| Tool | Version | How it was used in Phase 1 |
|------|---------|----------------------------|
| **node** | v25.8.1 | runtime for the capture harness |
| **npx** | 11.11.0 | project-scoped installs |
| **Playwright** | 1.49.1 | screenshots, the 9-viewport responsive matrix, DOM overflow measurement |
| **@axe-core/playwright** | 4.10.1 | automated WCAG 2.0 A/AA accessibility checks (reached the authenticated findings page) |
| **Lighthouse** | 13.6.0 | performance / a11y / best-practices / SEO scores (installed + run — see results below) |
| **pa11y** | 10.0.0 | installed; a second a11y runner (needs a chrome-launch flag fix to run here — axe is authoritative) |
| **Chromium** (Playwright headless shell) | bundled | render engine for all captures, shared by Lighthouse |

### Lighthouse results (home shell, real — added after the first draft)

| Category | Mobile preset | Desktop preset |
|----------|:-------------:|:--------------:|
| Performance | 47 | **61** |
| Accessibility | 100 | — |
| Best Practices | 96 | — |
| SEO | 90 | — |

Honest reading: the mobile-preset FCP/LCP of ~24s is a **measurement artifact** — Lighthouse's default
slow-4G + 4×CPU throttling combined with the dashboard's 5s live-poll (the page never reaches
network-idle). The **desktop** numbers are representative of how operators actually use the tool:
**FCP 3.6s / LCP 4.0s / TTI 4.1s**, TBT 50ms, CLS 0.004. The server response is 10ms — the cost is
client-side payload. **Real, throttling-independent finding:** total transfer **4,276 KiB** with
**~2,952 KiB unused JavaScript** and **182 KiB unused CSS** on first paint, assets unminified — because
all 19 JS modules + the full 3245-line stylesheet load upfront regardless of the active tab. Added to
the audit/backlog as a performance opportunity.

All installed **project-scoped under `tooling/`** (its own `package.json` + `node_modules`). This is a
test harness, **not an application dependency** — it is isolated from `dashboard/` and `core/` and must
never be added to the product's runtime.

### Anthropic design skills available here (used for guidance)

`artifact-design`, `dataviz`, `artifact-diagramming`, `artifact-capabilities`. These informed the
design-system and visualization recommendations (colour/contrast method, chart/graph form, diagram
legibility in dark mode).

## Named in the brief — corrected after verification

An earlier draft of this doc said these were "not available." That was wrong: a registry check
(`npm view …`) shows **all of them exist and are installable**. They are not equivalent in how *this
agent* can use them, so they split into three groups:

### Group A — analysis CLIs (installed + run this phase)

- **Lighthouse 13.6.0**, **pa11y 10.0.0** — installed project-scoped under `tooling/`, Lighthouse run
  (results above). **@axe-core/cli 4.14.1** exists too but is redundant — the same axe-core engine
  already ran via Playwright and reached the authenticated page, which the CLI could not easily do.

### Group B — MCP servers (real; need session-level wiring, so not usable this turn)

- **`chrome-devtools-mcp` 1.14.0** and **`@upstash/context7-mcp` 4.9.1** are real. To become tools the
  agent can call they must be registered in this session's MCP client config **and the session
  reconnected** — they cannot help the current turn. Chrome DevTools MCP also largely duplicates the
  Playwright driving already done here; Context7 (live library docs) is more useful for Phase 2/3
  implementation than for this analysis phase. Recommend wiring them (with operator approval, since it
  edits MCP config) when Phase 2 starts, not now.

### Group C — third-party design skills (INSTALLED, with operator consent)

All three were inspected (tarballs downloaded via `npm pack`, which does **not** run their install
scripts; manifests + CLIs read) and then installed globally into `~/.claude/` at the user's request.
**None has a `postinstall`/`preinstall` script** — installation runs no code on its own; each is an
explicit installer CLI. The agent-smith repo was **not** touched (all files live in `~/.claude`, outside
the repo).

| Package | What it installs | Notes |
|---------|------------------|-------|
| **`ui-ux-pro-max-cli` 2.15.0** (mrgoonie) | 7 skills → `~/.claude/skills/` (`ui-ux-pro-max`, `design`, `ui-styling`, `design-system`, `brand`, `slides`, `banner-design`); from bundled templates (`--offline`, no network) | License **CC-BY-NC-4.0** (non-commercial) — fine for internal dev tooling. Loaded this session. |
| **`taste-skill` 1.0.0** (yojiro1) | 7 variant SKILL.md files; installed nested then **flattened** to `~/.claude/skills/taste-<variant>/` so Claude Code discovers them | Plain file-copy CLI, no deps, no network. Loads next session. |
| **`impeccable` 4.12.0** (Paul Bakaus) | skill `~/.claude/skills/impeccable` + 5 agents + a 21MB **native engine** (`~/.impeccable/bin/0.1.32/`, checksum-verified GitHub download, fail-closed) + **3 global hooks** in `~/.claude/settings.json` | Apache-2.0. The `detect` CLI is a **deterministic, offline** 62-rule design-quality linter (AI-slop tells, WCAG contrast, touch targets) — no API key. Loaded this session. |

**Operator decisions recorded:** impeccable's global hooks (SessionStart / PostToolUse / Stop, fire in
every project) were **kept** at the user's request; a pre-install backup is at
`~/.claude/settings.json.pre-impeccable.bak`. taste-skill variants were **flattened** for discovery.
Caveat still true: these skills' content becomes **instructions the agent follows** — a supply-chain /
prompt-injection surface to keep in mind when leaning on them in Phase 2.

### Still genuinely not here

- A dedicated **GSAP/animation skill** was not found under that name. Motion guidance comes from the
  available Anthropic design skills + principal-designer judgement; any motion must respect
  `prefers-reduced-motion` and stay functional (a security cockpit shouldn't animate for decoration).

## Why Playwright, not the session's Chrome MCP

The session's local Chrome MCP proved unreliable against this origin during discovery: it returned
**401s** (an extension stripped the `Authorization` header) and served a **stale cache** (showing UI
states absent from the current code). Playwright with a fresh context and an `addInitScript` that seeds
`sessionStorage.smith_dash_token` gave deterministic, reproducible captures — essential for an honest
baseline. The harness is `tooling/capture.js`; re-running it regenerates `screenshots/` from the live
dashboard.

## What the harness produced (evidence for the audit)

- **66 screenshots** — 7 key pages × 9 viewports + 3 finding-detail viewports.
- **`screenshots/_capture-report.json`** — per-viewport horizontal-overflow measurements and axe
  violation summaries (machine-checked, not eyeballed).
- Pages covered: Home, Scans, Apps, All-findings (platform scope); Findings, Coverage, World-Model,
  Finding-detail (open-scan scope).

## Reproduce

```bash
cd docs/ui-ux-redesign/tooling
npm install                 # Playwright + axe, project-scoped
OP_TOKEN=<operator-token> node capture.js
# → writes PNGs + _capture-report.json into ../screenshots/
```

The operator token comes from the running dashboard; the harness resolves a live run and its run-token
automatically for the open-scan pages.

# Plan — Coverage honesty + driven/reusable pivot

**Status:** IN PROGRESS — **A1, A2, A4, B1 implemented** (2026-12-07, full suite green: 3116 passed);
A3, B2, C1–C2 outstanding.
· **Scope:** the coverage-matrix N/A-validity problem and the deep-pivot depth regression, unified.
· **Companion:** extends `IMPROVEMENT-PLAN.md` §1.3 / §1.4 / §1.5 (deep-pivot punch list); the WS-A
coverage-honesty workstream is new (not in that doc — its TIER-1 "coverage-taxonomy" item is about
*missing cell types*, a different gap).

## Goal

Make the coverage matrix **tell the truth** and the deep pivot **actually run**, without re-creating
the game-then-stall regression:

1. **Honest breadth** — a cell is `not_applicable` only when the injection class *structurally cannot
   exist* (backed by an app-wide fact), never as a free, unevidenced drain. Measured baseline: 31–51%
   of addressed cells were N/A, 285–337 of them with no evidence (one run: 274 N/A cells with empty
   notes). Target: the *system* pre-closes the structurally-impossible cells **with a fact basis**, and
   the model's evidence-less avoidance-N/A is reclassified as `skipped` (not counted as coverage).
2. **Driven depth** — when SSRF/RCE reaches internal hosts, the agent is *pushed* to pivot in-flight
   (with the can't-tunnel escape hatch leading), instead of discovering the completion wall after a
   multi-day stall. Baseline: runs reached 1–2 of ~12 internal hosts because the pivot stalled.
3. **Reusable reach** — a working RCE tunnel is captured as a verify-before-trust artifact so later
   scans of the same host skip the stall-prone re-discovery (WS-C).

## How we verify

- **Unit (fast, deterministic):** the per-item checks listed under each item below; `pytest
  tests/test_coverage.py tests/test_depth_danger_pivot.py` (+ the related suites) stays green.
- **Empirical replay (no scan needed):** run `taxonomy.stack_ruled_out_types()` over a past run's
  `known_assets.technologies` and confirm it fires conservatively. *Done for A1:* both stopped runs
  (`run-58b7c1ae`, `run-0453bb0a`, tech `Flask/Python/Werkzeug`) → rules out `prototype`; synthetic
  `MongoDB/Express`, `nginx` → rules out nothing (fail-open, no false positives).
- **End-to-end (the real proof):** **re-scan the two labs** the stalled runs targeted — both are
  Flask/Python apps (`run-58b7c1ae`, `run-0453bb0a`), so they exercise A1 directly. Success looks like:
  - **A1:** `prototype` (and, once recon fingerprints the datastore, `nosqli`) cells show
    `not_applicable` with `na_basis="fact"` and a stack-cited note — *not* hand-marked by the model;
    the post-scan N/A-no-evidence count collapses vs the baseline matrices.
  - **B1:** the moment an internal host is promoted, a `DEEP_PIVOT` steering directive appears (leading
    with the one-probe escape hatch) — before any completion attempt.
  - **Net:** the run completes without the deep-pivot host-scan stall, and the matrix's N/A cells are
    either fact-based (A1) or legitimately method-based (CSRF-on-GET) — the avoidance-N/A pile is gone.
  > Note: A1's `nosqli` rule-out only fires once recon records the datastore in
  > `known_assets.technologies`. The two baseline runs captured the runtime (Flask/Python) but not the
  > DB, so re-scanning will demonstrate `prototype` immediately; `nosqli` depends on a recon
  > datastore-fingerprint improvement (TIER-1 adjacent — noted in "Left to do").

---

## 0. The unifying diagnosis (why these are one program, not two)

Both failures are the platform **enforcing thoroughness with completion gates that judge terminal
state**, while the real failure is in the *middle* — the agent can't or won't produce the evidence —
and nothing **drives or scaffolds that middle work**. Given a gate it can't satisfy honestly, the
agent's cheapest move is to **fake the state** (N/A drains coverage for free) or **get wedged** (the
pivot blocker walls `complete` on work it can't do). The code's own authors already name this
oscillation (`enforce_coverage=False` on weak profiles; the surface ledger being "advisory … a hard
per-instance gate makes weak models game-then-stall").

**Principle this plan applies everywhere:** *gate on evidence production, and drive/scaffold the
middle work — using the `fact_ledger` + `known_assets` as the shared spine.* Make the honest path the
cheap path (no incentive to fake); scaffold the expensive path (so it doesn't wedge).

**Hard constraints (from `agent-smith-depth-regression` + `coverage-gate-profile-aware`):**
- **Lean / reuse an engine, not a new subsystem.** `core`+`mcp_server` are ~185 `.py` files;
  accretion is what regressed depth. Every item below is a guard / prose / reuse of an existing
  engine (`autoclose`, `sweep`, `fact_ledger`, `known_assets`, `import_prior`, the `proxychains`
  wrap already in `kali_runner`), except one thin, staged, opt-in lifecycle (WS-C).
- **Non-wedging + profile-aware.** Nothing here may create a new *hard* completion block on a weak
  profile. Honesty fixes work by *reclassification* (N/A → skipped, which is already excluded from
  `ADDRESSED_STATUSES`), never by refusing to close.
- **Fail-open.** Unknown stack / unreadable fact / transient error ⇒ behave exactly as today.
- **Verify, don't trust.** Every reused capability (a pivot route) is re-probed before use.

---

## WS-A — Coverage honesty (the N/A drain)  *(new)*

**Problem (measured on three recent run matrices): 31–51% of addressed cells are `not_applicable`,
285–337 of them with no artifact and no evidence; one run had 274 N/A cells with empty notes.**
Root cause: `not_applicable` needs no artifact (`validation._validate_artifact` gates only
tested_clean/vulnerable), its only guard (`_na_bypass_warning`) is a soft warning silenced by ≥40
chars of any text, it counts in `ADDRESSED_STATUSES` so it **saturates** `phases.coverage_saturated`
exactly like a real test, and nothing ever re-challenges it. Applicability is treated as per-cell
when most of it is an app-wide fact (`classify._applicable_types` never consults the tech stack), so
a Flask+Postgres app fans out a `nosqli` + `prototype` cell on every endpoint and the model drains
them via unevidenced N/A.

### A1 — Fact-gated fan-out + structural auto-N/A  [effort M]  ← **P0 · ✅ IMPLEMENTED 2026-12-07**

> **Implemented** (propagation form; fan-out-time skip deferred — see Left to do):
> - `core/taxonomy.py`: `stack_ruled_out_types(technologies) -> {type: reason}` + the
>   SQL/NoSQL/JS/non-JS stack tables. Token + long-substring matching (the `_refine_by_name`
>   convention) so short needles can't false-match (`nginx`↛`gin`). Conservative: rules out only on
>   positive incompatible evidence AND absence of compatible evidence; unknown stack → `{}`.
> - `core/coverage/autoclose.py`: `plan_structural_na_closures(matrix, ruled_out, artifact_id)` —
>   pure planner emitting `not_applicable` closures with `na_basis="fact"` for pending cells of a
>   ruled-out class (idempotent; only `pending` cells).
> - `core/coverage/operations.py`: `_write_cell_fields`/`_apply_bulk_cell` persist `na_basis`.
> - `core/coverage/validation.py`: `cell_has_test_evidence` counts `na_basis` — so a fact-basis N/A is
>   *evidenced* and does not self-trip the `na_untooled` `BULK_MARKING` gate.
> - `mcp_server/report_tools/coverage_extra.py`: `propagate_structural_na(cov)` reads the stack from
>   `known_assets.technologies`, plans + applies via `bulk_update`. Wired into **both** Phase-B drains
>   the model runs: `_do_coverage_sweep` (runs it first, reports counts) and
>   `_do_coverage_auto_crosscutting`.
> - Tests: `tests/test_coverage.py` (stack rule-out incl. mixed-backend + unknown; planner;
>   evidenced-not-untooled). Verified on real recon data (see "How we verify").
Stop generating stack-impossible cells, or generate them **pre-closed N/A with the stack-fingerprint
artifact as basis** — the same honest pattern `autoclose._close_csrf` already uses for CSRF-on-GET.
- **Capture the fact:** derive a normalized stack fingerprint (backend datastore, runtime/language,
  template engine) during recon into `fact_ledger.record_confirmed(..., evidence=<artifact>)` and
  `known_assets.technologies` (partly captured already). Add a `fact_ledger` reader
  `stack_facts() -> {datastore, runtime, ...}`.
- **Rule-out map (`core/taxonomy.py`):** `STACK_RULES_OUT = {datastore≠mongo/couch/…: {"nosqli"},
  runtime∈{python,go,ruby,java,php,.net}: {"prototype"}, …}` — conservative, only well-established
  class↔stack impossibilities.
- **Propagate (reuse `autoclose`):** new `plan_structural_na_closures(matrix, stack_facts, artifact)`
  sibling to `plan_crosscutting_closures` — emits `{status: not_applicable, basis: "fact",
  fact: "<datastore=postgres>", artifact_id}` for pending cells of a ruled-out type. Prefer
  **pre-closing with basis** over suppressing fan-out, so the matrix still *shows* the class was
  considered and *why*, with evidence.
- **Files:** `core/taxonomy.py`, `core/session/fact_ledger.py` (reader), `core/coverage/autoclose.py`
  (+ sibling), the recon hook that writes technologies (`core/session/assets.py` /
  `mcp_server/scan_engine/envelope/assets.py`), call site in `core/coverage/operations._fan_out_cells`
  or a post-recon propagation pass.
- **Guardrail:** rule out ONLY on a `record_confirmed` fact with evidence, never a hypothesis;
  unknown stack ⇒ fan out as today (fail-open). Never blocks.
- **Verify:** unit — a Postgres fact pre-closes `nosqli` cells with `basis=fact` + artifact and does
  NOT touch `sqli`; unknown stack fans out unchanged. Run on `runs/*/coverage_matrix.json` fixtures and
  confirm the N/A-no-evidence count collapses.

### A2 — Split "impossible" (N/A, must cite a fact) from "didn't do it" (skipped)  [effort S]  ← **P1**
Make `not_applicable` mean *only* "structurally cannot exist (here's the fact)". A model-asserted N/A
on a **probeable** injection type with **no fact-basis and no artifact** is downgraded to `skipped`
(a reason, e.g. `needs_tooling`/`operator_declined`) — which is already excluded from
`ADDRESSED_STATUSES`, so it stops silently saturating the phase gate.
- **Files:** `core/coverage/validation.py` (new `_validate_na_basis` → returns a downgrade directive,
  not a rejection), `core/coverage/operations.py` (`update_cell` / `_apply_bulk_cell` honor it),
  `core/taxonomy.py` (`PROBEABLE_INJECTION_TYPES`).
- **Guardrail — inherently non-wedging on every profile:** it *reclassifies* (N/A → skipped), never
  refuses to close, so no stall. Auto/fact-basis N/A (CSRF-on-GET, A1 structural) carry `basis` and
  pass untouched. `_NO_AUTOCLOSER_TYPES` (jwt/race/rate_limit/bfla/method_tampering) are excluded —
  N/A on them is noise but harmless; leave them alone to avoid churn.
- **Verify:** unit — N/A on `nosqli` with no basis/artifact becomes `skipped(reason)`; N/A on `nosqli`
  with an A1 `basis=fact` stays N/A; N/A on `csrf` (autoclose) stays N/A.

### A3 — Sweep audit of suspect N/A  [effort M]  ← **P2 (the "sweep B challenges N/A" ask)**
Extend `_do_coverage_sweep` to **also sample `not_applicable` cells on probeable types that carry no
fact-basis**, fire the real probe, and flip to **`candidate`** (a lead, excluded from saturation) —
**only on a confident POSITIVE** from the existing oracles (`sweep.evaluate_probe`,
`evaluate_ssti_differential`). Never flips on clean/inconclusive.
- **Files:** `mcp_server/report_tools/coverage.py` (`_do_coverage_sweep` cell selection +
  `_run_sweep_probe` reuse), `core/coverage/operations.py` (one-shot `na_audited` flag on the cell).
- **Guardrail:** bounded sample; **positive-only** (mirrors the sweep's "only negative auto-mutates"
  discipline, inverted); **idempotent** via `na_audited` so a re-N/A'd cell is not re-opened (prevents
  flip-flop); emits `candidate`, not `pending`, so it can't re-wedge `coverage_saturated`
  (candidates are already excluded there).
- **Verify:** unit — an N/A `ssti` cell whose differential probe tracks both operands flips to
  `candidate` + `na_audited`; a second sweep pass does not touch it again; an inconclusive probe
  leaves it N/A.

### A4 — Make the detectors un-evadable + honest  [effort S]  ← **P3**
- `checks_shortcuts._check_bulk_marking`: count `na_untooled` by **`artifact_id` only** (ignore
  free-text `tested_by`), so writing `tested_by="manual"` on an N/A no longer slips the blocker. Adjust
  the `na_untooled` computation feeding it (`_emit_coverage_event` / `cell_has_test_evidence`).
- `checks_shortcuts._check_na_abuse`: exclude **auto/fact-basis** N/A (CSRF-on-GET + A1) from the rate,
  so the % measures *model-asserted avoidance* N/A, not legitimate structural N/A.
- **Files:** `core/qa_agent/checks_shortcuts.py`, `mcp_server/report_tools/coverage.py`
  (`_emit_coverage_event`), `core/coverage/validation.py` (`cell_has_test_evidence` note).
- **Verify:** unit — an N/A cell with only `tested_by` set still counts as `na_untooled`; a fact-basis
  N/A does not count toward `NA_ABUSE`.

---

## WS-B — Depth drive (deep-pivot)  *(extends `IMPROVEMENT-PLAN.md` §1.3 / §1.5)*

**Problem:** the pivot chain fires, but promotion is **reactive** (`pivot.handle_internal_host_discovery`
only runs on tool-output / finding text), the reach step (stand up a tunnel) is hard and unsupported,
and `_deep_pivot_host_blocker` walls `complete` on it. So the agent reaches ~2 hosts, stalls building
the pivot, never discovers the other ~10 (they're only visible *through* the tunnel), and the run
can't complete → respawn/stall loop. "1–2 vs 12" is a *discovery* artifact of the stall.

### B1 — Drive the pivot early (steer at promotion, don't only wall at completion)  [effort S]  ← **P0 · ✅ IMPLEMENTED 2026-12-07**

> **Implemented:**
> - `core/pivot.py`: `deep_pivot_guidance(pending, reachable)` — the shared action text (leads with
>   the one-probe dead-end escape hatch when nothing is reached). `_steer_deep_pivot(new)` fires it as
>   a `RESUME_TESTING` / `trigger=DEEP_PIVOT` / `skill=network-assess` directive from
>   `promote_internal_hosts` (dedup keeps it to one active; fail-soft).
> - `mcp_server/session_tools/completion_gates.py`: `_deep_pivot_host_blocker` now renders the SAME
>   `deep_pivot_guidance`, so the in-flight steer and the completion wall can't drift.
> - Tests: `tests/test_depth_danger_pivot.py` (escape-hatch-first ordering; reached vs unreached text;
>   promotion fires the steer; blocker == shared guidance). `danger_session` now redirects the steering
>   file to tmp; the existing completion test asserts the blocker function (the steer legitimately
>   persists a `DEEP-PIVOT` directive).
Factor the excellent remedy text out of `completion_gates._deep_pivot_host_blocker` into a shared
helper, and fire it as an **in-flight steering directive the moment the first host is promoted**
(`pivot.promote_internal_hosts`), **leading with the can't-tunnel single-probe escape hatch** so a
no-shell/NAT foothold documents the set dead-in-one-probe instead of stalling.
- **Files:** `core/pivot.py` (emit steer in `promote_internal_hosts`), `mcp_server/session_tools/completion_gates.py`
  (extract `_deep_pivot_guidance(pend, reachable)` text helper shared by steer + blocker).
- **Guardrail:** non-blocking steer; `deep_pivot_enabled` only; one-shot per promotion batch (dedup like
  `_notify_operator_pivot`).
- **Verify:** unit — first promotion on a danger run queues a RESUME directive whose text leads with the
  tunnel-or-one-probe options; the completion blocker text is identical (shared helper).

### B2 — Sweep scans through a verified route  [effort S–M]  ← **P2 (with A3)**
When `pivot.pivot_reachable()` is true, the sweep auto-runs network-assess-over-tunnel on
`surface_ledger.host_scan_pending()` hosts (naabu/httpx **through the existing `proxychains4` wrap** in
`tools/kali_runner` — `IMPROVEMENT-PLAN.md` §1.3) and registers any web service found as host-qualified
endpoints. Reuses WS-C's route.
- **Files:** `mcp_server/report_tools/coverage.py` (`_do_coverage_sweep` depth branch), reuse
  `tools/kali_runner` proxy routing + `coverage.register_pivot_stub` upgrade path.
- **Guardrail:** only when a route exists; bounded; nmap over SOCKS must be `-sT` (per §1.3 caveat).
- **Verify:** integration — with a stubbed live route, the sweep scans a pending internal host through
  the proxy and upgrades its stub to real cells.

---

## WS-C — Pivot-as-artifact / reusable tunnel  *(this IS `IMPROVEMENT-PLAN.md` §1.3 "full v2", refined)*

**Idea (operator's):** when an RCE/shell foothold reaches internal hosts, **build the tunnel + a PoC as
an artifact** so it can be reused on later scans of this host. **Key correction:** you persist a
*recipe + params + liveness probe*, never a live socket; and **SSRF ≠ RCE** — SSRF yields a constrained
request-forwarder (document its ceiling), only RCE/shell yields a reusable SOCKS route.

### C1 — Capture the route (thin lifecycle, mirrors OOB)  [effort M]  ← after B1; staged
A thin, opt-in, fail-soft lifecycle mirroring `oob_start/oob_mint/oob_poll`:
- `session(action="pivot_start")` — given an RCE/shell foothold + an internal target, stand up a SOCKS
  route (chisel server in Kali + client via the foothold, or `ssh -D`), store a **bringup-PoC artifact**
  (prefix `pivot_`, which *also serves as the finding's reproduction PoC*), and register a new
  **`pivot_routes`** known-asset `{foothold_host, method: rce|ssrf, bringup_artifact_id, socks_endpoint,
  proxychains_conf, hosts_reached[], ports, auth_needed, discovered_at}`.
- `session(action="pivot_probe")` — run the liveness probe (`proxychains4 nc -zv <host> <port>`); live ⇒
  flip `surface_coverage["network-assess"].covered` (→ `pivot_reachable()` true) + credit the host;
  stale ⇒ mark stale.
- **SSRF:** `pivot_start` records the reach primitive **with its ceiling** (scheme/port allowlist,
  blind=no-response) and does NOT claim a SOCKS route.
- **Files:** new `mcp_server/session_tools/pivot_lifecycle.py` (kept thin), `core/session/assets.py`
  (`pivot_routes` type + `update_known_assets` branch, dedup on `foothold_host`), reuse
  `tools/kali_runner` (chisel/proxychains), `core/pivot.py` (credit on probe-live).
- **Guardrail:** opt-in, fail-soft, **never a completion gate** (per §1.3 caveat — a no-shell target
  must not stall); the tunnel agent is a persistence artifact needing teardown (record it); lab/in-scope
  only; honor `out_of_scope`.
- **Verify:** unit — `pivot_start` on a (stubbed) RCE stores a `pivot_` artifact + a `pivot_routes`
  asset; `pivot_probe` live flips `pivot_reachable`; SSRF path stores a ceiling-tagged primitive, no
  SOCKS.

### C2 — Reuse across later scans (verify-before-trust)  [effort S]  ← after C1
`pivot_routes` rides the existing carry channel — `build_engagement_digest` dumps `known_assets`
wholesale → `import_prior._merge_prior_assets` restores it. On import, **do not auto-trust**: mark each
imported route `needs_reverify`; the first reuse re-runs `pivot_probe` — live ⇒ re-run the (idempotent)
bringup and route straight through (skipping the stall-prone re-discovery); stale ⇒ keep stale, don't
use.
- **Files:** `scripts/build_engagement_digest.py` (confirm `pivot_routes` included — it dumps
  known_assets whole, so likely free), `mcp_server/report_tools/coverage.py`
  (`_do_coverage_import_prior` / `_merge_prior_assets` → set `needs_reverify`), a reuse hook on first
  pivot use.
- **Guardrail:** verify-before-trust every reuse (unchanged-foothold only, same discipline as
  `import_prior` trust-skip); honor `out_of_scope` (a de-scoped host is never re-pivoted); one-line
  operator touchpoint via `_notify_operator_pivot` (consent is per-engagement); artifact stays local.
- **Verify:** unit — a resumed scan imports a `pivot_routes` entry as `needs_reverify`; a passing
  reverify routes through it; a failing reverify marks it stale and does not.

---

## Sequencing (dependency-correct) & effort

| Order | Item | Effort | Kind | Wedging risk | Status |
|------|------|--------|------|--------------|--------|
| 1 | **A1** fact-gated fan-out | M | reuse `autoclose`/`fact_ledger` | none (fail-open) | ✅ done |
| 1 | **B1** drive pivot early | S | guard/prose (reuse blocker text) | none (steer) | ✅ done |
| 2 | **A2** N/A→skipped split | S | guard | none (reclassify) | ✅ done |
| 3 | **A4** detector hardening | S | guard | none | ✅ done |
| 4 | **C1** capture pivot route | M | thin new lifecycle (staged) | none (opt-in, no gate) | ⬜ todo |
| 5 | **A3** sweep N/A audit + **B2** sweep scan-through | M | reuse `sweep`/`kali_runner` | none (candidate-only) | ⬜ todo |
| 6 | **C2** pivot reuse across scans | S | reuse `import_prior`/`known_assets` | none (verify-first) | ⬜ todo |

### ✅ A2 — N/A→skipped split (IMPLEMENTED 2026-12-07)
- `core/taxonomy.py`: `PROBEABLE_INJECTION_TYPES` (the classes a probe can discriminate).
- `core/coverage/validation.py`: `reclassify_unverified_na()` — a bare N/A (no `na_basis`, no
  `artifact_id`) on a probeable class → `("skipped", "unverified_na")`; + `unverified_na_warning()`.
- `core/coverage/operations.py`: applied in both `update_cell` and `_apply_bulk_cell` before the
  write; `_apply_bulk_cell` now returns the EFFECTIVE status so the read-back durability check isn't
  tripped by the downgrade; `unverified_na` added to `SKIP_REASONS`.
- Non-wedging: `skipped` never blocks completion; fact/method-basis N/A and artifact-backed N/A are
  exempt. Supersedes the old soft `_na_bypass_warning` for probeable types (still applies to LLM N/A).
- Tests in `tests/test_coverage.py`; two old bypass-warning tests updated to the new behavior.

### ✅ A4 — detector hardening (IMPLEMENTED 2026-12-07)
- `core/coverage/validation.py`: `na_is_evidenced()` — N/A evidence is `artifact_id` OR `na_basis`
  only (free-text `tested_by` no longer counts).
- `core/coverage/autoclose.py`: CSRF-on-GET N/A now carries `na_basis="method"` so it's recognised as
  evidenced (survives the bulk-update `basis` strip).
- `mcp_server/report_tools/coverage.py`: the `na_untooled` metric (feeds `BULK_MARKING`) uses
  `na_is_evidenced` — writing `tested_by="manual"` on an N/A no longer slips the gate.
- `core/qa_agent/checks_shortcuts.py`: `NA_ABUSE` excludes `na_basis` cells, so the rate measures
  model-asserted avoidance-N/A, not the system's honest structural/method closures.

### Left to do (after A1, A2, A4, B1)

- **A3 — sweep N/A audit:** positive-only, idempotent (`na_audited` flag), candidate-emitting re-probe
  of suspect N/A cells, inside `_do_coverage_sweep`.
- **B2 — sweep scans through a verified route:** network-assess-over-tunnel on `host_scan_pending`
  hosts when `pivot_reachable`; reuses the `proxychains4` wrap (`IMPROVEMENT-PLAN.md` §1.3).
- **C1 / C2 — pivot-as-artifact + reuse:** the thin `pivot_start`/`pivot_probe` lifecycle and the
  verify-before-trust reuse via `import_prior`. (Confirm `IMPROVEMENT-PLAN.md` §1.3 **v1 skill-prose**
  has shipped before building C1 — it's explicitly staged "v1 first, v2 only if insufficient".)
- **A1 follow-on (recon, TIER-1 adjacent):** A1's `nosqli` rule-out only fires once recon records the
  **datastore** in `known_assets.technologies`. The baseline runs captured the runtime but not the DB,
  so a small recon datastore-fingerprint improvement (e.g. error-page / header / ORM signatures) would
  unlock the `nosqli` half. Also optional: a **fan-out-time** skip (`operations._fan_out_cells`) so
  ruled-out cells are never generated for endpoints registered *after* the stack is known — currently
  A1 cleans them via the Phase-B propagation pass instead.

**The P0 pair (A1 + B1)** is the smallest high-leverage change: A1 deletes most of the invalid N/A at
the source (prevention, can't stall); B1 converts the pivot wall into an in-flight driver with the
escape hatch (depth, can't stall). Ship that first; everything else is additive.

## Testing

- Extend `tests/` (coverage suite + `tests/test_depth_danger_pivot.py`) with the per-item unit checks
  above; keep the full suite green.
- Empirical regression: re-run the N/A stats over `runs/*/coverage_matrix.json` before/after A1+A2 and
  confirm `na_no_evidence` collapses and `skipped` rises (reclassification, not loss).
- Live smoke: a danger run against a lab target with a reachable internal host exercises B1 (steer at
  promotion) → C1 (`pivot_start`/`pivot_probe`) → B2 (sweep through route) → `complete` clears without
  the host-scan stall.

## Caveats carried forward (do not lose)

- This makes the matrix **truthful** and the pivot **driven** — *not automatically deeper*. A genuinely
  un-tunnelable foothold's correct outcome is the single-probe dead-end; B1 must lead with it.
- Measured N/A percentages are representative of recent runs, not provably the operator's exact two
  scans (the mechanism conclusion is from code + three independent matrices, so it's systemic).
- WS-C persists a working-exploit-with-creds: local-only, verify-before-trust, out_of_scope-respecting,
  per-engagement operator touchpoint. Persist the *recipe*, never the socket.

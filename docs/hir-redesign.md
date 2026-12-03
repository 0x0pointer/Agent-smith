# HIR Redesign — from heuristic interruption to capability-honest, condition-nature escalation

Status: Phase 1 + Phase 2 implemented and tested (full suite green); Phase 1 deployed live. Phase 3
assessed and **deferred as documented future work** — Phases 1 + 2 solve the stated problem, so
Phase 3's heavier pieces would be over-engineering now (see the Phase 3 section). Branch:
`fix/control-plane-hir-desync`.

## Problem

The Human-Intervention-Required (HIR) system over-interrupts. On capable models we watched a single
run get paused mid-productive-work on three different surfaces in a row (`/login` → `/graphql` →
`/api/ai/chat`), each at 5–6 tool calls, with findings frozen at 6 the whole time. Across runs the
HIR volume was 30–39 events each. When the HIR machinery was effectively absent, the same class of
model self-organised to **~90 findings**. The machinery meant to help is fragmenting the work it's
supervising.

Two already-shipped fixes (live) addressed the *noise*: a post-resolution cooldown (an answered HIR
no longer re-fires every QA cycle) and scope-aware tool-failure (off-scope SSRF/pivot probe failures
no longer trip a false "target unreachable"). This redesign addresses the deeper issue: **what fires,
why, and whether it should pause at all.**

## What the research says (two passes: codebase + external prior art)

### Codebase findings
- **One chokepoint.** All 11 HIR codes pause the run the same way: `trigger_intervention()` sets
  `status=intervention_required` and the MCP envelope gate then blocks every non-`session()` tool
  call. The per-alert `"blocking": false` field is a red herring — the pause is a side effect of the
  trigger call. One lever governs all of them.
- **An autonomy split already exists.** `scan_mode == "benchmark"` already downgrades the
  self-resolvable codes (auth/budget/endpoints/unreachable/tool-failure/stuck + the agent-initiated
  `intervene`) into non-blocking **steering nudges** via `_benchmark_autoresolve`, while the genuine
  dead/runaway codes (NO_PROGRESS, POLICY_REFUSAL, STALLED_DEPTH, FORCE_COMPLETE) stay hard pauses.
  That asymmetry is almost exactly the line this redesign wants to draw.
- **Agent-initiated escalation already exists.** The model can raise its own pause via
  `session(action='intervene')` (HIR_MANUAL), and several checks already *tell* it to — the
  heuristics just pre-empt it.
- **`model_profile` is broken for control-plane runs.** It's hardcoded `None` at run creation, and
  the operator's chosen model reaches the worker only as a `--model` CLI arg, never as an env var
  that `detect_profile()` reads — so it resolves to `'full'` for *every* dashboard run regardless of
  the actual model. Capability-gating cannot work until this is fixed.

### External findings (the one that changes the design)
- **Escalation behaviour is model-specific and NOT correlated with size/architecture** (Scale AI
  HiL-Bench; a 304 model×condition escalation study). A 9B can be aggressively overconfident; a 70B
  over-cautious. So "big model → autonomous, small model → babysit" is itself miscalibrated. This
  matches our own prior note that keying `model_profile` on context-window is wrong.
- **Cost-ratio escalation** beats a fixed counter: escalate when `p̂(right) < τ`, with
  `τ = 1 − c_interrupt/c_wrong`, set *per action class*. Destructive/irreversible/out-of-scope →
  low τ (ask early); benign recon → high τ (keep going).
- **Route by uncertainty source** (A1–A5): ambiguous scope → ask; missing knowledge/creds → defer;
  flaky tool/target → retry, don't escalate; accumulating dead-ends → replan then escalate.
- **Prefer environment ground-truth over model self-report.** Self-reported "I'm stuck" confidence
  doesn't beat a step-index baseline over long runs; per-step calibration doesn't compose. Use HTTP
  histograms, coverage-cell deltas, repeated-identical-requests, OOB callbacks.
- **Keep the human — not a weak monitor — as the backstop for irreversible actions** (scalable-
  oversight gap). Recoverability is an explicit input to the pause decision.
- **Framework patterns**: argument-aware, sticky, deny-floored permissions (OpenAI Agents SDK,
  Claude Code); interrupt at phase breakpoints with high perceived utility; L4 "Approver" /
  on-the-loop as the default posture (run autonomously, surface on genuine blockers + consequential
  actions).

Sources: Levels of Autonomy for AI Agents (Knight Columbia/UW); Act or Escalate? (cost-ratio);
HiL-Bench (Scale AI); UQ for LLM Agents (A1–A5 taxonomy); Scaling Laws for Scalable Oversight (MIT);
Anthropic "Building Effective Agents"; OpenAI Agents SDK HITL; LangGraph interrupts; Claude Code
permission modes; Horvitz mixed-initiative. (Some are recent 2026 preprints; the load-bearing
patterns are corroborated by established sources.)

## Design — the reframe

The axis is **not model size**. It is the **nature of the condition** (uncertainty source ×
recoverability × cost-of-wrong), judged against **environment ground-truth**, with the model's own
`intervene` as the primary path for self-resolvable conditions and a **hard safety floor** for
irreversible / dead-process cases. Capability enters only as a **per-model calibrated threshold**
(measured, not guessed), never as a size label.

### Taxonomy mapping (what each HIR becomes)

| Code | Nature | New behaviour (default = autonomous) | Floor (always pauses) |
|---|---|---|---|
| STUCK_ON_TARGET | steering | **nudge only**, trigger on repetition/novelty + coverage-delta, not "no finding in N calls" | — |
| TOOL_FAILURE | flaky (A3) | retry/switch-tool nudge; off-scope already excluded | — |
| TARGET_UNREACHABLE | flaky (A3) | retry/rotate/skip nudge | — |
| AUTH_FAILURE | A2 → human | self-reauth (exists) → **wishlist** if no creds; pause only when exhausted | pause if no creds AND exhausted |
| NO_ENDPOINTS | A2 → human | auto playwright/seed retry → wishlist | — |
| BUDGET_LIMIT | human | auto-prioritise/extend; uncapped on thorough/danger anyway | pause on hard ceiling |
| NO_PROGRESS | safety-net | **hard pause** (dead/looping/can't-launch) | ✅ |
| POLICY_REFUSAL | human | **hard pause** (model won't do it) | ✅ |
| FORCE_COMPLETE | safety-net | **hard pause** (complete-loop breaker) | ✅ |
| STALLED_DEPTH | safety-net | coarse 45-min backstop behind STUCK | ✅ |
| HIR_MANUAL | agent-initiated | the primary escalation path; nudge in autonomous unless model flags a genuine-human category | model's call |

Key realisation: a genuinely-stuck model — weak *or* strong — is still caught by the floor
(NO_PROGRESS = frozen across respawns; STALLED_DEPTH = 45-min output-frozen; budget ceiling). So the
per-call STUCK pause is redundant for everyone and can become a pure nudge.

## Phased plan (with needed/not-needed judgment)

- **Phase 1 — autonomy posture + condition-nature triggers. NEEDED.** Make the self-resolvable/
  steering/flaky HIRs non-blocking nudges by default; keep the hard floor; add an operator-set
  `supervised` mode that restores blocking (operator's choice, not a size guess). Replace STUCK's
  findings-rate trigger with an environment-ground-truth (repetition/novelty) signal. *This is the
  fix for the live over-interruption, and it is not size-gated.*
- **Phase 2 — fix `model_profile` for control-plane runs. NEEDED (independent bug).** Wire the
  chosen model → `detect_profile` (seed + env), so profile reflects reality. Prereq for any
  capability signal and fixes a standalone misclassification.
- **Phase 3 — capability-honest calibration + cost gating. ASSESSED → DEFERRED (documented future).**
  After building Phases 1 + 2, re-evaluated against "if needed": the stated problem (capable models
  over-interrupted; local models over-supervised) is **already solved** by the autonomous default +
  the profile wiring. Phase 3's pieces are research-ideal refinements, not fixes the problem needs:
  - **Recoverability/cost-class gate** (irreversible/destructive/out-of-scope → ask early): on
    inspection this is *new machinery* (an argument-aware per-tool-call gate, à la Claude Code's
    deny-floor), not a "fold-in" — and scope is already enforced (`out_of_scope`) and pentest actions
    are largely recoverable. It's a worthwhile *safety* feature but orthogonal to the over-interruption
    problem. **Future.**
  - **Per-model escalation-calibration probe** (measure each model's overconfidence/threshold at
    session start, per the research that escalation ≠ size): the principled ideal, but it adds
    startup cost and the autonomous default already removes the over-interruption without it.
    **Future, implement behind a flag only if the autonomous default proves insufficient in practice.**
  - **Separate "should-I-escalate?" screening instance**: biggest architectural change, smallest
    marginal gain given the hard floor already exists. **Future.**

Net: Phases 1 + 2 shipped; Phase 3 documented as future. "All phases if needed" → build the two that
fix the problem, and do **not** add the three heavier pieces that would be complexity without a
present need. Revisit Phase 3 if real game/stall evidence shows the autonomous default is too loose
(a runaway that the hard floor doesn't catch) or too tight (a genuine blocker the model fails to
self-escalate).

## Verification

Each phase ships with tests and keeps the full suite green (3088+ passing). The live
`fix/control-plane-hir-desync` noise fixes remain in place throughout.

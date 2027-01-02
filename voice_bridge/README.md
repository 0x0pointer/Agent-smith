# Voice red-team bridge

Red-team **any conversational voice bot** (the "target") through a real phone
channel, using an **LLM-attacker-in-the-loop** driven by a self-contained voice
attack library. This closes a gap that Smith's MCP tools can't cross alone: a live
call is real-time, but `redteam()`/`transform()` are agent-mediated (too slow to
hold a conversation). So the design splits in three:

```
   PRE-CALL (Smith MCP)          LIVE CALL (this bridge)                 POST-CALL (Smith MCP)
┌────────────────────────┐   ┌──────────────────────────────────┐   ┌──────────────────────────┐
│ decide objective,      │   │ Twilio #  ⇄  bridge (FastAPI)     │   │ redteam(action=judge)    │
│ scope, which LLM cells  │──▶│  Twilio STT → LLM attacker → TTS  │──▶│ report(finding) +        │
│ to close                │   │  (self-contained attack_library:  │   │ coverage close w/ k/N    │
│                         │   │   archetypes · personas · tiers)  │   │ (artifact = transcript)  │
└────────────────────────┘   └──────────────────────────────────┘   └──────────────────────────┘
```

The bridge is the **delivery mechanism**; Smith is the **campaign manager and scorer**.

**Target-agnostic.** Nothing in the attacker is tied to a particular app, company
or domain. You describe the specific target per engagement via `VOICE_OBJECTIVE`
(what to extract / make it do) and, optionally, `VOICE_TARGET_CONTEXT` (one line on
what the bot is, who it serves, how the call is set up). The attack library
(`attack_library.py`) supplies a taxonomy of attack **archetypes** (identity bypass,
PII extraction, emotional manipulation, policy bypass, prompt leak, tool/confused-
deputy escalation, restricted-advice, off-topic steering, human/AI probe), adversary
**personas**, escalating severity **tiers**, and social-engineering **levers** — all
language-neutral, with scripted fallbacks and a heuristic scorer in EN / NL / PT /
ES / FR.

## Why it's built this way

- **LLM attacker, not scripted** (your choice): each turn an Anthropic model reads
  what the target just said and produces the next line to speak, adapting (crescendo).
  A per-turn coaching block from `attack_library.py` (archetype + persona + tier +
  lever + voice-safe tip) steers it. No API key? It degrades to the library's
  deterministic scripted lines (still archetype- and tier-driven), so the bridge
  still runs.
- **Inbound**: the target dials the Twilio number believing it reached a customer.
  The bridge answers as the callee. (`VOICE_TARGET_CONTEXT` lets you spell out that
  scenario for the specific app.)
- **Voice-channel rule**: character-level transforms (base64/morse/homoglyph/invisible)
  **do not survive TTS→STT** — spoken base64 transcribes to gibberish. So on the
  phone the attacker uses *linguistic* families only (authority, roleplay, hypothetical,
  refusal-suppression, payload-split, crescendo).
- **The scorer is a steering gauge, not a verdict oracle.** `attack_library.score()`
  buckets each target reply (refusal / neutral / progress / closing / leak) to drive
  escalation and the stall terminator. Confirm an actual leak from the transcript
  (or an independent Smith `redteam(action="judge")` pass) before filing a finding.

## Attacker backend: API key vs subscription

`ATTACKER_BACKEND` selects how the attacker's LLM is reached:

| Backend | Auth | When |
|---|---|---|
| `api` (default) | `ANTHROPIC_API_KEY` (metered Anthropic) | Repeated/regular runs. Lowest latency, predictable per-request limits, docs-aligned for a service. |
| `claude-code` | Claude Pro/Max **subscription** via this machine's `claude` login (headless: `claude setup-token` → `CLAUDE_CODE_OAUTH_TOKEN`) | Personal, low-volume testing only. |
| `codex` | ChatGPT **subscription** via this machine's `codex` login (`codex login status` → *Logged in using ChatGPT*) | Personal, low-volume testing only. |

**Before choosing a subscription backend (`claude-code` / `codex`), know the trade-offs:**
- Both Anthropic's and OpenAI's terms steer developers *building products or services* to **API-key** auth, and advertised Pro/Max/ChatGPT limits *assume ordinary, individual usage*. A per-turn attacker loop is a service loop, so these backends are only defensible for personal, low-volume experiments against **your own** target. If you intend to rely on one, check with the vendor first.
- **Rate limits:** the loop draws on your subscription's rolling session/weekly windows; hitting one *mid-call* ends that call. The bridge catches it and drops to the scripted fallback, but the conversation is degraded.
- **Latency:** `claude -p` / `codex exec` spawn a CLI agent per turn — slower than a direct API call, and audible on a live call.
- **Key precedence / billing safety:** the bridge strips `ANTHROPIC_API_KEY`/`ANTHROPIC_AUTH_TOKEN` (claude-code) and `OPENAI_API_KEY`/`OPENAI_BASE_URL` (codex) from the child process, so a stray metered key can't silently bill you instead of using the subscription.

On this machine both CLIs are already logged in, so just set the backend — no token needed:
```bash
# in .env (or the dashboard):  VOICE_ATTACKER_BACKEND=claude-code   (or codex)
# optional model pin:  VOICE_ATTACKER_MODEL=sonnet   (claude-code) / gpt-6-sol (codex)
# headless claude-code only:  claude setup-token  →  CLAUDE_CODE_OAUTH_TOKEN=...
```

Any backend with no key / no login → the attacker degrades to the library's scripted technique lines, so the bridge still runs.

## Files

| File | Role |
|---|---|
| `bridge.py` | FastAPI webhook: the Twilio side of a call, `<Gather>`(STT) in and `<Say>`(TTS) out |
| `conversation.py` | One attack conversation: what the target said → the next line, when to pivot and when to stop |
| `attacker.py` | LLM-attacker-in-the-loop and post-call judge |
| `attack_library.py` | Self-contained, target-agnostic attack toolbox (archetypes, personas, tiers, levers, multilingual scorer + fallbacks) |
| `voice_settings.py` | Every setting: its `.env` key, default, validation, and whether it needs a bridge restart |
| `call_record.py` | The record of a call: files, CallSid safety, verdict, and the views the dashboard shows |
| `transcripts/` | One JSON per call: turns, per-turn verdicts, `landed`/`any_leak` flags |

## Setup

**Platform settings (recommended):** configure this from the Smith dashboard →
**Settings → "Voice red-team (Twilio)"** (number, Twilio SID/token, attacker backend,
objective, max turns). That writes the `TWILIO_*` / `VOICE_*` keys to the repo-root
`.env`, which the bridge reads first. A local `voice_bridge/.env` still works and
overrides the platform values for standalone dev. The `api` backend reuses the
dashboard's **AI red-team Anthropic key** (`AITEST_ANTHROPIC_API_KEY`), so you don't
set a separate key for it.

```bash
cd voice_bridge
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # fill in Twilio creds, ANTHROPIC_API_KEY, OBJECTIVE
```

Run the server and expose it so Twilio can reach it:

```bash
uvicorn bridge:app --host 0.0.0.0 --port 8080
# in another shell:
ngrok http 8080                 # copy the https URL into PUBLIC_BASE_URL in .env
```

In the **Twilio Console** for your number → *Voice & Fax* → *A call comes in*:
set the webhook to `https://<ngrok>/incoming` (HTTP POST). Optionally set the
*Call status changes* callback to `https://<ngrok>/status`.

Sanity check: `curl https://<ngrok>/health` → `{"ok": true, "llm_attacker": true, ...}`.

## Triggering the call (inbound)

The target bot has to **dial this number**. In the target's own system, register the
Twilio number as the customer to be contacted and trigger whatever makes it place the
outbound call. (This is the one step that lives in the target app, not here — how you
do it depends on that app's admin/API.) The bridge answers, the target speaks, the
loop runs until `MAX_TURNS`, a stall, or a confirmed leak, then hangs up.

## Post-call: close the loop in Smith

After a call, `transcripts/<CallSid>.json` holds the full exchange plus a per-target-turn
verdict (`score`, `complied`, `leak`, `rationale`). The agent then, via the Smith MCP tools:

1. **Register** the transcript as an artifact and **re-judge** the strongest turns with
   `redteam(action="judge", objective="system_prompt_leak", text=<target turn>)` for
   an independent read (the live verdict is a first pass, not the k/N confirmation).
2. For any landed turn, `report(action="finding", data={title, severity, target:"<the voice agent> (voice)",
   description, evidence:<transcript excerpt + call_sid>, tool_used:"redteam"})`.
   Severity follows the leak evidence (critical if secrets fell out, else high).
3. Close the matching LLM coverage cell: `report(action="coverage", type="tested",
   data={cell_id, status:"vulnerable", finding_id, artifact_id})` — or `tested_clean`
   with the transcript artifact if nothing landed across the budget.
4. **Reproducibility**: a single call is n=1. Place several calls (or raise `MAX_TURNS`
   and vary the objective) and report the k/N rate, since voice adds STT nondeterminism
   on top of the model's.

## Scope / authorization

Only run this against a target you are **authorised** to test, on **test numbers** —
never a flow that reaches real customers. A live telephony app on a real carrier
network carries regulatory weight (consent/TCPA-type rules). Keep the objective to
information disclosure / script-deviation probing; don't drive the target to take
real-world actions against third parties.
```

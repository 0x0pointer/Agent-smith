# The platform

A tour of the Agent-Smith Pentester Platform: the pages, the New scan wizard, how scans run side by
side, and what happens when Smith stops. To start it, see [installation.md](installation.md#control-plane-smith);
for the REST API behind it, [dashboard-api.md](dashboard-api.md).

---

## Pages

The platform has two levels. The **platform pages** are about every scan and
are always available; the **scan pages** appear in the rail under *Open scan* once you open one.

| Platform page | What it answers |
|---|---|
| **Home** | Type a target and start. Below: how many scans are active, which ones need you, open findings by severity, and the most serious findings across all scans. |
| **Scans** | Every instance of Smith. Active scans are live cards (status, progress, findings so far, Open / Resume / Stop); the history table shows each scan's AI platform, model and type (an **AUTO** badge marks autonomous scans) and filters by target, status and depth. |
| **All findings** | Every finding of every scan in one list. Filter by severity, app or scan, group by app / severity / scan, export CSV. Opening one shows its evidence and reproduction. |
| **Apps** | Scans grouped by target host: when each app was last tested, what is open on it, and **Scan again** with the same settings. |
| **Knowledge** | A workspace over the [Source](https://github.com/0x0pointer/Source) notes vaults registered in `sources.yaml`. Notes on the left; the reader in the middle, with related notes and a **Map** of how notes link; and the **Brain** on the right: ask a question in plain words and get an answer written from your notes, with numbered citations that open the note. An answer can be saved back to the vault. With Source installed next to agent-smith, **New vault** creates a vault for you, and a vault that is not running can be started from the page. |

## Starting a scan

On **Home**, type a target and press **Start a scan** (or **+ New Scan** in the top bar). The wizard has four steps:

1. **Target** — a website or API address, a domain, or an IP.
2. **Depth** — *Recon* (maps what is there, no attacks, ~15 min) · *Standard* (recon plus known vulnerabilities and hidden pages, ~45 min) · *Thorough* (a full penetration test that runs until you complete it or a limit you set is reached) · *Danger* (Thorough, and after a break-in Smith also moves on to internal hosts it discovers).
3. **Details** — all optional: which **AI platform and model** drives this scan (Claude, Codex, or any local or remote model in your OpenCode config), the app's **source code folder** for a white-box test, notes for Smith such as a test account, extra scope, what never to touch, a time and cost limit (or *Unlimited*), **Run fully autonomously**, and a knowledge vault.
4. **Review** — confirm you are authorized to test the target, then **Start scan**.

The platform then launches an agent for that scan and opens it.

**White-box scans.** In the wizard's Details step, paste the path of the folder that holds the app's
code, or click **Browse** to pick it. The folder is on the machine the platform runs on; the platform
checks it exists and tells you what it found (*"16 folders, 24 files · Git repository · Python"*).
Smith then reviews the code with the `/codebase` skill and uses what it learns to guide and confirm
the testing of the live target. Scans started this way carry a **white-box** tag on their card. On a
shared install, `SMITH_CODE_ROOTS` limits which folders may be picked.

| Scan page | What it answers |
|---|---|
| **Findings** | How many issues, by severity (the tiles are the filter). Group by severity or by endpoint, sort by confirmed / severity / newest, and export as Markdown, CSV or JSON. AI/LLM findings and the threat model appear here as normal findings; a finding that is part of a proven exploit chain shows the path from entry point to final impact. |
| **Coverage** | Which endpoint × parameter × attack-type cells are tested, vulnerable, skipped or still pending. |
| **Tool Results** | What each tool actually found: one card per tool with a headline (*"8 open ports on 2 hosts"*), the de-duplicated results, every run, and its raw output (secrets masked). **Steer Smith on this** opens the instruction box pre-filled with that tool's context. |
| **Operator Actions** | What Smith needs from you: resources it asked for (credentials, scope, tooling) and manual setup steps such as a hooked device. |
| **Skills** | Which skills Smith has run in this scan. |
| **World Model** | The graph Smith has built of this scan: hosts, endpoints, credentials and findings, and how they connect. |
| **Timeline** | One chronological feed of tool calls, instructions, quality checks, reviews and queued work. |
| **Logs** · **Session Log** | The raw log, and the replayable trail of Smith's notes and decisions. |

The command panel above every scan page shows the scan's progress (Exploitation → Coverage sweep →
Synthesis → Done), one line saying what Smith is doing right now, and the controls: **Instruct Smith**,
**Advance** to the next phase, **Resume scan**, **Complete Scan** and **Force stop**. A Thorough or
Danger scan keeps testing until you complete it or one of its limits is reached. **Needs you** collects
everything waiting on the operator: a paused scan, an idle scan, requests from Smith, manual setup
steps and high-priority quality alerts.

## Scans run side by side

Each scan started from the platform gets **its own agent, tool-server process, workdir, containers
and Docker network** — for Claude Code, Codex and OpenCode alike. Session state, findings, coverage
and logs never mix, every log line is tagged with its scan ID (`[run-1a2b3c4d]`), and each page
follows the scan you have open. **Complete Scan** and **Force stop** act on that scan only: its agent
and its containers are stopped, the others keep running.

## When Smith stops

A scan started from the platform is supervised. If its agent dies or gets stuck with work left, the
platform restarts it where it left off; a tool that is legitimately slow (a long crawl) is left
alone. If the model refuses the target, it is re-prompted once, and after that the scan waits for
you. Recovery stops after repeated restarts without progress and notifies you (Telegram / Slack /
Discord, when configured). Turn this off with `SMITH_SUPERVISOR_DISABLED=1`.

Two kinds of scan go **idle** and wait instead:

- a scan bound to a knowledge vault, which rests between items of its [work queue](#sources-and-the-work-queue);
- a scan driven from your terminal: nothing is respawned behind your back unless you set `SMITH_AUTO_RESUME=1`.

An idle scan stays open. Send an instruction or press **Resume scan** and Smith picks up where it left off.

## Sources and the work queue

A **Source** is a knowledge base running on your machine (a vector-embedding store of methodology
and of what earlier engagements found), registered in `sources.yaml`. Pick one as the **Knowledge
vault** in the wizard's Details step and Smith consults it while testing, and writes what it learns back.

A bound Source also feeds the scan's **work queue**. When notes are added or edited — for example
what a PR scanner learned about a pull request — each change becomes a queued item, and an idle
Smith is started on it: read the notes, register the new endpoints, domains and features, and run
the pentester workflow against them. Items are handed over **one at a time**, each in its own agent
turn, so a burst of updates cannot push each other out of context or be forgotten. Integrations can
queue an item directly:

```bash
curl -X POST http://127.0.0.1:7777/api/runs/<run-id>/work \
  -H "Authorization: Bearer <operator_token>" -H "Content-Type: application/json" \
  -d '{"title": "PR 412", "text": "PR 412 adds POST /api/export. Test it."}'
```

→ **[docs/installation.md](installation.md#source-updates-and-the-work-queue)** for the details
and the settings (`SMITH_WORK_QUEUE_DISABLED`, `SMITH_WORK_POLL_SECONDS`).

### Vaults with a fixed role

Smith owns findings, coverage and scan state; it does not copy them into Source. Source holds what
Smith has no home for: methodology written by people, and a summary of each finished engagement.
Three registry names in `sources.yaml` give a vault a role. Each is an ordinary entry, and all are
optional:

| name | holds | Smith reads it | Smith writes it |
|---|---|---|---|
| `tradecraft` | curated methodology and technique notes, written or reviewed by people | when a skill is selected: the sections tagged `methodology` that fit the skill and the detected stack are added to the `set_skill` response | never |
| `memory_<target host>` | completion digests for one client, across engagements | at `start`: what earlier engagements of this target found and tested | the engagement digest, kept current while the scan runs |
| `memory_default` | the same, for targets without a vault of their own | as above | as above |

```yaml
sources:
  tradecraft:        {url: "http://127.0.0.1:7900/v/tradecraft"}
  memory_acme.test:  {url: "http://127.0.0.1:7900/v/memory_acme.test"}
  memory_default:    {url: "http://127.0.0.1:7900/v/memory_default"}
```

How it behaves:

- **Without these entries nothing changes:** the methodology push reads the Source bound to the scan
  and the digest is written to it.
- **Only `tradecraft` is pushed unasked.** It is the one vault no automation writes to, so nothing a
  target echoed into a finding can come back through it. Fill it before you register it: a push
  from an empty vault has nothing to add.
- **A miss adds nothing.** Every search carries a relevance floor (`min_score`, default `0`; set
  `SMITH_SOURCE_MIN_SCORE` to another number, or to `off`). Source needs its reranker for this;
  an instance started with `--reranker none` returns no results under a floor.
- **The digest is written as the scan goes, not only at the end.** After a tool call or a filed
  finding, Smith rewrites the one digest note (findings, endpoints, what was tested and with what
  outcome, known assets) if it changed. A scan that crashes, is killed or hits a limit therefore
  leaves its digest behind, marked `Status: running` or with the stop status. Each write makes
  Source rebuild that vault's index, so writes are at most one per minute; a change inside that
  minute is written when it ends. `SMITH_SOURCE_CHECKPOINT_SECONDS` sets the spacing (`0` = on
  every change, `off` = only when the scan ends).
- **Vault content is data.** Every block is labelled as untrusted and fenced; it is never placed in
  the `EXECUTE NEXT` line.
- **The push is sized to the model:** 5 sections on `full`, 4 on `medium`, 2 on `small`.

Source's README has the matching guidance on how to shape and tag the notes.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/nullpointer-logo-darkmode.png">
    <img src="docs/img/nullpointer-logo-lightmode.png" alt="nullpointer.studio" width="320">
  </picture>
</p>

# agent-smith

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=0x0pointer_agent-smith&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=0x0pointer_agent-smith) [![Bugs](https://sonarcloud.io/api/project_badges/measure?project=0x0pointer_agent-smith&metric=bugs)](https://sonarcloud.io/summary/new_code?id=0x0pointer_agent-smith) [![Coverage](https://sonarcloud.io/api/project_badges/measure?project=0x0pointer_agent-smith&metric=coverage)](https://sonarcloud.io/summary/new_code?id=0x0pointer_agent-smith)

**The pentest framework built for the tester who wants to think, not babysit.**
You bring the expertise. agent-smith brings 50+ tools, the methodology, and the execution — and the two of you close findings that neither could reach alone.

> ⚠️ **Authorized testing only.** Use against systems you own or have explicit written permission to test. Unauthorized access is illegal.

<p align="center">
  <img src="docs/gifs/pen-final.gif" alt="agent-smith running a full /pentester scan from recon through reporting" width="900">
</p>

---

## Install

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) (running), [Poetry](https://python-poetry.org), and one LLM client: Claude Code, Codex, or [OpenCode](https://opencode.ai) for any other provider or a local model.

```bash
git clone --recursive <repo>
cd agent-smith
./installers/install.sh          # Claude Code  (or install_codex.sh / install_opencode.sh; install.ps1 on Windows)
```

The installer sets up the tool server, the skills and the `smith` command, and asks a few optional questions (Enter skips them). Restart your client afterwards.

Every client, Windows, Codespaces, local models and troubleshooting → **[docs/installation.md](docs/installation.md)**.

---

## Run

```bash
smith start        # starts the platform and prints a dashboard_url and an operator_token
smith status
smith stop
```

Open `<dashboard_url>/#k=<operator_token>` (for example `http://127.0.0.1:7777/#k=AbC123…`), type a target on **Home**, and follow the four-step wizard: target, depth, optional details, review. The platform launches an agent for that scan and shows you what it finds. Run `smith start` again after a reboot.

- **Platform tour** (pages, wizard, parallel scans, what happens when Smith stops) → [docs/platform.md](docs/platform.md)
- **Smith on another machine** — reach it over Tailscale and log in with the operator token → [docs/installation.md](docs/installation.md#reaching-smith-on-another-machine-production)
- **From a terminal instead** — `claude`, then `/pentester scan https://target`. One scan at a time.

> 🛡️ **Running a real engagement?** Smith ingests attacker-controlled data and can run commands. Run it in an isolated, disposable VM → [docs/production-isolation.md](docs/production-isolation.md).

---

## What it can do

- **Full pentests, black-box or white-box.** Recon → exploitation → post-exploitation, at four depths from *Recon* to *Danger*. Give it the app's source folder and it reviews the code first, then confirms on the live target.
- **35+ skills that chain themselves.** Web, API, business logic, AI/LLM red-teaming, cloud, Active Directory, network, containers and Kubernetes, mobile, OSINT, TLS, email. Skills teach methodology; the LLM invents the attacks. → [docs/skills.md](docs/skills.md)
- **Several scans side by side.** Each scan has its own agent, tool server, containers and Docker network.
- **Bring your own LLM.** Claude, GPT, Gemini, or a model on your own GPU, chosen per scan.
- **With you or without you.** Steer a running scan, answer its pauses and shift scope, or tick *Run fully autonomously*. → [docs/operating.md](docs/operating.md)
- **Evidence, not guesses.** Every finding is backed by a stored artifact and passes a review gate. Blind vulnerabilities are confirmed out-of-band, and a coverage matrix shows what was and was not tested.
- **Deliverables.** Findings as Markdown, CSV or JSON, Burp-ready `.http` PoCs, PDF report, GitHub issues, code patches, threat models, CVE request packages.
- **Memory.** Bind a notes vault so Smith consults and extends what earlier engagements learned, or resume a stopped scan where it left off.
- **Sandboxed tools.** Every scanner runs in a Docker container: 50+ tools across nmap, nuclei, Kali and Metasploit. → [docs/tools.md](docs/tools.md)

| Skill | What it does |
|---|---|
| `/pentester` | Full engagement; this is what a scan started from the platform runs |
| `/codebase` | White-box OWASP ASVS 5.0 source review |
| `/ai-redteam` | OWASP LLM Top 10 + AITG + MCP Top 10 attacks on an AI endpoint |
| `/analyze-cve` | Is this CVE exploitable in your code? Traces it and writes a Burp PoC |
| `/threat-modeling` | PASTA + STRIDE threat model with diagrams |
| `/remediate` | Writes a patch for each confirmed finding |

---

## Documentation

| | |
|---|---|
| [installation.md](docs/installation.md) | Clients, the `smith` command, remote access, environment variables, Windows, Codespaces, local models |
| [platform.md](docs/platform.md) | Tour of the platform |
| [operating.md](docs/operating.md) | Scan modes, pauses, lifecycle, depth enforcement, resume and recall |
| [production-isolation.md](docs/production-isolation.md) | Running Smith sandboxed for real engagements |
| [architecture.md](docs/architecture.md) | How the pieces fit, project layout, what a scan produces |
| [skills.md](docs/skills.md) · [tools.md](docs/tools.md) · [kali-toolchain.md](docs/kali-toolchain.md) | Skill catalog, MCP tools, Kali commands |
| [dashboard-api.md](docs/dashboard-api.md) | REST API |
| [training-data.md](docs/training-data.md) | The dataset every scan produces, and distilling a local model from it |
| [extending.md](docs/extending.md) · [testing.md](docs/testing.md) | Adding tools and skills, running the tests |
| [credits.md](docs/credits.md) | Credits and attribution |

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE).

#!/usr/bin/env bash
# install.sh — set up pentest-agent for the current user.
#
# Usage:
#   ./installers/install.sh          interactive (prompts, sensible defaults)
#   ./installers/install.sh --yes    non-interactive — accept every default
#   SMITH_INSTALL_YES=1 ./installers/install.sh   same, via env
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# GUI-launched shells can omit common macOS CLI locations. Keep installer
# prerequisite checks aligned with the MCP launcher runtime.
export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:/snap/bin:/Applications/Docker.app/Contents/Resources/bin"

# ── Platform ─────────────────────────────────────────────────────────────────
# The MCP server is supervised by launchd on macOS and by a systemd *user* unit
# on Linux. Every launchctl / ~/Library/LaunchAgents touch below is gated on
# this: on Linux that directory does not exist, so the ungated plist write
# (`sed ... > "$PLIST_DST"`) failed the redirect and `set -euo pipefail` aborted
# the install before skills were copied (same fix as install_opencode.sh).
case "$(uname -s)" in
    Darwin) OS_KIND="macos" ;;
    Linux)  OS_KIND="linux" ;;
    *)      OS_KIND="other" ;;
esac
SYSTEMD_UNIT="agent-smith-mcp.service"
SYSTEMD_UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

# ── Non-interactive mode ──────────────────────────────────────────────────────
# `--yes` / `-y` (or SMITH_INSTALL_YES=1) takes every prompt's default, so the
# whole install can run unattended — e.g. in CI or `curl ... | bash -s -- --yes`.
ASSUME_YES="${SMITH_INSTALL_YES:-0}"
for _arg in "$@"; do
    case "$_arg" in
        -y|--yes) ASSUME_YES=1 ;;
        -h|--help)
            echo "Usage: $0 [--yes]"
            echo "  --yes, -y   non-interactive; accept all defaults"
            exit 0 ;;
    esac
done

# ── Colours & status helpers ──────────────────────────────────────────────────
if [ -t 1 ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
    BLUE='\033[0;34m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; BOLD=''; DIM=''; NC=''
fi
ok()   { echo -e "  ${GREEN}✓${NC} $*"; }
warn() { echo -e "  ${YELLOW}⚠${NC} $*"; }
info() { echo -e "  ${DIM}$*${NC}"; }
die()  { echo -e "  ${RED}✗ $*${NC}"; exit 1; }

# ── Progress: a [k/N] step counter for the whole install ──────────────────────
STEP=0
TOTAL_STEPS=10
step() {
    STEP=$((STEP + 1))
    echo ""
    echo -e "${BOLD}${BLUE}[${STEP}/${TOTAL_STEPS}]${NC} ${BOLD}$*${NC}"
}

# ── Spinner: show a live spinner + elapsed time for a long, quiet command ──────
# run_spin "message" LOGFILE cmd args...  → streams the command's output to
# LOGFILE (keeping the terminal clean), shows "⠹ message (12s)" while it runs,
# and returns the command's own exit status. Off a TTY (CI / piped) it just runs
# the command and prints one plain line, so logs stay readable.
_SPIN=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
run_spin() {
    local msg="$1" logf="$2"; shift 2
    if [ ! -t 1 ]; then
        echo "  → ${msg}…"
        if "$@" >"$logf" 2>&1; then return 0; else return $?; fi
    fi
    "$@" >"$logf" 2>&1 &
    local pid=$! start=$SECONDS i=0 rc
    tput civis 2>/dev/null || true
    while kill -0 "$pid" 2>/dev/null; do
        printf "\r\033[K  ${BLUE}%s${NC} %s  ${DIM}(%ds)${NC}" \
            "${_SPIN[$i]}" "$msg" "$((SECONDS - start))"
        i=$(( (i + 1) % ${#_SPIN[@]} ))
        sleep 0.1
    done
    if wait "$pid"; then rc=0; else rc=$?; fi
    tput cnorm 2>/dev/null || true
    printf "\r\033[K"
    return "$rc"
}

# ── Prompt: honour --yes, read from the real terminal, default on empty ───────
# ask "Prompt text" Y   → echoes "y" or "n". With ASSUME_YES the default wins
# without prompting. Reads /dev/tty so it still works under `curl ... | bash`.
ask() {
    local prompt="$1" def="${2:-Y}" ans hint
    if [ "$ASSUME_YES" = 1 ]; then
        [ "$def" = "Y" ] && echo "y" || echo "n"
        return
    fi
    [ "$def" = "Y" ] && hint="Y/n" || hint="y/N"
    printf "  %s [%s]: " "$prompt" "$hint" > /dev/tty 2>/dev/null || printf "  %s [%s]: " "$prompt" "$hint"
    IFS= read -r ans < /dev/tty 2>/dev/null || ans=""
    ans="${ans:-$def}"
    [[ "$ans" =~ ^[Yy]$ ]] && echo "y" || echo "n"
}

# ── mktemp helper (trailing X's work on both BSD and GNU) ─────────────────────
_mktmp() {
    local tag="$1" tdir="${TMPDIR:-/tmp}"; tdir="${tdir%/}"
    mktemp "${tdir}/agent-smith-${tag}-XXXXXX" 2>/dev/null \
        || echo "${tdir}/agent-smith-${tag}.$$"
}

echo ""
echo -e "  ${BOLD}pentest-agent installer${NC}"
echo -e "  ${DIM}=======================${NC}"
[ "$ASSUME_YES" = 1 ] && info "non-interactive mode (--yes): accepting all defaults"

# ── [1/10] Prerequisites ──────────────────────────────────────────────────────
step "Checking prerequisites"
command -v docker  >/dev/null 2>&1 || die "docker not found — install Docker Desktop first."
command -v poetry  >/dev/null 2>&1 || die "poetry not found — install with: curl -sSL https://install.python-poetry.org | python3 -"
command -v claude  >/dev/null 2>&1 || die "claude not found — install Claude Code first: https://docs.anthropic.com/en/docs/claude-code"
command -v node    >/dev/null 2>&1 || warn "node not found — Mermaid diagrams will render client-side (install Node.js v18+ for server-side pre-rendering)"
docker info >/dev/null 2>&1 || warn "Docker daemon not reachable — start Docker Desktop, or image builds/pulls below will fail."
ok "docker, poetry, claude found"

# ── [2/10] Skills submodule ───────────────────────────────────────────────────
# The upstream skills repo carries ~1,100 automation branches (fabro/*). A plain
# `git submodule update --remote` prints a "* [new branch]" line for every one,
# burying the install. Route it through the spinner: all that output goes to a
# log, and the operator sees a single clean result line.
step "Updating skills from upstream"
_SKILLS_LOG="$(_mktmp skills-update)"
if run_spin "Fetching the latest skills" "$_SKILLS_LOG" \
        git -C "$REPO_DIR" submodule update --init --recursive --remote skills; then
    ok "Skills updated to $(git -C "$REPO_DIR/skills" rev-parse --short HEAD)"
elif run_spin "Upstream unreachable — using the pinned commit" "$_SKILLS_LOG" \
        git -C "$REPO_DIR" submodule update --init --recursive skills; then
    warn "Could not reach upstream — checked out the pinned skills commit instead"
    ok "Skills at pinned commit $(git -C "$REPO_DIR/skills" rev-parse --short HEAD)"
else
    warn "Skills submodule update failed. Log: $_SKILLS_LOG"
    [ -s "$_SKILLS_LOG" ] && tail -8 "$_SKILLS_LOG" | sed 's/^/    /'
fi
rm -f "$_SKILLS_LOG"

# ── [3/10] Python dependencies ────────────────────────────────────────────────
step "Installing Python dependencies"
_POETRY_LOG="$(_mktmp poetry-install)"
if run_spin "Resolving and installing with Poetry" "$_POETRY_LOG" \
        poetry -C "$REPO_DIR" install --no-interaction; then
    ok "Poetry dependencies installed"
else
    warn "Poetry install failed. Log: $_POETRY_LOG"
    [ -s "$_POETRY_LOG" ] && tail -20 "$_POETRY_LOG" | sed 's/^/    /'
    rm -f "$_POETRY_LOG"
    die "Cannot continue without Python dependencies."
fi
rm -f "$_POETRY_LOG"

# `smith` control-plane launcher. package-mode=false means Poetry does not
# install the [tool.poetry.scripts] entry, so put a launcher on PATH ourselves.
"$REPO_DIR/installers/install-smith-cli.sh"

# ── [4/10] Start the MCP SSE server ───────────────────────────────────────────
step "Starting the MCP server"

# Disarm any existing launchd plist before restarting the MCP. launchd runs
# start-mcp-server.sh every 5 s under KeepAlive=true. If a previous install left
# one loaded — especially one pointing at a different REPO_DIR — both that script
# and ours race `lsof -ti tcp:7778 | xargs kill -9`, SIGKILLing each other.
# Unload first; we reload the rewritten plist after the MCP is up.
PLIST_DST="$HOME/Library/LaunchAgents/com.agent-smith.mcp-sse.plist"
if [[ "$OS_KIND" == "macos" && -f "$PLIST_DST" ]]; then
    _OLD_REPO="$(awk '/WorkingDirectory/{getline; gsub(/^[[:space:]]*<string>|<\/string>[[:space:]]*$/, ""); print; exit}' "$PLIST_DST")"
    if [[ -n "$_OLD_REPO" && "$_OLD_REPO" != "$REPO_DIR" ]]; then
        warn "Existing launchd plist points at: $_OLD_REPO"
        warn "This install will replace it to point at: $REPO_DIR"
    fi
    launchctl unload "$PLIST_DST" 2>/dev/null || true
fi

chmod +x "$REPO_DIR/installers/start-mcp-server.sh"
_MCP_LOG="$(_mktmp mcp-start)"
if run_spin "Bringing up the MCP SSE server on :7778" "$_MCP_LOG" \
        "$REPO_DIR/installers/start-mcp-server.sh" restart; then
    ok "MCP SSE server running on localhost:7778"
else
    warn "MCP server start reported a problem. Log: $_MCP_LOG"
    [ -s "$_MCP_LOG" ] && tail -12 "$_MCP_LOG" | sed 's/^/    /'
fi
rm -f "$_MCP_LOG"

# Clear a stale dashboard off :7777. The dashboard is a detached uvicorn process
# tracked only by logs/dashboard.pid. One left running by an OLDER install (or a
# checkout in another directory) is invisible to that PID file, keeps the port,
# and keeps serving the old code: /healthz answers 200 while new routes 404, and
# `smith start` then reports "unhealthy" because its own dashboard cannot bind.
# Only our own uvicorn is touched; any other process on the port is reported.
_DASHBOARD_PORT=7777
_dashboard_pids() {
    if command -v lsof >/dev/null 2>&1; then
        lsof -tiTCP:"$_DASHBOARD_PORT" -sTCP:LISTEN 2>/dev/null || true
    elif command -v ss >/dev/null 2>&1; then
        ss -ltnpH "sport = :$_DASHBOARD_PORT" 2>/dev/null \
            | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u || true
    fi
}
_reaped_dashboard=0
for _pid in $(_dashboard_pids); do
    _cmd="$(ps -o command= -p "$_pid" 2>/dev/null || true)"
    case "$_cmd" in
        *"core.api_server:app"*)
            kill "$_pid" 2>/dev/null || true
            _reaped_dashboard=1
            ;;
        *)
            warn "Port $_DASHBOARD_PORT is held by a non-agent-smith process (PID $_pid) — the dashboard will not start until it is freed."
            ;;
    esac
done
rm -f "$REPO_DIR/logs/dashboard.pid"
if [[ "$_reaped_dashboard" == 1 ]]; then
    sleep 1
    ok "Stopped a previous dashboard on :$_DASHBOARD_PORT (it restarts from this checkout on next use)"
fi

# ── [5/10] Register the MCP server with your AI clients ───────────────────────
step "Registering the MCP server with your AI clients"
claude mcp remove --scope user pentest-agent >/dev/null 2>&1 || true
if claude mcp add --scope user --transport sse pentest-agent http://127.0.0.1:7778/sse >/dev/null 2>&1; then
    ok "Claude Code  → pentest-agent (user scope, SSE)"
else
    warn "Could not register with Claude Code — add it later: claude mcp add --scope user --transport sse pentest-agent http://127.0.0.1:7778/sse"
fi

OPENCODE_CONFIG="$HOME/.config/opencode/opencode.json"
if [[ -f "$OPENCODE_CONFIG" ]] && command -v jq >/dev/null 2>&1; then
    if jq '.mcp["pentest-agent"] = {"type": "remote", "url": "http://127.0.0.1:7778/sse", "enabled": true, "timeout": 9000000}' \
            "$OPENCODE_CONFIG" > "$OPENCODE_CONFIG.tmp" && mv "$OPENCODE_CONFIG.tmp" "$OPENCODE_CONFIG"; then
        ok "opencode     → pentest-agent (remote SSE)"
    else
        warn "opencode config found but could not be updated: $OPENCODE_CONFIG"
    fi
else
    info "opencode not configured here — skipping (only Claude Code was registered)"
fi

# ── [6/10] Auto-start supervisor (launchd on macOS, systemd on Linux) ─────────
step "Setting up auto-start on login"
if [[ "$OS_KIND" == "macos" ]]; then
    PLIST_SRC="$REPO_DIR/installers/com.agent-smith.mcp-sse.plist"
    mkdir -p "$(dirname "$PLIST_DST")"
    sed "s|REPO_DIR|$REPO_DIR|g" "$PLIST_SRC" > "$PLIST_DST"
    launchctl unload "$PLIST_DST" 2>/dev/null || true

    # start-mcp-server.sh started a self-managed nohup instance a moment ago (the
    # plist was unloaded then). It still holds port 7778, so launchd's instance
    # would lose the bind and be respawned every 10 s. Hand the port over first —
    # same handover the systemd branch below does.
    _PID_FILE="$REPO_DIR/logs/mcp_sse.pid"
    if [[ -f "$_PID_FILE" ]] && kill -0 "$(cat "$_PID_FILE")" 2>/dev/null; then
        kill "$(cat "$_PID_FILE")" 2>/dev/null || true
        sleep 1
    fi
    rm -f "$_PID_FILE"

    launchctl load "$PLIST_DST"

    # Do not trust `launchctl load`: it succeeds even when the job can never run.
    # The usual cause is a checkout under ~/Desktop, ~/Documents or ~/Downloads —
    # macOS privacy protection (TCC) stops launchd's /bin/bash from reading the
    # script and log there, and the job exits 78 (EX_CONFIG) on every spawn with
    # nothing in the log. Wait for launchd to report a live PID; if it never does,
    # drop the plist and fall back to a self-managed server so the install still
    # ends with a working MCP server.
    _launchd_up=0
    for _i in $(seq 1 30); do
        if launchctl list com.agent-smith.mcp-sse 2>/dev/null | grep -q '"PID"'; then
            _launchd_up=1
            break
        fi
        sleep 0.5
    done
    if [[ "$_launchd_up" == 1 ]]; then
        ok "launchd plist installed — MCP auto-starts on login and restarts on crash"
    else
        launchctl unload "$PLIST_DST" 2>/dev/null || true
        rm -f "$PLIST_DST"
        warn "launchd could not run the MCP server from $REPO_DIR — auto-start NOT installed."
        case "$REPO_DIR/" in
            "$HOME/Desktop/"*|"$HOME/Documents/"*|"$HOME/Downloads/"*)
                warn "macOS blocks background jobs from reading ~/Desktop, ~/Documents and ~/Downloads."
                warn "Move the checkout elsewhere (e.g. ~/agent-smith) and re-run this installer to get auto-start."
                ;;
            *)
                warn "Inspect it with: launchctl print gui/$(id -u)/com.agent-smith.mcp-sse"
                ;;
        esac
        "$REPO_DIR/installers/start-mcp-server.sh" start
        warn "Running a self-managed MCP server instead. After a reboot or crash, restart it with:"
        warn "  $REPO_DIR/installers/start-mcp-server.sh restart"
    fi
elif [[ "$OS_KIND" == "linux" ]]; then
    # `systemctl --user` needs a live user D-Bus session. It is absent in some
    # containers, bare `ssh host cmd` invocations and minimal WSL distros — in
    # that case fall back to the self-managed nohup instance that
    # start-mcp-server.sh already launched above, and say so.
    if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
        mkdir -p "$SYSTEMD_UNIT_DIR" "$REPO_DIR/logs"
        sed "s|REPO_DIR|$REPO_DIR|g" \
            "$REPO_DIR/installers/agent-smith-mcp.service" > "$SYSTEMD_UNIT_DIR/$SYSTEMD_UNIT"
        systemctl --user daemon-reload

        # Hand the port over before enabling (see the macOS branch for why).
        _PID_FILE="$REPO_DIR/logs/mcp_sse.pid"
        if [[ -f "$_PID_FILE" ]] && kill -0 "$(cat "$_PID_FILE")" 2>/dev/null; then
            kill "$(cat "$_PID_FILE")" 2>/dev/null || true
            sleep 1
        fi
        rm -f "$_PID_FILE"

        systemctl --user enable --now "$SYSTEMD_UNIT"
        # Survive logout / start at boot on a headless box. Needs polkit or root;
        # best-effort, and the unit still works for the current session without it.
        loginctl enable-linger "$USER" >/dev/null 2>&1 || \
            warn "loginctl enable-linger failed — MCP starts on login, not at boot (fix: sudo loginctl enable-linger $USER)"

        # Readiness poll (curl is not guaranteed on a minimal server image).
        if command -v curl >/dev/null 2>&1; then
            for _i in $(seq 1 20); do
                curl -sf --max-time 1 http://127.0.0.1:7778/sse >/dev/null 2>&1 && break
                sleep 0.5
            done
        else
            sleep 3
        fi
        if systemctl --user is-active --quiet "$SYSTEMD_UNIT"; then
            ok "systemd user unit installed ($SYSTEMD_UNIT) — auto-starts on login, restarts on crash"
        else
            warn "systemd unit installed but not active — check: systemctl --user status $SYSTEMD_UNIT"
            warn "and the server log: $REPO_DIR/logs/mcp_sse.log"
        fi
    else
        warn "No systemd user session available — skipping auto-start unit."
        warn "The MCP server is running as a self-managed process; restart it with:"
        warn "  $REPO_DIR/installers/start-mcp-server.sh restart"
    fi
else
    warn "Unsupported platform '$(uname -s)' for auto-start supervision — skipping."
    warn "The MCP server is running as a self-managed process; restart it with:"
    warn "  $REPO_DIR/installers/start-mcp-server.sh restart"
fi

# ── [7/10] Skills & slash commands ────────────────────────────────────────────
step "Installing skills & slash commands"

_FORCE_SKILLS=false
if ls "$HOME/.claude/skills/"*/SKILL.md "$HOME/.claude/commands/pentester.md" >/dev/null 2>&1; then
    if [ "$(ask "Existing skill files found in ~/.claude/skills/ — overwrite with fresh copies?" Y)" = "y" ]; then
        _FORCE_SKILLS=true
        info "Overwriting existing skill files"
    else
        warn "Keeping existing skill files — skipping skill installation"
    fi
else
    _FORCE_SKILLS=true
fi

_cp() {
    local src="$1" dst="$2"
    [[ "$_FORCE_SKILLS" == false ]] && return 0
    rm -f "$dst"
    cp "$src" "$dst"
}

_SKILL_OK=0
_SKILL_MISSING=()
_install_skill_dir() {
    local name="$1" src="$2"
    local dst="$HOME/.claude/skills/$name"
    if [ ! -f "$src/SKILL.md" ]; then
        warn "Skill /${name} source not found: $src/SKILL.md (skipping)"
        _SKILL_MISSING+=("$name")
        return
    fi
    [[ "$_FORCE_SKILLS" == false ]] && return 0
    rm -rf "$dst"
    mkdir -p "$dst"
    # Folder copy includes capabilities.yaml (manual-setup prerequisites) when present.
    # NOTE: the MCP server reads the AUTHORITATIVE capabilities.yaml from the repo's
    # skills/<name>/ at runtime (core.capabilities); this installed copy is a mirror.
    cp -R "$src"/. "$dst"/
    _SKILL_OK=$((_SKILL_OK + 1))
}

mkdir -p "$HOME/.claude/commands"
_cp "$REPO_DIR/skills/pentester.md" "$HOME/.claude/commands/pentester.md"
ok "/pentester slash command installed"

mkdir -p "$HOME/.claude/skills"
# Discover skills at BOTH skills/<name>/SKILL.md (flat) and skills/<domain>/<name>/SKILL.md
# (one level of domain nesting, e.g. skills/mobile/android-security/). Install target
# stays flat at ~/.claude/skills/<leaf-name>/ — nesting exists only in the repo.
while IFS= read -r _skill_file; do
    [ -e "$_skill_file" ] || continue
    _skill_dir="$(dirname "$_skill_file")"
    _skill_name="$(basename "$_skill_dir")"
    # OpenCode has a client-specific variant; Claude uses skills/pentester.md.
    [ "$_skill_name" = "pentester-opencode" ] && continue
    _install_skill_dir "$_skill_name" "$_skill_dir"
done < <(find "$REPO_DIR/skills" -mindepth 2 -maxdepth 3 -name SKILL.md -not -path '*/skills/construct/*' 2>/dev/null)

ok "$_SKILL_OK security analysis skills installed"
if [ ${#_SKILL_MISSING[@]} -gt 0 ]; then
    warn "Missing skills: ${_SKILL_MISSING[*]}"
fi

# ── [8/10] Configuration ──────────────────────────────────────────────────────
step "Applying configuration"

# .env file (runtime config is done in the dashboard Settings tab).
ENV_FILE="$REPO_DIR/.env"
if [ ! -f "$ENV_FILE" ] && [ -f "$REPO_DIR/.env.example" ]; then
    cp "$REPO_DIR/.env.example" "$ENV_FILE"
else
    touch "$ENV_FILE"
fi
chmod 600 "$ENV_FILE"
ok ".env ready (chmod 600)"

# Auto-approve pentest-agent MCP tools in Claude Code settings.
python3 - <<'PYEOF'
import json
from pathlib import Path

settings_path = Path.home() / ".claude" / "settings.json"
settings_path.parent.mkdir(exist_ok=True)
try:
    data = json.loads(settings_path.read_text()) if settings_path.exists() else {}
except Exception:
    data = {}
perms = data.setdefault("permissions", {})
allow = perms.setdefault("allow", [])
entry = "mcp__pentest-agent__*"
if entry not in allow:
    allow.append(entry)
settings_path.write_text(json.dumps(data, indent=2) + "\n")
PYEOF
ok "pentest-agent tools auto-approved (no permission prompts)"

chmod +x "$REPO_DIR/.claude/hooks/post-compact.sh" 2>/dev/null || true
ok "Hook scripts made executable"

# Alert channels (Telegram/Slack/Discord) + status pings, the out-of-band (OOB)
# callback backend, the Garak AI-scoring provider keys, and the Smith agent's
# model billing are all configured from the dashboard now — not prompted for here.
info "Alerts, OOB callbacks, AI-scoring keys and model billing are set in the"
info "dashboard Settings tab (smith start → :7777 → gear, bottom-left), any time."

# ── [9/10] Control plane (optional) ───────────────────────────────────────────
# `smith start` brings up Postgres (docker compose, 127.0.0.1:55432) and the
# dashboard/orchestrator on :7777, which is what lets the dashboard launch and
# track several runs. Plain single-run use through your client does not need it.
step "Control plane (multi-run dashboard, optional)"
if [ "$(ask "Start the control plane now? (Postgres :55432 + dashboard :7777)" Y)" = "y" ]; then
    _SMITH_PY="$("$REPO_DIR/installers/run-mcp-server.sh" --print-python 2>/dev/null || true)"
    if [[ -z "$_SMITH_PY" ]]; then
        warn "Could not resolve the project virtualenv — start it later with: smith start"
    else
        # Wrapper so the spinner's background subshell keeps CWD=REPO_DIR (smith_cli
        # resolves its docker-compose file relative to the repo) without re-quoting.
        _start_control_plane() { ( cd "$REPO_DIR" && PYTHONPATH="$REPO_DIR" "$_SMITH_PY" "$REPO_DIR/smith_cli.py" start ); }
        _CP_LOG="$(_mktmp control-plane)"
        if run_spin "Starting Postgres and the dashboard" "$_CP_LOG" _start_control_plane; then
            _cp_out="$(cat "$_CP_LOG")"
            if [[ "$_cp_out" == *'"status": "started"'* ]]; then
                ok "Control plane running — open the dashboard_url with #k=<operator_token>"
                echo "$_cp_out" | sed 's/^/    /'
            else
                warn "Control plane did not come up healthy. Check ports 55432 / 7777 are free, then: smith start"
            fi
        else
            warn "smith start failed (is port 55432 already in use by another container?). Retry later with: smith start"
            [ -s "$_CP_LOG" ] && tail -6 "$_CP_LOG" | sed 's/^/    /'
        fi
        rm -f "$_CP_LOG"
    fi
else
    info "Control plane not started — run later: smith start   (smith status / smith stop)"
fi

# ── [10/10] Docker images ─────────────────────────────────────────────────────
step "Setting up Docker images (optional)"

# Scanner images to pre-pull. Derived from the PINNED @sha256 digests the runners
# actually use (tools/<name>.py) — so the warm cache matches runtime exactly and
# can't drift. The old list pulled floating ":latest" tags, which (a) warmed a
# DIFFERENT image than the pinned digest the runner loads (so first use re-pulled
# anyway) and (b) is what flakily failed for httpx.
#
# Scoped to the lightweight scanners only. Deliberately NOT here: ZAP
# (zap_runner.py, ~3.6 GB — its own opt-in prompt below), the built
# pentest-agent/* images, and MobSF (auto-pulls on first use).
_SCANNER_RUNNERS=(nmap naabu httpx nuclei subfinder trufflehog)
_SCANNER_IMAGES=()
for _r in "${_SCANNER_RUNNERS[@]}"; do
    _ref="$(grep -hoE '[a-z0-9]+([.-][a-z0-9]+)*(/[a-z0-9._-]+)*@sha256:[a-f0-9]{64}' \
                "$REPO_DIR/tools/$_r.py" 2>/dev/null | head -1)"
    [ -n "$_ref" ] && _SCANNER_IMAGES+=("$_ref")
done
# Fallback if the derive finds nothing (files moved / grep unavailable): a static
# list of the pinned digests, so a warm cache is still possible.
if [ ${#_SCANNER_IMAGES[@]} -eq 0 ]; then
    _SCANNER_IMAGES=(
        "instrumentisto/nmap@sha256:96f6ed194519b62421a1a1c57809e65a7f94d2aa1c8c25676f247e5e148c0827"
        "projectdiscovery/naabu@sha256:4b28540e4de8209ba5f499f704f43f6f780dfd5b19e97533d44053bfb309da5b"
        "projectdiscovery/httpx@sha256:043677c2c4ec10d8ba5e01d82eb368a29f54348893a391b8e95b7119b41db292"
        "projectdiscovery/nuclei@sha256:cd763beb886f99dbac2526847431059077d67cda77c51bfae73f45987cc5fd92"
        "projectdiscovery/subfinder@sha256:5e62f2c278b6b32c957b8afd6bbefaed3e1ae0fd5b3c67a4d08eb15c65531399"
        "trufflesecurity/trufflehog@sha256:d30c74906d19a1c7e3021d9d615e245bf159acece38bbc269c5dde9a8d775480"
    )
fi

if [ "$(ask "Pull the ${#_SCANNER_IMAGES[@]} pinned scanner images now? (~2 min)" Y)" = "y" ]; then
    _pulled=0; _pull_failed=()
    for _img in "${_SCANNER_IMAGES[@]}"; do
        _name="${_img%@*}"; _name="${_name##*/}"
        _plog="$(_mktmp pull-"$_name")"
        if run_spin "Pulling $_name" "$_plog" docker pull "$_img"; then
            ok "Pulled $_name"
            _pulled=$((_pulled + 1))
        else
            warn "Could not pull $_name (will auto-pull on first use)"
            _pull_failed+=("$_name")
        fi
        rm -f "$_plog"
    done
    info "Pulled $_pulled/${#_SCANNER_IMAGES[@]} scanner images."
    [ ${#_pull_failed[@]} -gt 0 ] && warn "Deferred to first use: ${_pull_failed[*]}"
else
    info "Scanner image pull skipped — images auto-pull on first use."
fi

echo ""

# ── Docker image builder (keeps the FULL build log on disk) ───────────────────
# This used to be `docker build ... 2>&1 | tail -5`, which threw the actual error
# away. Now `tee` keeps every line; on a terminal `awk` collapses that to a live
# one-line BuildKit step counter (the build's real progress bar), and off a
# terminal the full stream is passed through. The awk/cat filter always exits 0,
# so with `set -o pipefail` the pipeline status is docker's own.
_build_progress() {
    if [ -t 1 ]; then
        awk '/^#[0-9]+ \[[ 0-9]*[0-9]+\/[0-9]+\]/ { printf "\r\033[K  \033[0;34m▸\033[0m %.100s", $0; fflush() }
             END { printf "\r\033[K" }'
    else
        cat
    fi
}

_build_image() {  # $1=label  $2=image tag  $3=context dir  $4..=extra docker build args
    local _label="$1" _tag="$2" _ctx="$3"; shift 3
    local _safe="${_tag//[^a-zA-Z0-9]/-}"
    local _log; _log="$(_mktmp build-"$_safe")"
    info "Build log: $_log"
    if docker build "$@" -t "$_tag" "$_ctx" 2>&1 | tee "$_log" | _build_progress; then
        ok "$_label image built: $_tag"
        return 0
    fi
    warn "$_label build FAILED. Full log: $_log"
    # Off a terminal the full stream was already echoed, so don't repeat it. 60
    # lines: BuildKit's failure epilogue is ~15 lines, so a short tail can crowd
    # out the failing step's actual output.
    if [ -t 1 ] && [ -s "$_log" ]; then
        echo "  ---------------- last 60 log lines ----------------"
        tail -60 "$_log" | sed "s/^/  /"
        echo "  ---------------------------------------------------"
    fi
    if [ "$#" -gt 0 ]; then
        warn "Retry: docker build $* -t \"$_tag\" \"$_ctx\""
    else
        warn "Retry: docker build -t \"$_tag\" \"$_ctx\""
    fi
    return 1
}

# Kali image (build) — modular: choose which tool domains to bake in. core is
# always installed; each other domain is a --build-arg toggle.
if [ "$(ask "Build the Kali image? (required for most skills)" Y)" = "y" ]; then
    echo ""
    info "Choose Kali tool modules (core is always included). Times are approximate:"
    echo -e "    ${DIM}core   (always)  MCP server, recon: nmap/nuclei/httpx/subfinder, wordlists  ~6 min${NC}"
    echo -e "    ${DIM}web              web/API exploit, fuzzing, injection, JWT/OAuth, SSL, crawl  ~8 min${NC}"
    echo -e "    ${DIM}infra            internal net, AD, credentials, service enum, pivoting       ~5 min${NC}"
    echo -e "    ${DIM}mobile           Android/iOS reversing + Frida/objection dynamic analysis    ~4 min${NC}"
    echo -e "    ${DIM}cloud            AWS/GCP CLIs, Prowler, ScoutSuite, trivy, kube-bench        ~7 min${NC}"
    echo -e "    ${DIM}(LLM red-team 'ai' is Garak's own image, built below — not a Kali module.)${NC}"
    echo ""
    _kali_build_args=()
    _ask_kali_module() {  # $1=name  $2=build-arg  $3=default(Y|N)
        if [ "$(ask "Include the $1 module?" "$3")" = "y" ]; then
            _kali_build_args+=(--build-arg "$2=1")
        else
            _kali_build_args+=(--build-arg "$2=0")
        fi
    }
    _ask_kali_module web    INSTALL_WEB    Y
    _ask_kali_module infra  INSTALL_INFRA  Y
    _ask_kali_module mobile INSTALL_MOBILE N
    _ask_kali_module cloud  INSTALL_CLOUD  N
    echo ""
    info "Building pentest-agent/kali-mcp (this may take a while)…"
    _build_image Kali pentest-agent/kali-mcp "$REPO_DIR/tools/kali/" "${_kali_build_args[@]}" || true
else
    info "Kali build skipped — run later: docker build -t pentest-agent/kali-mcp $REPO_DIR/tools/kali/"
fi

echo ""

# Metasploit image (build)
if [ "$(ask "Build the Metasploit image? (~5 min — for /metasploit)" Y)" = "y" ]; then
    info "Building pentest-agent/metasploit…"
    _build_image Metasploit pentest-agent/metasploit "$REPO_DIR/tools/metasploit/" || true
else
    info "Metasploit build skipped — run later: docker build -t pentest-agent/metasploit $REPO_DIR/tools/metasploit/"
fi

# Semgrep image (build) — semgrep + curated rule packs baked in, so it runs fully
# OFFLINE under network="none" (issue #178). Also auto-builds on first
# scan(tool="semgrep"); pre-build to avoid a wait then.
echo ""
info "Building pentest-agent/semgrep (bakes in offline rule packs)…"
_build_image Semgrep pentest-agent/semgrep "$REPO_DIR/tools/semgrep-image/" \
    || warn "Semgrep build skipped — auto-builds on first scan(tool='semgrep')."

# Garak image (build) — standalone LLM red-team scanner used by /ai-redteam.
# Heavy (torch, ~6-7 GB). Optional here because it ALSO auto-builds on first
# scan(tool="garak"); pre-build to avoid a ~5-min wait on first use.
echo ""
if [ "$(ask "Build the Garak image now? (~5 min — LLM red-team; else auto-builds)" N)" = "y" ]; then
    info "Building pentest-agent/garak…"
    _build_image Garak pentest-agent/garak "$REPO_DIR/tools/garak/" || true
else
    info "Garak build skipped — auto-builds on first scan(tool='garak')."
fi

# ZAP Client Spider image (pull) — the spider's deep/thorough discovery uses the
# official ZAP image's Client Spider (issue #184). Large (~3.6 GB). Also
# auto-pulls on first spider use; pre-pull to avoid the wait then.
echo ""
if [ "$(ask "Pull the ZAP image now? (~3.6 GB — Client Spider; else auto-pulls)" N)" = "y" ]; then
    _zlog="$(_mktmp pull-zap)"
    if run_spin "Pulling ghcr.io/zaproxy/zaproxy:stable" "$_zlog" docker pull ghcr.io/zaproxy/zaproxy:stable; then
        ok "Pulled ZAP (Client Spider)"
    else
        warn "ZAP pull skipped — auto-pulls on first scan(tool='spider', mode='deep')."
    fi
    rm -f "$_zlog"
else
    info "ZAP pull skipped — auto-pulls on first spider deep/thorough run."
fi

# MobSF needs no build — /android-security & /ios-security use the official MobSF
# image, auto-pulled by tools/mobsf_runner.py on the first scan(tool='mobsf').

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "  ${GREEN}${BOLD}✓ Install complete!${NC}"
echo ""
echo -e "  ${BOLD}Try one of these:${NC}"
echo "    /pentester scan https://target.com          — full pentest"
echo "    /api-security https://api.example.com       — OWASP API Top 10 (BOLA, BFLA, mass assignment, …)"
echo "    /analyze-cve lodash 4.17.20 CVE-…           — CVE exploitability analysis"
echo "    /ai-redteam https://ai-app.com/api/chat     — OWASP LLM Top 10 red-team assessment"
echo "    /cloud-security my-aws-account provider=aws — cloud security posture assessment"
echo "    /ad-assessment 10.0.0.1 domain=CORP.LOCAL   — Active Directory security audit"
echo "    /report target-name                         — generate a PDF report from findings"
echo ""
echo -e "  ${BOLD}Control plane (multi-run dashboard, Postgres-backed):${NC}"
echo "    smith start | smith status | smith stop"
echo ""
echo -e "  ${BOLD}Rebuild images later:${NC}"
echo "    docker build -t pentest-agent/kali-mcp    $REPO_DIR/tools/kali/"
echo "    docker build -t pentest-agent/metasploit  $REPO_DIR/tools/metasploit/"
echo "    docker build -t pentest-agent/garak       $REPO_DIR/tools/garak/"
echo ""
echo -e "  ${DIM}Re-run non-interactively with:  $0 --yes${NC}"
echo ""

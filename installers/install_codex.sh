#!/usr/bin/env bash
# install_codex.sh - set up pentest-agent for OpenAI Codex
#
# Usage:
#   ./installers/install_codex.sh          interactive (prompts, sensible defaults)
#   ./installers/install_codex.sh --yes    non-interactive — accept every default
#   SMITH_INSTALL_YES=1 ./installers/install_codex.sh   same, via env
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
CODEX_SKILLS_DIR="$CODEX_HOME/skills"

# GUI-launched shells can omit common macOS CLI locations. Keep installer
# prerequisite checks aligned with the MCP launcher runtime.
export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:/snap/bin:/Applications/Docker.app/Contents/Resources/bin"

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
TOTAL_STEPS=7
step() {
    STEP=$((STEP + 1))
    echo ""
    echo -e "${BOLD}${BLUE}[${STEP}/${TOTAL_STEPS}]${NC} ${BOLD}$*${NC}"
}

# ── Spinner: show a live spinner + elapsed time for a long, quiet command ──────
# run_spin "message" LOGFILE cmd args...  → streams the command's output to
# LOGFILE (keeping the terminal clean), shows "⠹ message (12s)" while it runs,
# and returns the command's own exit status. Off a TTY it just runs the command.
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

_find_poetry() {
    if command -v poetry >/dev/null 2>&1; then
        command -v poetry
        return 0
    fi

    local macos_poetry="$HOME/Library/Application Support/pypoetry/venv/bin/poetry"
    if [[ -x "$macos_poetry" ]]; then
        printf '%s\n' "$macos_poetry"
        return 0
    fi

    local local_poetry="$HOME/.local/bin/poetry"
    if [[ -x "$local_poetry" ]]; then
        printf '%s\n' "$local_poetry"
        return 0
    fi

    return 1
}

_find_codex() {
    if [[ -n "${CODEX_BIN:-}" && -x "$CODEX_BIN" ]]; then
        printf '%s\n' "$CODEX_BIN"
        return 0
    fi
    if command -v codex >/dev/null 2>&1; then
        command -v codex
        return 0
    fi

    # The Codex/ChatGPT desktop apps bundle the CLI without putting it on PATH.
    local candidate
    for candidate in \
        "/Applications/Codex.app/Contents/Resources/codex" \
        "$HOME/Applications/Codex.app/Contents/Resources/codex" \
        "/Applications/ChatGPT.app/Contents/Resources/codex" \
        "$HOME/Applications/ChatGPT.app/Contents/Resources/codex"; do
        if [[ -x "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done

    return 1
}

echo ""
echo -e "  ${BOLD}pentest-agent installer (Codex)${NC}"
echo -e "  ${DIM}===============================${NC}"
[ "$ASSUME_YES" = 1 ] && info "non-interactive mode (--yes): accepting all defaults"

# ── [1/7] Prerequisites ───────────────────────────────────────────────────────
step "Checking prerequisites"
command -v docker >/dev/null 2>&1 || die "docker not found - install Docker Desktop first."
POETRY_BIN="$(_find_poetry)" || die "poetry not found - install with: curl -sSL https://install.python-poetry.org | python3 -"
CODEX_BIN="$(_find_codex)" || die "codex not found - install the Codex CLI (https://developers.openai.com/codex) or set CODEX_BIN=/path/to/codex"
command -v node   >/dev/null 2>&1 || warn "node not found - Mermaid diagrams will render client-side (install Node.js v18+ for server-side pre-rendering)"
docker info >/dev/null 2>&1 || warn "Docker daemon not reachable — start Docker Desktop, or image builds/pulls below will fail."

ok "docker, poetry, codex found"
info "Poetry: $POETRY_BIN"
info "Codex:  $CODEX_BIN"

mkdir -p "$CODEX_HOME"

# ── [2/7] Skills submodule ────────────────────────────────────────────────────
# The upstream skills repo carries ~1,100 automation branches (fabro/*); a plain
# `git submodule update --remote` prints a "* [new branch]" line for every one.
# Route it through the spinner so that flood goes to a log, not the terminal.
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

# ── [3/7] Python dependencies ─────────────────────────────────────────────────
step "Installing Python dependencies"
_POETRY_LOG="$(_mktmp poetry-install)"
if run_spin "Resolving and installing with Poetry" "$_POETRY_LOG" \
        "$POETRY_BIN" -C "$REPO_DIR" install --no-interaction; then
    ok "Poetry dependencies installed"
else
    warn "Poetry install failed. Log: $_POETRY_LOG"
    [ -s "$_POETRY_LOG" ] && tail -20 "$_POETRY_LOG" | sed 's/^/    /'
    rm -f "$_POETRY_LOG"
    die "Cannot continue without Python dependencies."
fi
rm -f "$_POETRY_LOG"

# `smith` control-plane command (Poetry does not install it: package-mode=false).
"$REPO_DIR/installers/install-smith-cli.sh"

chmod +x "$REPO_DIR/installers/run-mcp-server.sh"
"$REPO_DIR/installers/run-mcp-server.sh" --self-test >/dev/null
ok "MCP launcher self-test passed"

# ── [4/7] Register the MCP server with Codex ──────────────────────────────────
# Codex launches this server over stdio. The absolute repo path is intentional:
# the MCP server needs this checkout's .env, logs, tools, and session files.
step "Registering the MCP server with Codex (stdio)"
"$CODEX_BIN" mcp remove pentest-agent >/dev/null 2>&1 || true
"$CODEX_BIN" mcp add pentest-agent -- "$REPO_DIR/installers/run-mcp-server.sh"
ok "MCP server registered with Codex"

# Project instructions and hooks live in the repo. AGENTS.md is read by Codex
# automatically; the hook preserves scan recovery hints after compaction.
chmod +x "$REPO_DIR/.codex/hooks/post-compact.sh" 2>/dev/null || true
ok "Codex project instructions and hooks are ready"

# ── [5/7] Codex skills ────────────────────────────────────────────────────────
step "Installing Codex skills"

_FORCE_SKILLS=false
if find "$CODEX_SKILLS_DIR" -mindepth 2 -maxdepth 2 -name SKILL.md 2>/dev/null | grep -q .; then
    if [ "$(ask "Existing personal Codex skills found — overwrite pentest-agent copies with fresh ones?" Y)" = "y" ]; then
        _FORCE_SKILLS=true
        info "Overwriting pentest-agent skill copies"
    else
        warn "Keeping existing Codex skill files - skipping skill installation"
    fi
else
    _FORCE_SKILLS=true
fi

_SKILL_OK=0
_SKILL_MISSING=()

_install_skill_dir() {
    local name="$1"
    local src="$2"
    local dst="$CODEX_SKILLS_DIR/$name"

    if [ ! -f "$src/SKILL.md" ]; then
        warn "Skill ${name} source not found: $src/SKILL.md (skipping)"
        _SKILL_MISSING+=("$name")
        return
    fi

    [[ "$_FORCE_SKILLS" == false ]] && return 0

    rm -rf "$dst"
    mkdir -p "$dst"
    cp -R "$src"/. "$dst"/
    _SKILL_OK=$((_SKILL_OK + 1))
}

_install_markdown_skill() {
    local name="$1"
    local src="$2"
    local dst="$CODEX_SKILLS_DIR/$name"

    if [ ! -f "$src" ]; then
        warn "Skill ${name} source not found: $src (skipping)"
        _SKILL_MISSING+=("$name")
        return
    fi

    [[ "$_FORCE_SKILLS" == false ]] && return 0

    rm -rf "$dst"
    mkdir -p "$dst"
    cp "$src" "$dst/SKILL.md"
    _SKILL_OK=$((_SKILL_OK + 1))
}

mkdir -p "$CODEX_SKILLS_DIR"

_install_markdown_skill "pentester" "$REPO_DIR/skills/pentester.md"

# Discover flat skills/<name>/SKILL.md AND nested skills/<domain>/<name>/SKILL.md
# (one level of domain nesting, e.g. skills/mobile/android-security/). Install target
# stays flat — nesting exists only in the repo.
while IFS= read -r _skill_file; do
    [ -e "$_skill_file" ] || continue
    _skill_dir="$(dirname "$_skill_file")"
    _skill_name="$(basename "$_skill_dir")"

    # OpenCode has a client-specific variant; Codex uses skills/pentester.md.
    [ "$_skill_name" = "pentester-opencode" ] && continue

    _install_skill_dir "$_skill_name" "$_skill_dir"
done < <(find "$REPO_DIR/skills" -mindepth 2 -maxdepth 3 -name SKILL.md -not -path '*/skills/construct/*' 2>/dev/null)

ok "$_SKILL_OK Codex skills installed"
if [ ${#_SKILL_MISSING[@]} -gt 0 ]; then
    warn "Missing skills (re-run the installer to fetch the latest skills submodule): ${_SKILL_MISSING[*]}"
fi

# ── [6/7] Configuration ───────────────────────────────────────────────────────
step "Applying configuration"
ENV_FILE="$REPO_DIR/.env"
if [ ! -f "$ENV_FILE" ] && [ -f "$REPO_DIR/.env.example" ]; then
    cp "$REPO_DIR/.env.example" "$ENV_FILE"
else
    touch "$ENV_FILE"
fi
chmod 600 "$ENV_FILE"
ok ".env ready (chmod 600)"

# Runtime config (alert channels, OOB backend, Garak scoring keys, agent model
# billing) is configured in the dashboard Settings tab now, not prompted here.
info "Alerts, OOB callbacks, AI-scoring keys and model billing are set in the"
info "dashboard Settings tab (smith start → :7777 → gear, bottom-left), any time."

# ── [7/7] Docker images ───────────────────────────────────────────────────────
step "Setting up Docker images (optional)"

# Scanner images to pre-pull. Derived from the PINNED @sha256 digests the runners
# actually use (tools/<name>.py) — so the warm cache matches runtime exactly and
# can't drift. The old list pulled floating ":latest" tags, which warmed a
# DIFFERENT image than the pinned digest the runner loads (first use re-pulled
# anyway) and is what flakily failed for httpx. Scoped to the lightweight scanners;
# the built pentest-agent/* images and MobSF are excluded (they build / auto-pull).
_SCANNER_RUNNERS=(nmap naabu httpx nuclei subfinder trufflehog)
_SCANNER_IMAGES=()
for _r in "${_SCANNER_RUNNERS[@]}"; do
    _ref="$(grep -hoE '[a-z0-9]+([.-][a-z0-9]+)*(/[a-z0-9._-]+)*@sha256:[a-f0-9]{64}' \
                "$REPO_DIR/tools/$_r.py" 2>/dev/null | head -1)"
    [ -n "$_ref" ] && _SCANNER_IMAGES+=("$_ref")
done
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
    info "Scanner image pull skipped - images auto-pull on first use."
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

# Kali image (build) - modular: choose which tool domains to bake in. core is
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
    info "Kali build skipped - run later: docker build -t pentest-agent/kali-mcp $REPO_DIR/tools/kali/"
fi

echo ""

if [ "$(ask "Build the Metasploit image? (~5 min — for /metasploit)" Y)" = "y" ]; then
    info "Building pentest-agent/metasploit…"
    _build_image Metasploit pentest-agent/metasploit "$REPO_DIR/tools/metasploit/" || true
else
    info "Metasploit build skipped - run later: docker build -t pentest-agent/metasploit $REPO_DIR/tools/metasploit/"
fi

echo ""

# Garak image (build) — standalone LLM red-team scanner used by /ai-redteam.
# Heavy (torch, ~6-7 GB). Optional here because it ALSO auto-builds on first
# scan(tool="garak"); pre-build to avoid a ~5-min wait on first use.
if [ "$(ask "Build the Garak image now? (~5 min — LLM red-team; else auto-builds)" N)" = "y" ]; then
    info "Building pentest-agent/garak…"
    _build_image Garak pentest-agent/garak "$REPO_DIR/tools/garak/" || true
else
    info "Garak build skipped - auto-builds on first scan(tool='garak')."
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "  ${GREEN}${BOLD}✓ Install complete!${NC}"
echo ""
echo -e "  ${BOLD}Start Codex in this repo and ask for a skill, for example:${NC}"
echo "    /pentester scan https://target.com"
echo "    /codebase path=./src"
echo ""
warn "On first open, Codex may ask you to trust this project's AGENTS.md and .codex hooks."
warn "Approve that prompt to enable compaction recovery during long scans."
echo ""
info "Re-run non-interactively with:  $0 --yes"
echo ""

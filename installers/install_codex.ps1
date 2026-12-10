<#
.SYNOPSIS
    pentest-agent installer for Codex (Windows / PowerShell port of install_codex.sh)

.DESCRIPTION
    Registers the pentest-agent MCP server with OpenAI Codex over stdio
    transport (Codex spawns the MCP server as a subprocess, so no SSE port
    is needed). Also installs Codex skills into ~/.codex/skills.

.PARAMETER Yes
    Non-interactive: accept every prompt's default (same as SMITH_INSTALL_YES=1).
#>
[CmdletBinding()]
param([switch]$Yes)

$ErrorActionPreference = 'Stop'

$RepoDir       = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$CodexHome     = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:USERPROFILE '.codex' }
$CodexSkills   = Join-Path $CodexHome 'skills'

function Write-Ok    { param([string]$m) Write-Host "  OK   $m" -ForegroundColor Green }
function Write-Warn  { param([string]$m) Write-Host "  WARN $m" -ForegroundColor Yellow }
function Write-Fail  { param([string]$m) Write-Host "  FAIL $m" -ForegroundColor Red; exit 1 }
function Write-Info  { param([string]$m) Write-Host "  $m" -ForegroundColor DarkGray }
function Test-Cmd    { param([string]$name) [bool](Get-Command $name -ErrorAction SilentlyContinue) }

# Run a native command for its side effect, tolerating stderr output + non-zero
# exit. Under EAP='Stop', a native command's stderr write (e.g. `codex mcp remove`
# reporting nothing to remove) becomes a TERMINATING NativeCommandError that aborts
# the install. Drop EAP + swallow all streams. Returns the exit code; never throws.
function Invoke-NativeQuiet {
    param([Parameter(Mandatory)][scriptblock]$Command)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Command *> $null; return $LASTEXITCODE }
    catch { return 1 }
    finally { $ErrorActionPreference = $prev }
}

# ── Non-interactive mode ──────────────────────────────────────────────────────
# -Yes (or SMITH_INSTALL_YES=1) accepts every prompt's default, for an unattended run.
$script:AssumeYes = $Yes.IsPresent -or ($env:SMITH_INSTALL_YES -eq '1')

# ── Progress: a [k/N] step counter for the whole install ──────────────────────
$script:StepNum = 0
$script:TotalSteps = 7
function Write-Step {
    param([string]$Title)
    $script:StepNum++
    Write-Host ''
    Write-Host ("[{0}/{1}] " -f $script:StepNum, $script:TotalSteps) -ForegroundColor Cyan -NoNewline
    Write-Host $Title -ForegroundColor White
}

# ── Prompts (honour -Yes) ─────────────────────────────────────────────────────
function Confirm-Yes {
    param([string]$Prompt)
    if ($script:AssumeYes) { Write-Host "$Prompt [Y/n] y"; return $true }
    $ans = Read-Host "$Prompt [Y/n]"
    return ($ans -eq '' -or $ans -match '^[Yy]')
}
function Confirm-Default {
    param([string]$Prompt, [bool]$Default = $true)
    $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
    if ($script:AssumeYes) {
        $d = if ($Default) { 'y' } else { 'n' }
        Write-Host ("{0} {1} {2}" -f $Prompt, $hint, $d)
        return $Default
    }
    $ans = Read-Host "$Prompt $hint"
    if ($ans -eq '') { return $Default }
    return ($ans -match '^[Yy]')
}

# ── Temp log + spinner ────────────────────────────────────────────────────────
function New-TempLog {
    param([string]$Tag = 'run')
    $g = [guid]::NewGuid().ToString('N').Substring(0, 8)
    Join-Path ([System.IO.Path]::GetTempPath()) ("agent-smith-{0}-{1}.log" -f $Tag, $g)
}
function Resolve-Exe {
    param([string]$Name)
    $c = Get-Command $Name -ErrorAction SilentlyContinue
    if ($c -and $c.Source) { return $c.Source }
    return $Name
}
# Run an external command, show a live spinner + elapsed seconds, and return
# @{ Code; Log }. All output is redirected to the log, keeping the console clean —
# this is what hides git's ~1,100-line fabro branch flood during the skills fetch.
# Off an interactive console it runs plainly.
$script:SpinFrames = @('|', '/', '-', '\')
function Invoke-WithSpinner {
    param(
        [Parameter(Mandatory)][string]$Message,
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$WorkingDirectory = $RepoDir
    )
    $log = New-TempLog
    $err = "$log.err"
    try {
        $p = Start-Process -FilePath (Resolve-Exe $FilePath) -ArgumentList $ArgumentList `
                 -WorkingDirectory $WorkingDirectory -NoNewWindow -PassThru `
                 -RedirectStandardOutput $log -RedirectStandardError $err
    } catch {
        Write-Host ''
        return [pscustomobject]@{ Code = 1; Log = $log }
    }
    if (-not [Console]::IsOutputRedirected) {
        $i = 0; $sw = [System.Diagnostics.Stopwatch]::StartNew()
        while (-not $p.HasExited) {
            Write-Host ("`r  {0} {1}  ({2}s)" -f $script:SpinFrames[$i % 4], $Message, [int]$sw.Elapsed.TotalSeconds) -NoNewline -ForegroundColor Cyan
            $i++
            Start-Sleep -Milliseconds 120
        }
        Write-Host ("`r{0}`r" -f (' ' * 78)) -NoNewline
    } else {
        Write-Host "  -> $Message..."
    }
    $p.WaitForExit()
    if (Test-Path $err) {
        Get-Content $err -ErrorAction SilentlyContinue | Add-Content -Path $log -ErrorAction SilentlyContinue
        Remove-Item $err -Force -ErrorAction SilentlyContinue
    }
    return [pscustomobject]@{ Code = $p.ExitCode; Log = $log }
}

# ── Scanner images: the PINNED @sha256 digests the runners actually use ───────
# Derived from tools\<name>.py so the warm cache matches runtime exactly and can't
# drift. The old list pulled floating ":latest" tags, which warmed a DIFFERENT
# image than the pinned digest the runner loads (first use re-pulled anyway) and
# is what flakily failed for httpx.
function Get-ScannerImages {
    $runners = @('nmap', 'naabu', 'httpx', 'nuclei', 'subfinder', 'trufflehog')
    $pat = '[a-z0-9]+([.-][a-z0-9]+)*(/[a-z0-9._-]+)*@sha256:[a-f0-9]{64}'
    $images = @()
    foreach ($r in $runners) {
        $py = Join-Path $RepoDir "tools\$r.py"
        if (Test-Path $py) {
            $txt = Get-Content $py -Raw -ErrorAction SilentlyContinue
            if ($txt) {
                $m = [regex]::Match($txt, $pat)
                if ($m.Success) { $images += $m.Value }
            }
        }
    }
    if ($images.Count -eq 0) {
        $images = @(
            'instrumentisto/nmap@sha256:96f6ed194519b62421a1a1c57809e65a7f94d2aa1c8c25676f247e5e148c0827'
            'projectdiscovery/naabu@sha256:4b28540e4de8209ba5f499f704f43f6f780dfd5b19e97533d44053bfb309da5b'
            'projectdiscovery/httpx@sha256:043677c2c4ec10d8ba5e01d82eb368a29f54348893a391b8e95b7119b41db292'
            'projectdiscovery/nuclei@sha256:cd763beb886f99dbac2526847431059077d67cda77c51bfae73f45987cc5fd92'
            'projectdiscovery/subfinder@sha256:5e62f2c278b6b32c957b8afd6bbefaed3e1ae0fd5b3c67a4d08eb15c65531399'
            'trufflesecurity/trufflehog@sha256:d30c74906d19a1c7e3021d9d615e245bf159acece38bbc269c5dde9a8d775480'
        )
    }
    return $images
}

Write-Host ''
Write-Host '  pentest-agent installer (Codex / Windows)'
Write-Host '  ========================================='
if ($script:AssumeYes) { Write-Info 'non-interactive mode (-Yes): accepting all defaults' }

# ── [1/7] Prerequisites ───────────────────────────────────────────────────────
Write-Step 'Checking prerequisites'
# Detect-and-offer-to-install instead of hard-failing (shared helper).
. (Join-Path $RepoDir 'installers\_prereqs.ps1')
Invoke-PrereqBootstrap -Need @('docker', 'poetry', 'codex')
New-Item -ItemType Directory -Path $CodexHome -Force | Out-Null

# ── [2/7] Skills submodule ────────────────────────────────────────────────────
# The upstream skills repo carries ~1,100 automation branches (fabro/*); git
# prints a line per branch. The spinner redirects that flood to a log.
Write-Step 'Updating skills from upstream'
$r = Invoke-WithSpinner -Message 'Fetching the latest skills' -FilePath 'git' `
        -ArgumentList @('-C', $RepoDir, 'submodule', 'update', '--init', '--recursive', '--remote', 'skills')
if ($r.Code -ne 0) {
    $r = Invoke-WithSpinner -Message 'Upstream unreachable — using the pinned commit' -FilePath 'git' `
            -ArgumentList @('-C', $RepoDir, 'submodule', 'update', '--init', '--recursive', 'skills')
}
$sha = (git -C (Join-Path $RepoDir 'skills') rev-parse --short HEAD 2>$null)
if ($r.Code -eq 0) { Write-Ok "Skills submodule at $sha" }
else { Write-Warn "Skills submodule update had problems (log: $($r.Log))" }
Remove-Item $r.Log -ErrorAction SilentlyContinue

# ── [3/7] Python dependencies ─────────────────────────────────────────────────
Write-Step 'Installing Python dependencies'
$r = Invoke-WithSpinner -Message 'Resolving and installing with Poetry' -FilePath 'poetry' `
        -ArgumentList @('-C', $RepoDir, 'install', '--no-interaction')
if ($r.Code -eq 0) {
    Write-Ok 'Poetry dependencies installed'
    Remove-Item $r.Log -ErrorAction SilentlyContinue
} else {
    Write-Warn "Poetry install failed. Log: $($r.Log)"
    if (Test-Path $r.Log) { Get-Content $r.Log -Tail 20 | ForEach-Object { Write-Host "    $_" } }
    Write-Fail 'Cannot continue without Python dependencies.'
}

# ── [4/7] Register the MCP server with Codex (stdio) ──────────────────────────
Write-Step 'Registering the MCP server with Codex (stdio)'
# Register through run-mcp-server.ps1, NOT a bare `poetry run python -m mcp_server`.
# pyproject has package-mode=false, so mcp_server is not installed into the venv
# and `-m mcp_server` only resolves with the repo on PYTHONPATH — the wrapper sets
# that (and resolves the venv Python) regardless of the cwd/PATH Codex spawns with.
$runScript = Join-Path $RepoDir 'installers\run-mcp-server.ps1'
# 'remove' first for idempotent re-runs; it errors to stderr when absent, which
# under EAP='Stop' would abort the install — Invoke-NativeQuiet swallows it.
Invoke-NativeQuiet { codex mcp remove pentest-agent } | Out-Null
$rc = Invoke-NativeQuiet { codex mcp add pentest-agent -- powershell -NoProfile -ExecutionPolicy Bypass -File $runScript }
if ($rc -eq 0) {
    Write-Ok 'MCP server registered with Codex'
} else {
    Write-Warn ('Codex MCP registration returned exit {0}. Register manually with:' -f $rc)
    Write-Warn ('  codex mcp add pentest-agent -- powershell -NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $runScript)
}

# ── [5/7] Codex skills ────────────────────────────────────────────────────────
Write-Step 'Installing Codex skills'
New-Item -ItemType Directory -Path $CodexSkills -Force | Out-Null
$pentesterDst = Join-Path $CodexSkills 'pentester'
New-Item -ItemType Directory -Path $pentesterDst -Force | Out-Null
Copy-Item -Path (Join-Path $RepoDir 'skills\pentester.md') `
          -Destination (Join-Path $pentesterDst 'SKILL.md') -Force

$installed = 0
# Recurse so domain-nested skills (skills\<domain>\<name>\SKILL.md) also install.
Get-ChildItem -Path (Join-Path $RepoDir 'skills') -Recurse -File -Filter 'SKILL.md' | ForEach-Object {
    $skillDir = $_.Directory
    $name = $skillDir.Name
    if ($name -eq 'pentester-opencode') { return }
    $dst = Join-Path $CodexSkills $name
    if (Test-Path $dst) { Remove-Item -Path $dst -Recurse -Force }
    Copy-Item -Path $skillDir.FullName -Destination $dst -Recurse -Force
    $installed++
}
Write-Ok "$installed Codex skills installed"

# ── [6/7] Configuration ───────────────────────────────────────────────────────
# The MCP server loads this checkout's .env (mcp_server/_app.py:_load_dotenv).
# Runtime config (alert channels, OOB backend, Garak scoring keys, agent model
# billing) is set in the dashboard Settings tab now — here we only ensure .env exists.
Write-Step 'Applying configuration'
$EnvFile = Join-Path $RepoDir '.env'
if (-not (Test-Path $EnvFile) -and (Test-Path (Join-Path $RepoDir '.env.example'))) {
    Copy-Item -Path (Join-Path $RepoDir '.env.example') -Destination $EnvFile
} elseif (-not (Test-Path $EnvFile)) {
    New-Item -Path $EnvFile -ItemType File | Out-Null
}
Write-Ok '.env ready'
Write-Info 'Alerts, OOB callbacks, AI-scoring keys and model billing are set in the'
Write-Info 'dashboard Settings tab (smith start -> :7777 -> gear, bottom-left), any time.'

# ── [7/7] Docker images ───────────────────────────────────────────────────────
#
# WSL2 prerequisite: Docker Desktop must use the WSL 2 based engine
# (Settings -> General). Hyper-V classic backend cannot build the Linux
# images Kali ships. `docker build` will fail loudly if the wrong backend
# is in use; we fall through to "build later" in that case.
Write-Step 'Setting up Docker images (optional)'

# The Docker daemon must be running to pull/build. Probe the engine and, if it is
# down, offer to start Docker Desktop and wait. `docker info` writes failure to
# stderr, which under EAP='Stop' would raise NativeCommandError if merged into the
# pipeline — so drop EAP locally and discard both streams.
function Test-DockerUp {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try   { docker info 2>$null 1>$null; return ($LASTEXITCODE -eq 0) }
    catch { return $false }
    finally { $ErrorActionPreference = $prev }
}

$DockerUp = Test-DockerUp
if (-not $DockerUp) {
    Write-Warn 'Docker daemon is not responding (Docker Desktop may not be running yet).'
    $dockerDesktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (Test-Path $dockerDesktop) {
        if (Confirm-Yes '  Start Docker Desktop and wait for it now?') {
            Write-Host '  Launching Docker Desktop...'
            Start-Process -FilePath $dockerDesktop | Out-Null
            Write-Host '  Waiting for the Docker engine (up to 180s)...'
            for ($i = 0; $i -lt 60; $i++) {
                Start-Sleep -Seconds 3
                if (Test-DockerUp) { $DockerUp = $true; break }
            }
        }
    } else {
        Write-Warn '  Docker Desktop executable not found at the default path - start it manually.'
    }
    if ($DockerUp) {
        Write-Ok 'Docker engine is up'
    } else {
        Write-Warn 'Docker still not reachable - skipping image pulls/builds.'
        Write-Warn 'They auto-pull/build on first use; or start Docker Desktop and re-run this installer to pre-fetch them.'
    }
}

$ScannerImages = Get-ScannerImages
if ($DockerUp -and (Confirm-Yes ("  Pull the {0} pinned scanner images now? (~2 min)" -f $ScannerImages.Count))) {
    $pulled = 0; $failed = @()
    foreach ($img in $ScannerImages) {
        $name = (($img -split '@')[0] -split '/')[-1]
        $res = Invoke-WithSpinner -Message "Pulling $name" -FilePath 'docker' -ArgumentList @('pull', $img)
        if ($res.Code -eq 0) { Write-Ok "Pulled $name"; $pulled++ }
        else { Write-Warn "Could not pull $name (will auto-pull on first use)"; $failed += $name }
        Remove-Item $res.Log -ErrorAction SilentlyContinue
    }
    Write-Info ("Pulled {0}/{1} scanner images." -f $pulled, $ScannerImages.Count)
    if ($failed.Count -gt 0) { Write-Warn ("Deferred to first use: {0}" -f ($failed -join ', ')) }
} else {
    Write-Warn 'Scanner image pull skipped - images will auto-pull on first use'
}

Write-Host ''
$KaliCtx = Join-Path $RepoDir 'tools\kali\'
if ($DockerUp -and (Confirm-Yes '  Build Kali image? (required for most skills)')) {
    Write-Host ''
    Write-Host '  Choose Kali tool modules (core is always included). Build-time'
    Write-Host '  estimates are approximate and depend on your network speed:'
    Write-Host ''
    Write-Host '    core   (always)  MCP server, recon: nmap/nuclei/httpx/subfinder    ~6 min'
    Write-Host '    web              web/API exploit, fuzzing, injection, JWT, SSL      ~8 min'
    Write-Host '    infra            internal net, AD, credentials, service enum, pivot ~5 min'
    Write-Host '    mobile           Android/iOS reversing + Frida dynamic analysis     ~4 min'
    Write-Host '    cloud            AWS/GCP CLIs, Prowler, ScoutSuite, trivy           ~7 min'
    Write-Host '  (LLM red-team ''ai'' is no longer a Kali module - Garak is its own image, built below.)'
    Write-Host ''
    $kaliArgs = @()
    foreach ($m in @(
        @{ Name = 'web';    Arg = 'INSTALL_WEB';    Def = $true  },
        @{ Name = 'infra';  Arg = 'INSTALL_INFRA';  Def = $true  },
        @{ Name = 'mobile'; Arg = 'INSTALL_MOBILE'; Def = $false },
        @{ Name = 'cloud';  Arg = 'INSTALL_CLOUD';  Def = $false }
    )) {
        $val = if (Confirm-Default ("    Include {0} module?" -f $m.Name) $m.Def) { '1' } else { '0' }
        $kaliArgs += '--build-arg'; $kaliArgs += ('{0}={1}' -f $m.Arg, $val)
    }
    Write-Host '  Building pentest-agent/kali-mcp (this may take a while)...'
    docker build @kaliArgs -t pentest-agent/kali-mcp $KaliCtx
    if ($LASTEXITCODE -eq 0) {
        Write-Ok 'Kali image built: pentest-agent/kali-mcp'
    } else {
        Write-Warn "Kali build failed - run manually: docker build -t pentest-agent/kali-mcp $KaliCtx"
    }
} else {
    Write-Warn "Kali build skipped - run later: docker build -t pentest-agent/kali-mcp $KaliCtx"
}

Write-Host ''
$MsfCtx = Join-Path $RepoDir 'tools\metasploit\'
if ($DockerUp -and (Confirm-Yes '  Build Metasploit image? (~5 min - required for /metasploit skill)')) {
    Write-Host '  Building pentest-agent/metasploit...'
    docker build -t pentest-agent/metasploit $MsfCtx
    if ($LASTEXITCODE -eq 0) {
        Write-Ok 'Metasploit image built: pentest-agent/metasploit'
    } else {
        Write-Warn "Metasploit build failed - run manually: docker build -t pentest-agent/metasploit $MsfCtx"
    }
} else {
    Write-Warn "Metasploit build skipped - run later: docker build -t pentest-agent/metasploit $MsfCtx"
}

Write-Host ''
$GarakCtx = Join-Path $RepoDir 'tools\garak\'
if ($DockerUp -and (Confirm-Default '  Build Garak image now? (~5 min - LLM red-team; else auto-builds on first use)' $false)) {
    Write-Host '  Building pentest-agent/garak...'
    docker build -t pentest-agent/garak $GarakCtx
    if ($LASTEXITCODE -eq 0) {
        Write-Ok 'Garak image built: pentest-agent/garak'
    } else {
        Write-Warn "Garak build failed - run manually: docker build -t pentest-agent/garak $GarakCtx"
    }
} else {
    Write-Warn "Garak build skipped - auto-builds on first scan(tool='garak'), or run: docker build -t pentest-agent/garak $GarakCtx"
}

# ── Done ─────────────────────────────────────────────────────────────────────
Write-Host ''
Write-Host '  Install complete!' -ForegroundColor Green
Write-Host '  Codex will spawn the MCP server over stdio on first /pentester invocation.'
Write-Host '  (No Task Scheduler entry needed - Codex manages the MCP lifecycle itself.)'
Write-Host ''
Write-Host '  To rebuild images after adding new skills:'
Write-Host "    docker build -t pentest-agent/kali-mcp $KaliCtx"
Write-Host "    docker build -t pentest-agent/metasploit $MsfCtx"
Write-Host ''
Write-Info "Re-run non-interactively with:  powershell -File $($MyInvocation.MyCommand.Path) -Yes"
Write-Host ''

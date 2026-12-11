<#
.SYNOPSIS
    pentest-agent installer (Windows / PowerShell port of install.sh)

.DESCRIPTION
    Installs and registers the pentest-agent MCP server with Claude Code on
    Windows. Mirrors the behaviour of installers/install.sh but targets the
    Windows-native CLI experience:
        - PowerShell instead of bash
        - shutil.which lookups via where.exe (PATHEXT-aware)
        - Windows Task Scheduler instead of launchd for MCP auto-start
        - Stop-Process / Get-NetTCPConnection instead of lsof + kill -9

    Run from an elevated PowerShell window (Windows Task Scheduler entries
    require administrative privileges to register at logon).

.PARAMETER Yes
    Non-interactive: accept every prompt's default (same as SMITH_INSTALL_YES=1).

.NOTES
    Prerequisites (all on PATH): docker, poetry, claude. Node.js v18+ optional.
#>
[CmdletBinding()]
param([switch]$Yes)

$ErrorActionPreference = 'Stop'

$RepoDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

function Write-Ok    { param([string]$m) Write-Host "OK   $m" -ForegroundColor Green }
function Write-Warn  { param([string]$m) Write-Host "WARN $m" -ForegroundColor Yellow }
function Write-Fail  { param([string]$m) Write-Host "FAIL $m" -ForegroundColor Red; exit 1 }

function Test-Cmd { param([string]$name) [bool](Get-Command $name -ErrorAction SilentlyContinue) }

# Run a native command for its side effect, tolerating stderr output and a
# non-zero exit. Under $ErrorActionPreference='Stop', a native command writing
# to stderr (e.g. `claude mcp remove` printing "No MCP server named ..." when
# there's nothing to remove) is promoted to a TERMINATING NativeCommandError
# that aborts the whole install. Dropping EAP + redirecting ALL streams to null
# makes these fire-and-forget calls safe. Returns the native exit code; never
# throws. Use only when you don't need the command's output.
function Invoke-NativeQuiet {
    param([Parameter(Mandatory)][scriptblock]$Command)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Command *> $null; return $LASTEXITCODE }
    catch { return 1 }
    finally { $ErrorActionPreference = $prev }
}

# Windows PowerShell 5.1's Out-File/Set-Content -Encoding utf8 writes a BOM,
# which a leading-BOM-intolerant JSON parser (opencode / Claude settings) rejects
# and which turns the first .env key into "﻿KEY" (silently ignored). Write
# UTF-8 without a BOM everywhere we touch a config or .env file.
function Write-TextNoBom {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Content)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

# Tolerant JSON read: a missing, empty, or whitespace-only config is a fresh
# object rather than a ConvertFrom-Json exception that would abort the install.
function Read-JsonFile {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return [pscustomobject]@{} }
    $raw = Get-Content $Path -Raw -ErrorAction SilentlyContinue
    if (-not $raw -or -not $raw.Trim()) { return [pscustomobject]@{} }
    try { return ($raw | ConvertFrom-Json) }
    catch { Write-Warn "Existing JSON at $Path is invalid — starting fresh"; return [pscustomobject]@{} }
}

function Write-Info  { param([string]$m) Write-Host "  $m" -ForegroundColor DarkGray }

# ── Non-interactive mode ──────────────────────────────────────────────────────
# -Yes (or SMITH_INSTALL_YES=1) accepts every prompt's default, for an unattended run.
$script:AssumeYes = $Yes.IsPresent -or ($env:SMITH_INSTALL_YES -eq '1')

# ── Progress: a [k/N] step counter for the whole install ──────────────────────
$script:StepNum = 0
$script:TotalSteps = 10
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
# @{ Code; Log }. Output is redirected to the log, keeping the console clean —
# this is what hides git's ~1,100-line fabro branch flood during the skills fetch.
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
Write-Host '  pentest-agent installer (Windows)'
Write-Host '  ================================='
if ($script:AssumeYes) { Write-Info 'non-interactive mode (-Yes): accepting all defaults' }

# ── [1/10] Prerequisites ──────────────────────────────────────────────────────
# Detect-and-offer-to-install instead of hard-failing (shared with the other
# Windows installers). Handles the Microsoft Store "python" stub, Poetry, the
# Claude Code client, and Docker Desktop.
Write-Step 'Checking prerequisites'
. (Join-Path $RepoDir 'installers\_prereqs.ps1')
Invoke-PrereqBootstrap -Need @('docker', 'poetry', 'claude')
if (-not (Test-Cmd node)) { Write-Warn 'node not found — Mermaid diagrams render client-side only (optional)' }

# ── [2/10] Skills submodule ───────────────────────────────────────────────────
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
if ($r.Code -eq 0) { Write-Ok "Skills submodule updated to $sha" }
else { Write-Warn "Skills submodule update had problems (log: $($r.Log))" }
Remove-Item $r.Log -ErrorAction SilentlyContinue

# ── [3/10] Python dependencies ────────────────────────────────────────────────
Write-Step 'Installing Python dependencies'
$r = Invoke-WithSpinner -Message 'Resolving and installing with Poetry' -FilePath 'poetry' `
        -ArgumentList @('-C', $RepoDir, 'install', '--no-interaction')
if ($r.Code -eq 0) {
    Write-Ok 'Poetry dependencies installed'
    Remove-Item $r.Log -ErrorAction SilentlyContinue
} else {
    Write-Warn "Poetry install failed. Log: $($r.Log)"
    if (Test-Path $r.Log) { Get-Content $r.Log -Tail 20 | ForEach-Object { Write-Host "    $_" } }
    Write-Fail 'poetry install failed'
}

# ── `smith` control-plane command ────────────────────────────────────────────
# package-mode=false means Poetry does not install the [tool.poetry.scripts]
# entry, so put a launcher (smith.cmd) on PATH ourselves.
& (Join-Path $RepoDir 'installers\install-smith-cli.ps1')

# ── [4/10] Start the MCP SSE server ───────────────────────────────────────────
Write-Step 'Starting the MCP server'

# ── Disarm any stale Task Scheduler entry before restarting MCP ──────────────
$TaskName = 'agent-smith-mcp-sse'
$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask) {
    Write-Host "Existing Task Scheduler entry '$TaskName' found — disabling so it doesn't race with the restart."
    Disable-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
}

# ── Start MCP SSE daemon ─────────────────────────────────────────────────────
Write-Info 'Bringing up the MCP SSE server on :7778...'
& (Join-Path $RepoDir 'installers\start-mcp-server.ps1') restart
if ($LASTEXITCODE -ne 0) { Write-Fail 'MCP SSE server failed to start — check logs/mcp_sse.log' }
Write-Ok 'MCP SSE server running on localhost:7778'

# ── Clear a stale dashboard off :7777 ────────────────────────────────────────
# The dashboard is a detached uvicorn process tracked only by logs\dashboard.pid.
# One left running by an OLDER install (or a checkout in another directory) is
# invisible to that PID file, keeps the port and keeps serving the old code:
# /healthz answers 200 while new routes 404, and `smith start` then reports
# "unhealthy" because its own dashboard cannot bind. Only our own uvicorn is
# stopped (with the venv launcher that spawned it); anything else is reported.
$DashboardPort = 7777
$reapedDashboard = $false
$listeners = @(Get-NetTCPConnection -LocalPort $DashboardPort -State Listen -ErrorAction SilentlyContinue |
               Select-Object -ExpandProperty OwningProcess -Unique)
foreach ($procId in $listeners) {
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
    if ($proc -and $proc.CommandLine -match 'core\.api_server:app') {
        # A venv python.exe is a launcher that re-spawns the base interpreter;
        # stop that parent too when it is the same dashboard command.
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.ParentProcessId)" -ErrorAction SilentlyContinue
        if ($parent -and $parent.CommandLine -match 'core\.api_server:app') {
            Stop-Process -Id $parent.ProcessId -Force -ErrorAction SilentlyContinue
        }
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        $reapedDashboard = $true
    } else {
        Write-Warn "Port $DashboardPort is held by a non-agent-smith process (PID $procId) - the dashboard will not start until it is freed."
    }
}
Remove-Item -Path (Join-Path $RepoDir 'logs\dashboard.pid') -ErrorAction SilentlyContinue
if ($reapedDashboard) {
    Start-Sleep -Seconds 1
    Write-Ok "Stopped the previous dashboard on :$DashboardPort (it restarts from this checkout on next use)"
}

# ── [5/10] Register MCP with your AI clients ──────────────────────────────────
Write-Step 'Registering the MCP server with your AI clients'
if (Test-Cmd claude) {
    # 'remove' first so re-runs are idempotent — it prints "No MCP server named
    # ..." to stderr when absent, which under EAP='Stop' would abort the install;
    # Invoke-NativeQuiet swallows that. Then add, and report on the real exit code.
    Invoke-NativeQuiet { claude mcp remove --scope user pentest-agent } | Out-Null
    $rc = Invoke-NativeQuiet { claude mcp add --scope user --transport sse pentest-agent http://127.0.0.1:7778/sse }
    if ($rc -eq 0) {
        Write-Ok 'MCP server registered with Claude Code'
    } else {
        Write-Warn ('Claude Code MCP registration returned exit {0}. Register manually with:' -f $rc)
        Write-Warn '  claude mcp add --scope user --transport sse pentest-agent http://127.0.0.1:7778/sse'
    }
} else {
    Write-Warn 'Claude Code CLI (claude) not found on PATH — skipping Claude registration (opencode/Codex are unaffected).'
}

# ── Register MCP with opencode (if installed) ────────────────────────────────
$OpencodeConfig = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
if (Test-Path $OpencodeConfig) {
    Write-Info 'Registering with opencode...'
    try {
        $cfg = Read-JsonFile $OpencodeConfig
        if (-not $cfg.mcp) { $cfg | Add-Member -NotePropertyName mcp -NotePropertyValue ([pscustomobject]@{}) -Force }
        $entry = [pscustomobject]@{
            type    = 'remote'
            url     = 'http://127.0.0.1:7778/sse'
            enabled = $true
            timeout = 9000000
        }
        $cfg.mcp | Add-Member -NotePropertyName 'pentest-agent' -NotePropertyValue $entry -Force
        Write-TextNoBom -Path $OpencodeConfig -Content ($cfg | ConvertTo-Json -Depth 100)
        Write-Ok 'MCP server registered with opencode'
    } catch { Write-Warn "opencode registration failed: $($_.Exception.Message)" }
}

# ── [6/10] Register Task Scheduler entry for MCP auto-start at logon ──────────
Write-Step 'Setting up auto-start on logon'
$startScript = Join-Path $RepoDir 'installers\start-mcp-server.ps1'
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
            -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$startScript`" start" `
            -WorkingDirectory $RepoDir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
              -ExecutionTimeLimit (New-TimeSpan -Days 365)
# Run the MCP auto-start task as the interactive user at LEAST privilege, NOT
# elevated. -RunLevel Highest made the logon-spawned MCP (and the dashboard it
# spawns) admin-owned; its launcher then exits, orphaning an elevated process
# tree a normal shell can't stop (taskkill → "Access is denied"). The server
# needs no elevation: port 7778 is unprivileged and Docker Desktop is reachable
# from the user's own session. LogonType Interactive keeps it in that session so
# it can talk to Docker Desktop.
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$task = New-ScheduledTask -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
                          -Description 'pentest-agent MCP SSE server (auto-start on logon)'
try {
    Register-ScheduledTask -TaskName $TaskName -InputObject $task -Force | Out-Null
    Write-Ok "Task Scheduler entry '$TaskName' installed — auto-starts on logon, restarts on failure"
} catch {
    Write-Warn "Could not register Task Scheduler entry (likely needs elevation): $($_.Exception.Message)"
    Write-Warn 'Re-run this script from an elevated PowerShell to enable auto-start.'
}

# ── [7/10] Skills installation ────────────────────────────────────────────────
Write-Step 'Installing skills & slash commands'
$ClaudeSkillsDir   = Join-Path $env:USERPROFILE '.claude\skills'
$ClaudeCommandsDir = Join-Path $env:USERPROFILE '.claude\commands'
New-Item -ItemType Directory -Path $ClaudeSkillsDir -Force | Out-Null
New-Item -ItemType Directory -Path $ClaudeCommandsDir -Force | Out-Null

Write-Info 'Installing the /pentester slash command...'
Copy-Item -Path (Join-Path $RepoDir 'skills\pentester.md') -Destination (Join-Path $ClaudeCommandsDir 'pentester.md') -Force
Write-Ok 'pentester command installed'

Write-Info 'Installing security analysis skills...'
$installed = 0
# Discover skills at BOTH skills\<name>\SKILL.md (flat) and
# skills\<domain>\<name>\SKILL.md (one level of domain nesting, e.g.
# skills\mobile\android-security\). Install target stays flat at the leaf name.
Get-ChildItem -Path (Join-Path $RepoDir 'skills') -Recurse -File -Filter 'SKILL.md' | ForEach-Object {
    $skillDir = $_.Directory
    $name = $skillDir.Name
    if ($name -eq 'pentester-opencode') { return }    # client-specific variant
    $dst = Join-Path $ClaudeSkillsDir $name
    if (Test-Path $dst) { Remove-Item -Path $dst -Recurse -Force }
    Copy-Item -Path $skillDir.FullName -Destination $dst -Recurse -Force
    $installed++
}
Write-Ok "$installed security analysis skills installed"

# ── [8/10] Configuration ──────────────────────────────────────────────────────
Write-Step 'Applying configuration'
$EnvFile = Join-Path $RepoDir '.env'
if (-not (Test-Path $EnvFile) -and (Test-Path (Join-Path $RepoDir '.env.example'))) {
    Copy-Item -Path (Join-Path $RepoDir '.env.example') -Destination $EnvFile
} elseif (-not (Test-Path $EnvFile)) {
    New-Item -Path $EnvFile -ItemType File | Out-Null
}

Write-Host ''
Write-Host '  Alert channels, out-of-band callbacks, AI red-team scoring keys and the'
Write-Host '  Smith agent''s model billing are now configured in the dashboard, not here.'
Write-Host '  Open it (smith start → :7777) → Settings (gear, bottom-left) to add a bot'
Write-Host '  token/webhook, choose the OOB backend, add provider keys, or switch the'
Write-Host '  agent to API-key billing — any time, then send a test alert to confirm.'

# ── Claude Code permissions (auto-approve pentest-agent tools) ───────────────
Write-Info 'Auto-approving pentest-agent tools in Claude Code settings...'
$ClaudeSettingsDir = Join-Path $env:USERPROFILE '.claude'
$ClaudeSettings    = Join-Path $ClaudeSettingsDir 'settings.json'
New-Item -ItemType Directory -Path $ClaudeSettingsDir -Force | Out-Null
$settings = Read-JsonFile $ClaudeSettings
if (-not $settings.permissions) {
    $settings | Add-Member -NotePropertyName permissions -NotePropertyValue ([pscustomobject]@{ allow = @() }) -Force
}
if (-not $settings.permissions.allow) {
    $settings.permissions | Add-Member -NotePropertyName allow -NotePropertyValue @() -Force
}
$entry = 'mcp__pentest-agent__*'
if ($settings.permissions.allow -notcontains $entry) {
    $settings.permissions.allow += $entry
}
Write-TextNoBom -Path $ClaudeSettings -Content ($settings | ConvertTo-Json -Depth 100)
Write-Ok 'pentest-agent tools auto-approved'

# ── [9/10] Docker images ──────────────────────────────────────────────────────
#
# WSL2 prerequisite: Docker Desktop must use the WSL 2 based engine
# (Settings -> General). Hyper-V classic backend cannot build the Linux
# images Kali ships. `docker build` will fail loudly if the wrong backend
# is in use; we fall through to "build later" in that case.
Write-Step 'Setting up Docker images (optional)'

# The Docker daemon must be running to pull/build. Docker Desktop is frequently
# freshly installed (or simply not launched) at this point, so probe the engine
# and, if it is down, offer to start Docker Desktop and wait. If it never comes
# up we SKIP the image steps (everything auto-pulls/builds on first use) rather
# than crashing the installer. `docker info` writes its failure to stderr, which
# under $ErrorActionPreference='Stop' would raise NativeCommandError if merged
# into the pipeline — so drop EAP locally and discard both streams.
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
        Write-Warn '  Docker Desktop executable not found at the default path — start it manually.'
    }
    if ($DockerUp) {
        Write-Ok 'Docker engine is up'
    } else {
        Write-Warn 'Docker still not reachable — skipping image pulls/builds.'
        Write-Warn 'They auto-pull/build on first use; or start Docker Desktop and re-run this installer to pre-fetch them.'
    }
}

# Lightweight scanner images — pulled by their PINNED @sha256 digest (see
# Get-ScannerImages). pentest-agent/* images are built below; MobSF auto-pulls.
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
    Write-Warn 'Scanner image pull skipped — images will auto-pull on first use'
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
        Write-Warn "Kali build failed — run manually: docker build -t pentest-agent/kali-mcp $KaliCtx"
    }
} else {
    Write-Warn "Kali build skipped — run later: docker build -t pentest-agent/kali-mcp $KaliCtx"
}

Write-Host ''
$MsfCtx = Join-Path $RepoDir 'tools\metasploit\'
if ($DockerUp -and (Confirm-Yes '  Build Metasploit image? (~5 min — required for /metasploit skill)')) {
    Write-Host '  Building pentest-agent/metasploit...'
    docker build -t pentest-agent/metasploit $MsfCtx
    if ($LASTEXITCODE -eq 0) {
        Write-Ok 'Metasploit image built: pentest-agent/metasploit'
    } else {
        Write-Warn "Metasploit build failed — run manually: docker build -t pentest-agent/metasploit $MsfCtx"
    }
} else {
    Write-Warn "Metasploit build skipped — run later: docker build -t pentest-agent/metasploit $MsfCtx"
}

Write-Host ''
$GarakCtx = Join-Path $RepoDir 'tools\garak\'
if ($DockerUp -and (Confirm-Default '  Build Garak image now? (~5 min - LLM red-team; else auto-builds on first use)' $false)) {
    Write-Host '  Building pentest-agent/garak...'
    docker build -t pentest-agent/garak $GarakCtx
    if ($LASTEXITCODE -eq 0) {
        Write-Ok 'Garak image built: pentest-agent/garak'
    } else {
        Write-Warn "Garak build failed — run manually: docker build -t pentest-agent/garak $GarakCtx"
    }
} else {
    Write-Warn "Garak build skipped — auto-builds on first scan(tool='garak'), or run: docker build -t pentest-agent/garak $GarakCtx"
}

# ── [10/10] Control plane (optional) ──────────────────────────────────────────
# `smith start` brings up Postgres (docker compose, 127.0.0.1:55432) and the
# dashboard/orchestrator on :7777, which is what lets the dashboard launch and
# track several runs. Plain single-run use through your client does not need it.
# Postgres runs in Docker, so this needs the engine probed above.
Write-Step 'Control plane (multi-run dashboard, optional)'
if (-not $DockerUp) {
    Write-Warn 'Docker is not running - control plane not started. Start Docker Desktop, then run: smith start'
} elseif (Confirm-Yes '  Start the control plane now? (Postgres on :55432 + dashboard on :7777)') {
    $smithPy = $null
    try {
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $smithPy = (& (Join-Path $RepoDir 'installers\run-mcp-server.ps1') --print-python 2>$null |
                    Where-Object { $_ -is [string] -and $_.Trim() } | Select-Object -First 1)
    } catch { $smithPy = $null }
    finally { $ErrorActionPreference = $prevEAP }
    if (-not $smithPy) {
        Write-Warn 'Could not resolve the project virtualenv - start it later with: smith start'
    } else {
        $prevPyPath = $env:PYTHONPATH
        $env:PYTHONPATH = $RepoDir
        $env:PYTHONUTF8 = '1'
        $cpOut = $null
        try {
            $prevEAP = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            Push-Location $RepoDir
            $cpOut = (& $smithPy.Trim() (Join-Path $RepoDir 'smith_cli.py') start 2>&1 | Out-String).Trim()
            $cpRc = $LASTEXITCODE
        } finally {
            Pop-Location
            $ErrorActionPreference = $prevEAP
            $env:PYTHONPATH = $prevPyPath
        }
        if ($cpRc -eq 0 -and $cpOut -match '"status": "started"') {
            Write-Host "  $cpOut"
            Write-Ok 'Control plane running - open the dashboard_url above with #k=<operator_token>'
        } elseif ($cpRc -eq 0) {
            Write-Host "  $cpOut"
            Write-Warn 'Control plane did not come up healthy. Check that ports 55432 and 7777 are free, then: smith start'
        } else {
            ($cpOut -split "`n" | Select-Object -Last 5) | ForEach-Object { Write-Host "  $_" }
            Write-Warn 'smith start failed (is port 55432 already in use by another container?). Retry later with: smith start'
        }
    }
} else {
    Write-Warn 'Control plane not started - run later: smith start   (smith status / smith stop)'
}

# ── Done ─────────────────────────────────────────────────────────────────────
Write-Host ''
Write-Host '  Install complete!' -ForegroundColor Green
Write-Host ''
Write-Host '  Available commands:'
Write-Host '    /pentester scan https://target.com depth=thorough'
Write-Host '    /api-security https://api.example.com'
Write-Host '    /analyze-cve <pkg> <ver> <cve>'
Write-Host '    /threat-model'
Write-Host '    /ai-redteam https://ai-app.com/api/chat'
Write-Host '    /cloud-security my-aws-account provider=aws'
Write-Host '    /metasploit 10.0.0.5 cve=CVE-2017-0144'
Write-Host '    /gh-export'
Write-Host ''
Write-Host '  Control plane (multi-run dashboard, Postgres-backed):'
Write-Host '    smith start | smith status | smith stop'
Write-Host ''
Write-Host '  To rebuild images after adding new skills:'
Write-Host "    docker build -t pentest-agent/kali-mcp $KaliCtx"
Write-Host "    docker build -t pentest-agent/metasploit $MsfCtx"
Write-Host ''
Write-Info "Re-run non-interactively with:  powershell -File $($MyInvocation.MyCommand.Path) -Yes"
Write-Host ''

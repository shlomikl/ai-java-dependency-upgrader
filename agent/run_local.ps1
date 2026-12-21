<#
.SYNOPSIS
    Local launcher for the cyber-java-parent dependency upgrade agent.

.DESCRIPTION
    Runs the agent on this workstation. Nothing is cloned: the child
    repositories are the existing clones under LOCAL_REPOS_ROOT (default
    C:\git), which are fetched and fast-forwarded once at startup.

    IDE-safe by design: Maven builds run in detached git worktrees outside your
    clones, so target/ and .idea/ in the projects IntelliJ has open are never
    touched.

    Configuration is read from the untracked .env at the repository root.
    No token is required: git, gh and the Copilot CLI use the credentials
    already configured on this machine.

.PARAMETER SyncOnly
    Only synchronise the local clones (fetch + checkout target branch +
    fast-forward pull) and prepare the build sandboxes, then exit.

.PARAMETER CleanWorktrees
    Delete the isolated build sandboxes and exit.

.PARAMETER ScanOnly
    Only list the candidate dependency upgrades, then exit. Changes nothing.

.PARAMETER DependencyMap
    Only build the per-repository dependency usage report (reports\), then
    exit. Changes nothing in any repository.

.PARAMETER InPlace
    Build inside your clones instead of isolated worktrees. NOT recommended:
    it writes target/ into the projects IntelliJ has open.

.PARAMETER NoAutoFix
    Disable auto-fix (it is ON by default).

.PARAMETER DryRun
    Do everything locally but do not push branches or open pull requests.

.EXAMPLE
    .\agent\run_local.ps1
.EXAMPLE
    .\agent\run_local.ps1 -SyncOnly
.EXAMPLE
    .\agent\run_local.ps1 -DryRun
.EXAMPLE
    .\agent\run_local.ps1 -CleanWorktrees
.EXAMPLE
    .\agent\run_local.ps1 -DependencyMap
#>
[CmdletBinding()]
param(
    [switch]$SyncOnly,
    [switch]$ScanOnly,
    [switch]$DependencyMap,
    [switch]$CleanWorktrees,
    [switch]$InPlace,
    [switch]$NoAutoFix,
    [switch]$DryRun,
    [string]$ReposRoot = "C:\git",
    [string]$Model
)

$ErrorActionPreference = "Stop"

$agentDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $agentDir

$env:LOCAL_REPOS_ROOT = $ReposRoot
if ($NoAutoFix) { $env:AUTO_FIX = "false" } else { $env:AUTO_FIX = "true" }
if ($InPlace) {
    Write-Warning "-InPlace: Maven will build inside your clones and write target/ where IntelliJ can see it."
    $env:USE_WORKTREES = "false"
} else {
    $env:USE_WORKTREES = "true"
}
if ($DryRun) { $env:PUSH_CHANGES = "false"; $env:CREATE_PR = "false" }
if ($Model) { $env:COPILOT_MODEL = $Model }

foreach ($tool in @("git", "python")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required tool '$tool' was not found on PATH."
    }
}

# Maven may come from PATH, the environment, or MVN_CMD in .env (which only the
# Python agent parses) - so check all three before failing.
$envFile = Join-Path $repoRoot ".env"
$mvnFromEnvFile = ""
if (Test-Path $envFile) {
    $match = Select-String -Path $envFile -Pattern '^\s*MVN_CMD\s*=\s*(.+)$' |
        Select-Object -First 1
    if ($match) { $mvnFromEnvFile = $match.Matches[0].Groups[1].Value.Trim(' ', '"', "'") }
} else {
    Write-Warning ".env not found at $repoRoot - falling back to process environment."
}
$mvnAvailable = (Get-Command mvn -ErrorAction SilentlyContinue) -or
                ($env:MVN_CMD -and (Test-Path $env:MVN_CMD)) -or
                ($mvnFromEnvFile -and (Test-Path $mvnFromEnvFile))
if (-not $mvnAvailable) {
    throw "Maven was not found on PATH, in `$env:MVN_CMD, or via MVN_CMD in .env. Install Maven or set MVN_CMD to the full path of mvn.cmd."
}

if (-not (Get-Command copilot -ErrorAction SilentlyContinue)) {
    Write-Warning "Copilot CLI not found on PATH - only deterministic fixes will run."
}

Push-Location $agentDir
try {
    # -u keeps stdout unbuffered so progress streams to the terminal live,
    # even when this launcher's output is piped or shown in an IDE console.
    if ($SyncOnly) {
        python -u parent_pom_upgrade_agent.py --sync-only
    } elseif ($ScanOnly) {
        python -u parent_pom_upgrade_agent.py --scan-only
    } elseif ($DependencyMap) {
        python -u parent_pom_upgrade_agent.py --dep-map
    } elseif ($CleanWorktrees) {
        python -u parent_pom_upgrade_agent.py --clean-worktrees
    } else {
        python -u parent_pom_upgrade_agent.py
    }
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

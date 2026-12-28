$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceDir = Join-Path $ScriptDir ".agents\skills\broomship"
$TargetDir = Join-Path (Get-Location).Path ".claude\skills\broomship"
$DryRun = $false
$Force = $false

$i = 0
while ($i -lt $args.Count) {
    $arg = [string]$args[$i]
    if ($arg -eq "--dry-run") {
        $DryRun = $true
        $i += 1
    } elseif ($arg -eq "--force") {
        $Force = $true
        $i += 1
    } elseif ($arg -eq "--target") {
        if ($i + 1 -ge $args.Count) {
            Write-Error "Missing value for --target"
            exit 2
        }
        $TargetDir = [string]$args[$i + 1]
        $i += 2
    } elseif ($arg -eq "-h" -or $arg -eq "--help") {
        Write-Output "Usage: install.ps1 [--dry-run] [--force] [--target <dir>]"
        exit 0
    } else {
        Write-Error "Unknown option: $arg"
        exit 2
    }
}

if (-not (Test-Path -Path $SourceDir -PathType Container)) {
    Write-Error "Source skill directory not found: $SourceDir"
    exit 1
}

$Normalized = $TargetDir.Trim().TrimEnd('\', '/')
$HomeNorm = if ($env:USERPROFILE) { $env:USERPROFILE.TrimEnd('\', '/') } else { "" }
if (-not $Normalized -or $Normalized -in @(".", "..", "~") -or $Normalized -match '^[A-Za-z]:$' -or ($HomeNorm -and $Normalized -eq $HomeNorm)) {
    [Console]::Error.WriteLine("Error: refusing unsafe --target directory: '$TargetDir'")
    exit 2
}

if ($DryRun) {
    Write-Output "[DRY-RUN] Would copy $SourceDir -> $TargetDir"
    exit 0
}

if ((Test-Path -LiteralPath $TargetDir) -and (-not $Force) -and (-not (Test-Path -LiteralPath (Join-Path $TargetDir "SKILL.md")))) {
    [Console]::Error.WriteLine("Error: target '$TargetDir' already exists and is not a skill directory (pass --force to overwrite)")
    exit 2
}

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
Copy-Item -Path (Join-Path $SourceDir "*") -Destination $TargetDir -Recurse -Force

$DetectedPy = $null
foreach ($candidate in @("python", "py -3", "python3")) {
    try {
        if ($candidate -eq "py -3") {
            & py -3 -c "import sys" *> $null
        } else {
            & $candidate -c "import sys" *> $null
        }
        if ($LASTEXITCODE -eq 0) {
            $DetectedPy = $candidate
            break
        }
    } catch {
        continue
    }
}
if (-not $DetectedPy) { $DetectedPy = "py -3" }

$InstalledHooks = Join-Path $TargetDir "assets\hooks.json"
if (Test-Path -LiteralPath $InstalledHooks) {
    $HookObj = Get-Content -LiteralPath $InstalledHooks -Raw | ConvertFrom-Json
    $HookObj.hooks.PreToolUse[0].hooks[0].command = "$DetectedPy .agents/skills/broomship/scripts/pre_tool_guard.py"
    $HookObj.hooks.Stop[0].hooks[0].command = "$DetectedPy .agents/skills/broomship/scripts/collect_evidence.py --check-gate .broomship/REPORT.md"
    $HookObj | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $InstalledHooks -Encoding UTF8
}
Write-Output "Installed broomship to $TargetDir (hook interpreter: $DetectedPy)"

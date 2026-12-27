#Requires -Version 5.1
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\new-worktree.ps1 -Name proto-envelope -Base develop
# Creates sibling worktree ../meganz-api-rs-<name> on branch feat/<name> from the base branch.
# Keep this file ASCII-only: Windows PowerShell 5.1 reads a BOM-less file as ANSI.
param(
    [Parameter(Mandatory)][string]$Name,
    [string]$Base = 'develop',
    [string]$WorktreePrefix = 'meganz-api-rs-'
)

$ErrorActionPreference = 'Stop'
if ($Name -notmatch '^[a-z0-9][a-z0-9-]*$') {
    throw "Name must be a lowercase slug (letters, digits, hyphens): $Name"
}

$scriptRoot = $PSScriptRoot
$probe = Split-Path -Parent $scriptRoot

# Resolve the main repository root even when this script is invoked from a linked worktree.
$mainRoot = $probe
$ErrorActionPreference = 'Continue'
$first = @(git -C $probe worktree list --porcelain 2>$null | Select-Object -First 1)
if ($LASTEXITCODE -eq 0 -and $first.Count -gt 0 -and $first[0] -match '^worktree (.+)$') {
    $mainRoot = $Matches[1]
}
$parent = Split-Path -Parent $mainRoot
$path = Join-Path $parent "$WorktreePrefix$Name"

if (Test-Path -LiteralPath $path) {
    throw "Worktree path already exists: $path"
}

git -C $mainRoot worktree add $path -b "feat/$Name" $Base
if ($LASTEXITCODE -ne 0) {
    throw "git worktree add failed for branch feat/$Name from $Base"
}

Write-Host "Worktree ready: $path (branch feat/$Name from $Base)."
Write-Host "Next: write agent-scope.txt into the worktree git dir, then start the agent session in the worktree."
Write-Host "Cleanup after landing: git worktree remove <path>; git branch -d feat/$Name"

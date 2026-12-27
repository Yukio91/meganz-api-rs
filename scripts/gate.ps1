#Requires -Version 5.1
<#
.SYNOPSIS
    meganz-api-rs quality gate. Run it inside a feature worktree:
      powershell -NoProfile -ExecutionPolicy Bypass -File scripts\gate.ps1 -BaseBranch develop

.DESCRIPTION
    1. Branch check: current branch must not be the base branch or detached HEAD.
    2. Scope and protected-file check using <git-dir>\agent-scope.txt.
    3. Added-line library lints on *.rs files (tests may use expect/unwrap helpers).
    4. Repository hygiene scan: strict UTF-8, mojibake markers, machine-local paths.
    5. Conventional commit subjects in <base>..HEAD.
    6. cargo fmt --check, cargo clippy -D warnings, cargo test, cargo doc -D warnings.
    Prints GATE PASSED only when everything is green, otherwise GATE FAILED.
    Full tool output goes to <git-dir>\gate-last.log; JSON summary to gate-report.json.
    Output is deliberately short: it is meant to be read by an LLM or a reviewer.

    NOTE: keep this file ASCII-only. Windows PowerShell 5.1 reads a BOM-less file
    as ANSI and would mangle UTF-8 characters.
#>
[CmdletBinding()]
param(
    [string]$BaseBranch = 'develop',
    [switch]$SkipTests,
    [switch]$AllowProtected
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$errors   = [System.Collections.Generic.List[string]]::new()
$warnings = [System.Collections.Generic.List[string]]::new()
$testSummary = @()

# ------------------------------------------------------------------ project customization
# Supervisor-only files (protected); a task may touch them only when the
# supervisor lists them in <git-dir>\agent-scope.txt for that worktree.
$protectedPaths = @(
    'Cargo.toml', 'Cargo.lock',
    'src/lib.rs', 'src/error.rs', 'src/options.rs',
    'scripts/*', '.github/*', '.opencode/*',
    'AGENTS.md', 'LICENSE', 'README.md',
    'docs/DECISIONS.md', 'docs/ROADMAP.md', 'docs/OPEN-QUESTIONS.md'
)
# Shared board bookkeeping files every task may edit.
$alwaysAllowed = @('docs/TASKS.md', 'docs/TASKS-ARCHIVE.md', 'CHANGELOG.md')

# Paths that flag the diff for a strong reviewer plus a human look (not a failure).
$highRiskPatterns = @(
    'src/crypto/*', 'src/protocol/*', 'src/transport/*', 'src/client/*',
    '*auth*', '*hashcash*'
)

# Added-line rules for Rust sources. SkipTests = not enforced in tests/* and
# not enforced inside a trailing #[cfg(test)] mod ... { ... } region.
$rules = @(
    @{ Id = 'UNSAFE'; Kind = 'rs'; Level = 'error'; SkipTests = $true
       Pattern = '\bunsafe\b'
       Msg = 'unsafe is forbidden in library code.' }
    @{ Id = 'UNWRAP'; Kind = 'rs'; Level = 'error'; SkipTests = $true
       Pattern = '\.unwrap\s*\('
       Msg = 'No unwrap() in library code; return a typed error.' }
    @{ Id = 'EXPECT'; Kind = 'rs'; Level = 'error'; SkipTests = $true
       Pattern = '\.expect\s*\('
       Msg = 'No expect() in library code; return a typed error.' }
    @{ Id = 'PANIC'; Kind = 'rs'; Level = 'error'; SkipTests = $true
       Pattern = '\b(panic|todo|unimplemented|unreachable)!\s*[\(\[]'
       Msg = 'No panic!/todo!/unimplemented!/unreachable! in library code.' }
    @{ Id = 'STDOUT'; Kind = 'rs'; Level = 'error'; SkipTests = $true
       Pattern = '\b(println|eprintln|print|eprint|dbg)!\s*\('
       Msg = 'A library never prints; use tracing with secrets redacted.' }
    @{ Id = 'SECRET'; Kind = 'rs'; Level = 'error'; Comments = $true
       Pattern = '(?i)(api[_-]?key|secret|token|password|passwd|privkey|session[_-]?id)\w*\s*[:=]\s*"[A-Za-z0-9+/_\-]{16,}"'
       Msg = 'Possible hard-coded secret. Tests use synthetic values only; never real credentials.' }
)

# Ensure cargo is reachable even in a fresh shell that lacks ~/.cargo/bin on PATH.
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
if ((Test-Path -LiteralPath $cargoBin) -and (($env:Path -split ';') -notcontains $cargoBin)) {
    $env:Path = "$cargoBin;$env:Path"
}

function Say([string]$Text) { [Console]::Out.WriteLine($Text) }

# Always returns string[]. For a single value use: Invoke-Git ... | Select-Object -First 1
# stderr goes to a temp file so git warnings (CRLF conversion, for example) never
# mix into stdout data on Windows PowerShell 5.1 or PowerShell 7.
function Invoke-Git {
    $ErrorActionPreference = 'Continue'
    $errFile = [System.IO.Path]::GetTempFileName()
    try {
        $out = & git -c core.quotepath=false @args 2>$errFile
        $code = $LASTEXITCODE
        if ($code -ne 0) {
            $err = ''
            if (Test-Path -LiteralPath $errFile) {
                $err = [System.IO.File]::ReadAllText($errFile) -replace '\s+', ' '
            }
            throw "git $($args -join ' ') failed: $err"
        }
        $lines = @()
        if ($null -ne $out) { $lines = @($out | ForEach-Object { $_.ToString() }) }
        $lines
    }
    finally {
        Remove-Item -LiteralPath $errFile -ErrorAction SilentlyContinue
    }
}

# Runs a native tool and returns its exit code plus merged stdout/stderr.
function Invoke-Tool([string]$Exe, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'   # same PowerShell 5.1 stderr issue as in Invoke-Git
    $out = & $Exe @Arguments 2>&1 | ForEach-Object { $_.ToString() }
    [pscustomobject]@{ Code = $LASTEXITCODE; Output = @($out) }
}

function Test-AnyLike([string]$Text, [string[]]$Patterns) {
    foreach ($p in $Patterns) { if ($Text -like $p) { return $true } }
    return $false
}

# Yields { File, Line, Text } for every added line in *.rs files.
function Get-AddedLines([string]$Base) {
    $diff = Invoke-Git diff -U0 --no-color --diff-filter=AM $Base '--' '*.rs'
    $file = $null
    $line = 0
    foreach ($l in @($diff)) {
        if ($null -eq $l) { continue }
        if ($l -like '+++ b/*') { $file = $l.Substring(6); continue }
        if ($l -like '+++ /dev/null*') { $file = $null; continue }
        if ($l -match '^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@') { $line = [int]$Matches[1]; continue }
        if ($null -eq $file) { continue }
        if ($l.StartsWith('+') -and -not $l.StartsWith('+++')) {
            [pscustomobject]@{ File = $file; Line = $line; Text = $l.Substring(1) }
            $line++
        }
    }
}

# Returns the 1-based line of the trailing #[cfg(test)] mod ... { region, or 0.
function Get-TestRegionStart([string]$RelativePath) {
    $full = Join-Path $script:root $RelativePath
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return 0 }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $lines = [System.IO.File]::ReadAllLines($full, $utf8)
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -match '^\s*#\[cfg\(test\)\]\s*$') {
            $limit = [Math]::Min($lines.Length, $i + 4)
            for ($j = $i + 1; $j -lt $limit; $j++) {
                if ($lines[$j] -match '^\s*mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{') { return ($i + 1) }
            }
        }
    }
    return 0
}

# Trims noisy tool output down to the lines that matter.
function Format-Problems([string[]]$Lines, [string]$Pattern, [int]$Max = 25) {
    $rootNative = [regex]::Escape($script:root)
    @($Lines |
        Where-Object { $_ -match $Pattern } |
        ForEach-Object { ($_ -replace $rootNative, '.') } |
        ForEach-Object { $_.TrimEnd() } |
        Select-Object -Unique -First $Max)
}

try {
    $root   = Invoke-Git rev-parse --show-toplevel | Select-Object -First 1
    Set-Location $root
    $script:root = $root
    $gitDir = Invoke-Git rev-parse --absolute-git-dir | Select-Object -First 1
    $branch = Invoke-Git rev-parse --abbrev-ref HEAD | Select-Object -First 1
    $base   = Invoke-Git merge-base $BaseBranch HEAD | Select-Object -First 1

    # Make untracked (new) files visible to `git diff`. Ignored files stay ignored.
    Invoke-Git add -N . | Out-Null

    if ($branch -eq $BaseBranch -or $branch -eq 'HEAD') {
        $errors.Add("[BRANCH] Work on a feat/<name> branch, not '$branch'.")
    }

    $changed = @(Invoke-Git diff --name-only $base | Where-Object { $_ })

    # ---------------------------------------------------------------- scope and protected files
    $scopeFile = Join-Path $gitDir 'agent-scope.txt'
    $scope = @()
    if (Test-Path -LiteralPath $scopeFile) {
        $scope = @(Get-Content -LiteralPath $scopeFile -Encoding UTF8 |
            Where-Object { $_ -and -not $_.TrimStart().StartsWith('#') } |
            ForEach-Object { ($_.Trim() -replace '\\', '/') -replace '\*\*', '*' })
    }
    else {
        $warnings.Add('[SCOPE] No agent-scope.txt in the git dir: scope is not enforced.')
    }

    foreach ($f in $changed) {
        if (-not $AllowProtected -and -not (Test-AnyLike $f $scope) -and (Test-AnyLike $f $protectedPaths)) {
            $errors.Add("[PROTECTED] $f is supervisor-only unless listed in agent-scope.txt. Revert it or report the needed change.")
        }
        if ($scope.Count -gt 0 -and -not (Test-AnyLike $f ($scope + $alwaysAllowed))) {
            $errors.Add("[SCOPE] $f is outside the task scope. Revert it or report to the supervisor.")
        }
    }

    # ---------------------------------------------------------------- static rules (added lines only)
    $testRegionCache = @{}
    foreach ($a in @(Get-AddedLines -Base $base)) {
        $isTestFile = $a.File -like 'tests/*'
        if (-not $isTestFile) {
            if (-not $testRegionCache.ContainsKey($a.File)) {
                $testRegionCache[$a.File] = Get-TestRegionStart $a.File
            }
        }
        $isTest = $isTestFile
        if (-not $isTest -and $testRegionCache[$a.File] -gt 0 -and $a.Line -ge $testRegionCache[$a.File]) {
            $isTest = $true
        }
        $isComment = $a.Text.TrimStart().StartsWith('//')
        foreach ($r in $rules) {
            if ($isTest -and $r.ContainsKey('SkipTests')) { continue }
            if ($isComment -and -not $r.ContainsKey('Comments')) { continue }
            if ([regex]::IsMatch($a.Text, $r.Pattern)) {
                $lineNo = if ($isTest) { 'test' } else { "$($a.Line)" }
                $msg = "[$($r.Id)] $($a.File):$lineNo $($r.Msg)"
                if ($r.Level -eq 'error') { $errors.Add($msg) } else { $warnings.Add($msg) }
            }
        }
    }

    # ---------------------------------------------------------------- repo-hygiene lints
    # a) Mojibake markers left by UTF-8 text re-read as Windows-1251.
    # b) Machine-local absolute paths (drive root + Users/Projects).
    # Files are read as strict UTF-8 so PS 5.1 cannot turn valid text into junk.
    $mojibakePattern = '[\u0402\u0406\u0459\u045A\u201A\u2020]'
    $machinePathPattern = '(?<![A-Za-z])[A-Za-z]:[\\/]+(Users|Projects)([\\/]|$)'
    $scanExts = @('.rs', '.md', '.toml', '.json', '.yml', '.yaml', '.txt', '.ps1', '.cmd', '.sh')
    $utf8Gated = New-Object System.Text.UTF8Encoding($false, $true)
    $mojibakeHits = [System.Collections.Generic.List[string]]::new()
    $machinePathHits = [System.Collections.Generic.List[string]]::new()
    $scanRoots = @(Get-ChildItem -LiteralPath $root -Recurse -File |
        Where-Object {
            ($scanExts -contains $_.Extension.ToLowerInvariant()) -and
            ($_.FullName -notmatch '\\(\.git|target|node_modules)(\\|$)') -and
            ($_.Name -ne 'Cargo.lock')
        })
    foreach ($scanFile in $scanRoots) {
        $scanLines = $null
        try { $scanLines = [System.IO.File]::ReadAllLines($scanFile.FullName, $utf8Gated) } catch { continue }
        $relative = $scanFile.FullName.Substring($root.Length + 1).Replace('\', '/')
        for ($i = 0; $i -lt $scanLines.Length; $i++) {
            if ($scanLines[$i] -match $mojibakePattern) {
                $mojibakeHits.Add("${relative}:$($i + 1)")
                if ($mojibakeHits.Count -ge 25) { break }
            }
            if ($scanLines[$i] -match $machinePathPattern) {
                $machinePathHits.Add("${relative}:$($i + 1)")
                if ($machinePathHits.Count -ge 25) { break }
            }
        }
        if (($mojibakeHits.Count + $machinePathHits.Count) -ge 25) { break }
    }
    if ($mojibakeHits.Count -gt 0) {
        $errors.Add("[MOJIBAKE] double-encoded characters baked into repository text:`n    " + ($mojibakeHits -join "`n    "))
    }
    if ($machinePathHits.Count -gt 0) {
        $errors.Add("[MACHINE-PATH] machine-local absolute paths in repository text:`n    " + ($machinePathHits -join "`n    "))
    }

    # ---------------------------------------------------------------- commit messages
    $subjects = @(Invoke-Git log "$base..HEAD" --format=%s | Where-Object { $_ })
    foreach ($s in $subjects) {
        if ($s -like 'Merge *') { continue }
        if ($s -notmatch '^(feat|fix|refactor|docs|test|chore|perf|build|ci|revert)(\([\w\-\.]+\))?!?: .{3,}') {
            $errors.Add("[COMMIT] '$s' is not an English conventional commit (feat:, fix:, refactor:, docs:, test:, chore: ...).")
        }
        elseif ($s.Length -gt 72) {
            $errors.Add("[COMMIT] subject longer than 72 chars ($($s.Length)): '$s'")
        }
    }
    $dirty = @(Invoke-Git status --porcelain | Where-Object { $_ })
    if ($dirty.Count -gt 0) {
        $warnings.Add("[COMMIT] $($dirty.Count) uncommitted change(s). Commit with a conventional-commit message when done.")
    }

    # ---------------------------------------------------------------- high-risk routing flag
    $highRisk = @()
    foreach ($f in $changed) {
        if ($f -like 'tests/*') { continue }
        if (Test-AnyLike $f $highRiskPatterns) { $highRisk += $f }
    }

    # ---------------------------------------------------------------- cargo steps (only if static checks are clean)
    if ($errors.Count -eq 0) {
        $cargo = Get-Command cargo -ErrorAction SilentlyContinue
        if ($null -eq $cargo) {
            $errors.Add('[CARGO] cargo not found on PATH (looked in ~/.cargo/bin too).')
        }
        else {
            $logFile = Join-Path $gitDir 'gate-last.log'
            Set-Content -LiteralPath $logFile -Value "meganz-api-rs gate $(Get-Date).ToString('s') branch=$branch base=$base"
            $cargoExe = $cargo.Source
            $steps = @(
                @{ Id = 'FMT';    Args = @('fmt', '--all', '--', '--check') },
                @{ Id = 'CLIPPY'; Args = @('clippy', '--all-targets', '--all-features', '--', '-D', 'warnings') }
            )
            if (-not $SkipTests) {
                $steps += @{ Id = 'TEST'; Args = @('test', '--all-features') }
            }
            $steps += @{ Id = 'DOC'; Args = @('doc', '--no-deps', '--all-features') }

            $savedRustdocFlags = $env:RUSTDOCFLAGS
            $savedColor = $env:CARGO_TERM_COLOR
            $env:CARGO_TERM_COLOR = 'never'
            try {
                foreach ($step in $steps) {
                    if ($step.Id -eq 'DOC') { $env:RUSTDOCFLAGS = '-D warnings' }
                    $res = Invoke-Tool $cargoExe $step.Args
                    if ($step.Id -eq 'DOC') { $env:RUSTDOCFLAGS = $savedRustdocFlags }
                    $header = "`n=== $($step.Id): cargo $($step.Args -join ' ') (exit $($res.Code)) ==="
                    Add-Content -LiteralPath $logFile -Value $header
                    $res.Output | Add-Content -LiteralPath $logFile
                    if ($step.Id -eq 'TEST') {
                        $testSummary = @($res.Output | Where-Object { $_ -match '^test result:' })
                    }
                    if ($res.Code -ne 0) {
                        $pat = '^error|^warning|FAILED|panicked at|^failures:|^test result:|Diff in'
                        $probs = @(Format-Problems $res.Output $pat 30)
                        if ($probs.Count -eq 0) { $probs = @($res.Output | Select-Object -Last 15) }
                        $errors.Add("[$($step.Id)] failed (exit $($res.Code); full log: $logFile):`n    " + ($probs -join "`n    "))
                        if ($step.Id -eq 'FMT' -or $step.Id -eq 'CLIPPY') { break }
                    }
                }
            }
            finally {
                $env:RUSTDOCFLAGS = $savedRustdocFlags
                $env:CARGO_TERM_COLOR = $savedColor
            }
        }
    }
    else {
        Say 'Cargo steps skipped: fix the rule violations first.'
    }

    # ---------------------------------------------------------------- report
    [pscustomobject]@{
        branch   = $branch
        base     = $base
        head     = (Invoke-Git rev-parse HEAD | Select-Object -First 1)
        time     = (Get-Date).ToString('s')
        passed   = ($errors.Count -eq 0)
        errors   = $errors.Count
        warnings = $warnings.Count
        highRisk = @($highRisk)
        tests    = @($testSummary)
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $gitDir 'gate-report.json')

    if ($warnings.Count -gt 0) {
        Say "WARNINGS ($($warnings.Count)):"
        $warnings | Select-Object -First 10 | ForEach-Object { Say "  $_" }
    }
    if ($highRisk.Count -gt 0) {
        Say "HIGH-RISK paths touched (needs strong reviewer + human): $($highRisk -join ', ')"
    }
    if ($errors.Count -gt 0) {
        Say "ERRORS ($($errors.Count)):"
        $errors | ForEach-Object { Say "  $_" }
        Say 'GATE FAILED'
        exit 1
    }
    Say 'GATE PASSED'
    exit 0
}
catch {
    Say "GATE FAILED (internal error): $($_.Exception.Message)"
    exit 2
}

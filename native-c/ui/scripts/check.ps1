<#
.SYNOPSIS
  BendBSV native wallet UI lint/build entry point (Windows, MSYS2 UCRT64).

.DESCRIPTION
  Mirror of scripts/check.sh for the windows-dev preset:
    1. clang-format --dry-run --Werror (UCRT64 clang-format when present)
    2. git diff --check
    3. cmake --preset windows-dev + build + ctest, run inside MSYS2
       UCRT64 bash (C:\msys64\usr\bin\bash.exe) with /ucrt64/bin on PATH
  Every step prints PASS / SKIP / FAIL. Skips never fail the run; real
  failures exit nonzero. clang-tidy is Linux-side only (see check.sh);
  this script prints an explicit SKIP line for it instead of omitting it.

.PARAMETER Quick
  Run only steps 1-2.

.EXAMPLE
  pwsh -File scripts/check.ps1
  pwsh -File scripts/check.ps1 -Quick
#>
[CmdletBinding()]
param(
    [switch]$Quick
)

$ErrorActionPreference = 'Stop'

$uiDir = Split-Path -Parent $PSScriptRoot
if (-not $uiDir) { $uiDir = $PSScriptRoot }
$failures = 0

function Write-Pass([string]$Name) { Write-Host "PASS $Name" }
function Write-Skip([string]$Name, [string]$Reason) { Write-Host "SKIP $Name ($Reason)" }
function Write-Fail([string]$Name, [string]$Reason) {
    Write-Host "FAIL $Name ($Reason)"
    $script:failures++
}

function ConvertTo-MsysPath([string]$WindowsPath) {
    $p = $WindowsPath -replace '\\', '/'
    if ($p -match '^([A-Za-z]):/(.*)$') {
        return '/' + $Matches[1].ToLower() + '/' + $Matches[2]
    }
    return $p
}

# --- 1. clang-format -------------------------------------------------------
$clangFormat = 'C:\msys64\ucrt64\bin\clang-format.exe'
if (Test-Path -LiteralPath $clangFormat) {
    $formatFiles = @()
    foreach ($dir in @('src', 'include', 'tools', 'test')) {
        $full = Join-Path $uiDir $dir
        if (Test-Path -LiteralPath $full) {
            $formatFiles += Get-ChildItem -LiteralPath $full -Recurse -File |
                Where-Object { $_.Extension -in @('.c', '.h') } |
                ForEach-Object { $_.FullName }
        }
    }
    if ($formatFiles.Count -eq 0) {
        Write-Skip 'clang-format' 'no C sources found'
    } else {
        Push-Location $uiDir
        try {
            & $clangFormat --dry-run --Werror @formatFiles
            if ($LASTEXITCODE -eq 0) {
                Write-Pass "clang-format ($($formatFiles.Count) files)"
            } else {
                Write-Fail 'clang-format' "exit $LASTEXITCODE; run clang-format -i on the listed files"
            }
        } finally {
            Pop-Location
        }
    }
} else {
    Write-Skip 'clang-format' 'ucrt64 clang-format not installed at C:\msys64\ucrt64\bin\clang-format.exe'
}

# --- 2. git diff --check ---------------------------------------------------
$repoRoot = (& git -C $uiDir rev-parse --show-toplevel 2>$null)
if ($repoRoot) {
    & git -C $repoRoot.Trim() diff --check
    if ($LASTEXITCODE -eq 0) {
        Write-Pass 'git diff --check'
    } else {
        Write-Fail 'git diff --check' "exit $LASTEXITCODE"
    }
} else {
    Write-Skip 'git diff --check' 'not a git work tree'
}

if ($Quick) {
    Write-Host "check.ps1 -Quick finished: failures=$failures"
    if ($failures -gt 0) { exit 1 }
    exit 0
}

# --- 3. build + ctest (windows-dev preset via MSYS2 UCRT64 bash) -----------
$bashExe = 'C:\msys64\usr\bin\bash.exe'
if (-not (Test-Path -LiteralPath $bashExe)) {
    Write-Skip 'cmake windows-dev build + ctest' 'MSYS2 bash not found at C:\msys64\usr\bin\bash.exe'
    Write-Skip 'clang-tidy' 'Linux-side only; run scripts/check.sh under Linux or WSL'
} else {
    $msysUiDir = ConvertTo-MsysPath $uiDir
    $cmd = 'export PATH=/ucrt64/bin:$PATH; cd ' + $msysUiDir +
        ' && cmake --preset windows-dev && cmake --build --preset windows-dev' +
        ' && ctest --preset windows-dev --output-on-failure'
    & $bashExe -lc $cmd
    if ($LASTEXITCODE -eq 0) {
        Write-Pass 'cmake windows-dev build + ctest'
    } else {
        Write-Fail 'cmake windows-dev build + ctest' "exit $LASTEXITCODE; see output above"
    }
    Write-Skip 'clang-tidy' 'Linux-side only; run scripts/check.sh under Linux or WSL'
}

Write-Host "check.ps1 finished: failures=$failures"
if ($failures -gt 0) { exit 1 }
exit 0

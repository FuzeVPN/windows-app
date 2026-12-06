# SPDX-License-Identifier: MPL-2.0
# Configures and builds windows/fuzz, replays the seed corpora, then runs each
# libFuzzer harness for a bounded time. Exits non-zero on any crash, sanitizer
# report, timeout or violated invariant; crash inputs are left under
# <BuildDirectory>\artifacts\<harness>\.
#
#   .\windows\fuzz\run-fuzzers.ps1 -Seconds 60
#   .\windows\fuzz\run-fuzzers.ps1 -Harness zip_archive,dns_response -Seconds 600
[CmdletBinding()]
param(
  [ValidateRange(0, 86400)][int]$Seconds = 60,
  [string[]]$Harness = @(),
  [string]$BuildDirectory = '',
  [string]$FlutterWrapperDirectory = '',
  [switch]$RequireFlutter,
  [switch]$SkipBuild,
  [ValidateRange(1, 16)][int]$Parallel = 4
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Import-Module (Join-Path $projectRoot 'tools\BuildSupport.psm1') -Force
$tools = Get-FuzeVisualStudioTools -Architecture x64
if (-not $BuildDirectory) { $BuildDirectory = Join-Path $projectRoot 'build\fuzz' }
$BuildDirectory = [IO.Path]::GetFullPath($BuildDirectory)

if (-not $SkipBuild) {
  $configure = @('-S', $PSScriptRoot, '-B', $BuildDirectory, '-G', 'Visual Studio 18 2026', '-A', 'x64')
  if ($RequireFlutter) { $configure += '-DFUZEVPN_FUZZ_REQUIRE_FLUTTER=ON' }
  if ($FlutterWrapperDirectory) { $configure += "-DFUZEVPN_FLUTTER_WRAPPER_DIR=$($FlutterWrapperDirectory.Replace('\', '/'))" }
  Invoke-FuzeChecked $tools.CMake $configure
  Invoke-FuzeChecked $tools.CMake @('--build', $BuildDirectory, '--config', 'Release', '--parallel', "$Parallel")
}

# File-based harnesses (zip_archive) work below the build tree, not under
# %TEMP%: CI runners expose TEMP through an 8.3 short path, and crashed runs
# must not leave trees behind in the user's temporary directory. CTest sets the
# same value for the seed replay; an explicit caller value is kept. The
# caller's environment is restored on exit.
$savedWorkDirectory = [Environment]::GetEnvironmentVariable('FUZEVPN_FUZZ_WORKDIR', 'Process')
if (-not $savedWorkDirectory) { $env:FUZEVPN_FUZZ_WORKDIR = Join-Path $BuildDirectory 'scratch' }
[void][IO.Directory]::CreateDirectory($env:FUZEVPN_FUZZ_WORKDIR)
try {
  # Deterministic regression first: every seed once, under ASan.
  Invoke-FuzeChecked $tools.CTest @('--test-dir', $BuildDirectory, '-C', 'Release', '--output-on-failure', '--no-tests=error')
  if ($Seconds -eq 0) { return }

  $available = @(Get-Content -LiteralPath (Join-Path $BuildDirectory 'harnesses.txt') |
    ForEach-Object { $_.Trim() } | Where-Object { $_ })
  $selected = if ($Harness.Count) { @($Harness | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { $available }
  foreach ($name in $selected) {
    if ($available -notcontains $name) { throw "Unknown or unavailable fuzz harness: $name (available: $($available -join ', '))" }
  }

  $failures = @()
  foreach ($name in $selected) {
    $executable = Join-Path $BuildDirectory "bin\Release\fuzevpn_fuzz_$name.exe"
    $work = Join-Path $BuildDirectory "work\$name"
    $seeds = Join-Path $BuildDirectory "seeds\$name"
    $artifacts = Join-Path $BuildDirectory "artifacts\$name"
    [void][IO.Directory]::CreateDirectory($work)
    [void][IO.Directory]::CreateDirectory($artifacts)
    $arguments = @("-max_total_time=$Seconds", '-timeout=25', '-rss_limit_mb=2560', '-print_final_stats=1',
      "-artifact_prefix=$artifacts\")
    $dictionaryFile = Join-Path $BuildDirectory "dictionaries\$name.path"
    if (Test-Path -LiteralPath $dictionaryFile -PathType Leaf) {
      $arguments += "-dict=$((Get-Content -LiteralPath $dictionaryFile -Raw).Trim())"
    }
    # New inputs go to the work corpus only; the generated seeds stay pristine.
    $arguments += @($work, $seeds)
    Write-Host "=== $name ($Seconds s)"
    # libFuzzer reports progress on stderr; only its exit code decides.
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      & $executable @arguments 2>&1 | ForEach-Object { Write-Host "$_" }
      $exitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $previousPreference
    }
    if ($exitCode -ne 0) {
      Write-Host "::error::fuzz harness $name failed with exit code $exitCode (inputs in $artifacts)"
      $failures += $name
    }
  }
  $global:LASTEXITCODE = 0
  if ($failures.Count) { throw "Fuzzing found failures in: $($failures -join ', ')" }
  Write-Host "Fuzzing completed without findings: $($selected -join ', ')"
} finally {
  [Environment]::SetEnvironmentVariable('FUZEVPN_FUZZ_WORKDIR', $savedWorkDirectory, 'Process')
}

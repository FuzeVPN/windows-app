# SPDX-License-Identifier: MPL-2.0
# Builds and runs every registered native test (fuzevpn_native_tests) with
# MSVC AddressSanitizer, in a separate build tree. The application CMake files
# are not modified: cmake/asan-native-tests.cmake is injected through
# CMAKE_PROJECT_INCLUDE. Requires a completed tools/bootstrap-windows.ps1.
#
#   .\windows\fuzz\run-asan-native-tests.ps1 [-Offline] [-Parallel 6]
#       [-BuildApplication] [-DisableContainerAnnotations]
#
# The resulting binaries are instrumented test builds only: never package,
# sign or install anything from build/windows-asan.
[CmdletBinding()]
param(
  [switch]$Offline,
  [switch]$RefreshFlutterConfig,
  [ValidateRange(1, 16)][int]$Parallel = 6,
  # Also build the instrumented application executables (ALL_BUILD) so that
  # the pe_hardening contract, which reads them as data, runs as well.
  [switch]$BuildApplication,
  # Fallback when a prebuilt static library compiled without ASan makes the
  # link fail with LNK2038 annotate_string/annotate_vector mismatches. The
  # value is written to the build tree's cache on every run (ON or OFF).
  [switch]$DisableContainerAnnotations,
  # CTest regex of tests to skip. Default: the PowerShell contract tests
  # (release_audit, build_provenance), which run no native code under test and
  # inspect the regular build tree, plus, unless -BuildApplication is given,
  # pe_hardening: a release-layout contract that reads the application
  # executables, which the fuzevpn_native_tests aggregate does not build.
  [string]$Exclude = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Import-Module (Join-Path $projectRoot 'tools\BuildSupport.psm1') -Force
$tools = Get-FuzeVisualStudioTools -Architecture x64
$flutter = Join-Path $projectRoot '.toolchain\flutter\bin\flutter.bat'
if (-not (Test-Path -LiteralPath $flutter -PathType Leaf)) { throw 'Run tools/bootstrap-windows.ps1 first: the pinned Flutter SDK is missing.' }
$pins = Get-FuzeDependencyPins
$actualRevision = (& git.exe -C (Join-Path $projectRoot '.toolchain/flutter') rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actualRevision -cne $pins.flutter.commit) { throw 'The Flutter source revision does not match dependency-pins.json.' }

if (-not $Exclude) {
  $Exclude = if ($BuildApplication) { '^(release_audit|build_provenance)$' } else { '^(release_audit|build_provenance|pe_hardening)$' }
}
$include = (Join-Path $PSScriptRoot 'cmake\asan-native-tests.cmake').Replace('\', '/')
$buildRoot = Join-Path $projectRoot 'build\windows-asan\x64'
$runtimeRoot = Join-Path $projectRoot '.toolchain\build-runtime'
[void][IO.Directory]::CreateDirectory((Join-Path $runtimeRoot 'temp'))

$saved = @{}
foreach ($name in @('TEMP', 'TMP', 'PUB_CACHE', 'CI', 'FLUTTER_SUPPRESS_ANALYTICS', 'DART_SUPPRESS_ANALYTICS', 'PATH', 'ASAN_OPTIONS')) {
  $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
Push-Location $projectRoot
try {
  $env:TEMP = Join-Path $runtimeRoot 'temp'
  $env:TMP = $env:TEMP
  $env:PUB_CACHE = Join-Path $projectRoot '.toolchain\pub-cache'
  $env:CI = 'true'
  $env:FLUTTER_SUPPRESS_ANALYTICS = 'true'
  $env:DART_SUPPRESS_ANALYTICS = 'true'
  $generatedConfig = Join-Path $projectRoot 'windows\flutter\ephemeral\generated_config.cmake'
  if ($RefreshFlutterConfig -or -not (Test-Path -LiteralPath $generatedConfig -PathType Leaf)) {
    $pubArguments = @('pub', 'get', '--enforce-lockfile')
    if ($Offline) { $pubArguments += '--offline' }
    Invoke-FuzeChecked $flutter $pubArguments
    # Same Flutter-generated metadata as tools/build-windows-multiarch.ps1.
    Invoke-FuzeChecked $flutter @('build', 'windows', '--release', '--no-pub', '--config-only')
  }
  Invoke-FuzeChecked $tools.CMake @('-S', (Join-Path $projectRoot 'windows'), '-B', $buildRoot,
    '-G', 'Visual Studio 18 2026', '-A', 'x64',
    '-DFLUTTER_TARGET_PLATFORM=windows-x64', '-DFUZEVPN_TARGET_ARCH=x64',
    '-DFUZEVPN_ALLOW_PORTABLE_DEV=ON', "-DCMAKE_PROJECT_INCLUDE=$include",
    "-DFUZEVPN_ASAN_DISABLE_CONTAINER_ANNOTATIONS=$(if ($DisableContainerAnnotations) { 'ON' } else { 'OFF' })")
  # Several native tests include Flutter's C++ client wrapper headers from
  # windows/flutter/ephemeral without depending on flutter_assemble, which is
  # what copies them there. Assemble first so a parallel build cannot race it
  # (ci.yml gets the same order by building INSTALL before the tests).
  $firstTarget = if ($BuildApplication) { 'ALL_BUILD' } else { 'flutter_assemble' }
  Invoke-FuzeChecked $tools.CMake @('--build', $buildRoot, '--config', 'Release',
    '--target', $firstTarget, '--parallel', "$Parallel")
  # elevated_dll_search starts the two elevated helpers, which the
  # fuzevpn_native_tests aggregate does not build.
  Invoke-FuzeChecked $tools.CMake @('--build', $buildRoot, '--config', 'Release',
    '--target', 'fuzevpn_native_tests', 'fuzevpn_runtime', 'fuzevpn_update',
    '--parallel', "$Parallel")

  $runtimeDirectoryFile = Join-Path $buildRoot 'fuzevpn-asan-runtime-dir.txt'
  if (-not (Test-Path -LiteralPath $runtimeDirectoryFile -PathType Leaf)) { throw 'The ASan project include was not applied to this build tree.' }
  $asanDirectory = (Get-Content -LiteralPath $runtimeDirectoryFile -Raw).Trim()
  if (-not (Test-Path -LiteralPath (Join-Path $asanDirectory 'clang_rt.asan_dynamic-x86_64.dll') -PathType Leaf)) {
    throw "The MSVC ASan runtime is missing from $asanDirectory."
  }
  $env:PATH = $asanDirectory + [IO.Path]::PathSeparator + $env:PATH
  # Stop at the first report and also catch static initialization order bugs.
  $env:ASAN_OPTIONS = 'halt_on_error=1:check_initialization_order=1'
  $ctestArguments = @('--test-dir', $buildRoot, '-C', 'Release', '--output-on-failure', '--no-tests=error')
  if ($Exclude) { $ctestArguments += @('-E', $Exclude) }
  Invoke-FuzeChecked $tools.CTest $ctestArguments
  Write-Output "AddressSanitizer native tests passed: $buildRoot"
} finally {
  Restore-FuzeEnvironment $saved
  Pop-Location
}
